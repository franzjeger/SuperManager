//! VPN connect/disconnect lifecycle, cancellation handling, retry guards,
//! and kill-switch coordination for `supermgrd`.

use std::{collections::HashMap, sync::Arc, time::Duration};

use tokio::sync::{watch, Mutex};
use tracing::{error, info, warn};
use uuid::Uuid;
use zbus::fdo;
use zbus::object_server::SignalEmitter;

use supermgr_core::{
    dbus::core_error_to_fdo,
    vpn::backend::{BackendStatus, VpnBackend},
    vpn::profile::{Profile, ProfileConfig},
    vpn::state::{state_to_json, VpnState},
};

use crate::daemon::{DaemonService, DaemonState};
use crate::kill_switch::{
    apply_and_persist_kill_switch, current_system_dns_ips, disable_and_clear_kill_switch,
    load_persisted_kill_switch, openvpn_server_ips, KillSwitchMode, PersistedKillSwitch,
};
use crate::vpn::backend_for_profile_with_endpoints;

async fn wait_for_cancel(cancel_rx: &mut watch::Receiver<bool>) {
    if *cancel_rx.borrow() {
        return;
    }
    while cancel_rx.changed().await.is_ok() {
        if *cancel_rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

fn is_connect_still_valid(
    s: &DaemonState,
    profile_id: Uuid,
    expected_vpn_gen: u64,
    expected_prof_gen: u64,
) -> bool {
    s.vpn_generation == expected_vpn_gen
        && s.profile_connect_gen.get(&profile_id).copied() == Some(expected_prof_gen)
        && matches!(
            &s.vpn_state,
            VpnState::Connecting { profile_id: pid, .. } if *pid == profile_id
        )
}

/// Cancel any in-flight connection attempt, tear down the active tunnel, and
/// explicitly lift + clear any active/persisted kill switch (`P2-29`, `P2-30`).
pub(crate) async fn disconnect_vpn_session(
    state: Arc<Mutex<DaemonState>>,
    ctx: Option<SignalEmitter<'_>>,
) -> fdo::Result<()> {
    let (profile_id, disconnect_gen, mut in_flight, initial_backend, base_dir, disconnecting_json) = {
        let mut s = state.lock().await;
        let persisted_active = load_persisted_kill_switch(&s.base_dir)
            .ok()
            .flatten()
            .is_some_and(|p| p.active);

        if matches!(s.vpn_state, VpnState::Disconnected)
            && s.active_backend.is_none()
            && s.active_kill_switch_mode.is_none()
            && s.in_flight_connect.is_none()
            && !persisted_active
        {
            return Err(fdo::Error::Failed("not connected".into()));
        }

        let pid = s
            .vpn_state
            .profile_id()
            .or_else(|| s.in_flight_connect.as_ref().map(|(id, _, _)| *id));

        s.vpn_generation = s.vpn_generation.wrapping_add(1);
        let disconnect_gen = s.vpn_generation;

        if let Some(id) = pid {
            s.profile_connect_gen
                .entry(id)
                .and_modify(|g| *g = g.wrapping_add(1))
                .or_insert(1);
        }
        for (_, cancel_tx) in s.connect_cancel.drain() {
            let _ = cancel_tx.send(true);
        }

        let in_flight = s.in_flight_connect.take();
        let backend = s.active_backend.take();
        let base_dir = s.base_dir.clone();

        s.vpn_state = match pid {
            Some(id) => VpnState::Disconnecting { profile_id: id },
            None => VpnState::Disconnected,
        };
        let disconnecting_json = pid.and_then(|_| state_to_json(&s.vpn_state).ok());

        (
            pid,
            disconnect_gen,
            in_flight,
            backend,
            base_dir,
            disconnecting_json,
        )
    };

    if let (Some(ref emitter), Some(json)) = (&ctx, disconnecting_json) {
        let _ = DaemonService::state_changed(emitter, json).await;
    }

    // Wait for any in-flight connect task to observe cancellation and unwind
    // before running our own final teardown (`P2-29`).
    if let Some((_, _, ref mut handle)) = in_flight {
        if tokio::time::timeout(Duration::from_secs(10), handle)
            .await
            .is_err()
        {
            warn!("disconnect: in-flight connect task did not exit within 10s; aborting");
            if let Some((_, _, h)) = in_flight {
                h.abort();
                let _ = h.await;
            }
        }
    }

    // Pick up any backend stored by the connect task just before cancellation.
    let late_backend = {
        let mut s = state.lock().await;
        if s.vpn_generation == disconnect_gen {
            s.active_backend.take()
        } else {
            None
        }
    };

    if let Some(ref b) = initial_backend {
        if let Err(e) = b.disconnect().await {
            error!("backend disconnect failed: {e}");
        }
    }
    if let Some(ref b) = late_backend {
        let same = initial_backend
            .as_ref()
            .is_some_and(|ib| Arc::ptr_eq(ib, b));
        if !same {
            if let Err(e) = b.disconnect().await {
                error!("late backend disconnect failed: {e}");
            }
        }
    }

    // Explicit operator disconnect clears both nftables rules and persisted
    // `kill-switch.json` (`P2-30`).
    disable_and_clear_kill_switch(&base_dir).await;

    let final_json = {
        let mut s = state.lock().await;
        if s.vpn_generation == disconnect_gen {
            s.active_kill_switch_mode = None;
            s.vpn_state = VpnState::Disconnected;
            info!(
                "=== [{}] disconnected ===",
                profile_id
                    .and_then(|id| s.profiles.get(&id).map(|p| p.name.as_str()))
                    .unwrap_or("session")
            );
            state_to_json(&s.vpn_state).ok()
        } else {
            None
        }
    };

    if let (Some(ref emitter), Some(json)) = (&ctx, final_json) {
        let _ = DaemonService::state_changed(emitter, json).await;
    }

    Ok(())
}

/// Drive a profile connect: sets state to Connecting, stores the active
/// backend, and emits `StateChanged` signals on every transition.
///
/// This is the shared implementation used by both the D-Bus `connect` method
/// and the auto-reconnect task.
///
/// # Precondition
///
/// The caller is responsible for verifying that the VPN is idle **before**
/// calling this function; if the state has changed in the meantime the function
/// re-checks under the lock and returns an appropriate error.
pub async fn connect_profile(
    profile: Profile,
    state: Arc<Mutex<DaemonState>>,
    ctx: SignalEmitter<'_>,
) -> fdo::Result<()> {
    connect_profile_if_current(profile, state, ctx, None).await
}

pub(crate) async fn connect_profile_with_caller(
    profile: Profile,
    state: Arc<Mutex<DaemonState>>,
    ctx: Option<SignalEmitter<'_>>,
    caller: crate::audit::AuditCaller,
) -> fdo::Result<()> {
    connect_profile_inner(profile, state, ctx, None, caller, None).await
}

pub(crate) async fn connect_profile_if_current(
    profile: Profile,
    state: Arc<Mutex<DaemonState>>,
    ctx: SignalEmitter<'_>,
    expected_generation: Option<u64>,
) -> fdo::Result<()> {
    connect_profile_inner(
        profile,
        state,
        Some(ctx),
        expected_generation,
        crate::audit::AuditCaller::daemon(),
        None,
    )
    .await
}

enum ConnectAttempt {
    Connected,
    Failed(supermgr_core::error::BackendError),
    Cancelled,
}

pub(crate) async fn connect_profile_inner(
    profile: Profile,
    state: Arc<Mutex<DaemonState>>,
    ctx: Option<SignalEmitter<'_>>,
    expected_generation: Option<u64>,
    caller: crate::audit::AuditCaller,
    backend_override: Option<Arc<dyn VpnBackend>>,
) -> fdo::Result<()> {
    let id = profile.id;

    // Validate backend availability synchronously before claiming Connecting state.
    if backend_override.is_none()
        && matches!(
            profile.config,
            ProfileConfig::ForticlientSslvpn(_) | ProfileConfig::Generic(_)
        )
    {
        crate::vpn::backend_for_profile(&profile, None).map_err(core_error_to_fdo)?;
    }

    // For Azure profiles, set up an mpsc channel so the backend can relay
    // auth-challenge events back to this task, which then emits the D-Bus signal.
    let (auth_sender, auth_receiver) =
        if backend_override.is_none() && matches!(profile.config, ProfileConfig::AzureVpn(_)) {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<(String, String)>();
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

    let (generation, prof_gen, mut cancel_rx, cached_endpoints, connecting_json) = {
        let mut s = state.lock().await;
        if !retry_is_current(expected_generation, s.vpn_generation, &s.vpn_state) {
            return Err(fdo::Error::Failed(
                "connection attempt was cancelled or superseded".into(),
            ));
        }

        // Re-check idleness under the lock to guard against races.
        if !s.vpn_state.is_idle() {
            return Err(fdo::Error::Failed(
                "another connection is already active or in progress".into(),
            ));
        }

        s.vpn_generation = s.vpn_generation.wrapping_add(1);
        let generation = s.vpn_generation;
        let prof_gen = {
            let entry = s
                .profile_connect_gen
                .entry(id)
                .and_modify(|g| *g = g.wrapping_add(1))
                .or_insert(1);
            *entry
        };

        let (cancel_tx, cancel_rx) = watch::channel(false);
        s.connect_cancel.insert(id, cancel_tx);
        if let Some(ref b) = backend_override {
            s.active_backend = Some(Arc::clone(b));
        }

        s.vpn_state = VpnState::Connecting {
            profile_id: id,
            since: chrono::Utc::now(),
            phase: "initialising".into(),
        };
        let cached = s.cached_wg_endpoints.get(&id).cloned().unwrap_or_default();
        let json = state_to_json(&s.vpn_state).map_err(|e| fdo::Error::Failed(e.to_string()))?;

        (generation, prof_gen, cancel_rx, cached, json)
    };

    // Spawn the auth-challenge relay task (Azure only).
    if let (Some(mut rx), Some(ref emitter)) = (auth_receiver, &ctx) {
        let ctx_relay = emitter.to_owned();
        tokio::spawn(async move {
            while let Some((user_code, url)) = rx.recv().await {
                info!("auth_challenge relay: user_code='{user_code}' url='{url}'");
                let _ = DaemonService::auth_challenge(&ctx_relay, user_code, url).await;
            }
        });
    }

    info!("=== [{}] connecting ===", profile.name);
    crate::audit::log_event_with_caller(&caller, "VPN_CONNECT", &profile.name, "started");

    // Emit StateChanged(Connecting) before spawning so the client sees it promptly.
    if let Some(ref emitter) = ctx {
        DaemonService::state_changed(emitter, connecting_json)
            .await
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
    }

    // Run the actual connect in a tracked background task (`P2-29`).
    let state_arc = Arc::clone(&state);
    let ctx_owned = ctx.map(|c| c.to_owned());
    let handle = tokio::spawn(async move {
        // Resolve WireGuard peer endpoints ONCE up front (`P2-35`) before any
        // tunnel or kill-switch setup so we never perform 3 separate DNS lookups
        // or deadlock when a retained kill switch blocks DNS.
        let resolved_wg_endpoints = if let ProfileConfig::WireGuard(ref wg_cfg) = profile.config {
            let resolved_res = tokio::select! {
                res = crate::vpn::wireguard::resolve_wg_endpoints(wg_cfg, &cached_endpoints) => res,
                () = wait_for_cancel(&mut cancel_rx) => return,
            };
            let resolved = match resolved_res {
                Ok(map) => map,
                Err(e) => {
                    let json_opt = {
                        let mut s = state_arc.lock().await;
                        if !is_connect_still_valid(&s, id, generation, prof_gen) {
                            return;
                        }
                        s.vpn_state = VpnState::Error {
                            profile_id: Some(id),
                            code: supermgr_core::vpn::state::ErrorCode::Unreachable,
                            message: e.to_string(),
                        };
                        s.active_backend = None;
                        state_to_json(&s.vpn_state).ok()
                    };
                    if let (Some(ref emitter), Some(json)) = (&ctx_owned, json_opt) {
                        let _ = DaemonService::state_changed(emitter, json).await;
                    }
                    return;
                }
            };
            if !resolved.is_empty() {
                let mut s = state_arc.lock().await;
                s.cached_wg_endpoints.insert(id, resolved.clone());
            }
            resolved
        } else {
            HashMap::new()
        };

        let backend = match backend_override {
            Some(b) => b,
            None => match backend_for_profile_with_endpoints(
                &profile,
                auth_sender,
                resolved_wg_endpoints.clone(),
            ) {
                Ok(b) => b,
                Err(e) => {
                    let json_opt = {
                        let mut s = state_arc.lock().await;
                        if !is_connect_still_valid(&s, id, generation, prof_gen) {
                            return;
                        }
                        s.vpn_state = VpnState::Error {
                            profile_id: Some(id),
                            code: supermgr_core::vpn::state::ErrorCode::Internal,
                            message: e.to_string(),
                        };
                        s.active_backend = None;
                        state_to_json(&s.vpn_state).ok()
                    };
                    if let (Some(ref emitter), Some(json)) = (&ctx_owned, json_opt) {
                        let _ = DaemonService::state_changed(emitter, json).await;
                    }
                    return;
                }
            },
        };

        {
            let mut s = state_arc.lock().await;
            if *cancel_rx.borrow() || !is_connect_still_valid(&s, id, generation, prof_gen) {
                return;
            }
            s.active_backend = Some(Arc::clone(&backend));
        }

        let mut attempt = 0u32;
        let outcome = loop {
            let step = tokio::select! {
                res = backend.connect(&profile) => Some(res),
                () = wait_for_cancel(&mut cancel_rx) => None,
            };
            match step {
                None => break ConnectAttempt::Cancelled,
                Some(Ok(())) => {
                    if *cancel_rx.borrow() {
                        break ConnectAttempt::Cancelled;
                    }
                    break ConnectAttempt::Connected;
                }
                Some(Err(e)) => {
                    if *cancel_rx.borrow() {
                        break ConnectAttempt::Cancelled;
                    }
                    let transient = !matches!(
                        e,
                        supermgr_core::error::BackendError::AlreadyConnected
                            | supermgr_core::error::BackendError::Prerequisite(_)
                    );
                    if !transient || attempt >= 2 {
                        break ConnectAttempt::Failed(e);
                    }
                    warn!("connect attempt {} failed: {e}, retrying...", attempt + 1);
                    let delay = std::time::Duration::from_secs(2u64.pow(attempt + 1));
                    attempt += 1;
                    tokio::select! {
                        () = tokio::time::sleep(delay) => {}
                        () = wait_for_cancel(&mut cancel_rx) => break ConnectAttempt::Cancelled,
                    }
                }
            }
        };

        if matches!(outcome, ConnectAttempt::Cancelled) {
            info!(
                "connect for '{}' cancelled while in flight — tearing down partial tunnel",
                profile.name
            );
            let _ = backend.disconnect().await;
            return;
        }

        {
            let s = state_arc.lock().await;
            if *cancel_rx.borrow() || !is_connect_still_valid(&s, id, generation, prof_gen) {
                drop(s);
                let _ = backend.disconnect().await;
                return;
            }
        }

        let (display_iface, kill_mode, persisted_ks) =
            if matches!(outcome, ConnectAttempt::Connected) {
                match &profile.config {
                    ProfileConfig::WireGuard(wg_cfg) => {
                        let iface = profile.wg_interface_name().unwrap_or_default();
                        if profile.kill_switch {
                            let mut endpoint_ips: Vec<String> = Vec::new();
                            for addr in resolved_wg_endpoints.values() {
                                let ip = addr.ip().to_string();
                                if !endpoint_ips.contains(&ip) {
                                    endpoint_ips.push(ip);
                                }
                            }

                            if !profile.push_dns || wg_cfg.dns.is_empty() {
                                for dns_ip in current_system_dns_ips().await {
                                    if !endpoint_ips.contains(&dns_ip) {
                                        endpoint_ips.push(dns_ip);
                                    }
                                }
                            }

                            let persisted = PersistedKillSwitch {
                                active: true,
                                profile_id: id,
                                interface_name: iface.clone(),
                                endpoint_addrs: resolved_wg_endpoints.clone(),
                                allowed_ips: endpoint_ips.clone(),
                                ipsec_server_ip: None,
                            };
                            let mode = KillSwitchMode::Interface {
                                iface: iface.clone(),
                                allowed_ips: endpoint_ips,
                            };
                            (iface, Some(mode), Some(persisted))
                        } else {
                            (iface, None, None)
                        }
                    }
                    ProfileConfig::FortiGate(fg) => {
                        let server_ip = tokio::time::timeout(
                            Duration::from_secs(5),
                            tokio::net::lookup_host(format!("{}:500", fg.host)),
                        )
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .and_then(|mut it| it.next())
                        .map_or_else(|| fg.host.clone(), |sa| sa.ip().to_string());

                        if profile.kill_switch {
                            let dns_ips = if !profile.push_dns || fg.dns_servers.is_empty() {
                                current_system_dns_ips().await
                            } else {
                                fg.dns_servers.iter().map(ToString::to_string).collect()
                            };
                            let persisted = PersistedKillSwitch {
                                active: true,
                                profile_id: id,
                                interface_name: String::new(),
                                endpoint_addrs: HashMap::new(),
                                allowed_ips: dns_ips.clone(),
                                ipsec_server_ip: Some(server_ip.clone()),
                            };
                            let mode = KillSwitchMode::IPsec {
                                server_ip,
                                allowed_ips: dns_ips,
                            };
                            (String::new(), Some(mode), Some(persisted))
                        } else {
                            (String::new(), None, None)
                        }
                    }
                    _ => {
                        let iface = match backend.status().await {
                            Ok(BackendStatus::Active { interface, .. })
                                if !interface.is_empty() =>
                            {
                                interface
                            }
                            _ => String::new(),
                        };
                        if profile.kill_switch {
                            let mut server_ips =
                                if let ProfileConfig::OpenVpn(cfg) = &profile.config {
                                    openvpn_server_ips(&cfg.config_file).await
                                } else {
                                    Vec::new()
                                };

                            if !profile.push_dns {
                                for dns_ip in current_system_dns_ips().await {
                                    if !server_ips.contains(&dns_ip) {
                                        server_ips.push(dns_ip);
                                    }
                                }
                            }

                            if iface.is_empty() {
                                info!(
                                    "kill-switch: '{}' — no tun device (DCO mode), \
                                 installing in server-IP-only mode",
                                    profile.name
                                );
                            }
                            let persisted = PersistedKillSwitch {
                                active: true,
                                profile_id: id,
                                interface_name: iface.clone(),
                                endpoint_addrs: HashMap::new(),
                                allowed_ips: server_ips.clone(),
                                ipsec_server_ip: None,
                            };
                            let mode = KillSwitchMode::Interface {
                                iface: iface.clone(),
                                allowed_ips: server_ips,
                            };
                            (iface, Some(mode), Some(persisted))
                        } else {
                            (iface, None, None)
                        }
                    }
                }
            } else {
                (String::new(), None, None)
            };

        let (base_dir, had_active_ks) = {
            let s = state_arc.lock().await;
            if *cancel_rx.borrow() || !is_connect_still_valid(&s, id, generation, prof_gen) {
                drop(s);
                let _ = backend.disconnect().await;
                return;
            }
            (s.base_dir.clone(), s.active_kill_switch_mode.is_some())
        };

        let final_state_json = match outcome {
            ConnectAttempt::Connected => {
                let kill_result =
                    if let (Some(ref mode), Some(ref persisted)) = (&kill_mode, &persisted_ks) {
                        apply_and_persist_kill_switch(&base_dir, mode, persisted).await
                    } else {
                        if had_active_ks {
                            disable_and_clear_kill_switch(&base_dir).await;
                        }
                        Ok(())
                    };

                match kill_result {
                    Ok(()) => {
                        let mut s = state_arc.lock().await;
                        if *cancel_rx.borrow()
                            || !is_connect_still_valid(&s, id, generation, prof_gen)
                        {
                            drop(s);
                            let _ = backend.disconnect().await;
                            return;
                        }
                        s.active_kill_switch_mode = kill_mode;
                        s.vpn_state = VpnState::Connected {
                            profile_id: id,
                            since: chrono::Utc::now(),
                            interface: display_iface,
                        };
                        info!("=== [{}] connected ===", profile.name);
                        if let Some(p) = s.profiles.get_mut(&id) {
                            p.last_connected_at = Some(chrono::Utc::now());
                            let clone = p.clone();
                            if let Err(e) = s.save_profile(&clone) {
                                warn!(
                                    "failed to persist last_connected_at for '{}': {e}",
                                    profile.name
                                );
                            }
                        }
                        state_to_json(&s.vpn_state).ok()
                    }
                    Err(kill_error) => {
                        error!(
                            "=== [{}] connected, but kill switch failed: {} ===",
                            profile.name, kill_error
                        );
                        if let Err(disconnect_error) = backend.disconnect().await {
                            warn!(
                                "cleanup after kill-switch failure for '{}': {disconnect_error}",
                                profile.name
                            );
                        }
                        let mut s = state_arc.lock().await;
                        if !is_connect_still_valid(&s, id, generation, prof_gen) {
                            return;
                        }
                        s.vpn_state = VpnState::Error {
                            profile_id: Some(id),
                            code: supermgr_core::vpn::state::ErrorCode::Internal,
                            message: format!(
                                "VPN was disconnected because its kill switch could not be enabled: {kill_error}"
                            ),
                        };
                        s.active_backend = None;
                        state_to_json(&s.vpn_state).ok()
                    }
                }
            }
            ConnectAttempt::Failed(e) => {
                error!("=== [{}] failed: {} ===", profile.name, e);
                if let Err(de) = backend.disconnect().await {
                    warn!("cleanup after failed connect: {de}");
                }
                let mut s = state_arc.lock().await;
                if !is_connect_still_valid(&s, id, generation, prof_gen) {
                    return;
                }
                let message = if s.active_kill_switch_mode.is_some() {
                    format!("{e}. Kill switch remains active. Retry the connection or Disconnect to release it.")
                } else {
                    e.to_string()
                };
                s.vpn_state = VpnState::Error {
                    profile_id: Some(id),
                    code: supermgr_core::vpn::state::ErrorCode::from(&e),
                    message,
                };
                s.active_backend = None;
                state_to_json(&s.vpn_state).ok()
            }
            ConnectAttempt::Cancelled => None,
        };

        {
            let mut s = state_arc.lock().await;
            if s.in_flight_connect
                .as_ref()
                .is_some_and(|(pid, g, _)| *pid == id && *g == prof_gen)
            {
                s.in_flight_connect = None;
            }
        }

        if let (Some(ref emitter), Some(json)) = (&ctx_owned, final_state_json) {
            let _ = DaemonService::state_changed(emitter, json).await;
        }
    });

    {
        let mut s = state.lock().await;
        if s.vpn_generation == generation {
            s.in_flight_connect = Some((id, prof_gen, handle));
        } else {
            drop(s);
            let _ = handle.await;
        }
    }

    Ok(())
}

/// A delayed retry must still belong to the idle session that scheduled it.
pub(crate) fn retry_is_current(expected: Option<u64>, actual: u64, state: &VpnState) -> bool {
    expected.is_none_or(|generation| generation == actual && state.is_idle())
}
