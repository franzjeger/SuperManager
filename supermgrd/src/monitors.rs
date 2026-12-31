//! Background monitoring, auto-reconnect, sleep-resume, health-check, and
//! scheduled configuration backup tasks for `supermgrd`.

use std::{sync::Arc, time::Duration};

use tokio::sync::{watch, Mutex};
use tracing::{debug, error, info, warn};
use uuid::Uuid;
use zbus::object_server::SignalEmitter;

use supermgr_core::vpn::state::{state_to_json, stats_to_json, VpnState};

use crate::daemon::{
    connect_profile, connect_profile_if_current, retry_is_current, DaemonService, DaemonState,
};
use crate::kill_switch::tighten_kill_switch_for_drop;
use crate::webhook::send_webhook;

// ---------------------------------------------------------------------------
// Auto-reconnect task
// ---------------------------------------------------------------------------

/// Spawn a background task that watches `NetworkManager` for network-up events
/// and reconnects profiles with `auto_connect = true`.
///
/// Uses the D-Bus system bus to subscribe to `org.freedesktop.NetworkManager`
/// `StateChanged` signals.  When the state reaches >= 60
/// (`NM_STATE_CONNECTED_SITE` or `NM_STATE_CONNECTED_GLOBAL`), and the VPN is
/// currently idle, this task connects the first `auto_connect` profile it finds.
///
/// Non-fatal: if `NetworkManager` is unavailable the task simply exits.
pub fn spawn_autoconnect_task(state: Arc<Mutex<DaemonState>>, conn: zbus::Connection) {
    tokio::spawn(async move {
        if let Err(e) = run_autoconnect_loop(state, conn).await {
            warn!("auto-connect task exited: {e}");
        }
    });
}

async fn run_autoconnect_loop(
    state: Arc<Mutex<DaemonState>>,
    conn: zbus::Connection,
) -> anyhow::Result<()> {
    use futures_util::StreamExt as _;

    // Build a proxy for NetworkManager — bail if NM is not present.
    let nm_proxy = zbus::Proxy::new(
        &conn,
        "org.freedesktop.NetworkManager",
        "/org/freedesktop/NetworkManager",
        "org.freedesktop.NetworkManager",
    )
    .await?;

    let mut state_stream = nm_proxy.receive_signal("StateChanged").await?;
    info!("auto-connect: subscribed to NetworkManager StateChanged");

    // Immediately query current NM state after subscribing so startup
    // auto-connect fires when the machine boots already online (`P2-32`).
    let initial_nm_state: u32 = match nm_proxy.get_property::<u32>("State").await {
        Ok(s) => s,
        Err(_) => nm_proxy.call("state", &()).await.unwrap_or(0),
    };
    let mut prev_nm_state: u32 = initial_nm_state;
    if initial_nm_state >= 60 {
        info!(
            "auto-connect: NetworkManager already online at startup (state {initial_nm_state}), \
             checking auto-connect profiles"
        );
        try_autoconnect(&state, &conn).await;
    }

    while let Some(signal) = state_stream.next().await {
        // NM's StateChanged signal body has D-Bus signature `u` (single uint32).
        let new_nm_state: u32 = match signal.body().deserialize::<u32>() {
            Ok(s) => s,
            Err(_) => continue,
        };

        debug!(
            "auto-connect: NM state {} -> {}",
            prev_nm_state, new_nm_state
        );

        // Only act on transitions that reach >= 60 (NM_STATE_CONNECTED_SITE /
        // NM_STATE_CONNECTED_GLOBAL).
        let was_connected = prev_nm_state >= 60;
        let now_connected = new_nm_state >= 60;
        prev_nm_state = new_nm_state;

        if now_connected && !was_connected {
            info!(
                "auto-connect: network up (NM state {new_nm_state}), \
                 checking auto-connect profiles"
            );
            try_autoconnect(&state, &conn).await;
        }
    }

    Ok(())
}

async fn try_autoconnect(state: &Arc<Mutex<DaemonState>>, conn: &zbus::Connection) {
    use zbus::zvariant::ObjectPath;

    let (profile, vpn_idle) = {
        let s = state.lock().await;
        let is_idle = s.vpn_state.is_idle();
        let preferred_id = s.vpn_state.profile_id();
        let profile = preferred_id
            .and_then(|pid| s.profiles.get(&pid))
            .filter(|p| p.auto_connect)
            .cloned()
            .or_else(|| s.profiles.values().find(|p| p.auto_connect).cloned());
        (profile, is_idle)
    };

    if !vpn_idle {
        debug!("auto-connect: VPN already active, skipping");
        return;
    }

    let Some(profile) = profile else {
        debug!("auto-connect: no auto_connect profile found");
        return;
    };

    info!(
        "auto-connect: triggering connect for profile '{}'",
        profile.name
    );

    let object_path = match ObjectPath::try_from(supermgr_core::dbus::DBUS_OBJECT_PATH) {
        Ok(p) => p,
        Err(e) => {
            error!("auto-connect: bad object path: {e}");
            return;
        }
    };
    let ctx = match SignalEmitter::new(conn, object_path) {
        Ok(c) => c,
        Err(e) => {
            error!("auto-connect: SignalEmitter: {e}");
            return;
        }
    };

    if let Err(e) = connect_profile(profile, Arc::clone(state), ctx).await {
        error!("auto-connect: connect_profile failed: {e}");
    }
}

// ---------------------------------------------------------------------------
// SSH host health-check background task
// ---------------------------------------------------------------------------

/// Health-check polling interval.
const HEALTH_CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// TCP connect timeout per host.
const HEALTH_CHECK_TIMEOUT: Duration = Duration::from_secs(3);

/// Spawn a background task that periodically probes each SSH host's
/// `hostname:port` via TCP connect and emits `host_health_changed` signals
/// when reachability changes.
pub fn spawn_health_check_task(state: Arc<Mutex<DaemonState>>, conn: zbus::Connection) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(HEALTH_CHECK_INTERVAL);
        loop {
            ticker.tick().await;

            let hosts: Vec<(Uuid, String, u16)> = {
                let s = state.lock().await;
                s.hosts
                    .values()
                    .map(|h| (h.id, h.hostname.clone(), h.port))
                    .collect()
            };

            if hosts.is_empty() {
                continue;
            }

            let mut results: Vec<(Uuid, bool)> = Vec::with_capacity(hosts.len());
            let mut join_set = tokio::task::JoinSet::new();
            for (id, hostname, port) in hosts {
                join_set.spawn(async move {
                    let addr = format!("{hostname}:{port}");
                    let reachable = tokio::time::timeout(
                        HEALTH_CHECK_TIMEOUT,
                        tokio::net::TcpStream::connect(&addr),
                    )
                    .await
                    .is_ok_and(|r| r.is_ok());
                    (id, reachable)
                });
            }
            while let Some(Ok((id, reachable))) = join_set.join_next().await {
                results.push((id, reachable));
            }

            // Update state under lock, then emit signals outside lock (`P3-12`).
            let (signals_to_emit, webhooks_to_fire) = {
                let mut state_guard = state.lock().await;
                let wh_url = state_guard.webhook_url.clone();
                let wh_on_host_down = state_guard.webhook_on_host_down;
                let mut signals = Vec::new();
                let mut webhooks = Vec::new();

                for (id, reachable) in &results {
                    let prev_reachable = state_guard.host_health.get(id).copied();
                    let changed = prev_reachable != Some(*reachable);
                    state_guard.host_health.insert(*id, *reachable);
                    if changed {
                        signals.push((id.to_string(), *reachable));
                        if !reachable && wh_on_host_down && !wh_url.is_empty() {
                            let host_label = state_guard.hosts.get(id).map_or_else(
                                || id.to_string(),
                                |h| format!("{} ({}:{})", h.label, h.hostname, h.port),
                            );
                            let msg = format!(
                                "\u{26a0}\u{fe0f} SuperManager: SSH host **{host_label}** is unreachable"
                            );
                            webhooks.push((wh_url.clone(), msg));
                        }
                    }
                }
                (signals, webhooks)
            };

            for (id_str, reachable) in signals_to_emit {
                let object_path =
                    zbus::zvariant::ObjectPath::try_from(supermgr_core::dbus::DBUS_OBJECT_PATH)
                        .expect("static object path is valid");
                if let Ok(ctx) = SignalEmitter::new(&conn, object_path) {
                    let _ = DaemonService::host_health_changed(&ctx, id_str, reachable).await;
                }
            }
            for (url, msg) in webhooks_to_fire {
                tokio::spawn(async move { send_webhook(&url, &msg).await });
            }
        }
    });
}

// ---------------------------------------------------------------------------
// VPN status polling & sleep/resume monitoring
// ---------------------------------------------------------------------------

/// Poll the currently active VPN backend once, emitting stats if active or
/// cleaning up + scheduling reconnect if the tunnel dropped.
async fn poll_active_vpn_once(
    state: &Arc<Mutex<DaemonState>>,
    conn: &zbus::Connection,
    immediate_reconnect: bool,
) {
    let (backend, current_state, generation) = {
        let s = state.lock().await;
        (
            s.active_backend.clone(),
            s.vpn_state.clone(),
            s.vpn_generation,
        )
    };

    let Some(backend) = backend else {
        if immediate_reconnect {
            try_autoconnect(state, conn).await;
        }
        return;
    };

    match backend.status().await {
        Ok(backend_status) => {
            if let supermgr_core::vpn::backend::BackendStatus::Active {
                stats,
                virtual_ip,
                active_routes,
                ..
            } = &backend_status
            {
                let uptime_secs = match &current_state {
                    VpnState::Connected { since, .. } => {
                        (chrono::Utc::now() - *since).num_seconds().max(0).cast_unsigned()
                    }
                    _ => 0,
                };
                let mut extended = stats.clone();
                extended.virtual_ip = virtual_ip.clone();
                extended.active_routes = active_routes.clone();
                extended.uptime_secs = uptime_secs;
                if let Ok(json) = stats_to_json(&extended) {
                    let object_path =
                        zbus::zvariant::ObjectPath::try_from(supermgr_core::dbus::DBUS_OBJECT_PATH)
                            .expect("static object path is valid");
                    if let Ok(ctx) = SignalEmitter::new(conn, object_path) {
                        let _ = DaemonService::stats_updated(&ctx, json).await;
                    }
                }
            }

            if supermgr_core::vpn::backend::reconcile_status(&current_state, &backend_status)
                .is_some()
            {
                let Some(profile_id) = current_state.profile_id() else {
                    return;
                };
                let existing_ks_mode = {
                    let mut s = state.lock().await;
                    if s.vpn_generation != generation || !s.vpn_state.is_connected() {
                        return;
                    }
                    s.vpn_state = VpnState::Disconnecting { profile_id };
                    s.active_kill_switch_mode.clone()
                };

                let tightened_ks_mode = if let Some(ref mode) = existing_ks_mode {
                    Some(tighten_kill_switch_for_drop(mode).await)
                } else {
                    None
                };

                info!("VPN dropped unexpectedly — running backend cleanup");
                if let Err(e) = backend.disconnect().await {
                    warn!("cleanup after unexpected VPN drop: {e}");
                }

                let (webhook_job, auto_reconnect_id, state_json) = {
                    let mut s = state.lock().await;
                    if s.vpn_generation != generation {
                        return;
                    }
                    if let Some(tightened) = tightened_ks_mode {
                        s.active_kill_switch_mode = Some(tightened);
                    }
                    let kill_switch_active = s.active_kill_switch_mode.is_some();
                    if kill_switch_active {
                        warn!(
                            "VPN dropped unexpectedly — kill switch is active, \
                             all traffic is blocked until reconnect or disconnect"
                        );
                    }

                    let webhook_job = if s.webhook_on_vpn_disconnect && !s.webhook_url.is_empty() {
                        let profile_name = s
                            .profiles
                            .get(&profile_id)
                            .map_or_else(|| profile_id.to_string(), |p| p.name.clone());
                        let msg = format!(
                            "\u{26a0}\u{fe0f} SuperManager: VPN profile **{profile_name}** disconnected unexpectedly"
                        );
                        Some((s.webhook_url.clone(), msg))
                    } else {
                        None
                    };

                    s.vpn_state = if kill_switch_active {
                        VpnState::Error {
                            profile_id: Some(profile_id),
                            code: supermgr_core::vpn::state::ErrorCode::Internal,
                            message: "VPN dropped — kill switch is blocking all traffic. \
                                      Reconnect to restore VPN, or Disconnect to lift the block."
                                .into(),
                        }
                    } else {
                        VpnState::Disconnected
                    };
                    s.active_backend = None;

                    let reconnect_id = if immediate_reconnect
                        || s.profiles.get(&profile_id).is_some_and(|p| p.auto_connect)
                    {
                        Some(profile_id)
                    } else {
                        None
                    };
                    let json = state_to_json(&s.vpn_state).ok();
                    (webhook_job, reconnect_id, json)
                };

                if let Some((url, msg)) = webhook_job {
                    tokio::spawn(async move { send_webhook(&url, &msg).await });
                }

                if let Some(json) = state_json {
                    let object_path =
                        zbus::zvariant::ObjectPath::try_from(supermgr_core::dbus::DBUS_OBJECT_PATH)
                            .expect("static path");
                    if let Ok(ctx) = SignalEmitter::new(conn, object_path) {
                        let _ = DaemonService::state_changed(&ctx, json).await;
                    }
                }

                if let Some(id) = auto_reconnect_id {
                    let retry_delay = if immediate_reconnect {
                        Duration::from_secs(1)
                    } else {
                        Duration::from_secs(5)
                    };
                    info!("auto-reconnect: will retry in {} s", retry_delay.as_secs());
                    let state_c = Arc::clone(state);
                    let conn_c = conn.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(retry_delay).await;
                        let profile = {
                            let s = state_c.lock().await;
                            if !retry_is_current(Some(generation), s.vpn_generation, &s.vpn_state) {
                                return;
                            }
                            s.profiles
                                .get(&id)
                                .filter(|p| immediate_reconnect || p.auto_connect)
                                .cloned()
                        };
                        let Some(profile) = profile else { return };
                        let object_path = zbus::zvariant::ObjectPath::try_from(
                            supermgr_core::dbus::DBUS_OBJECT_PATH,
                        )
                        .expect("static path");
                        if let Ok(ctx) = SignalEmitter::new(&conn_c, object_path) {
                            if let Err(e) = connect_profile_if_current(
                                profile,
                                Arc::clone(&state_c),
                                ctx,
                                Some(generation),
                            )
                            .await
                            {
                                warn!("auto-reconnect did not start: {e}");
                            }
                        }
                    });
                }
            }
        }
        Err(e) => {
            warn!("status poll error: {}", e);
        }
    }
}

/// Spawns a task that polls the active backend every `interval` and:
/// - Emits `StatsUpdated` signals if the tunnel is active.
/// - Triggers a state transition if the tunnel has disappeared unexpectedly.
pub fn spawn_monitor_task(
    state: Arc<Mutex<DaemonState>>,
    conn: zbus::Connection,
    mut shutdown_rx: watch::Receiver<bool>,
    interval: Duration,
) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        loop {
            tokio::select! {
                _ = ticker.tick() => {}
                Ok(()) = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        info!("monitor task shutting down");
                        break;
                    }
                }
            }

            poll_active_vpn_once(&state, &conn, false).await;
        }
    });
}

/// Subscribe to `org.freedesktop.login1.Manager` `PrepareForSleep(bool)` on the
/// system bus so tunnels broken across suspend/resume are checked and recovered
/// immediately when the system wakes (`P2-39`).
pub fn spawn_sleep_monitor_task(
    state: Arc<Mutex<DaemonState>>,
    conn: zbus::Connection,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        if let Err(e) = run_sleep_monitor_loop(state, conn, &mut shutdown_rx).await {
            warn!("sleep-monitor task exited: {e}");
        }
    });
}

async fn run_sleep_monitor_loop(
    state: Arc<Mutex<DaemonState>>,
    conn: zbus::Connection,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> anyhow::Result<()> {
    use futures_util::StreamExt as _;

    let login1_proxy = zbus::Proxy::new(
        &conn,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .await?;

    let mut sleep_stream = login1_proxy.receive_signal("PrepareForSleep").await?;
    info!("sleep-monitor: subscribed to org.freedesktop.login1.Manager PrepareForSleep");

    loop {
        let signal = tokio::select! {
            maybe_sig = sleep_stream.next() => match maybe_sig {
                Some(sig) => sig,
                None => break,
            },
            Ok(()) = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    info!("sleep-monitor task shutting down");
                    break;
                }
                continue;
            }
        };

        let sleeping: bool = match signal.body().deserialize::<bool>() {
            Ok(active) => active,
            Err(e) => {
                warn!("sleep-monitor: could not decode PrepareForSleep payload: {e}");
                continue;
            }
        };

        if sleeping {
            debug!("sleep-monitor: system entering sleep (PrepareForSleep=true)");
        } else {
            info!(
                "sleep-monitor: system resumed from sleep (PrepareForSleep=false) — \
                 running immediate VPN health check / reconnect pass"
            );
            poll_active_vpn_once(&state, &conn, true).await;
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Scheduled config backup task
// ---------------------------------------------------------------------------

/// Default backup interval: 24 hours.
const BACKUP_INTERVAL: Duration = Duration::from_hours(24);

/// Per-host retention cap. The scheduler's housekeeping pass after each
/// daily backup unlinks anything beyond this most-recent count for a given
/// host. Sized to comfortably cover a month of dailies with breathing room.
const BACKUP_KEEP_LAST: usize = 30;

/// Compress backup files older than this many days in place.  The choice
/// of 7 days balances "still close to live config so likely the diff
/// you're looking at" (uncompressed, fast `diff`) against "old enough that
/// disk pressure from a chatty fleet starts to matter."
const BACKUP_COMPRESS_AFTER_DAYS: i64 = 7;

#[derive(Clone, Copy)]
enum ScheduledBackupVendor {
    FortiGate,
    OpnSense,
}

/// Spawn a background task that periodically backs up all hosts with API
/// credentials configured.
///
/// Currently covers FortiGate (REST API + bearer token) and `OPNsense`
/// (REST API + key/secret). Runs every `BACKUP_INTERVAL` (24 h by default).
/// Failures for individual hosts are logged but do not stop the loop.
pub fn spawn_backup_scheduler(state: Arc<Mutex<DaemonState>>, conn: zbus::Connection) {
    tokio::spawn(async move {
        // Wait a bit after daemon start before the first backup run.
        tokio::time::sleep(Duration::from_secs(120)).await;
        let mut ticker = tokio::time::interval(BACKUP_INTERVAL);
        loop {
            ticker.tick().await;

            // Collect every host with API credentials, grouped by vendor so
            // we can dispatch to the right D-Bus method below. Each entry
            // is `(uuid, label, vendor_kind)`.
            let targets: Vec<(Uuid, String, ScheduledBackupVendor)> = {
                let s = state.lock().await;
                s.hosts
                    .values()
                    .filter_map(|h| {
                        h.api_token_ref.as_ref()?;
                        let v = match h.device_type {
                            supermgr_core::ssh::DeviceType::Fortigate => {
                                ScheduledBackupVendor::FortiGate
                            }
                            supermgr_core::ssh::DeviceType::OpnSense => {
                                ScheduledBackupVendor::OpnSense
                            }
                            _ => return None,
                        };
                        Some((h.id, h.label.clone(), v))
                    })
                    .collect()
            };

            if targets.is_empty() {
                debug!("backup scheduler: no hosts with API credentials, skipping");
                continue;
            }

            info!(
                "backup scheduler: starting scheduled backup for {} host(s)",
                targets.len()
            );

            for (id, label, vendor) in &targets {
                let host_id = id.to_string();
                // Reuse the same D-Bus proxy across vendors — it dispatches
                // to the right method by name.
                let result: anyhow::Result<String> = async {
                    let proxy = supermgr_core::dbus::DaemonProxy::new(&conn)
                        .await
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    let filename = match vendor {
                        ScheduledBackupVendor::FortiGate => proxy
                            .fortigate_backup_config(&host_id)
                            .await
                            .map_err(|e| anyhow::anyhow!("{e}"))?,
                        ScheduledBackupVendor::OpnSense => proxy
                            .opnsense_backup_config(&host_id)
                            .await
                            .map_err(|e| anyhow::anyhow!("{e}"))?,
                    };
                    Ok(filename)
                }
                .await;

                let kind = match vendor {
                    ScheduledBackupVendor::FortiGate => "FortiGate",
                    ScheduledBackupVendor::OpnSense => "OPNsense",
                };
                match result {
                    Ok(filename) => {
                        info!("backup scheduler: backed up [{kind}] '{label}' -> {filename}");
                    }
                    Err(e) => {
                        warn!("backup scheduler: failed to back up [{kind}] '{label}': {e}");
                    }
                }
            }

            // After this run's backups are written, do housekeeping:
            // compress files older than 7 days, prune to the last 30 per
            // host, and check for content drift between the newest two.
            // The whole pass is filesystem-driven, so it covers every
            // vendor uniformly and tolerates partial failures.
            let backup_dir = std::path::Path::new("/etc/supermgrd/backups");
            let report = crate::backup_retention::housekeep(
                backup_dir,
                BACKUP_KEEP_LAST,
                chrono::Duration::days(BACKUP_COMPRESS_AFTER_DAYS),
                chrono::Utc::now(),
            );
            if !report.compressed.is_empty() || !report.pruned.is_empty() {
                info!(
                    "backup housekeeping: compressed={} pruned={}",
                    report.compressed.len(),
                    report.pruned.len()
                );
            }

            // Fire a webhook for each host whose newest backup differs from
            // its predecessor. This is the change-detection signal the user
            // gets for free without standing up an external diff pipeline.
            if !report.diffed_hosts.is_empty() {
                let webhook_url = {
                    let s = state.lock().await;
                    s.webhook_url.clone()
                };
                if webhook_url.is_empty() {
                    debug!(
                        "backup diff webhook: {} host(s) drifted but no webhook URL configured",
                        report.diffed_hosts.len()
                    );
                } else {
                    for host in &report.diffed_hosts {
                        let msg = format!(
                            "SuperManager: backup diff detected for `{host}` — \
                             today's config differs from yesterday's. Compare \
                             the two newest files in /etc/supermgrd/backups/."
                        );
                        let url = webhook_url.clone();
                        tokio::spawn(async move { send_webhook(&url, &msg).await });
                    }
                }
            }
        }
    });
}
