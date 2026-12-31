//! Persistent nftables VPN kill-switch and DNS/endpoint allow-list helpers.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use supermgr_core::vpn::state::VpnState;
use tokio::sync::Mutex;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use crate::daemon::DaemonState;

/// Persistent kill-switch intention written atomically (`0600`) to
/// `<base_dir>/kill-switch.json` (`P2-30`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PersistedKillSwitch {
    /// Whether the kill switch should remain enforced across daemon restarts.
    pub active: bool,
    /// UUID of the profile that owns the active kill switch.
    pub profile_id: Uuid,
    /// Virtual tunnel interface name when applicable (empty for IPsec/DCO).
    pub interface_name: String,
    /// Resolved WireGuard peer endpoints (`host:port` → `SocketAddr`) cached so
    /// reconnects do not deadlock on DNS while the kill switch is active (`P2-35`).
    #[serde(default)]
    pub endpoint_addrs: HashMap<String, std::net::SocketAddr>,
    /// Allowed destination IPs permitted outside the tunnel (`nft` allow-list).
    pub allowed_ips: Vec<String>,
    /// IPsec gateway IP when `KillSwitchMode::IPsec` is in use.
    #[serde(default)]
    pub ipsec_server_ip: Option<String>,
}

/// How the kill switch should allow VPN traffic through.
#[derive(Clone, Debug)]
pub(crate) enum KillSwitchMode {
    /// Traffic goes through a named virtual NIC (WireGuard, OpenVPN tun).
    Interface {
        iface: String,
        allowed_ips: Vec<String>,
    },
    /// Kernel IPsec via xfrm — no separate virtual interface.
    IPsec {
        /// The VPN server's public IP (for IKE allow rule).
        server_ip: String,
        /// Extra IPs that must be reachable directly (e.g. local DNS servers).
        allowed_ips: Vec<String>,
    },
}

pub(crate) fn kill_switch_state_path(base_dir: &std::path::Path) -> PathBuf {
    base_dir.join("kill-switch.json")
}

pub(crate) fn load_persisted_kill_switch(
    base_dir: &std::path::Path,
) -> anyhow::Result<Option<PersistedKillSwitch>> {
    let path = kill_switch_state_path(base_dir);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(anyhow::Error::new(e).context(format!(
                "failed to stat persisted kill-switch {}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() {
        anyhow::bail!(
            "refusing to read persisted kill-switch through symlink {}",
            path.display()
        );
    }
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("failed to read persisted kill-switch {}", path.display()))?;
    let parsed: PersistedKillSwitch = serde_json::from_str(&text)
        .with_context(|| format!("corrupt persisted kill-switch {}", path.display()))?;
    Ok(Some(parsed))
}

pub(crate) fn save_persisted_kill_switch(
    base_dir: &std::path::Path,
    state: &PersistedKillSwitch,
) -> Result<(), String> {
    let path = kill_switch_state_path(base_dir);
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| format!("serialise persisted kill-switch: {e}"))?;
    crate::secure_file::write_private_atomic(&path, &bytes)
        .map_err(|e| format!("persist kill-switch state {}: {e}", path.display()))
}

pub(crate) fn clear_persisted_kill_switch(base_dir: &std::path::Path) {
    let path = kill_switch_state_path(base_dir);
    match std::fs::remove_file(&path) {
        Ok(()) => debug!("cleared persisted kill-switch file {}", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => error!(
            "failed to remove persisted kill-switch file {}: {e}",
            path.display()
        ),
    }
}

/// Parse resolvectl's `Global:` and `Link N (interface):` address lists.
pub(crate) fn parse_resolvectl_dns(stdout: &str) -> Vec<String> {
    let addresses = stdout
        .lines()
        .filter_map(|line| line.split_once(':'))
        .flat_map(|(_, addresses)| addresses.split_whitespace());
    unique_dns_ips(addresses)
}

/// Parse nameserver directives, accepting both spaces and tabs.
pub(crate) fn parse_resolv_conf(content: &str) -> Vec<String> {
    let addresses = content.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        (fields.next() == Some("nameserver"))
            .then(|| fields.next())
            .flatten()
    });
    unique_dns_ips(addresses)
}

fn unique_dns_ips<'a>(addresses: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut ips = Vec::new();
    for address in addresses {
        let bare = address.split(['%', '#']).next().unwrap_or_default();
        if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
            if !ip.is_loopback() && !ip.is_unspecified() {
                let ip = ip.to_string();
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
    }
    ips
}

/// Return system DNS addresses for profiles that retain their current DNS.
pub(crate) async fn current_system_dns_ips() -> Vec<String> {
    if let Ok(out) = crate::subprocess::run_system_cmd(
        &["resolvectl"],
        &["dns", "--no-pager"],
        Duration::from_secs(3),
    )
    .await
    {
        if out.status.success() {
            let ips = parse_resolvectl_dns(&String::from_utf8_lossy(&out.stdout));
            if !ips.is_empty() {
                return ips;
            }
        }
    }

    tokio::fs::read_to_string("/etc/resolv.conf")
        .await
        .map(|content| parse_resolv_conf(&content))
        .unwrap_or_default()
}

/// Parse `remote <host> <port>` directives from an OpenVPN config file and
/// resolve each host to an IP address string for the kill-switch allow-list.
pub(crate) async fn openvpn_server_ips(config_file: &str) -> Vec<String> {
    let content = match tokio::fs::read_to_string(config_file).await {
        Ok(c) => c,
        Err(e) => {
            warn!(
                "kill-switch: could not read OpenVPN config '{}': {e}",
                config_file
            );
            return Vec::new();
        }
    };
    let mut ips = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if !line.starts_with("remote ") {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        let host = parts[1];
        let port = parts.get(2).copied().unwrap_or("1194");
        match tokio::net::lookup_host(format!("{host}:{port}")).await {
            Ok(mut addrs) => {
                if let Some(addr) = addrs.next() {
                    let ip = addr.ip().to_string();
                    if !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
            }
            Err(e) => warn!("kill-switch: could not resolve OpenVPN remote '{host}': {e}"),
        }
    }
    ips
}

/// Build the complete nftables transaction for a kill-switch mode.
pub(crate) fn render_kill_switch(mode: &KillSwitchMode) -> Result<String, String> {
    let mut script = String::from(
        "add table inet supermgr_killswitch\n\
         delete table inet supermgr_killswitch\n\
         table inet supermgr_killswitch {\n\
         \tchain output {\n\
         \t\ttype filter hook output priority -1;\n\
         \t\tpolicy drop;\n\
         \t\toif lo accept;\n",
    );

    use std::fmt::Write as _;

    match &mode {
        KillSwitchMode::Interface { iface, allowed_ips } => {
            if !iface.is_empty()
                && (iface.len() > 15
                    || !iface
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte)))
            {
                return Err(format!("unsafe or invalid VPN interface name '{iface}'"));
            }
            if !iface.is_empty() {
                let _ = writeln!(script, "\t\toif \"{iface}\" accept;");
            }
            for ip in allowed_ips {
                let ip = ip
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| format!("invalid kill-switch allow-list IP '{ip}'"))?;
                let family = if ip.is_ipv6() { "ip6" } else { "ip" };
                let _ = writeln!(script, "\t\t{family} daddr {ip} accept;");
            }
        }
        KillSwitchMode::IPsec {
            server_ip,
            allowed_ips,
        } => {
            let server_ip = server_ip.parse::<std::net::IpAddr>().map_err(|_| {
                format!("VPN server did not resolve to an IP address: '{server_ip}'")
            })?;
            let family = if server_ip.is_ipv6() { "ip6" } else { "ip" };
            let _ = writeln!(script, "\t\t{family} daddr {server_ip} accept;");
            script.push_str("\t\trt ipsec exists accept;\n");
            for ip in allowed_ips {
                let ip = ip
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| format!("invalid kill-switch allow-list IP '{ip}'"))?;
                let family = if ip.is_ipv6() { "ip6" } else { "ip" };
                let _ = writeln!(script, "\t\t{family} daddr {ip} accept;");
            }
        }
    }

    script.push_str("\t}\n}\n");
    Ok(script)
}

static KILLSWITCH_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();

fn killswitch_lock() -> &'static tokio::sync::Mutex<()> {
    KILLSWITCH_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// Install an nftables kill-switch atomically via `nft -f -`.
pub(crate) async fn install_kill_switch(mode: &KillSwitchMode) -> Result<(), String> {
    let script = render_kill_switch(mode)?;

    let output = crate::subprocess::run_system_cmd_stdin(
        &["nft"],
        &["-f", "-"],
        script.as_bytes(),
        Duration::from_secs(5),
    )
    .await
    .map_err(|e| format!("could not run nft transaction: {e}"))?;

    if !output.status.success() {
        return Err(format!(
            "nft rejected the kill-switch rules ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    match mode {
        KillSwitchMode::Interface { iface, allowed_ips } => {
            info!(
                "kill-switch installed (iface={iface}, {} extra server IP(s))",
                allowed_ips.len()
            );
        }
        KillSwitchMode::IPsec {
            server_ip,
            allowed_ips,
        } => {
            info!(
                "kill-switch installed (IPsec, server={server_ip}, {} extra DNS IP(s))",
                allowed_ips.len()
            );
        }
    }
    Ok(())
}

/// Remove the nftables kill-switch table (idempotent — ignores errors).
pub(crate) async fn remove_kill_switch() {
    match crate::subprocess::run_system_cmd(
        &["nft"],
        &["delete", "table", "inet", "supermgr_killswitch"],
        Duration::from_secs(5),
    )
    .await
    {
        Ok(out) if out.status.success() => info!("kill-switch table removed"),
        Ok(_) => debug!("kill-switch table did not exist (no-op)"),
        Err(e) => warn!("remove kill-switch: {e}"),
    }
}

/// Atomically install nftables kill-switch rules and persist `<base_dir>/kill-switch.json` (`P2-30`).
pub(crate) async fn apply_and_persist_kill_switch(
    base_dir: &std::path::Path,
    mode: &KillSwitchMode,
    persisted: &PersistedKillSwitch,
) -> Result<(), String> {
    let _guard = killswitch_lock().lock().await;
    save_persisted_kill_switch(base_dir, persisted)?;
    if let Err(e) = install_kill_switch(mode).await {
        clear_persisted_kill_switch(base_dir);
        return Err(e);
    }
    Ok(())
}

/// Explicitly remove the nftables kill-switch table and delete `<base_dir>/kill-switch.json` (`P2-30`).
pub(crate) async fn disable_and_clear_kill_switch(base_dir: &std::path::Path) {
    let _guard = killswitch_lock().lock().await;
    clear_persisted_kill_switch(base_dir);
    remove_kill_switch().await;
}

/// Tighten an interface-based kill switch to strict endpoint-only drop mode
/// before or after the virtual interface is deleted (`P2-30`).
pub(crate) async fn tighten_kill_switch_for_drop(mode: &KillSwitchMode) -> KillSwitchMode {
    match mode {
        KillSwitchMode::Interface { iface, allowed_ips } if !iface.is_empty() => {
            let strict = KillSwitchMode::Interface {
                iface: String::new(),
                allowed_ips: allowed_ips.clone(),
            };
            let _guard = killswitch_lock().lock().await;
            if let Err(e) = install_kill_switch(&strict).await {
                warn!("kill-switch: failed to tighten rules after interface drop: {e}");
                mode.clone()
            } else {
                strict
            }
        }
        other => other.clone(),
    }
}

/// Re-apply persisted kill-switch rules on daemon startup BEFORE stale interface
/// cleanup, or remove orphan nftables rules when no persisted kill switch is active (`P2-30`).
pub async fn restore_or_cleanup_kill_switch(state: &mut DaemonState) {
    let _guard = killswitch_lock().lock().await;
    match load_persisted_kill_switch(&state.base_dir) {
        Ok(Some(persisted)) => {
            if !persisted.endpoint_addrs.is_empty() {
                state
                    .cached_wg_endpoints
                    .insert(persisted.profile_id, persisted.endpoint_addrs.clone());
            }
            if !persisted.active {
                clear_persisted_kill_switch(&state.base_dir);
                remove_kill_switch().await;
                return;
            }

            let startup_mode = if let Some(ref server_ip) = persisted.ipsec_server_ip {
                KillSwitchMode::IPsec {
                    server_ip: server_ip.clone(),
                    allowed_ips: persisted.allowed_ips.clone(),
                }
            } else {
                KillSwitchMode::Interface {
                    iface: String::new(),
                    allowed_ips: persisted.allowed_ips.clone(),
                }
            };

            match install_kill_switch(&startup_mode).await {
                Ok(()) => {
                    info!(
                        "restored persisted kill-switch for profile {} before interface cleanup",
                        persisted.profile_id
                    );
                    state.active_kill_switch_mode = Some(startup_mode);
                }
                Err(e) => {
                    error!(
                        "failed to restore persisted kill-switch rules ({e}); \
                         installing strict loopback-only fallback"
                    );
                    let strict_fallback = KillSwitchMode::Interface {
                        iface: String::new(),
                        allowed_ips: Vec::new(),
                    };
                    if let Err(fe) = install_kill_switch(&strict_fallback).await {
                        error!("strict fallback kill-switch install also failed: {fe}");
                    }
                    state.active_kill_switch_mode = Some(strict_fallback);
                }
            }

            state.vpn_state = VpnState::Error {
                profile_id: Some(persisted.profile_id),
                code: supermgr_core::vpn::state::ErrorCode::Internal,
                message: "Kill switch remained active across daemon restart — \
                          reconnect VPN to restore traffic, or click Disconnect to lift the block."
                    .into(),
            };
        }
        Ok(None) => {
            remove_kill_switch().await;
        }
        Err(e) => {
            error!(
                "persisted kill-switch state unreadable ({e}); \
                 failing closed with strict loopback-only drop rules"
            );
            let strict_fallback = KillSwitchMode::Interface {
                iface: String::new(),
                allowed_ips: Vec::new(),
            };
            if let Err(fe) = install_kill_switch(&strict_fallback).await {
                error!("strict fallback kill-switch install failed: {fe}");
            }
            state.active_kill_switch_mode = Some(strict_fallback);
            state.vpn_state = VpnState::Error {
                profile_id: None,
                code: supermgr_core::vpn::state::ErrorCode::Internal,
                message: format!(
                    "Corrupt kill-switch state file ({e}) — blocking traffic fail-closed until Disconnect."
                ),
            };
        }
    }
}

/// Handle kill-switch state on daemon `SIGTERM`/`SIGINT` shutdown (`P2-30`).
pub async fn shutdown_kill_switch(state: &Arc<Mutex<DaemonState>>) {
    let base_dir = {
        let s = state.lock().await;
        s.base_dir.clone()
    };
    let _guard = killswitch_lock().lock().await;
    match load_persisted_kill_switch(&base_dir) {
        Ok(Some(persisted)) if persisted.active => {
            info!(
                "preserving active persisted kill-switch for profile {} across daemon shutdown",
                persisted.profile_id
            );
            if persisted.ipsec_server_ip.is_none() {
                let strict = KillSwitchMode::Interface {
                    iface: String::new(),
                    allowed_ips: persisted.allowed_ips,
                };
                if let Err(e) = install_kill_switch(&strict).await {
                    warn!("failed to tighten persisted kill-switch on shutdown: {e}");
                }
            }
        }
        Ok(_) => {
            remove_kill_switch().await;
        }
        Err(e) => {
            error!("preserving nftables kill-switch on shutdown due to unreadable state file: {e}");
        }
    }
}
