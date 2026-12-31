//! The D-Bus service object that the daemon exposes on the session/system bus.
//!
//! [`DaemonService`] is registered at [`supermgr_core::dbus::DBUS_OBJECT_PATH`] and
//! implements the `org.supermgr.Daemon1` interface via `#[zbus::interface]`.
//!
//! # Threading model
//!
//! The `zbus` connection runs on the tokio runtime.  Method handlers are `async`
//! and acquire an `Arc<Mutex<DaemonState>>` to serialise access to the mutable
//! profile store and backend handle.  Long-running operations (connect/disconnect)
//! are spawned as separate tasks so the D-Bus method returns immediately.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use anyhow::Context as _;
use supermgr_core::backup::PortableBackup;
use tokio::sync::{watch, Mutex};
use tracing::{debug, error, info, warn};
use uuid::Uuid;
// zbus 5 renamed `SignalContext` to `SignalEmitter` and moved it under
// `object_server`. `SignalEmitter::new(&conn, path) -> Result<Self>` has the
// same shape as the old constructor, so this is a rename and not a rework.
use zbus::object_server::SignalEmitter;
use zbus::{fdo, interface};

use supermgr_core::{
    customer::Customer,
    dbus::core_error_to_fdo,
    vpn::backend::{BackendStatus, VpnBackend},
    vpn::profile::{
        import_wireguard_conf, FortiGateConfig, OpenVpnConfig, Profile, ProfileConfig,
        ProfileSummary, SecretRef,
    },
    vpn::state::{state_to_json, stats_to_json, VpnState},
};

use supermgr_core::host::{AuthMethod, Host, HostSummary};
use supermgr_core::secret_lifecycle::{LiveSecrets, SecretOwner};
use supermgr_core::ssh::authorized_keys::{
    push_public_key, revoke_public_key, PushResult, RevokeOutcome,
};
use supermgr_core::ssh::key::{SshKey, SshKeySummary, SshKeyType};
use supermgr_core::ssh::known_hosts::KnownHostsStore;

use crate::secrets;

// `backend_for_profile` lives in supermgrd's own vpn module.
use crate::vpn::backend_for_profile_with_endpoints;

/// Persisted webhook notification configuration (`<base_dir>/webhook.json`, `0600`, `P2-38`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PersistedWebhookConfig {
    /// Target webhook URL (`https://...` or loopback `http://...`, or empty when disabled).
    pub url: String,
    /// Emit a notification when an SSH host transitions to unreachable.
    pub on_host_down: bool,
    /// Emit a notification when an active VPN tunnel drops unexpectedly.
    pub on_vpn_disconnect: bool,
}

impl Default for PersistedWebhookConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            on_host_down: true,
            on_vpn_disconnect: false,
        }
    }
}

/// Validate a webhook URL (`P2-38`).
///
/// Empty strings disable webhook delivery. Non-empty URLs must use `https://`,
/// except `http://` is permitted strictly for loopback targets (`localhost`,
/// `127.0.0.0/8`, `::1`).
fn validate_webhook_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|e| format!("invalid webhook URL: {e}"))?;
    let host_str = parsed
        .host_str()
        .ok_or_else(|| "webhook URL is missing a host".to_owned())?;
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            let bare_host = host_str.trim_matches(['[', ']']);
            let is_loopback = bare_host.eq_ignore_ascii_case("localhost")
                || bare_host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
            if is_loopback {
                Ok(())
            } else {
                Err(
                    "webhook URL must use https:// (plain http:// is allowed only for loopback targets)"
                        .to_owned(),
                )
            }
        }
        other => Err(format!(
            "unsupported webhook URL scheme '{other}://' — expected https://"
        )),
    }
}

/// Load persisted webhook configuration from `<base_dir>/webhook.json` (`P2-38`).
///
/// Returns `Ok(PersistedWebhookConfig::default())` when no file exists yet.
/// Fails loudly (without deleting or overwriting the file) if the file is a
/// symlink, unreadable, corrupt JSON, or contains an invalid URL.
fn load_persisted_webhook(path: &std::path::Path) -> anyhow::Result<PersistedWebhookConfig> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PersistedWebhookConfig::default());
        }
        Err(e) => {
            return Err(anyhow::Error::new(e).context(format!(
                "failed to stat webhook configuration {}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() {
        anyhow::bail!(
            "refusing to load webhook configuration through symlink {}",
            path.display()
        );
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read webhook configuration {}", path.display()))?;
    let mut cfg: PersistedWebhookConfig = serde_json::from_str(&raw).map_err(|e| {
        error!(
            "corrupt webhook configuration in {} (leaving file untouched for operator inspection): {e}",
            path.display()
        );
        anyhow::anyhow!("corrupt webhook configuration in {}: {e}", path.display())
    })?;
    cfg.url = cfg.url.trim().to_owned();
    validate_webhook_url(&cfg.url).map_err(|e| {
        error!(
            "invalid webhook URL in {} (leaving file untouched): {e}",
            path.display()
        );
        anyhow::anyhow!("invalid webhook URL in {}: {e}", path.display())
    })?;
    Ok(cfg)
}

/// Atomically persist webhook configuration (`0600`) via [`crate::secure_file::write_private_atomic`].
fn save_persisted_webhook(
    path: &std::path::Path,
    cfg: &PersistedWebhookConfig,
) -> anyhow::Result<()> {
    let json = serde_json::to_vec_pretty(cfg).context("serialise webhook configuration")?;
    crate::secure_file::write_private_atomic(path, &json)
        .with_context(|| format!("write webhook configuration {}", path.display()))
}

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

fn kill_switch_state_path(base_dir: &std::path::Path) -> PathBuf {
    base_dir.join("kill-switch.json")
}

fn load_persisted_kill_switch(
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

fn save_persisted_kill_switch(
    base_dir: &std::path::Path,
    state: &PersistedKillSwitch,
) -> Result<(), String> {
    let path = kill_switch_state_path(base_dir);
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| format!("serialise persisted kill-switch: {e}"))?;
    crate::secure_file::write_private_atomic(&path, &bytes)
        .map_err(|e| format!("persist kill-switch state {}: {e}", path.display()))
}

fn clear_persisted_kill_switch(base_dir: &std::path::Path) {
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

async fn audit_dbus(
    conn: &zbus::Connection,
    hdr: &zbus::message::Header<'_>,
    action: &str,
    target: &str,
    outcome: &str,
) {
    let caller = crate::audit::AuditCaller::from_dbus(conn, hdr).await;
    crate::audit::log_event_with_caller(&caller, action, target, outcome);
}

// ---------------------------------------------------------------------------
// Port forward tracking
// ---------------------------------------------------------------------------

/// Metadata and handle for an active port forward.
pub struct PortForwardEntry {
    /// UUID of the SSH host this forward belongs to.
    pub host_id: String,
    /// Local TCP port being listened on.
    pub local_port: u16,
    /// Remote host being forwarded to.
    pub remote_host: String,
    /// Remote port being forwarded to.
    pub remote_port: u16,
    /// Handle to the background task running the listener loop.
    /// Aborting this handle tears down the forward.
    pub task: tokio::task::JoinHandle<()>,
}

// ---------------------------------------------------------------------------
// Daemon-internal state (not exposed over D-Bus directly)
// ---------------------------------------------------------------------------

/// All mutable state owned by the daemon.
pub struct DaemonState {
    /// All known VPN profiles, keyed by UUID.
    pub profiles: std::collections::HashMap<Uuid, Profile>,

    /// Current VPN state.
    pub vpn_state: VpnState,

    /// Active VPN backend, if any.
    pub active_backend: Option<Arc<dyn VpnBackend>>,

    /// Changes on every explicit connect/disconnect; invalidates stale retries.
    vpn_generation: u64,

    /// Per-profile connect/disconnect generation counter (`P2-29`).
    profile_connect_gen: HashMap<Uuid, u64>,

    /// Per-profile cancellation channels signalled by `disconnect` (`P2-29`).
    connect_cancel: HashMap<Uuid, watch::Sender<bool>>,

    /// Handle to any currently running background connect task (`P2-29`).
    in_flight_connect: Option<(Uuid, u64, tokio::task::JoinHandle<()>)>,

    /// Cached resolved WireGuard peer endpoints per profile (`P2-35`).
    cached_wg_endpoints: HashMap<Uuid, HashMap<String, std::net::SocketAddr>>,

    /// Root daemon configuration/state directory (parent of `profile_dir`).
    pub base_dir: PathBuf,

    /// Directory where VPN profile TOML files are persisted.
    pub profile_dir: PathBuf,

    /// Stable customer/site catalog, keyed by customer slug.
    pub customers: std::collections::HashMap<String, Customer>,

    /// Directory containing one customer TOML file per stable slug.
    pub customer_dir: PathBuf,

    /// The kill-switch mode that nftables successfully installed for the
    /// current VPN. The monitor uses this actual state, rather than the profile
    /// preference alone, before claiming traffic is being blocked.
    pub active_kill_switch_mode: Option<KillSwitchMode>,

    /// SSH keys, keyed by UUID.
    pub ssh_keys: std::collections::HashMap<Uuid, SshKey>,

    /// SSH hosts, keyed by UUID.
    pub hosts: std::collections::HashMap<Uuid, Host>,

    /// SSH host health (reachability) map: host UUID → reachable.
    pub host_health: std::collections::HashMap<Uuid, bool>,

    /// Verified SSH host-key fingerprints, keyed by `host:port`.
    ///
    /// Consulted on every outbound SSH connection — see
    /// [`crate::ssh::connection::SshSession`]. Shared behind an `Arc` because
    /// the russh handler outlives the state lock.
    pub known_hosts: Arc<KnownHostsStore>,

    /// Directory where SSH key TOML files are stored.
    pub ssh_key_dir: PathBuf,

    /// Directory where managed-host JSON files are stored.
    ///
    /// On disk this is still `<base>/ssh/hosts/` for backward compatibility
    /// with deployments created before the `SshHost` → `Host` type rename;
    /// changing the path would orphan every existing user's saved hosts.
    pub host_dir: PathBuf,

    // ---- Active port forwards ----
    /// Active SSH port forwards, keyed by forward ID.
    /// The `JoinHandle` runs the local TCP listener + forwarding loop;
    /// dropping or aborting it tears down the forward.
    pub port_forwards: std::collections::HashMap<String, PortForwardEntry>,

    // ---- Webhook notification settings (set via D-Bus) ----
    /// Webhook URL for outgoing notifications (Slack/Teams/Discord).
    /// Empty string means disabled.
    pub webhook_url: String,
    /// Fire a webhook when an SSH host goes down.
    pub webhook_on_host_down: bool,
    /// Fire a webhook when a VPN tunnel disconnects unexpectedly.
    pub webhook_on_vpn_disconnect: bool,
}

impl DaemonState {
    /// Create daemon state with an empty profile table.
    ///
    /// # Errors
    ///
    /// Fails if the SSH known-hosts store exists but cannot be read or
    /// parsed. That is deliberately fatal: starting with an empty store
    /// would silently re-trust every host in the fleet on its next
    /// connection, which is exactly the failure mode host-key verification
    /// exists to prevent. An operator seeing this needs to look at the file
    /// named in the error, not have the daemon paper over it.
    pub fn new(profile_dir: PathBuf) -> anyhow::Result<Self> {
        let base = profile_dir.parent().unwrap_or(&profile_dir).to_owned();
        let ssh_dir = base.join("ssh");
        let known_hosts = KnownHostsStore::open(&ssh_dir).with_context(|| {
            format!(
                "failed to open SSH known-hosts store in {}",
                ssh_dir.display()
            )
        })?;
        let webhook_cfg = load_persisted_webhook(&base.join("webhook.json"))?;
        Ok(Self {
            profiles: std::collections::HashMap::new(),
            vpn_state: VpnState::Disconnected,
            active_backend: None,
            vpn_generation: 0,
            profile_connect_gen: HashMap::new(),
            connect_cancel: HashMap::new(),
            in_flight_connect: None,
            cached_wg_endpoints: HashMap::new(),
            base_dir: base.clone(),
            profile_dir,
            customers: std::collections::HashMap::new(),
            customer_dir: base.join("customers"),
            active_kill_switch_mode: None,
            ssh_keys: std::collections::HashMap::new(),
            hosts: std::collections::HashMap::new(),
            host_health: std::collections::HashMap::new(),
            known_hosts: Arc::new(known_hosts),
            ssh_key_dir: ssh_dir.join("keys"),
            host_dir: ssh_dir.join("hosts"),
            port_forwards: std::collections::HashMap::new(),
            webhook_url: webhook_cfg.url,
            webhook_on_host_down: webhook_cfg.on_host_down,
            webhook_on_vpn_disconnect: webhook_cfg.on_vpn_disconnect,
        })
    }

    /// Path to `<base_dir>/webhook.json` (`P2-38`).
    #[must_use]
    pub fn webhook_config_path(&self) -> PathBuf {
        self.base_dir.join("webhook.json")
    }

    /// Load all `.toml` profile files from `profile_dir`.
    pub fn load_profiles(&mut self) -> anyhow::Result<()> {
        if !self.profile_dir.exists() {
            std::fs::create_dir_all(&self.profile_dir)?;
            return Ok(());
        }
        for entry in std::fs::read_dir(&self.profile_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("toml") {
                continue;
            }
            let text = std::fs::read_to_string(&path)?;
            match toml::from_str::<Profile>(&text) {
                Ok(profile) => {
                    info!("loaded profile '{}' from {:?}", profile.name, path);
                    self.profiles.insert(profile.id, profile);
                }
                Err(e) => {
                    warn!("skipping malformed profile {:?}: {}", path, e);
                }
            }
        }
        Ok(())
    }

    /// Persist a single profile to disk atomically (`0600`) as `{profile_dir}/{id}.toml`.
    pub fn save_profile(&self, profile: &Profile) -> anyhow::Result<()> {
        let path = self.profile_dir.join(format!("{}.toml", profile.id));
        let text = toml::to_string_pretty(profile)?;
        crate::secure_file::write_private_atomic(&path, text.as_bytes())?;
        Ok(())
    }

    /// Delete a profile's on-disk file.
    pub fn delete_profile_file(&self, id: Uuid) -> anyhow::Result<()> {
        let path = self.profile_dir.join(format!("{id}.toml"));
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        Ok(())
    }

    /// Load the customer/site catalog from disk.
    pub fn load_customers(&mut self) -> anyhow::Result<()> {
        if !self.customer_dir.exists() {
            std::fs::create_dir_all(&self.customer_dir)?;
            return Ok(());
        }
        let mut paths = std::fs::read_dir(&self.customer_dir)?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .collect::<Vec<_>>();
        paths.sort();
        for path in paths {
            if path.extension().and_then(|s| s.to_str()) != Some("toml") {
                continue;
            }
            let text = std::fs::read_to_string(&path)?;
            match toml::from_str::<Customer>(&text) {
                Ok(customer) => match customer.validate() {
                    Ok(()) if path.file_stem().and_then(|s| s.to_str()) == Some(&customer.slug) => {
                        if self.customers.contains_key(&customer.slug) {
                            warn!(
                                "skipping duplicate customer slug '{}' from {:?}",
                                customer.slug, path
                            );
                            continue;
                        }
                        info!(
                            "loaded customer '{}' from {:?}",
                            customer.display_name, path
                        );
                        self.customers.insert(customer.slug.clone(), customer);
                    }
                    Ok(()) => warn!(
                        "skipping customer {:?}: filename must match stable slug '{}'",
                        path, customer.slug
                    ),
                    Err(e) => warn!("skipping invalid customer {:?}: {e}", path),
                },
                Err(e) => warn!("skipping malformed customer {:?}: {e}", path),
            }
        }
        Ok(())
    }

    /// Persist one customer record atomically (`0600`) by stable slug.
    pub fn save_customer(&self, customer: &Customer) -> anyhow::Result<()> {
        customer.validate().map_err(anyhow::Error::msg)?;
        let path = self.customer_dir.join(format!("{}.toml", customer.slug));
        let text = toml::to_string_pretty(customer)?;
        crate::secure_file::write_private_atomic(&path, text.as_bytes())?;
        Ok(())
    }

    /// Delete a customer catalog file after relationship checks have passed.
    pub fn delete_customer_file(&self, slug: &str) -> anyhow::Result<()> {
        supermgr_core::customer::validate_id(slug).map_err(anyhow::Error::msg)?;
        let path = self.customer_dir.join(format!("{slug}.toml"));
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // SSH persistence
    // -----------------------------------------------------------------------

    /// Load all `.toml` SSH key files from `ssh_key_dir`.
    pub fn load_ssh_keys(&mut self) -> anyhow::Result<()> {
        if !self.ssh_key_dir.exists() {
            std::fs::create_dir_all(&self.ssh_key_dir)?;
            return Ok(());
        }
        for entry in std::fs::read_dir(&self.ssh_key_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("toml") {
                continue;
            }
            let text = std::fs::read_to_string(&path)?;
            match toml::from_str::<SshKey>(&text) {
                Ok(key) => {
                    info!("loaded SSH key '{}' from {:?}", key.name, path);
                    self.ssh_keys.insert(key.id, key);
                }
                Err(e) => {
                    warn!("skipping malformed SSH key {:?}: {}", path, e);
                }
            }
        }
        Ok(())
    }

    /// Load all `.toml` SSH host files from `host_dir`.
    pub fn load_hosts(&mut self) -> anyhow::Result<()> {
        if !self.host_dir.exists() {
            std::fs::create_dir_all(&self.host_dir)?;
            return Ok(());
        }
        for entry in std::fs::read_dir(&self.host_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("toml") {
                continue;
            }
            let text = std::fs::read_to_string(&path)?;
            match toml::from_str::<Host>(&text) {
                Ok(host) => {
                    info!("loaded SSH host '{}' from {:?}", host.label, path);
                    self.hosts.insert(host.id, host);
                }
                Err(e) => {
                    warn!("skipping malformed SSH host {:?}: {}", path, e);
                }
            }
        }
        Ok(())
    }

    /// Persist a single SSH key to disk atomically (`0600`) as `{ssh_key_dir}/{id}.toml`.
    pub fn save_ssh_key(&self, key: &SshKey) -> anyhow::Result<()> {
        let path = self.ssh_key_dir.join(format!("{}.toml", key.id));
        let text = toml::to_string_pretty(key)?;
        crate::secure_file::write_private_atomic(&path, text.as_bytes())?;
        Ok(())
    }

    /// Persist a single SSH host to disk atomically (`0600`) as `{host_dir}/{id}.toml`.
    pub fn save_host(&self, host: &Host) -> anyhow::Result<()> {
        let path = self.host_dir.join(format!("{}.toml", host.id));
        let text = toml::to_string_pretty(host)?;
        crate::secure_file::write_private_atomic(&path, text.as_bytes())?;
        Ok(())
    }

    /// Delete an SSH key's on-disk file.
    pub fn delete_ssh_key_file(&self, id: Uuid) -> anyhow::Result<()> {
        let path = self.ssh_key_dir.join(format!("{id}.toml"));
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        Ok(())
    }

    /// Delete an SSH host's on-disk file.
    pub fn delete_host_file(&self, id: Uuid) -> anyhow::Result<()> {
        let path = self.host_dir.join(format!("{id}.toml"));
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Short-lived credential files handed to the caller's SSH client
// ---------------------------------------------------------------------------
//
// `ssh_connect_command` returns a shell command for the user to run, and the
// user's `ssh`/`sshpass` runs as them while the daemon runs as root. Getting
// a password or a private key across that boundary needs a file the caller
// can read and nobody else can.
//
// The old arrangement got the first half right and the second half wrong: it
// wrote to `/tmp/supermgrd/<host-uuid>` at mode 0644 — readable by every
// account on the machine — and left it there for a minute. It also emitted a
// shell wrapper that copied the key to `/tmp/.supermgr_key_<host-uuid>` and
// chmod'd it afterwards, in a directory any user can write to.

/// Directory for the credential files `ssh_connect_command` writes.
///
/// `/run/supermgrd` when running as root. `/run` is root-owned and not
/// world-writable, so no other account can pre-create the directory and have
/// root write credentials into a location it controls — which `/tmp` allowed,
/// since `create_dir_all` succeeds happily on a directory someone else already
/// owns and every path under it is then theirs to redirect.
///
/// Mode 0711: the caller opens a path it was told and never needs to list the
/// directory. With unguessable file names that keeps the set of live
/// credential files private even from someone who knows the directory exists.
///
/// Not root — a development run — has no privilege boundary to defend, since
/// the daemon and the client are the same account. `XDG_RUNTIME_DIR` is the
/// right home there anyway: it is `/run/user/<uid>`, mode 0700 and owned by
/// that user.
fn ssh_credential_dir() -> std::io::Result<PathBuf> {
    let dir = credential_dir_path()?;
    ensure_credential_dir(&dir)?;
    Ok(dir)
}

/// Where the credential directory lives, without touching the filesystem.
///
/// The one rule every branch has to satisfy: **the parent must be a directory
/// no other account can create entries in.** That is what rules out `/tmp`,
/// where these used to live — an attacker who wins the race to create
/// `/tmp/supermgrd` owns every path beneath it, and `create_dir_all` reports
/// success either way.
///
/// Erroring beats guessing. A daemon with nowhere safe to stage a credential
/// falls back to a plain `ssh` command, which fails to authenticate — noisy,
/// but it does not put a private key somewhere it can be read.
fn credential_dir_path() -> std::io::Result<PathBuf> {
    if nix::unistd::getuid().is_root() {
        // `/run` is root-owned and mode 0755 on every distro we target.
        //
        // A sibling of the daemon's runtime directory rather than a child of
        // it, because the two need different modes. This one has to be
        // traversable by the calling user; `/run/supermgrd` must not be,
        // since it holds VPN material — `azure-<profile-uuid>/tls-auth.key`
        // among it — that is only kept private by that directory's 0750, and
        // profile UUIDs are listable over the bus.
        return Ok(PathBuf::from("/run/supermgrd-ssh"));
    }
    // Development runs. No privilege boundary here — the daemon and the ssh
    // client are the same account — but the directory still must not be
    // somewhere a third account can reach.
    if let Ok(runtime) = std::env::var("XDG_RUNTIME_DIR") {
        // /run/user/<uid>, mode 0700 and owned by that user.
        return Ok(PathBuf::from(runtime).join("supermgrd"));
    }
    if let Ok(home) = std::env::var("HOME") {
        return Ok(PathBuf::from(home).join(".local/state/supermgrd"));
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "no XDG_RUNTIME_DIR or HOME to stage SSH credentials in, and /tmp is not safe for them",
    ))
}

/// Create `dir` as mode 0711 owned by us, or verify that it already is.
///
/// Mode 0711 because the caller opens a path it was told and never needs to
/// list the directory; with unguessable file names that keeps the set of live
/// credential files private even from someone who knows the directory exists.
///
/// A directory that exists but is a symlink, or is owned by someone else, is
/// refused rather than used. Writing a private key into a directory another
/// account controls is worse than failing to connect.
fn ensure_credential_dir(dir: &std::path::Path) -> std::io::Result<()> {
    // 0711, not the 0700 the VPN backends use: the caller has to traverse in
    // to open a file it was told the path of, but must never be able to list
    // what else is staged there.
    crate::secure_file::ensure_private_dir(dir, 0o711)
}

/// Write `bytes` to a fresh file that only `uid` can read, and return its path.
///
/// The file is created with `O_CREAT | O_EXCL` at mode 0600 in a single step,
/// so it never exists with wider permissions and the open cannot follow a
/// symlink someone planted at the path. It is then handed to `uid` via the
/// open descriptor rather than the path, so nothing can be swapped underneath
/// in between.
///
/// The name carries 128 random bits instead of the host's UUID. Host UUIDs are
/// listable over the bus, which made every live credential file's path known in
/// advance.
fn write_caller_credential(
    dir: &std::path::Path,
    prefix: &str,
    bytes: &[u8],
    uid: u32,
) -> std::io::Result<PathBuf> {
    let path = dir.join(credential_name(prefix));
    write_credential_at(&path, bytes, uid)?;
    Ok(path)
}

/// [`write_caller_credential`] into the daemon's credential directory,
/// resolving and creating it on the way.
fn stage_credential(prefix: &str, bytes: &[u8], uid: u32) -> std::io::Result<PathBuf> {
    let dir = ssh_credential_dir()?;
    write_caller_credential(&dir, prefix, bytes, uid)
}

/// A name carrying 128 random bits, prefixed for readability in a log line.
///
/// Deliberately not derived from the host: host UUIDs are listable over the
/// bus, so `pw_<host-uuid>.txt` told anyone watching the exact path of every
/// live credential file before it was written.
fn credential_name(prefix: &str) -> String {
    format!("{prefix}_{:032x}", rand::random::<u128>())
}

/// The write itself, split out so the refusal to follow a planted path can be
/// exercised against a path a test controls.
fn write_credential_at(path: &std::path::Path, bytes: &[u8], uid: u32) -> std::io::Result<()> {
    // `create_private`, not `write_private`: the name carries 128 random bits,
    // so anything already at the path is a surprise worth failing on rather
    // than a stale file to replace.
    crate::secure_file::create_private(path, bytes, Some(uid))
}

/// Validate every comma-separated `[user@]host[:port]` hop in an SSH `-J` chain.
fn validate_proxy_jump_chain(jump: &str) -> Result<(), String> {
    if jump.is_empty() || jump.chars().any(char::is_control) {
        return Err("invalid ProxyJump specification".into());
    }
    for hop in jump.split(',') {
        if hop.is_empty() {
            return Err("empty hop in ProxyJump chain".into());
        }
        let host_port = if let Some((user, rest)) = hop.split_once('@') {
            supermgr_core::sanitize::validate_ssh_username(user)?;
            rest
        } else {
            hop
        };

        if host_port.starts_with('[') {
            if let Some((bracket_host, port_str)) = host_port.rsplit_once("]:") {
                let ipv6 = format!("{bracket_host}]");
                supermgr_core::sanitize::validate_host_or_ip(&ipv6)?;
                let port: u16 = port_str
                    .parse()
                    .map_err(|_| format!("invalid ProxyJump port: {port_str}"))?;
                if port == 0 {
                    return Err("ProxyJump port must not be 0".into());
                }
            } else {
                supermgr_core::sanitize::validate_host_or_ip(host_port)?;
            }
        } else if let Some((host, port_str)) = host_port.rsplit_once(':') {
            if !host.contains(':')
                && !port_str.is_empty()
                && port_str.chars().all(|c| c.is_ascii_digit())
            {
                supermgr_core::sanitize::validate_host_or_ip(host)?;
                let port: u16 = port_str
                    .parse()
                    .map_err(|_| format!("invalid ProxyJump port: {port_str}"))?;
                if port == 0 {
                    return Err("ProxyJump port must not be 0".into());
                }
            } else {
                supermgr_core::sanitize::validate_host_or_ip(host_port)?;
            }
        } else {
            supermgr_core::sanitize::validate_host_or_ip(host_port)?;
        }
    }
    Ok(())
}

/// Build the shell command the GUI runs in a terminal.
///
/// Split out from the D-Bus method so the shape of the command is testable
/// without a bus, a keyring, or a host to connect to. What it must *not*
/// contain is as much the point as what it must: the key path is passed
/// straight to `ssh -i`, with no `cp`/`chmod` dance through a predictable
/// world-writable path, every shell token is single-quoted, and `--` precedes
/// the target so no username or hostname can be parsed as an `ssh` option.
fn build_ssh_command(
    port: u16,
    username: &str,
    hostname: &str,
    proxy_jump: Option<&str>,
    password_file: Option<&std::path::Path>,
    key_file: Option<&std::path::Path>,
) -> Result<String, String> {
    supermgr_core::sanitize::validate_ssh_username(username)?;
    supermgr_core::sanitize::validate_host_or_ip(hostname)?;

    let jump = match proxy_jump {
        Some(j) => {
            validate_proxy_jump_chain(j)?;
            format!(" -J {}", supermgr_core::sanitize::posix_shell_quote(j))
        }
        None => String::new(),
    };

    let q_target = supermgr_core::sanitize::posix_shell_quote(&format!("{username}@{hostname}"));

    if let Some(key) = key_file {
        let key_str = key
            .to_str()
            .ok_or_else(|| "SSH key path is not valid UTF-8".to_owned())?;
        if key_str.chars().any(char::is_control) {
            return Err("SSH key path contains control characters".into());
        }
        let q_key = supermgr_core::sanitize::posix_shell_quote(key_str);
        return Ok(format!(
            "ssh -p {port}{jump} -i {q_key} -o IdentitiesOnly=yes -- {q_target}"
        ));
    }

    if let Some(pw) = password_file {
        let pw_str = pw
            .to_str()
            .ok_or_else(|| "SSH password path is not valid UTF-8".to_owned())?;
        if pw_str.chars().any(char::is_control) {
            return Err("SSH password path contains control characters".into());
        }
        let q_pw = supermgr_core::sanitize::posix_shell_quote(pw_str);
        return Ok(format!(
            "sshpass -f {q_pw} ssh -p {port}{jump} -o PreferredAuthentications=password \
             -o PubkeyAuthentication=no -- {q_target}"
        ));
    }

    Ok(format!("ssh -p {port}{jump} -- {q_target}"))
}

/// Resolve the uid behind a D-Bus message.
///
/// Asked of the bus daemon rather than taken from anything the caller sends,
/// so a caller cannot name a uid it does not have.
///
/// Failing here is fatal to the call by design. The alternative — writing the
/// credential file without an owner to hand it to — means either a file the
/// caller cannot read (a confusing connect failure) or one widened until it
/// can, which is the bug being fixed.
async fn caller_uid(
    connection: &zbus::Connection,
    header: &zbus::message::Header<'_>,
) -> fdo::Result<u32> {
    let Some(sender) = header.sender() else {
        return Err(fdo::Error::AccessDenied(
            "refusing an unidentified caller".to_owned(),
        ));
    };
    let dbus = fdo::DBusProxy::new(connection).await.map_err(|e| {
        fdo::Error::Failed(format!(
            "cannot reach the bus daemon to identify the caller: {e}"
        ))
    })?;
    dbus.get_connection_unix_user(sender.to_owned().into())
        .await
        .map_err(|e| fdo::Error::Failed(format!("cannot determine the calling user: {e}")))
}

// ---------------------------------------------------------------------------
// Secret lifetime
// ---------------------------------------------------------------------------

/// Delete every secret an entity owned, after its record has been removed.
///
/// Every delete path goes through here rather than naming labels itself, so
/// "what does this entity own" is answered in exactly one place —
/// `supermgr_core::secret_lifecycle` — and adding a credential field to a
/// type cannot quietly skip a delete path that was written before it existed.
///
/// A label that is already gone is normal, not an error: the entity may have
/// been imported before the field existed, or the operator may have cleared
/// the secret by hand. A label that *fails* to delete is not normal — it
/// means the credential is still readable — so that is logged at warn.
///
/// Call this with the state lock released: the secrets file is separate I/O
/// and holding the mutex across it serialises every other D-Bus method.
async fn delete_owned_secrets<T: SecretOwner>(owner: &T, what: &str) {
    for label in owner.secret_labels() {
        match crate::secrets::delete_secret(&label).await {
            Ok(()) => debug!("{what}: cleared secret {label}"),
            Err(e) => warn!("{what}: secret {label} NOT removed: {e}"),
        }
    }
}

/// Log any secret in the store that no surviving profile, host, or SSH key
/// owns.
///
/// Read-only and advisory. Deletes before this release removed the record
/// and left the credential behind, so installs that predate it are carrying
/// private keys and API tokens for things their operator deleted months ago
/// — and `export_all` includes them in the backup archive. Reporting at
/// startup puts that in front of someone without this having to guess which
/// ones are safe to remove; `LiveSecrets::is_orphan` documents why it will
/// under-report rather than name a live secret.
pub async fn audit_orphaned_secrets(state: &DaemonState) {
    let mut live = LiveSecrets::new();
    for profile in state.profiles.values() {
        live.add_profile(profile);
    }
    for host in state.hosts.values() {
        live.add_host(host);
    }
    for key in state.ssh_keys.values() {
        live.add_ssh_key(key);
    }

    let stored = match crate::secrets::read_all_secrets().await {
        Ok(map) => map,
        Err(e) => {
            debug!("secret audit skipped: {e}");
            return;
        }
    };

    let orphans = live.find_orphans(stored.keys());
    if orphans.is_empty() {
        debug!("secret audit: {} stored, none orphaned", stored.len());
        return;
    }

    warn!(
        "secret audit: {} stored secret(s) belong to no profile, host, or key — \
         left behind by a delete path that removed the record only. They are \
         included in `export_all` backups until removed:",
        orphans.len()
    );
    for label in &orphans {
        warn!("  orphaned secret: {label}");
    }
}

// ---------------------------------------------------------------------------
// Backup import preparation
// ---------------------------------------------------------------------------

/// Return `true` only for a plain filename that cannot escape the directory
/// used for imported FortiGate configuration snapshots.
fn safe_backup_filename(filename: &str) -> bool {
    use std::path::Component;

    !filename.is_empty()
        && !filename.chars().any(char::is_control)
        && matches!(
            std::path::Path::new(filename)
                .components()
                .collect::<Vec<_>>()
                .as_slice(),
            [Component::Normal(_)]
        )
}

/// Replace entity UUID path segments in a secret label. Labels that do not
/// contain an entity UUID are namespaced to this import so restoring the same
/// backup twice cannot make the two records share a credential.
fn remap_secret_label(label: &str, entity_ids: &HashMap<Uuid, Uuid>, import_id: Uuid) -> String {
    let mut changed = false;
    let remapped = label
        .split('/')
        .map(|segment| {
            Uuid::parse_str(segment)
                .ok()
                .and_then(|old_id| entity_ids.get(&old_id))
                .map_or_else(
                    || segment.to_owned(),
                    |new_id| {
                        changed = true;
                        if segment.len() == 32 {
                            new_id.simple().to_string()
                        } else {
                            new_id.hyphenated().to_string()
                        }
                    },
                )
        })
        .collect::<Vec<_>>()
        .join("/");

    if changed {
        remapped
    } else {
        format!("supermgr/import/{}/{label}", import_id.simple())
    }
}

fn remap_secret_ref(secret: &mut SecretRef, entity_ids: &HashMap<Uuid, Uuid>, import_id: Uuid) {
    secret.0 = remap_secret_label(secret.label(), entity_ids, import_id);
}

fn validate_backup_profile(profile: &Profile) -> Result<(), String> {
    if profile.name.trim().is_empty() || profile.name.chars().any(char::is_control) {
        return Err(format!(
            "profile {} has an empty or invalid name",
            profile.id
        ));
    }
    if profile.customer.chars().any(char::is_control) {
        return Err(format!(
            "profile '{}' has control characters in customer field",
            profile.name
        ));
    }
    match &profile.config {
        ProfileConfig::WireGuard(wg) => {
            if wg.private_key.label().trim().is_empty() {
                return Err(format!(
                    "WireGuard profile '{}' has an empty private_key secret label",
                    profile.name
                ));
            }
            for peer in &wg.peers {
                if peer.public_key.trim().is_empty()
                    || peer.public_key.chars().any(char::is_control)
                {
                    return Err(format!(
                        "WireGuard profile '{}' has an invalid peer public key",
                        profile.name
                    ));
                }
                if let Some(ref ep) = peer.endpoint {
                    if ep.trim().is_empty() || ep.chars().any(char::is_control) {
                        return Err(format!(
                            "WireGuard profile '{}' has an invalid peer endpoint",
                            profile.name
                        ));
                    }
                }
            }
        }
        ProfileConfig::FortiGate(fg) => {
            let clean_host = sanitize_fortigate_host(&fg.host);
            if clean_host.is_empty() {
                return Err(format!(
                    "FortiGate profile '{}' has an empty gateway host",
                    profile.name
                ));
            }
            supermgr_core::sanitize::validate_host_or_ip(&clean_host)
                .map_err(|e| format!("FortiGate profile '{}' invalid host: {e}", profile.name))?;
            if fg.username.trim().is_empty() || fg.username.chars().any(char::is_control) {
                return Err(format!(
                    "FortiGate profile '{}' has an invalid username",
                    profile.name
                ));
            }
            if fg.password.label().trim().is_empty() || fg.psk.label().trim().is_empty() {
                return Err(format!(
                    "FortiGate profile '{}' has an empty secret reference",
                    profile.name
                ));
            }
        }
        ProfileConfig::ForticlientSslvpn(fc) => {
            if fc.password.label().trim().is_empty() {
                return Err(format!(
                    "FortiClient SSL-VPN profile '{}' has an empty password reference",
                    profile.name
                ));
            }
        }
        ProfileConfig::OpenVpn(ov) => {
            if ov.config_file.trim().is_empty() || ov.config_file.chars().any(char::is_control) {
                return Err(format!(
                    "OpenVPN profile '{}' has an invalid config_file path",
                    profile.name
                ));
            }
        }
        ProfileConfig::AzureVpn(_) | ProfileConfig::Generic(_) => {}
    }
    Ok(())
}

fn validate_backup_ssh_key(key: &SshKey) -> Result<(), String> {
    if key.name.trim().is_empty() || key.name.chars().any(char::is_control) {
        return Err(format!("SSH key {} has an empty or invalid name", key.id));
    }
    if key.public_key.trim().is_empty() || key.public_key.contains(['\r', '\n', '\0']) {
        return Err(format!(
            "SSH key '{}' has an empty or multi-line public key",
            key.name
        ));
    }
    if key.private_key_ref.label().trim().is_empty() {
        return Err(format!(
            "SSH key '{}' has an empty private_key_ref",
            key.name
        ));
    }
    Ok(())
}

fn validate_backup_host(host: &Host) -> Result<(), String> {
    if host.label.trim().is_empty() || host.label.chars().any(char::is_control) {
        return Err(format!(
            "SSH host {} has an empty or invalid label",
            host.id
        ));
    }
    if host.port == 0 {
        return Err(format!("SSH host '{}' has invalid port 0", host.label));
    }
    supermgr_core::sanitize::validate_host_or_ip(&host.hostname)
        .map_err(|e| format!("SSH host '{}' invalid hostname: {e}", host.label))?;
    supermgr_core::sanitize::validate_ssh_username(&host.username)
        .map_err(|e| format!("SSH host '{}' invalid username: {e}", host.label))?;
    Ok(())
}

/// Validate and re-ID one portable backup as a coherent unit before any
/// destination files or secrets are touched (`P2-37`).
///
/// Relationships are mapped to their newly imported counterparts. References
/// to records outside the backup are cleared rather than accidentally binding
/// to an unrelated record that happens to exist on the destination machine.
fn prepare_backup_import(mut backup: PortableBackup) -> Result<PortableBackup, String> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    backup.validate_version().map_err(|e| e.to_string())?;

    for filename in backup.config_backups.keys() {
        if !safe_backup_filename(filename) {
            return Err(format!(
                "unsafe config-backup filename '{filename}': expected one plain filename"
            ));
        }
    }

    for (label, encoded) in &backup.secrets {
        if label.trim().is_empty() || label.chars().any(char::is_control) {
            return Err(format!("invalid secret label '{label}' in backup"));
        }
        STANDARD
            .decode(encoded)
            .map_err(|e| format!("invalid base64 for secret '{label}': {e}"))?;
    }

    let mut seen_ids = HashSet::new();
    let mut entity_ids = HashMap::new();
    let mut profile_ids = HashMap::new();
    let mut key_ids = HashMap::new();
    let mut host_ids = HashMap::new();

    for item in &backup.profiles {
        validate_backup_profile(item)?;
        if !seen_ids.insert(item.id) {
            return Err(format!("duplicate entity UUID {} (profile)", item.id));
        }
        let new_id = Uuid::new_v4();
        profile_ids.insert(item.id, new_id);
        entity_ids.insert(item.id, new_id);
    }
    for item in &backup.ssh_keys {
        validate_backup_ssh_key(item)?;
        if !seen_ids.insert(item.id) {
            return Err(format!("duplicate entity UUID {} (SSH key)", item.id));
        }
        let new_id = Uuid::new_v4();
        key_ids.insert(item.id, new_id);
        entity_ids.insert(item.id, new_id);
    }
    for item in &backup.hosts {
        validate_backup_host(item)?;
        if !seen_ids.insert(item.id) {
            return Err(format!("duplicate entity UUID {} (SSH host)", item.id));
        }
        let new_id = Uuid::new_v4();
        host_ids.insert(item.id, new_id);
        entity_ids.insert(item.id, new_id);
    }

    // Older customer files sometimes linked a site by hostname/IP instead
    // of the host UUID. Resolve those tokens while both forms are still
    // available, then persist only the new imported UUID.
    let legacy_host_ids: HashMap<String, Uuid> = backup
        .hosts
        .iter()
        .flat_map(|host| {
            [
                (host.hostname.to_lowercase(), host.id),
                (host.label.to_lowercase(), host.id),
            ]
        })
        .collect();
    let mut linked_hosts = HashSet::new();
    for customer in &mut backup.customers {
        customer.validate()?;
        for site in &mut customer.sites {
            let mut remapped = Vec::with_capacity(site.host_ids.len());
            for token in &site.host_ids {
                let old_id = Uuid::parse_str(token)
                    .ok()
                    .or_else(|| legacy_host_ids.get(&token.to_lowercase()).copied());
                let Some(new_id) = old_id.and_then(|id| host_ids.get(&id).copied()) else {
                    return Err(format!(
                        "customer '{}' site '{}' references host '{}' which is not in the backup",
                        customer.display_name, site.display_name, token
                    ));
                };
                if !linked_hosts.insert(new_id) {
                    return Err(format!(
                        "host '{token}' is linked to more than one customer/site in the backup"
                    ));
                }
                remapped.push(new_id.to_string());
            }
            site.host_ids = remapped;
        }
    }

    let import_id = Uuid::new_v4();

    for profile in &mut backup.profiles {
        profile.id = profile_ids[&profile.id];
        match &mut profile.config {
            ProfileConfig::WireGuard(config) => {
                remap_secret_ref(&mut config.private_key, &entity_ids, import_id);
                for peer in &mut config.peers {
                    if let Some(secret) = &mut peer.preshared_key {
                        remap_secret_ref(secret, &entity_ids, import_id);
                    }
                }
            }
            ProfileConfig::FortiGate(config) => {
                remap_secret_ref(&mut config.password, &entity_ids, import_id);
                remap_secret_ref(&mut config.psk, &entity_ids, import_id);
            }
            ProfileConfig::ForticlientSslvpn(config) => {
                remap_secret_ref(&mut config.password, &entity_ids, import_id);
            }
            ProfileConfig::OpenVpn(config) => {
                if let Some(secret) = &mut config.password {
                    remap_secret_ref(secret, &entity_ids, import_id);
                }
            }
            ProfileConfig::AzureVpn(_) | ProfileConfig::Generic(_) => {}
        }
    }

    for key in &mut backup.ssh_keys {
        key.id = key_ids[&key.id];
        remap_secret_ref(&mut key.private_key_ref, &entity_ids, import_id);
        key.deployed_to = key
            .deployed_to
            .iter()
            .filter_map(|old_id| host_ids.get(old_id).copied())
            .collect();
    }

    for host in &mut backup.hosts {
        host.id = host_ids[&host.id];
        host.auth_key_id = host.auth_key_id.and_then(|id| key_ids.get(&id).copied());
        host.vpn_profile_id = host
            .vpn_profile_id
            .and_then(|id| profile_ids.get(&id).copied());
        host.proxy_jump = host.proxy_jump.and_then(|id| host_ids.get(&id).copied());
        for secret in [
            &mut host.auth_password_ref,
            &mut host.auth_cert_ref,
            &mut host.api_token_ref,
            &mut host.unifi_api_token_ref,
        ]
        .into_iter()
        .flatten()
        {
            remap_secret_ref(secret, &entity_ids, import_id);
        }
    }

    let old_secrets = std::mem::take(&mut backup.secrets);
    for (old_label, encoded) in old_secrets {
        let new_label = remap_secret_label(&old_label, &entity_ids, import_id);
        if backup.secrets.insert(new_label.clone(), encoded).is_some() {
            return Err(format!(
                "secret labels collide after import remapping: '{new_label}'"
            ));
        }
    }

    Ok(backup)
}

// ---------------------------------------------------------------------------
// D-Bus service object
// ---------------------------------------------------------------------------

/// Callback type for dynamically changing the daemon's tracing log level at
/// runtime via the `reload` layer.
pub type LogLevelSetter = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

/// The D-Bus service object.  Registered at `/org/supermgr/Daemon`.
pub struct DaemonService {
    /// Shared mutable state.
    pub state: Arc<tokio::sync::Mutex<DaemonState>>,
    /// Channel the monitoring task uses to receive a termination signal.
    /// Held here to keep the sender alive; the receiver is passed to the monitor task.
    #[allow(dead_code)]
    pub shutdown_tx: watch::Sender<bool>,
    /// Ring buffer of recent log lines (filled by the `RingLayer` tracing layer).
    pub log_buffer: Arc<std::sync::Mutex<VecDeque<String>>>,
    /// Callback to dynamically change the tracing `EnvFilter` log level.
    pub set_log_level: LogLevelSetter,
}

impl DaemonService {
    /// Look up an OPNsense host's stored credentials and connection details.
    ///
    /// Returns `(hostname, port, api_verify_tls, credentials)`. Errors map to
    /// `fdo::Error`s suitable for returning straight from a D-Bus method.
    async fn load_opnsense_creds(
        &self,
        id: &Uuid,
    ) -> fdo::Result<(String, u16, bool, crate::opnsense::Credentials)> {
        let (hostname, port, verify_tls, label) = {
            let state = self.state.lock().await;
            let host = state
                .hosts
                .get(id)
                .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;
            let label = host
                .api_token_ref
                .as_ref()
                .ok_or_else(|| {
                    fdo::Error::Failed(
                        "no OPNsense credentials configured — call opnsense_set_credentials first"
                            .into(),
                    )
                })?
                .label()
                .to_owned();
            (
                host.hostname.clone(),
                host.api_port.unwrap_or(443),
                host.api_verify_tls,
                label,
            )
        };

        let blob = secrets::retrieve_secret(&label)
            .await
            .map_err(|e| fdo::Error::Failed(format!("retrieve credentials: {e}")))?;
        let blob = String::from_utf8(blob)
            .map_err(|e| fdo::Error::Failed(format!("invalid credentials encoding: {e}")))?;
        let creds: crate::opnsense::Credentials = serde_json::from_str(&blob).map_err(|e| {
            fdo::Error::Failed(format!(
                "stored credentials are not in OPNsense JSON format: {e}"
            ))
        })?;
        Ok((hostname, port, verify_tls, creds))
    }

    /// Look up a Sophos host's stored credentials and connection details.
    ///
    /// Returns `(hostname, port, api_verify_tls, credentials)`. Mirrors
    /// `load_opnsense_creds` but expects the JSON blob to deserialise as
    /// `sophos::Credentials`.
    async fn load_sophos_creds(
        &self,
        id: &Uuid,
    ) -> fdo::Result<(String, u16, bool, crate::sophos::Credentials)> {
        let (hostname, port, verify_tls, label) = {
            let state = self.state.lock().await;
            let host = state
                .hosts
                .get(id)
                .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;
            let label = host
                .api_token_ref
                .as_ref()
                .ok_or_else(|| {
                    fdo::Error::Failed(
                        "no Sophos credentials configured — call sophos_set_credentials first"
                            .into(),
                    )
                })?
                .label()
                .to_owned();
            (
                host.hostname.clone(),
                host.api_port.unwrap_or(4444),
                host.api_verify_tls,
                label,
            )
        };

        let blob = secrets::retrieve_secret(&label)
            .await
            .map_err(|e| fdo::Error::Failed(format!("retrieve credentials: {e}")))?;
        let blob = String::from_utf8(blob)
            .map_err(|e| fdo::Error::Failed(format!("invalid credentials encoding: {e}")))?;
        let creds: crate::sophos::Credentials = serde_json::from_str(&blob).map_err(|e| {
            fdo::Error::Failed(format!(
                "stored credentials are not in Sophos JSON format: {e}"
            ))
        })?;
        Ok((hostname, port, verify_tls, creds))
    }

    async fn delete_profile_inner(&self, profile_id: &str) -> fdo::Result<()> {
        let id = Uuid::parse_str(profile_id)
            .map_err(|_| fdo::Error::InvalidArgs(format!("invalid UUID: {profile_id}")))?;
        let (profile, release_retained_killswitch) = {
            let mut state = self.state.lock().await;
            if state.vpn_state.profile_id() == Some(id) && !state.vpn_state.is_idle() {
                return Err(fdo::Error::Failed(
                    "Cannot delete active profile — disconnect first".into(),
                ));
            }
            let Some(profile) = state.profiles.remove(&id) else {
                return Err(fdo::Error::UnknownObject(format!("profile {id} not found")));
            };
            state
                .delete_profile_file(id)
                .map_err(|e| fdo::Error::Failed(format!("delete file: {e}")))?;
            state.cached_wg_endpoints.remove(&id);
            state.profile_connect_gen.remove(&id);
            state.connect_cancel.remove(&id);
            let owns_retained = state.vpn_state.profile_id() == Some(id)
                || load_persisted_kill_switch(&state.base_dir)
                    .ok()
                    .flatten()
                    .is_some_and(|p| p.profile_id == id);
            let release_dir = if owns_retained {
                state.active_kill_switch_mode = None;
                if state.vpn_state.profile_id() == Some(id) {
                    state.vpn_state = VpnState::Disconnected;
                }
                Some(state.base_dir.clone())
            } else {
                None
            };
            (profile, release_dir)
        };
        if let Some(base_dir) = release_retained_killswitch {
            disable_and_clear_kill_switch(&base_dir).await;
        }
        delete_owned_secrets(&profile, &format!("profile {id}")).await;
        info!("deleted profile {id}");
        Ok(())
    }

    async fn delete_ssh_key_inner(&self, key_id: &str) -> fdo::Result<()> {
        let id =
            Uuid::parse_str(key_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;
        let mut state = self.state.lock().await;
        let assigned = state
            .hosts
            .values()
            .filter(|host| {
                host.auth_key_id == Some(id)
                    && matches!(host.auth_method, AuthMethod::Key | AuthMethod::Certificate)
            })
            .count();
        if assigned != 0 {
            return Err(fdo::Error::Failed(format!("This key is assigned to {assigned} host(s). Select replacement keys in their connection settings before deleting it. See Key usage for the affected hosts.")));
        }
        let key = state.ssh_keys.remove(&id);
        if key.is_some() {
            let _ = state.delete_ssh_key_file(id);
        }
        drop(state);
        if let Some(key) = key {
            delete_owned_secrets(&key, &format!("ssh key {id}")).await;
        }
        Ok(())
    }

    async fn delete_host_inner(&self, host_id: &str) -> fdo::Result<()> {
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;
        let mut state = self.state.lock().await;
        let host = state.hosts.remove(&id);
        let _ = state.delete_host_file(id);
        drop(state);
        if let Some(host) = host {
            delete_owned_secrets(&host, &format!("host {id}")).await;
        }
        Ok(())
    }

    async fn add_host_inner(&self, host_json: &str) -> fdo::Result<String> {
        let mut host: Host = serde_json::from_str(host_json)
            .map_err(|e| fdo::Error::InvalidArgs(format!("invalid host JSON: {e}")))?;
        host.id = Uuid::new_v4();
        let now = chrono::Utc::now();
        host.created_at = now;
        host.updated_at = now;

        // Never accept caller-supplied SecretRef labels over the wire.
        host.auth_password_ref = None;
        host.auth_cert_ref = None;
        host.api_token_ref = None;
        host.unifi_api_token_ref = None;

        if host.label.trim().is_empty() || host.hostname.trim().is_empty() {
            return Err(fdo::Error::InvalidArgs(
                "host label and hostname are required".into(),
            ));
        }
        if host.hostname.chars().any(char::is_control) {
            return Err(fdo::Error::InvalidArgs(
                "invalid hostname: contains control characters".into(),
            ));
        }
        host.hostname = host
            .hostname
            .trim_matches(' ')
            .trim_end_matches('.')
            .to_owned();
        supermgr_core::sanitize::validate_host_or_ip(&host.hostname)
            .map_err(fdo::Error::InvalidArgs)?;
        supermgr_core::sanitize::validate_ssh_username(&host.username)
            .map_err(fdo::Error::InvalidArgs)?;

        let id_str = host.id.to_string();
        let mut state = self.state.lock().await;
        if let Some(existing) = state
            .hosts
            .values()
            .find(|existing| same_host_endpoint(existing, &host.hostname, host.port))
        {
            return Err(fdo::Error::InvalidArgs(format!(
                "{}:{} is already managed as '{}'",
                host.hostname, host.port, existing.label
            )));
        }
        tokio::fs::create_dir_all(&state.host_dir)
            .await
            .map_err(|e| fdo::Error::Failed(format!("create dir: {e}")))?;
        state
            .save_host(&host)
            .map_err(|e| fdo::Error::Failed(format!("save: {e}")))?;
        state.hosts.insert(host.id, host);

        Ok(id_str)
    }

    async fn update_host_inner(&self, host_id: &str, host_json: &str) -> fdo::Result<()> {
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;
        let updates: serde_json::Value = serde_json::from_str(host_json)
            .map_err(|e| fdo::Error::InvalidArgs(format!("invalid host JSON: {e}")))?;

        let mut state = self.state.lock().await;
        let current = state
            .hosts
            .get(&id)
            .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;

        let raw_hostname = updates
            .get("hostname")
            .and_then(|v| v.as_str())
            .unwrap_or(&current.hostname);
        if raw_hostname.chars().any(char::is_control) {
            return Err(fdo::Error::InvalidArgs(
                "invalid hostname: contains control characters".into(),
            ));
        }
        let proposed_hostname = raw_hostname
            .trim_matches(' ')
            .trim_end_matches('.')
            .to_owned();
        supermgr_core::sanitize::validate_host_or_ip(&proposed_hostname)
            .map_err(fdo::Error::InvalidArgs)?;

        let proposed_username = updates
            .get("username")
            .and_then(|v| v.as_str())
            .unwrap_or(&current.username)
            .to_owned();
        supermgr_core::sanitize::validate_ssh_username(&proposed_username)
            .map_err(fdo::Error::InvalidArgs)?;

        if let Some(lbl) = updates.get("label").and_then(|v| v.as_str()) {
            if lbl.trim().is_empty() {
                return Err(fdo::Error::InvalidArgs("host label is required".into()));
            }
        }

        let proposed_port = updates
            .get("port")
            .and_then(|v| v.as_u64())
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(current.port);
        if let Some(existing) = state.hosts.values().find(|existing| {
            existing.id != id && same_host_endpoint(existing, &proposed_hostname, proposed_port)
        }) {
            return Err(fdo::Error::InvalidArgs(format!(
                "{}:{} is already managed as '{}'",
                proposed_hostname, proposed_port, existing.label
            )));
        }

        let proposed_api_port = match updates.get("api_port").and_then(|v| v.as_u64()) {
            Some(p) => Some(p as u16),
            None => current.api_port,
        };
        let endpoint_changed = !proposed_hostname.eq_ignore_ascii_case(&current.hostname)
            || proposed_port != current.port
            || proposed_api_port != current.api_port;

        let host = state
            .hosts
            .get_mut(&id)
            .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;

        // Snapshot server-owned SecretRef fields so caller-supplied JSON can
        // never forge/overwrite credential references. When the target endpoint
        // changes, drop stored credentials so an unprivileged D-Bus caller
        // cannot redirect a host to an attacker-controlled endpoint to harvest
        // stored passwords or API tokens.
        let mut stale_secret_labels: Vec<String> = Vec::new();
        let (saved_pw_ref, saved_cert_ref, saved_api_ref, saved_unifi_ref) = if endpoint_changed {
            for secret_ref in [
                host.auth_password_ref.take(),
                host.auth_cert_ref.take(),
                host.api_token_ref.take(),
                host.unifi_api_token_ref.take(),
            ]
            .into_iter()
            .flatten()
            {
                stale_secret_labels.push(secret_ref.label().to_owned());
            }
            (None, None, None, None)
        } else {
            (
                host.auth_password_ref.clone(),
                host.auth_cert_ref.clone(),
                host.api_token_ref.clone(),
                host.unifi_api_token_ref.clone(),
            )
        };

        // Apply only the non-secret fields present in the update.
        if let Some(v) = updates.get("label").and_then(|v| v.as_str()) {
            host.label = v.to_owned();
        }
        if updates.get("hostname").is_some() {
            host.hostname = proposed_hostname;
        }
        if let Some(v) = updates.get("port").and_then(|v| v.as_u64()) {
            host.port = v as u16;
        }
        if updates.get("username").is_some() {
            host.username = proposed_username;
        }
        if let Some(v) = updates.get("group").and_then(|v| v.as_str()) {
            host.group = v.to_owned();
        }
        if let Some(v) = updates.get("device_type").and_then(|v| v.as_str()) {
            if let Ok(dt) = serde_json::from_value(serde_json::Value::String(v.to_owned())) {
                host.device_type = dt;
            }
        }
        if let Some(v) = updates.get("auth_method").and_then(|v| v.as_str()) {
            if let Ok(am) =
                serde_json::from_value::<AuthMethod>(serde_json::Value::String(v.to_owned()))
            {
                if am != host.auth_method && am == AuthMethod::Password {
                    host.auth_key_id = None;
                }
                host.auth_method = am;
            }
        }
        if let Some(v) = updates.get("auth_key_id") {
            host.auth_key_id = v.as_str().and_then(|s| Uuid::parse_str(s).ok());
        }
        if let Some(v) = updates.get("vpn_profile_id") {
            host.vpn_profile_id = v.as_str().and_then(|s| Uuid::parse_str(s).ok());
        }
        if let Some(v) = updates.get("proxy_jump") {
            host.proxy_jump = v.as_str().and_then(|s| Uuid::parse_str(s).ok());
        }
        if let Some(v) = updates.get("api_port").and_then(|v| v.as_u64()) {
            host.api_port = Some(v as u16);
        }
        if let Some(v) = updates.get("api_verify_tls").and_then(|v| v.as_bool()) {
            host.api_verify_tls = v;
        }
        // RDP/VNC ports: 0 or null means "not configured".
        if let Some(v) = updates.get("rdp_port") {
            host.rdp_port = v.as_u64().filter(|&p| p > 0).map(|p| p as u16);
        }
        if let Some(v) = updates.get("vnc_port") {
            host.vnc_port = v.as_u64().filter(|&p| p > 0).map(|p| p as u16);
        }
        if let Some(v) = updates.get("pinned").and_then(|v| v.as_bool()) {
            host.pinned = v;
        }
        if let Some(v) = updates.get("port_forwards") {
            if let Ok(pf) = serde_json::from_value(v.clone()) {
                host.port_forwards = pf;
            }
        }

        host.auth_password_ref = saved_pw_ref;
        host.auth_cert_ref = saved_cert_ref;
        host.api_token_ref = saved_api_ref;
        host.unifi_api_token_ref = saved_unifi_ref;
        host.updated_at = chrono::Utc::now();

        let host = host.clone();
        state
            .save_host(&host)
            .map_err(|e| fdo::Error::Failed(format!("save: {e}")))?;
        drop(state);

        for label in stale_secret_labels {
            let _ = secrets::delete_secret(&label).await;
        }
        Ok(())
    }

    /// Enforce TOFU SHA-256 certificate pinning whenever strict CA validation is
    /// disabled (`verify_tls == false`) before transmitting credentials.
    async fn enforce_tls_pin_url(&self, verify_tls: bool, raw_url: &str) -> fdo::Result<()> {
        if verify_tls {
            return Ok(());
        }
        let known_hosts = Arc::clone(&self.state.lock().await.known_hosts);
        crate::tls_pin::verify_or_enroll_url(&known_hosts, raw_url)
            .await
            .map_err(|e| fdo::Error::Failed(format!("TLS certificate pin check failed: {e}")))
    }

    /// Enforce TOFU SHA-256 certificate pinning for a `hostname:port` HTTPS endpoint.
    async fn enforce_tls_pin_endpoint(
        &self,
        verify_tls: bool,
        hostname: &str,
        port: u16,
    ) -> fdo::Result<()> {
        if verify_tls {
            return Ok(());
        }
        let known_hosts = Arc::clone(&self.state.lock().await.known_hosts);
        crate::tls_pin::verify_or_enroll_endpoint(&known_hosts, hostname, port)
            .await
            .map(|_| ())
            .map_err(|e| fdo::Error::Failed(format!("TLS certificate pin check failed: {e}")))
    }

    /// Validated, fail-loud backup export helper (`P2-37`).
    async fn export_all_inner(&self) -> fdo::Result<String> {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        let (profiles, ssh_keys, hosts, customers) = {
            let state = self.state.lock().await;
            (
                state.profiles.values().cloned().collect::<Vec<Profile>>(),
                state.ssh_keys.values().cloned().collect::<Vec<SshKey>>(),
                state.hosts.values().cloned().collect::<Vec<Host>>(),
                state.customers.values().cloned().collect::<Vec<Customer>>(),
            )
        };

        // Fail loudly if the secret store cannot be read (`P2-37`).
        let all_secrets = secrets::read_all_secrets().await.map_err(|e| {
            error!("export_all: secret store read failed: {e}");
            fdo::Error::Failed(format!(
                "backup export aborted — failed to read secret store: {e}"
            ))
        })?;

        for (label, encoded) in &all_secrets {
            STANDARD.decode(encoded).map_err(|e| {
                error!("export_all: corrupt base64 for secret '{label}': {e}");
                fdo::Error::Failed(format!(
                    "backup export aborted — corrupt secret '{label}' in secret store: {e}"
                ))
            })?;
        }

        // Verify all required (non-optional) secrets exist so we never silently
        // export an incomplete backup missing private keys or VPN credentials (`P2-37`).
        for profile in &profiles {
            let required_labels: Vec<&str> = match &profile.config {
                ProfileConfig::WireGuard(wg) => vec![wg.private_key.label()],
                ProfileConfig::FortiGate(fg) => vec![fg.password.label(), fg.psk.label()],
                ProfileConfig::ForticlientSslvpn(fc) => vec![fc.password.label()],
                ProfileConfig::OpenVpn(_)
                | ProfileConfig::AzureVpn(_)
                | ProfileConfig::Generic(_) => Vec::new(),
            };
            for label in required_labels {
                if !all_secrets.contains_key(label) {
                    error!(
                        "export_all: required secret '{label}' missing for profile '{}'",
                        profile.name
                    );
                    return Err(fdo::Error::Failed(format!(
                        "backup export aborted — required secret '{label}' for profile '{}' is missing from secret store",
                        profile.name
                    )));
                }
            }
        }
        for key in &ssh_keys {
            let label = key.private_key_ref.label();
            if !all_secrets.contains_key(label) {
                error!(
                    "export_all: required private key secret '{label}' missing for SSH key '{}'",
                    key.name
                );
                return Err(fdo::Error::Failed(format!(
                    "backup export aborted — required private key secret '{label}' for SSH key '{}' is missing from secret store",
                    key.name
                )));
            }
        }

        // GUI settings (theme, API keys, RDP preference, etc.).
        let gui_settings = {
            let home = std::env::var("HOME").unwrap_or_default();
            let paths = [
                std::env::var("XDG_CONFIG_HOME")
                    .map(|d| std::path::PathBuf::from(d).join("supermgr/settings.json"))
                    .ok(),
                if home.is_empty() {
                    Some(std::path::PathBuf::from("/etc/supermgrd/gui-settings.json"))
                } else {
                    Some(std::path::PathBuf::from(format!(
                        "{home}/.config/supermgr/settings.json"
                    )))
                },
            ];
            let mut settings_json = serde_json::Value::Null;
            for p in paths.iter().flatten() {
                if let Ok(text) = std::fs::read_to_string(p) {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                        settings_json = val;
                        break;
                    }
                }
            }
            settings_json
        };

        // FortiGate config backups.
        let mut config_backups: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        let backup_dir = std::path::Path::new("/etc/supermgrd/backups");
        if backup_dir.is_dir() {
            if let Ok(entries) = std::fs::read_dir(backup_dir) {
                for entry in entries.flatten() {
                    if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                        continue;
                    }
                    if let Ok(name) = entry.file_name().into_string() {
                        if name.ends_with(".conf") {
                            if let Ok(content) = std::fs::read_to_string(entry.path()) {
                                config_backups.insert(name, content);
                            }
                        }
                    }
                }
            }
        }

        // Build the shared PortableBackup type rather than an ad-hoc
        // json!{}. This is the anti-drift lock: if the format struct in
        // supermgr-core changes, this stops compiling, so the Linux
        // export can't silently diverge from what the macOS side reads.
        let backup = PortableBackup {
            version: supermgr_core::backup::BACKUP_VERSION,
            exported_at: chrono::Utc::now().to_rfc3339(),
            profiles,
            ssh_keys,
            hosts,
            customers,
            secrets: all_secrets,
            gui_settings,
            config_backups,
        };

        serde_json::to_string_pretty(&backup)
            .map_err(|e| fdo::Error::Failed(format!("JSON serialisation failed: {e}")))
    }

    /// Validated, atomic-or-rollback backup import helper (`P2-37`).
    async fn import_all_inner(&self, data: &str) -> fdo::Result<String> {
        let backup: PortableBackup = serde_json::from_str(data)
            .map_err(|e| fdo::Error::InvalidArgs(format!("invalid JSON: {e}")))?;
        let backup = prepare_backup_import(backup)
            .map_err(|e| fdo::Error::InvalidArgs(format!("invalid backup: {e}")))?;

        // Snapshot target directories and existing customer records so we can
        // validate + serialise EVERY entity before mutating disk or memory.
        let (profile_dir, ssh_key_dir, host_dir, customer_dir, existing_customers) = {
            let state = self.state.lock().await;
            (
                state.profile_dir.clone(),
                state.ssh_key_dir.clone(),
                state.host_dir.clone(),
                state.customer_dir.clone(),
                state.customers.clone(),
            )
        };

        let mut merged_customers: Vec<(Customer, Option<Vec<u8>>)> =
            Vec::with_capacity(backup.customers.len());
        for customer in backup.customers {
            let prev_bytes =
                std::fs::read(customer_dir.join(format!("{}.toml", customer.slug))).ok();
            let merged = if let Some(existing) = existing_customers.get(&customer.slug) {
                let mut merged = existing.clone();
                for imported_site in customer.sites {
                    if let Some(site) = merged.sites.iter_mut().find(|s| s.id == imported_site.id) {
                        for host_id in imported_site.host_ids {
                            if !site.host_ids.contains(&host_id) {
                                site.host_ids.push(host_id);
                            }
                        }
                    } else {
                        merged.sites.push(imported_site);
                    }
                }
                merged
            } else {
                customer
            };
            merged
                .validate()
                .map_err(|e| fdo::Error::InvalidArgs(format!("invalid merged customer: {e}")))?;
            merged_customers.push((merged, prev_bytes));
        }

        // Pre-serialise every entity before touching disk so serialisation errors
        // never leave partial state (`P2-37`).
        let mut staged_writes: Vec<(PathBuf, Vec<u8>, Option<Vec<u8>>)> = Vec::new();
        for profile in &backup.profiles {
            let text = toml::to_string_pretty(profile).map_err(|e| {
                fdo::Error::Failed(format!("serialise profile '{}': {e}", profile.name))
            })?;
            staged_writes.push((
                profile_dir.join(format!("{}.toml", profile.id)),
                text.into_bytes(),
                None,
            ));
        }
        for key in &backup.ssh_keys {
            let text = toml::to_string_pretty(key).map_err(|e| {
                fdo::Error::Failed(format!("serialise SSH key '{}': {e}", key.name))
            })?;
            staged_writes.push((
                ssh_key_dir.join(format!("{}.toml", key.id)),
                text.into_bytes(),
                None,
            ));
        }
        for host in &backup.hosts {
            let text = toml::to_string_pretty(host).map_err(|e| {
                fdo::Error::Failed(format!("serialise SSH host '{}': {e}", host.label))
            })?;
            staged_writes.push((
                host_dir.join(format!("{}.toml", host.id)),
                text.into_bytes(),
                None,
            ));
        }
        for (customer, prev_bytes) in &merged_customers {
            let text = toml::to_string_pretty(customer).map_err(|e| {
                fdo::Error::Failed(format!(
                    "serialise customer '{}': {e}",
                    customer.display_name
                ))
            })?;
            staged_writes.push((
                customer_dir.join(format!("{}.toml", customer.slug)),
                text.into_bytes(),
                prev_bytes.clone(),
            ));
        }

        let rollback_files = |written: &[(PathBuf, Option<Vec<u8>>)]| {
            for (path, prev) in written.iter().rev() {
                match prev {
                    Some(bytes) => {
                        let _ = crate::secure_file::write_private_atomic(path, bytes);
                    }
                    None => {
                        let _ = std::fs::remove_file(path);
                    }
                }
            }
        };

        let mut written_files: Vec<(PathBuf, Option<Vec<u8>>)> =
            Vec::with_capacity(staged_writes.len());
        for (path, bytes, prev_bytes) in staged_writes {
            if let Err(e) = crate::secure_file::write_private_atomic(&path, &bytes) {
                error!(
                    "import_all: failed writing {} (rolling back import): {e}",
                    path.display()
                );
                rollback_files(&written_files);
                return Err(fdo::Error::Failed(format!(
                    "backup import failed while writing {}: {e}",
                    path.display()
                )));
            }
            written_files.push((path, prev_bytes));
        }

        // Import all credentials in one atomic secrets-file update and refuse
        // collisions. Roll back written entity files if secret import fails (`P2-37`).
        if let Err(e) = secrets::import_secrets_raw(&backup.secrets).await {
            error!("import_all: secret store import failed (rolling back files): {e}");
            rollback_files(&written_files);
            return Err(fdo::Error::Failed(format!("restore secrets: {e}")));
        }
        let imported_secrets = backup.secrets.len() as u32;

        let imported_profiles = backup.profiles.len() as u32;
        let imported_keys = backup.ssh_keys.len() as u32;
        let imported_hosts = backup.hosts.len() as u32;
        let imported_customers = merged_customers.len() as u32;

        {
            let mut state = self.state.lock().await;
            for profile in backup.profiles {
                info!(
                    "import_all: imported profile '{}' as {}",
                    profile.name, profile.id
                );
                state.profiles.insert(profile.id, profile);
            }
            for key in backup.ssh_keys {
                info!("import_all: imported SSH key '{}' as {}", key.name, key.id);
                state.ssh_keys.insert(key.id, key);
            }
            for host in backup.hosts {
                info!(
                    "import_all: imported SSH host '{}' as {}",
                    host.label, host.id
                );
                state.hosts.insert(host.id, host);
            }
            for (customer, _) in merged_customers {
                state.customers.insert(customer.slug.clone(), customer);
            }
        }

        if imported_secrets > 0 {
            info!("import_all: restored {imported_secrets} secret(s)");
        }

        // --- GUI settings ---
        let mut restored_settings = false;
        if !backup.gui_settings.is_null() {
            let home = std::env::var("HOME").unwrap_or_default();
            let config_dir =
                std::env::var("XDG_CONFIG_HOME").unwrap_or_else(|_| format!("{home}/.config"));
            let path = PathBuf::from(format!("{config_dir}/supermgr/settings.json"));
            let text = serde_json::to_vec_pretty(&backup.gui_settings)
                .map_err(|e| fdo::Error::Failed(format!("serialise GUI settings: {e}")))?;
            crate::secure_file::write_private_atomic(&path, &text)
                .map_err(|e| fdo::Error::Failed(format!("restore GUI settings: {e}")))?;
            info!("import_all: restored GUI settings to {}", path.display());
            restored_settings = true;
        }

        // --- FortiGate config backups ---
        let mut restored_backups: u32 = 0;
        if !backup.config_backups.is_empty() {
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt as _;

            let backup_dir = std::path::Path::new("/etc/supermgrd/backups");
            for filename in backup.config_backups.keys() {
                if filename.is_empty()
                    || filename.contains('/')
                    || filename.contains('\\')
                    || filename.contains("..")
                    || filename.chars().any(char::is_control)
                {
                    return Err(fdo::Error::InvalidArgs(format!(
                        "invalid config backup filename '{filename}'"
                    )));
                }
            }
            let _ = std::fs::create_dir_all(backup_dir);
            for (filename, text) in &backup.config_backups {
                let path = backup_dir.join(filename);
                match std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                {
                    Ok(mut file) => {
                        if file.write_all(text.as_bytes()).is_ok() {
                            restored_backups += 1;
                        } else {
                            let _ = std::fs::remove_file(&path);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => warn!("import_all: could not create '{}': {e}", path.display()),
                }
            }
            if restored_backups > 0 {
                info!("import_all: restored {restored_backups} config backup(s)");
            }
        }

        let summary = serde_json::json!({
            "profiles": imported_profiles,
            "ssh_keys": imported_keys,
            "hosts": imported_hosts,
            "customers": imported_customers,
            "secrets": imported_secrets,
            "settings": restored_settings,
            "config_backups": restored_backups,
        });

        info!(
            "import_all: imported {imported_profiles} profile(s), \
             {imported_keys} SSH key(s), {imported_hosts} SSH host(s), \
             {imported_customers} customer(s), {imported_secrets} secret(s), settings={restored_settings}, \
             {restored_backups} config backup(s)"
        );

        Ok(summary.to_string())
    }
}

#[interface(name = "org.supermgr.Daemon1")]
impl DaemonService {
    // =======================================================================
    // VPN Methods
    // =======================================================================

    /// List all known profiles as a JSON array of [`ProfileSummary`] objects.
    async fn list_profiles(&self) -> fdo::Result<String> {
        let state = self.state.lock().await;
        let summaries: Vec<ProfileSummary> =
            state.profiles.values().map(ProfileSummary::from).collect();
        serde_json::to_string(&summaries)
            .map_err(|e| fdo::Error::Failed(format!("serialisation failed: {e}")))
    }

    /// Initiate a connection for the profile identified by `profile_id`.
    ///
    /// Returns immediately; progress is reported via `StateChanged` signals.
    ///
    /// # Why `ACTION_MANAGE` and not `ACTION_SECRETS`
    ///
    /// This is the Connect button, and `ACTION_SECRETS` is `auth_admin` with
    /// no grace period — deliberately, because each grant *discloses* a
    /// long-lived credential to the caller. Connecting discloses nothing:
    /// the daemon reads the profile's secret, hands it to the VPN backend,
    /// and the caller never sees it. Gating it as a disclosure put an
    /// administrator password prompt on every click, including every retry
    /// after a failed handshake, which is the friction the policy file warns
    /// twice about getting a control switched off.
    ///
    /// `ACTION_MANAGE` is where the policy already documents VPN state
    /// changes belonging, and it is what [`Self::disconnect`] uses — the two
    /// halves of the same toggle should not sit at different levels. Its
    /// `auth_admin_keep` still means an unprivileged local account cannot
    /// silently bring up an administrator's tunnel: somebody authenticates
    /// once per active session, and reconnect attempts within it do not
    /// re-prompt.
    async fn connect(
        &self,
        #[zbus(signal_emitter)] ctx: SignalEmitter<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        profile_id: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let id = Uuid::parse_str(profile_id)
            .map_err(|_| fdo::Error::InvalidArgs(format!("invalid UUID: {profile_id}")))?;

        let profile = {
            let state = self.state.lock().await;

            if !state.vpn_state.is_idle() {
                return Err(fdo::Error::Failed(
                    "another connection is already active or in progress".into(),
                ));
            }

            state
                .profiles
                .get(&id)
                .ok_or_else(|| fdo::Error::UnknownObject(format!("profile {id} not found")))?
                .clone()
        };

        let caller = crate::audit::AuditCaller::from_dbus(conn, &hdr).await;
        connect_profile_with_caller(profile, Arc::clone(&self.state), Some(ctx), caller).await
    }

    /// Tear down the active tunnel (or cancel an in-flight connection and lift any retained kill switch).
    async fn disconnect(
        &self,
        #[zbus(signal_emitter)] ctx: SignalEmitter<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let target_id = {
            let state = self.state.lock().await;
            state
                .vpn_state
                .profile_id()
                .map(|id| id.to_string())
                .unwrap_or_else(|| "-".to_owned())
        };
        audit_dbus(conn, &hdr, "VPN_DISCONNECT", &target_id, "ok").await;
        disconnect_vpn_session(Arc::clone(&self.state), Some(ctx)).await
    }

    /// Return the current VPN state as a JSON string.
    async fn get_status(&self) -> fdo::Result<String> {
        let state = self.state.lock().await;
        state_to_json(&state.vpn_state)
            .map_err(|e| fdo::Error::Failed(format!("serialisation failed: {e}")))
    }

    /// Return the most recent log lines captured by the ring-buffer tracing layer.
    ///
    /// Returns up to 500 lines, oldest first.  Each line is a pre-formatted
    /// string of the form `[HH:MM:SS] LEVEL target: message`.
    async fn get_logs(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
    ) -> fdo::Result<Vec<String>> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let buf = self
            .log_buffer
            .lock()
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        Ok(buf.iter().cloned().collect())
    }

    /// Clear the in-memory log buffer.
    async fn clear_logs(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let mut buf = self
            .log_buffer
            .lock()
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        buf.clear();
        Ok(())
    }

    /// Dynamically change the daemon's tracing log level at runtime.
    ///
    /// `level` is a tracing filter directive, e.g. `"error"`, `"warn"`,
    /// `"info"`, `"debug"`, or `"trace"`.
    async fn set_log_level(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        level: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        info!("set_log_level: changing to '{level}'");
        (self.set_log_level)(level).map_err(fdo::Error::Failed)
    }

    // =======================================================================
    // Webhook / notification methods
    // =======================================================================

    /// Configure webhook notifications and persist atomically (`0600`, `P2-38`).
    ///
    /// `url` is the incoming-webhook URL (empty string to disable).
    /// `on_host_down` and `on_vpn_disconnect` control which events fire.
    async fn set_webhook(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        url: String,
        on_host_down: bool,
        on_vpn_disconnect: bool,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let trimmed = url.trim().to_owned();
        validate_webhook_url(&trimmed).map_err(fdo::Error::InvalidArgs)?;

        let persisted = PersistedWebhookConfig {
            url: trimmed.clone(),
            on_host_down,
            on_vpn_disconnect,
        };

        let mut state = self.state.lock().await;
        save_persisted_webhook(&state.webhook_config_path(), &persisted)
            .map_err(|e| fdo::Error::Failed(format!("failed to persist webhook config: {e}")))?;
        state.webhook_url = trimmed;
        state.webhook_on_host_down = on_host_down;
        state.webhook_on_vpn_disconnect = on_vpn_disconnect;
        info!(
            "webhook config updated: url={}, host_down={}, vpn_disconnect={}",
            if state.webhook_url.is_empty() {
                "(disabled)"
            } else {
                "(set)"
            },
            state.webhook_on_host_down,
            state.webhook_on_vpn_disconnect,
        );
        drop(state);
        audit_dbus(conn, &hdr, "SET_WEBHOOK", "webhook", "ok").await;
        Ok(())
    }

    /// Return the current webhook configuration as JSON.
    ///
    /// ```json
    /// {"url":"https://...","on_host_down":true,"on_vpn_disconnect":false}
    /// ```
    async fn get_webhook_config(
        &self,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> fdo::Result<String> {
        // The webhook URL is a credential: Slack/Discord/generic webhook URLs
        // carry an embedded token, and anyone who can read it can post as the
        // service. `set_webhook` already redacts it to "(set)" in the log for
        // exactly this reason — but this method handed it back raw to any local
        // caller. Guard it with the same secrets action as the other
        // credential reads. No UX cost: nothing calls this (the GUI edits from
        // its own local settings), so it was pure attack surface.
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_SECRETS).await?;
        let state = self.state.lock().await;
        let obj = serde_json::json!({
            "url": state.webhook_url,
            "on_host_down": state.webhook_on_host_down,
            "on_vpn_disconnect": state.webhook_on_vpn_disconnect,
        });
        serde_json::to_string(&obj)
            .map_err(|e| fdo::Error::Failed(format!("serialisation failed: {e}")))
    }

    /// Send a real HTTP POST test event to the configured webhook URL (`P2-38`).
    ///
    /// Returns `"ok"` on HTTP 2xx or an error if no URL is configured, the URL
    /// fails validation, or the endpoint fails / returns non-2xx.
    async fn test_webhook(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let url = {
            let state = self.state.lock().await;
            state.webhook_url.clone()
        };
        if url.is_empty() {
            return Err(fdo::Error::Failed("no webhook URL configured".into()));
        }
        post_webhook(
            &url,
            "SuperManager: webhook test — if you see this, notifications are working!",
        )
        .await
        .map_err(fdo::Error::Failed)?;
        Ok("ok".into())
    }

    /// Return live tunnel statistics as a compact JSON object.
    ///
    /// JSON shape:
    /// ```json
    /// {"bytes_sent": 0, "bytes_received": 0, "last_handshake_secs": 0}
    /// ```
    ///
    /// `last_handshake_secs` is a Unix epoch timestamp (seconds since
    /// 1970-01-01 UTC); `0` means no handshake has been observed yet.
    /// All fields are zero when no tunnel is active.
    ///
    /// Stats are gathered by summing `peer.stats.tx_bytes` / `rx_bytes` across
    /// all WireGuard peers and taking the most recent `last_handshake_time`.
    async fn get_stats(&self) -> fdo::Result<String> {
        let backend = {
            let state = self.state.lock().await;
            state.active_backend.clone()
        };

        let (bytes_sent, bytes_received, last_handshake_secs): (u64, u64, u64) = match backend {
            None => (0, 0, 0),
            Some(b) => match b.status().await {
                Ok(BackendStatus::Active { stats, .. }) => {
                    let lhs = stats
                        .last_handshake
                        .map(|dt| dt.timestamp().max(0) as u64)
                        .unwrap_or(0);
                    (stats.bytes_sent, stats.bytes_received, lhs)
                }
                _ => (0, 0, 0),
            },
        };

        Ok(format!(
            "{{\"bytes_sent\":{bytes_sent},\
              \"bytes_received\":{bytes_received},\
              \"last_handshake_secs\":{last_handshake_secs}}}"
        ))
    }

    /// Import a WireGuard `.conf` file.
    ///
    /// `conf_text` is the raw `.conf` file contents; `name` is the desired
    /// display name.  Returns the new profile's UUID string on success.
    ///
    /// Every error path emits a `tracing::error!` so that nothing fails
    /// silently in the daemon log.
    async fn import_wireguard(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        conf_text: &str,
        name: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        info!("import_wireguard called, len={}", conf_text.len());

        let name = name.trim();
        if name.is_empty() {
            return Err(fdo::Error::InvalidArgs("name must not be empty".into()));
        }

        // Generate the profile UUID first so the keyring secret label and the
        // on-disk profile file share the same identifier.
        let profile_id = Uuid::new_v4();
        let secret_label = format!("supermgr/wg/{}", profile_id.simple());

        info!(
            "import_wireguard: parsing conf for profile '{}', id={}, label={}",
            name, profile_id, secret_label
        );

        // --- Validate format before parsing ---------------------------------
        // Give a clear error when the user uploads a non-WireGuard file.
        {
            let active: Vec<&str> = conf_text
                .lines()
                .map(str::trim)
                .filter(|l| !l.starts_with('#') && !l.is_empty())
                .collect();
            let is_wg = active.contains(&"[Interface]");
            let looks_like_ovpn = active.iter().any(|l| {
                let lc = l.to_ascii_lowercase();
                lc == "client" || lc.starts_with("remote ") || lc.starts_with("dev tun")
            });
            if !is_wg {
                let hint = if looks_like_ovpn {
                    " — this looks like an OpenVPN config; use 'Import OpenVPN' instead"
                } else {
                    " — expected a WireGuard .conf with an [Interface] section"
                };
                error!(
                    "import_wireguard: not a WireGuard config for '{}'{}",
                    name, hint
                );
                return Err(fdo::Error::InvalidArgs(format!(
                    "not a valid WireGuard config{hint}"
                )));
            }
        }

        // --- Parse the .conf text -------------------------------------------
        let (wg_cfg, raw_key, psks) =
            import_wireguard_conf(conf_text, &secret_label).map_err(|e| {
                error!(
                    "import_wireguard: .conf parse failed for '{}': {:#}",
                    name, e
                );
                fdo::Error::Failed(format!("WireGuard import failed: {e}"))
            })?;

        info!(
            "import_wireguard: parsed ok — {} peer(s), {} address(es)",
            wg_cfg.peers.len(),
            wg_cfg.addresses.len()
        );

        // --- Store the private key in the secrets file ----------------------
        let raw_key_str = raw_key.take();

        secrets::store_secret(&secret_label, raw_key_str.as_bytes())
            .await
            .map_err(|e| {
                error!(
                    "import_wireguard: secrets store failed for '{}' ({}): {:#}",
                    name, profile_id, e
                );
                fdo::Error::Failed(format!("secrets store failed: {e}"))
            })?;

        info!(
            "import_wireguard: private key for '{}' stored under '{}'",
            name, secret_label
        );

        // --- Store any pre-shared keys in the secrets file ------------------
        for (psk_label, psk_value) in &psks {
            secrets::store_secret(psk_label, psk_value.as_bytes())
                .await
                .map_err(|e| {
                    error!(
                        "import_wireguard: secrets store for PSK '{}': {:#}",
                        psk_label, e
                    );
                    fdo::Error::Failed(format!("secrets store failed for PSK: {e}"))
                })?;
        }
        info!(
            "import_wireguard: stored {} PSK(s) for '{}'",
            psks.len(),
            name
        );

        // --- Build the Profile (no secrets on disk) -------------------------
        let profile = Profile {
            id: profile_id,
            name: name.to_owned(),
            auto_connect: false,
            full_tunnel: true,
            last_connected_at: None,
            kill_switch: false,
            push_dns: false,
            customer: String::new(),
            config: ProfileConfig::WireGuard(wg_cfg),
            updated_at: chrono::Utc::now(),
        };
        let id_str = profile.id.to_string();

        // --- Ensure the profile directory exists ----------------------------
        let profile_dir = {
            let state = self.state.lock().await;
            state.profile_dir.clone()
        };

        info!(
            "import_wireguard: ensuring profile dir {}",
            profile_dir.display()
        );

        tokio::fs::create_dir_all(&profile_dir).await.map_err(|e| {
            error!(
                "import_wireguard: failed to create profile directory {}: {:#}",
                profile_dir.display(),
                e
            );
            fdo::Error::Failed(format!(
                "create profile directory {}: {e}",
                profile_dir.display()
            ))
        })?;

        // --- Persist and register the profile -------------------------------
        {
            let mut state = self.state.lock().await;
            state.save_profile(&profile).map_err(|e| {
                error!(
                    "import_wireguard: failed to save profile '{}' ({}) to {}: {:#}",
                    name,
                    profile.id,
                    state.profile_dir.display(),
                    e
                );
                fdo::Error::Failed(format!("save failed: {e}"))
            })?;
            state.profiles.insert(profile.id, profile);
        }

        info!(
            "import_wireguard: successfully imported profile '{}' -> {}",
            name, id_str
        );
        Ok(id_str)
    }

    /// Create and persist a FortiGate IPsec/IKEv2 profile.
    ///
    /// Returns the new profile's UUID string.
    async fn import_fortigate(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        name: String,
        host: String,
        username: String,
        password: String,
        psk: String,
        dns_servers: String,
        local_id: String,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let profile_id = Uuid::new_v4();

        let name = name.trim().to_string();
        let host = sanitize_fortigate_host(&host);
        let username = username.trim().to_string();
        let dns_servers = parse_dns_server_list(&dns_servers);

        info!(
            "import_fortigate: creating profile '{}' for host '{}', user '{}', \
             user-supplied DNS servers: {}",
            name,
            host,
            username,
            dns_servers.len()
        );

        if host.is_empty() {
            return Err(fdo::Error::InvalidArgs("host must not be empty".into()));
        }
        supermgr_core::sanitize::validate_host_or_ip(&host)
            .map_err(|e| fdo::Error::InvalidArgs(format!("invalid FortiGate host: {e}")))?;
        if username.is_empty() || username.chars().any(char::is_control) {
            return Err(fdo::Error::InvalidArgs(
                "username must be non-empty and contain no control characters".into(),
            ));
        }

        // --- Store credentials in the secrets file --------------------------
        let pw_label = format!("supermgr/fg/{}/password", profile_id.simple());
        let psk_label = format!("supermgr/fg/{}/psk", profile_id.simple());

        secrets::store_secret(&pw_label, password.as_bytes())
            .await
            .map_err(|e| {
                error!(
                    "import_fortigate: secrets store for password '{}': {:#}",
                    pw_label, e
                );
                fdo::Error::Failed(format!("secrets store failed for password: {e}"))
            })?;
        secrets::store_secret(&psk_label, psk.as_bytes())
            .await
            .map_err(|e| {
                error!(
                    "import_fortigate: secrets store for PSK '{}': {:#}",
                    psk_label, e
                );
                fdo::Error::Failed(format!("secrets store failed for PSK: {e}"))
            })?;

        info!(
            "import_fortigate: credentials for '{}' stored ('{}', '{}')",
            name, pw_label, psk_label
        );

        let fg_cfg = FortiGateConfig {
            host,
            username,
            password: SecretRef::new(pw_label),
            psk: SecretRef::new(psk_label),
            dns_servers,
            routes: Vec::new(),
            // Trimmed here rather than at the swanctl template so the stored
            // profile is what the operator will see echoed back in the editor.
            local_id: local_id.trim().to_owned(),
        };

        let profile = Profile {
            id: profile_id,
            name: name.clone(),
            auto_connect: false,
            full_tunnel: true,
            last_connected_at: None,
            kill_switch: false,
            push_dns: false,
            customer: String::new(),
            config: ProfileConfig::FortiGate(fg_cfg),
            updated_at: chrono::Utc::now(),
        };
        let id_str = profile.id.to_string();

        let profile_dir = {
            let state = self.state.lock().await;
            state.profile_dir.clone()
        };

        tokio::fs::create_dir_all(&profile_dir).await.map_err(|e| {
            error!(
                "import_fortigate: create_dir_all {}: {:#}",
                profile_dir.display(),
                e
            );
            fdo::Error::Failed(format!("create profile directory: {e}"))
        })?;

        {
            let mut state = self.state.lock().await;
            state.save_profile(&profile).map_err(|e| {
                error!("import_fortigate: save_profile '{}': {:#}", name, e);
                fdo::Error::Failed(format!("save failed: {e}"))
            })?;
            state.profiles.insert(profile.id, profile);
        }

        info!(
            "import_fortigate: profile '{}' persisted -> {}",
            name, id_str
        );
        Ok(id_str)
    }

    /// Import an OpenVPN `.ovpn` configuration file.
    ///
    /// `conf_text` is the raw `.ovpn` file contents; `name` is the desired
    /// display name.  Returns the new profile's UUID string on success.
    ///
    /// The config file is written to the daemon's ovpn directory at
    /// `/etc/supermgrd/ovpn/<uuid>.ovpn` (or the XDG equivalent for non-root).
    ///
    /// `username` and `password` are optional — pass empty strings if the
    /// configuration does not require user authentication (e.g. certificate-only).
    async fn import_openvpn(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        conf_text: &str,
        name: &str,
        username: &str,
        password: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let name = name.trim();
        let username = username.trim();
        if name.is_empty() {
            return Err(fdo::Error::InvalidArgs("name must not be empty".into()));
        }
        if username.chars().any(char::is_control)
            || password.chars().any(char::is_control)
            || username.to_ascii_lowercase().contains("</auth-user-pass>")
            || password.to_ascii_lowercase().contains("</auth-user-pass>")
        {
            return Err(fdo::Error::InvalidArgs(
                "OpenVPN username/password must not contain control characters or closing tags"
                    .into(),
            ));
        }

        info!("import_openvpn called for profile '{}'", name);

        // Validate the config text before touching the filesystem.
        // This gives an immediate, descriptive error when the user accidentally
        // uploads a WireGuard conf, an SSH key, or an OpenVPN server config.
        supermgr_core::vpn::import::validate_ovpn_config(conf_text).map_err(|e| {
            error!("import_openvpn: validation failed for '{}': {}", name, e);
            fdo::Error::InvalidArgs(format!("OpenVPN config validation failed: {e}"))
        })?;

        let profile_id = Uuid::new_v4();

        // Determine the ovpn config directory (sibling of profile_dir named "ovpn").
        let ovpn_dir = {
            let state = self.state.lock().await;
            state
                .profile_dir
                .parent()
                .unwrap_or(&state.profile_dir)
                .join("ovpn")
        };

        tokio::fs::create_dir_all(&ovpn_dir)
            .await
            .map_err(|e| fdo::Error::Failed(format!("create ovpn directory: {e}")))?;

        let config_path = ovpn_dir.join(format!("{}.ovpn", profile_id));
        let config_path_str = config_path.to_string_lossy().into_owned();

        tokio::fs::write(&config_path, conf_text)
            .await
            .map_err(|e| fdo::Error::Failed(format!("write ovpn config: {e}")))?;

        info!("import_openvpn: wrote config to {}", config_path_str);

        // Store password in keyring if provided.
        let (opt_username, opt_password) = if !username.is_empty() && !password.is_empty() {
            let pw_label = format!("supermgr/ovpn/{}/password", profile_id.simple());
            secrets::store_secret(&pw_label, password.as_bytes())
                .await
                .map_err(|e| {
                    fdo::Error::Failed(format!("secrets store failed for OpenVPN password: {e}"))
                })?;
            info!("import_openvpn: credentials stored for '{}'", name);
            (Some(username.to_owned()), Some(SecretRef::new(pw_label)))
        } else {
            (None, None)
        };

        let profile = Profile {
            id: profile_id,
            name: name.to_owned(),
            auto_connect: false,
            full_tunnel: true,
            last_connected_at: None,
            kill_switch: false,
            push_dns: false,
            customer: String::new(),
            config: ProfileConfig::OpenVpn(OpenVpnConfig {
                config_file: config_path_str,
                username: opt_username,
                password: opt_password,
            }),
            updated_at: chrono::Utc::now(),
        };
        let id_str = profile.id.to_string();

        let profile_dir = {
            let state = self.state.lock().await;
            state.profile_dir.clone()
        };

        tokio::fs::create_dir_all(&profile_dir)
            .await
            .map_err(|e| fdo::Error::Failed(format!("create profile directory: {e}")))?;

        {
            let mut state = self.state.lock().await;
            state
                .save_profile(&profile)
                .map_err(|e| fdo::Error::Failed(format!("save failed: {e}")))?;
            state.profiles.insert(profile.id, profile);
        }

        info!("import_openvpn: profile '{}' created -> {}", name, id_str);
        Ok(id_str)
    }

    /// Import a TOML configuration file.
    ///
    /// Detects whether the TOML represents a VPN profile, SSH key, or SSH host
    /// based on its contents and imports it accordingly.  Returns a JSON object
    /// with `{ "type": "vpn"|"ssh_key"|"ssh_host", "id": "<uuid>" }`.
    async fn import_toml(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        toml_text: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        use base64::Engine as _;

        // --- Parse into a generic TOML table to detect type -----------------
        let table: toml::map::Map<String, toml::Value> = toml::from_str(toml_text)
            .map_err(|e| fdo::Error::InvalidArgs(format!("invalid TOML: {e}")))?;

        if table.contains_key("config") {
            // ── VPN profile ────────────────────────────────────────────────
            let mut profile: Profile = toml::from_str(toml_text)
                .map_err(|e| fdo::Error::InvalidArgs(format!("invalid VPN profile TOML: {e}")))?;

            let original_name = profile.name.clone();

            // VPN-Manager compat: plaintext_private_key in [config].
            let plaintext_key = table
                .get("config")
                .and_then(|c| c.as_table())
                .and_then(|c| c.get("plaintext_private_key"))
                .and_then(|v| v.as_str())
                .map(String::from);

            let new_id = Uuid::new_v4();
            profile.id = new_id;
            profile.updated_at = chrono::Utc::now();

            // Never follow caller-supplied SecretRef labels into the daemon's
            // secret store: a crafted TOML could otherwise copy another
            // entity's secret into a newly imported profile or SSH key.
            match profile.config {
                ProfileConfig::WireGuard(ref mut wg) => {
                    let new_label = format!("supermgr/wg/{}/privkey", new_id.simple());

                    if let Some(ref ptk) = plaintext_key {
                        let raw = base64::engine::general_purpose::STANDARD
                            .decode(ptk)
                            .map_err(|e| {
                                fdo::Error::Failed(format!("base64 decode private key: {e}"))
                            })?;
                        secrets::store_secret(&new_label, &raw)
                            .await
                            .map_err(|e| fdo::Error::Failed(format!("store secret: {e}")))?;
                    } else {
                        warn!(
                            "import_toml: imported WireGuard profile '{}' without inline private_key; secret must be set explicitly",
                            original_name
                        );
                    }
                    wg.private_key = SecretRef::new(new_label);

                    for peer in &mut wg.peers {
                        peer.preshared_key = None;
                    }
                }
                ProfileConfig::FortiGate(ref mut fg) => {
                    supermgr_core::sanitize::validate_host_or_ip(&fg.host).map_err(|e| {
                        fdo::Error::InvalidArgs(format!("invalid FortiGate host: {e}"))
                    })?;
                    if fg.username.trim().is_empty() || fg.username.chars().any(char::is_control) {
                        return Err(fdo::Error::InvalidArgs(
                            "invalid FortiGate username: must be non-empty and contain no control characters".into(),
                        ));
                    }

                    fg.password =
                        SecretRef::new(format!("supermgr/fg/{}/password", new_id.simple()));
                    fg.psk = SecretRef::new(format!("supermgr/fg/{}/psk", new_id.simple()));
                }
                ProfileConfig::OpenVpn(_) => {
                    return Err(fdo::Error::InvalidArgs(
                        "OpenVPN profiles with external config_file paths cannot be imported via \
                         import_toml — use import_openvpn with the .ovpn configuration text instead"
                            .into(),
                    ));
                }
                ProfileConfig::AzureVpn(ref az) => {
                    supermgr_core::sanitize::validate_host_or_ip(&az.gateway_fqdn).map_err(
                        |e| fdo::Error::InvalidArgs(format!("invalid Azure gateway FQDN: {e}")),
                    )?;
                    supermgr_core::sanitize::validate_safe_ident(&az.tenant_id, "tenant_id")
                        .map_err(|e| {
                            fdo::Error::InvalidArgs(format!("invalid Azure tenant_id: {e}"))
                        })?;
                    supermgr_core::sanitize::validate_safe_ident(&az.client_id, "client_id")
                        .map_err(|e| {
                            fdo::Error::InvalidArgs(format!("invalid Azure client_id: {e}"))
                        })?;
                    if az.ca_cert_pem.to_ascii_lowercase().contains("</ca>") {
                        return Err(fdo::Error::InvalidArgs(
                            "invalid Azure CA certificate: contains closing </ca> tag".into(),
                        ));
                    }
                }
                // Generic has no SecretRef fields or endpoint templates.
                _ => {}
            }

            let mut state = self.state.lock().await;
            std::fs::create_dir_all(&state.profile_dir)
                .map_err(|e| fdo::Error::Failed(format!("create profile dir: {e}")))?;
            state
                .save_profile(&profile)
                .map_err(|e| fdo::Error::Failed(format!("save profile: {e}")))?;
            state.profiles.insert(profile.id, profile);

            info!("import_toml: VPN profile '{}' -> {}", original_name, new_id);
            Ok(serde_json::json!({ "type": "vpn", "id": new_id.to_string() }).to_string())
        } else if table.contains_key("key_type") && table.contains_key("public_key") {
            // ── SSH key ────────────────────────────────────────────────────
            let mut key: SshKey = toml::from_str(toml_text)
                .map_err(|e| fdo::Error::InvalidArgs(format!("invalid SSH key TOML: {e}")))?;

            let new_id = Uuid::new_v4();
            let new_label = format!("supermgr/ssh/{}/privkey", new_id.simple());
            warn!(
                "import_toml: imported SSH key metadata '{}' without copying caller-referenced private_key_ref",
                key.name
            );

            {
                let state = self.state.lock().await;
                if state
                    .ssh_keys
                    .values()
                    .any(|k| k.fingerprint == key.fingerprint)
                {
                    return Err(fdo::Error::Failed(format!(
                        "SSH key with fingerprint {} already exists",
                        key.fingerprint
                    )));
                }
            }

            let name = key.name.clone();
            key.id = new_id;
            key.private_key_ref = SecretRef::new(new_label);
            key.updated_at = chrono::Utc::now();
            key.deployed_to.clear();

            let mut state = self.state.lock().await;
            std::fs::create_dir_all(&state.ssh_key_dir)
                .map_err(|e| fdo::Error::Failed(format!("create ssh key dir: {e}")))?;
            state
                .save_ssh_key(&key)
                .map_err(|e| fdo::Error::Failed(format!("save SSH key: {e}")))?;
            state.ssh_keys.insert(key.id, key);

            info!("import_toml: SSH key '{}' -> {}", name, new_id);
            Ok(serde_json::json!({ "type": "ssh_key", "id": new_id.to_string() }).to_string())
        } else if table.contains_key("hostname") && table.contains_key("auth_method") {
            // ── SSH host ───────────────────────────────────────────────────
            let mut host: Host = toml::from_str(toml_text)
                .map_err(|e| fdo::Error::InvalidArgs(format!("invalid SSH host TOML: {e}")))?;

            // Never accept caller-supplied SecretRef labels on import: a crafted
            // TOML would otherwise attach another entity's secret to this host.
            host.auth_password_ref = None;
            host.auth_cert_ref = None;
            host.api_token_ref = None;
            host.unifi_api_token_ref = None;

            if host.label.trim().is_empty() {
                return Err(fdo::Error::InvalidArgs("host label is required".into()));
            }
            if host.hostname.chars().any(char::is_control) {
                return Err(fdo::Error::InvalidArgs(
                    "invalid hostname: contains control characters".into(),
                ));
            }
            host.hostname = host
                .hostname
                .trim_matches(' ')
                .trim_end_matches('.')
                .to_owned();
            supermgr_core::sanitize::validate_host_or_ip(&host.hostname)
                .map_err(fdo::Error::InvalidArgs)?;
            supermgr_core::sanitize::validate_ssh_username(&host.username)
                .map_err(fdo::Error::InvalidArgs)?;

            let new_id = Uuid::new_v4();
            host.id = new_id;
            let now = chrono::Utc::now();
            host.created_at = now;
            host.updated_at = now;

            let label = host.label.clone();
            let mut state = self.state.lock().await;
            std::fs::create_dir_all(&state.host_dir)
                .map_err(|e| fdo::Error::Failed(format!("create ssh host dir: {e}")))?;
            state
                .save_host(&host)
                .map_err(|e| fdo::Error::Failed(format!("save SSH host: {e}")))?;
            state.hosts.insert(host.id, host);

            info!("import_toml: SSH host '{}' -> {}", label, new_id);
            Ok(serde_json::json!({ "type": "ssh_host", "id": new_id.to_string() }).to_string())
        } else {
            Err(fdo::Error::InvalidArgs(
                "unrecognised TOML config — expected a VPN profile, SSH key, or SSH host".into(),
            ))
        }
    }

    /// Rename a profile by UUID string.
    ///
    /// Updates the display name in memory and rewrites the TOML file on disk.
    /// Fails if the profile UUID is not found.
    async fn rename_profile(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        profile_id: &str,
        new_name: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let id = Uuid::parse_str(profile_id)
            .map_err(|_| fdo::Error::InvalidArgs(format!("invalid UUID: {profile_id}")))?;

        if new_name.trim().is_empty() {
            return Err(fdo::Error::InvalidArgs("name must not be empty".into()));
        }

        let mut state = self.state.lock().await;
        let profile = state
            .profiles
            .get_mut(&id)
            .ok_or_else(|| fdo::Error::UnknownObject(format!("profile {id} not found")))?;

        profile.name = new_name.trim().to_owned();
        profile.updated_at = chrono::Utc::now();

        let profile_clone = profile.clone();
        state
            .save_profile(&profile_clone)
            .map_err(|e| fdo::Error::Failed(format!("save failed: {e}")))?;

        info!("renamed profile {} to '{}'", id, new_name.trim());
        Ok(())
    }

    /// Set the auto_connect flag on a profile and persist it.
    async fn set_auto_connect(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        profile_id: &str,
        auto_connect: bool,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let id = Uuid::parse_str(profile_id)
            .map_err(|_| fdo::Error::InvalidArgs(format!("invalid UUID: {profile_id}")))?;

        let mut state = self.state.lock().await;
        let profile = state
            .profiles
            .get_mut(&id)
            .ok_or_else(|| fdo::Error::UnknownObject(format!("profile {id} not found")))?;

        profile.auto_connect = auto_connect;
        profile.updated_at = chrono::Utc::now();

        let profile_clone = profile.clone();
        state
            .save_profile(&profile_clone)
            .map_err(|e| fdo::Error::Failed(format!("save failed: {e}")))?;

        info!("profile {id}: auto_connect set to {auto_connect}");
        Ok(())
    }

    /// Set the kill_switch flag on a profile and persist it.
    async fn set_kill_switch(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        profile_id: &str,
        enabled: bool,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let id = Uuid::parse_str(profile_id)
            .map_err(|_| fdo::Error::InvalidArgs(format!("invalid UUID: {profile_id}")))?;

        let release_base_dir = {
            let mut state = self.state.lock().await;
            let profile = state
                .profiles
                .get_mut(&id)
                .ok_or_else(|| fdo::Error::UnknownObject(format!("profile {id} not found")))?;

            profile.kill_switch = enabled;
            profile.updated_at = chrono::Utc::now();

            let profile_clone = profile.clone();
            state
                .save_profile(&profile_clone)
                .map_err(|e| fdo::Error::Failed(format!("save failed: {e}")))?;

            if !enabled {
                let owns_kill_switch = state.vpn_state.profile_id() == Some(id)
                    || load_persisted_kill_switch(&state.base_dir)
                        .ok()
                        .flatten()
                        .is_some_and(|p| p.profile_id == id);
                if owns_kill_switch {
                    state.active_kill_switch_mode = None;
                    if matches!(
                        &state.vpn_state,
                        VpnState::Error {
                            profile_id: Some(pid),
                            ..
                        } if *pid == id
                    ) {
                        state.vpn_state = VpnState::Disconnected;
                    }
                    Some(state.base_dir.clone())
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(base_dir) = release_base_dir {
            disable_and_clear_kill_switch(&base_dir).await;
        }

        audit_dbus(
            conn,
            &hdr,
            "SET_KILL_SWITCH",
            &format!("{id} enabled={enabled}"),
            "ok",
        )
        .await;
        info!("profile {id}: kill_switch set to {enabled}");
        Ok(())
    }

    /// Set or clear the customer/tenant tag on a VPN profile.
    ///
    /// Pass an empty string to remove the tag (un-group the profile).
    async fn set_profile_customer(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        profile_id: &str,
        customer: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let id = Uuid::parse_str(profile_id)
            .map_err(|_| fdo::Error::InvalidArgs(format!("invalid UUID: {profile_id}")))?;
        let trimmed = customer.trim().to_owned();

        let mut state = self.state.lock().await;
        let profile = state
            .profiles
            .get_mut(&id)
            .ok_or_else(|| fdo::Error::UnknownObject(format!("profile {id} not found")))?;

        profile.customer = trimmed.clone();
        profile.updated_at = chrono::Utc::now();

        let profile_clone = profile.clone();
        state
            .save_profile(&profile_clone)
            .map_err(|e| fdo::Error::Failed(format!("save failed: {e}")))?;

        info!("profile {id}: customer set to {trimmed:?}");
        Ok(())
    }

    /// Update a FortiGate profile's connection details and credentials.
    async fn update_fortigate(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        profile_id: &str,
        name: &str,
        host: &str,
        username: &str,
        password: &str,
        psk: &str,
        dns_servers: &str,
        local_id: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let id = Uuid::parse_str(profile_id)
            .map_err(|_| fdo::Error::InvalidArgs(format!("invalid UUID: {profile_id}")))?;

        if name.trim().is_empty() {
            return Err(fdo::Error::InvalidArgs("name must not be empty".into()));
        }
        if host.trim().is_empty() {
            return Err(fdo::Error::InvalidArgs("host must not be empty".into()));
        }
        let clean_host = sanitize_fortigate_host(host);
        supermgr_core::sanitize::validate_host_or_ip(&clean_host)
            .map_err(|e| fdo::Error::InvalidArgs(format!("invalid FortiGate host: {e}")))?;
        if username.trim().is_empty() || username.chars().any(char::is_control) {
            return Err(fdo::Error::InvalidArgs(
                "username must be non-empty and contain no control characters".into(),
            ));
        }

        let parsed_dns = parse_dns_server_list(dns_servers);

        let (pw_label, psk_label) = {
            let state = self.state.lock().await;
            let profile = state
                .profiles
                .get(&id)
                .ok_or_else(|| fdo::Error::UnknownObject(format!("profile {id} not found")))?;
            match &profile.config {
                ProfileConfig::FortiGate(fg) => {
                    (fg.password.label().to_owned(), fg.psk.label().to_owned())
                }
                _ => {
                    return Err(fdo::Error::InvalidArgs(
                        "profile is not a FortiGate profile".into(),
                    ))
                }
            }
        };

        // Store secrets outside the DaemonState lock (`P3-12`).
        if !password.is_empty() {
            secrets::store_secret(&pw_label, password.as_bytes())
                .await
                .map_err(|e| fdo::Error::Failed(format!("store password: {e}")))?;
        }
        if !psk.is_empty() {
            secrets::store_secret(&psk_label, psk.as_bytes())
                .await
                .map_err(|e| fdo::Error::Failed(format!("store PSK: {e}")))?;
        }

        let mut state = self.state.lock().await;
        let profile = state
            .profiles
            .get_mut(&id)
            .ok_or_else(|| fdo::Error::UnknownObject(format!("profile {id} not found")))?;
        let fg = match &mut profile.config {
            ProfileConfig::FortiGate(fg) => fg,
            _ => {
                return Err(fdo::Error::InvalidArgs(
                    "profile is not a FortiGate profile".into(),
                ))
            }
        };
        fg.host = clean_host;
        fg.username = username.trim().to_owned();
        fg.dns_servers = parsed_dns;
        // Empty clears it, which is the only way to go back to the default IDi
        // once one has been set. A "leave unchanged on empty" rule here would
        // make the field one-way.
        fg.local_id = local_id.trim().to_owned();

        profile.name = name.trim().to_owned();
        profile.updated_at = chrono::Utc::now();

        let profile_clone = profile.clone();
        state
            .save_profile(&profile_clone)
            .map_err(|e| fdo::Error::Failed(format!("save failed: {e}")))?;

        info!("profile {id}: FortiGate settings updated (host={host}, user={username})");
        Ok(())
    }

    /// Update an OpenVPN profile's username and optionally its password.
    async fn update_openvpn_credentials(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        profile_id: &str,
        username: &str,
        password: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let id = Uuid::parse_str(profile_id)
            .map_err(|_| fdo::Error::InvalidArgs(format!("invalid UUID: {profile_id}")))?;

        let username = username.trim();
        if username.chars().any(char::is_control)
            || password.chars().any(char::is_control)
            || username.to_ascii_lowercase().contains("</auth-user-pass>")
            || password.to_ascii_lowercase().contains("</auth-user-pass>")
        {
            return Err(fdo::Error::InvalidArgs(
                "OpenVPN username/password must not contain control characters or closing tags"
                    .into(),
            ));
        }

        let pw_label = {
            let state = self.state.lock().await;
            let profile = state
                .profiles
                .get(&id)
                .ok_or_else(|| fdo::Error::UnknownObject(format!("profile {id} not found")))?;
            match &profile.config {
                ProfileConfig::OpenVpn(ov) => ov
                    .password
                    .as_ref()
                    .map(|r| r.label().to_owned())
                    .unwrap_or_else(|| format!("supermgr/ovpn/{}/password", id.simple())),
                _ => {
                    return Err(fdo::Error::InvalidArgs(
                        "profile is not an OpenVPN profile".into(),
                    ))
                }
            }
        };

        // Store password outside the DaemonState lock (`P3-12`).
        if !password.is_empty() {
            secrets::store_secret(&pw_label, password.as_bytes())
                .await
                .map_err(|e| fdo::Error::Failed(format!("store password: {e}")))?;
        }

        let mut state = self.state.lock().await;
        let profile = state
            .profiles
            .get_mut(&id)
            .ok_or_else(|| fdo::Error::UnknownObject(format!("profile {id} not found")))?;
        let ov = match &mut profile.config {
            ProfileConfig::OpenVpn(ov) => ov,
            _ => {
                return Err(fdo::Error::InvalidArgs(
                    "profile is not an OpenVPN profile".into(),
                ))
            }
        };
        ov.username = if username.is_empty() {
            None
        } else {
            Some(username.to_owned())
        };
        if !password.is_empty() {
            ov.password = Some(SecretRef::new(pw_label));
        }

        profile.updated_at = chrono::Utc::now();

        let profile_clone = profile.clone();
        state
            .save_profile(&profile_clone)
            .map_err(|e| fdo::Error::Failed(format!("save failed: {e}")))?;

        info!("profile {id}: OpenVPN credentials updated (user={username})");
        Ok(())
    }

    /// Set the full_tunnel flag on a profile and persist it.
    async fn set_full_tunnel(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        profile_id: &str,
        full_tunnel: bool,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let id = Uuid::parse_str(profile_id)
            .map_err(|_| fdo::Error::InvalidArgs(format!("invalid UUID: {profile_id}")))?;

        let mut state = self.state.lock().await;
        let profile = state
            .profiles
            .get_mut(&id)
            .ok_or_else(|| fdo::Error::UnknownObject(format!("profile {id} not found")))?;

        profile.full_tunnel = full_tunnel;
        profile.updated_at = chrono::Utc::now();

        let profile_clone = profile.clone();
        state
            .save_profile(&profile_clone)
            .map_err(|e| fdo::Error::Failed(format!("save failed: {e}")))?;

        info!("profile {id}: full_tunnel set to {full_tunnel}");
        Ok(())
    }

    /// Set the split_routes list for a WireGuard profile and persist it.
    async fn set_split_routes(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        profile_id: &str,
        routes: Vec<String>,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let id = Uuid::parse_str(profile_id)
            .map_err(|_| fdo::Error::InvalidArgs(format!("invalid UUID: {profile_id}")))?;

        let mut state = self.state.lock().await;
        let profile = state
            .profiles
            .get_mut(&id)
            .ok_or_else(|| fdo::Error::UnknownObject(format!("profile {id} not found")))?;

        let parsed: Result<Vec<ipnet::IpNet>, _> =
            routes.iter().map(|r| r.parse::<ipnet::IpNet>()).collect();
        let parsed = parsed.map_err(|e| fdo::Error::InvalidArgs(format!("invalid CIDR: {e}")))?;

        match &mut profile.config {
            ProfileConfig::WireGuard(wg) => wg.split_routes = parsed,
            ProfileConfig::FortiGate(fg) => fg.routes = parsed,
            _ => {
                return Err(fdo::Error::InvalidArgs(
                    "set_split_routes is only supported for WireGuard and FortiGate profiles"
                        .into(),
                ))
            }
        };
        profile.updated_at = chrono::Utc::now();

        let profile_clone = profile.clone();
        state
            .save_profile(&profile_clone)
            .map_err(|e| fdo::Error::Failed(format!("save failed: {e}")))?;

        info!(
            "profile {id}: split_routes updated ({} entries)",
            routes.len()
        );
        Ok(())
    }

    /// Delete a profile by UUID string.
    async fn delete_profile(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        profile_id: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        self.delete_profile_inner(profile_id).await
    }

    /// Rotate the WireGuard private key for the given profile.
    ///
    /// Generates a new key pair, overwrites the stored private key in the
    /// secret service, updates the profile's `updated_at` timestamp, saves
    /// the profile to disk, and returns the new base64-encoded public key.
    async fn rotate_wireguard_key(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        profile_id: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        use wireguard_control::KeyPair;

        let id = Uuid::parse_str(profile_id)
            .map_err(|_| fdo::Error::InvalidArgs(format!("invalid UUID: {profile_id}")))?;

        let secret_label = {
            let state = self.state.lock().await;
            let profile = state
                .profiles
                .get(&id)
                .ok_or_else(|| fdo::Error::UnknownObject(format!("profile {id} not found")))?;

            match &profile.config {
                ProfileConfig::WireGuard(wg) => wg.private_key.label().to_owned(),
                _ => {
                    return Err(fdo::Error::InvalidArgs(
                        "rotate_wireguard_key only applies to WireGuard profiles".into(),
                    ))
                }
            }
        };

        // Generate a new key pair.
        let new_pair = KeyPair::generate();
        let new_private_b64 = new_pair.private.to_base64();
        let new_public_b64 = new_pair.public.to_base64();

        // Store the new private key in the keyring (overwrites existing).
        secrets::store_secret(&secret_label, new_private_b64.as_bytes())
            .await
            .map_err(|e| fdo::Error::Failed(format!("store rotated key: {e}")))?;

        {
            let mut state = self.state.lock().await;
            let profile_clone = {
                let profile = state
                    .profiles
                    .get_mut(&id)
                    .ok_or_else(|| fdo::Error::UnknownObject(format!("profile {id} not found")))?;
                profile.updated_at = chrono::Utc::now();
                profile.clone()
            };
            state
                .save_profile(&profile_clone)
                .map_err(|e| fdo::Error::Failed(format!("save profile after key rotation: {e}")))?;
        }

        info!("profile {id}: WireGuard key rotated; new pubkey = {new_public_b64}");
        Ok(new_public_b64)
    }

    /// Export a profile as a TOML string (secrets replaced by their labels).
    async fn export_profile(
        &self,
        profile_id: &str,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> fdo::Result<String> {
        // `export_all` is guarded; this exports one profile in the same shape
        // (config + SecretRef labels) and was not. A local user could
        // `list_profiles` then export each one, reconstructing the full
        // inventory the export_all guard protects. Same action, so the two
        // export paths now agree.
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_SECRETS).await?;
        let id = Uuid::parse_str(profile_id)
            .map_err(|_| fdo::Error::InvalidArgs(format!("invalid UUID: {profile_id}")))?;

        let state = self.state.lock().await;
        let profile = state
            .profiles
            .get(&id)
            .ok_or_else(|| fdo::Error::UnknownObject(format!("profile {id} not found")))?;

        toml::to_string_pretty(profile)
            .map_err(|e| fdo::Error::Failed(format!("TOML serialisation failed: {e}")))
    }

    /// Import an Azure Point-to-Site VPN profile.
    ///
    /// `azure_xml` is the raw `AzureVPN/azurevpnconfig.xml` content;
    /// `vpn_settings_xml` is `Generic/VpnSettings.xml`.  Both are downloaded
    /// together when you click "Download VPN client" in the Azure portal.
    ///
    /// Returns the new profile's UUID string on success.
    async fn import_azure_vpn(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        azure_xml: &str,
        vpn_settings_xml: &str,
        name: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let name = name.trim();
        if name.is_empty() {
            return Err(fdo::Error::InvalidArgs("name must not be empty".into()));
        }

        info!("import_azure_vpn: parsing config for profile '{name}'");

        let cfg = supermgr_core::vpn::import::parse_azure_xml(azure_xml, vpn_settings_xml)
            .map_err(|e| {
                error!("import_azure_vpn: XML parse error: {e}");
                fdo::Error::InvalidArgs(format!("Azure XML parse error: {e}"))
            })?;

        let profile_id = uuid::Uuid::new_v4();

        let profile = Profile {
            id: profile_id,
            name: name.to_owned(),
            auto_connect: false,
            full_tunnel: true,
            last_connected_at: None,
            kill_switch: false,
            push_dns: false,
            customer: String::new(),
            config: ProfileConfig::AzureVpn(cfg),
            updated_at: chrono::Utc::now(),
        };
        let id_str = profile.id.to_string();

        let profile_dir = {
            let state = self.state.lock().await;
            state.profile_dir.clone()
        };

        tokio::fs::create_dir_all(&profile_dir)
            .await
            .map_err(|e| fdo::Error::Failed(format!("create profile directory: {e}")))?;

        {
            let mut state = self.state.lock().await;
            state.save_profile(&profile).map_err(|e| {
                error!("import_azure_vpn: save_profile '{}': {:#}", name, e);
                fdo::Error::Failed(format!("save failed: {e}"))
            })?;
            state.profiles.insert(profile.id, profile);
        }

        info!("import_azure_vpn: profile '{name}' created -> {id_str}");
        Ok(id_str)
    }

    // =======================================================================
    // SSH Methods
    // =======================================================================

    /// Generate a new SSH key pair of the given type.
    async fn ssh_generate_key(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        key_type: &str,
        name: &str,
        description: &str,
        tags_json: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let kt: SshKeyType = match key_type.to_ascii_lowercase().as_str() {
            "ed25519" | "ssh-ed25519" => SshKeyType::Ed25519,
            "rsa-2048" | "rsa2048" => SshKeyType::Rsa2048,
            "rsa-4096" | "rsa4096" | "rsa" | "ssh-rsa" => SshKeyType::Rsa4096,
            _ => {
                return Err(fdo::Error::InvalidArgs(format!(
                    "unknown key type: {key_type}"
                )))
            }
        };

        let name_owned = name.to_owned();
        let kt_for_gen = kt.clone();
        let generated = tokio::task::spawn_blocking(move || {
            supermgr_core::ssh::keygen::generate_key(kt_for_gen, &name_owned)
        })
        .await
        .map_err(|e| fdo::Error::Failed(format!("key generation task failed: {e}")))?
        .map_err(|e| fdo::Error::Failed(format!("key generation failed: {e}")))?;

        let key_id = Uuid::new_v4();
        let secret_label = format!("supermgr/ssh/{}/privkey", key_id.simple());

        // Store private key in secrets
        crate::secrets::store_secret(&secret_label, generated.private_key_pem.as_bytes())
            .await
            .map_err(|e| fdo::Error::Failed(format!("store secret: {e}")))?;

        let tags: Vec<String> = if tags_json.is_empty() {
            Vec::new()
        } else {
            serde_json::from_str(tags_json).unwrap_or_default()
        };

        let now = chrono::Utc::now();
        let key = SshKey {
            id: key_id,
            name: name.to_owned(),
            description: description.to_owned(),
            key_type: kt,
            public_key: generated.public_key,
            private_key_ref: SecretRef::new(secret_label),
            fingerprint: generated.fingerprint,
            tags,
            deployed_to: Vec::new(),
            created_at: now,
            updated_at: now,
        };

        let id_str = key.id.to_string();
        let mut state = self.state.lock().await;
        tokio::fs::create_dir_all(&state.ssh_key_dir)
            .await
            .map_err(|e| fdo::Error::Failed(format!("create key dir: {e}")))?;
        state
            .save_ssh_key(&key)
            .map_err(|e| fdo::Error::Failed(format!("save key: {e}")))?;
        state.ssh_keys.insert(key.id, key);

        Ok(id_str)
    }

    /// List all SSH keys as a JSON array of summaries.
    async fn ssh_list_keys(&self) -> fdo::Result<String> {
        let state = self.state.lock().await;
        let summaries: Vec<SshKeySummary> = state
            .ssh_keys
            .values()
            .map(|key| {
                let mut summary = SshKeySummary::from(key);
                summary.assigned_host_ids = state
                    .hosts
                    .values()
                    .filter(|host| {
                        matches!(host.auth_method, AuthMethod::Key | AuthMethod::Certificate)
                            && host.auth_key_id == Some(key.id)
                    })
                    .map(|host| host.id)
                    .collect();
                summary.assigned_host_ids.sort();
                summary
            })
            .collect();
        serde_json::to_string(&summaries).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    // =======================================================================
    // Tailscale tailnet listing
    // =======================================================================

    /// List nodes in the local tailnet via `tailscale status --json`.
    ///
    /// Returns a JSON array of [`crate::tailscale::TailscaleNode`] objects.
    /// Errors when the tailscale CLI isn't installed or tailscaled isn't
    /// running — in either case the GUI surfaces the error string verbatim.
    async fn tailscale_list_nodes(&self) -> fdo::Result<String> {
        let nodes = crate::tailscale::list_nodes()
            .await
            .map_err(fdo::Error::Failed)?;
        serde_json::to_string(&nodes)
            .map_err(|e| fdo::Error::Failed(format!("serialise nodes: {e}")))
    }

    async fn tailscale_management(&self) -> fdo::Result<String> {
        serde_json::to_string(&crate::tailscale_management::snapshot().await)
            .map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    async fn tailscale_apply_preferences(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        patch_json: &str,
    ) -> fdo::Result<String> {
        let patch: supermgr_core::tailscale::TailscalePreferencesPatch =
            serde_json::from_str(patch_json).map_err(|e| fdo::Error::InvalidArgs(e.to_string()))?;
        let routing = patch.accept_routes.is_some()
            || patch.exit_node_allow_lan.is_some()
            || patch.advertise_routes.is_some()
            || patch.advertise_exit_node.is_some();
        crate::polkit::authorize(
            conn,
            &hdr,
            if routing {
                crate::polkit::ACTION_TAILSCALE_EXIT_NODE
            } else {
                crate::polkit::ACTION_MANAGE
            },
        )
        .await?;
        crate::tailscale_management::apply(&patch)
            .await
            .map_err(fdo::Error::Failed)
    }

    async fn tailscale_set_running(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        profile_id: &str,
        running: bool,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        crate::tailscale_management::set_running(profile_id, running)
            .await
            .map_err(fdo::Error::Failed)
    }

    async fn tailscale_switch_profile(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        profile_id: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        crate::tailscale_management::switch_profile(profile_id)
            .await
            .map_err(fdo::Error::Failed)
    }

    async fn tailscale_logout(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        profile_id: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        crate::tailscale_management::logout(profile_id)
            .await
            .map_err(fdo::Error::Failed)
    }

    async fn tailscale_ping(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        node_id: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_EXECUTE).await?;
        crate::tailscale_management::ping(node_id)
            .await
            .map_err(fdo::Error::Failed)
    }

    async fn tailscale_begin_login(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        profile_id: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_TAILSCALE_REPAIR).await?;
        let uid = caller_uid(conn, &hdr).await?;
        let attempt = crate::tailscale_accounts::start(profile_id, uid)
            .await
            .map_err(fdo::Error::Failed)?;
        serde_json::to_string(&attempt).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    async fn tailscale_login_status(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        attempt_id: &str,
    ) -> fdo::Result<String> {
        let uid = caller_uid(conn, &hdr).await?;
        let attempt =
            crate::tailscale_accounts::status(attempt_id, uid).map_err(fdo::Error::Failed)?;
        serde_json::to_string(&attempt).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    async fn tailscale_cancel_login(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        attempt_id: &str,
    ) -> fdo::Result<()> {
        let uid = caller_uid(conn, &hdr).await?;
        crate::tailscale_accounts::cancel(attempt_id, uid).map_err(fdo::Error::Failed)
    }

    async fn tailscale_dns_diagnostics(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        profile_id: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_EXECUTE).await?;
        let report = crate::tailscale_diagnostics::diagnose(profile_id)
            .await
            .map_err(fdo::Error::Failed)?;
        serde_json::to_string(&report).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    async fn tailscale_change_exit_node(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        profile_id: &str,
        node_id: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_TAILSCALE_EXIT_NODE).await?;
        crate::tailscale_exit::change(profile_id, node_id)
            .await
            .map_err(fdo::Error::Failed)
    }

    /// Select or clear the Tailscale exit node.
    ///
    /// Authenticated, unlike `connect`: this bus is reachable by every local
    /// account, and an exit node decides where all of this machine's traffic
    /// goes. See `polkit::ACTION_TAILSCALE_EXIT_NODE`.
    async fn tailscale_set_exit_node(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        value: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_TAILSCALE_EXIT_NODE).await?;
        crate::tailscale::set_exit_node(value)
            .await
            .map_err(fdo::Error::Failed)
    }

    /// Diagnose the local Tailscale stack.
    ///
    /// Returns a [`crate::tailscale::TailscaleHealth`] as JSON. Never fails
    /// with a Tailscale problem — those are states in the payload, each with
    /// a remedy the GUI can offer. Ungated for the same reason
    /// `tailscale_list_nodes` is: it reads local state and changes nothing.
    async fn tailscale_health(&self) -> fdo::Result<String> {
        let health = crate::tailscale::health().await;
        serde_json::to_string(&health)
            .map_err(|e| fdo::Error::Failed(format!("serialise health: {e}")))
    }

    /// Bring the Tailscale stack up as far as it can go without a human:
    /// install the package, enable and start tailscaled, `tailscale up` a
    /// stopped backend. Returns a summary of the steps taken.
    ///
    /// Gated: every step changes system state as root. See
    /// `polkit::ACTION_TAILSCALE_REPAIR`.
    async fn tailscale_repair(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_TAILSCALE_REPAIR).await?;
        crate::tailscale::repair().await.map_err(fdo::Error::Failed)
    }

    /// Start an interactive Tailscale login and return the URL to visit.
    ///
    /// May legitimately return an empty string when the control plane is
    /// slow to hand out the URL — it then appears in `TailscaleHealth`'s
    /// `auth_url` shortly, which the GUI polls during a login anyway.
    ///
    /// Gated behind the same action as repair: a login decides which
    /// tailnet — whose tailnet — this machine becomes reachable from.
    async fn tailscale_login(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_TAILSCALE_REPAIR).await?;
        let uid = caller_uid(conn, &hdr).await?;
        if crate::tailscale::health().await.is_running() {
            return Err(fdo::Error::Failed(
                "Already signed in. Use Add account to sign in to another tailnet.".into(),
            ));
        }
        let profiles = crate::tailscale_management::profiles()
            .await
            .map_err(fdo::Error::Failed)?;
        let expected = profiles
            .iter()
            .find(|p| p.selected)
            .map_or("", |p| p.id.as_str());
        let attempt = crate::tailscale_accounts::start(expected, uid)
            .await
            .map_err(fdo::Error::Failed)?;
        for _ in 0..8 {
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
            let view =
                crate::tailscale_accounts::status(&attempt.id, uid).map_err(fdo::Error::Failed)?;
            if !view.auth_url.is_empty() || view.state == "complete" {
                return Ok(view.auth_url);
            }
            if view.state != "waiting" {
                return Err(fdo::Error::Failed(view.message));
            }
        }
        Ok(String::new())
    }

    /// Return a single SSH key as JSON.
    async fn ssh_get_key(&self, key_id: &str) -> fdo::Result<String> {
        let id =
            Uuid::parse_str(key_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;
        let state = self.state.lock().await;
        let key = state
            .ssh_keys
            .get(&id)
            .ok_or_else(|| fdo::Error::UnknownObject("key not found".into()))?;
        serde_json::to_string(key).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    /// Delete an SSH key by UUID.
    async fn ssh_delete_key(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        key_id: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        self.delete_ssh_key_inner(key_id).await
    }

    /// Export the public key in OpenSSH authorized_keys format.
    async fn ssh_export_public_key(&self, key_id: &str) -> fdo::Result<String> {
        let id =
            Uuid::parse_str(key_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;
        let state = self.state.lock().await;
        let key = state
            .ssh_keys
            .get(&id)
            .ok_or_else(|| fdo::Error::UnknownObject("key not found".into()))?;
        Ok(key.public_key.clone())
    }

    /// Export the PEM-encoded private key from the secret store.
    async fn ssh_export_private_key(
        &self,
        key_id: &str,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_SECRETS).await?;
        let id =
            Uuid::parse_str(key_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;
        let secret_label = {
            let state = self.state.lock().await;
            let key = state
                .ssh_keys
                .get(&id)
                .ok_or_else(|| fdo::Error::UnknownObject("key not found".into()))?;
            key.private_key_ref.label().to_owned()
        };
        let bytes = crate::secrets::retrieve_secret(&secret_label)
            .await
            .map_err(|e| fdo::Error::Failed(format!("retrieve secret: {e}")))?;
        String::from_utf8(bytes).map_err(|e| fdo::Error::Failed(format!("UTF-8: {e}")))
    }

    /// Scan a directory for SSH key files.
    async fn ssh_import_keys_scan(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        directory: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_SECRETS).await?;
        let candidates =
            supermgr_core::ssh::import::scan_ssh_directory(std::path::Path::new(directory));
        serde_json::to_string(&candidates).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    /// Import an existing SSH key pair.
    async fn ssh_import_key(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        name: &str,
        public_key: &str,
        private_key_pem: &str,
        key_type: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let kt: SshKeyType = match key_type {
            "ED25519" | "ed25519" | "ssh-ed25519" => SshKeyType::Ed25519,
            "RSA" | "rsa" | "ssh-rsa" => SshKeyType::Rsa4096, // default RSA to 4096
            _ => SshKeyType::Ed25519,
        };

        let fingerprint = supermgr_core::ssh::keygen::compute_fingerprint(public_key)
            .map_err(|e| fdo::Error::Failed(format!("fingerprint: {e}")))?;

        // Check for duplicates
        {
            let state = self.state.lock().await;
            if state
                .ssh_keys
                .values()
                .any(|k| k.fingerprint == fingerprint)
            {
                return Err(fdo::Error::Failed(format!(
                    "duplicate fingerprint: {fingerprint}"
                )));
            }
        }

        let key_id = Uuid::new_v4();
        let secret_label = format!("supermgr/ssh/{}/privkey", key_id.simple());

        crate::secrets::store_secret(&secret_label, private_key_pem.as_bytes())
            .await
            .map_err(|e| fdo::Error::Failed(format!("store secret: {e}")))?;

        let now = chrono::Utc::now();
        let key = SshKey {
            id: key_id,
            name: name.to_owned(),
            description: String::new(),
            key_type: kt,
            public_key: public_key.to_owned(),
            private_key_ref: SecretRef::new(secret_label),
            fingerprint,
            tags: Vec::new(),
            deployed_to: Vec::new(),
            created_at: now,
            updated_at: now,
        };

        let id_str = key.id.to_string();
        let mut state = self.state.lock().await;
        tokio::fs::create_dir_all(&state.ssh_key_dir)
            .await
            .map_err(|e| fdo::Error::Failed(format!("create dir: {e}")))?;
        state
            .save_ssh_key(&key)
            .map_err(|e| fdo::Error::Failed(format!("save: {e}")))?;
        state.ssh_keys.insert(key.id, key);

        Ok(id_str)
    }

    /// Add a new SSH host from a JSON-serialised object.
    async fn add_host(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_json: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        self.add_host_inner(host_json).await
    }

    /// Update an existing SSH host.
    ///
    /// Merges the provided JSON fields into the existing host, preserving
    /// fields not present in the update (e.g. `api_token_ref`, `auth_password_ref`).
    async fn update_host(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
        host_json: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        self.update_host_inner(host_id, host_json).await
    }

    /// Toggle the pinned/favourite state of an SSH host.
    ///
    /// Flips the `pinned` boolean and persists the change.  Returns the
    /// refreshed host list (JSON array of summaries) so the GUI can update.
    async fn toggle_host_pin(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;
        let mut state = self.state.lock().await;
        let host = state
            .hosts
            .get_mut(&id)
            .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;
        host.pinned = !host.pinned;
        host.updated_at = chrono::Utc::now();
        let host = host.clone();
        state
            .save_host(&host)
            .map_err(|e| fdo::Error::Failed(format!("save: {e}")))?;
        let summaries: Vec<HostSummary> = state.hosts.values().map(HostSummary::from).collect();
        serde_json::to_string(&summaries).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    // =======================================================================
    // Per-customer documentation export
    // =======================================================================

    /// Return a JSON array of distinct customer tags currently in use across
    /// VPN profiles and SSH hosts, sorted and case-insensitively deduplicated.
    async fn list_customers(&self) -> fdo::Result<String> {
        let (profiles, hosts) = {
            let state = self.state.lock().await;
            (
                state.profiles.values().cloned().collect::<Vec<_>>(),
                state.hosts.values().cloned().collect::<Vec<_>>(),
            )
        };
        let names = crate::docs::list_customers(&profiles, &hosts);
        serde_json::to_string(&names)
            .map_err(|e| fdo::Error::Failed(format!("serialise customers: {e}")))
    }

    /// Render a Markdown documentation snapshot for `customer`.
    ///
    /// Matching is case-insensitive on the trimmed input. Pass an empty
    /// string to render an "Ungrouped" report covering every profile and
    /// host whose customer tag is empty.
    async fn export_customer_docs(&self, customer: &str) -> fdo::Result<String> {
        let (profiles, hosts) = {
            let state = self.state.lock().await;
            (
                state.profiles.values().cloned().collect::<Vec<_>>(),
                state.hosts.values().cloned().collect::<Vec<_>>(),
            )
        };
        Ok(crate::docs::render_customer_doc(
            customer, &profiles, &hosts,
        ))
    }

    /// Return the stable customer/site catalog.
    async fn customer_catalog(&self) -> fdo::Result<String> {
        let state = self.state.lock().await;
        let mut customers: Vec<Customer> = state.customers.values().cloned().collect();
        customers.sort_by(|a, b| {
            a.display_name
                .to_lowercase()
                .cmp(&b.display_name.to_lowercase())
        });
        serde_json::to_string(&customers)
            .map_err(|e| fdo::Error::Failed(format!("serialise customer catalog: {e}")))
    }

    /// Create or update one customer record.
    async fn customer_save(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        customer_json: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let mut customer: Customer = serde_json::from_str(customer_json)
            .map_err(|e| fdo::Error::InvalidArgs(format!("invalid customer JSON: {e}")))?;
        customer.display_name = customer.display_name.trim().to_owned();
        if customer.slug.trim().is_empty() {
            customer.slug = supermgr_core::customer::slugify(&customer.display_name);
        }

        let state = self.state.lock().await;
        customer.validate().map_err(fdo::Error::InvalidArgs)?;

        // Turn every legacy IP/hostname token into the real record ID while
        // the one object that knows both is available. New writes therefore
        // cannot perpetuate the identity split that caused duplicate hosts.
        let mut linked = std::collections::HashSet::new();
        for site in &mut customer.sites {
            let mut normalised = Vec::new();
            for token in &site.host_ids {
                let host = Uuid::parse_str(token)
                    .ok()
                    .and_then(|id| state.hosts.get(&id))
                    .or_else(|| {
                        state
                            .hosts
                            .values()
                            .find(|h| h.hostname.eq_ignore_ascii_case(token))
                    })
                    .ok_or_else(|| {
                        fdo::Error::InvalidArgs(format!(
                            "site '{}' references unknown host '{token}'",
                            site.display_name
                        ))
                    })?;
                let id = host.id.to_string();
                if !linked.insert(id.clone()) {
                    return Err(fdo::Error::InvalidArgs(format!(
                        "host '{}' is attached to more than one site",
                        host.label
                    )));
                }
                normalised.push(id);
            }
            site.host_ids = normalised;
        }

        for other in state.customers.values().filter(|c| c.slug != customer.slug) {
            for site in &other.sites {
                if let Some(host_id) = site.host_ids.iter().find(|id| linked.contains(*id)) {
                    return Err(fdo::Error::InvalidArgs(format!(
                        "host '{host_id}' is already attached to customer '{}'",
                        other.display_name
                    )));
                }
            }
        }

        state
            .save_customer(&customer)
            .map_err(|e| fdo::Error::Failed(format!("save customer: {e}")))?;
        drop(state);
        let mut state = self.state.lock().await;
        state.customers.insert(customer.slug.clone(), customer);
        Ok(())
    }

    /// Delete a customer only after every asset has been explicitly detached.
    async fn customer_delete(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        slug: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        supermgr_core::customer::validate_id(slug).map_err(fdo::Error::InvalidArgs)?;
        let mut state = self.state.lock().await;
        let customer = state
            .customers
            .get(slug)
            .ok_or_else(|| fdo::Error::UnknownObject("customer not found".into()))?;
        let linked_hosts = customer
            .sites
            .iter()
            .map(|s| s.host_ids.len())
            .sum::<usize>();
        let tagged_hosts = state.hosts.values().filter(|h| h.customer == slug).count();
        let tagged_profiles = state
            .profiles
            .values()
            .filter(|p| p.customer == slug)
            .count();
        if linked_hosts + tagged_hosts + tagged_profiles > 0 {
            return Err(fdo::Error::Failed(format!(
                "customer still owns {linked_hosts} site link(s), {tagged_hosts} host tag(s) and {tagged_profiles} VPN profile(s); detach them first"
            )));
        }
        state
            .delete_customer_file(slug)
            .map_err(|e| fdo::Error::Failed(format!("delete customer: {e}")))?;
        state.customers.remove(slug);
        Ok(())
    }

    /// Attach a host to one customer/site, removing every stale link first.
    async fn customer_assign_host(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        customer_slug: &str,
        site_id: &str,
        host_id: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let id = Uuid::parse_str(host_id)
            .map_err(|_| fdo::Error::InvalidArgs("invalid host UUID".into()))?;
        let mut state = self.state.lock().await;
        let mut host = state
            .hosts
            .get(&id)
            .cloned()
            .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;
        let hostname = host.hostname.clone();
        let mut customers = state.customers.clone();

        for customer in customers.values_mut() {
            for site in &mut customer.sites {
                site.host_ids
                    .retain(|token| token != host_id && !token.eq_ignore_ascii_case(&hostname));
            }
        }

        if customer_slug.is_empty() {
            if !site_id.is_empty() {
                return Err(fdo::Error::InvalidArgs(
                    "a site cannot be selected without a customer".into(),
                ));
            }
            host.customer.clear();
        } else {
            supermgr_core::customer::validate_id(customer_slug).map_err(fdo::Error::InvalidArgs)?;
            let customer = customers
                .get_mut(customer_slug)
                .ok_or_else(|| fdo::Error::UnknownObject("customer not found".into()))?;
            if !site_id.is_empty() {
                let site = customer
                    .sites
                    .iter_mut()
                    .find(|s| s.id == site_id)
                    .ok_or_else(|| fdo::Error::UnknownObject("site not found".into()))?;
                site.host_ids.push(host_id.to_owned());
            }
            host.customer = customer_slug.to_owned();
        }
        host.updated_at = chrono::Utc::now();

        for customer in customers.values() {
            state
                .save_customer(customer)
                .map_err(|e| fdo::Error::Failed(format!("save customer links: {e}")))?;
        }
        state
            .save_host(&host)
            .map_err(|e| fdo::Error::Failed(format!("save host assignment: {e}")))?;
        state.customers = customers;
        state.hosts.insert(id, host);
        Ok(())
    }

    /// Attach or detach a VPN profile from a customer.
    async fn customer_assign_profile(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        customer_slug: &str,
        profile_id: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let id = Uuid::parse_str(profile_id)
            .map_err(|_| fdo::Error::InvalidArgs("invalid profile UUID".into()))?;
        let mut state = self.state.lock().await;
        if !customer_slug.is_empty() && !state.customers.contains_key(customer_slug) {
            return Err(fdo::Error::UnknownObject("customer not found".into()));
        }
        let profile = state
            .profiles
            .get_mut(&id)
            .ok_or_else(|| fdo::Error::UnknownObject("profile not found".into()))?;
        profile.customer = customer_slug.to_owned();
        profile.updated_at = chrono::Utc::now();
        let profile = profile.clone();
        state
            .save_profile(&profile)
            .map_err(|e| fdo::Error::Failed(format!("save profile assignment: {e}")))?;
        Ok(())
    }

    /// Scan an explicitly selected private IPv4 range for common TCP services.
    async fn recon_scan(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        target_cidr: &str,
        ports_json: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_EXECUTE).await?;
        let ports: Vec<u16> = if ports_json.trim().is_empty() {
            crate::recon::DEFAULT_PORTS.to_vec()
        } else {
            serde_json::from_str(ports_json)
                .map_err(|e| fdo::Error::InvalidArgs(format!("invalid ports JSON: {e}")))?
        };
        let managed = {
            let state = self.state.lock().await;
            state.hosts.values().cloned().collect::<Vec<_>>()
        };
        let result = crate::recon::scan(target_cidr, &ports, &managed)
            .await
            .map_err(|e| fdo::Error::InvalidArgs(e.to_string()))?;
        serde_json::to_string(&result)
            .map_err(|e| fdo::Error::Failed(format!("serialise recon result: {e}")))
    }

    /// Set or clear the customer/tenant tag on an SSH host.
    ///
    /// Pass an empty string to remove the tag (un-group the host).
    async fn ssh_set_host_customer(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
        customer: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;
        let trimmed = customer.trim().to_owned();

        let mut state = self.state.lock().await;
        let host = state
            .hosts
            .get_mut(&id)
            .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;
        host.customer = trimmed.clone();
        host.updated_at = chrono::Utc::now();
        let host = host.clone();
        state
            .save_host(&host)
            .map_err(|e| fdo::Error::Failed(format!("save: {e}")))?;
        info!("ssh host {id}: customer set to {trimmed:?}");
        Ok(())
    }

    /// Delete an SSH host by UUID.
    async fn delete_host(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        self.delete_host_inner(host_id).await
    }

    /// List all SSH hosts as a JSON array of summaries.
    async fn list_hosts(&self) -> fdo::Result<String> {
        let state = self.state.lock().await;
        let summaries: Vec<HostSummary> = state.hosts.values().map(HostSummary::from).collect();
        serde_json::to_string(&summaries).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    /// Return a single SSH host as JSON.
    async fn get_host(&self, host_id: &str) -> fdo::Result<String> {
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;
        let state = self.state.lock().await;
        let host = state
            .hosts
            .get(&id)
            .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;
        serde_json::to_string(host).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    /// Push a public key to one or more remote hosts' `authorized_keys`.
    ///
    /// Returns an operation ID; progress is reported via `SshOperationProgress` signals.
    async fn ssh_push_key(
        &self,
        #[zbus(signal_emitter)] ctx: SignalEmitter<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        key_id: &str,
        host_ids_json: &str,
        use_sudo: bool,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_EXECUTE).await?;
        let kid = Uuid::parse_str(key_id)
            .map_err(|_| fdo::Error::InvalidArgs("invalid key UUID".into()))?;
        let host_ids: Vec<String> = serde_json::from_str(host_ids_json)
            .map_err(|e| fdo::Error::InvalidArgs(format!("invalid host IDs JSON: {e}")))?;

        let audit_caller = crate::audit::AuditCaller::from_dbus(conn, &hdr).await;

        // Gather key + hosts under lock, then retrieve private key outside lock (`P3-12`).
        let (public_key, key_name, key_fingerprint, priv_label, hosts_info) = {
            let state = self.state.lock().await;
            let key = state
                .ssh_keys
                .get(&kid)
                .ok_or_else(|| fdo::Error::UnknownObject("key not found".into()))?;

            let mut hosts_info = Vec::new();
            for hid_str in &host_ids {
                let hid = Uuid::parse_str(hid_str).map_err(|_| {
                    fdo::Error::InvalidArgs(format!("invalid host UUID: {hid_str}"))
                })?;
                let host = state
                    .hosts
                    .get(&hid)
                    .ok_or_else(|| fdo::Error::UnknownObject(format!("host {hid} not found")))?;
                hosts_info.push(host.clone());
            }

            (
                key.public_key.clone(),
                key.name.clone(),
                key.fingerprint.clone(),
                key.private_key_ref.label().to_owned(),
                hosts_info,
            )
        };

        let private_key_pem_opt =
            if let Ok(bytes) = crate::secrets::retrieve_secret(&priv_label).await {
                String::from_utf8(bytes).ok()
            } else {
                None
            };

        let state_arc = Arc::clone(&self.state);
        let ctx_owned = ctx.to_owned();
        let op_id = Uuid::new_v4().to_string();
        let op_id_clone = op_id.clone();

        // Spawn the batch push operation
        tokio::spawn(async move {
            let mut results = Vec::new();

            for host in &hosts_info {
                let _ = DaemonService::ssh_operation_progress(
                    &ctx_owned,
                    op_id_clone.clone(),
                    host.label.clone(),
                    format!("Connecting to {}...", host.hostname),
                )
                .await;

                // Connect to host
                let session_result =
                    connect_to_ssh_host(host, &private_key_pem_opt, &state_arc).await;

                let result = match session_result {
                    Err(e) => {
                        let msg = format!("Connection failed: {e}");
                        let _ = DaemonService::ssh_operation_progress(
                            &ctx_owned,
                            op_id_clone.clone(),
                            host.label.clone(),
                            msg.clone(),
                        )
                        .await;
                        PushResult {
                            host_id: host.id.to_string(),
                            host_label: host.label.clone(),
                            success: false,
                            message: msg,
                        }
                    }
                    Ok(session) => {
                        let _ = DaemonService::ssh_operation_progress(
                            &ctx_owned,
                            op_id_clone.clone(),
                            host.label.clone(),
                            "Pushing key...".into(),
                        )
                        .await;

                        match push_public_key(&session, &public_key, use_sudo).await {
                            Ok(()) => {
                                // Record deployment
                                {
                                    let mut state = state_arc.lock().await;
                                    if let Some(k) = state.ssh_keys.get_mut(&kid) {
                                        if !k.deployed_to.contains(&host.id) {
                                            k.deployed_to.push(host.id);
                                        }
                                        let cloned = k.clone();
                                        let _ = state.save_ssh_key(&cloned);
                                    }
                                }
                                // Audit
                                let _ = crate::ssh::audit::append_audit(
                                    &audit_caller,
                                    &supermgr_core::ssh::audit::AuditEntry {
                                        timestamp: chrono::Utc::now(),
                                        action: supermgr_core::ssh::audit::AuditAction::Push,
                                        key_name: key_name.clone(),
                                        key_fingerprint: key_fingerprint.clone(),
                                        host_label: host.label.clone(),
                                        hostname: host.hostname.clone(),
                                        port: host.port,
                                        success: true,
                                    },
                                );

                                let msg = "Key pushed successfully".to_string();
                                let _ = DaemonService::ssh_operation_progress(
                                    &ctx_owned,
                                    op_id_clone.clone(),
                                    host.label.clone(),
                                    msg.clone(),
                                )
                                .await;
                                PushResult {
                                    host_id: host.id.to_string(),
                                    host_label: host.label.clone(),
                                    success: true,
                                    message: msg,
                                }
                            }
                            Err(e) => {
                                let _ = crate::ssh::audit::append_audit(
                                    &audit_caller,
                                    &supermgr_core::ssh::audit::AuditEntry {
                                        timestamp: chrono::Utc::now(),
                                        action: supermgr_core::ssh::audit::AuditAction::Push,
                                        key_name: key_name.clone(),
                                        key_fingerprint: key_fingerprint.clone(),
                                        host_label: host.label.clone(),
                                        hostname: host.hostname.clone(),
                                        port: host.port,
                                        success: false,
                                    },
                                );
                                let msg = format!("Push failed: {e}");
                                let _ = DaemonService::ssh_operation_progress(
                                    &ctx_owned,
                                    op_id_clone.clone(),
                                    host.label.clone(),
                                    msg.clone(),
                                )
                                .await;
                                PushResult {
                                    host_id: host.id.to_string(),
                                    host_label: host.label.clone(),
                                    success: false,
                                    message: msg,
                                }
                            }
                        }
                    }
                };

                results.push(result);
            }

            // Final progress signal
            let _ = DaemonService::ssh_operation_progress(
                &ctx_owned,
                op_id_clone,
                String::new(),
                "Push operation complete".into(),
            )
            .await;
        });

        Ok(op_id)
    }

    /// Revoke a public key from one or more remote hosts' `authorized_keys`.
    ///
    /// Returns an operation ID; progress is reported via `SshOperationProgress` signals.
    async fn ssh_revoke_key(
        &self,
        #[zbus(signal_emitter)] ctx: SignalEmitter<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        key_id: &str,
        host_ids_json: &str,
        use_sudo: bool,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_EXECUTE).await?;
        let kid = Uuid::parse_str(key_id)
            .map_err(|_| fdo::Error::InvalidArgs("invalid key UUID".into()))?;
        let host_ids: Vec<String> = serde_json::from_str(host_ids_json)
            .map_err(|e| fdo::Error::InvalidArgs(format!("invalid host IDs JSON: {e}")))?;

        let audit_caller = crate::audit::AuditCaller::from_dbus(conn, &hdr).await;

        // Gather key + hosts under lock, then retrieve private key outside lock (`P3-12`).
        let (public_key, key_name, key_fingerprint, priv_label, hosts_info) = {
            let state = self.state.lock().await;
            let key = state
                .ssh_keys
                .get(&kid)
                .ok_or_else(|| fdo::Error::UnknownObject("key not found".into()))?;

            let mut hosts_info = Vec::new();
            for hid_str in &host_ids {
                let hid = Uuid::parse_str(hid_str).map_err(|_| {
                    fdo::Error::InvalidArgs(format!("invalid host UUID: {hid_str}"))
                })?;
                let host = state
                    .hosts
                    .get(&hid)
                    .ok_or_else(|| fdo::Error::UnknownObject(format!("host {hid} not found")))?;
                hosts_info.push(host.clone());
            }

            (
                key.public_key.clone(),
                key.name.clone(),
                key.fingerprint.clone(),
                key.private_key_ref.label().to_owned(),
                hosts_info,
            )
        };

        let private_key_pem_opt =
            if let Ok(bytes) = crate::secrets::retrieve_secret(&priv_label).await {
                String::from_utf8(bytes).ok()
            } else {
                None
            };

        let state_arc = Arc::clone(&self.state);
        let ctx_owned = ctx.to_owned();
        let op_id = Uuid::new_v4().to_string();
        let op_id_clone = op_id.clone();

        // Spawn the batch revoke operation
        tokio::spawn(async move {
            let mut _results = Vec::new();

            for host in &hosts_info {
                let _ = DaemonService::ssh_operation_progress(
                    &ctx_owned,
                    op_id_clone.clone(),
                    host.label.clone(),
                    format!("Connecting to {}...", host.hostname),
                )
                .await;

                let session_result =
                    connect_to_ssh_host(host, &private_key_pem_opt, &state_arc).await;

                let result = match session_result {
                    Err(e) => {
                        let msg = format!("Connection failed: {e}");
                        let _ = DaemonService::ssh_operation_progress(
                            &ctx_owned,
                            op_id_clone.clone(),
                            host.label.clone(),
                            msg.clone(),
                        )
                        .await;
                        PushResult {
                            host_id: host.id.to_string(),
                            host_label: host.label.clone(),
                            success: false,
                            message: msg,
                        }
                    }
                    Ok(session) => {
                        let _ = DaemonService::ssh_operation_progress(
                            &ctx_owned,
                            op_id_clone.clone(),
                            host.label.clone(),
                            "Revoking key...".into(),
                        )
                        .await;

                        match revoke_public_key(&session, &public_key, use_sudo).await {
                            Ok(outcome) => {
                                // Remove from deployed_to
                                {
                                    let mut state = state_arc.lock().await;
                                    if let Some(k) = state.ssh_keys.get_mut(&kid) {
                                        k.deployed_to.retain(|id| *id != host.id);
                                        let cloned = k.clone();
                                        let _ = state.save_ssh_key(&cloned);
                                    }
                                }
                                // Audit
                                let _ = crate::ssh::audit::append_audit(
                                    &audit_caller,
                                    &supermgr_core::ssh::audit::AuditEntry {
                                        timestamp: chrono::Utc::now(),
                                        action: supermgr_core::ssh::audit::AuditAction::Revoke,
                                        key_name: key_name.clone(),
                                        key_fingerprint: key_fingerprint.clone(),
                                        host_label: host.label.clone(),
                                        hostname: host.hostname.clone(),
                                        port: host.port,
                                        success: true,
                                    },
                                );

                                let msg = match outcome {
                                    RevokeOutcome::Removed => {
                                        "Key revoked successfully".to_string()
                                    }
                                    RevokeOutcome::NotPresent => {
                                        "Key was not present on host".to_string()
                                    }
                                };
                                let _ = DaemonService::ssh_operation_progress(
                                    &ctx_owned,
                                    op_id_clone.clone(),
                                    host.label.clone(),
                                    msg.clone(),
                                )
                                .await;
                                PushResult {
                                    host_id: host.id.to_string(),
                                    host_label: host.label.clone(),
                                    success: true,
                                    message: msg,
                                }
                            }
                            Err(e) => {
                                let _ = crate::ssh::audit::append_audit(
                                    &audit_caller,
                                    &supermgr_core::ssh::audit::AuditEntry {
                                        timestamp: chrono::Utc::now(),
                                        action: supermgr_core::ssh::audit::AuditAction::Revoke,
                                        key_name: key_name.clone(),
                                        key_fingerprint: key_fingerprint.clone(),
                                        host_label: host.label.clone(),
                                        hostname: host.hostname.clone(),
                                        port: host.port,
                                        success: false,
                                    },
                                );
                                let msg = format!("Revoke failed: {e}");
                                let _ = DaemonService::ssh_operation_progress(
                                    &ctx_owned,
                                    op_id_clone.clone(),
                                    host.label.clone(),
                                    msg.clone(),
                                )
                                .await;
                                PushResult {
                                    host_id: host.id.to_string(),
                                    host_label: host.label.clone(),
                                    success: false,
                                    message: msg,
                                }
                            }
                        }
                    }
                };

                _results.push(result);
            }

            // Final progress signal
            let _ = DaemonService::ssh_operation_progress(
                &ctx_owned,
                op_id_clone,
                String::new(),
                "Revoke operation complete".into(),
            )
            .await;
        });

        Ok(op_id)
    }

    /// Store an SSH password for the given host.
    /// Retrieve the stored SSH password for a host (used for RDP/VNC login).
    async fn ssh_get_password(
        &self,
        host_id: &str,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_SECRETS).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;
        let state = self.state.lock().await;
        let host = state
            .hosts
            .get(&id)
            .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;
        let label = match &host.auth_password_ref {
            Some(r) => r.label().to_owned(),
            None => {
                return Err(fdo::Error::Failed(
                    "no password stored for this host".into(),
                ))
            }
        };
        drop(state);
        let bytes = secrets::retrieve_secret(&label)
            .await
            .map_err(|e| fdo::Error::Failed(format!("retrieve password: {e}")))?;
        String::from_utf8(bytes)
            .map_err(|e| fdo::Error::Failed(format!("password is not valid UTF-8: {e}")))
    }

    async fn ssh_set_password(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
        password: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;

        let label = format!("supermgr/ssh/{}/password", id.simple());
        secrets::store_secret(&label, password.as_bytes())
            .await
            .map_err(|e| fdo::Error::Failed(format!("store password: {e}")))?;

        let mut state = self.state.lock().await;
        let host = state
            .hosts
            .get_mut(&id)
            .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;
        host.auth_password_ref = Some(SecretRef::new(&label));
        host.updated_at = chrono::Utc::now();
        let host = host.clone();
        state
            .save_host(&host)
            .map_err(|e| fdo::Error::Failed(format!("save host: {e}")))?;

        info!("stored SSH password for host {id}");
        Ok(())
    }

    /// Store an OpenSSH certificate for the given host.
    async fn ssh_set_certificate(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
        certificate: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;

        let label = format!("supermgr/ssh/{}/certificate", id.simple());
        secrets::store_secret(&label, certificate.as_bytes())
            .await
            .map_err(|e| fdo::Error::Failed(format!("store certificate: {e}")))?;

        let mut state = self.state.lock().await;
        let host = state
            .hosts
            .get_mut(&id)
            .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;
        host.auth_cert_ref = Some(SecretRef::new(&label));
        host.updated_at = chrono::Utc::now();
        let host = host.clone();
        state
            .save_host(&host)
            .map_err(|e| fdo::Error::Failed(format!("save host: {e}")))?;

        info!("stored SSH certificate for host {id}");
        Ok(())
    }

    /// Store a FortiGate REST API token and optional port for the given host.
    async fn ssh_set_api_token(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
        token: &str,
        port: u16,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;

        let label = format!("supermgr/fg/{}/api_token", id.simple());
        secrets::store_secret(&label, token.trim().as_bytes())
            .await
            .map_err(|e| fdo::Error::Failed(format!("store API token: {e}")))?;

        let mut state = self.state.lock().await;
        let host = state
            .hosts
            .get_mut(&id)
            .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;
        host.api_token_ref = Some(SecretRef::new(&label));
        host.api_port = Some(port);
        host.updated_at = chrono::Utc::now();
        state
            .save_host(&state.hosts[&id].clone())
            .map_err(|e| fdo::Error::Failed(format!("save host: {e}")))?;

        info!("stored FortiGate API token for host {id} (port {})", port);
        Ok(())
    }

    /// Generate a new FortiGate REST API token via SSH.
    ///
    /// SSHs into the device, creates the API user if needed, generates a key,
    /// stores it, and returns the token string.
    async fn fortigate_generate_api_token(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
        api_user: &str,
        api_port: u16,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_SECRETS).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;
        supermgr_core::sanitize::validate_safe_ident(api_user, "api_user")
            .map_err(fdo::Error::InvalidArgs)?;

        let host = {
            let state = self.state.lock().await;
            state
                .hosts
                .get(&id)
                .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?
                .clone()
        };

        info!(
            "fortigate_generate_api_token: generating for user '{}' on {}",
            api_user, host.hostname
        );

        // Retrieve the admin password — FortiGate requires it for generate-key.
        let admin_password = if let Some(ref pw_ref) = host.auth_password_ref {
            if let Ok(bytes) = secrets::retrieve_secret(pw_ref.label()).await {
                String::from_utf8(bytes).ok()
            } else {
                None
            }
        } else {
            None
        };

        let state_arc = Arc::clone(&self.state);
        let session = connect_to_ssh_host(&host, &None, &state_arc)
            .await
            .map_err(|e| fdo::Error::Failed(format!("SSH connection failed: {e}")))?;

        // Use interactive shell — each CLI line sent separately, waiting
        // for the FortiGate prompt between each. Provision a dedicated
        // read-only accprofile instead of granting super_admin.
        let api_user_owned = api_user.to_owned();
        let cmd_lines: Vec<String> = vec![
            "config system accprofile".into(),
            "edit \"supermgr_ro\"".into(),
            "set secfabgrp read".into(),
            "set ftviewgrp read".into(),
            "set authgrp read".into(),
            "set sysgrp read".into(),
            "set netgrp read".into(),
            "set loggrp read".into(),
            "set fwgrp read".into(),
            "set vpngrp read".into(),
            "set utmgrp read".into(),
            "set wanoptgrp read".into(),
            "set wifi read".into(),
            "next".into(),
            "end".into(),
            "config system api-user".into(),
            format!("edit \"{api_user_owned}\""),
            "set accprofile \"supermgr_ro\"".into(),
            "set vdom \"root\"".into(),
            "next".into(),
            "end".into(),
            format!("execute api-user generate-key {api_user_owned}"),
        ];
        let mut lines: Vec<&str> = cmd_lines.iter().map(|s| s.as_str()).collect();

        // Add password if we have it (FortiGate will prompt for it).
        let pw_string;
        if let Some(ref pw) = admin_password {
            pw_string = pw.clone();
            lines.push(&pw_string);
        }

        let stdout = session
            .shell_interact(&lines, 1000, 30)
            .await
            .map_err(|e| fdo::Error::Failed(format!("shell interaction failed: {e}")))?;

        // Never log raw `stdout`: FortiOS prints `New API key: <secret>` in clear.
        debug!(
            "fortigate_generate_api_token: received {} line(s) from FortiOS CLI",
            stdout.lines().count()
        );

        // Parse token from output: "New API key: <token>"
        let token = stdout
            .lines()
            .find_map(|line| {
                let line = line.trim();
                if line.contains("New API key:") || line.contains("API key:") {
                    line.rsplit(':').next().map(|t| t.trim().to_owned())
                } else {
                    None
                }
            })
            .filter(|t| !t.is_empty())
            .or_else(|| {
                // Some FW versions just output the token on its own line.
                stdout
                    .lines()
                    .map(str::trim)
                    .find(|l| l.len() > 20 && l.chars().all(|c| c.is_alphanumeric()))
                    .map(String::from)
            })
            .ok_or_else(|| {
                fdo::Error::Failed(format!(
                    "could not parse API token from FortiOS CLI output ({} lines)",
                    stdout.lines().count()
                ))
            })?;

        // Store the token.
        let label = format!("supermgr/fg/{}/api_token", id.simple());
        secrets::store_secret(&label, token.trim().as_bytes())
            .await
            .map_err(|e| fdo::Error::Failed(format!("store token: {e}")))?;

        let mut state = self.state.lock().await;
        let host = state
            .hosts
            .get_mut(&id)
            .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;
        host.api_token_ref = Some(SecretRef::new(&label));
        if api_port > 0 {
            host.api_port = Some(api_port);
        }
        host.updated_at = chrono::Utc::now();
        let host = host.clone();
        state
            .save_host(&host)
            .map_err(|e| fdo::Error::Failed(format!("save host: {e}")))?;
        drop(state);

        audit_dbus(
            conn,
            &hdr,
            "FG_API_KEYGEN",
            &format!("user={api_user} host={}", host.hostname),
            "ok",
        )
        .await;
        info!(
            "fortigate_generate_api_token: token generated and stored for {}",
            host.hostname
        );

        Ok(token)
    }

    /// Retrieve the stored FortiGate API token for a host (for copying to clipboard).
    async fn fortigate_get_api_token(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_SECRETS).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;

        let state = self.state.lock().await;
        let host = state
            .hosts
            .get(&id)
            .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;

        let label = host
            .api_token_ref
            .as_ref()
            .ok_or_else(|| fdo::Error::Failed("no API token configured".into()))?
            .label()
            .to_owned();
        drop(state);

        let bytes = secrets::retrieve_secret(&label)
            .await
            .map_err(|e| fdo::Error::Failed(format!("retrieve token: {e}")))?;
        String::from_utf8(bytes)
            .map_err(|e| fdo::Error::Failed(format!("invalid token encoding: {e}")))
    }

    /// Call the FortiGate REST API on a host.
    async fn fortigate_api(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
        method: &str,
        path: &str,
        body: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_EXECUTE).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;

        let (hostname, api_port, api_verify_tls, token_label) = {
            let state = self.state.lock().await;
            let host = state
                .hosts
                .get(&id)
                .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;
            let label = host
                .api_token_ref
                .as_ref()
                .ok_or_else(|| fdo::Error::Failed("no API token configured for this host".into()))?
                .label()
                .to_owned();
            (
                host.hostname.clone(),
                host.api_port.unwrap_or(443),
                host.api_verify_tls,
                label,
            )
        };

        let url = supermgr_core::sanitize::build_https_api_url(&hostname, api_port, &path)
            .map_err(fdo::Error::InvalidArgs)?;

        let token_bytes = secrets::retrieve_secret(&token_label)
            .await
            .map_err(|e| fdo::Error::Failed(format!("retrieve API token: {e}")))?;
        let token = String::from_utf8(token_bytes)
            .map_err(|e| fdo::Error::Failed(format!("invalid API token encoding: {e}")))?;
        let token = token.trim().to_owned();

        info!("fortigate_api: {method} {url}");
        audit_dbus(conn, &hdr, "FG_API", &format!("{method} {url}"), "ok").await;

        self.enforce_tls_pin_url(api_verify_tls, &url).await?;

        let client = match reqwest::Client::builder()
            .danger_accept_invalid_certs(!api_verify_tls)
            .timeout(std::time::Duration::from_secs(30))
            .build()
        {
            Ok(c) => c,
            Err(e) => {
                error!("fortigate_api: client build failed: {e:#}");
                return Err(fdo::Error::Failed(format!("HTTP client build failed: {e}")));
            }
        };

        let mut req = match method.to_uppercase().as_str() {
            "GET" => client.get(&url),
            "POST" => client.post(&url),
            "PUT" => client.put(&url),
            "DELETE" => client.delete(&url),
            _ => return Err(fdo::Error::InvalidArgs(format!("invalid method: {method}"))),
        };

        req = req.header("Authorization", format!("Bearer {token}"));
        if !body.is_empty() && method.to_uppercase() != "GET" {
            req = req
                .header("Content-Type", "application/json")
                .body(body.to_owned());
        }

        let resp = req.send().await.map_err(|e| {
            let msg = e.to_string().replace(&token, "***");
            error!("fortigate_api: send failed: {msg}");
            error!(
                "fortigate_api: is_connect={} is_timeout={} is_request={}",
                e.is_connect(),
                e.is_timeout(),
                e.is_request()
            );
            if e.is_timeout() {
                fdo::Error::Failed(format!(
                    "FortiGate API request timed out: the device at {hostname}:{api_port} \
                         did not respond within 30 s — verify the host is reachable"
                ))
            } else if e.is_connect() {
                fdo::Error::Failed(format!(
                    "cannot connect to FortiGate at {hostname}:{api_port}: {msg} — \
                         check that the device is online and the API port is correct"
                ))
            } else {
                fdo::Error::Failed(format!("FortiGate API request failed: {msg}"))
            }
        })?;

        let status = resp.status().as_u16();
        let resp_body = resp
            .text()
            .await
            .map_err(|e| fdo::Error::Failed(format!("read response: {e}")))?;

        if status >= 400 {
            let detail = match status {
                401 => "authentication failed: invalid or expired API token".to_owned(),
                403 => "permission denied: the API token lacks required privileges for this operation".to_owned(),
                404 => "API endpoint not found: check the FortiGate firmware version and API path".to_owned(),
                405 => "method not allowed: this API endpoint does not support the requested HTTP method".to_owned(),
                424 => format!(
                    "failed dependency: a prerequisite was not met — {}",
                    supermgr_core::sanitize::truncate_utf8(&resp_body, 200)
                ),
                s if s >= 500 => format!("FortiGate internal error ({s}): try again later"),
                _ => format!(
                    "HTTP {status}: {}",
                    supermgr_core::sanitize::truncate_utf8(&resp_body, 300)
                ),
            };
            return Err(fdo::Error::Failed(detail));
        }

        Ok(resp_body)
    }

    /// Push an SSH public key to a FortiGate admin user via REST API.
    ///
    /// Calls `PUT /api/v2/cmdb/system/admin/{admin_user}` with the public key
    /// assigned to `ssh-public-key1`.  Returns a JSON result with status.
    async fn fortigate_push_ssh_key(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
        key_id: &str,
        admin_user: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_EXECUTE).await?;
        let hid = Uuid::parse_str(host_id)
            .map_err(|_| fdo::Error::InvalidArgs("invalid host UUID".into()))?;
        let kid = Uuid::parse_str(key_id)
            .map_err(|_| fdo::Error::InvalidArgs("invalid key UUID".into()))?;
        supermgr_core::sanitize::validate_safe_ident(admin_user, "admin_user")
            .map_err(fdo::Error::InvalidArgs)?;

        // Get the public key text.
        let pubkey = {
            let state = self.state.lock().await;
            let key = state
                .ssh_keys
                .get(&kid)
                .ok_or_else(|| fdo::Error::UnknownObject("SSH key not found".into()))?;
            key.public_key.clone()
        };

        // Build the request body for FortiGate admin update.
        let body = serde_json::json!({
            "ssh-public-key1": pubkey,
        });

        info!(
            "fortigate_push_ssh_key: pushing key {} to admin '{}' on host {}",
            kid, admin_user, hid
        );
        audit_dbus(
            conn,
            &hdr,
            "FG_PUSH_KEY",
            &format!("key={kid} admin={admin_user} host={hid}"),
            "ok",
        )
        .await;

        // Delegate to the existing fortigate_api method.
        let path = format!("/api/v2/cmdb/system/admin/{admin_user}");
        let resp = self
            .fortigate_api(conn, hdr, host_id, "PUT", &path, &body.to_string())
            .await?;

        Ok(resp)
    }

    /// Execute a shell command on a remote SSH host and return the result.
    ///
    /// Returns JSON: `{ "stdout": "...", "stderr": "...", "exit_code": N }`.
    async fn ssh_execute_command(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
        command: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_EXECUTE).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;

        let host = {
            let state = self.state.lock().await;
            state
                .hosts
                .get(&id)
                .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?
                .clone()
        };

        info!(
            "ssh_execute_command: {}@{}:{} $ {}",
            host.username, host.hostname, host.port, command
        );
        audit_dbus(
            conn,
            &hdr,
            "SSH_EXEC",
            &format!("{}@{} $ {}", host.username, host.hostname, command),
            "ok",
        )
        .await;

        let state_arc = Arc::clone(&self.state);
        let session = connect_to_ssh_host(&host, &None, &state_arc)
            .await
            .map_err(|e| fdo::Error::Failed(format!("SSH connection failed: {e}")))?;

        let (exit_code, stdout, stderr) = session
            .exec(command)
            .await
            .map_err(|e| fdo::Error::Failed(format!("command execution failed: {e}")))?;

        let result = serde_json::json!({
            "stdout": stdout,
            "stderr": stderr,
            "exit_code": exit_code,
        });

        Ok(result.to_string())
    }

    /// Return recent SSH audit log entries.
    async fn ssh_get_audit_log(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        max_lines: u32,
    ) -> fdo::Result<Vec<String>> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        audit_dbus(
            conn,
            &hdr,
            "SSH_GET_AUDIT_LOG",
            &max_lines.to_string(),
            "ok",
        )
        .await;
        crate::ssh::audit::read_audit((max_lines as usize).min(10_000))
            .map_err(|e| fdo::Error::Failed(format!("failed to read audit log: {e}")))
    }

    /// Return the SSH command string for connecting to the given host.
    async fn ssh_connect_command(
        &self,
        #[zbus(signal_emitter)] ctx: SignalEmitter<'_>,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
        host_id: &str,
    ) -> fdo::Result<String> {
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;

        // Before anything else, including the auto-VPN connect below. This
        // method stages the host's password or private key on disk, which is
        // what `SshExportPrivateKey` needs `secrets` for — leaving it ungated
        // meant a caller refused by that one could come here instead. Held at
        // `auth_admin_keep` rather than `auth_admin` because it is also the
        // Connect button; see `polkit::ACTION_SSH_CONNECT`.
        //
        // Authorising first also means an unauthorised caller cannot bring a
        // VPN tunnel up as a side effect on its way to being refused.
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_SSH_CONNECT).await?;

        // Resolved up front: if we cannot tell who is asking, we cannot write
        // a credential file only they can read, and there is no version of
        // this call that is safe without one.
        let uid = caller_uid(conn, &hdr).await?;

        // --- Auto-VPN: connect the mapped VPN profile if needed -----------
        {
            let state = self.state.lock().await;
            if let Some(host) = state.hosts.get(&id) {
                if let Some(vpn_id) = host.vpn_profile_id {
                    let already_connected = match &state.vpn_state {
                        VpnState::Connected { profile_id, .. } if *profile_id == vpn_id => true,
                        _ => false,
                    };
                    if !already_connected {
                        if state.vpn_state.is_idle() {
                            if let Some(profile) = state.profiles.get(&vpn_id).cloned() {
                                // Drop the lock before the async connect call.
                                drop(state);
                                info!("auto-VPN: connecting profile {vpn_id} for SSH host {id}");
                                connect_profile(profile, Arc::clone(&self.state), ctx.clone())
                                    .await?;

                                // Poll for Connected state with a 30 s timeout.
                                let deadline =
                                    tokio::time::Instant::now() + Duration::from_secs(30);
                                loop {
                                    tokio::time::sleep(Duration::from_millis(250)).await;
                                    let s = self.state.lock().await;
                                    match &s.vpn_state {
                                        VpnState::Connected { profile_id, .. }
                                            if *profile_id == vpn_id =>
                                        {
                                            info!("auto-VPN: profile {vpn_id} connected");
                                            break;
                                        }
                                        VpnState::Error { message, .. } => {
                                            return Err(fdo::Error::Failed(format!(
                                                "auto-VPN failed: {message}"
                                            )));
                                        }
                                        VpnState::Disconnected => {
                                            return Err(fdo::Error::Failed(
                                                "auto-VPN: connection attempt ended without connecting".into(),
                                            ));
                                        }
                                        _ => {} // still connecting
                                    }
                                    if tokio::time::Instant::now() >= deadline {
                                        return Err(fdo::Error::Failed(
                                            "auto-VPN: timed out waiting for VPN to connect".into(),
                                        ));
                                    }
                                }
                            } else {
                                warn!("auto-VPN: profile {vpn_id} not found, skipping");
                            }
                        } else {
                            warn!("auto-VPN: VPN not idle, skipping auto-connect for profile {vpn_id}");
                        }
                    }
                }
            }
        }

        // Extract all needed data under the lock, then drop it before async I/O.
        let (port, username, hostname, auth_method, secret_label, password_label, proxy_jump_str) = {
            let state = self.state.lock().await;
            let host = state
                .hosts
                .get(&id)
                .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;

            let key_label = if host.auth_method == AuthMethod::Key {
                host.auth_key_id.map(|kid| {
                    state.ssh_keys.get(&kid)
                        .map(|k| k.private_key_ref.label().to_owned())
                        .ok_or_else(|| fdo::Error::Failed(
                            "The SSH key assigned to this host no longer exists. Edit the host and select an available key.".into(),
                        ))
                }).transpose()?
            } else {
                None
            };

            let pw_label = host
                .auth_password_ref
                .as_ref()
                .map(|r| r.label().to_owned());

            // Build ProxyJump chain string for -J flag (e.g. "user1@jump1:22,user2@jump2:22").
            let jump_str = build_proxy_jump_chain(host.proxy_jump, &state.hosts);

            (
                host.port,
                host.username.clone(),
                host.hostname.clone(),
                host.auth_method,
                key_label,
                pw_label,
                jump_str,
            )
        };

        // Validate SSH arguments before staging any credentials to disk.
        supermgr_core::sanitize::validate_ssh_username(&username)
            .map_err(fdo::Error::InvalidArgs)?;
        supermgr_core::sanitize::validate_host_or_ip(&hostname).map_err(fdo::Error::InvalidArgs)?;
        if let Some(ref j) = proxy_jump_str {
            validate_proxy_jump_chain(j).map_err(fdo::Error::InvalidArgs)?;
        }

        audit_dbus(
            conn,
            &hdr,
            "SSH_CONNECT",
            &format!("{username}@{hostname}:{port}"),
            "ok",
        )
        .await;

        // Whichever credential this host needs, staged as one file the caller
        // owns. Key and password auth are mutually exclusive, so at most one
        // of these is written; agent or on-box-key auth writes neither and
        // exposes nothing.
        //
        // A configured credential must reach the caller. Falling back to
        // plain ssh on failure silently changes authentication and produces
        // repeated password prompts instead of explaining the real problem.
        let (password_label, secret_label) = match auth_method {
            AuthMethod::Password => (password_label, None),
            AuthMethod::Key => (None, secret_label),
            AuthMethod::Certificate => (None, None),
        };

        let mut password_file: Option<PathBuf> = None;
        if let Some(ref pw_label) = password_label {
            let bytes = crate::secrets::retrieve_secret(pw_label)
                .await
                .map_err(|e| {
                    fdo::Error::Failed(format!("Could not retrieve the stored SSH password: {e}"))
                })?;
            password_file = Some(stage_credential("pw", &bytes, uid).map_err(|e| {
                fdo::Error::Failed(format!("Could not prepare the stored SSH password: {e}"))
            })?);
            debug!("ssh_connect_command: password staged for uid {uid}");
        }

        let mut key_file: Option<PathBuf> = None;
        if let Some(label) = secret_label {
            let bytes = crate::secrets::retrieve_secret(&label).await.map_err(|e| {
                fdo::Error::Failed(format!(
                    "Could not retrieve the stored SSH private key: {e}"
                ))
            })?;
            // Written 0600 and owned by the caller, as required by ssh -i.
            key_file = Some(stage_credential("key", &bytes, uid).map_err(|e| {
                fdo::Error::Failed(format!("Could not prepare the stored SSH private key: {e}"))
            })?);
            debug!("ssh_connect_command: private key staged for uid {uid}");
        }

        let tmp_files_to_clean: Vec<PathBuf> = password_file
            .iter()
            .chain(key_file.iter())
            .cloned()
            .collect();

        let cmd = match build_ssh_command(
            port,
            &username,
            &hostname,
            proxy_jump_str.as_deref(),
            password_file.as_deref(),
            key_file.as_deref(),
        ) {
            Ok(c) => c,
            Err(e) => {
                for path in &tmp_files_to_clean {
                    let _ = std::fs::remove_file(path);
                }
                return Err(fdo::Error::InvalidArgs(e));
            }
        };

        // Remove the credential files a minute later. `ssh` and `sshpass` both
        // read theirs at startup, so the session outlives the file. The window
        // only ever exposes them to the one account they were written for.
        for path in tmp_files_to_clean {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(60)).await;
                if path.exists() {
                    let _ = std::fs::remove_file(&path);
                    debug!("cleaned up credential file: {}", path.display());
                }
            });
        }

        Ok(cmd)
    }

    // =======================================================================
    // SSH health check
    // =======================================================================

    /// Return a JSON map of `host_id → reachable(bool)` for all SSH hosts.
    async fn ssh_host_health(&self) -> fdo::Result<String> {
        let state = self.state.lock().await;
        let map: std::collections::HashMap<String, bool> = state
            .host_health
            .iter()
            .map(|(id, &reachable)| (id.to_string(), reachable))
            .collect();
        serde_json::to_string(&map).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    // =======================================================================
    // SSH known hosts
    // =======================================================================

    /// Return the recorded SSH host-key fingerprints as a JSON object mapping
    /// `"host:port"` → SHA-256 fingerprint (lowercase hex).
    ///
    /// Lets the GUI show what the daemon currently trusts rather than making
    /// the operator go and read `known_hosts.json` as root.
    async fn ssh_list_known_hosts(&self) -> fdo::Result<String> {
        let entries: std::collections::HashMap<String, String> = {
            let state = self.state.lock().await;
            state.known_hosts.entries().into_iter().collect()
        };
        serde_json::to_string(&entries).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    /// Drop the recorded host key for `hostname:port` so the next connection
    /// is treated as first sight and re-recorded.
    ///
    /// This is the remedy for a host-key mismatch the operator has looked at
    /// and found benign — a reinstalled server, a deliberate key rotation, a
    /// replacement appliance on the same address. Without it a legitimate
    /// rotation locks the host out permanently, which is the fastest way to
    /// teach people to turn host-key checking off.
    ///
    /// Returns `true` if an entry was removed, `false` if there was nothing
    /// recorded for that address.
    async fn ssh_forget_host_key(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        hostname: &str,
        port: u16,
    ) -> fdo::Result<bool> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let store = {
            let state = self.state.lock().await;
            Arc::clone(&state.known_hosts)
        };
        let removed = store
            .forget(hostname, port)
            .map_err(|e| fdo::Error::Failed(e.to_string()))?;
        if removed {
            info!("forgot SSH host key for {hostname}:{port}");
            audit_dbus(
                conn,
                &hdr,
                "SSH_FORGET_HOST_KEY",
                &format!("{hostname}:{port} — recorded host key dropped on operator request"),
                "ok",
            )
            .await;
        } else {
            debug!("no recorded SSH host key for {hostname}:{port}");
        }
        Ok(removed)
    }

    // =======================================================================
    // Config backup & restore
    // =======================================================================

    /// Export all configuration (profiles, SSH keys, SSH hosts, customers, and
    /// secrets) as a single JSON [`PortableBackup`] string (`P2-37`).
    async fn export_all(
        &self,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_SECRETS).await?;
        match self.export_all_inner().await {
            Ok(json) => {
                audit_dbus(conn, &hdr, "BACKUP_EXPORT", "all", "ok").await;
                Ok(json)
            }
            Err(e) => {
                audit_dbus(conn, &hdr, "BACKUP_EXPORT", "all", &format!("error: {e}")).await;
                Err(e)
            }
        }
    }

    /// Import configuration from a JSON backup string previously produced by
    /// [`Self::export_all`] (`P2-37`).
    ///
    /// Validates backup schema version, all entities, and base64 secrets up
    /// front before mutating disk or state.  Each imported item receives a new
    /// UUID so it never collides with existing data.  Returns a JSON summary.
    async fn import_all(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        data: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_SECRETS).await?;
        match self.import_all_inner(data).await {
            Ok(summary) => {
                audit_dbus(conn, &hdr, "BACKUP_IMPORT", "all", "ok").await;
                Ok(summary)
            }
            Err(e) => {
                audit_dbus(conn, &hdr, "BACKUP_IMPORT", "all", &format!("error: {e}")).await;
                Err(e)
            }
        }
    }

    // =======================================================================
    // UniFi methods
    // =======================================================================

    /// Execute `set-inform <url>` on a UniFi device via SSH.
    ///
    /// The host must be a UniFi device type.  Connects via SSH and runs the
    /// `set-inform` command, returning the command output.
    async fn unifi_set_inform(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
        inform_url: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_EXECUTE).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;

        let host = {
            let state = self.state.lock().await;
            state
                .hosts
                .get(&id)
                .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?
                .clone()
        };

        if host.device_type != supermgr_core::ssh::DeviceType::UniFi {
            return Err(fdo::Error::Failed("host is not a UniFi device".into()));
        }

        supermgr_core::sanitize::validate_inform_url(inform_url)
            .map_err(fdo::Error::InvalidArgs)?;
        let q = supermgr_core::sanitize::posix_shell_quote(inform_url.trim());
        let cmd = format!("mca-cli-op set-inform {q} 2>/dev/null || set-inform {q}");
        info!(
            "unifi_set_inform: {}@{}:{} $ {cmd}",
            host.username, host.hostname, host.port
        );
        audit_dbus(
            conn,
            &hdr,
            "UNIFI_SET_INFORM",
            &format!("{}@{} url={inform_url}", host.username, host.hostname),
            "ok",
        )
        .await;

        let state_arc = Arc::clone(&self.state);
        let session = connect_to_ssh_host(&host, &None, &state_arc)
            .await
            .map_err(|e| fdo::Error::Failed(format!("SSH connection failed: {e}")))?;

        let (exit_code, stdout, stderr) = session
            .exec(&cmd)
            .await
            .map_err(|e| fdo::Error::Failed(format!("command execution failed: {e}")))?;

        let result = serde_json::json!({
            "stdout": stdout,
            "stderr": stderr,
            "exit_code": exit_code,
        });

        Ok(result.to_string())
    }

    /// Call the UniFi Controller REST API.
    ///
    /// Authenticates with the stored credentials, then makes the API call.
    /// `method` is GET, POST, PUT, or DELETE.  `path` is the API path
    /// (e.g. `/proxy/network/api/s/default/stat/device`).  `body` is optional JSON.
    /// Returns the JSON response body.
    async fn unifi_api(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
        method: &str,
        path: &str,
        body: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_EXECUTE).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;

        let (controller_url, creds_label, api_verify_tls) = {
            let state = self.state.lock().await;
            let host = state
                .hosts
                .get(&id)
                .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;
            let url = host
                .unifi_controller_url
                .as_ref()
                .ok_or_else(|| fdo::Error::Failed("no UniFi controller URL configured".into()))?
                .clone();
            let label = host
                .unifi_api_token_ref
                .as_ref()
                .ok_or_else(|| fdo::Error::Failed("no UniFi credentials configured".into()))?
                .label()
                .to_owned();
            (url, label, host.api_verify_tls)
        };

        // Retrieve stored credentials (JSON: {"username": "...", "password": "..."}).
        let creds_bytes = secrets::retrieve_secret(&creds_label)
            .await
            .map_err(|e| fdo::Error::Failed(format!("retrieve UniFi credentials: {e}")))?;
        let creds_str = String::from_utf8(creds_bytes)
            .map_err(|e| fdo::Error::Failed(format!("invalid credentials encoding: {e}")))?;
        let creds: serde_json::Value = serde_json::from_str(&creds_str)
            .map_err(|e| fdo::Error::Failed(format!("parse credentials: {e}")))?;
        let username = creds["username"]
            .as_str()
            .ok_or_else(|| fdo::Error::Failed("missing username in credentials".into()))?;
        let password = creds["password"]
            .as_str()
            .ok_or_else(|| fdo::Error::Failed("missing password in credentials".into()))?;

        info!("unifi_api: {method} {controller_url}{path}");
        audit_dbus(
            conn,
            &hdr,
            "UNIFI_API",
            &format!("{method} {controller_url}{path}"),
            "ok",
        )
        .await;

        self.enforce_tls_pin_url(api_verify_tls, &controller_url)
            .await?;

        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(!api_verify_tls)
            .cookie_store(true)
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|e| fdo::Error::Failed(format!("HTTP client build failed: {e}")))?;

        // Authenticate: POST /api/auth/login.
        let login_url = format!("{controller_url}/api/auth/login");
        let login_body = serde_json::json!({
            "username": username,
            "password": password,
        });
        let login_resp = client
            .post(&login_url)
            .json(&login_body)
            .send()
            .await
            .map_err(|e| fdo::Error::Failed(format!("UniFi login request failed: {e}")))?;

        let login_status = login_resp.status().as_u16();
        if login_status >= 400 {
            let login_body_text = login_resp.text().await.unwrap_or_default();
            return Err(fdo::Error::Failed(format!(
                "UniFi login failed ({login_status}): {login_body_text}"
            )));
        }

        // Make the actual API call (session cookie is reused by the cookie jar).
        let url = format!("{controller_url}{path}");
        let mut req = match method.to_uppercase().as_str() {
            "GET" => client.get(&url),
            "POST" => client.post(&url),
            "PUT" => client.put(&url),
            "DELETE" => client.delete(&url),
            _ => return Err(fdo::Error::InvalidArgs(format!("invalid method: {method}"))),
        };

        if !body.is_empty() && method.to_uppercase() != "GET" {
            req = req
                .header("Content-Type", "application/json")
                .body(body.to_owned());
        }

        let resp = req
            .send()
            .await
            .map_err(|e| fdo::Error::Failed(format!("UniFi API request failed: {e}")))?;

        let status = resp.status().as_u16();
        let resp_body = resp
            .text()
            .await
            .map_err(|e| fdo::Error::Failed(format!("read response: {e}")))?;

        if status >= 400 {
            return Err(fdo::Error::Failed(format!(
                "UniFi API {status}: {resp_body}"
            )));
        }

        Ok(resp_body)
    }

    /// Store UniFi Controller URL and credentials for a host.
    ///
    /// Authenticates to verify the credentials are valid, then stores
    /// the URL on the host and the credentials in the secret service.
    async fn unifi_set_controller(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
        url: &str,
        username: &str,
        password: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;

        let api_verify_tls = {
            let state = self.state.lock().await;
            state
                .hosts
                .get(&id)
                .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?
                .api_verify_tls
        };

        // Validate the URL by attempting login (pin self-signed certs first).
        self.enforce_tls_pin_url(api_verify_tls, &url).await?;
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(!api_verify_tls)
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .map_err(|e| fdo::Error::Failed(format!("HTTP client: {e}")))?;

        let login_url = format!("{url}/api/auth/login");
        let login_body = serde_json::json!({
            "username": username,
            "password": password,
        });
        let resp = client
            .post(&login_url)
            .json(&login_body)
            .send()
            .await
            .map_err(|e| fdo::Error::Failed(format!("UniFi login failed: {e}")))?;

        let status = resp.status().as_u16();
        if status >= 400 {
            let body = resp.text().await.unwrap_or_default();
            return Err(fdo::Error::Failed(format!(
                "UniFi authentication failed ({status}): {body}"
            )));
        }

        // Store credentials as JSON in the secret service.
        let label = format!("supermgr/unifi/{}/credentials", id.simple());
        let creds = serde_json::json!({
            "username": username,
            "password": password,
        });
        secrets::store_secret(&label, creds.to_string().as_bytes())
            .await
            .map_err(|e| fdo::Error::Failed(format!("store credentials: {e}")))?;

        // Update the host record.
        let mut state = self.state.lock().await;
        let host = state
            .hosts
            .get_mut(&id)
            .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;
        host.unifi_controller_url = Some(url.to_owned());
        host.unifi_api_token_ref = Some(SecretRef::new(&label));
        host.updated_at = chrono::Utc::now();
        state
            .save_host(&state.hosts[&id].clone())
            .map_err(|e| fdo::Error::Failed(format!("save host: {e}")))?;

        info!("stored UniFi controller credentials for host {id} (url={url})");
        Ok(())
    }

    // =======================================================================
    // OPNsense REST API
    // =======================================================================

    /// Store OPNsense API credentials (key + secret) for an SSH host and
    /// validate them against the box. The credentials are persisted as a
    /// JSON blob in the system secret service under
    /// `supermgr/opnsense/<uuid>/credentials`; the host's `api_token_ref`
    /// is set to point at it and `api_port` is updated.
    async fn opnsense_set_credentials(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
        port: u16,
        api_key: &str,
        api_secret: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;
        if api_key.trim().is_empty() || api_secret.is_empty() {
            return Err(fdo::Error::InvalidArgs(
                "OPNsense API key and secret must not be empty".into(),
            ));
        }
        let port = if port == 0 { 443 } else { port };

        let (hostname, api_verify_tls) = {
            let state = self.state.lock().await;
            let host = state
                .hosts
                .get(&id)
                .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;
            (host.hostname.clone(), host.api_verify_tls)
        };

        // Validate by hitting an inexpensive authenticated endpoint.
        self.enforce_tls_pin_endpoint(api_verify_tls, &hostname, port)
            .await?;
        let creds = crate::opnsense::Credentials {
            key: api_key.trim().to_owned(),
            secret: api_secret.to_owned(),
        };
        let resp = crate::opnsense::request(
            &hostname,
            port,
            api_verify_tls,
            &creds,
            "GET",
            "/api/diagnostics/system/system_information",
            "",
        )
        .await
        .map_err(fdo::Error::Failed)?;
        if resp.status == 401 || resp.status == 403 {
            return Err(fdo::Error::Failed(format!(
                "OPNsense rejected the credentials (HTTP {}); verify the API key+secret in System → Access → Users",
                resp.status
            )));
        }
        if resp.status >= 400 {
            return Err(fdo::Error::Failed(format!(
                "OPNsense API returned HTTP {} during credential validation: {}",
                resp.status,
                resp.body.chars().take(200).collect::<String>()
            )));
        }

        let label = format!("supermgr/opnsense/{}/credentials", id.simple());
        let blob = serde_json::to_string(&creds)
            .map_err(|e| fdo::Error::Failed(format!("serialise credentials: {e}")))?;
        secrets::store_secret(&label, blob.as_bytes())
            .await
            .map_err(|e| fdo::Error::Failed(format!("store credentials: {e}")))?;

        let mut state = self.state.lock().await;
        let host = state
            .hosts
            .get_mut(&id)
            .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;
        host.api_token_ref = Some(SecretRef::new(&label));
        host.api_port = Some(port);
        host.updated_at = chrono::Utc::now();
        let host = host.clone();
        state
            .save_host(&host)
            .map_err(|e| fdo::Error::Failed(format!("save host: {e}")))?;

        info!("stored OPNsense credentials for host {id} ({hostname}:{port})");
        Ok(())
    }

    /// Issue a Basic-Auth API call to an OPNsense host and return the body as text.
    ///
    /// Mirrors `fortigate_api`: it's a thin authenticated HTTP proxy so the GUI
    /// can hit any endpoint without re-implementing credential handling.
    async fn opnsense_api(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
        method: &str,
        path: &str,
        body: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_EXECUTE).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;

        let (hostname, port, api_verify_tls, creds) = self.load_opnsense_creds(&id).await?;

        audit_dbus(
            conn,
            &hdr,
            "OPNSENSE_API",
            &format!("{method} {path} on {host_id}"),
            "ok",
        )
        .await;
        self.enforce_tls_pin_endpoint(api_verify_tls, &hostname, port)
            .await?;
        let resp =
            crate::opnsense::request(&hostname, port, api_verify_tls, &creds, method, path, body)
                .await
                .map_err(fdo::Error::Failed)?;
        if resp.status >= 400 {
            return Err(fdo::Error::Failed(format!(
                "OPNsense API returned HTTP {}: {}",
                resp.status,
                resp.body.chars().take(500).collect::<String>()
            )));
        }
        Ok(resp.body)
    }

    /// Composite status snapshot for the dashboard.
    ///
    /// Returns the [`crate::opnsense::OpnSenseStatus`] struct serialised as JSON.
    /// Individual underlying endpoint failures are tolerated and surface as
    /// missing fields in the returned struct rather than failing the whole call.
    async fn opnsense_get_status(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_EXECUTE).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;
        let (hostname, port, api_verify_tls, creds) = self.load_opnsense_creds(&id).await?;
        self.enforce_tls_pin_endpoint(api_verify_tls, &hostname, port)
            .await?;
        let status = crate::opnsense::get_status(&hostname, port, api_verify_tls, &creds).await;
        serde_json::to_string(&status)
            .map_err(|e| fdo::Error::Failed(format!("serialise status: {e}")))
    }

    /// Download the running OPNsense config and save it to the shared backup
    /// directory.
    ///
    /// Mirrors `fortigate_backup_config`: uses the same `/etc/supermgrd/backups/`
    /// directory and `<host>_<ts>.xml` naming so all vendor backups land in
    /// one place. Returns the filename written.
    async fn opnsense_backup_config(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_EXECUTE).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;
        let (hostname, port, api_verify_tls, creds) = self.load_opnsense_creds(&id).await?;

        audit_dbus(
            conn,
            &hdr,
            "OPNSENSE_BACKUP",
            &format!("backup config for {host_id}"),
            "ok",
        )
        .await;
        self.enforce_tls_pin_endpoint(api_verify_tls, &hostname, port)
            .await?;
        let resp = crate::opnsense::request(
            &hostname,
            port,
            api_verify_tls,
            &creds,
            "GET",
            "/api/core/backup/download/this",
            "",
        )
        .await
        .map_err(fdo::Error::Failed)?;
        if resp.status != 200 {
            return Err(fdo::Error::Failed(format!(
                "OPNsense backup download returned HTTP {}: {}",
                resp.status,
                resp.body.chars().take(200).collect::<String>()
            )));
        }

        let backup_dir = PathBuf::from("/etc/supermgrd/backups");
        tokio::fs::create_dir_all(&backup_dir)
            .await
            .map_err(|e| fdo::Error::Failed(format!("create backup dir: {e}")))?;
        let ts = chrono::Utc::now().format("%Y%m%d_%H%M%S");
        let safe_host: String = hostname
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '-' || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        // OPNsense's backup is XML; use a different extension than FortiGate's
        // .conf so the existing list_config_versions filter doesn't surface
        // them as FortiGate backups.
        let filename = format!("{safe_host}_{ts}.opnsense.xml");
        let filepath = backup_dir.join(&filename);
        tokio::fs::write(&filepath, resp.body.as_bytes())
            .await
            .map_err(|e| fdo::Error::Failed(format!("write backup: {e}")))?;
        info!(
            "opnsense_backup_config: saved {filepath:?} ({} bytes)",
            resp.body.len()
        );
        Ok(filename)
    }

    // =======================================================================
    // Sophos XML Configuration API
    // =======================================================================

    /// Store Sophos WebAdmin credentials (username + password) for an SSH host
    /// and validate them against the box.
    ///
    /// Sophos has no token endpoint and reuses the WebAdmin credentials on
    /// every API call, so they are stored as a JSON `{username, password}`
    /// blob in the system secret service under
    /// `supermgr/sophos/<uuid>/credentials`. The host's `api_token_ref` is
    /// set to point at it and `api_port` is updated.
    ///
    /// `port` is the WebAdmin HTTPS port (typically 4444; 443 if the appliance
    /// publishes WebAdmin on the standard port). Defaults to 4444 if 0.
    async fn sophos_set_credentials(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
        port: u16,
        username: &str,
        password: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;
        if username.trim().is_empty() || password.is_empty() {
            return Err(fdo::Error::InvalidArgs(
                "Sophos username and password must not be empty".into(),
            ));
        }
        let port = if port == 0 { 4444 } else { port };

        let (hostname, api_verify_tls) = {
            let state = self.state.lock().await;
            let host = state
                .hosts
                .get(&id)
                .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;
            (host.hostname.clone(), host.api_verify_tls)
        };

        let creds = crate::sophos::Credentials {
            username: username.trim().to_owned(),
            password: password.to_owned(),
        };
        // Cheapest documented operation that exercises authentication: a
        // no-op `<Get><Login/></Get>` would be ideal, but Sophos returns a
        // login error if the inner block is empty. Query the firewall-rule
        // count which exists on every appliance.
        self.enforce_tls_pin_endpoint(api_verify_tls, &hostname, port)
            .await?;
        let probe = "<Get><FirewallRule></FirewallRule></Get>";
        let resp = crate::sophos::xml_request(&hostname, port, api_verify_tls, &creds, probe)
            .await
            .map_err(fdo::Error::Failed)?;
        if !crate::sophos::looks_successful(&resp.body) {
            // Sophos signals auth failure in the body, not the HTTP status.
            return Err(fdo::Error::Failed(format!(
                "Sophos rejected credentials or returned an error (HTTP {}): {}",
                resp.status,
                resp.body.chars().take(200).collect::<String>()
            )));
        }

        let label = format!("supermgr/sophos/{}/credentials", id.simple());
        let blob = serde_json::to_string(&creds)
            .map_err(|e| fdo::Error::Failed(format!("serialise credentials: {e}")))?;
        secrets::store_secret(&label, blob.as_bytes())
            .await
            .map_err(|e| fdo::Error::Failed(format!("store credentials: {e}")))?;

        let mut state = self.state.lock().await;
        let host = state
            .hosts
            .get_mut(&id)
            .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;
        host.api_token_ref = Some(SecretRef::new(&label));
        host.api_port = Some(port);
        host.updated_at = chrono::Utc::now();
        let host = host.clone();
        state
            .save_host(&host)
            .map_err(|e| fdo::Error::Failed(format!("save host: {e}")))?;

        info!("stored Sophos credentials for host {id} ({hostname}:{port})");
        Ok(())
    }

    /// Send a Sophos XML Configuration API operation and return the raw XML
    /// response body.
    ///
    /// `inner_xml` is the operation block (e.g. `<Get><FirewallRule/></Get>`);
    /// the `<Request>` envelope and `<Login>` block are added automatically.
    /// The caller is responsible for XML-escaping any user-supplied values
    /// inside `inner_xml`.
    ///
    /// **Note:** Sophos always returns HTTP 200; success/failure is encoded
    /// in the `<Status code="N">` tag of the response body. Use
    /// [`crate::sophos::looks_successful`] to discriminate at a glance, or
    /// parse the body for finer-grained checks.
    async fn sophos_xml_api(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
        inner_xml: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_EXECUTE).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;
        let (hostname, port, api_verify_tls, creds) = self.load_sophos_creds(&id).await?;

        audit_dbus(conn, &hdr, "SOPHOS_API", &format!("op on {host_id}"), "ok").await;
        self.enforce_tls_pin_endpoint(api_verify_tls, &hostname, port)
            .await?;
        let resp = crate::sophos::xml_request(&hostname, port, api_verify_tls, &creds, inner_xml)
            .await
            .map_err(fdo::Error::Failed)?;
        if resp.status >= 400 {
            return Err(fdo::Error::Failed(format!(
                "Sophos returned HTTP {}: {}",
                resp.status,
                resp.body.chars().take(500).collect::<String>()
            )));
        }
        Ok(resp.body)
    }

    // =======================================================================
    // SSH test connection
    // =======================================================================

    /// Test SSH and (optionally) FortiGate API connectivity for a host.
    ///
    /// Returns a JSON object like `{"ssh": "ok", "api": "ok"}` or
    /// `{"ssh": "timeout", "api": "auth_failed"}`.  The `api` field is only
    /// present when the host has a FortiGate API token configured.
    async fn test_host_connection(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_EXECUTE).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;

        let host = {
            let state = self.state.lock().await;
            state
                .hosts
                .get(&id)
                .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?
                .clone()
        };

        info!(
            "test_host_connection: testing {}@{}:{}",
            host.username, host.hostname, host.port
        );

        // --- Test SSH connectivity ---
        let state_arc = Arc::clone(&self.state);
        let ssh_result = match tokio::time::timeout(
            Duration::from_secs(10),
            connect_to_ssh_host(&host, &None, &state_arc),
        )
        .await
        {
            Ok(Ok(_session)) => "ok".to_string(),
            Ok(Err(e)) => {
                let msg = e.to_string();
                if msg.contains("auth") || msg.contains("Auth") {
                    "auth_failed".to_string()
                } else if msg.contains("refused") {
                    "connection_refused".to_string()
                } else {
                    format!("error: {msg}")
                }
            }
            Err(_) => "timeout".to_string(),
        };

        // --- Test FortiGate API connectivity (if configured) ---
        let api_result = if let Some(token_ref) = &host.api_token_ref {
            let token_label = token_ref.label().to_owned();
            let api_port = host.api_port.unwrap_or(443);

            match secrets::retrieve_secret(&token_label).await {
                Ok(token_bytes) => match String::from_utf8(token_bytes) {
                    Ok(token) => {
                        let token = token.trim().to_owned();
                        let url = format!(
                            "https://{}:{}/api/v2/monitor/system/status",
                            host.hostname, api_port,
                        );
                        self.enforce_tls_pin_url(host.api_verify_tls, &url).await?;
                        let client = reqwest::Client::builder()
                            .danger_accept_invalid_certs(!host.api_verify_tls)
                            .timeout(Duration::from_secs(10))
                            .build()
                            .map_err(|e| fdo::Error::Failed(format!("HTTP client: {e}")))?;

                        match client
                            .get(&url)
                            .query(&[("access_token", &token)])
                            .send()
                            .await
                        {
                            Ok(resp) => {
                                let status = resp.status().as_u16();
                                if status == 200 {
                                    Some("ok".to_string())
                                } else if status == 401 || status == 403 {
                                    Some("auth_failed".to_string())
                                } else {
                                    Some(format!("http_{status}"))
                                }
                            }
                            Err(e) => {
                                if e.is_timeout() {
                                    Some("timeout".to_string())
                                } else {
                                    Some(format!("error: {e}"))
                                }
                            }
                        }
                    }
                    Err(_) => Some("error: invalid token encoding".to_string()),
                },
                Err(e) => Some(format!("error: retrieve token: {e}")),
            }
        } else {
            None
        };

        let mut result = serde_json::json!({ "ssh": ssh_result });
        if let Some(api) = api_result {
            result["api"] = serde_json::Value::String(api);
        }

        info!("test_host_connection result for {id}: {result}");
        Ok(result.to_string())
    }

    // =======================================================================
    // Config versioning
    // =======================================================================

    /// Save a generated config with a timestamp for later comparison.
    ///
    /// Stores the config text to `/etc/supermgrd/configs/{customer}_{timestamp}.conf`
    /// and returns the filename.
    async fn save_config_version(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        customer: &str,
        device_type: &str,
        config: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        if device_type.is_empty()
            || device_type.len() > 64
            || !device_type
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
        {
            return Err(fdo::Error::InvalidArgs(
                "invalid configuration device type".into(),
            ));
        }

        let dir = PathBuf::from("/etc/supermgrd/configs");
        std::fs::create_dir_all(&dir)
            .map_err(|e| fdo::Error::Failed(format!("cannot create config dir: {e}")))?;

        let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
        let sanitized = customer
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect::<String>();
        let filename = format!(
            "{}_{}_{}_{}.conf",
            sanitized,
            device_type.to_lowercase(),
            ts,
            Uuid::new_v4().simple()
        );
        let path = dir.join(&filename);

        let bytes = config.as_bytes().to_vec();
        tokio::task::spawn_blocking(move || {
            crate::secure_file::create_private(&path, &bytes, None)
        })
        .await
        .map_err(|e| fdo::Error::Failed(format!("config write task: {e}")))?
        .map_err(|e| fdo::Error::Failed(format!("cannot write private config file: {e}")))?;

        info!("saved config version: {filename}");
        Ok(filename)
    }

    /// List saved config versions for a customer.
    ///
    /// Returns a JSON array of objects with `filename` and `timestamp` fields.
    async fn list_config_versions(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        customer: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let dir = PathBuf::from("/etc/supermgrd/configs");
        if !dir.exists() {
            return Ok("[]".into());
        }

        let sanitized = customer
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect::<String>();

        let mut entries = Vec::new();
        let read_dir = std::fs::read_dir(&dir)
            .map_err(|e| fdo::Error::Failed(format!("cannot read config dir: {e}")))?;

        for entry in read_dir.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with(&sanitized) && name.ends_with(".conf") {
                let meta = entry.metadata().ok();
                let modified = meta
                    .and_then(|m| m.modified().ok())
                    .map(|t| {
                        let dt: chrono::DateTime<chrono::Utc> = t.into();
                        dt.to_rfc3339()
                    })
                    .unwrap_or_default();
                entries.push(serde_json::json!({
                    "filename": name,
                    "timestamp": modified,
                }));
            }
        }

        // Sort newest first
        entries.sort_by(|a, b| {
            let ta = a["timestamp"].as_str().unwrap_or("");
            let tb = b["timestamp"].as_str().unwrap_or("");
            tb.cmp(ta)
        });

        serde_json::to_string(&entries)
            .map_err(|e| fdo::Error::Failed(format!("serialisation failed: {e}")))
    }

    /// Retrieve a previously saved config version by filename.
    async fn get_config_version(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        filename: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        // Sanitize: only allow simple filenames (no path traversal)
        if filename.is_empty()
            || filename.contains('/')
            || filename.contains('\\')
            || filename.contains("..")
            || filename.chars().any(char::is_control)
        {
            return Err(fdo::Error::InvalidArgs("invalid filename".into()));
        }
        let path = PathBuf::from("/etc/supermgrd/configs").join(filename);
        std::fs::read_to_string(&path)
            .map_err(|e| fdo::Error::Failed(format!("cannot read config file: {e}")))
    }

    // =======================================================================
    // Signals
    // =======================================================================

    /// Emitted on every VPN state transition.  `state_json` is a JSON-encoded
    /// [`supermgr_core::vpn::state::VpnState`].
    #[zbus(signal)]
    async fn state_changed(ctx: &SignalEmitter<'_>, state_json: String) -> zbus::Result<()>;

    /// Emitted approximately every 5 seconds while a tunnel is active.
    /// `stats_json` is a JSON-encoded [`supermgr_core::vpn::state::TunnelStats`].
    #[zbus(signal)]
    async fn stats_updated(ctx: &SignalEmitter<'_>, stats_json: String) -> zbus::Result<()>;

    /// Emitted during Azure Entra ID authentication to present the device-code
    /// challenge to the user.  The GUI should show `user_code` and direct the
    /// user to `verification_url` (typically `https://microsoft.com/devicelogin`).
    #[zbus(signal)]
    async fn auth_challenge(
        ctx: &SignalEmitter<'_>,
        user_code: String,
        verification_url: String,
    ) -> zbus::Result<()>;

    /// Emitted during multi-host SSH operations (push/revoke) to report
    /// per-host progress.
    #[zbus(signal)]
    async fn ssh_operation_progress(
        ctx: &SignalEmitter<'_>,
        operation_id: String,
        host_label: String,
        message: String,
    ) -> zbus::Result<()>;

    // =======================================================================
    // FortiGate config backup
    // =======================================================================

    /// Download the FortiGate running config and save it to disk.
    ///
    /// Calls `GET /api/v2/monitor/system/config/backup?scope=global` and
    /// saves to `/etc/supermgrd/backups/{hostname}_{timestamp}.conf`.
    async fn fortigate_backup_config(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_EXECUTE).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;

        let (hostname, api_port, api_verify_tls, token_label) = {
            let state = self.state.lock().await;
            let host = state
                .hosts
                .get(&id)
                .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?;
            let label = host
                .api_token_ref
                .as_ref()
                .ok_or_else(|| fdo::Error::Failed("no API token configured for this host".into()))?
                .label()
                .to_owned();
            (
                host.hostname.clone(),
                host.api_port.unwrap_or(443),
                host.api_verify_tls,
                label,
            )
        };

        let token_bytes = secrets::retrieve_secret(&token_label)
            .await
            .map_err(|e| fdo::Error::Failed(format!("retrieve API token: {e}")))?;
        let token = String::from_utf8(token_bytes)
            .map_err(|e| fdo::Error::Failed(format!("invalid API token encoding: {e}")))?;
        let token = token.trim().to_owned();

        let url = format!(
            "https://{hostname}:{api_port}/api/v2/monitor/system/config/backup?scope=global"
        );
        info!("fortigate_backup_config: POST {url}");
        audit_dbus(conn, &hdr, "FG_BACKUP", &format!("POST {url}"), "ok").await;

        self.enforce_tls_pin_url(api_verify_tls, &url).await?;

        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(!api_verify_tls)
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .map_err(|e| fdo::Error::Failed(format!("HTTP client build failed: {e}")))?;

        let resp = client
            .post(&url)
            .header("Authorization", format!("Bearer {token}"))
            .header("Content-Length", "0")
            .send()
            .await
            .map_err(|e| {
                let msg = e.to_string().replace(&token, "***");
                error!("fortigate_backup_config: request failed: {msg}");
                if e.is_timeout() {
                    fdo::Error::Failed(format!(
                        "backup request timed out: the FortiGate at {hostname}:{api_port} \
                         did not respond within 60 s — the device may be under heavy load"
                    ))
                } else if e.is_connect() {
                    fdo::Error::Failed(format!(
                        "cannot connect to FortiGate at {hostname}:{api_port}: {msg} — \
                         check that the device is online and the API port is correct"
                    ))
                } else {
                    fdo::Error::Failed(format!("backup request failed: {msg}"))
                }
            })?;

        let status = resp.status().as_u16();
        info!("fortigate_backup_config: HTTP {status}");
        let body = resp
            .text()
            .await
            .map_err(|e| fdo::Error::Failed(format!("read response: {e}")))?;

        if status >= 400 {
            error!(
                "fortigate_backup_config: API error {status}: {}",
                supermgr_core::sanitize::truncate_utf8(&body, 200)
            );
            let detail = match status {
                401 => "authentication failed: invalid or expired API token",
                403 => "permission denied: the API token lacks backup privileges",
                404 => "backup endpoint not found: check FortiGate firmware version",
                _ if status >= 500 => "FortiGate internal error: try again later",
                _ => "",
            };
            return Err(fdo::Error::Failed(if detail.is_empty() {
                format!(
                    "FortiGate backup API error (HTTP {status}): {}",
                    supermgr_core::sanitize::truncate_utf8(&body, 200)
                )
            } else {
                format!("FortiGate backup failed: {detail} (HTTP {status})")
            }));
        }

        // Save to /etc/supermgrd/backups/
        let backup_dir = PathBuf::from("/etc/supermgrd/backups");
        tokio::fs::create_dir_all(&backup_dir)
            .await
            .map_err(|e| fdo::Error::Failed(format!("create backup dir: {e}")))?;

        let ts = chrono::Utc::now().format("%Y%m%d_%H%M%S");
        // Sanitise hostname for use in filename.
        let safe_host: String = hostname
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '-' || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let filename = format!("{safe_host}_{ts}.conf");
        let filepath = backup_dir.join(&filename);

        tokio::fs::write(&filepath, &body)
            .await
            .map_err(|e| fdo::Error::Failed(format!("write backup: {e}")))?;

        info!(
            "fortigate_backup_config: saved {filepath:?} ({} bytes)",
            body.len()
        );
        Ok(filename)
    }

    // =======================================================================
    // FortiGate CIS compliance check
    // =======================================================================

    /// Run CIS benchmark checks against a FortiGate device via SSH.
    ///
    /// SSHes into the device and runs a series of `show` commands, checking the
    /// output against CIS FortiGate hardening recommendations.
    ///
    /// Returns a JSON object with individual check results and a summary score.
    /// Run the CIS Linux baseline over SSH and persist the result.
    ///
    /// Ungated, like the other read-only inspection methods: it opens an SSH
    /// session with credentials the daemon already holds and runs seven
    /// read-only commands (`sshd -T`, `sysctl -n`, `systemctl is-active`).
    /// Nothing is changed on the target, so this belongs with `ListHosts`
    /// rather than with the methods that stage credentials or reroute traffic.
    ///
    /// Persisted before returning so a GUI that dies between the scan and the
    /// reply does not lose a result that took seven round-trips to produce.
    async fn compliance_run_linux(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
        triggered_by: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_EXECUTE).await?;
        use supermgr_core::compliance::TriggerKind;

        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;
        let host = {
            let state = self.state.lock().await;
            state
                .hosts
                .get(&id)
                .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?
                .clone()
        };

        // Unrecognised values read as Manual rather than erroring: the trigger
        // is provenance for the history list, and refusing a whole scan over a
        // mislabelled cause would be the wrong trade.
        let trigger = match triggered_by {
            "scheduled" => TriggerKind::Scheduled,
            "post_deploy" => TriggerKind::PostDeploy,
            _ => TriggerKind::Manual,
        };

        info!(
            "compliance_run_linux: {}@{}:{}",
            host.username, host.hostname, host.port
        );

        let session = connect_to_ssh_host(&host, &None, &self.state)
            .await
            .map_err(|e| fdo::Error::Failed(format!("SSH connection failed: {e}")))?;

        // `run_baseline` asks for a closure rather than a session, which is
        // why the Linux baseline needed no porting to live here: the daemon
        // supplies its own transport. stderr is folded in because the checks
        // read stdout while diagnostics land on stderr.
        //
        // The exit status is passed through rather than dropped. Discarding it
        // left the runner unable to distinguish a wrong setting from a command
        // that never ran, and an unprivileged `sshd -T` was consequently
        // reported as a root-login finding.
        let run = supermgr_core::ssh_compliance::run_baseline(
            &id.simple().to_string(),
            Some(&host.hostname),
            trigger,
            |cmd| {
                let session = &session;
                async move {
                    let (status, stdout, stderr) = session
                        .exec(&cmd)
                        .await
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    let combined = if stderr.is_empty() {
                        stdout
                    } else {
                        format!("{stdout}\n{stderr}")
                    };
                    Ok(supermgr_core::ssh_compliance::CmdOutput::new(
                        combined,
                        i32::try_from(status).unwrap_or(-1),
                    ))
                }
            },
        )
        .await;
        let _ = session.disconnect().await;

        // Non-fatal: the caller gets the run either way. A scan we performed
        // and could not file is still a scan we performed.
        if let Err(e) = supermgr_core::compliance::persist_run(&run) {
            warn!("compliance_run_linux: could not persist run: {e:#}");
        }

        // File the failures as findings, so a failed control gets a
        // disposition, a first-seen date and a history an operator can accept a
        // risk against — none of which a run alone provides.
        //
        // Scoped to the host's customer, falling back to the host id. An empty
        // scope would fail slug validation, and silently dropping the findings
        // because nobody filled in a customer field is worse than filing them
        // somewhere findable.
        let scope = supermgr_core::findings_store::scope_for_customer(&host.customer, &id);
        match supermgr_core::findings_store::reconcile_compliance(
            &scope,
            &run,
            &supermgr_core::ssh_compliance::linux_default_checks(),
        ) {
            Ok(diff) => info!(
                "compliance_run_linux: findings for {scope} — {} new, {} still open, \
                 {} regressed, {} auto-resolved",
                diff.new_findings.len(),
                diff.still_open.len(),
                diff.regressed.len(),
                diff.auto_resolved.len(),
            ),
            // Non-fatal for the same reason `persist_run` is: the caller asked
            // for a scan and the scan happened. Losing the filing is worth a
            // warning, not throwing away seven round-trips of results.
            Err(e) => warn!("compliance_run_linux: could not file findings: {e:#}"),
        }

        serde_json::to_string(&run).map_err(|e| fdo::Error::Failed(format!("serialise run: {e}")))
    }

    /// Run summaries for a host, newest first.
    async fn compliance_history(&self, host_id: &str, limit: u32) -> fdo::Result<String> {
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;
        let history =
            supermgr_core::compliance::load_history(&id.simple().to_string(), limit as usize)
                .map_err(|e| fdo::Error::Failed(format!("read history: {e:#}")))?;
        serde_json::to_string(&history)
            .map_err(|e| fdo::Error::Failed(format!("serialise history: {e}")))
    }

    /// One stored run in full.
    async fn compliance_get_run(&self, host_id: &str, run_id: &str) -> fdo::Result<String> {
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;
        let run_uuid = Uuid::parse_str(run_id)
            .map_err(|_| fdo::Error::InvalidArgs("invalid run_id UUID".into()))?;
        let run = supermgr_core::compliance::load_run(
            &id.simple().to_string(),
            &run_uuid.simple().to_string(),
        )
        .map_err(|e| fdo::Error::Failed(format!("read run: {e:#}")))?;
        serde_json::to_string(&run).map_err(|e| fdo::Error::Failed(format!("serialise run: {e}")))
    }

    /// The check library, including any user-supplied checks.
    async fn compliance_list_checks(&self) -> fdo::Result<String> {
        let checks = supermgr_core::compliance::list_checks();
        serde_json::to_string(&checks)
            .map_err(|e| fdo::Error::Failed(format!("serialise checks: {e}")))
    }

    /// Names of persisted scopes, including archived customers and hosts.
    async fn findings_scopes(&self) -> fdo::Result<Vec<String>> {
        supermgr_core::findings_store::list_scopes()
            .map_err(|e| fdo::Error::Failed(format!("list scopes: {e}")))
    }

    /// Every stored finding for a scope, newest-triage-first.
    ///
    /// Read-only, so it needs no polkit gate for the same reason
    /// `ComplianceRunLinux` does not: it reveals nothing a caller allowed onto
    /// the bus at all cannot already read. That the bus is now restricted to
    /// root and the `supermgr` group is what makes that true — see
    /// `contrib/dbus/org.supermgr.Daemon.conf`.
    async fn findings_list(&self, scope: &str) -> fdo::Result<String> {
        let findings = supermgr_core::findings_store::list_findings(scope)
            .map_err(|e| fdo::Error::Failed(format!("list findings: {e:#}")))?;
        serde_json::to_string(&findings)
            .map_err(|e| fdo::Error::Failed(format!("serialise findings: {e}")))
    }

    /// Counts for a scope, for a dashboard tile without loading every finding.
    async fn findings_summary(&self, scope: &str) -> fdo::Result<String> {
        let summary = supermgr_core::findings_store::summary(scope)
            .map_err(|e| fdo::Error::Failed(format!("findings summary: {e:#}")))?;
        serde_json::to_string(&summary)
            .map_err(|e| fdo::Error::Failed(format!("serialise summary: {e}")))
    }

    /// Move a finding through triage: accept the risk, mark it fixed, or call it
    /// a false positive.
    ///
    /// `disposition` is JSON matching `findings_store::Disposition` — a tagged
    /// enum, so the reason and expiry travel with the state rather than as
    /// loose parallel arguments that can disagree with it.
    ///
    /// This one *writes*, and what it writes is an audit trail: "who accepted
    /// this risk, and when" is the question an auditor asks. `by` is recorded
    /// from the caller's uid rather than taken as an argument, because a
    /// self-reported author in an audit log is worth nothing.
    async fn findings_set_disposition(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        scope: &str,
        key: &str,
        disposition: &str,
        note: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_MANAGE).await?;
        let parsed: supermgr_core::findings_store::Disposition = serde_json::from_str(disposition)
            .map_err(|e| fdo::Error::InvalidArgs(format!("disposition is not valid JSON: {e}")))?;

        // Resolved to a username where possible, since a uid in an audit log
        // makes the reader go looking. Falls back to the uid rather than
        // refusing: an unresolvable account is still better provenance than
        // nothing, and the disposition is worth recording either way.
        let by = match caller_uid(conn, &hdr).await {
            Ok(uid) => nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
                .ok()
                .flatten()
                .map_or_else(|| format!("uid:{uid}"), |u| u.name),
            Err(e) => {
                warn!("findings_set_disposition: cannot identify caller: {e}");
                "unknown".to_owned()
            }
        };

        info!(
            "findings_set_disposition: {scope}/{key} -> {} by {by}",
            parsed.label()
        );
        let updated = supermgr_core::findings_store::set_disposition(scope, key, parsed, &by, note)
            .map_err(|e| fdo::Error::Failed(format!("set disposition: {e:#}")))?;
        serde_json::to_string(&updated)
            .map_err(|e| fdo::Error::Failed(format!("serialise finding: {e}")))
    }

    /// What changed between a run and the one before it.
    async fn compliance_drift(&self, host_id: &str, run_id: &str) -> fdo::Result<String> {
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;
        let run_uuid = Uuid::parse_str(run_id)
            .map_err(|_| fdo::Error::InvalidArgs("invalid run_id UUID".into()))?;
        let report = supermgr_core::compliance::drift_against_previous(
            &id.simple().to_string(),
            &run_uuid.simple().to_string(),
        )
        .map_err(|e| fdo::Error::Failed(format!("compute drift: {e:#}")))?;
        serde_json::to_string(&report)
            .map_err(|e| fdo::Error::Failed(format!("serialise drift: {e}")))
    }

    async fn fortigate_compliance_check(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_EXECUTE).await?;
        let id =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;

        let host = {
            let state = self.state.lock().await;
            state
                .hosts
                .get(&id)
                .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?
                .clone()
        };

        info!(
            "fortigate_compliance_check: {}@{}:{}",
            host.username, host.hostname, host.port
        );
        audit_dbus(
            conn,
            &hdr,
            "FG_COMPLIANCE",
            &format!("{}@{}", host.username, host.hostname),
            "ok",
        )
        .await;

        let state_arc = Arc::clone(&self.state);
        let session = connect_to_ssh_host(&host, &None, &state_arc)
            .await
            .map_err(|e| fdo::Error::Failed(format!("SSH connection failed: {e}")))?;

        let mut checks: Vec<serde_json::Value> = Vec::new();

        // --- Check 1: admin-sport (non-default HTTPS port) ---
        let (_, out, _) = session
            .exec("show system global | grep admin-sport")
            .await
            .map_err(|e| fdo::Error::Failed(format!("exec failed: {e}")))?;
        let port_val = out
            .lines()
            .find(|l| l.contains("admin-sport"))
            .and_then(|l| l.split_whitespace().last())
            .unwrap_or("443");
        checks.push(serde_json::json!({
            "name": "Admin HTTPS non-default port",
            "status": if port_val.trim() != "443" { "pass" } else { "fail" },
            "detail": format!("Port {}", port_val.trim()),
        }));

        // --- Check 2: strong-crypto ---
        let (_, out, _) = session
            .exec("show system global | grep strong-crypto")
            .await
            .map_err(|e| fdo::Error::Failed(format!("exec failed: {e}")))?;
        let strong_crypto = out.contains("enable");
        checks.push(serde_json::json!({
            "name": "Strong crypto enabled",
            "status": if strong_crypto { "pass" } else { "fail" },
            "detail": if strong_crypto { "strong-crypto enabled" } else { "strong-crypto not enabled" },
        }));

        // --- Check 3: admin-telnet disabled ---
        let (_, out, _) = session
            .exec("show system global | grep admin-telnet")
            .await
            .map_err(|e| fdo::Error::Failed(format!("exec failed: {e}")))?;
        let telnet_disabled = out.contains("disable");
        checks.push(serde_json::json!({
            "name": "Telnet disabled",
            "status": if telnet_disabled { "pass" } else { "fail" },
            "detail": if telnet_disabled { "admin-telnet disabled" } else { "admin-telnet not disabled" },
        }));

        // --- Check 4: password-policy min-length >= 14 ---
        let (_, out, _) = session
            .exec("show system password-policy | grep min-length")
            .await
            .map_err(|e| fdo::Error::Failed(format!("exec failed: {e}")))?;
        let min_len: u32 = out
            .lines()
            .find(|l| l.contains("min-length"))
            .and_then(|l| l.split_whitespace().last())
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        checks.push(serde_json::json!({
            "name": "Password min-length >= 14",
            "status": if min_len >= 14 { "pass" } else { "fail" },
            "detail": format!("min-length {}", min_len),
        }));

        // --- Check 5: password expiry enabled ---
        let (_, out, _) = session
            .exec("show system password-policy | grep expire-status")
            .await
            .map_err(|e| fdo::Error::Failed(format!("exec failed: {e}")))?;
        let expire_enabled = out.contains("enable");
        checks.push(serde_json::json!({
            "name": "Password expiry enabled",
            "status": if expire_enabled { "pass" } else { "fail" },
            "detail": if expire_enabled { "expire-status enabled" } else { "expire-status not enabled" },
        }));

        // --- Check 6: implicit firewall policy logging ---
        let (_, out, _) = session
            .exec("show log setting | grep fwpolicy-implicit-log")
            .await
            .map_err(|e| fdo::Error::Failed(format!("exec failed: {e}")))?;
        let implicit_log = out.contains("enable");
        checks.push(serde_json::json!({
            "name": "Implicit policy logging",
            "status": if implicit_log { "pass" } else { "fail" },
            "detail": if implicit_log { "fwpolicy-implicit-log enabled" } else { "fwpolicy-implicit-log not enabled" },
        }));

        // --- Check 7: WAN1 allowaccess has no https ---
        let (_, out, _) = session
            .exec("show system interface wan1 | grep allowaccess")
            .await
            .map_err(|e| fdo::Error::Failed(format!("exec failed: {e}")))?;
        let wan_has_https = out.to_lowercase().contains("https");
        checks.push(serde_json::json!({
            "name": "WAN1 no HTTPS management",
            "status": if !wan_has_https { "pass" } else { "fail" },
            "detail": if wan_has_https { "https found in WAN1 allowaccess" } else { "https not in WAN1 allowaccess" },
        }));

        // --- Check 8: WAN1 allowaccess has no ssh ---
        let wan_has_ssh = out.to_lowercase().contains("ssh");
        checks.push(serde_json::json!({
            "name": "WAN1 no SSH management",
            "status": if !wan_has_ssh { "pass" } else { "fail" },
            "detail": if wan_has_ssh { "ssh found in WAN1 allowaccess" } else { "ssh not in WAN1 allowaccess" },
        }));

        // --- Check 9: DoS policy exists ---
        let (_, out, _) = session
            .exec("show firewall DoS-policy")
            .await
            .map_err(|e| fdo::Error::Failed(format!("exec failed: {e}")))?;
        let has_dos_policy = out.contains("edit ");
        checks.push(serde_json::json!({
            "name": "DoS policy configured",
            "status": if has_dos_policy { "pass" } else { "fail" },
            "detail": if has_dos_policy { "DoS policy entries found" } else { "no DoS policy entries" },
        }));

        // --- Check 10: admin-maintainer disabled ---
        let (_, out, _) = session
            .exec("show system global | grep admin-maintainer")
            .await
            .map_err(|e| fdo::Error::Failed(format!("exec failed: {e}")))?;
        let maintainer_disabled = out.contains("disable");
        checks.push(serde_json::json!({
            "name": "Admin maintainer disabled",
            "status": if maintainer_disabled { "pass" } else { "fail" },
            "detail": if maintainer_disabled { "admin-maintainer disabled" } else { "admin-maintainer not disabled" },
        }));

        // --- Check 11: NTP configured ---
        let (_, out, _) = session
            .exec("show system ntp | grep ntpsync")
            .await
            .map_err(|e| fdo::Error::Failed(format!("exec failed: {e}")))?;
        let ntp_enabled = out.contains("enable");
        checks.push(serde_json::json!({
            "name": "NTP synchronisation enabled",
            "status": if ntp_enabled { "pass" } else { "fail" },
            "detail": if ntp_enabled { "ntpsync enabled" } else { "ntpsync not enabled" },
        }));

        // --- Check 12: Idle timeout <= 15 minutes ---
        let (_, out, _) = session
            .exec("show system global | grep admintimeout")
            .await
            .map_err(|e| fdo::Error::Failed(format!("exec failed: {e}")))?;
        let timeout: u32 = out
            .lines()
            .find(|l| l.contains("admintimeout"))
            .and_then(|l| l.split_whitespace().last())
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        checks.push(serde_json::json!({
            "name": "Admin idle timeout <= 15 min",
            "status": if timeout > 0 && timeout <= 15 { "pass" } else { "fail" },
            "detail": format!("admintimeout {}", timeout),
        }));

        // --- Check 13: Local-in policy present ---
        let (_, out, _) = session
            .exec("show firewall local-in-policy")
            .await
            .map_err(|e| fdo::Error::Failed(format!("exec failed: {e}")))?;
        let has_local_in = out.contains("edit ");
        checks.push(serde_json::json!({
            "name": "Local-in policy configured",
            "status": if has_local_in { "pass" } else { "fail" },
            "detail": if has_local_in { "local-in-policy entries found" } else { "no local-in-policy entries" },
        }));

        // --- Check 14: SSL/SSH inspection profile exists ---
        let (_, out, _) = session
            .exec("show firewall ssl-ssh-profile")
            .await
            .map_err(|e| fdo::Error::Failed(format!("exec failed: {e}")))?;
        let has_ssl_profile = out.contains("edit ");
        checks.push(serde_json::json!({
            "name": "SSL/SSH inspection profile",
            "status": if has_ssl_profile { "pass" } else { "fail" },
            "detail": if has_ssl_profile { "SSL/SSH inspection profiles found" } else { "no custom SSL/SSH profiles" },
        }));

        // --- Check 15: USB auto-install disabled ---
        let (_, out, _) = session
            .exec("show system auto-install | grep auto-install-config")
            .await
            .map_err(|e| fdo::Error::Failed(format!("exec failed: {e}")))?;
        let usb_disabled = out.contains("disable");
        checks.push(serde_json::json!({
            "name": "USB auto-install disabled",
            "status": if usb_disabled { "pass" } else { "fail" },
            "detail": if usb_disabled { "auto-install-config disabled" } else { "auto-install-config not disabled" },
        }));

        // --- Check 16: Antivirus profile configured ---
        let (_, out, _) = session
            .exec("show antivirus profile")
            .await
            .map_err(|e| fdo::Error::Failed(format!("exec failed: {e}")))?;
        let has_av = out.contains("edit ");
        checks.push(serde_json::json!({
            "name": "Antivirus profile configured",
            "status": if has_av { "pass" } else { "fail" },
            "detail": if has_av { "antivirus profiles found" } else { "no custom antivirus profiles" },
        }));

        // --- Check 17: IPS sensor configured ---
        let (_, out, _) = session
            .exec("show ips sensor")
            .await
            .map_err(|e| fdo::Error::Failed(format!("exec failed: {e}")))?;
        let has_ips = out.contains("edit ");
        checks.push(serde_json::json!({
            "name": "IPS sensor configured",
            "status": if has_ips { "pass" } else { "fail" },
            "detail": if has_ips { "IPS sensors found" } else { "no IPS sensors configured" },
        }));

        // --- Check 18: HA configured (if applicable) ---
        let (_, out, _) = session
            .exec("show system ha | grep mode")
            .await
            .map_err(|e| fdo::Error::Failed(format!("exec failed: {e}")))?;
        let ha_active = !out.contains("standalone");
        checks.push(serde_json::json!({
            "name": "High availability mode",
            "status": if ha_active { "pass" } else { "info" },
            "detail": if ha_active { "HA configured" } else { "standalone mode" },
        }));

        // --- Check 19: Logging to remote syslog ---
        let (_, out, _) = session
            .exec("show log syslogd setting | grep status")
            .await
            .map_err(|e| fdo::Error::Failed(format!("exec failed: {e}")))?;
        let syslog_enabled = out.contains("enable");
        checks.push(serde_json::json!({
            "name": "Remote syslog enabled",
            "status": if syslog_enabled { "pass" } else { "fail" },
            "detail": if syslog_enabled { "syslog logging enabled" } else { "syslog logging not enabled" },
        }));

        // --- Check 20: DNS filtering configured ---
        let (_, out, _) = session
            .exec("show dnsfilter profile")
            .await
            .map_err(|e| fdo::Error::Failed(format!("exec failed: {e}")))?;
        let has_dns_filter = out.contains("edit ");
        checks.push(serde_json::json!({
            "name": "DNS filter profile",
            "status": if has_dns_filter { "pass" } else { "fail" },
            "detail": if has_dns_filter { "DNS filter profiles found" } else { "no DNS filter profiles" },
        }));

        // Summarise. Count `"fail"` explicitly so `"info"` checks (such as
        // standalone HA mode) are not miscounted as failed compliance checks.
        let passed = checks.iter().filter(|c| c["status"] == "pass").count();
        let failed = checks.iter().filter(|c| c["status"] == "fail").count();
        let total = checks.len();

        let result = serde_json::json!({
            "checks": checks,
            "score": format!("{passed}/{total}"),
            "passed": passed,
            "failed": failed,
            "total": total,
        });

        Ok(result.to_string())
    }

    // ===================================================================
    // SSH port forwarding
    // ===================================================================

    /// Start a local TCP port forward through an SSH tunnel.
    ///
    /// Returns a unique forward ID string.
    async fn ssh_start_port_forward(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        host_id: &str,
        local_port: u16,
        remote_host: &str,
        remote_port: u16,
    ) -> fdo::Result<String> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_EXECUTE).await?;
        let hid =
            Uuid::parse_str(host_id).map_err(|_| fdo::Error::InvalidArgs("invalid UUID".into()))?;

        // Clone the data we need before starting the background task.
        let state = self.state.lock().await;
        let host = state
            .hosts
            .get(&hid)
            .ok_or_else(|| fdo::Error::UnknownObject("host not found".into()))?
            .clone();
        drop(state);

        // Bind the local TCP listener first so we fail fast on port conflicts.
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", local_port))
            .await
            .map_err(|e| fdo::Error::Failed(format!("bind 127.0.0.1:{local_port}: {e}")))?;

        let forward_id = Uuid::new_v4().to_string();
        let fwd_id_for_task = forward_id.clone();
        let remote_host_owned = remote_host.to_owned();
        let state_arc = Arc::clone(&self.state);

        let task = tokio::spawn(async move {
            let forward_id = fwd_id_for_task;
            info!(
                "port forward {}: listening on 127.0.0.1:{} → {}:{}",
                forward_id, local_port, remote_host_owned, remote_port
            );

            // Establish one SSH session for this forward's lifetime.
            let session = match connect_to_ssh_host(&host, &None, &state_arc).await {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    error!("port forward: SSH connect failed: {e}");
                    return;
                }
            };

            loop {
                let (tcp_stream, _peer) = match listener.accept().await {
                    Ok(v) => v,
                    Err(e) => {
                        error!("port forward: accept failed: {e}");
                        break;
                    }
                };

                let session = Arc::clone(&session);
                let rhost = remote_host_owned.clone();

                tokio::spawn(async move {
                    let channel = match session.channel_open_direct_tcpip(&rhost, remote_port).await
                    {
                        Ok(ch) => ch,
                        Err(e) => {
                            error!("port forward: direct-tcpip open failed: {e}");
                            return;
                        }
                    };

                    let mut stream = channel.into_stream();
                    let (mut tcp_read, mut tcp_write) = tokio::io::split(tcp_stream);
                    let (mut ch_read, mut ch_write) = tokio::io::split(&mut stream);

                    let _ = tokio::select! {
                        r = tokio::io::copy(&mut tcp_read, &mut ch_write) => r,
                        r = tokio::io::copy(&mut ch_read, &mut tcp_write) => r,
                    };
                });
            }
        });

        let fwd_id = forward_id.clone();
        let mut state = self.state.lock().await;
        state.port_forwards.insert(
            fwd_id.clone(),
            PortForwardEntry {
                host_id: host_id.to_owned(),
                local_port,
                remote_host: remote_host.to_owned(),
                remote_port,
                task,
            },
        );

        info!("started port forward {fwd_id}: 127.0.0.1:{local_port} → {remote_host}:{remote_port} via {host_id}");
        Ok(fwd_id)
    }

    /// Stop an active port forward.
    async fn ssh_stop_port_forward(
        &self,
        #[zbus(connection)] conn: &zbus::Connection,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        forward_id: &str,
    ) -> fdo::Result<()> {
        crate::polkit::authorize(conn, &hdr, crate::polkit::ACTION_EXECUTE).await?;
        let mut state = self.state.lock().await;
        let entry = state
            .port_forwards
            .remove(forward_id)
            .ok_or_else(|| fdo::Error::UnknownObject("forward not found".into()))?;
        entry.task.abort();
        info!("stopped port forward {forward_id}");
        Ok(())
    }

    /// List active port forwards as a JSON array.
    async fn ssh_list_port_forwards(&self) -> fdo::Result<String> {
        let state = self.state.lock().await;
        let list: Vec<serde_json::Value> = state
            .port_forwards
            .iter()
            .map(|(id, entry)| {
                serde_json::json!({
                    "forward_id": id,
                    "host_id": entry.host_id,
                    "local_port": entry.local_port,
                    "remote_host": entry.remote_host,
                    "remote_port": entry.remote_port,
                })
            })
            .collect();
        serde_json::to_string(&list).map_err(|e| fdo::Error::Failed(e.to_string()))
    }

    /// Emitted when the reachability of an SSH host changes.
    #[zbus(signal)]
    async fn host_health_changed(
        ctx: &SignalEmitter<'_>,
        host_id: String,
        reachable: bool,
    ) -> zbus::Result<()>;
}

// ---------------------------------------------------------------------------
// SSH connection helper (shared by push and revoke)
// ---------------------------------------------------------------------------

/// Connect to an SSH host using its configured authentication method.
///
/// Tries the key being pushed first (if available), then falls back to the
/// host's own auth key or password.
///
/// If the host has a `proxy_jump` configured, the connection is tunnelled
/// through the jump host (recursively, to support chaining).
async fn connect_to_ssh_host(
    host: &Host,
    push_key_pem: &Option<String>,
    state_arc: &Arc<Mutex<DaemonState>>,
) -> Result<crate::ssh::connection::SshSession, supermgr_core::error::SshError> {
    // If a jump host is configured, connect through it.
    if let Some(jump_id) = host.proxy_jump {
        return connect_via_jump(host, jump_id, push_key_pem, state_arc, 0).await;
    }

    connect_direct(host, push_key_pem, state_arc).await
}

/// Connect directly to a host (no jump host).
async fn connect_direct(
    host: &Host,
    push_key_pem: &Option<String>,
    state_arc: &Arc<Mutex<DaemonState>>,
) -> Result<crate::ssh::connection::SshSession, supermgr_core::error::SshError> {
    let known_hosts = Arc::clone(&state_arc.lock().await.known_hosts);
    match host.auth_method {
        AuthMethod::Key | AuthMethod::Certificate => {
            // Resolve the private key PEM.
            let pem = if let Some(ref p) = push_key_pem {
                Some(p.clone())
            } else if let Some(auth_key_id) = host.auth_key_id {
                let state = state_arc.lock().await;
                if let Some(auth_key) = state.ssh_keys.get(&auth_key_id) {
                    let label = auth_key.private_key_ref.label().to_owned();
                    drop(state);
                    crate::secrets::retrieve_secret(&label)
                        .await
                        .ok()
                        .and_then(|b| String::from_utf8(b).ok())
                } else {
                    None
                }
            } else {
                None
            };

            let pem = pem.ok_or_else(|| {
                supermgr_core::error::SshError::AuthFailed("no auth key available".into())
            })?;

            // For certificate auth, also retrieve the certificate.
            if host.auth_method == AuthMethod::Certificate {
                if let Some(ref cert_ref) = host.auth_cert_ref {
                    if let Ok(cert_bytes) = crate::secrets::retrieve_secret(cert_ref.label()).await
                    {
                        if let Ok(cert_str) = String::from_utf8(cert_bytes) {
                            return crate::ssh::connection::SshSession::connect_certificate(
                                &host.hostname,
                                host.port,
                                &host.username,
                                &pem,
                                &cert_str,
                                30,
                                known_hosts,
                            )
                            .await;
                        }
                    }
                }
                // Fall through to plain key auth if cert unavailable.
                warn!(
                    "certificate not found for host {}, falling back to key auth",
                    host.hostname
                );
            }

            crate::ssh::connection::SshSession::connect_key(
                &host.hostname,
                host.port,
                &host.username,
                &pem,
                30,
                known_hosts,
            )
            .await
        }
        AuthMethod::Password => {
            if let Some(ref pw_ref) = host.auth_password_ref {
                if let Ok(bytes) = crate::secrets::retrieve_secret(pw_ref.label()).await {
                    if let Ok(pw) = String::from_utf8(bytes) {
                        return crate::ssh::connection::SshSession::connect_password(
                            &host.hostname,
                            host.port,
                            &host.username,
                            &pw,
                            30,
                            known_hosts,
                        )
                        .await;
                    }
                }
            }
            Err(supermgr_core::error::SshError::AuthFailed(
                "no password configured".into(),
            ))
        }
    }
}

/// Build a ProxyJump chain string for the `-J` flag of the `ssh` CLI.
///
/// Walks the chain of jump hosts and returns something like
/// `"user1@host1:22,user2@host2:22"`, or `None` if no jump host is set.
fn build_proxy_jump_chain(
    proxy_jump: Option<uuid::Uuid>,
    hosts: &std::collections::HashMap<uuid::Uuid, Host>,
) -> Option<String> {
    let mut current = proxy_jump?;
    let mut parts = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for _ in 0..MAX_PROXY_JUMP_DEPTH {
        if !seen.insert(current) {
            break; // cycle detected
        }
        let host = hosts.get(&current)?;
        parts.push(format!("{}@{}:{}", host.username, host.hostname, host.port));
        match host.proxy_jump {
            Some(next) => current = next,
            None => break,
        }
    }

    // Reverse so the outermost jump host is first (SSH -J expects this order).
    parts.reverse();
    Some(parts.join(","))
}

/// Maximum proxy jump chain depth to prevent infinite loops.
const MAX_PROXY_JUMP_DEPTH: u8 = 10;

/// Connect to a host by first establishing a tunnel through a jump host.
///
/// Supports recursive chaining: if the jump host itself has a `proxy_jump`,
/// we connect through that chain first.
async fn connect_via_jump(
    target: &Host,
    jump_id: uuid::Uuid,
    push_key_pem: &Option<String>,
    state_arc: &Arc<Mutex<DaemonState>>,
    depth: u8,
) -> Result<crate::ssh::connection::SshSession, supermgr_core::error::SshError> {
    use supermgr_core::error::SshError;

    if depth >= MAX_PROXY_JUMP_DEPTH {
        return Err(SshError::ConnectionFailed {
            host: target.hostname.clone(),
            reason: "proxy jump chain too deep (possible loop)".into(),
        });
    }

    // Look up the jump host.
    let jump_host = {
        let state = state_arc.lock().await;
        state
            .hosts
            .get(&jump_id)
            .cloned()
            .ok_or_else(|| SshError::ConnectionFailed {
                host: target.hostname.clone(),
                reason: format!("jump host {jump_id} not found"),
            })?
    };

    info!(
        "ProxyJump: connecting to {} via jump host {} (depth {depth})",
        target.hostname, jump_host.hostname,
    );

    // Connect to the jump host (recursively if it also has a proxy_jump).
    let jump_session = if let Some(next_jump_id) = jump_host.proxy_jump {
        Box::pin(connect_via_jump(
            &jump_host,
            next_jump_id,
            push_key_pem,
            state_arc,
            depth + 1,
        ))
        .await?
    } else {
        connect_direct(&jump_host, push_key_pem, state_arc).await?
    };

    // Open a tunnel through the jump host to the target.
    let tunnel_stream = jump_session
        .open_tunnel(&target.hostname, target.port)
        .await?;

    // The target's own host key is verified against the store, keyed by the
    // target's hostname and port — not the jump host's. A tunnelled hop gets
    // the same MITM protection as a direct one.
    let known_hosts = Arc::clone(&state_arc.lock().await.known_hosts);

    // Authenticate through the tunnel to the target host.
    if target.auth_method == AuthMethod::Key || target.auth_method == AuthMethod::Certificate {
        if let Some(ref pem) = push_key_pem {
            return crate::ssh::connection::SshSession::connect_key_stream(
                tunnel_stream,
                &target.hostname,
                target.port,
                &target.username,
                pem,
                known_hosts,
            )
            .await;
        }
        if let Some(auth_key_id) = target.auth_key_id {
            let state = state_arc.lock().await;
            if let Some(auth_key) = state.ssh_keys.get(&auth_key_id) {
                let label = auth_key.private_key_ref.label().to_owned();
                drop(state);
                if let Ok(bytes) = crate::secrets::retrieve_secret(&label).await {
                    if let Ok(pem) = String::from_utf8(bytes) {
                        return crate::ssh::connection::SshSession::connect_key_stream(
                            tunnel_stream,
                            &target.hostname,
                            target.port,
                            &target.username,
                            &pem,
                            known_hosts,
                        )
                        .await;
                    }
                }
            }
        }
        Err(SshError::AuthFailed(
            "no auth key available for target host".into(),
        ))
    } else {
        if let Some(ref pw_ref) = target.auth_password_ref {
            if let Ok(bytes) = crate::secrets::retrieve_secret(pw_ref.label()).await {
                if let Ok(pw) = String::from_utf8(bytes) {
                    return crate::ssh::connection::SshSession::connect_password_stream(
                        tunnel_stream,
                        &target.hostname,
                        target.port,
                        &target.username,
                        &pw,
                        known_hosts,
                    )
                    .await;
                }
            }
        }
        Err(SshError::AuthFailed(
            "no password configured for target host".into(),
        ))
    }
}

// ---------------------------------------------------------------------------
// Kill-switch helpers
// ---------------------------------------------------------------------------

/// How the kill switch should allow VPN traffic through.
#[derive(Clone, Debug)]
pub(crate) enum KillSwitchMode {
    /// Traffic goes through a named virtual NIC (WireGuard, OpenVPN tun).
    ///
    /// `allowed_ips` contains additional server/endpoint IPs whose traffic
    /// must be allowed through the *physical* NIC (e.g. WireGuard's encrypted
    /// UDP packets to peer endpoints, which are sent on the physical NIC, not
    /// through the tunnel interface).
    Interface {
        iface: String,
        allowed_ips: Vec<String>,
    },
    /// Kernel IPsec via xfrm — no separate virtual interface.
    ///
    /// Allows IKE packets to the VPN server, all IPsec-destined traffic
    /// (`rt ipsec exists`), and any extra IPs (e.g. DNS servers on the local
    /// network that are not routed through the tunnel).
    IPsec {
        /// The VPN server's public IP (for IKE allow rule).
        server_ip: String,
        /// Extra IPs that must be reachable directly (e.g. local DNS servers).
        allowed_ips: Vec<String>,
    },
}

/// Parse resolvectl's `Global:` and `Link N (interface):` address lists.
fn parse_resolvectl_dns(stdout: &str) -> Vec<String> {
    let addresses = stdout
        .lines()
        .filter_map(|line| line.split_once(':'))
        .flat_map(|(_, addresses)| addresses.split_whitespace());
    unique_dns_ips(addresses)
}

/// Parse nameserver directives, accepting both spaces and tabs.
fn parse_resolv_conf(content: &str) -> Vec<String> {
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
        // resolvectl may append an interface scope or a DNS-over-TLS server
        // name. nftables needs the address itself, not either annotation.
        let bare = address.split(['%', '#']).next().unwrap_or_default();
        if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
            // Local stub resolvers already pass through the loopback rule.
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
/// A stalled resolver service must not hold up connection setup indefinitely.
async fn current_system_dns_ips() -> Vec<String> {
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

    // Also fall back when resolvectl succeeds without reporting a server.
    tokio::fs::read_to_string("/etc/resolv.conf")
        .await
        .map(|content| parse_resolv_conf(&content))
        .unwrap_or_default()
}

/// Parse `remote <host> <port>` directives from an OpenVPN config file and
/// resolve each host to an IP address string.  Used to populate the kill-switch
/// allow-list so that the OpenVPN client can reach the server even when the
/// kill switch is active (e.g. during reconnection after an unexpected drop).
async fn openvpn_server_ips(config_file: &str) -> Vec<String> {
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

/// Parse a user-supplied list of DNS servers.
///
/// Accepts comma-, semicolon-, or whitespace-separated IPv4/IPv6 addresses
/// (the GUI text field doesn't enforce a separator and a paste from
/// `resolvectl status` uses spaces). Invalid tokens are silently skipped
/// rather than rejected wholesale: a typo in one entry shouldn't make the
/// whole import fail. An empty input returns an empty Vec, which the
/// connect path treats as "fall back to mode-config DNS from the gateway".
fn parse_dns_server_list(raw: &str) -> Vec<std::net::IpAddr> {
    raw.split(|c: char| c == ',' || c == ';' || c.is_ascii_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse::<std::net::IpAddr>().ok())
        .collect()
}

/// Normalize the host string supplied for a FortiGate profile.
///
/// Users frequently paste hostnames with a stray scheme (`https://`), trailing
/// slash, or a `:port` / bare trailing `:` from a copy/paste boundary. The
/// IKE backend always uses ports 500/4500, so any port qualifier is wrong;
/// any leftover `:` would cause `tokio::net::lookup_host("host::500")` to
/// fail with "Name or service not known" on connect.
fn sanitize_fortigate_host(raw: &str) -> String {
    let mut s = raw.trim();

    for scheme in ["https://", "http://", "ipsec://"] {
        if let Some(rest) = s.strip_prefix(scheme) {
            s = rest;
        }
    }
    s = s.trim_end_matches('/');

    // Strip a trailing :port (decimal) but preserve a bracketed-IPv6 literal.
    // We don't accept arbitrary user-supplied ports — the IKE port is fixed.
    if !s.starts_with('[') {
        if let Some((host, tail)) = s.rsplit_once(':') {
            // Don't mistake an IPv6 colon for a port separator.
            let looks_like_port =
                !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) && !host.contains(':');
            if looks_like_port || tail.is_empty() {
                s = host;
            }
        }
    }

    s.trim_end_matches(':').to_owned()
}

/// Endpoint identity used to prevent duplicate managed-host rows.
fn same_host_endpoint(host: &Host, hostname: &str, port: u16) -> bool {
    host.port == port
        && host
            .hostname
            .trim()
            .trim_end_matches('.')
            .eq_ignore_ascii_case(hostname.trim().trim_end_matches('.'))
}

/// Build the complete nftables transaction for a kill-switch mode.
fn render_kill_switch(mode: &KillSwitchMode) -> Result<String, String> {
    // Build the complete ruleset as a single nft script so the table, chain,
    // and all allow rules are created atomically.  This prevents the race
    // where the chain's DROP policy is active before the accept rules are in
    // place (which would temporarily block all traffic, including established
    // connections).
    let mut script = String::from(
        "add table inet supermgr_killswitch\n\
         delete table inet supermgr_killswitch\n\
         table inet supermgr_killswitch {\n\
         \tchain output {\n\
         \t\ttype filter hook output priority -1;\n\
         \t\tpolicy drop;\n\
         \t\toif lo accept;\n",
    );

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
                script.push_str(&format!("\t\toif \"{iface}\" accept;\n"));
            }
            for ip in allowed_ips {
                let ip = ip
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| format!("invalid kill-switch allow-list IP '{ip}'"))?;
                let family = if ip.is_ipv6() { "ip6" } else { "ip" };
                script.push_str(&format!("\t\t{family} daddr {ip} accept;\n"));
            }
        }
        KillSwitchMode::IPsec {
            server_ip,
            allowed_ips,
        } => {
            // Allow IKE key-exchange packets to reach the VPN server.
            let server_ip = server_ip.parse::<std::net::IpAddr>().map_err(|_| {
                format!("VPN server did not resolve to an IP address: '{server_ip}'")
            })?;
            let family = if server_ip.is_ipv6() { "ip6" } else { "ip" };
            script.push_str(&format!("\t\t{family} daddr {server_ip} accept;\n"));
            // Allow all traffic that the kernel's xfrm/IPsec policy will
            // encrypt and send through the tunnel.
            script.push_str("\t\trt ipsec exists accept;\n");
            // Allow extra IPs (e.g. local DNS servers not routed via IPsec).
            for ip in allowed_ips {
                let ip = ip
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| format!("invalid kill-switch allow-list IP '{ip}'"))?;
                let family = if ip.is_ipv6() { "ip6" } else { "ip" };
                script.push_str(&format!("\t\t{family} daddr {ip} accept;\n"));
            }
        }
    }

    script.push_str("\t}\n}\n");
    Ok(script)
}

/// In-process serialisation lock protecting nftables kill-switch transactions
/// and `<base_dir>/kill-switch.json` updates (`P2-30`, `P3-12`).
static KILLSWITCH_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();

fn killswitch_lock() -> &'static tokio::sync::Mutex<()> {
    KILLSWITCH_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// Install an nftables kill-switch that drops all non-VPN traffic.
///
/// All rules are applied atomically via a single `nft -f -` invocation so
/// there is no window where the DROP policy is active but the allow rules
/// are not yet installed. Success is reported only after nft confirms that
/// the transaction was accepted.
async fn install_kill_switch(mode: &KillSwitchMode) -> Result<(), String> {
    let script = render_kill_switch(mode)?;

    // `add table` is idempotent. Add/delete/recreate in ONE transaction
    // works with or without an existing table and retains the old rules if
    // nft rejects the replacement. Never delete the live table separately.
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
async fn apply_and_persist_kill_switch(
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
async fn disable_and_clear_kill_switch(base_dir: &std::path::Path) {
    let _guard = killswitch_lock().lock().await;
    clear_persisted_kill_switch(base_dir);
    remove_kill_switch().await;
}

/// Tighten an interface-based kill switch to strict endpoint-only drop mode
/// before or after the virtual interface is deleted (`P2-30`).
async fn tighten_kill_switch_for_drop(mode: &KillSwitchMode) -> KillSwitchMode {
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

            // Use strict `iface: ""` at startup because any stale `wg*`/`tun*`
            // interface is about to be torn down and no tunnel is active yet.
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
///
/// Preserves active persisted kill-switch rules across daemon restarts/stops
/// (tightening interface rules to endpoint-only mode after the tunnel device is
/// removed) and removes the nftables table only when no persisted kill switch is active.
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

// ---------------------------------------------------------------------------
// Shared connect / disconnect lifecycle (`P2-29`, `P2-30`, `P2-35`, `P3-12`)
// ---------------------------------------------------------------------------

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

async fn connect_profile_if_current(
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

async fn connect_profile_inner(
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
    let (auth_tx_opt, auth_rx_opt) =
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
    if let (Some(mut rx), Some(ref emitter)) = (auth_rx_opt, &ctx) {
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
                auth_tx_opt,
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

        enum ConnectAttempt {
            Connected,
            Failed(supermgr_core::error::BackendError),
            Cancelled,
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
                        .map(|sa| sa.ip().to_string())
                        .unwrap_or_else(|| fg.host.clone());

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
fn retry_is_current(expected: Option<u64>, actual: u64, state: &VpnState) -> bool {
    expected.is_none_or(|generation| generation == actual && state.is_idle())
}

// ---------------------------------------------------------------------------
// Auto-reconnect task
// ---------------------------------------------------------------------------

/// Spawn a background task that watches NetworkManager for network-up events
/// and reconnects profiles with `auto_connect = true`.
///
/// Uses the D-Bus system bus to subscribe to `org.freedesktop.NetworkManager`
/// `StateChanged` signals.  When the state reaches >= 60
/// (`NM_STATE_CONNECTED_SITE` or `NM_STATE_CONNECTED_GLOBAL`), and the VPN is
/// currently idle, this task connects the first `auto_connect` profile it finds.
///
/// Non-fatal: if NetworkManager is unavailable the task simply exits.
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
// Webhook notification helper (`P2-38`)
// ---------------------------------------------------------------------------

/// Validate `url` and deliver a JSON webhook POST with a 10 s timeout (`P2-38`).
async fn post_webhook(url: &str, message: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("no webhook URL configured".to_owned());
    }
    validate_webhook_url(trimmed)?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("failed to construct HTTP client: {e}"))?;

    let body = serde_json::json!({
        "text": message,
        "content": message,
    });
    let resp = client.post(trimmed).json(&body).send().await.map_err(|e| {
        if e.is_timeout() {
            "webhook POST timed out after 10 s".to_owned()
        } else if e.is_connect() {
            "webhook POST failed to connect to target endpoint".to_owned()
        } else {
            "webhook POST request failed".to_owned()
        }
    })?;

    if !resp.status().is_success() {
        return Err(format!("webhook endpoint returned HTTP {}", resp.status()));
    }
    Ok(())
}

/// Fire-and-forget POST to a webhook URL.
///
/// The payload includes both `text` (Slack/Teams) and `content` (Discord) keys
/// so it works with all three platforms out of the box.
async fn send_webhook(url: &str, message: &str) {
    if url.trim().is_empty() {
        return;
    }
    if let Err(e) = post_webhook(url, message).await {
        warn!("{e}");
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
                    .map(|r| r.is_ok())
                    .unwrap_or(false);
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
                            let host_label = state_guard
                                .hosts
                                .get(id)
                                .map(|h| format!("{} ({}:{})", h.label, h.hostname, h.port))
                                .unwrap_or_else(|| id.to_string());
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
                        (chrono::Utc::now() - *since).num_seconds().max(0) as u64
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
                            .map(|p| p.name.clone())
                            .unwrap_or_else(|| profile_id.to_string());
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
const BACKUP_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Per-host retention cap. The scheduler's housekeeping pass after each
/// daily backup unlinks anything beyond this most-recent count for a given
/// host. Sized to comfortably cover a month of dailies with breathing room.
const BACKUP_KEEP_LAST: usize = 30;

/// Compress backup files older than this many days in place.  The choice
/// of 7 days balances "still close to live config so likely the diff
/// you're looking at" (uncompressed, fast `diff`) against "old enough that
/// disk pressure from a chatty fleet starts to matter."
const BACKUP_COMPRESS_AFTER_DAYS: i64 = 7;

/// Spawn a background task that periodically backs up all hosts with API
/// credentials configured.
///
/// Currently covers FortiGate (REST API + bearer token) and OPNsense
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
            #[derive(Clone, Copy)]
            enum Vendor {
                FortiGate,
                OpnSense,
            }
            let targets: Vec<(Uuid, String, Vendor)> = {
                let s = state.lock().await;
                s.hosts
                    .values()
                    .filter_map(|h| {
                        h.api_token_ref.as_ref()?;
                        let v = match h.device_type {
                            supermgr_core::ssh::DeviceType::Fortigate => Vendor::FortiGate,
                            supermgr_core::ssh::DeviceType::OpnSense => Vendor::OpnSense,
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
                        Vendor::FortiGate => proxy
                            .fortigate_backup_config(&host_id)
                            .await
                            .map_err(|e| anyhow::anyhow!("{e}"))?,
                        Vendor::OpnSense => proxy
                            .opnsense_backup_config(&host_id)
                            .await
                            .map_err(|e| anyhow::anyhow!("{e}"))?,
                    };
                    Ok(filename)
                }
                .await;

                let kind = match vendor {
                    Vendor::FortiGate => "FortiGate",
                    Vendor::OpnSense => "OPNsense",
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
                if !webhook_url.is_empty() {
                    for host in &report.diffed_hosts {
                        let msg = format!(
                            "SuperManager: backup diff detected for `{host}` — \
                             today's config differs from yesterday's. Compare \
                             the two newest files in /etc/supermgrd/backups/."
                        );
                        let url = webhook_url.clone();
                        tokio::spawn(async move { send_webhook(&url, &msg).await });
                    }
                } else {
                    debug!(
                        "backup diff webhook: {} host(s) drifted but no webhook URL configured",
                        report.diffed_hosts.len()
                    );
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delayed_reconnect_does_not_resurrect_cancelled_sessions() {
        assert!(retry_is_current(Some(8), 8, &VpnState::Disconnected));
        assert!(retry_is_current(
            Some(8),
            8,
            &VpnState::Error {
                profile_id: Some(Uuid::new_v4()),
                code: supermgr_core::vpn::state::ErrorCode::Internal,
                message: "kill switch retained".into(),
            }
        ));
        assert!(!retry_is_current(Some(8), 9, &VpnState::Disconnected));
        assert!(!retry_is_current(
            Some(8),
            8,
            &VpnState::Connecting {
                profile_id: Uuid::new_v4(),
                since: chrono::Utc::now(),
                phase: "connecting".into(),
            }
        ));
    }

    #[tokio::test]
    #[ignore = "run only inside an isolated user/network namespace"]
    async fn kill_switch_replacement_preserves_protection() {
        assert_ne!(
            std::fs::read_link("/proc/self/ns/net").unwrap(),
            std::path::PathBuf::from(
                std::env::var("SUPERMGR_HOST_NET_NS").expect("parent network namespace ID")
            ),
            "refusing to alter the host firewall"
        );
        let created = crate::subprocess::run_system_cmd(
            &["ip"],
            &["link", "add", "wg-test", "type", "dummy"],
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(created.status.success());
        let mode = KillSwitchMode::Interface {
            iface: "wg-test".into(),
            allowed_ips: vec!["192.0.2.1".into()],
        };
        install_kill_switch(&mode).await.unwrap();
        install_kill_switch(&mode).await.unwrap();
        // The kernel rejects this missing interface after parsing the entire
        // replacement transaction. The previous DROP policy must survive.
        let rejected = KillSwitchMode::Interface {
            iface: "missing-iface".into(),
            allowed_ips: vec![],
        };
        assert!(install_kill_switch(&rejected).await.is_err());
        let rules = crate::subprocess::run_system_cmd(
            &["nft"],
            &["list", "table", "inet", "supermgr_killswitch"],
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(rules.status.success());
        let text = String::from_utf8_lossy(&rules.stdout);
        assert!(text.contains("policy drop"));
        assert_eq!(
            text.matches("192.0.2.1").count(),
            1,
            "replacement must not append old rules"
        );
    }

    #[test]
    fn duplicate_host_endpoint_is_case_and_trailing_dot_insensitive() {
        let mut host: Host = serde_json::from_value(serde_json::json!({
            "label": "Firewall",
            "hostname": "FW.EXAMPLE.COM.",
            "port": 22,
            "username": "admin",
            "auth_method": "key"
        }))
        .unwrap();
        host.port = 22;
        assert!(same_host_endpoint(&host, "fw.example.com", 22));
        assert!(!same_host_endpoint(&host, "fw.example.com", 2222));
    }

    // -----------------------------------------------------------------------
    // SSH known hosts
    // -----------------------------------------------------------------------

    /// `DaemonState` must root the known-hosts store in the same `ssh/`
    /// directory as keys and hosts. If this drifts, an upgrade silently
    /// starts from an empty store and re-trusts the whole fleet.
    #[test]
    fn known_hosts_store_lives_beside_the_ssh_data() {
        let dir = tempfile::TempDir::new().unwrap();
        let state = DaemonState::new(dir.path().join("profiles")).unwrap();
        state
            .known_hosts
            .record("fw.example.com", 22, "fp")
            .unwrap();
        assert!(dir.path().join("ssh/known_hosts.json").exists());
        assert_eq!(state.ssh_key_dir, dir.path().join("ssh/keys"));
        assert_eq!(state.host_dir, dir.path().join("ssh/hosts"));
    }

    /// Fingerprints recorded by one daemon run must be enforced by the next.
    /// A restart that forgets is a restart that re-TOFUs an attacker.
    #[test]
    fn recorded_fingerprints_survive_a_daemon_restart() {
        use supermgr_core::ssh::known_hosts::HostKeyCheck;

        let dir = tempfile::TempDir::new().unwrap();
        let profile_dir = dir.path().join("profiles");
        {
            let state = DaemonState::new(profile_dir.clone()).unwrap();
            state
                .known_hosts
                .record("fw.example.com", 22, "fp-A")
                .unwrap();
        }
        let state = DaemonState::new(profile_dir).unwrap();
        assert!(matches!(
            state.known_hosts.check("fw.example.com", 22, "fp-A"),
            HostKeyCheck::Match
        ));
        assert!(matches!(
            state.known_hosts.check("fw.example.com", 22, "fp-B"),
            HostKeyCheck::Mismatch { .. }
        ));
    }

    /// A corrupt store is fatal at startup rather than silently empty —
    /// see the `DaemonState::new` docs for why.
    #[test]
    fn corrupt_known_hosts_file_stops_the_daemon_starting() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("ssh")).unwrap();
        std::fs::write(dir.path().join("ssh/known_hosts.json"), "}{ not json").unwrap();
        let err = match DaemonState::new(dir.path().join("profiles")) {
            Err(e) => e,
            Ok(_) => panic!("a corrupt known_hosts.json must not be started over"),
        };
        assert!(
            err.to_string().contains("known-hosts"),
            "error should name the known-hosts store, got: {err}"
        );
    }

    #[test]
    fn parse_dns_server_list_handles_common_separators() {
        assert_eq!(
            parse_dns_server_list("1.1.1.1, 8.8.8.8"),
            vec![
                "1.1.1.1".parse::<std::net::IpAddr>().unwrap(),
                "8.8.8.8".parse().unwrap()
            ]
        );
        // Whitespace-only — matches what `resolvectl status` prints.
        assert_eq!(
            parse_dns_server_list("1.1.1.1 8.8.8.8"),
            vec![
                "1.1.1.1".parse::<std::net::IpAddr>().unwrap(),
                "8.8.8.8".parse().unwrap()
            ]
        );
        // Semicolon — friendly for paste from /etc/resolv.conf-style notes.
        assert_eq!(
            parse_dns_server_list("1.1.1.1;8.8.8.8"),
            vec![
                "1.1.1.1".parse::<std::net::IpAddr>().unwrap(),
                "8.8.8.8".parse().unwrap()
            ]
        );
    }

    #[test]
    fn parse_dns_server_list_skips_garbage_tokens_without_failing() {
        // A single typo shouldn't sink the whole import.
        assert_eq!(
            parse_dns_server_list("1.1.1.1, not-an-ip, 8.8.8.8"),
            vec![
                "1.1.1.1".parse::<std::net::IpAddr>().unwrap(),
                "8.8.8.8".parse().unwrap()
            ]
        );
    }

    #[test]
    fn parse_dns_server_list_accepts_ipv6() {
        assert_eq!(
            parse_dns_server_list("2606:4700:4700::1111, 2001:4860:4860::8888"),
            vec![
                "2606:4700:4700::1111".parse::<std::net::IpAddr>().unwrap(),
                "2001:4860:4860::8888".parse().unwrap()
            ]
        );
    }

    #[test]
    fn parse_dns_server_list_empty_input_returns_empty_vec() {
        assert!(parse_dns_server_list("").is_empty());
        assert!(parse_dns_server_list("   ").is_empty());
        assert!(parse_dns_server_list(",,,").is_empty());
    }

    // -----------------------------------------------------------------------
    // Backup import integrity
    // -----------------------------------------------------------------------

    mod backup_import {
        use super::*;
        use supermgr_core::vpn::profile::WireGuardConfig;

        fn host(id: Uuid, label: &str) -> Host {
            Host {
                id,
                label: label.into(),
                hostname: format!("{label}.example.com"),
                port: 22,
                username: "admin".into(),
                group: String::new(),
                device_type: supermgr_core::DeviceType::default(),
                auth_method: AuthMethod::Password,
                auth_key_id: None,
                auth_password_ref: None,
                auth_cert_ref: None,
                vpn_profile_id: None,
                api_port: None,
                api_token_ref: None,
                api_verify_tls: true,
                unifi_controller_url: None,
                unifi_api_token_ref: None,
                rdp_port: None,
                vnc_port: None,
                port_forwards: Vec::new(),
                proxy_jump: None,
                pinned: false,
                customer: String::new(),
                created_at: chrono::Utc::now(),
                updated_at: chrono::Utc::now(),
            }
        }

        fn coherent_backup() -> PortableBackup {
            let profile_id = Uuid::new_v4();
            let key_id = Uuid::new_v4();
            let host_id = Uuid::new_v4();
            let jump_id = Uuid::new_v4();
            let external_host_id = Uuid::new_v4();

            let private_label = format!("supermgr/wg/{}/privkey", profile_id.simple());
            let key_label = format!("supermgr/ssh/{}/privkey", key_id.simple());
            let password_label = format!("supermgr/ssh/host/{}/password", host_id.simple());
            let azure_label = format!("supermgr/azure/{}/refresh_token", profile_id.simple());

            let profile = Profile {
                id: profile_id,
                name: "VPN".into(),
                auto_connect: false,
                full_tunnel: true,
                last_connected_at: None,
                kill_switch: true,
                push_dns: false,
                customer: String::new(),
                config: ProfileConfig::WireGuard(WireGuardConfig {
                    private_key: SecretRef::new(&private_label),
                    addresses: Vec::new(),
                    dns: Vec::new(),
                    dns_search: Vec::new(),
                    mtu: None,
                    listen_port: None,
                    peers: Vec::new(),
                    interface_name: None,
                    split_routes: Vec::new(),
                }),
                updated_at: chrono::Utc::now(),
            };
            let key = SshKey {
                id: key_id,
                name: "key".into(),
                description: String::new(),
                key_type: SshKeyType::Ed25519,
                public_key: "ssh-ed25519 AAAA".into(),
                private_key_ref: SecretRef::new(&key_label),
                fingerprint: "SHA256:test".into(),
                tags: Vec::new(),
                deployed_to: vec![host_id, external_host_id],
                created_at: chrono::Utc::now(),
                updated_at: chrono::Utc::now(),
            };
            let jump = host(jump_id, "jump");
            let mut target = host(host_id, "target");
            target.auth_key_id = Some(key_id);
            target.auth_password_ref = Some(SecretRef::new(&password_label));
            target.vpn_profile_id = Some(profile_id);
            target.proxy_jump = Some(jump_id);

            let mut backup = PortableBackup::new();
            backup.profiles.push(profile);
            backup.ssh_keys.push(key);
            backup.hosts.extend([target, jump]);
            backup
                .config_backups
                .insert("firewall.conf".into(), "config".into());
            backup.secrets = HashMap::from([
                (private_label, "cHJpdmF0ZQ==".into()),
                (key_label, "a2V5".into()),
                (password_label, "cGFzc3dvcmQ=".into()),
                (azure_label, "cmVmcmVzaA==".into()),
                ("legacy/global/password".into(), "bGVnYWN5".into()),
            ]);
            backup
        }

        #[test]
        fn import_reids_the_whole_graph_and_every_secret_label() {
            let original = coherent_backup();
            let old_profile_id = original.profiles[0].id;
            let old_key_id = original.ssh_keys[0].id;
            let old_target_id = original
                .hosts
                .iter()
                .find(|host| host.label == "target")
                .unwrap()
                .id;
            let imported = prepare_backup_import(original).unwrap();

            let profile = &imported.profiles[0];
            let key = &imported.ssh_keys[0];
            let target = imported
                .hosts
                .iter()
                .find(|host| host.label == "target")
                .unwrap();
            let jump = imported
                .hosts
                .iter()
                .find(|host| host.label == "jump")
                .unwrap();

            assert_ne!(profile.id, old_profile_id);
            assert_ne!(key.id, old_key_id);
            assert_ne!(target.id, old_target_id);
            assert_eq!(target.auth_key_id, Some(key.id));
            assert_eq!(target.vpn_profile_id, Some(profile.id));
            assert_eq!(target.proxy_jump, Some(jump.id));
            assert_eq!(key.deployed_to, vec![target.id]);

            let ProfileConfig::WireGuard(wg) = &profile.config else {
                panic!("expected WireGuard profile");
            };
            assert!(wg
                .private_key
                .label()
                .contains(&profile.id.simple().to_string()));
            assert!(imported.secrets.contains_key(wg.private_key.label()));
            assert!(imported
                .secrets
                .keys()
                .any(|label| label
                    == &format!("supermgr/azure/{}/refresh_token", profile.id.simple())));

            let imported_password = target.auth_password_ref.as_ref().unwrap().label();
            assert!(imported_password.contains(&target.id.simple().to_string()));
            assert!(imported.secrets.contains_key(imported_password));
            assert!(imported
                .secrets
                .keys()
                .any(|label| label.starts_with("supermgr/import/")
                    && label.ends_with("/legacy/global/password")));
        }

        #[test]
        fn repeated_imports_never_share_secret_labels() {
            let original = coherent_backup();
            let first = prepare_backup_import(original.clone()).unwrap();
            let second = prepare_backup_import(original).unwrap();
            let first_labels = first.secrets.keys().collect::<HashSet<_>>();
            let second_labels = second.secrets.keys().collect::<HashSet<_>>();
            assert!(first_labels.is_disjoint(&second_labels));
        }

        #[test]
        fn traversal_and_duplicate_entity_ids_are_rejected_before_import() {
            let mut traversal = coherent_backup();
            traversal
                .config_backups
                .insert("../../outside.conf".into(), "bad".into());
            assert!(prepare_backup_import(traversal)
                .unwrap_err()
                .contains("unsafe config-backup filename"));

            let mut duplicate = coherent_backup();
            duplicate.hosts[0].id = duplicate.profiles[0].id;
            assert!(prepare_backup_import(duplicate)
                .unwrap_err()
                .contains("duplicate entity UUID"));
        }
    }

    // -----------------------------------------------------------------------
    // Kill-switch rendering
    // -----------------------------------------------------------------------

    #[test]
    fn system_dns_preserves_ipv6_and_mixed_address_lists() {
        assert_eq!(
            parse_resolvectl_dns(
                "Global: 2606:4700:4700::1111\nLink 2 (eth0): 192.0.2.53 2001:db8::53\n"
            ),
            ["2606:4700:4700::1111", "192.0.2.53", "2001:db8::53"]
        );
    }

    #[test]
    fn system_dns_normalizes_deduplicates_and_ignores_stub_resolvers() {
        assert_eq!(
            parse_resolvectl_dns("Global: 127.0.0.53 ::1 0.0.0.0 :: n/a\nLink 2 (eth0): 192.0.2.53#dns.example fe80::1%eth0 2001:0db8::53\nLink 3 (eth1): 192.0.2.53 2001:db8::53\n"),
            ["192.0.2.53", "fe80::1", "2001:db8::53"]
        );
    }

    #[test]
    fn resolv_conf_accepts_tabs_comments_and_ipv6() {
        assert_eq!(
            parse_resolv_conf("# nameserver 192.0.2.1\n nameserver\t192.0.2.53 # router\nnameserver 2001:db8::53\nsearch example.com\nnameserver 127.0.0.53\nnameserver ::1\nnameserver invalid\nnameserver\nnameserver 192.0.2.53\n"),
            ["192.0.2.53", "2001:db8::53"]
        );
    }

    #[test]
    fn kill_switch_renders_ipv4_and_ipv6_with_the_correct_nft_family() {
        let script = render_kill_switch(&KillSwitchMode::IPsec {
            server_ip: "2001:db8::10".into(),
            allowed_ips: vec!["192.0.2.53".into(), "2001:db8::53".into()],
        })
        .unwrap();
        assert!(script.contains("ip6 daddr 2001:db8::10 accept"));
        assert!(script.contains("ip daddr 192.0.2.53 accept"));
        assert!(script.contains("ip6 daddr 2001:db8::53 accept"));
    }

    #[test]
    fn kill_switch_rejects_unresolved_addresses_and_unsafe_interfaces() {
        assert!(render_kill_switch(&KillSwitchMode::IPsec {
            server_ip: "vpn.example.com".into(),
            allowed_ips: Vec::new(),
        })
        .is_err());
        assert!(render_kill_switch(&KillSwitchMode::Interface {
            iface: "wg0\"; policy accept; #".into(),
            allowed_ips: Vec::new(),
        })
        .is_err());
    }

    // -----------------------------------------------------------------------
    // Secret lifetime
    // -----------------------------------------------------------------------
    //
    // `supermgr-core` proves the ownership map is right — that a profile owns
    // its peer PSKs, that a host owns all four of its credentials. These
    // prove the D-Bus delete methods actually consult it. The map being
    // correct is no use if `delete_profile` never calls it, which is exactly
    // the state this codebase was in.

    mod secret_lifetime {
        use super::*;
        use supermgr_core::vpn::profile::{WireGuardConfig, WireGuardPeer};

        fn service(state: DaemonState) -> DaemonService {
            let (shutdown_tx, _rx) = watch::channel(false);
            DaemonService {
                state: Arc::new(tokio::sync::Mutex::new(state)),
                shutdown_tx,
                log_buffer: Arc::new(std::sync::Mutex::new(VecDeque::new())),
                set_log_level: Arc::new(|_| Ok(())),
            }
        }

        fn wg_profile(id: Uuid, peers: usize) -> Profile {
            Profile {
                id,
                name: "wg".into(),
                auto_connect: false,
                full_tunnel: true,
                last_connected_at: None,
                kill_switch: false,
                push_dns: false,
                customer: String::new(),
                config: ProfileConfig::WireGuard(WireGuardConfig {
                    private_key: SecretRef::new(format!("supermgr/wg/{}/privkey", id.simple())),
                    addresses: Vec::new(),
                    dns: Vec::new(),
                    dns_search: Vec::new(),
                    mtu: None,
                    listen_port: None,
                    peers: (0..peers)
                        .map(|n| WireGuardPeer {
                            public_key: format!("pub{n}"),
                            endpoint: None,
                            allowed_ips: Vec::new(),
                            preshared_key: Some(SecretRef::new(format!(
                                "supermgr/wg/{}/psk/{n}",
                                id.simple()
                            ))),
                            persistent_keepalive: None,
                        })
                        .collect(),
                    interface_name: None,
                    split_routes: Vec::new(),
                }),
                updated_at: chrono::Utc::now(),
            }
        }

        fn host_with_all_credentials(id: Uuid) -> Host {
            Host {
                id,
                label: "fw".into(),
                hostname: "10.0.0.1".into(),
                port: 22,
                username: "admin".into(),
                group: String::new(),
                device_type: supermgr_core::DeviceType::default(),
                auth_method: AuthMethod::Password,
                auth_key_id: None,
                auth_password_ref: Some(SecretRef::new(format!(
                    "supermgr/ssh/host/{}/password",
                    id.simple()
                ))),
                auth_cert_ref: Some(SecretRef::new(format!(
                    "supermgr/ssh/host/{}/certificate",
                    id.simple()
                ))),
                vpn_profile_id: None,
                api_port: None,
                api_token_ref: Some(SecretRef::new(format!(
                    "supermgr/fg/{}/api_token",
                    id.simple()
                ))),
                api_verify_tls: true,
                unifi_controller_url: None,
                unifi_api_token_ref: Some(SecretRef::new(format!(
                    "supermgr/unifi/{}/credentials",
                    id.simple()
                ))),
                rdp_port: None,
                vnc_port: None,
                port_forwards: Vec::new(),
                proxy_jump: None,
                pinned: false,
                customer: String::new(),
                created_at: chrono::Utc::now(),
                updated_at: chrono::Utc::now(),
            }
        }

        fn ssh_key(id: Uuid) -> SshKey {
            SshKey {
                id,
                name: "key".into(),
                description: String::new(),
                key_type: SshKeyType::Ed25519,
                public_key: "ssh-ed25519 AAAA".into(),
                private_key_ref: SecretRef::new(format!("supermgr/ssh/{}/privkey", id.simple())),
                fingerprint: "SHA256:x".into(),
                tags: Vec::new(),
                deployed_to: Vec::new(),
                created_at: chrono::Utc::now(),
                updated_at: chrono::Utc::now(),
            }
        }

        /// Delete a profile, a host, and an SSH key over the real D-Bus
        /// methods, and the secret store is left empty.
        ///
        /// Every stored label is written first, so a delete path that
        /// removes the record and stops leaves something behind and this
        /// fails. One test rather than three because it repoints
        /// `XDG_DATA_HOME`, which is process-global.
        #[tokio::test]
        async fn deleting_records_clears_their_secrets() {
            let tmp = tempfile::TempDir::new().unwrap();
            let _store = crate::secrets::test_store(&tmp.path().join("secrets.json"));

            let profile_id = Uuid::new_v4();
            let host_id = Uuid::new_v4();
            let key_id = Uuid::new_v4();

            let profile = wg_profile(profile_id, 2);
            let host = host_with_all_credentials(host_id);
            let key = ssh_key(key_id);

            // Fill the store the way the import paths would.
            let mut expected = 0;
            for label in profile
                .secret_labels()
                .into_iter()
                .chain(host.secret_labels())
                .chain(key.secret_labels())
            {
                crate::secrets::store_secret(&label, b"secret")
                    .await
                    .unwrap();
                expected += 1;
            }
            assert_eq!(expected, 8, "1 privkey + 2 PSKs + 4 host creds + 1 key");
            assert_eq!(
                crate::secrets::read_all_secrets().await.unwrap().len(),
                expected
            );

            let mut state = DaemonState::new(tmp.path().join("profiles")).unwrap();
            state.profiles.insert(profile_id, profile);
            state.hosts.insert(host_id, host);
            state.ssh_keys.insert(key_id, key);
            let svc = service(state);

            svc.delete_profile_inner(&profile_id.to_string())
                .await
                .unwrap();
            svc.delete_host_inner(&host_id.to_string()).await.unwrap();
            svc.delete_ssh_key_inner(&key_id.to_string()).await.unwrap();

            let left = crate::secrets::read_all_secrets().await.unwrap();
            assert!(
                left.is_empty(),
                "secrets outlived the records that owned them: {:?}",
                left.keys().collect::<Vec<_>>()
            );

            // And the audit agrees, over the same state the daemon would
            // report on at startup.
            let state = svc.state.lock().await;
            let mut live = LiveSecrets::new();
            for p in state.profiles.values() {
                live.add_profile(p);
            }
            for h in state.hosts.values() {
                live.add_host(h);
            }
            for k in state.ssh_keys.values() {
                live.add_ssh_key(k);
            }
            assert!(live.find_orphans(left.keys()).is_empty());
        }

        #[tokio::test]
        async fn assigned_keys_cannot_be_deleted_and_usage_is_separate_from_deployment() {
            let tmp = tempfile::TempDir::new().unwrap();
            let mut state = DaemonState::new(tmp.path().join("profiles")).unwrap();
            let key_id = Uuid::new_v4();
            let host_id = Uuid::new_v4();
            let deployed_id = Uuid::new_v4();
            let mut host = host_with_all_credentials(host_id);
            host.auth_method = AuthMethod::Key;
            host.auth_key_id = Some(key_id);
            let mut key = ssh_key(key_id);
            key.deployed_to.push(deployed_id);
            state.hosts.insert(host_id, host);
            state.ssh_keys.insert(key_id, key);
            let svc = service(state);
            let summaries: Vec<SshKeySummary> =
                serde_json::from_str(&svc.ssh_list_keys().await.unwrap()).unwrap();
            assert_eq!(summaries[0].assigned_host_ids, [host_id]);
            assert_eq!(summaries[0].deployed_host_ids, [deployed_id]);
            assert!(svc
                .delete_ssh_key_inner(&key_id.to_string())
                .await
                .unwrap_err()
                .to_string()
                .contains("assigned"));
            let state = svc.state.lock().await;
            assert!(state.ssh_keys.contains_key(&key_id));
            assert_eq!(state.hosts[&host_id].auth_key_id, Some(key_id));
        }

        /// A profile that is still connected keeps its secrets.
        ///
        /// `delete_profile` refuses while the tunnel is up; the refusal must
        /// happen before anything is destroyed, or a rejected delete still
        /// costs the operator their credentials.
        #[tokio::test]
        async fn refusing_to_delete_an_active_profile_keeps_its_secrets() {
            let tmp = tempfile::TempDir::new().unwrap();
            let _store = crate::secrets::test_store(&tmp.path().join("secrets.json"));

            let profile_id = Uuid::new_v4();
            let profile = wg_profile(profile_id, 1);
            for label in profile.secret_labels() {
                crate::secrets::store_secret(&label, b"secret")
                    .await
                    .unwrap();
            }

            let mut state = DaemonState::new(tmp.path().join("profiles")).unwrap();
            state.profiles.insert(profile_id, profile);
            state.vpn_state = VpnState::Connected {
                profile_id,
                since: chrono::Utc::now(),
                interface: "wg0".into(),
            };
            let svc = service(state);

            let err = svc.delete_profile_inner(&profile_id.to_string()).await;
            assert!(err.is_err(), "expected refusal while connected");
            assert_eq!(
                crate::secrets::read_all_secrets().await.unwrap().len(),
                2,
                "a refused delete destroyed secrets anyway"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Credential files handed to the caller's SSH client
    // -----------------------------------------------------------------------
    //
    // These files carry a host password or a private key across the
    // root-daemon/user-client boundary. Everything asserted here was once
    // false: the files were mode 0644, named after the host UUID, in a
    // world-writable directory, and the key was copied through a second
    // predictable path by a shell command that chmod'd it afterwards.

    mod ssh_credentials {
        use super::*;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        fn scratch() -> tempfile::TempDir {
            tempfile::TempDir::new().unwrap()
        }

        #[test]
        fn credential_files_are_readable_only_by_their_owner() {
            let dir = scratch();
            let me = nix::unistd::getuid().as_raw();
            let path = write_caller_credential(dir.path(), "pw", b"hunter2", me).unwrap();

            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "credential world-readable at {mode:o} — this was the bug"
            );
            assert_eq!(std::fs::read(&path).unwrap(), b"hunter2");
        }

        #[test]
        fn credential_files_are_handed_to_the_calling_user() {
            // Can only be checked against a uid we are allowed to give the
            // file away to. As root any uid works, so use one that is not
            // ours; unprivileged, only our own.
            let dir = scratch();
            let me = nix::unistd::getuid().as_raw();
            let target = if nix::unistd::getuid().is_root() {
                12345
            } else {
                me
            };

            let path = write_caller_credential(dir.path(), "key", b"-----BEGIN", target).unwrap();
            assert_eq!(
                std::fs::metadata(&path).unwrap().uid(),
                target,
                "file not transferred to the caller — their ssh cannot read it, \
                 and widening the mode instead is what this replaced"
            );
        }

        #[test]
        fn credential_names_are_unguessable_and_carry_no_host_identity() {
            // The old names were `pw_<host-uuid>.txt` and
            // `connect_<host-uuid>.pem`, and host UUIDs are listable over the
            // bus — so every live credential file's path was known in advance.
            let dir = scratch();
            let me = nix::unistd::getuid().as_raw();

            let mut seen = std::collections::HashSet::new();
            for _ in 0..64 {
                let p = write_caller_credential(dir.path(), "pw", b"x", me).unwrap();
                let name = p.file_name().unwrap().to_string_lossy().into_owned();
                assert!(seen.insert(name), "credential name repeated");
            }
            assert_eq!(seen.len(), 64);

            // 128 bits of hex after the prefix.
            let sample = seen.iter().next().unwrap();
            let suffix = sample
                .strip_prefix("pw_")
                .expect("prefix kept for readability");
            assert_eq!(suffix.len(), 32, "expected 128 random bits, got {sample}");
            assert!(suffix.chars().all(|c| c.is_ascii_hexdigit()));
        }

        #[test]
        fn writing_a_credential_never_follows_a_planted_path() {
            // `create_new` is what makes this true: O_CREAT|O_EXCL refuses an
            // existing path, symlink or not, so a name planted ahead of time
            // cannot redirect a private key somewhere the planter can read.
            let dir = scratch();
            let me = nix::unistd::getuid().as_raw();
            let victim = dir.path().join("elsewhere");
            let planted = dir.path().join("pw_planted");
            std::os::unix::fs::symlink(&victim, &planted).unwrap();

            let err = write_credential_at(&planted, b"-----BEGIN PRIVATE KEY", me)
                .expect_err("writing to a planted symlink must fail");

            assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
            assert!(
                !victim.exists(),
                "the private key was written through the symlink"
            );
        }

        #[test]
        fn writing_a_credential_never_overwrites_an_existing_file() {
            // Same guarantee, without a symlink: a file someone else created
            // and can still read must not be filled with a credential.
            let dir = scratch();
            let me = nix::unistd::getuid().as_raw();
            let existing = dir.path().join("pw_taken");
            std::fs::write(&existing, b"not a credential").unwrap();

            let err = write_credential_at(&existing, b"hunter2", me)
                .expect_err("clobbering an existing path must fail");

            assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
            assert_eq!(std::fs::read(&existing).unwrap(), b"not a credential");
        }

        #[test]
        fn nobody_else_can_create_the_credential_directory() {
            // The reason these moved off `/tmp`. A world-writable parent means
            // an attacker can win the race to create `supermgrd` inside it and
            // own every path beneath — and `create_dir_all` reports success
            // either way, so the daemon never notices it is writing private
            // keys into a directory somebody else controls.
            //
            // Asserted on the ancestors, not the directory itself: the mode
            // we give our own directory is irrelevant if a door it sits
            // behind is open. Walked rather than checking only the immediate
            // parent, because a writable grandparent lets the whole subtree
            // be swapped — and walking is also what makes this safe to run
            // before anything has been created, which as a non-root user is
            // the normal case.
            let dir = credential_dir_path().expect("a place to stage credentials");
            let mut ancestor = dir.parent();
            let mut checked = 0;

            while let Some(path) = ancestor {
                if let Ok(meta) = std::fs::metadata(path) {
                    let mode = meta.permissions().mode();
                    assert_eq!(
                        mode & 0o022,
                        0,
                        "{} is group/world writable ({mode:o}) — another account \
                         can plant something under it and have {} land inside",
                        path.display(),
                        dir.display()
                    );
                    checked += 1;
                }
                ancestor = path.parent();
            }

            assert!(
                checked > 0,
                "no existing ancestor of {} to check",
                dir.display()
            );
        }

        #[test]
        fn the_credential_directory_is_ours_and_unlistable() {
            let dir = ssh_credential_dir().expect("credential dir");
            let meta = std::fs::symlink_metadata(&dir).unwrap();
            let mode = meta.permissions().mode() & 0o777;

            assert!(meta.is_dir(), "{} is not a directory", dir.display());
            assert_eq!(
                mode,
                0o711,
                "expected 0711, got {mode:o} for {}",
                dir.display()
            );
            assert_eq!(
                meta.uid(),
                nix::unistd::getuid().as_raw(),
                "credential directory is owned by someone else"
            );
        }

        #[test]
        fn a_directory_owned_by_someone_else_is_refused() {
            // Refusing beats connecting: writing a private key into a
            // directory another account controls is worse than a failed SSH.
            //
            // Needs a directory we do not own, which only root can arrange —
            // so this exercises the check on the root runs, where the branch
            // taken in production also lives.
            if !nix::unistd::getuid().is_root() {
                return;
            }
            let scratch = scratch();
            let planted = scratch.path().join("supermgrd");
            std::fs::create_dir(&planted).unwrap();
            std::os::unix::fs::chown(&planted, Some(12345), None).unwrap();

            let err = ensure_credential_dir(&planted)
                .expect_err("used a directory owned by another account");
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        }

        #[test]
        fn a_symlink_standing_in_for_the_directory_is_refused() {
            // Otherwise the credential files land wherever it points, which
            // for a root daemon is an arbitrary-write primitive.
            let scratch = scratch();
            let elsewhere = scratch.path().join("attacker-owned");
            std::fs::create_dir(&elsewhere).unwrap();
            let planted = scratch.path().join("supermgrd");
            std::os::unix::fs::symlink(&elsewhere, &planted).unwrap();

            let err = ensure_credential_dir(&planted)
                .expect_err("followed a symlink standing in for the credential directory");
            assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        }

        #[test]
        fn a_freshly_created_directory_is_born_narrow() {
            // Separate from the assertion on the real path, which on a
            // machine that has run the daemon before only exercises the
            // narrowing branch — leaving the mode the directory is *created*
            // with untested.
            let scratch = scratch();
            let dir = scratch.path().join("supermgrd");

            ensure_credential_dir(&dir).unwrap();

            let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o711, "created at {mode:o}");
        }

        #[test]
        fn an_over_wide_directory_is_narrowed_rather_than_used_as_found() {
            // An install carrying a 0755 directory from an earlier version
            // should not keep it.
            let scratch = scratch();
            let dir = scratch.path().join("supermgrd");
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();

            ensure_credential_dir(&dir).unwrap();

            let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o711, "left at {mode:o}");
        }

        // --- the command string ------------------------------------------

        #[test]
        fn the_key_path_goes_straight_to_ssh() {
            // Was: `cp {src} /tmp/.supermgr_key_<uuid> && chmod 600 ... ; rm -f`.
            // A predictable name in a world-writable directory, with the copy
            // landing at the shell's umask before the chmod caught up.
            let cmd = build_ssh_command(
                22,
                "root",
                "fw.example.com",
                None,
                None,
                Some(std::path::Path::new("/run/supermgrd-ssh/key_deadbeef")),
            )
            .unwrap();

            assert!(
                cmd.contains("-i '/run/supermgrd-ssh/key_deadbeef'"),
                "{cmd}"
            );
            assert!(cmd.contains("-o IdentitiesOnly=yes"), "{cmd}");
            assert!(cmd.ends_with(" -- 'root@fw.example.com'"), "{cmd}");
            for banned in ["cp ", "chmod", "rm -f", "/tmp/"] {
                assert!(
                    !cmd.contains(banned),
                    "command still contains {banned:?}: {cmd}"
                );
            }
        }

        #[test]
        fn the_password_file_is_passed_to_sshpass() {
            let cmd = build_ssh_command(
                2222,
                "admin",
                "10.0.0.1",
                None,
                Some(std::path::Path::new("/run/supermgrd-ssh/pw_c0ffee")),
                None,
            )
            .unwrap();

            assert!(
                cmd.starts_with("sshpass -f '/run/supermgrd-ssh/pw_c0ffee' ssh "),
                "{cmd}"
            );
            assert!(cmd.contains("-o PubkeyAuthentication=no"), "{cmd}");
            assert!(cmd.contains("-p 2222"), "{cmd}");
            assert!(cmd.ends_with(" -- 'admin@10.0.0.1'"), "{cmd}");
            assert!(!cmd.contains("/tmp/"), "{cmd}");
        }

        #[test]
        fn no_credential_means_a_plain_ssh() {
            // Agent or on-box key: nothing is written, so nothing is exposed.
            let cmd = build_ssh_command(22, "u", "h", None, None, None).unwrap();
            assert_eq!(cmd, "ssh -p 22 -- 'u@h'");
        }

        #[test]
        fn a_jump_host_survives_every_auth_method() {
            let jump = Some("bastion@jump:22");
            let key = std::path::Path::new("/run/supermgrd-ssh/key_1");
            let pw = std::path::Path::new("/run/supermgrd-ssh/pw_1");

            for cmd in [
                build_ssh_command(22, "u", "h", jump, None, Some(key)).unwrap(),
                build_ssh_command(22, "u", "h", jump, Some(pw), None).unwrap(),
                build_ssh_command(22, "u", "h", jump, None, None).unwrap(),
            ] {
                assert!(
                    cmd.contains(" -J 'bastion@jump:22'"),
                    "jump host dropped: {cmd}"
                );
                assert!(cmd.contains(" -- 'u@h'"), "{cmd}");
            }
        }

        #[test]
        fn a_password_is_never_placed_in_the_command_string() {
            // It goes via a 0600 file precisely so it stays out of the
            // caller's shell history and everyone else's `ps` output.
            let cmd = build_ssh_command(
                22,
                "u",
                "h",
                None,
                Some(std::path::Path::new("/run/supermgrd-ssh/pw_1")),
                None,
            )
            .unwrap();
            assert!(!cmd.contains("SSHPASS"), "{cmd}");
            assert!(
                cmd.contains("-f "),
                "sshpass must read from the file: {cmd}"
            );
        }

        #[test]
        fn ssh_command_rejects_option_and_shell_injection() {
            // Leading-dash CLI option injection in username, hostname, or jump hop.
            assert!(
                build_ssh_command(22, "-oProxyCommand=sh", "10.0.0.1", None, None, None).is_err()
            );
            assert!(build_ssh_command(22, "root", "-oProxyCommand=sh", None, None, None).is_err());
            assert!(build_ssh_command(
                22,
                "root",
                "10.0.0.1",
                Some("-oProxyCommand=sh@jump:22"),
                None,
                None,
            )
            .is_err());

            // Shell metacharacters / command separators.
            assert!(build_ssh_command(22, "root;id", "10.0.0.1", None, None, None).is_err());
            assert!(build_ssh_command(22, "root", "10.0.0.1$(id)", None, None, None).is_err());
            assert!(build_ssh_command(
                22,
                "root",
                "10.0.0.1",
                Some("bastion@jump:22;id"),
                None,
                None,
            )
            .is_err());
        }
    }

    mod host_hardening {
        use super::*;

        fn service(state: DaemonState) -> DaemonService {
            let (shutdown_tx, _rx) = watch::channel(false);
            DaemonService {
                state: Arc::new(tokio::sync::Mutex::new(state)),
                shutdown_tx,
                log_buffer: Arc::new(std::sync::Mutex::new(VecDeque::new())),
                set_log_level: Arc::new(|_| Ok(())),
            }
        }

        #[tokio::test]
        async fn add_and_update_host_strip_and_preserve_secret_refs_and_validate_targets() {
            let tmp = tempfile::TempDir::new().unwrap();
            let state = DaemonState::new(tmp.path().join("profiles")).unwrap();
            let svc = service(state);

            // Caller tries to smuggle arbitrary SecretRef labels via add_host.
            let forged_json = serde_json::json!({
                "id": Uuid::new_v4(),
                "label": "Core FW",
                "hostname": "fw.example.com",
                "port": 22,
                "username": "admin",
                "auth_method": "password",
                "auth_password_ref": "supermgr/fg/victim/psk",
                "auth_cert_ref": "supermgr/ssh/victim/privkey",
                "api_token_ref": "supermgr/fg/victim/api_token",
                "unifi_api_token_ref": "supermgr/unifi/victim/credentials",
                "created_at": chrono::Utc::now(),
                "updated_at": chrono::Utc::now(),
            })
            .to_string();

            let id_str = svc.add_host_inner(&forged_json).await.unwrap();
            let id = Uuid::parse_str(&id_str).unwrap();

            {
                let mut st = svc.state.lock().await;
                let h = st.hosts.get_mut(&id).unwrap();
                assert!(h.auth_password_ref.is_none());
                assert!(h.auth_cert_ref.is_none());
                assert!(h.api_token_ref.is_none());
                assert!(h.unifi_api_token_ref.is_none());

                // Server sets legitimate refs via credential endpoints.
                h.auth_password_ref = Some(SecretRef::new("supermgr/ssh/legit/pw"));
                h.api_token_ref = Some(SecretRef::new("supermgr/fg/legit/token"));
            }

            // Caller tries to overwrite SecretRefs via update_host.
            let hijack_update = serde_json::json!({
                "label": "Renamed FW",
                "auth_password_ref": "supermgr/ssh/victim/privkey",
                "api_token_ref": "supermgr/fg/other/token",
                "unifi_api_token_ref": "supermgr/unifi/other/creds",
            })
            .to_string();
            svc.update_host_inner(&id_str, &hijack_update)
                .await
                .unwrap();

            {
                let st = svc.state.lock().await;
                let h = st.hosts.get(&id).unwrap();
                assert_eq!(h.label, "Renamed FW");
                assert_eq!(
                    h.auth_password_ref.as_ref().unwrap().label(),
                    "supermgr/ssh/legit/pw"
                );
                assert_eq!(
                    h.api_token_ref.as_ref().unwrap().label(),
                    "supermgr/fg/legit/token"
                );
                assert!(h.unifi_api_token_ref.is_none());
            }

            // Malicious hostname / username are rejected on both add_host and update_host.
            let bad_host = serde_json::json!({
                "id": Uuid::new_v4(),
                "label": "Evil",
                "hostname": "-oProxyCommand=sh",
                "port": 22,
                "username": "admin",
                "auth_method": "password",
                "created_at": chrono::Utc::now(),
                "updated_at": chrono::Utc::now(),
            })
            .to_string();
            assert!(svc.add_host_inner(&bad_host).await.is_err());

            assert!(svc
                .update_host_inner(
                    &id_str,
                    &serde_json::json!({ "username": "root;id" }).to_string(),
                )
                .await
                .is_err());
        }
    }

    mod daemon_hardening_tests {
        use super::*;
        use async_trait::async_trait;
        use std::os::unix::fs::PermissionsExt as _;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use supermgr_core::error::BackendError;
        use supermgr_core::vpn::backend::Capabilities;
        use supermgr_core::vpn::profile::{WireGuardConfig, WireGuardPeer};
        use supermgr_core::vpn::state::TunnelStats;

        struct SlowMockBackend {
            entered_connect: tokio::sync::Notify,
            allow_finish: tokio::sync::Notify,
            tunnel_up: AtomicBool,
            disconnect_calls: AtomicUsize,
        }

        impl SlowMockBackend {
            fn new() -> Self {
                Self {
                    entered_connect: tokio::sync::Notify::new(),
                    allow_finish: tokio::sync::Notify::new(),
                    tunnel_up: AtomicBool::new(false),
                    disconnect_calls: AtomicUsize::new(0),
                }
            }
        }

        #[async_trait]
        impl VpnBackend for SlowMockBackend {
            async fn connect(&self, _profile: &Profile) -> Result<(), BackendError> {
                self.tunnel_up.store(true, Ordering::SeqCst);
                self.entered_connect.notify_waiters();
                self.allow_finish.notified().await;
                Ok(())
            }

            async fn disconnect(&self) -> Result<(), BackendError> {
                self.disconnect_calls.fetch_add(1, Ordering::SeqCst);
                self.tunnel_up.store(false, Ordering::SeqCst);
                Ok(())
            }

            async fn status(&self) -> Result<BackendStatus, BackendError> {
                if self.tunnel_up.load(Ordering::SeqCst) {
                    Ok(BackendStatus::Active {
                        interface: "wg-mock0".into(),
                        stats: TunnelStats::default(),
                        virtual_ip: "10.0.0.2".into(),
                        active_routes: vec!["0.0.0.0/0".into()],
                    })
                } else {
                    Ok(BackendStatus::Inactive)
                }
            }

            fn capabilities(&self) -> Capabilities {
                Capabilities {
                    split_tunnel: true,
                    full_tunnel: true,
                    dns_push: true,
                    persistent_keepalive: true,
                    config_import: true,
                }
            }

            fn name(&self) -> &'static str {
                "MockWireGuard"
            }
        }

        fn sample_wg_profile(id: Uuid) -> Profile {
            let now = chrono::Utc::now();
            Profile {
                id,
                name: "HQ Tunnel".into(),
                config: ProfileConfig::WireGuard(WireGuardConfig {
                    private_key: SecretRef::new(format!("supermgr/wg/{}/privkey", id.simple())),
                    addresses: vec!["10.99.0.2/32".parse().unwrap()],
                    dns: Vec::new(),
                    dns_search: Vec::new(),
                    mtu: None,
                    listen_port: None,
                    peers: vec![WireGuardPeer {
                        public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                        preshared_key: None,
                        endpoint: Some("198.51.100.10:51820".into()),
                        allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                        persistent_keepalive: Some(25),
                    }],
                    interface_name: None,
                    split_routes: Vec::new(),
                }),
                auto_connect: false,
                kill_switch: false,
                full_tunnel: true,
                push_dns: false,
                customer: String::new(),
                updated_at: now,
                last_connected_at: None,
            }
        }

        #[tokio::test]
        async fn disconnect_cancels_in_flight_connect_and_leaves_tunnel_down() {
            let tmp = tempfile::TempDir::new().unwrap();
            let pid = Uuid::new_v4();
            let profile = sample_wg_profile(pid);

            let mut ds = DaemonState::new(tmp.path().join("profiles")).unwrap();
            ds.profiles.insert(pid, profile.clone());
            let state = Arc::new(Mutex::new(ds));

            let mock = Arc::new(SlowMockBackend::new());
            let backend_dyn: Arc<dyn VpnBackend> = mock.clone();

            connect_profile_inner(
                profile,
                Arc::clone(&state),
                None,
                None,
                crate::audit::AuditCaller::daemon(),
                Some(backend_dyn),
            )
            .await
            .unwrap();

            // Wait until the background connect task is actively inside `backend.connect`.
            mock.entered_connect.notified().await;
            assert!(mock.tunnel_up.load(Ordering::SeqCst));

            // Disconnect while connect is still in flight (`P2-29`).
            disconnect_vpn_session(Arc::clone(&state), None)
                .await
                .unwrap();

            // Even if the underlying operation would have woken later, the tunnel
            // is torn down and daemon state remains Disconnected.
            mock.allow_finish.notify_waiters();
            tokio::task::yield_now().await;

            assert!(
                !mock.tunnel_up.load(Ordering::SeqCst),
                "in-flight tunnel must be torn down on disconnect"
            );
            assert!(mock.disconnect_calls.load(Ordering::SeqCst) >= 1);
            let s = state.lock().await;
            assert!(
                matches!(s.vpn_state, VpnState::Disconnected),
                "expected Disconnected, got {:?}",
                s.vpn_state
            );
            assert!(s.active_backend.is_none());
            assert!(s.in_flight_connect.is_none());
        }

        #[test]
        fn persisted_kill_switch_is_0600_and_survives_until_explicit_clear() {
            let tmp = tempfile::TempDir::new().unwrap();
            let pid = Uuid::new_v4();
            let mut eps = HashMap::new();
            eps.insert(
                "vpn.example.com:51820".to_owned(),
                "198.51.100.10:51820".parse().unwrap(),
            );
            let persisted = PersistedKillSwitch {
                active: true,
                profile_id: pid,
                interface_name: "wg-test0".into(),
                endpoint_addrs: eps.clone(),
                allowed_ips: vec!["198.51.100.10".into()],
                ipsec_server_ip: None,
            };

            save_persisted_kill_switch(tmp.path(), &persisted).unwrap();
            let ks_path = kill_switch_state_path(tmp.path());
            let mode = std::fs::metadata(&ks_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            let loaded = load_persisted_kill_switch(tmp.path())
                .unwrap()
                .expect("persisted kill switch");
            assert_eq!(loaded, persisted);

            clear_persisted_kill_switch(tmp.path());
            assert!(load_persisted_kill_switch(tmp.path()).unwrap().is_none());
        }

        #[tokio::test]
        async fn webhook_persistence_validation_and_real_test_delivery() {
            let tmp = tempfile::TempDir::new().unwrap();
            let profile_dir = tmp.path().join("profiles");

            // URL scheme validation (`P2-38`).
            assert!(validate_webhook_url("").is_ok());
            assert!(validate_webhook_url("https://hooks.example.com/services/T0/B0/X").is_ok());
            assert!(validate_webhook_url("http://127.0.0.1:8080/hook").is_ok());
            assert!(validate_webhook_url("http://localhost:9000/hook").is_ok());
            assert!(validate_webhook_url("http://[::1]:9000/hook").is_ok());
            assert!(validate_webhook_url("http://hooks.example.com/plain").is_err());
            assert!(validate_webhook_url("ftp://hooks.example.com/x").is_err());

            // Atomic 0600 persistence across restart.
            let wh_path = tmp.path().join("webhook.json");
            let cfg = PersistedWebhookConfig {
                url: "https://hooks.example.com/test".into(),
                on_host_down: false,
                on_vpn_disconnect: true,
            };
            save_persisted_webhook(&wh_path, &cfg).unwrap();
            let mode = std::fs::metadata(&wh_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            let reloaded = DaemonState::new(profile_dir.clone()).unwrap();
            assert_eq!(reloaded.webhook_url, cfg.url);
            assert!(!reloaded.webhook_on_host_down);
            assert!(reloaded.webhook_on_vpn_disconnect);

            // Corrupt webhook.json fails loudly without wiping the file!
            std::fs::write(&wh_path, "{corrupt json").unwrap();
            assert!(DaemonState::new(profile_dir).is_err());
            assert_eq!(std::fs::read_to_string(&wh_path).unwrap(), "{corrupt json");

            // Real HTTP POST test against local loopback listener (`P2-38`).
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .unwrap();
                req
            });
            post_webhook(&format!("http://{addr}/hook"), "hello-webhook")
                .await
                .unwrap();
            let received = server.await.unwrap();
            assert!(received.starts_with("POST /hook "));
            assert!(received.contains("hello-webhook"));

            // Non-2xx returns an error instead of unconditionally succeeding.
            let listener_err = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr_err = listener_err.local_addr().unwrap();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                let (mut sock, _) = listener_err.accept().await.unwrap();
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 3\r\n\r\nbad")
                    .await;
            });
            let err = post_webhook(&format!("http://{addr_err}/hook"), "fail-check")
                .await
                .unwrap_err();
            assert!(err.contains("502"), "expected HTTP 502 error, got: {err}");
        }

        #[tokio::test]
        async fn backup_export_fails_on_missing_or_corrupt_secrets_and_import_validates_version() {
            let tmp = tempfile::TempDir::new().unwrap();
            let secrets_file = tmp.path().join("secrets.json");
            let _guard = crate::secrets::test_store(&secrets_file);

            let pid = Uuid::new_v4();
            let profile = sample_wg_profile(pid);
            let mut state = DaemonState::new(tmp.path().join("profiles")).unwrap();
            state.profiles.insert(pid, profile);

            let (shutdown_tx, _) = watch::channel(false);
            let svc = DaemonService {
                state: Arc::new(Mutex::new(state)),
                shutdown_tx,
                log_buffer: Arc::new(std::sync::Mutex::new(VecDeque::new())),
                set_log_level: Arc::new(|_| Ok(())),
            };

            // Required WireGuard private_key is missing from SecretStore -> export must fail loudly!
            let missing_err = svc.export_all_inner().await.unwrap_err();
            assert!(
                missing_err
                    .to_string()
                    .contains("missing from secret store"),
                "unexpected error: {missing_err}"
            );

            // Corrupt secrets.json -> export must fail loudly!
            std::fs::write(&secrets_file, "{not-valid-json").unwrap();
            assert!(svc.export_all_inner().await.is_err());

            // Valid secret stored -> export succeeds and round-trips through import_all_inner!
            std::fs::remove_file(&secrets_file).unwrap();
            crate::secrets::store_secret(
                &format!("supermgr/wg/{}/privkey", pid.simple()),
                b"0123456789abcdef0123456789abcdef",
            )
            .await
            .unwrap();
            let exported = svc.export_all_inner().await.unwrap();

            // Future unsupported schema version is rejected by validate_version (`P2-37`).
            let mut bad_ver: PortableBackup = serde_json::from_str(&exported).unwrap();
            bad_ver.version = supermgr_core::backup::BACKUP_VERSION + 99;
            assert!(prepare_backup_import(bad_ver).is_err());

            // Corrupt base64 secret is rejected before mutating state.
            let mut bad_b64: PortableBackup = serde_json::from_str(&exported).unwrap();
            bad_b64
                .secrets
                .insert("supermgr/wg/test/privkey".into(), "!!!not-base64!!!".into());
            assert!(prepare_backup_import(bad_b64).is_err());

            // Valid import succeeds.
            let summary = svc.import_all_inner(&exported).await.unwrap();
            assert!(summary.contains("\"profiles\":1"));
        }
    }
}
