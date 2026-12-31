//! Webhook URL validation and atomic `0600` persistence for `supermgrd`.

use anyhow::Context as _;
use tracing::error;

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
pub(crate) fn validate_webhook_url(url: &str) -> Result<(), String> {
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
pub(crate) fn load_persisted_webhook(path: &std::path::Path) -> anyhow::Result<PersistedWebhookConfig> {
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
pub(crate) fn save_persisted_webhook(
    path: &std::path::Path,
    cfg: &PersistedWebhookConfig,
) -> anyhow::Result<()> {
    let json = serde_json::to_vec_pretty(cfg).context("serialise webhook configuration")?;
    crate::secure_file::write_private_atomic(path, &json)
        .with_context(|| format!("write webhook configuration {}", path.display()))
}
