//! Short-lived SSH credential staging and shell-command construction for
//! `supermgrd`.
//!
//! `ssh_connect_command` returns a shell command for the user to run while the
//! daemon runs as root. Private keys and password files are created atomically
//! with 128-bit random names in `/run/supermgrd-ssh` (`0711`), owned by the
//! calling UID (`0600`) via `fchown` on the open descriptor.

use std::path::PathBuf;

use zbus::fdo;

/// Directory for the credential files `ssh_connect_command` writes.
pub(crate) fn ssh_credential_dir() -> std::io::Result<PathBuf> {
    let dir = credential_dir_path()?;
    ensure_credential_dir(&dir)?;
    Ok(dir)
}

/// Where the credential directory lives, without touching the filesystem.
pub(crate) fn credential_dir_path() -> std::io::Result<PathBuf> {
    if nix::unistd::getuid().is_root() {
        return Ok(PathBuf::from("/run/supermgrd-ssh"));
    }
    if let Ok(runtime) = std::env::var("XDG_RUNTIME_DIR") {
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

/// Create `dir` as mode `0711` owned by us, or verify that it already is.
pub(crate) fn ensure_credential_dir(dir: &std::path::Path) -> std::io::Result<()> {
    crate::secure_file::ensure_private_dir(dir, 0o711)
}

/// Write `bytes` to a fresh file that only `uid` can read, and return its path.
pub(crate) fn write_caller_credential(
    dir: &std::path::Path,
    prefix: &str,
    bytes: &[u8],
    uid: u32,
) -> std::io::Result<PathBuf> {
    let path = dir.join(credential_name(prefix));
    write_credential_at(&path, bytes, uid)?;
    Ok(path)
}

/// Stage a credential file inside the daemon's private SSH runtime directory.
pub(crate) fn stage_credential(prefix: &str, bytes: &[u8], uid: u32) -> std::io::Result<PathBuf> {
    let dir = ssh_credential_dir()?;
    write_caller_credential(&dir, prefix, bytes, uid)
}

/// Generate a 128-bit random credential filename prefixed for readability.
pub(crate) fn credential_name(prefix: &str) -> String {
    format!("{prefix}_{:032x}", rand::random::<u128>())
}

/// Write `bytes` exclusively (`O_CREAT | O_EXCL`, `0600`, `fchown(uid)`) at `path`.
pub(crate) fn write_credential_at(
    path: &std::path::Path,
    bytes: &[u8],
    uid: u32,
) -> std::io::Result<()> {
    crate::secure_file::create_private(path, bytes, Some(uid))
}

/// Validate every comma-separated `[user@]host[:port]` hop in an SSH `-J` chain.
pub(crate) fn validate_proxy_jump_chain(jump: &str) -> Result<(), String> {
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

/// Build the POSIX-quoted shell command the GUI runs in a terminal.
pub(crate) fn build_ssh_command(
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

/// Resolve the UNIX UID behind a D-Bus message via the bus daemon.
pub(crate) async fn caller_uid(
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
