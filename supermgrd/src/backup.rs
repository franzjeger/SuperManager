//! Portable backup validation and coherent UUID/secret remapping for `supermgrd`.
//!
//! Extracted from `daemon.rs` so backup import invariants can be reviewed and
//! tested independently of D-Bus plumbing.

use std::collections::{HashMap, HashSet};

use supermgr_core::backup::PortableBackup;
use supermgr_core::host::Host;
use supermgr_core::ssh::key::SshKey;
use supermgr_core::vpn::profile::{Profile, ProfileConfig, SecretRef};
use uuid::Uuid;

use crate::daemon::sanitize_fortigate_host;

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
pub(crate) fn prepare_backup_import(mut backup: PortableBackup) -> Result<PortableBackup, String> {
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
