//! Portable, cross-platform configuration backup.
//!
//! One JSON shape that every platform's daemon exports to and imports
//! from, so a backup taken on macOS restores on Linux and vice versa.
//! The Linux daemon (`supermgrd`) has produced this shape — "version 3"
//! — for a while; defining it here as a typed struct lets the macOS
//! engine produce and consume the *identical* JSON, and stops the two
//! sides drifting the way an ad-hoc `serde_json::json!` on each would.
//!
//! ## What travels
//!
//! Everything the daemons hold that a restore needs: VPN profiles, SSH
//! keys and hosts, the whole secret store (`label -> base64(bytes)`:
//! `WireGuard` keys and PSKs, SSH private keys and passwords, API tokens,
//! and — where the caller supplies them — IKEv2/OpenVPN credentials),
//! plus GUI settings and any `FortiGate` config snapshots.
//!
//! ## Secret storage is the platform-specific part
//!
//! Linux keeps every secret in one file store, so its export is
//! self-contained by construction. macOS splits them: the engine's file
//! store holds `WireGuard` keys, SSH material, API tokens and `UniFi`
//! passwords, while `IKEv2` and `OpenVPN` login credentials live in the app
//! Keychain. The `secrets` map here is just `label -> base64` and does
//! not care which store a value came from — the exporter merges both
//! sources in, and the importer routes each label back to the right
//! store for its platform. See the app's backup code for the Keychain
//! half.
//!
//! ## Sensitivity
//!
//! A populated backup contains private keys and passwords in the clear
//! (base64 is encoding, not encryption). It is exactly as sensitive as
//! the data directory it came from; callers write it 0600 and warn.

use std::collections::HashMap;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::Argon2;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rand::RngExt as _;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::customer::Customer;
use crate::host::Host;
use crate::ssh::key::SshKey;
use crate::vpn::profile::Profile;

/// Format tag for password-encrypted portable backup envelopes.
pub const ENCRYPTED_BACKUP_FORMAT: &str = "supermanager-encrypted-backup";
/// Current version of [`EncryptedBackupEnvelope`].
pub const ENCRYPTED_BACKUP_VERSION: u32 = 1;
const ENCRYPTED_BACKUP_KDF: &str = "argon2id";
const ENCRYPTED_BACKUP_CIPHER: &str = "aes-256-gcm";
const ENCRYPTED_BACKUP_AAD: &[u8] = b"supermanager-portable-backup-v1";

/// Password-protected wrapper around a serialised [`PortableBackup`].
///
/// Key derivation uses OWASP-default Argon2id (`Argon2::default()`) with a
/// fresh 128-bit salt; payload encryption uses `AES-256-GCM` with a fresh
/// 96-bit nonce and domain-separated AAD.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedBackupEnvelope {
    /// Format identifier ([`ENCRYPTED_BACKUP_FORMAT`]).
    pub format: String,
    /// Envelope schema version ([`ENCRYPTED_BACKUP_VERSION`]).
    pub version: u32,
    /// Key derivation function name (`"argon2id"`).
    pub kdf: String,
    /// Authenticated encryption algorithm (`"aes-256-gcm"`).
    pub cipher: String,
    /// Base64-encoded random 128-bit Argon2id salt.
    pub salt: String,
    /// Base64-encoded random 96-bit AES-GCM nonce.
    pub nonce: String,
    /// Base64-encoded AES-256-GCM ciphertext and authentication tag.
    pub ciphertext: String,
}

/// Returns `true` when `json` is an [`EncryptedBackupEnvelope`].
#[must_use]
pub fn is_encrypted_backup(json: &str) -> bool {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json) else {
        return false;
    };
    val.get("format").and_then(serde_json::Value::as_str) == Some(ENCRYPTED_BACKUP_FORMAT)
}

/// Seal a serialised [`PortableBackup`] JSON string under `passphrase` using
/// Argon2id + `AES-256-GCM`.
pub fn encrypt_portable_backup(plaintext_json: &str, passphrase: &str) -> Result<String, String> {
    if passphrase.len() < 8 {
        return Err("backup passphrase must be at least 8 characters".to_owned());
    }
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    let mut rng = rand::rng();
    rng.fill(&mut salt);
    rng.fill(&mut nonce_bytes);

    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), &salt, &mut *key)
        .map_err(|e| format!("key derivation failed: {e}"))?;

    let cipher = Aes256Gcm::new((&*key).into());
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: plaintext_json.as_bytes(),
                aad: ENCRYPTED_BACKUP_AAD,
            },
        )
        .map_err(|_| "backup encryption failed".to_owned())?;

    let env = EncryptedBackupEnvelope {
        format: ENCRYPTED_BACKUP_FORMAT.to_owned(),
        version: ENCRYPTED_BACKUP_VERSION,
        kdf: ENCRYPTED_BACKUP_KDF.to_owned(),
        cipher: ENCRYPTED_BACKUP_CIPHER.to_owned(),
        salt: STANDARD.encode(salt),
        nonce: STANDARD.encode(nonce_bytes),
        ciphertext: STANDARD.encode(ciphertext),
    };
    serde_json::to_string_pretty(&env).map_err(|e| format!("serialise encrypted backup: {e}"))
}

/// Decrypt an [`EncryptedBackupEnvelope`] back into the plaintext
/// [`PortableBackup`] JSON string.
pub fn decrypt_portable_backup(envelope_json: &str, passphrase: &str) -> Result<String, String> {
    let env: EncryptedBackupEnvelope = serde_json::from_str(envelope_json)
        .map_err(|_| "not a valid encrypted SuperManager backup".to_owned())?;
    if env.format != ENCRYPTED_BACKUP_FORMAT {
        return Err("unsupported encrypted backup format".to_owned());
    }
    if env.version != ENCRYPTED_BACKUP_VERSION {
        return Err(format!(
            "unsupported encrypted backup version {}",
            env.version
        ));
    }
    if env.kdf != ENCRYPTED_BACKUP_KDF || env.cipher != ENCRYPTED_BACKUP_CIPHER {
        return Err("unsupported encrypted backup cipher or KDF".to_owned());
    }

    let salt = STANDARD
        .decode(&env.salt)
        .map_err(|_| "corrupt backup salt".to_owned())?;
    if salt.len() < 8 {
        return Err("corrupt backup salt length".to_owned());
    }
    let nonce_raw = STANDARD
        .decode(&env.nonce)
        .map_err(|_| "corrupt backup nonce".to_owned())?;
    let nonce_bytes: [u8; 12] = nonce_raw
        .try_into()
        .map_err(|_| "corrupt backup nonce length".to_owned())?;
    let ciphertext = STANDARD
        .decode(&env.ciphertext)
        .map_err(|_| "corrupt backup ciphertext".to_owned())?;

    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), &salt, &mut *key)
        .map_err(|e| format!("key derivation failed: {e}"))?;

    let cipher = Aes256Gcm::new((&*key).into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::from(nonce_bytes),
                Payload {
                    msg: &ciphertext,
                    aad: ENCRYPTED_BACKUP_AAD,
                },
            )
            .map_err(|_| "incorrect passphrase or corrupted backup file".to_owned())?,
    );
    String::from_utf8(plaintext.to_vec())
        .map_err(|_| "decrypted backup is not valid UTF-8".to_owned())
}

/// The current backup format version. Bump only on a breaking change to
/// the field shape; `#[serde(default)]` on every collection keeps older
/// and newer readers interoperable for additive changes.
pub const BACKUP_VERSION: u32 = 3;

/// A complete, portable configuration backup.
///
/// Field names match the JSON the Linux daemon has emitted since
/// version 3, so the two are wire-compatible. Every collection is
/// `#[serde(default)]` so a backup missing a section (an older export,
/// or a platform that has nothing for it) imports cleanly rather than
/// failing to parse.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableBackup {
    /// Format version. See [`BACKUP_VERSION`].
    pub version: u32,

    /// RFC 3339 timestamp of when the backup was taken. Informational.
    #[serde(default)]
    pub exported_at: String,

    /// VPN profiles (`WireGuard`, IKEv2/FortiGate, `OpenVPN`, Azure).
    #[serde(default)]
    pub profiles: Vec<Profile>,

    /// SSH key metadata and material.
    #[serde(default)]
    pub ssh_keys: Vec<SshKey>,

    /// SSH hosts.
    #[serde(default)]
    pub hosts: Vec<Host>,

    /// Stable customer/site catalog and its links to managed hosts.
    #[serde(default)]
    pub customers: Vec<Customer>,

    /// The secret store as `label -> base64(bytes)`. The single most
    /// important section — without it, restored profiles reference key
    /// material that isn't there.
    #[serde(default)]
    pub secrets: HashMap<String, String>,

    /// GUI settings (theme, preferences). Opaque JSON — each platform's
    /// GUI owns its own shape, so this passes through untyped.
    #[serde(default)]
    pub gui_settings: serde_json::Value,

    /// `FortiGate` config snapshots as `filename -> contents`.
    #[serde(default)]
    pub config_backups: HashMap<String, String>,
}

impl PortableBackup {
    /// Validate that `version` is within `[1, BACKUP_VERSION]`.
    pub fn validate_version(&self) -> Result<(), String> {
        if self.version == 0 || self.version > BACKUP_VERSION {
            return Err(format!(
                "unsupported backup format version {} (expected 1..={BACKUP_VERSION})",
                self.version
            ));
        }
        Ok(())
    }

    /// A new, empty backup stamped with the current version. Callers
    /// fill the sections they have and set `exported_at`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            version: BACKUP_VERSION,
            exported_at: String::new(),
            profiles: Vec::new(),
            ssh_keys: Vec::new(),
            hosts: Vec::new(),
            customers: Vec::new(),
            secrets: HashMap::new(),
            gui_settings: serde_json::Value::Null,
            config_backups: HashMap::new(),
        }
    }

    /// Total number of items across all sections — for a one-line
    /// "restored N profiles, M keys, K secrets" summary.
    #[must_use]
    pub fn counts(&self) -> BackupCounts {
        BackupCounts {
            profiles: self.profiles.len(),
            ssh_keys: self.ssh_keys.len(),
            hosts: self.hosts.len(),
            customers: self.customers.len(),
            secrets: self.secrets.len(),
        }
    }
}

impl Default for PortableBackup {
    fn default() -> Self {
        Self::new()
    }
}

/// Item counts for a restore/export summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupCounts {
    /// Number of VPN profiles.
    pub profiles: usize,
    /// Number of SSH keys.
    pub ssh_keys: usize,
    /// Number of SSH hosts.
    pub hosts: usize,
    /// Number of customer catalog entries.
    pub customers: usize,
    /// Number of stored secrets.
    pub secrets: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_backup_round_trips_and_keeps_version() {
        let b = PortableBackup::new();
        let json = serde_json::to_string(&b).unwrap();
        let back: PortableBackup = serde_json::from_str(&json).unwrap();
        assert_eq!(back.version, BACKUP_VERSION);
        assert_eq!(
            back.counts(),
            BackupCounts {
                profiles: 0,
                ssh_keys: 0,
                hosts: 0,
                customers: 0,
                secrets: 0
            }
        );
    }

    /// Wire-compatibility with the JSON the Linux daemon emits: a
    /// `version 3` document with a secrets map and the other sections
    /// present must parse, with secrets preserved verbatim (base64).
    #[test]
    fn parses_a_linux_version3_document() {
        let json = r#"{
            "version": 3,
            "exported_at": "2026-01-02T03:04:05+00:00",
            "profiles": [],
            "ssh_keys": [],
            "hosts": [],
            "secrets": {
                "vpn/abc/wg-private-key": "a2V5Ym9keXRleHQ=",
                "vpn/abc/password": "cGFzcw=="
            },
            "gui_settings": {"theme": "dark"},
            "config_backups": {"fw1.conf": "config system"}
        }"#;
        let b: PortableBackup = serde_json::from_str(json).unwrap();
        assert_eq!(b.version, 3);
        assert_eq!(
            b.secrets.get("vpn/abc/password").map(String::as_str),
            Some("cGFzcw==")
        );
        assert_eq!(b.config_backups.len(), 1);
        assert_eq!(b.gui_settings["theme"], "dark");
    }

    /// A document missing whole sections (an older or minimal export)
    /// must still import — every collection defaults to empty rather
    /// than failing the parse.
    #[test]
    fn missing_sections_default_to_empty() {
        let json = r#"{ "version": 3 }"#;
        let b: PortableBackup = serde_json::from_str(json).unwrap();
        assert!(b.profiles.is_empty() && b.secrets.is_empty() && b.hosts.is_empty());
    }

    /// Unknown future fields are ignored, so a newer export still
    /// imports on an older build (forward compatibility).
    #[test]
    fn unknown_fields_are_ignored() {
        let json = r#"{ "version": 4, "brand_new_section": [1,2,3], "secrets": {"k":"dg=="} }"#;
        let b: PortableBackup = serde_json::from_str(json).unwrap();
        assert_eq!(b.version, 4);
        assert_eq!(b.secrets.get("k").map(String::as_str), Some("dg=="));
    }

    #[test]
    fn encrypted_backup_round_trips_and_rejects_wrong_passphrase_or_tampering() {
        let mut b = PortableBackup::new();
        b.secrets
            .insert("vpn/demo/key".into(), STANDARD.encode(b"TOP-SECRET-KEY"));
        let plain = serde_json::to_string(&b).unwrap();

        assert!(!is_encrypted_backup(&plain));
        assert!(encrypt_portable_backup(&plain, "short").is_err());

        let sealed = encrypt_portable_backup(&plain, "correct horse battery staple").unwrap();
        assert!(is_encrypted_backup(&sealed));
        assert!(!sealed.contains("TOP-SECRET-KEY"));
        assert!(!sealed.contains(&STANDARD.encode(b"TOP-SECRET-KEY")));

        let opened = decrypt_portable_backup(&sealed, "correct horse battery staple").unwrap();
        assert_eq!(opened, plain);

        assert!(decrypt_portable_backup(&sealed, "wrong passphrase").is_err());

        let mut env: serde_json::Value = serde_json::from_str(&sealed).unwrap();
        env["ciphertext"] = serde_json::Value::String(STANDARD.encode(b"tampered-ciphertext"));
        assert!(
            decrypt_portable_backup(&env.to_string(), "correct horse battery staple").is_err()
        );
    }
}
