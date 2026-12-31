//! Encrypted file-based secrets store for `supermgrd`.
//!
//! Credentials are stored as an authenticated `AES-256-GCM` v2 envelope
//! (wire-compatible with `supermgr-engine`) inside a root-owned, `0600` file
//! (`/etc/supermgrd/secrets.json` in production, `$XDG_DATA_HOME/supermgrd/secrets.json`
//! when non-root).
//!
//! Legacy plaintext v1 JSON maps (`label -> base64(bytes)`) are transparently
//! read and migrated to encrypted v2 envelopes on startup via
//! [`migrate_to_encrypted_if_needed`] and on any write.
//!
//! # Key management
//!
//! 1. If systemd passed an encrypted credential (`$CREDENTIALS_DIRECTORY/supermgrd-vault-key`),
//!    that 32-byte key is used directly from tmpfs.
//! 2. Otherwise, when running as root on a systemd host with `systemd-creds`,
//!    a random 256-bit key is sealed to `<dir>/.vault.key.cred` (`0400`) bound
//!    to the host/TPM2 credential secret so an offline copy of `/etc/supermgrd/`
//!    cannot decrypt the vault.
//! 3. If `systemd-creds` is unavailable (containers, non-root dev, unit tests),
//!    a random 256-bit key is persisted atomically at `<dir>/.vault.key` (`0400`).

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rand::RngExt as _;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const ENVELOPE_VERSION: u32 = 2;
const ENVELOPE_CIPHER: &str = "aes-256-gcm";
const ENVELOPE_AAD: &[u8] = b"supermanager-secrets-v2";
#[cfg(not(test))]
const SYSTEMD_CRED_NAME: &str = "supermgrd-vault-key";

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedSecretsEnvelope {
    version: u32,
    cipher: String,
    nonce: String,
    ciphertext: String,
}

/// In-process serialisation lock protecting read-modify-write updates on the
/// secrets JSON file.
static SECRETS_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();

fn secrets_lock() -> &'static tokio::sync::Mutex<()> {
    SECRETS_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

// ---------------------------------------------------------------------------
// Path resolution
// ---------------------------------------------------------------------------

/// Return the canonical path to the secrets JSON file.
fn secrets_path() -> Result<PathBuf> {
    // Test-only override. Look at the branch below: when uid is 0 — sudo test,
    // a root container, any privileged CI runner — setting `XDG_DATA_HOME` to
    // somewhere safe does not help, because that branch is not taken. The
    // result was a test run that read, rewrote, and deleted entries in a
    // production credential file. Compiled out entirely for the daemon
    // itself: `cfg(test)` covers only this crate's own unit tests.
    #[cfg(test)]
    if let Ok(path) = std::env::var("SUPERMGRD_TEST_SECRETS_PATH") {
        return Ok(PathBuf::from(path));
    }

    let dir = supermgr_core::paths::try_default_data_dir().map_err(anyhow::Error::msg)?;
    Ok(dir.join("secrets.json"))
}

// ---------------------------------------------------------------------------
// Vault key management & envelope encryption
// ---------------------------------------------------------------------------

fn parse_key_material(raw: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if raw.len() == 32 {
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(raw);
        return Ok(key);
    }
    let trimmed = std::str::from_utf8(raw)
        .context("vault key is neither 32 raw bytes nor UTF-8 hex")?
        .trim();
    if trimmed.len() == 64 {
        let mut key = Zeroizing::new([0u8; 32]);
        for (i, chunk) in trimmed.as_bytes().chunks_exact(2).enumerate() {
            let pair = std::str::from_utf8(chunk).context("invalid UTF-8 in vault key")?;
            key[i] = u8::from_str_radix(pair, 16).context("invalid hex digit in vault key")?;
        }
        return Ok(key);
    }
    bail!(
        "unexpected vault key length {} (expected 32 raw bytes or 64 hex chars)",
        raw.len()
    );
}

fn encode_hex_key(key: &[u8; 32]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(64));
    for byte in key {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(not(test))]
fn try_systemd_creds_decrypt(cred_path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    let output = std::process::Command::new("/usr/bin/systemd-creds")
        .args([
            "decrypt",
            &format!("--name={SYSTEMD_CRED_NAME}"),
            "--",
        ])
        .arg(cred_path)
        .arg("-")
        .output()
        .with_context(|| format!("run systemd-creds decrypt on {}", cred_path.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("systemd-creds decrypt failed: {}", stderr.trim());
    }
    parse_key_material(&output.stdout)
}

#[cfg(not(test))]
fn try_systemd_creds_encrypt(cred_path: &Path, key: &[u8; 32]) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Stdio;

    let tmp_path = cred_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!(".vault.key.{}.cred.tmp", uuid::Uuid::new_v4().simple()));

    let mut child = std::process::Command::new("/usr/bin/systemd-creds")
        .args([
            "encrypt",
            "--with-key=auto",
            &format!("--name={SYSTEMD_CRED_NAME}"),
            "-",
        ])
        .arg(&tmp_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn systemd-creds encrypt")?;

    if let Some(mut stdin) = child.stdin.take() {
        let hex = encode_hex_key(key);
        stdin.write_all(hex.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let _ = std::fs::remove_file(&tmp_path);
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("systemd-creds encrypt failed: {}", stderr.trim());
    }
    std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o400))?;
    std::fs::rename(&tmp_path, cred_path)?;
    Ok(())
}

/// Load or create the 256-bit AES-GCM vault wrapping key associated with `dir`.
fn load_or_create_vault_key(dir: &Path) -> Result<Zeroizing<[u8; 32]>> {
    // 1. Explicit systemd LoadCredentialEncrypted= path.
    #[cfg(not(test))]
    if let Ok(creds_dir) = std::env::var("CREDENTIALS_DIRECTORY") {
        let p = Path::new(&creds_dir).join(SYSTEMD_CRED_NAME);
        if p.is_file() {
            let raw = Zeroizing::new(
                std::fs::read(&p)
                    .with_context(|| format!("read systemd credential {}", p.display()))?,
            );
            return parse_key_material(&raw);
        }
    }

    // 2. Host/TPM2-sealed credential file beside secrets.json (root on systemd).
    #[cfg(not(test))]
    let cred_path = dir.join(".vault.key.cred");
    #[cfg(not(test))]
    if cred_path.is_file() {
        return try_systemd_creds_decrypt(&cred_path);
    }

    // 3. Direct 0400 hex key file (fallback / dev / tests).
    //    When running as root on a systemd host where `systemd-creds` is now
    //    ready, transparently seal the key into `.vault.key.cred`, verify a
    //    decrypt round-trip, and remove the raw `.vault.key`.
    let raw_key_path = dir.join(".vault.key");
    if raw_key_path.is_file() {
        let raw = Zeroizing::new(
            std::fs::read(&raw_key_path)
                .with_context(|| format!("read vault key {}", raw_key_path.display()))?,
        );
        let key = parse_key_material(&raw)?;
        #[cfg(not(test))]
        if nix::unistd::getuid().is_root()
            && Path::new("/usr/bin/systemd-creds").is_file()
            && Path::new("/var/lib/systemd/credential.secret").is_file()
        {
            match try_systemd_creds_encrypt(&cred_path, &key)
                .and_then(|()| try_systemd_creds_decrypt(&cred_path))
            {
                Ok(roundtrip) if *roundtrip == *key => {
                    let _ = std::fs::remove_file(&raw_key_path);
                    tracing::info!(
                        path = %cred_path.display(),
                        "upgraded raw .vault.key to host-sealed systemd-creds credential"
                    );
                }
                Ok(_) => {
                    let _ = std::fs::remove_file(&cred_path);
                    tracing::warn!("systemd-creds round-trip mismatch; keeping .vault.key");
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&cred_path);
                    tracing::warn!(error = %e, "could not upgrade .vault.key to systemd-creds");
                }
            }
        }
        return Ok(key);
    }

    // Generate a fresh 256-bit key.
    std::fs::create_dir_all(dir)
        .with_context(|| format!("create vault key directory {}", dir.display()))?;
    let mut key = Zeroizing::new([0u8; 32]);
    rand::rng().fill(&mut *key);

    // Prefer hardware/host-bound systemd-creds sealing when running as root.
    #[cfg(not(test))]
    if nix::unistd::getuid().is_root() && Path::new("/usr/bin/systemd-creds").is_file() {
        match try_systemd_creds_encrypt(&cred_path, &key) {
            Ok(()) => {
                tracing::info!(
                    path = %cred_path.display(),
                    "created host-sealed supermgrd vault key via systemd-creds"
                );
                return Ok(key);
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "systemd-creds sealing unavailable; falling back to 0400 vault key file"
                );
            }
        }
    }

    // Atomic 0400 key file creation.
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut tmp = PrivateTempFile::new_in(dir)
            .with_context(|| format!("create temp vault key in {}", dir.display()))?;
        let hex = encode_hex_key(&key);
        tmp.write_and_sync(hex.as_bytes())?;
        tmp.persist(&raw_key_path)?;
        std::fs::set_permissions(&raw_key_path, std::fs::Permissions::from_mode(0o400))?;
    }
    Ok(key)
}

fn is_encrypted_envelope(text: &str) -> bool {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(text) else {
        return false;
    };
    val.as_object().is_some_and(|obj| {
        obj.contains_key("version") && obj.contains_key("cipher") && obj.contains_key("ciphertext")
    })
}

fn decrypt_envelope(text: &str, key: &[u8; 32]) -> Result<HashMap<String, String>> {
    let env: EncryptedSecretsEnvelope =
        serde_json::from_str(text).context("parse encrypted secrets envelope")?;
    if env.version != ENVELOPE_VERSION {
        bail!("unsupported encrypted secrets envelope version {}", env.version);
    }
    if env.cipher != ENVELOPE_CIPHER {
        bail!("unsupported secrets cipher '{}'", env.cipher);
    }
    let nonce_bytes = STANDARD
        .decode(&env.nonce)
        .context("decode secrets envelope nonce")?;
    let nonce: [u8; 12] = nonce_bytes
        .try_into()
        .map_err(|_| anyhow!("invalid secrets envelope nonce length (expected 12 bytes)"))?;
    let ciphertext = STANDARD
        .decode(&env.ciphertext)
        .context("decode secrets envelope ciphertext")?;

    let cipher = Aes256Gcm::new(key.into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &ciphertext,
                    aad: ENVELOPE_AAD,
                },
            )
            .map_err(|_| anyhow!("failed to decrypt secrets store (wrong key or tampered file)"))?,
    );
    serde_json::from_slice(&plaintext).context("parse decrypted secrets map")
}

fn encrypt_envelope(map: &HashMap<String, String>, key: &[u8; 32]) -> Result<String> {
    let plaintext = Zeroizing::new(serde_json::to_vec(map).context("serialise secrets map")?);
    let cipher = Aes256Gcm::new(key.into());
    let mut nonce_bytes = [0u8; 12];
    rand::rng().fill(&mut nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: &plaintext,
                aad: ENVELOPE_AAD,
            },
        )
        .map_err(|_| anyhow!("AES-256-GCM encryption failed"))?;
    let env = EncryptedSecretsEnvelope {
        version: ENVELOPE_VERSION,
        cipher: ENVELOPE_CIPHER.to_owned(),
        nonce: STANDARD.encode(nonce_bytes),
        ciphertext: STANDARD.encode(ciphertext),
    };
    serde_json::to_string_pretty(&env).context("serialise encrypted secrets envelope")
}

// ---------------------------------------------------------------------------
// Internal read / write helpers
// ---------------------------------------------------------------------------

/// Read the label->base64 map from disk, transparently decrypting v2
/// `AES-256-GCM` envelopes and accepting legacy plaintext v1 JSON.
async fn read_map() -> Result<HashMap<String, String>> {
    let path = secrets_path()?;
    if !tokio::fs::try_exists(&path).await.unwrap_or(false) {
        return Ok(HashMap::new());
    }
    let dir = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    tokio::task::spawn_blocking(move || -> Result<HashMap<String, String>> {
        let text = Zeroizing::new(
            std::fs::read_to_string(&path)
                .with_context(|| format!("read secrets file {}", path.display()))?,
        );
        if is_encrypted_envelope(&text) {
            let key = load_or_create_vault_key(&dir)?;
            decrypt_envelope(&text, &key)
        } else {
            serde_json::from_str(&text)
                .with_context(|| format!("parse legacy secrets file {}", path.display()))
        }
    })
    .await
    .context("join secrets read task")?
}

/// RAII temporary file created exclusively (`O_CREAT | O_EXCL`) at mode `0600`
/// with 128 bits of randomness in `dir`, removed on drop unless persisted.
struct PrivateTempFile {
    file: Option<std::fs::File>,
    path: PathBuf,
}

impl PrivateTempFile {
    fn new_in(dir: &std::path::Path) -> std::io::Result<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::OpenOptionsExt as _;

        let name = format!(".secrets.{}.tmp", uuid::Uuid::new_v4().simple());
        let path = dir.join(name);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let file = opts.open(&path)?;
        Ok(Self {
            file: Some(file),
            path,
        })
    }

    fn write_and_sync(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        use std::io::Write as _;
        let Some(ref mut file) = self.file else {
            return Err(std::io::Error::other("temporary file already closed"));
        };
        file.write_all(bytes)?;
        file.sync_all()
    }

    fn persist(mut self, target: &std::path::Path) -> std::io::Result<()> {
        // Drop the open descriptor before renaming.
        self.file.take();
        std::fs::rename(&self.path, target)?;
        // Prevent Drop from unlinking the newly renamed file if target == self.path.
        self.path.clear();
        Ok(())
    }
}

impl Drop for PrivateTempFile {
    fn drop(&mut self) {
        self.file.take();
        if !self.path.as_os_str().is_empty() {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Write the map to disk atomically, encrypted with `AES-256-GCM`, at mode `0600`.
async fn write_map(map: &HashMap<String, String>) -> Result<()> {
    let path = secrets_path()?;
    let dir = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let map = map.clone();

    tokio::task::spawn_blocking(move || -> Result<()> {
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("create secrets directory {}", dir.display()))?;

        let key = load_or_create_vault_key(&dir)?;
        let text = encrypt_envelope(&map, &key)?;

        let mut tmp = PrivateTempFile::new_in(&dir)
            .with_context(|| format!("create temporary secrets file in {}", dir.display()))?;

        tmp.write_and_sync(text.as_bytes())
            .with_context(|| format!("write/sync temporary secrets file in {}", dir.display()))?;

        tmp.persist(&path)
            .with_context(|| format!("persist secrets file {}", path.display()))?;

        Ok(())
    })
    .await
    .context("join secrets write task")?
}

/// Upgrade a legacy plaintext `secrets.json` file to an `AES-256-GCM` v2
/// encrypted envelope in place. Idempotent and verified on already-encrypted
/// stores so key mismatches fail loudly at startup.
pub async fn migrate_to_encrypted_if_needed() -> Result<()> {
    let _guard = secrets_lock().lock().await;
    let path = secrets_path()?;
    if !tokio::fs::try_exists(&path).await.unwrap_or(false) {
        return Ok(());
    }
    let dir = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));

    tokio::task::spawn_blocking(move || -> Result<()> {
        let text = Zeroizing::new(
            std::fs::read_to_string(&path)
                .with_context(|| format!("read secrets file {}", path.display()))?,
        );
        let key = load_or_create_vault_key(&dir)?;
        if is_encrypted_envelope(&text) {
            let _ = decrypt_envelope(&text, &key)?;
            return Ok(());
        }
        let map: HashMap<String, String> = serde_json::from_str(&text)
            .with_context(|| format!("parse legacy secrets file {}", path.display()))?;
        let encrypted = encrypt_envelope(&map, &key)?;
        let mut tmp = PrivateTempFile::new_in(&dir)?;
        tmp.write_and_sync(encrypted.as_bytes())?;
        tmp.persist(&path)?;
        tracing::info!(
            count = map.len(),
            path = %path.display(),
            "migrated secrets store from legacy plaintext JSON to AES-256-GCM v2"
        );
        Ok(())
    })
    .await
    .context("join secrets migration task")?
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Persist `value` bytes under `label`, replacing any existing entry.
pub async fn store_secret(label: &str, value: &[u8]) -> Result<()> {
    let _guard = secrets_lock().lock().await;
    let mut map = read_map().await?;
    map.insert(label.to_owned(), STANDARD.encode(value));
    write_map(&map).await
}

/// Retrieve the bytes stored under `label`.
///
/// Returns an error if the label is absent — callers should surface this as
/// "credential not found in keyring — please re-import the profile".
pub async fn retrieve_secret(label: &str) -> Result<Vec<u8>> {
    let map = read_map().await?;
    let encoded = map.get(label).with_context(|| {
        format!("secret not found for label '{label}' — please re-import the profile")
    })?;
    STANDARD
        .decode(encoded)
        .with_context(|| format!("base64 decode failed for label '{label}'"))
}

/// Return the entire label→base64 map (for backup/export).
pub async fn read_all_secrets() -> Result<HashMap<String, String>> {
    read_map().await
}

/// Atomically add a batch of pre-encoded secrets during backup restore.
///
/// Every value is validated before the store is touched, and existing labels
/// are rejected rather than overwritten. A failed import therefore cannot
/// replace a credential that belongs to an existing profile, host, or key.
pub async fn import_secrets_raw(entries: &HashMap<String, String>) -> Result<()> {
    for (label, encoded) in entries {
        STANDARD
            .decode(encoded)
            .with_context(|| format!("invalid base64 for imported secret '{label}'"))?;
    }

    if entries.is_empty() {
        return Ok(());
    }

    let _guard = secrets_lock().lock().await;
    let mut map = read_map().await?;
    if let Some(label) = entries.keys().find(|label| map.contains_key(*label)) {
        anyhow::bail!("refusing to overwrite existing secret '{label}'");
    }
    map.extend(entries.clone());
    write_map(&map).await
}

/// Remove the entry for `label`.  No-op if the label does not exist.
pub async fn delete_secret(label: &str) -> Result<()> {
    let _guard = secrets_lock().lock().await;
    let mut map = read_map().await?;
    if map.remove(label).is_some() {
        write_map(&map).await?;
    }
    Ok(())
}

/// Point the secrets store at a private file for the duration of a test.
///
/// The returned guard both serialises access and restores the previous value
/// on drop, including on panic. `secrets_path()` reads the environment on
/// every call and cargo runs tests as threads of one process, so without the
/// lock two tests would each be reading the other's file.
///
/// Poisoning is ignored deliberately: a panic in one test leaves the variable
/// pointing at a temp file, and turning that into a cascade of failures in
/// every other test hides the one that actually broke.
#[cfg(test)]
pub(crate) fn test_store(path: &std::path::Path) -> TestStoreGuard {
    let lock = env_lock();
    let previous = std::env::var("SUPERMGRD_TEST_SECRETS_PATH").ok();
    std::env::set_var("SUPERMGRD_TEST_SECRETS_PATH", path);
    TestStoreGuard {
        _lock: lock,
        previous,
    }
}

/// The process-wide lock any test must hold while it mutates the environment.
///
/// Cargo runs tests as threads of one process, so a test that sets a variable
/// another test reads is a race whatever the variables are — hence one lock
/// rather than one per variable. Held by [`test_store`], and by any test that
/// repoints `XDG_RUNTIME_DIR` or similar.
///
/// Poisoning is ignored deliberately: a panic in one test leaves a variable
/// pointing somewhere harmless, and turning that into a cascade of failures in
/// every other test hides the one that actually broke.
#[cfg(test)]
pub(crate) fn env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Guard returned by [`test_store`]. See its docs.
#[cfg(test)]
pub(crate) struct TestStoreGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
    previous: Option<String>,
}

#[cfg(test)]
impl Drop for TestStoreGuard {
    fn drop(&mut self) {
        match &self.previous {
            Some(v) => std::env::set_var("SUPERMGRD_TEST_SECRETS_PATH", v),
            None => std::env::remove_var("SUPERMGRD_TEST_SECRETS_PATH"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Combined test for store, retrieve, overwrite, and delete.
    ///
    /// Runs as a single test to avoid parallel env-var mutation (the
    /// `secrets_path()` function reads the environment on every call).
    #[tokio::test]
    async fn store_retrieve_overwrite_delete() {
        // Use a tmp file so we don't touch real secrets.
        let tmp = tempfile::tempdir().expect("create temp dir");
        let _store = test_store(&tmp.path().join("secrets.json"));

        // --- Round-trip: store then retrieve ---
        let label = "supermgr/test/roundtrip_key";
        let value = b"super-secret-bytes-1234";

        store_secret(label, value).await.expect("store_secret");

        let retrieved = retrieve_secret(label).await.expect("retrieve_secret");
        assert_eq!(retrieved, value);

        // --- Overwrite: storing again replaces the value ---
        store_secret(label, b"new-value").await.expect("overwrite");
        let retrieved = retrieve_secret(label)
            .await
            .expect("retrieve after overwrite");
        assert_eq!(retrieved, b"new-value");

        // --- Delete: label is removed ---
        delete_secret(label).await.expect("delete_secret");
        let err = retrieve_secret(label).await;
        assert!(err.is_err(), "expected error after deletion");

        // --- Delete non-existent: no-op, no error ---
        delete_secret("supermgr/test/does-not-exist")
            .await
            .expect("delete non-existent should be no-op");
    }

    /// The override exists so the suite cannot reach the production store.
    /// If it stops being honoured, every secrets test silently starts
    /// operating on `/etc/supermgrd/secrets.json` again.
    #[tokio::test]
    async fn tests_never_touch_the_real_store() {
        let tmp = tempfile::tempdir().expect("create temp dir");
        let path = tmp.path().join("secrets.json");
        let _store = test_store(&path);

        assert_eq!(secrets_path().unwrap(), path);
        store_secret("supermgr/test/isolation", b"x").await.unwrap();
        assert!(path.exists(), "secret went somewhere else entirely");
    }

    #[tokio::test]
    async fn backup_import_is_atomic_and_never_overwrites() {
        let tmp = tempfile::tempdir().expect("create temp dir");
        let _store = test_store(&tmp.path().join("secrets.json"));

        store_secret("existing", b"keep-me").await.unwrap();
        let entries = HashMap::from([
            ("existing".to_owned(), STANDARD.encode(b"replacement")),
            ("new".to_owned(), STANDARD.encode(b"new-value")),
        ]);

        assert!(import_secrets_raw(&entries).await.is_err());
        assert_eq!(retrieve_secret("existing").await.unwrap(), b"keep-me");
        assert!(retrieve_secret("new").await.is_err());

        let invalid = HashMap::from([("bad".to_owned(), "not base64!".to_owned())]);
        assert!(import_secrets_raw(&invalid).await.is_err());
        assert!(retrieve_secret("bad").await.is_err());
    }

    #[tokio::test]
    async fn concurrent_writes_preserve_all_entries_and_keep_0600_mode() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().expect("create temp dir");
        let path = tmp.path().join("secrets.json");
        let _store = test_store(&path);

        let futs = (0..16u32).map(|i| async move {
            let label = format!("supermgr/test/concurrent/{i}");
            let val = format!("secret-value-{i}");
            store_secret(&label, val.as_bytes()).await.unwrap();
        });
        futures_util::future::join_all(futs).await;

        let all = read_all_secrets().await.unwrap();
        assert_eq!(all.len(), 16);
        for i in 0..16u32 {
            let label = format!("supermgr/test/concurrent/{i}");
            let expected = format!("secret-value-{i}");
            assert_eq!(retrieve_secret(&label).await.unwrap(), expected.as_bytes());
        }

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "secrets.json must stay 0600, got {mode:o}");
        assert!(
            !tmp.path().join("secrets.tmp").exists(),
            "predictable secrets.tmp sibling must not be created"
        );
    }

    #[tokio::test]
    async fn secrets_are_encrypted_at_rest_and_legacy_plaintext_migrates() {
        let tmp = tempfile::tempdir().expect("create temp dir");
        let path = tmp.path().join("secrets.json");
        let _store = test_store(&path);

        // Seed a legacy plaintext v1 JSON file on disk.
        let legacy = serde_json::json!({
            "supermgr/ssh/test/privkey": STANDARD.encode(b"PRIVATE-KEY-SENTINEL-9999"),
        });
        std::fs::write(&path, serde_json::to_string_pretty(&legacy).unwrap()).unwrap();

        // Reading legacy plaintext still works before migration.
        assert_eq!(
            retrieve_secret("supermgr/ssh/test/privkey").await.unwrap(),
            b"PRIVATE-KEY-SENTINEL-9999"
        );

        // Migrate in place to AES-256-GCM v2.
        migrate_to_encrypted_if_needed().await.unwrap();

        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(is_encrypted_envelope(&on_disk), "expected encrypted v2 envelope");
        assert!(
            !on_disk.contains("PRIVATE-KEY-SENTINEL-9999")
                && !on_disk.contains(&STANDARD.encode(b"PRIVATE-KEY-SENTINEL-9999")),
            "plaintext or base64 secret must never appear on disk after migration"
        );

        // Decryption round-trips cleanly.
        assert_eq!(
            retrieve_secret("supermgr/ssh/test/privkey").await.unwrap(),
            b"PRIVATE-KEY-SENTINEL-9999"
        );

        // Tampering with ciphertext fails loudly.
        let mut env: serde_json::Value = serde_json::from_str(&on_disk).unwrap();
        env["ciphertext"] = serde_json::Value::String(STANDARD.encode(b"tampered-bytes-1234567890"));
        std::fs::write(&path, serde_json::to_string_pretty(&env).unwrap()).unwrap();
        assert!(retrieve_secret("supermgr/ssh/test/privkey").await.is_err());
    }
}
