//! `ir-secrets` provides zero-disk-leak credential storage (`IR-201`) backed by
//! platform-native OS keyrings (`macOS Keychain`, `Windows Credential Manager`,
//! `Linux Secret Service` / `keyutils`) plus `IR_SECRET_*` CI environment support,
//! and the Tier-2 loopback HTTP/SOCKS5 secret-swapping egress proxy (`IR-403`).

use anyhow::Context;
use async_trait::async_trait;
use ir_core::{IrError, IrResult, SecretProvider, write_file_atomic};
use keyring_core::CredentialStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

pub mod proxy;

pub use proxy::{
    EgressProxyConfig, EgressProxyHandle, EgressProxyServer, PlaceholderStreamFilter,
    ProxySecretBinding, SecretLeakBlocked, domain_matches_pattern, is_forbidden_upstream_ip,
};

/// Computes a deterministic, project-scoped identifier (`32` lowercase hex chars) from the
/// canonical project root path so secrets stored in the OS vault are isolated per repository.
pub fn project_scope_id(project_root: &Path) -> IrResult<String> {
    let canonical =
        std::fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
    let normalized = canonical.to_string_lossy().replace('\\', "/");
    let digest = Sha256::digest(normalized.as_bytes());
    let mut out = String::with_capacity(32);
    for b in &digest[..16] {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

/// Converts a logical secret key (e.g. `github/github_token`) into its CI environment variable
/// name (`IR_SECRET_GITHUB_GITHUB_TOKEN`).
pub fn normalize_env_var_name(key: &str) -> String {
    let mut out = String::from("IR_SECRET_");
    append_normalized_key(&mut out, key);
    out
}

/// Converts a project scope ID and logical secret key into a project-scoped CI environment
/// variable name (`IR_SECRET_<SCOPE>_<NORMALIZED_KEY>`).
pub fn normalize_scoped_env_var_name(project_scope: &str, key: &str) -> String {
    let mut out = String::from("IR_SECRET_");
    append_normalized_key(&mut out, project_scope);
    out.push('_');
    append_normalized_key(&mut out, key);
    out
}

fn append_normalized_key(out: &mut String, key: &str) {
    for ch in key.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push('_');
        }
    }
}

/// Read-only secret provider backed by `IR_SECRET_<NORMALIZED_KEY>` (and optional project-scoped
/// `IR_SECRET_<SCOPE>_<NORMALIZED_KEY>`) environment variables for CI.
#[derive(Default, Clone)]
pub struct CiEnvSecretProvider {
    project_scope: Option<String>,
    env_overrides: Option<Arc<BTreeMap<String, String>>>,
}

impl std::fmt::Debug for CiEnvSecretProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("CiEnvSecretProvider");
        s.field("project_scope", &self.project_scope);
        if self.env_overrides.is_some() {
            s.field("env_overrides", &"[REDACTED]");
        }
        s.finish()
    }
}

impl CiEnvSecretProvider {
    pub fn for_project(project_scope: impl Into<String>) -> Self {
        Self {
            project_scope: Some(project_scope.into()),
            env_overrides: None,
        }
    }

    /// Constructs a `CiEnvSecretProvider` backed by an explicit in-memory environment map
    /// (avoiding process-wide `std::env::set_var` races in tests).
    pub fn with_env_map(project_scope: Option<String>, env_map: BTreeMap<String, String>) -> Self {
        Self {
            project_scope,
            env_overrides: Some(Arc::new(env_map)),
        }
    }

    fn read_var(&self, name: &str) -> Option<Zeroizing<String>> {
        if let Some(map) = &self.env_overrides {
            return map
                .get(name)
                .filter(|v| !v.is_empty())
                .cloned()
                .map(Zeroizing::new);
        }
        std::env::var(name)
            .ok()
            .filter(|v| !v.is_empty())
            .map(Zeroizing::new)
    }
}

#[async_trait]
impl SecretProvider for CiEnvSecretProvider {
    fn provider_name(&self) -> &'static str {
        "ci-env"
    }

    async fn get_secret(&self, key: &str) -> anyhow::Result<Zeroizing<String>> {
        if let Some(scope) = &self.project_scope {
            let scoped_env = normalize_scoped_env_var_name(scope, key);
            if let Some(val) = self.read_var(&scoped_env) {
                return Ok(val);
            }
        }
        let env_name = normalize_env_var_name(key);
        if let Some(val) = self.read_var(&env_name) {
            return Ok(val);
        }
        Err(IrError::SecretNotFound {
            key: key.to_string(),
            provider: self.provider_name().to_string(),
        }
        .into())
    }

    async fn set_secret(&self, _key: &str, _value: &str) -> anyhow::Result<()> {
        anyhow::bail!("CiEnvSecretProvider is read-only; set secrets via CI environment variables")
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct KeyIndex {
    keys: BTreeSet<String>,
}

/// OS-native keyring credential store scoped per project (`service = "infra-red:<project_scope>"`).
///
/// Stores secret values exclusively in the platform vault (macOS Keychain, Windows Credential
/// Manager, or Linux Secret Service / kernel keyutils) and never writes secret values to disk.
/// An optional key-name-only index (`.infrared/state/secret-keys.json`, containing zero secret
/// values) tracks registered key names for backends without search enumeration (e.g. `keyutils`).
#[derive(Clone)]
pub struct OsKeyringSecretStore {
    store: Arc<CredentialStore>,
    service_name: String,
    key_index_path: PathBuf,
}

impl std::fmt::Debug for OsKeyringSecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsKeyringSecretStore")
            .field("vendor", &self.store.vendor())
            .field("service_name", &self.service_name)
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

impl OsKeyringSecretStore {
    /// Opens the platform-native OS keyring store scoped to `project_root`.
    pub fn for_project(project_root: &Path) -> anyhow::Result<Self> {
        let scope = project_scope_id(project_root)?;
        let store = platform_default_store()?;
        let index_path = project_root
            .join(".infrared")
            .join("state")
            .join("secret-keys.json");
        Ok(Self {
            store,
            service_name: format!("infra-red:{scope}"),
            key_index_path: index_path,
        })
    }

    /// Creates an `OsKeyringSecretStore` backed by an explicit `keyring_core::CredentialStore`
    /// (for example `keyring_core::mock::Store` in unit tests).
    pub fn with_store(
        store: Arc<CredentialStore>,
        project_scope: impl AsRef<str>,
        key_index_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            store,
            service_name: format!("infra-red:{}", project_scope.as_ref()),
            key_index_path: key_index_path.into(),
        }
    }

    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    fn load_key_index(&self) -> anyhow::Result<KeyIndex> {
        if !self.key_index_path.exists() {
            return Ok(KeyIndex::default());
        }
        let raw = std::fs::read_to_string(&self.key_index_path).with_context(|| {
            format!(
                "failed to read secret key index {}",
                self.key_index_path.display()
            )
        })?;
        if raw.trim().is_empty() {
            return Ok(KeyIndex::default());
        }
        serde_json::from_str(&raw).with_context(|| {
            format!(
                "corrupt secret key index at {}",
                self.key_index_path.display()
            )
        })
    }

    fn save_key_index(&self, index: &KeyIndex) -> anyhow::Result<()> {
        let json = serde_json::to_string_pretty(index)?;
        write_file_atomic(&self.key_index_path, json)?;
        Ok(())
    }

    fn record_key_name(&self, key: &str) -> anyhow::Result<()> {
        let mut index = self.load_key_index()?;
        if index.keys.insert(key.to_string()) {
            self.save_key_index(&index)?;
        }
        Ok(())
    }

    fn remove_key_name(&self, key: &str) -> anyhow::Result<()> {
        if !self.key_index_path.exists() {
            return Ok(());
        }
        let mut index = self.load_key_index()?;
        if index.keys.remove(key) {
            self.save_key_index(&index)?;
        }
        Ok(())
    }

    /// Lists logical secret key names scoped to this project (never prints or reads values).
    pub fn list_keys(&self) -> anyhow::Result<Vec<String>> {
        let mut keys = self.load_key_index()?.keys;

        #[cfg(not(target_os = "windows"))]
        let query = HashMap::from([("service", self.service_name.as_str())]);
        #[cfg(target_os = "windows")]
        let pattern = format!(r"\.{}$", self.service_name);
        #[cfg(target_os = "windows")]
        let query = HashMap::from([("pattern", pattern.as_str())]);

        if let Ok(entries) = self.store.search(&query) {
            for entry in entries {
                if let Some((svc, user)) = entry.get_specifiers()
                    && svc == self.service_name
                    && entry.get_credential().is_ok()
                {
                    keys.insert(user);
                }
            }
        }

        Ok(keys.into_iter().collect())
    }

    /// Deletes a stored logical secret key from the project-scoped OS vault.
    pub fn delete_secret(&self, key: &str) -> anyhow::Result<bool> {
        let entry = self
            .store
            .build(&self.service_name, key, None)
            .with_context(|| format!("failed to build keyring entry for `{key}`"))?;
        let existed = match entry.delete_credential() {
            Ok(()) => true,
            Err(keyring_core::Error::NoEntry) => false,
            Err(err) => {
                return Err(anyhow::anyhow!(
                    "failed to delete secret `{key}` from OS keyring: {err}"
                ));
            }
        };
        self.remove_key_name(key)?;
        Ok(existed)
    }
}

#[async_trait]
impl SecretProvider for OsKeyringSecretStore {
    fn provider_name(&self) -> &'static str {
        "os-keyring"
    }

    async fn get_secret(&self, key: &str) -> anyhow::Result<Zeroizing<String>> {
        let entry = self
            .store
            .build(&self.service_name, key, None)
            .with_context(|| format!("failed to build keyring entry for `{key}`"))?;
        match entry.get_password() {
            Ok(secret) => Ok(Zeroizing::new(secret)),
            Err(keyring_core::Error::NoEntry) => Err(IrError::SecretNotFound {
                key: key.to_string(),
                provider: self.provider_name().to_string(),
            }
            .into()),
            Err(err) => Err(anyhow::anyhow!(
                "failed to read secret `{key}` from OS keyring: {err}"
            )),
        }
    }

    async fn set_secret(&self, key: &str, value: &str) -> anyhow::Result<()> {
        let trimmed_key = key.trim();
        if trimmed_key.is_empty() || trimmed_key.chars().any(char::is_whitespace) {
            anyhow::bail!("secret key must be non-empty and must not contain whitespace");
        }
        let entry = self
            .store
            .build(&self.service_name, trimmed_key, None)
            .with_context(|| format!("failed to build keyring entry for `{trimmed_key}`"))?;
        entry
            .set_password(value)
            .with_context(|| format!("failed to store secret `{trimmed_key}` in OS keyring"))?;
        self.record_key_name(trimmed_key)?;
        Ok(())
    }
}

fn platform_default_store() -> anyhow::Result<Arc<CredentialStore>> {
    #[cfg(target_os = "macos")]
    {
        let store = apple_native_keyring_store::keychain::Store::new()
            .context("failed to initialize macOS Keychain store")?;
        Ok(store)
    }
    #[cfg(target_os = "windows")]
    {
        let store = windows_native_keyring_store::Store::new()
            .context("failed to initialize Windows Credential Manager store")?;
        Ok(store)
    }
    #[cfg(all(
        unix,
        not(any(target_os = "macos", target_os = "ios", target_os = "android"))
    ))]
    {
        match zbus_secret_service_keyring_store::Store::new() {
            Ok(store) => Ok(store),
            Err(dbus_err) => {
                #[cfg(target_os = "linux")]
                {
                    use keyring_core::api::CredentialStoreApi;
                    if let Ok(keyutils_store) = linux_keyutils_keyring_store::Store::new() {
                        // Probe kernel keyutils availability (containers/sandboxes may block add_key with ENOSYS).
                        if let Ok(probe) =
                            keyutils_store.build("infra-red:probe", "__probe__", None)
                        {
                            match probe.get_password() {
                                Ok(_) | Err(keyring_core::Error::NoEntry) => {
                                    return Ok(keyutils_store);
                                }
                                Err(_) => {}
                            }
                        }
                    }
                }
                anyhow::bail!(
                    "OS keyring unavailable (Secret Service over D-Bus failed: {dbus_err}; kernel keyutils unavailable). Unlock a Secret Service daemon or supply secrets via `IR_SECRET_*` environment variables in CI"
                );
            }
        }
    }
    #[cfg(not(all(any(unix, windows), not(any(target_os = "ios", target_os = "android")))))]
    {
        anyhow::bail!(
            "OS keyring is not supported on this platform; supply secrets via `IR_SECRET_*` environment variables"
        );
    }
}

/// Default project-scoped secret provider chaining `CiEnvSecretProvider` (`IR_SECRET_*` env vars)
/// ahead of `OsKeyringSecretStore` (native OS vault) for reads, and persisting writes/deletes
/// exclusively to the OS vault.
#[derive(Debug, Clone)]
pub struct DefaultSecretProvider {
    ci_env: CiEnvSecretProvider,
    keyring: Option<OsKeyringSecretStore>,
    keyring_error: Option<String>,
}

impl DefaultSecretProvider {
    /// Constructs a project-scoped secret provider for `project_root`.
    ///
    /// If the OS keyring cannot be initialized (e.g. headless CI without D-Bus or keyutils),
    /// reads via `IR_SECRET_*` still succeed while keyring writes/lists surface an actionable error.
    pub fn for_project(project_root: &Path) -> IrResult<Self> {
        let scope = project_scope_id(project_root)?;
        let ci_env = CiEnvSecretProvider::for_project(scope);
        match OsKeyringSecretStore::for_project(project_root) {
            Ok(keyring) => Ok(Self {
                ci_env,
                keyring: Some(keyring),
                keyring_error: None,
            }),
            Err(err) => Ok(Self {
                ci_env,
                keyring: None,
                keyring_error: Some(err.to_string()),
            }),
        }
    }

    pub fn with_keyring(ci_env: CiEnvSecretProvider, keyring: OsKeyringSecretStore) -> Self {
        Self {
            ci_env,
            keyring: Some(keyring),
            keyring_error: None,
        }
    }

    fn require_keyring(&self) -> anyhow::Result<&OsKeyringSecretStore> {
        match &self.keyring {
            Some(kr) => Ok(kr),
            None => anyhow::bail!(
                "{}",
                self.keyring_error
                    .as_deref()
                    .unwrap_or("OS keyring backend is unavailable")
            ),
        }
    }

    pub fn list_keys(&self) -> anyhow::Result<Vec<String>> {
        self.require_keyring()?.list_keys()
    }

    pub fn delete_secret(&self, key: &str) -> anyhow::Result<bool> {
        self.require_keyring()?.delete_secret(key)
    }
}

#[async_trait]
impl SecretProvider for DefaultSecretProvider {
    fn provider_name(&self) -> &'static str {
        "ci-env+os-keyring"
    }

    async fn get_secret(&self, key: &str) -> anyhow::Result<Zeroizing<String>> {
        if let Ok(secret) = self.ci_env.get_secret(key).await {
            return Ok(secret);
        }
        self.require_keyring()?.get_secret(key).await
    }

    async fn set_secret(&self, key: &str, value: &str) -> anyhow::Result<()> {
        self.require_keyring()?.set_secret(key, value).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn normalizes_secret_keys_for_ci_env() {
        assert_eq!(
            normalize_env_var_name("github/github_token"),
            "IR_SECRET_GITHUB_GITHUB_TOKEN"
        );
        assert_eq!(
            normalize_env_var_name("my-server/api-key"),
            "IR_SECRET_MY_SERVER_API_KEY"
        );
        assert_eq!(
            normalize_scoped_env_var_name("abcd1234", "github/token"),
            "IR_SECRET_ABCD1234_GITHUB_TOKEN"
        );
    }

    #[tokio::test]
    async fn os_keyring_store_isolates_projects_lists_deletes_and_redacts_debug() {
        let dir_a = tempdir().unwrap();
        let dir_b = tempdir().unwrap();
        let mock_store: Arc<CredentialStore> = keyring_core::mock::Store::new().unwrap();

        let scope_a = project_scope_id(dir_a.path()).unwrap();
        let scope_b = project_scope_id(dir_b.path()).unwrap();
        assert_ne!(scope_a, scope_b);

        let store_a = OsKeyringSecretStore::with_store(
            mock_store.clone(),
            &scope_a,
            dir_a.path().join(".infrared/state/secret-keys.json"),
        );
        let store_b = OsKeyringSecretStore::with_store(
            mock_store,
            &scope_b,
            dir_b.path().join(".infrared/state/secret-keys.json"),
        );

        store_a
            .set_secret("github/github_token", "ghp_supersecret123456")
            .await
            .unwrap();

        let debug_str = format!("{store_a:?}");
        assert!(debug_str.contains("[REDACTED]"));
        assert!(!debug_str.contains("ghp_supersecret123456"));

        // Key index file on disk must never contain the secret value.
        let index_on_disk =
            std::fs::read_to_string(dir_a.path().join(".infrared/state/secret-keys.json")).unwrap();
        assert!(index_on_disk.contains("github/github_token"));
        assert!(!index_on_disk.contains("ghp_supersecret123456"));

        let fetched = store_a.get_secret("github/github_token").await.unwrap();
        assert_eq!(fetched.as_str(), "ghp_supersecret123456");
        assert_eq!(store_a.list_keys().unwrap(), vec!["github/github_token"]);

        // Project B cannot read or list Project A's secret.
        assert!(store_b.get_secret("github/github_token").await.is_err());
        assert!(store_b.list_keys().unwrap().is_empty());

        assert!(store_a.delete_secret("github/github_token").unwrap());
        assert!(!store_a.delete_secret("github/github_token").unwrap());
        assert!(store_a.get_secret("github/github_token").await.is_err());
    }

    #[tokio::test]
    async fn ci_env_provider_prefers_project_scoped_var_over_global_var() {
        let key = "ci_env_test/scoped_override_token";
        let scope = "deadbeefcafebabe";
        let global_var = normalize_env_var_name(key);
        let scoped_var = normalize_scoped_env_var_name(scope, key);

        let env_map = BTreeMap::from([
            (global_var, "global_val".to_string()),
            (scoped_var, "scoped_val".to_string()),
        ]);

        let scoped_provider =
            CiEnvSecretProvider::with_env_map(Some(scope.to_string()), env_map.clone());
        let debug_str = format!("{scoped_provider:?}");
        assert!(debug_str.contains("[REDACTED]"));
        assert!(!debug_str.contains("scoped_val"));

        let got_scoped = scoped_provider.get_secret(key).await.unwrap();
        assert_eq!(got_scoped.as_str(), "scoped_val");

        let global_provider = CiEnvSecretProvider::with_env_map(None, env_map);
        let got_global = global_provider.get_secret(key).await.unwrap();
        assert_eq!(got_global.as_str(), "global_val");
    }
}
