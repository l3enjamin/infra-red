//! `ir-secrets` provides zero-disk-leak credential storage (`IR-201`) and
//! the Tier-2 loopback HTTP/SOCKS5 secret-swapping egress proxy (`IR-403`).

use anyhow::Context;
use async_trait::async_trait;
use etcetera::BaseStrategy;
use ir_core::{IrError, SecretProvider, write_file_atomic_restricted};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Environment variable overriding the user-scoped secret store path (useful for tests/CI).
pub const SECRETS_FILE_ENV: &str = "IR_SECRETS_FILE";

/// Converts a logical secret key (e.g. `github/github_token`) into its CI environment variable
/// name (`IR_SECRET_GITHUB_GITHUB_TOKEN`).
pub fn normalize_env_var_name(key: &str) -> String {
    let mut out = String::from("IR_SECRET_");
    for ch in key.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push('_');
        }
    }
    out
}

/// Read-only secret provider backed by `IR_SECRET_<NORMALIZED_KEY>` environment variables for CI.
#[derive(Debug, Default, Clone)]
pub struct CiEnvSecretProvider;

#[async_trait]
impl SecretProvider for CiEnvSecretProvider {
    fn provider_name(&self) -> &'static str {
        "ci-env"
    }

    async fn get_secret(&self, key: &str) -> anyhow::Result<Zeroizing<String>> {
        let env_name = normalize_env_var_name(key);
        match std::env::var(&env_name) {
            Ok(val) if !val.is_empty() => Ok(Zeroizing::new(val)),
            _ => Err(IrError::SecretNotFound {
                key: key.to_string(),
                provider: self.provider_name().to_string(),
            }
            .into()),
        }
    }

    async fn set_secret(&self, _key: &str, _value: &str) -> anyhow::Result<()> {
        anyhow::bail!("CiEnvSecretProvider is read-only; set secrets via CI environment variables")
    }
}

/// User-scoped local secret store persisted outside any project repository with owner-only
/// (`0600` on Unix) permissions. Never writes credentials into repository files.
#[derive(Clone)]
pub struct LocalSecretStore {
    path: PathBuf,
}

impl std::fmt::Debug for LocalSecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalSecretStore")
            .field("path", &self.path)
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

impl LocalSecretStore {
    /// Resolves the default user-scoped secret store path (`IR_SECRETS_FILE` if set, otherwise
    /// the platform config directory `infra-red/secrets.json`).
    pub fn default_store() -> anyhow::Result<Self> {
        if let Ok(override_path) = std::env::var(SECRETS_FILE_ENV)
            && !override_path.trim().is_empty()
        {
            return Ok(Self {
                path: PathBuf::from(override_path),
            });
        }
        let strategy = etcetera::choose_base_strategy()
            .context("failed to determine platform config directory for infra-red secrets")?;
        Ok(Self {
            path: strategy.config_dir().join("infra-red").join("secrets.json"),
        })
    }

    /// Creates a store backed by an explicit file path.
    pub fn at_path(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn load_map(&self) -> anyhow::Result<BTreeMap<String, String>> {
        if !self.path.exists() {
            return Ok(BTreeMap::new());
        }
        let raw = std::fs::read_to_string(&self.path)
            .with_context(|| format!("failed to read secret store {}", self.path.display()))?;
        if raw.trim().is_empty() {
            return Ok(BTreeMap::new());
        }
        serde_json::from_str(&raw)
            .with_context(|| format!("corrupt secret store JSON at {}", self.path.display()))
    }

    fn save_map(&self, map: &BTreeMap<String, String>) -> anyhow::Result<()> {
        let serialized = serde_json::to_string_pretty(map)?;
        write_file_atomic_restricted(&self.path, serialized)
            .with_context(|| format!("failed to write secret store {}", self.path.display()))?;
        Ok(())
    }

    /// Lists all stored logical secret keys (never values).
    pub fn list_keys(&self) -> anyhow::Result<Vec<String>> {
        Ok(self.load_map()?.into_keys().collect())
    }

    /// Deletes a stored logical secret key. Returns `true` if the key existed.
    pub fn delete_secret(&self, key: &str) -> anyhow::Result<bool> {
        let mut map = self.load_map()?;
        let removed = map.remove(key).is_some();
        if removed {
            self.save_map(&map)?;
        }
        Ok(removed)
    }
}

#[async_trait]
impl SecretProvider for LocalSecretStore {
    fn provider_name(&self) -> &'static str {
        "local-store"
    }

    async fn get_secret(&self, key: &str) -> anyhow::Result<Zeroizing<String>> {
        let map = self.load_map()?;
        map.get(key).cloned().map(Zeroizing::new).ok_or_else(|| {
            IrError::SecretNotFound {
                key: key.to_string(),
                provider: self.provider_name().to_string(),
            }
            .into()
        })
    }

    async fn set_secret(&self, key: &str, value: &str) -> anyhow::Result<()> {
        let trimmed_key = key.trim();
        if trimmed_key.is_empty() {
            anyhow::bail!("secret key must not be empty");
        }
        let mut map = self.load_map()?;
        map.insert(trimmed_key.to_string(), value.to_string());
        self.save_map(&map)
    }
}

/// Default secret provider chaining `CiEnvSecretProvider` (`IR_SECRET_*` env vars) ahead of
/// `LocalSecretStore` for reads, and persisting writes/deletes to `LocalSecretStore`.
#[derive(Debug, Clone)]
pub struct DefaultSecretProvider {
    ci_env: CiEnvSecretProvider,
    local: LocalSecretStore,
}

impl DefaultSecretProvider {
    pub fn new() -> anyhow::Result<Self> {
        Ok(Self {
            ci_env: CiEnvSecretProvider,
            local: LocalSecretStore::default_store()?,
        })
    }

    pub fn with_local_store(local: LocalSecretStore) -> Self {
        Self {
            ci_env: CiEnvSecretProvider,
            local,
        }
    }

    pub fn list_keys(&self) -> anyhow::Result<Vec<String>> {
        self.local.list_keys()
    }

    pub fn delete_secret(&self, key: &str) -> anyhow::Result<bool> {
        self.local.delete_secret(key)
    }
}

#[async_trait]
impl SecretProvider for DefaultSecretProvider {
    fn provider_name(&self) -> &'static str {
        "ci-env+local-store"
    }

    async fn get_secret(&self, key: &str) -> anyhow::Result<Zeroizing<String>> {
        if let Ok(secret) = self.ci_env.get_secret(key).await {
            return Ok(secret);
        }
        self.local.get_secret(key).await
    }

    async fn set_secret(&self, key: &str, value: &str) -> anyhow::Result<()> {
        self.local.set_secret(key, value).await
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
    }

    #[tokio::test]
    async fn local_secret_store_roundtrip_list_delete_and_redaction() {
        let dir = tempdir().unwrap();
        let store_path = dir.path().join("secrets.json");
        let store = LocalSecretStore::at_path(&store_path);

        store
            .set_secret("github/github_token", "ghp_supersecret123456")
            .await
            .unwrap();

        let debug_str = format!("{store:?}");
        assert!(debug_str.contains("[REDACTED]"));
        assert!(!debug_str.contains("ghp_supersecret123456"));

        let fetched = store.get_secret("github/github_token").await.unwrap();
        assert_eq!(fetched.as_str(), "ghp_supersecret123456");
        assert_eq!(store.list_keys().unwrap(), vec!["github/github_token"]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&store_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        assert!(store.delete_secret("github/github_token").unwrap());
        assert!(!store.delete_secret("github/github_token").unwrap());
        assert!(store.get_secret("github/github_token").await.is_err());
    }
}
