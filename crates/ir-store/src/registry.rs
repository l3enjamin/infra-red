//! Official MCP Registry HTTP client (`server.json`) implementing `ArtifactSource` (`IR-108`).

use crate::cas::CasStore;
use anyhow::Context;
use async_trait::async_trait;
use ir_core::{ArtifactKind, ArtifactSource, ResolvedArtifact};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;

/// Default Official MCP Registry base URL.
pub const OFFICIAL_MCP_REGISTRY_URL: &str = "https://registry.modelcontextprotocol.io";

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_SERVER_JSON_BYTES: usize = 2 * 1024 * 1024;

/// Parsed `registry:<server-name>[@<version>]` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrySpec {
    pub name: String,
    pub version: Option<String>,
}

/// Subset of the Official MCP Registry `server.json` envelope / server payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryServerRecord {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub packages: Vec<serde_json::Value>,
    #[serde(default)]
    pub remotes: Vec<serde_json::Value>,
}

pub fn parse_registry_spec(spec: &str) -> anyhow::Result<RegistrySpec> {
    let raw = spec.strip_prefix("registry:").unwrap_or(spec).trim();
    if raw.is_empty() {
        anyhow::bail!("registry spec `{spec}` must not be empty");
    }
    if let Some((name, ver)) = raw.rsplit_once('@')
        && !name.is_empty()
        && !ver.is_empty()
    {
        return Ok(RegistrySpec {
            name: name.to_string(),
            version: Some(ver.to_string()),
        });
    }
    Ok(RegistrySpec {
        name: raw.to_string(),
        version: None,
    })
}

/// Official MCP Registry [`ArtifactSource`] client (`registry:` scheme).
#[derive(Debug, Clone)]
pub struct McpRegistrySource {
    base_url: String,
    client: reqwest::Client,
}

impl Default for McpRegistrySource {
    fn default() -> Self {
        Self::new(OFFICIAL_MCP_REGISTRY_URL)
    }
}

impl McpRegistrySource {
    pub fn new(base_url: impl Into<String>) -> Self {
        let client = reqwest::Client::builder()
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .timeout(DEFAULT_TIMEOUT)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            client,
        }
    }

    fn endpoint_url(&self, parsed: &RegistrySpec) -> String {
        let encoded_name =
            url::form_urlencoded::byte_serialize(parsed.name.as_bytes()).collect::<String>();
        let ver = parsed.version.as_deref().unwrap_or("latest");
        let encoded_ver = url::form_urlencoded::byte_serialize(ver.as_bytes()).collect::<String>();
        format!(
            "{}/v0.1/servers/{encoded_name}/versions/{encoded_ver}",
            self.base_url
        )
    }
}

#[async_trait]
impl ArtifactSource for McpRegistrySource {
    fn scheme(&self) -> &'static str {
        "registry"
    }

    async fn resolve_metadata(&self, spec: &str) -> anyhow::Result<serde_json::Value> {
        let parsed = parse_registry_spec(spec)?;
        let url = self.endpoint_url(&parsed);
        let mut resp = self
            .client
            .get(&url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .with_context(|| format!("failed to query MCP Registry at {url}"))?;
        if !resp.status().is_success() {
            anyhow::bail!(
                "MCP Registry returned HTTP {} for `{}`",
                resp.status(),
                parsed.name
            );
        }
        if let Some(len) = resp.content_length()
            && len > MAX_SERVER_JSON_BYTES as u64
        {
            anyhow::bail!(
                "MCP Registry response for `{}` exceeds maximum size ({} > {} bytes)",
                parsed.name,
                len,
                MAX_SERVER_JSON_BYTES
            );
        }
        let mut buf = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .context("failed to read MCP Registry response body")?
        {
            if buf.len() + chunk.len() > MAX_SERVER_JSON_BYTES {
                anyhow::bail!(
                    "MCP Registry response for `{}` exceeds maximum size ({} bytes)",
                    parsed.name,
                    MAX_SERVER_JSON_BYTES
                );
            }
            buf.extend_from_slice(&chunk);
        }
        let body: serde_json::Value =
            serde_json::from_slice(&buf).context("invalid JSON in MCP Registry response")?;
        // Unwrap `{ "server": { ... } }` envelope if present, otherwise return raw object.
        Ok(body.get("server").cloned().unwrap_or(body))
    }

    async fn fetch_to_cas(&self, spec: &str, cas_root: &Path) -> anyhow::Result<ResolvedArtifact> {
        let meta = self.resolve_metadata(spec).await?;
        let record: RegistryServerRecord = serde_json::from_value(meta.clone())
            .context("MCP Registry response missing required `name` or `version` fields")?;
        let version = semver::Version::parse(&record.version).with_context(|| {
            format!(
                "MCP Registry server `{}` returned invalid semver version `{}`",
                record.name, record.version
            )
        })?;

        let canonical_json = serde_json::to_string_pretty(&meta)?;
        let cas = CasStore::at_root(cas_root);
        let (integrity_sha256, cas_path) = cas.ingest_single_file("server.json", canonical_json)?;

        Ok(ResolvedArtifact {
            id: record.name,
            kind: ArtifactKind::McpServer,
            version,
            integrity_sha256,
            cas_path,
        })
    }
}
