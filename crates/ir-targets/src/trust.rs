//! Explicit project-level MCP trust & secret-allowlist store (`.infrared/state/trusted-mcp.json`).
//!
//! Ensures `ir exec-mcp <server>` only executes explicitly reviewed stdio commands and only
//! exposes explicitly approved logical secret keys to each server.

use ir_core::{IrError, IrResult, write_file_atomic};
use ir_manifest::manifest::McpServerSpec;
use ir_manifest::plugin::CanonicalPlugin;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct TrustedMcpState {
    #[serde(default)]
    pub servers: BTreeMap<String, TrustedMcpEntry>,
    #[serde(default)]
    pub plugins: BTreeMap<String, TrustedPluginEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedMcpEntry {
    pub server_fingerprint: String,
    #[serde(default)]
    pub allowed_secrets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedPluginEntry {
    pub plugin_fingerprint: String,
}

impl TrustedMcpState {
    pub fn state_path(project_root: &Path) -> PathBuf {
        project_root
            .join(".infrared")
            .join("state")
            .join("trusted-mcp.json")
    }

    pub fn load(project_root: &Path) -> IrResult<Self> {
        let path = Self::state_path(project_root);
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(&path)?;
        serde_json::from_str(&raw).map_err(|err| IrError::Manifest {
            path,
            message: format!(
                "corrupt MCP trust state file (remove it and re-run `ir trust <server>`): {err}"
            ),
        })
    }

    pub fn save(&self, project_root: &Path) -> IrResult<()> {
        let path = Self::state_path(project_root);
        let json = serde_json::to_string_pretty(self).map_err(|e| IrError::Other(e.into()))?;
        write_file_atomic(&path, json)?;
        Ok(())
    }

    /// Computes a deterministic SHA-256 fingerprint of an MCP server's executable specification
    /// (`command`, `args`, `env`, and `secrets` bindings). Any change invalidates prior approval.
    pub fn server_fingerprint(spec: &McpServerSpec) -> String {
        #[derive(Serialize)]
        struct Canonical<'a> {
            transport: &'a str,
            command: &'a Option<String>,
            args: &'a [String],
            env: &'a BTreeMap<String, String>,
            secrets: &'a BTreeMap<String, String>,
        }
        let canonical = Canonical {
            transport: &spec.transport,
            command: &spec.command,
            args: &spec.args,
            env: &spec.env,
            secrets: &spec.secrets,
        };
        let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
        let digest = Sha256::digest(&bytes);
        let mut out = String::from("sha256:");
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    /// Explicitly approves an MCP server's current command, args, env, and secret bindings.
    pub fn trust_server(&mut self, server_name: &str, spec: &McpServerSpec) {
        let mut allowed_secrets: Vec<String> = spec.secrets.values().cloned().collect();
        allowed_secrets.sort();
        allowed_secrets.dedup();
        self.servers.insert(
            server_name.to_string(),
            TrustedMcpEntry {
                server_fingerprint: Self::server_fingerprint(spec),
                allowed_secrets,
            },
        );
    }

    /// Verifies that `server_name` is explicitly trusted and its specification and declared
    /// secrets match the approved allowlist entry.
    pub fn verify_trusted(&self, server_name: &str, spec: &McpServerSpec) -> IrResult<()> {
        let Some(entry) = self.servers.get(server_name) else {
            return Err(IrError::UntrustedArtifact {
                package_id: format!("mcp:{server_name}"),
            });
        };
        let current_fp = Self::server_fingerprint(spec);
        if entry.server_fingerprint != current_fp {
            return Err(IrError::UntrustedArtifact {
                package_id: format!("mcp:{server_name}"),
            });
        }
        for logical_ref in spec.secrets.values() {
            if !entry.allowed_secrets.iter().any(|s| s == logical_ref) {
                return Err(IrError::UntrustedArtifact {
                    package_id: format!("mcp:{server_name}"),
                });
            }
        }
        Ok(())
    }

    /// Computes a deterministic SHA-256 fingerprint of a plugin's lifecycle hooks and embedded
    /// MCP server declarations. Any change invalidates prior `ir trust` approval.
    pub fn plugin_fingerprint(plugin: &CanonicalPlugin) -> String {
        let bytes = serde_json::to_vec(&(&plugin.hooks, &plugin.mcp_servers)).unwrap_or_default();
        let digest = Sha256::digest(&bytes);
        let mut out = String::from("sha256:");
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    /// Returns `true` if a plugin has lifecycle hooks or embedded MCP servers requiring `ir trust`.
    pub fn plugin_requires_trust(plugin: &CanonicalPlugin) -> bool {
        !plugin.hooks.is_empty() || !plugin.mcp_servers.is_empty()
    }

    /// Explicitly approves a plugin's lifecycle hooks and embedded MCP server declarations.
    pub fn trust_plugin(&mut self, plugin_name: &str, plugin: &CanonicalPlugin) {
        self.plugins.insert(
            plugin_name.to_string(),
            TrustedPluginEntry {
                plugin_fingerprint: Self::plugin_fingerprint(plugin),
            },
        );
    }

    /// Verifies that `plugin_name` is either hook/command-free or explicitly trusted with a
    /// matching fingerprint.
    pub fn verify_plugin_trusted(
        &self,
        plugin_name: &str,
        plugin: &CanonicalPlugin,
    ) -> IrResult<()> {
        if !Self::plugin_requires_trust(plugin) {
            return Ok(());
        }
        let Some(entry) = self.plugins.get(plugin_name) else {
            return Err(IrError::UntrustedArtifact {
                package_id: format!("plugin:{plugin_name}"),
            });
        };
        if entry.plugin_fingerprint != Self::plugin_fingerprint(plugin) {
            return Err(IrError::UntrustedArtifact {
                package_id: format!("plugin:{plugin_name}"),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_spec(cmd: &str) -> McpServerSpec {
        McpServerSpec {
            source: "npm:@modelcontextprotocol/server-github".to_string(),
            version: None,
            transport: "stdio".to_string(),
            command: Some(cmd.to_string()),
            args: vec!["-y".to_string(), "server".to_string()],
            url: None,
            headers: BTreeMap::new(),
            env: BTreeMap::new(),
            mcp_spec: None,
            secrets: BTreeMap::from([("GITHUB_TOKEN".to_string(), "github/token".to_string())]),
            network_allowlist: Vec::new(),
            sandbox: None,
        }
    }

    #[test]
    fn trust_state_blocks_untrusted_or_modified_servers() {
        let dir = tempdir().unwrap();
        let spec = sample_spec("npx");
        let mut state = TrustedMcpState::default();

        assert!(matches!(
            state.verify_trusted("github", &spec),
            Err(IrError::UntrustedArtifact { .. })
        ));

        state.trust_server("github", &spec);
        state.save(dir.path()).unwrap();

        let reloaded = TrustedMcpState::load(dir.path()).unwrap();
        reloaded.verify_trusted("github", &spec).unwrap();

        // Changing command or adding a secret must invalidate prior trust.
        let modified_cmd = sample_spec("sh");
        assert!(matches!(
            reloaded.verify_trusted("github", &modified_cmd),
            Err(IrError::UntrustedArtifact { .. })
        ));

        let mut modified_secret = sample_spec("npx");
        modified_secret
            .secrets
            .insert("AWS_SECRET".to_string(), "aws/root".to_string());
        assert!(matches!(
            reloaded.verify_trusted("github", &modified_secret),
            Err(IrError::UntrustedArtifact { .. })
        ));
    }
}
