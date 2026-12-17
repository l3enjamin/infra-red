use crate::downstream::{canonicalize_project_root, find_on_path};
use agent_client_protocol::v1::schema::{
    EnvVariable, HttpHeader, McpCapabilities, McpServer, McpServerHttp, McpServerSse,
    McpServerStdio,
};
use ir_manifest::lockfile::Lockfile;
use ir_manifest::manifest::{McpServerSpec, ProjectManifest};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Summary of MCP server injection performed for an ACP `session/new` or `session/load` request.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct InjectSummary {
    pub injected: Vec<String>,
    pub skipped_existing: Vec<String>,
    pub skipped_unsupported: Vec<String>,
}

/// Profile-scoped MCP server definitions ready for injection into ACP session requests.
#[derive(Debug, Clone)]
pub struct InjectedMcpConfig {
    pub project_root: PathBuf,
    pub servers: BTreeMap<String, McpServerSpec>,
    pub use_trampoline: bool,
    pub ir_binary: PathBuf,
}

impl InjectedMcpConfig {
    /// Loads MCP servers from `infra-red.toml` (plus optional `infra-red.local.toml`)
    /// filtered by `profile`, validating `infra-red.lock` if present.
    pub fn load(
        project_root: &Path,
        profile: Option<&str>,
        ir_binary: PathBuf,
    ) -> anyhow::Result<Self> {
        let canonical_root = canonicalize_project_root(project_root);
        let manifest_path = canonical_root.join("infra-red.toml");

        if !manifest_path.exists() {
            if let Some(profile_name) = profile {
                anyhow::bail!(
                    "infra-red.toml is required when specifying `--profile {profile_name}`"
                );
            }
            return Ok(Self {
                project_root: canonical_root,
                servers: BTreeMap::new(),
                use_trampoline: true,
                ir_binary,
            });
        }

        let lock_path = canonical_root.join("infra-red.lock");
        if lock_path.exists() {
            let _lock = Lockfile::from_file(&lock_path)?;
        }

        let manifest = ProjectManifest::load_with_local_override(&canonical_root)?;
        let (servers, _) = manifest.filter_for_profile(profile)?;
        let use_trampoline = manifest
            .targets
            .secret_delivery
            .as_deref()
            .unwrap_or("trampoline")
            == "trampoline";

        Ok(Self {
            project_root: canonical_root,
            servers,
            use_trampoline,
            ir_binary,
        })
    }

    /// Injects profile-scoped MCP servers into `existing` while deduplicating by server name,
    /// respecting agent MCP transport capabilities, and never materializing raw secrets.
    pub fn inject_into(
        &self,
        existing: &mut Vec<McpServer>,
        capabilities: &McpCapabilities,
    ) -> InjectSummary {
        let mut summary = InjectSummary::default();
        let mut seen: BTreeSet<String> = existing
            .iter()
            .filter_map(|server| match server {
                McpServer::Http(s) => Some(s.name.clone()),
                McpServer::Sse(s) => Some(s.name.clone()),
                McpServer::Stdio(s) => Some(s.name.clone()),
                _ => None,
            })
            .collect();

        for (name, spec) in &self.servers {
            if !seen.insert(name.clone()) {
                summary.skipped_existing.push(name.clone());
                continue;
            }

            match spec.transport.as_str() {
                "streamable-http" | "http" => {
                    if !capabilities.http {
                        tracing::warn!(
                            server = %name,
                            "skipping HTTP MCP server injection because downstream agent does not advertise mcpCapabilities.http"
                        );
                        summary.skipped_unsupported.push(name.clone());
                        continue;
                    }
                    let Some(url) = spec.url.as_deref().filter(|u| !u.trim().is_empty()) else {
                        tracing::warn!(
                            server = %name,
                            "skipping HTTP MCP server injection with missing URL"
                        );
                        summary.skipped_unsupported.push(name.clone());
                        continue;
                    };
                    let headers = spec
                        .headers
                        .iter()
                        .map(|(k, v)| HttpHeader::new(k, v))
                        .collect();
                    existing.push(McpServer::Http(
                        McpServerHttp::new(name, url).headers(headers),
                    ));
                    summary.injected.push(name.clone());
                }
                "sse" => {
                    if !capabilities.sse {
                        tracing::warn!(
                            server = %name,
                            "skipping SSE MCP server injection because downstream agent does not advertise mcpCapabilities.sse"
                        );
                        summary.skipped_unsupported.push(name.clone());
                        continue;
                    }
                    let Some(url) = spec.url.as_deref().filter(|u| !u.trim().is_empty()) else {
                        tracing::warn!(
                            server = %name,
                            "skipping SSE MCP server injection with missing URL"
                        );
                        summary.skipped_unsupported.push(name.clone());
                        continue;
                    };
                    let headers = spec
                        .headers
                        .iter()
                        .map(|(k, v)| HttpHeader::new(k, v))
                        .collect();
                    existing.push(McpServer::Sse(
                        McpServerSse::new(name, url).headers(headers),
                    ));
                    summary.injected.push(name.clone());
                }
                "stdio" => {
                    if self.use_trampoline && !spec.secrets.is_empty() {
                        // Never place raw secret values into ACP JSON-RPC payloads; launch via `ir exec-mcp`.
                        let server = McpServerStdio::new(name, &self.ir_binary).args(vec![
                            "--project-dir".to_string(),
                            self.project_root.to_string_lossy().into_owned(),
                            "exec-mcp".to_string(),
                            name.clone(),
                        ]);
                        existing.push(McpServer::Stdio(server));
                        summary.injected.push(name.clone());
                    } else {
                        if !spec.secrets.is_empty() {
                            tracing::warn!(
                                server = %name,
                                "secret_delivery is not trampoline; omitting raw secret values from ACP session/new payload"
                            );
                        }
                        let raw_cmd = spec.command.as_deref().unwrap_or("npx");
                        let cmd = resolve_stdio_command(raw_cmd, &self.project_root);
                        let env: Vec<EnvVariable> = spec
                            .env
                            .iter()
                            .filter(|(k, _)| !spec.secrets.contains_key(*k))
                            .map(|(k, v)| EnvVariable::new(k, v))
                            .collect();
                        let server = McpServerStdio::new(name, cmd)
                            .args(spec.args.clone())
                            .env(env);
                        existing.push(McpServer::Stdio(server));
                        summary.injected.push(name.clone());
                    }
                }
                other => {
                    tracing::warn!(
                        server = %name,
                        transport = %other,
                        "skipping MCP server with unrecognized transport"
                    );
                    summary.skipped_unsupported.push(name.clone());
                }
            }
        }

        summary
    }
}

fn resolve_stdio_command(raw: &str, project_root: &Path) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        return p.to_path_buf();
    }
    if raw.contains('/') || raw.contains('\\') {
        return canonicalize_project_root(&project_root.join(p));
    }
    find_on_path(raw).unwrap_or_else(|| p.to_path_buf())
}
