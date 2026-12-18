use crate::downstream::{canonicalize_project_root, find_on_path};
use agent_client_protocol::v1::schema::{
    EnvVariable, HttpHeader, McpCapabilities, McpServer, McpServerHttp, McpServerSse,
    McpServerStdio,
};
use ir_manifest::lockfile::Lockfile;
use ir_manifest::manifest::{McpServerSpec, ProjectManifest};
use ir_manifest::trust::TrustedMcpState;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Summary of MCP server injection performed for an ACP `session/new` or `session/load` request.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct InjectSummary {
    pub injected: Vec<String>,
    pub replaced_existing: Vec<String>,
    pub skipped_untrusted: Vec<String>,
    pub skipped_unsupported: Vec<String>,
}

/// Profile-scoped MCP server definitions ready for injection into ACP session requests.
#[derive(Debug, Clone)]
pub struct InjectedMcpConfig {
    pub project_root: PathBuf,
    pub servers: BTreeMap<String, McpServerSpec>,
    pub untrusted_servers: Vec<String>,
    pub use_trampoline: bool,
    pub ir_binary: PathBuf,
}

impl InjectedMcpConfig {
    /// Loads MCP servers from `infra-red.toml` (plus optional `infra-red.local.toml`)
    /// filtered by `profile`, validating `infra-red.lock` if present and enforcing `ir trust`
    /// for stdio servers.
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
                untrusted_servers: Vec::new(),
                use_trampoline: true,
                ir_binary,
            });
        }

        let lock_path = canonical_root.join("infra-red.lock");
        if lock_path.exists() {
            let _lock = Lockfile::from_file(&lock_path)?;
        }

        let manifest = ProjectManifest::load_with_local_override(&canonical_root)?;
        let (all_servers, _) = manifest.filter_for_profile(profile)?;
        let trust_state = TrustedMcpState::load(&canonical_root)?;
        let mut servers = BTreeMap::new();
        let mut untrusted_servers = Vec::new();
        for (name, spec) in all_servers {
            if spec.transport == "stdio" && trust_state.verify_trusted(&name, &spec).is_err() {
                tracing::warn!(
                    server = %name,
                    "skipping untrusted stdio MCP server in ACP injection; inspect its command and run `ir trust {name}`"
                );
                untrusted_servers.push(name);
                continue;
            }
            servers.insert(name, spec);
        }
        let use_trampoline = manifest
            .targets
            .secret_delivery
            .as_deref()
            .unwrap_or("trampoline")
            == "trampoline";

        Ok(Self {
            project_root: canonical_root,
            servers,
            untrusted_servers,
            use_trampoline,
            ir_binary,
        })
    }

    /// Injects trusted, profile-scoped MCP servers into `existing`, replacing any IDE-supplied
    /// entries with the same name so locked manifest servers cannot be shadowed, respecting agent
    /// MCP transport capabilities, and never materializing raw secrets.
    pub fn inject_into(
        &self,
        existing: &mut Vec<McpServer>,
        capabilities: &McpCapabilities,
    ) -> InjectSummary {
        let mut summary = InjectSummary {
            skipped_untrusted: self.untrusted_servers.clone(),
            ..InjectSummary::default()
        };

        for (name, spec) in &self.servers {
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
                    let Some(headers) = expand_http_headers(name, spec) else {
                        summary.skipped_unsupported.push(name.clone());
                        continue;
                    };
                    if remove_existing_server(existing, name) {
                        summary.replaced_existing.push(name.clone());
                    }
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
                    let Some(headers) = expand_http_headers(name, spec) else {
                        summary.skipped_unsupported.push(name.clone());
                        continue;
                    };
                    if remove_existing_server(existing, name) {
                        summary.replaced_existing.push(name.clone());
                    }
                    existing.push(McpServer::Sse(
                        McpServerSse::new(name, url).headers(headers),
                    ));
                    summary.injected.push(name.clone());
                }
                "stdio" => {
                    if remove_existing_server(existing, name) {
                        summary.replaced_existing.push(name.clone());
                    }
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

fn server_name(server: &McpServer) -> Option<&str> {
    match server {
        McpServer::Http(s) => Some(s.name.as_str()),
        McpServer::Sse(s) => Some(s.name.as_str()),
        McpServer::Stdio(s) => Some(s.name.as_str()),
        _ => None,
    }
}

fn remove_existing_server(existing: &mut Vec<McpServer>, name: &str) -> bool {
    let before = existing.len();
    existing.retain(|s| server_name(s) != Some(name));
    existing.len() != before
}

/// Expands `${VAR}` placeholders in HTTP/SSE headers from `spec.env` and process environment
/// (never reading `spec.secrets` into ACP JSON-RPC payloads). Returns `None` if any unresolved
/// placeholder remains so auth does not fail silently with literal `${VAR}`.
fn expand_http_headers(server_name: &str, spec: &McpServerSpec) -> Option<Vec<HttpHeader>> {
    let mut out = Vec::with_capacity(spec.headers.len());
    for (k, raw_val) in &spec.headers {
        let mut expanded = String::with_capacity(raw_val.len());
        let mut rest = raw_val.as_str();
        while let Some(start) = rest.find("${") {
            expanded.push_str(&rest[..start]);
            let after_open = &rest[start + 2..];
            let Some(end) = after_open.find('}') else {
                expanded.push_str(&rest[start..]);
                rest = "";
                break;
            };
            let var = &after_open[..end];
            let resolved = if spec.secrets.contains_key(var) {
                None
            } else {
                spec.env
                    .get(var)
                    .cloned()
                    .or_else(|| std::env::var(var).ok())
            };
            let Some(val) = resolved else {
                tracing::warn!(
                    server = %server_name,
                    header = %k,
                    var = %var,
                    "skipping HTTP/SSE MCP server injection because header variable `${{{var}}}` is unresolved or secret-backed"
                );
                return None;
            };
            expanded.push_str(&val);
            rest = &after_open[end + 1..];
        }
        expanded.push_str(rest);
        out.push(HttpHeader::new(k, expanded));
    }
    Some(out)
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
