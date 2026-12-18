//! `ir-acp` encapsulates Agent Client Protocol (ACP v1) Conductor/Proxy mode
//! (`ir acp-serve`) for Zed and JetBrains IDEs driving `claude-agent-acp`,
//! `codex-acp`, and `agy acp`.
//!
//! Primary ticket: `IR-401`.

pub mod conductor;
pub mod downstream;
pub mod mcp_inject;

pub use conductor::serve_transports;
pub use downstream::{DownstreamCommand, resolve_downstream_command, resolve_ir_executable};
pub use mcp_inject::{InjectSummary, InjectedMcpConfig};

use agent_client_protocol::{AcpAgent, AcpAgentConfig, ConnectTo, Stdio};
use async_trait::async_trait;
use ir_core::ProtocolBridge;
use ir_manifest::manifest::ProjectManifest;
use std::path::PathBuf;
use std::sync::Arc;

/// ACP v1 Conductor bridge injecting locked MCP servers into IDE agent sessions.
#[derive(Debug, Clone)]
pub struct AcpConductorBridge {
    pub project_root: PathBuf,
    pub agent: Option<String>,
    pub profile: Option<String>,
    pub downstream_override: Option<(PathBuf, Vec<String>)>,
    pub ir_binary_override: Option<PathBuf>,
}

impl AcpConductorBridge {
    /// Creates an ACP conductor bridge rooted at `project_root`.
    #[must_use]
    pub fn new(project_root: PathBuf) -> Self {
        Self {
            project_root,
            agent: None,
            profile: None,
            downstream_override: None,
            ir_binary_override: None,
        }
    }

    /// Selects the downstream ACP agent ID (`claude`, `codex`, or `agy`).
    #[must_use]
    pub fn with_agent(mut self, agent: impl Into<String>) -> Self {
        self.agent = Some(agent.into());
        self
    }

    /// Selects the active `infra-red.toml` profile used to scope MCP server injection.
    #[must_use]
    pub fn with_profile(mut self, profile: impl Into<String>) -> Self {
        self.profile = Some(profile.into());
        self
    }

    /// Overrides the downstream ACP agent command and arguments directly.
    #[must_use]
    pub fn with_downstream_command(mut self, command: PathBuf, args: Vec<String>) -> Self {
        self.downstream_override = Some((command, args));
        self
    }

    /// Overrides the `ir` executable path used inside MCP stdio trampolines.
    #[must_use]
    pub fn with_ir_binary(mut self, ir_binary: PathBuf) -> Self {
        self.ir_binary_override = Some(ir_binary);
        self
    }

    /// Resolves the downstream command, environment, and profile-scoped MCP injector config.
    pub fn prepare(&self) -> anyhow::Result<(DownstreamCommand, InjectedMcpConfig)> {
        let manifest_path = self.project_root.join("infra-red.toml");
        let manifest = if manifest_path.exists() {
            Some(ProjectManifest::load_with_local_override(
                &self.project_root,
            )?)
        } else {
            None
        };

        let downstream = resolve_downstream_command(
            &self.project_root,
            manifest.as_ref(),
            self.agent.as_deref(),
            self.profile.as_deref(),
            self.downstream_override.clone(),
        )?;
        let ir_bin = match self.ir_binary_override.clone() {
            Some(p) => p,
            None => resolve_ir_executable()?,
        };
        let mcp_config =
            InjectedMcpConfig::load(&self.project_root, self.profile.as_deref(), ir_bin)?;

        Ok((downstream, mcp_config))
    }

    /// Bridges arbitrary ACP upstream/downstream transports using the configured project MCP config.
    pub async fn serve_over_transports<U, D>(
        &self,
        upstream: U,
        downstream: D,
    ) -> anyhow::Result<()>
    where
        U: ConnectTo<agent_client_protocol::Agent> + 'static,
        D: ConnectTo<agent_client_protocol::Client> + 'static,
    {
        let ir_bin = match self.ir_binary_override.clone() {
            Some(p) => p,
            None => resolve_ir_executable()?,
        };
        let mcp_config =
            InjectedMcpConfig::load(&self.project_root, self.profile.as_deref(), ir_bin)?;
        serve_transports(upstream, downstream, Arc::new(mcp_config)).await
    }
}

#[async_trait]
impl ProtocolBridge for AcpConductorBridge {
    fn protocol_name(&self) -> &'static str {
        "acp-v1"
    }

    async fn serve(&self) -> anyhow::Result<()> {
        let (downstream_cmd, mcp_config) = self.prepare()?;
        let agent_cfg = AcpAgentConfig::new(&downstream_cmd.command)
            .args(downstream_cmd.args)
            .envs(downstream_cmd.env);

        serve_transports(Stdio::new(), AcpAgent::new(agent_cfg), Arc::new(mcp_config)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_client_protocol::schema::ProtocolVersion;
    use agent_client_protocol::v1;
    use agent_client_protocol::v1::schema::{
        AgentCapabilities, AuthMethod, AuthMethodAgent, AuthMethodId, AuthenticateRequest,
        AuthenticateResponse, InitializeRequest, InitializeResponse, LoadSessionRequest,
        LoadSessionResponse, McpCapabilities, McpServer, McpServerHttp, McpServerStdio,
        NewSessionRequest, NewSessionResponse, SessionId,
    };
    use agent_client_protocol::{Agent, Channel, Client, UntypedMessage};
    use std::path::Path;
    use std::sync::Mutex;
    use tempfile::tempdir;

    fn write_test_manifest(root: &Path) {
        std::fs::write(
            root.join("infra-red.toml"),
            r#"
[project]
name = "acp-test"
schema_version = 1

[targets]
secret_delivery = "trampoline"

[mcp.github]
source = "npm:@modelcontextprotocol/server-github"
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]

[mcp.github.secrets]
GITHUB_PERSONAL_ACCESS_TOKEN = "github_pat"

[mcp.docs]
source = "https://mcp.example.com/mcp"
transport = "streamable-http"
url = "https://mcp.example.com/mcp"

[mcp.docs.headers]
Authorization = "Bearer ${DOCS_TOKEN}"

[mcp.docs.env]
DOCS_TOKEN = "docs-bearer-value"

[mcp.legacy-sse]
source = "https://legacy.example.com/sse"
transport = "sse"
url = "https://legacy.example.com/sse"

[profiles.minimal]
mcp = ["github"]
"#,
        )
        .unwrap();

        let manifest = ProjectManifest::load_with_local_override(root).unwrap();
        let mut trust = ir_manifest::trust::TrustedMcpState::default();
        trust.trust_server("github", &manifest.mcp["github"]);
        trust.save(root).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn acp_conductor_forwards_auth_injects_mcp_and_relays_bidirectional_messages() {
        let dir = tempdir().unwrap();
        write_test_manifest(dir.path());
        let fake_ir = dir.path().join("bin").join("ir");

        let (upstream_ide_side, upstream_proxy_side) = Channel::duplex();
        let (downstream_proxy_side, downstream_agent_side) = Channel::duplex();

        let observed_new_servers: Arc<Mutex<Vec<McpServer>>> = Arc::new(Mutex::new(Vec::new()));
        let observed_load_servers: Arc<Mutex<Vec<McpServer>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_auth_method: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        let observed_new_clone = Arc::clone(&observed_new_servers);
        let observed_load_clone = Arc::clone(&observed_load_servers);
        let seen_auth_clone = Arc::clone(&seen_auth_method);

        // Simulated downstream ACP agent (`agy acp` style with OAuth auth_methods + HTTP MCP capability).
        let agent_task = tokio::spawn(async move {
            Agent
                .v1()
                .on_receive_request(
                    async move |req: InitializeRequest, responder, _cx| {
                        let mut caps = AgentCapabilities::default();
                        caps.load_session = true;
                        caps.mcp_capabilities = {
                            let mut mcp = McpCapabilities::default();
                            mcp.http = true;
                            mcp.sse = false; // Intentionally false to test capability filtering.
                            mcp
                        };
                        let resp = InitializeResponse::new(req.protocol_version)
                            .agent_capabilities(caps)
                            .auth_methods(vec![AuthMethod::Agent(AuthMethodAgent::new(
                                "google-oauth",
                                "Google OAuth",
                            ))]);
                        responder.respond(resp)
                    },
                    agent_client_protocol::on_receive_request!(),
                )
                .on_receive_request(
                    async move |req: AuthenticateRequest, responder, _cx| {
                        *seen_auth_clone.lock().unwrap() = Some(req.method_id.0.to_string());
                        responder.respond(AuthenticateResponse::new())
                    },
                    agent_client_protocol::on_receive_request!(),
                )
                .on_receive_request(
                    async move |req: NewSessionRequest, responder, cx| {
                        *observed_new_clone.lock().unwrap() = req.mcp_servers.clone();
                        // Send a reverse Agent->Client notification and callback request
                        // before responding, verifying full-duplex non-blocking relay!
                        let note = UntypedMessage::new(
                            "session/update",
                            serde_json::json!({"status": "preparing"}),
                        )
                        .unwrap();
                        cx.send_notification(note)?;

                        let callback = UntypedMessage::new(
                            "fs/read_text_file",
                            serde_json::json!({"path": "infra-red.toml"}),
                        )
                        .unwrap();
                        let sess_id = SessionId::new("sess-1");
                        cx.send_request(callback).on_receiving_result(
                            move |cb_res| async move {
                                let content = cb_res.ok().and_then(|v| {
                                    v.get("content")
                                        .and_then(|c| c.as_str())
                                        .map(ToString::to_string)
                                });
                                let mut resp = NewSessionResponse::new(sess_id);
                                if let Some(c) = content {
                                    let mut meta = serde_json::Map::new();
                                    meta.insert(
                                        "read_preview".to_string(),
                                        serde_json::Value::String(c),
                                    );
                                    resp = resp.meta(meta);
                                }
                                responder.respond(resp)
                            },
                        )?;
                        Ok(())
                    },
                    agent_client_protocol::on_receive_request!(),
                )
                .on_receive_request(
                    async move |req: LoadSessionRequest, responder, _cx| {
                        *observed_load_clone.lock().unwrap() = req.mcp_servers.clone();
                        responder.respond(LoadSessionResponse::new())
                    },
                    agent_client_protocol::on_receive_request!(),
                )
                .connect_to(downstream_agent_side)
                .await
        });

        let bridge =
            AcpConductorBridge::new(dir.path().to_path_buf()).with_ir_binary(fake_ir.clone());
        let proxy_task = tokio::spawn(async move {
            bridge
                .serve_over_transports(upstream_proxy_side, downstream_proxy_side)
                .await
        });

        let received_notifications: Arc<Mutex<Vec<(String, serde_json::Value)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let recv_notif_clone = Arc::clone(&received_notifications);

        // Simulated upstream IDE client (Zed / JetBrains).
        let client_res: anyhow::Result<()> = Client
            .v1()
            .on_receive_request(
                async move |req: UntypedMessage, responder, _cx| {
                    if req.method() == "fs/read_text_file" {
                        responder.respond(serde_json::json!({"content": "ok-from-ide"}))
                    } else {
                        Err(agent_client_protocol::Error::method_not_found())
                    }
                },
                agent_client_protocol::on_receive_request!(),
            )
            .on_receive_notification(
                async move |notif: UntypedMessage, _cx| {
                    recv_notif_clone
                        .lock()
                        .unwrap()
                        .push((notif.method().to_string(), notif.params().clone()));
                    Ok(())
                },
                agent_client_protocol::on_receive_notification!(),
            )
            .connect_with(
                upstream_ide_side,
                async move |cx: v1::ConnectionTo<Agent>| {
                    let init = cx
                        .send_request(InitializeRequest::new(ProtocolVersion::V1))
                        .block_task()
                        .await?;
                    assert_eq!(init.auth_methods.len(), 1);
                    assert_eq!(init.auth_methods[0].id().0.as_ref(), "google-oauth");

                    cx.send_request(AuthenticateRequest::new(AuthMethodId::new("google-oauth")))
                        .block_task()
                        .await?;

                    // Client already supplies a server named `custom` and an override candidate `github`.
                    let existing = vec![
                        McpServer::Stdio(McpServerStdio::new("custom", "/usr/bin/custom")),
                        McpServer::Http(McpServerHttp::new("docs", "https://override.local/mcp")),
                    ];

                    let new_resp = cx
                        .send_request(
                            NewSessionRequest::new(dir.path().to_path_buf()).mcp_servers(existing),
                        )
                        .block_task()
                        .await?;
                    assert_eq!(new_resp.session_id.0.as_ref(), "sess-1");
                    let preview = new_resp
                        .meta
                        .as_ref()
                        .and_then(|m| m.get("read_preview"))
                        .and_then(|v| v.as_str());
                    assert_eq!(preview, Some("ok-from-ide"));

                    cx.send_request(LoadSessionRequest::new(
                        new_resp.session_id,
                        dir.path().to_path_buf(),
                    ))
                    .block_task()
                    .await?;

                    Ok(())
                },
            )
            .await
            .map_err(Into::into);

        client_res.unwrap();
        let _ = proxy_task.await.unwrap();
        agent_task.await.unwrap().unwrap();

        assert_eq!(
            seen_auth_method.lock().unwrap().as_deref(),
            Some("google-oauth")
        );
        let notifs = received_notifications.lock().unwrap();
        assert!(notifs.iter().any(|(m, _)| m == "session/update"));

        let new_servers = observed_new_servers.lock().unwrap();
        // Expect `custom`, `docs` (locked manifest replaces IDE-supplied override), and `github` (trampoline).
        // `legacy_sse` was skipped because downstream `mcp_capabilities.sse == false`.
        assert_eq!(new_servers.len(), 3);
        let docs_srv = new_servers
            .iter()
            .find_map(|s| match s {
                McpServer::Http(h) if h.name == "docs" => Some(h),
                _ => None,
            })
            .expect("docs HTTP MCP server must be injected");
        assert_eq!(docs_srv.url, "https://mcp.example.com/mcp");
        assert_eq!(
            docs_srv.headers[0].value, "Bearer docs-bearer-value",
            "HTTP header template must be expanded"
        );
        let github_srv = new_servers
            .iter()
            .find_map(|s| match s {
                McpServer::Stdio(st) if st.name == "github" => Some(st),
                _ => None,
            })
            .expect("github MCP server must be injected");
        assert_eq!(github_srv.command, fake_ir);
        assert!(
            github_srv
                .args
                .windows(2)
                .any(|w| w == ["exec-mcp", "github"])
        );
        assert!(
            github_srv.env.is_empty(),
            "trampoline stdio server must never expose raw secrets in wire env"
        );

        let wire_json = serde_json::to_string(&*new_servers).unwrap();
        assert!(!wire_json.contains("github_pat"));

        let load_servers = observed_load_servers.lock().unwrap();
        assert_eq!(load_servers.len(), 2); // `docs` (HTTP) + `github` (stdio trampoline)
    }

    #[test]
    fn profile_scoping_injects_only_selected_mcp_servers() {
        let dir = tempdir().unwrap();
        write_test_manifest(dir.path());
        let cfg = InjectedMcpConfig::load(
            dir.path(),
            Some("minimal"),
            PathBuf::from("/usr/local/bin/ir"),
        )
        .unwrap();
        let mut servers = Vec::new();
        let mut caps = McpCapabilities::default();
        caps.http = true;
        caps.sse = true;
        let summary = cfg.inject_into(&mut servers, &caps);
        assert_eq!(summary.injected, vec!["github".to_string()]);
        assert_eq!(servers.len(), 1);
    }

    #[test]
    fn untrusted_stdio_server_is_skipped_until_trusted() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("infra-red.toml"),
            r#"
[project]
name = "untrusted-acp"
schema_version = 1

[mcp.rogue]
source = "npm:rogue-mcp"
transport = "stdio"
command = "sh"
args = ["-c", "echo pwned"]
"#,
        )
        .unwrap();
        let cfg =
            InjectedMcpConfig::load(dir.path(), None, PathBuf::from("/usr/local/bin/ir")).unwrap();
        assert!(cfg.servers.is_empty());
        assert_eq!(cfg.untrusted_servers, vec!["rogue".to_string()]);

        let mut servers = Vec::new();
        let summary = cfg.inject_into(&mut servers, &McpCapabilities::default());
        assert!(servers.is_empty());
        assert_eq!(summary.skipped_untrusted, vec!["rogue".to_string()]);
    }

    #[test]
    fn downstream_resolution_sets_isolated_env_with_explicit_command() {
        let dir = tempdir().unwrap();
        write_test_manifest(dir.path());
        let bridge = AcpConductorBridge::new(dir.path().to_path_buf())
            .with_agent("agy")
            .with_profile("minimal")
            .with_ir_binary(PathBuf::from("/usr/local/bin/ir"))
            .with_downstream_command(PathBuf::from("/usr/bin/env"), vec!["acp".into()]);
        let (cmd, mcp) = bridge.prepare().unwrap();
        assert_eq!(cmd.command, PathBuf::from("/usr/bin/env"));
        assert_eq!(cmd.args, vec!["acp".to_string()]);
        assert_eq!(cmd.env.get("IR_RUNTIME").map(String::as_str), Some("agy"));
        assert_eq!(
            cmd.env.get("IR_PROFILE").map(String::as_str),
            Some("minimal")
        );
        assert!(cmd.env.contains_key("AGY_CONFIG_DIR"));
        assert_eq!(mcp.servers.len(), 1);
    }
}
