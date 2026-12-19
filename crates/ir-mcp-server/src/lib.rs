//! `ir-mcp-server` implements the stateless MCP 2026-07-28 server (`irx serve-mcp`)
//! exposing `irx_list_catalog` and `irx_run_isolated` with progressive disclosure and MCP Tasks.
//!
//! Primary ticket: `IR-304`.

pub mod runner;

use async_trait::async_trait;
use axum::Router;
use ir_core::{ProtocolBridge, SandboxBackend, SandboxPolicy};
use ir_manifest::lockfile::Lockfile;
use ir_manifest::manifest::ProjectManifest;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolResponse, CallToolResult, CancelTaskParams, ClientCapabilities, ContentBlock,
    CreateTaskResult, GetTaskParams, GetTaskResult, Implementation, ProtocolVersion,
    ServerCapabilities, ServerConfig, UpdateTaskParams,
};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::task_manager::{TaskExit, TaskManager, TaskOptions};
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData, ServerHandler, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub use runner::{EphemeralTaskResult, EphemeralTaskSpec, run_ephemeral_task};

/// Request payload for `irx_run_isolated`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RunIsolatedRequest {
    /// Target agent runtime id (e.g., "claude", "codex", "agy").
    pub agent: String,
    /// Prompt to execute inside the clean, ephemeral environment.
    pub prompt: String,
    /// Explicit minimal set of MCP servers to attach (prevents context bloat).
    #[serde(default)]
    pub with_mcp: Vec<String>,
    /// Explicit minimal set of Agent Skills to attach.
    #[serde(default)]
    pub with_skills: Vec<String>,
    /// Whether the workspace is mounted read-only (default: true).
    #[serde(default = "default_true")]
    pub read_only: bool,
    /// Optional execution timeout in seconds.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Run inside SEP-2663 MCP Task mode and return a task handle for `tasks/get` polling.
    #[serde(default)]
    pub async_task: bool,
}

/// Request payload for `irx_list_catalog`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListCatalogRequest {
    /// Optional search query to filter locked MCP servers and skills.
    #[serde(default)]
    pub query: Option<String>,
}

/// Compact metadata entry returned by progressive-disclosure catalog queries.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CatalogEntry {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub summary: String,
    pub locked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrity: Option<String>,
}

/// Response returned by `irx_list_catalog`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CatalogResponse {
    pub project_root: String,
    pub mcp_servers: Vec<CatalogEntry>,
    pub skills: Vec<CatalogEntry>,
}

fn default_true() -> bool {
    true
}

/// Stateless MCP 2026-07-28 server exposing `irx_list_catalog` and `irx_run_isolated`.
#[derive(Clone)]
pub struct IrxMcpServer {
    sandbox: Arc<dyn SandboxBackend>,
    project_root: PathBuf,
    task_manager: Arc<TaskManager>,
    runtime_binary_override: Option<PathBuf>,
    tool_router: ToolRouter<Self>,
}

impl IrxMcpServer {
    /// Constructs a server scoped to the current working directory.
    pub fn new(sandbox: Arc<dyn SandboxBackend>) -> Self {
        let project_root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Self::with_project_root(sandbox, project_root)
    }

    /// Constructs a server scoped to an explicit `project_root`.
    pub fn with_project_root(sandbox: Arc<dyn SandboxBackend>, project_root: PathBuf) -> Self {
        Self {
            sandbox,
            project_root,
            task_manager: Arc::new(TaskManager::new()),
            runtime_binary_override: None,
            tool_router: Self::tool_router(),
        }
    }

    /// Overrides agent runtime binary discovery (primarily for deterministic integration testing).
    pub fn with_runtime_binary_override(mut self, binary: PathBuf) -> Self {
        self.runtime_binary_override = Some(binary);
        self
    }

    /// Returns the name of the configured sandbox backend.
    pub fn sandbox_backend_name(&self) -> &'static str {
        self.sandbox.backend_name()
    }

    /// Returns the baseline [`SandboxPolicy`] for an ephemeral execution directory.
    pub fn default_ephemeral_policy(ephemeral_root: PathBuf) -> SandboxPolicy {
        SandboxPolicy {
            workspace_root: ephemeral_root,
            ..Default::default()
        }
    }

    /// Returns the shared SEP-2663 [`TaskManager`] backing async `irx_run_isolated` calls.
    pub fn task_manager(&self) -> &Arc<TaskManager> {
        &self.task_manager
    }

    fn build_spec(&self, req: &RunIsolatedRequest) -> EphemeralTaskSpec {
        EphemeralTaskSpec {
            agent: req.agent.clone(),
            prompt: req.prompt.clone(),
            with_mcp: req.with_mcp.clone(),
            with_skills: req.with_skills.clone(),
            read_only: req.read_only,
            timeout: req.timeout_secs.map(Duration::from_secs),
            runtime_binary_override: self.runtime_binary_override.clone(),
        }
    }
}

#[tool_router]
impl IrxMcpServer {
    /// Lists declared and locked MCP servers and Agent Skills with progressive disclosure
    /// (compact names, transports, and integrity hashes without loading full `SKILL.md` contents).
    #[tool(
        name = "irx_list_catalog",
        description = "List declared and locked MCP servers and Agent Skills using progressive disclosure."
    )]
    async fn irx_list_catalog(
        &self,
        Parameters(req): Parameters<ListCatalogRequest>,
    ) -> Result<CallToolResponse, ErrorData> {
        let catalog = build_catalog(&self.project_root, req.query.as_deref())
            .map_err(|err| ErrorData::internal_error(err.to_string(), None))?;
        let rendered = serde_json::to_string_pretty(&catalog)
            .map_err(|err| ErrorData::internal_error(err.to_string(), None))?;
        Ok(CallToolResponse::Complete(CallToolResult::success(vec![
            ContentBlock::text(rendered),
        ])))
    }

    /// Executes a one-shot prompt for a target runtime inside an isolated ephemeral sandbox with
    /// only the explicitly requested MCP servers and skills attached.
    #[tool(
        name = "irx_run_isolated",
        description = "Execute a one-shot agent prompt inside a clean, OS-sandboxed ephemeral environment with minimal artifacts."
    )]
    async fn irx_run_isolated(
        &self,
        Parameters(req): Parameters<RunIsolatedRequest>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let spec = self.build_spec(&req);
        let sandbox = Arc::clone(&self.sandbox);
        let project_root = self.project_root.clone();

        if req.async_task {
            let supports_tasks = context
                .client_capabilities()
                .is_some_and(|caps| caps.supports_tasks());
            if !supports_tasks {
                return Err(ErrorData::missing_required_client_capability(
                    ClientCapabilities::builder().enable_tasks().build(),
                ));
            }

            let status_msg = format!("running ephemeral {} task", spec.agent);
            let ttl_ms = req
                .timeout_secs
                .map(|s| s.saturating_mul(1000).saturating_add(60_000));
            let task = self.task_manager.spawn(
                TaskOptions::default()
                    .with_status_message(status_msg)
                    .with_ttl_ms(ttl_ms),
                move |task_ctx| {
                    Box::pin(async move {
                        let outcome = tokio::select! {
                            () = task_ctx.cancelled() => {
                                return Err(TaskExit::Cancelled);
                            }
                            res = run_ephemeral_task(sandbox, &project_root, spec) => {
                                res.map_err(|err| TaskExit::Error(ErrorData::internal_error(err.to_string(), None)))?
                            }
                        };
                        outcome_to_tool_result(&outcome).map_err(TaskExit::Error)
                    })
                },
            );
            return Ok(CallToolResponse::Task(CreateTaskResult::new(task)));
        }

        let outcome = run_ephemeral_task(sandbox, &project_root, spec)
            .await
            .map_err(|err| ErrorData::internal_error(err.to_string(), None))?;
        let result = outcome_to_tool_result(&outcome)?;
        Ok(CallToolResponse::Complete(result))
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for IrxMcpServer {
    fn get_info(&self) -> ServerConfig {
        let capabilities = ServerCapabilities::builder()
            .enable_tools()
            .enable_tasks()
            .build();
        ServerConfig::new(capabilities)
            .with_protocol_version(ProtocolVersion::V_2026_07_28)
            .with_server_info(Implementation::new("irx", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "Call `irx_list_catalog` first to discover locked MCP servers and skills, then invoke `irx_run_isolated` with only the minimal artifacts required.",
            )
    }

    async fn get_task(
        &self,
        request: GetTaskParams,
        context: RequestContext<RoleServer>,
    ) -> Result<GetTaskResult, ErrorData> {
        require_client_tasks_capability(&context)?;
        let detailed = self.task_manager.get_task(&request.task_id)?;
        Ok(GetTaskResult::new(detailed))
    }

    async fn update_task(
        &self,
        request: UpdateTaskParams,
        context: RequestContext<RoleServer>,
    ) -> Result<(), ErrorData> {
        require_client_tasks_capability(&context)?;
        self.task_manager
            .update_task(&request.task_id, request.input_responses)
    }

    async fn cancel_task(
        &self,
        request: CancelTaskParams,
        context: RequestContext<RoleServer>,
    ) -> Result<(), ErrorData> {
        require_client_tasks_capability(&context)?;
        self.task_manager.cancel_task(&request.task_id)
    }
}

fn require_client_tasks_capability(context: &RequestContext<RoleServer>) -> Result<(), ErrorData> {
    if context
        .client_capabilities()
        .is_some_and(|caps| caps.supports_tasks())
    {
        Ok(())
    } else {
        Err(ErrorData::missing_required_client_capability(
            ClientCapabilities::builder().enable_tasks().build(),
        ))
    }
}

fn outcome_to_tool_result(outcome: &EphemeralTaskResult) -> Result<CallToolResult, ErrorData> {
    let rendered = serde_json::to_string_pretty(outcome)
        .map_err(|err| ErrorData::internal_error(err.to_string(), None))?;
    if outcome.exit_code == 0 {
        Ok(CallToolResult::success(vec![ContentBlock::text(rendered)]))
    } else {
        Ok(CallToolResult::error(vec![ContentBlock::text(rendered)]))
    }
}

/// Builds a progressive-disclosure catalog of declared and locked MCP servers and Agent Skills
/// without reading full `SKILL.md` contents or expanding remote tool schemas.
pub fn build_catalog(project_root: &Path, query: Option<&str>) -> anyhow::Result<CatalogResponse> {
    let canonical_root =
        std::fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
    let manifest_path = canonical_root.join("infra-red.toml");
    let lock_path = canonical_root.join("infra-red.lock");

    let manifest = if manifest_path.exists() {
        Some(ProjectManifest::load_with_local_override(&canonical_root)?)
    } else {
        None
    };
    let lockfile = if lock_path.exists() {
        Some(Lockfile::from_file(&lock_path)?)
    } else {
        None
    };

    let needle = query
        .map(str::trim)
        .filter(|q| !q.is_empty())
        .map(str::to_ascii_lowercase);

    let matches_query = |entry: &CatalogEntry| -> bool {
        let Some(q) = &needle else {
            return true;
        };
        entry.id.to_ascii_lowercase().contains(q)
            || entry.name.to_ascii_lowercase().contains(q)
            || entry.kind.to_ascii_lowercase().contains(q)
            || entry.summary.to_ascii_lowercase().contains(q)
    };

    let mut mcp_servers = Vec::new();
    let mut skills = Vec::new();

    if let Some(m) = &manifest {
        for (name, spec) in &m.mcp {
            let id = format!("mcp:{name}");
            let locked_pkg = lockfile.as_ref().and_then(|l| l.find_package(&id));
            let transport = &spec.transport;
            let secret_count = spec.secrets.len();
            let detail = match (transport.as_str(), &spec.url, &spec.command) {
                ("streamable-http" | "http" | "sse", Some(url), _) => format!("url={url}"),
                (_, _, Some(cmd)) => format!("command={cmd}"),
                _ => "configured".to_string(),
            };
            let entry = CatalogEntry {
                id,
                kind: "mcp".to_string(),
                name: name.clone(),
                summary: format!("transport={transport}, {detail}, secrets={secret_count}"),
                locked: locked_pkg.is_some(),
                integrity: locked_pkg.map(|p| p.integrity.clone()),
            };
            if matches_query(&entry) {
                mcp_servers.push(entry);
            }
        }

        for (name, spec) in &m.skills {
            let id = format!("skill:{name}");
            let locked_pkg = lockfile.as_ref().and_then(|l| l.find_package(&id));
            let entry = CatalogEntry {
                id,
                kind: "skill".to_string(),
                name: name.clone(),
                summary: format!("source={}", spec.source),
                locked: locked_pkg.is_some(),
                integrity: locked_pkg.map(|p| p.integrity.clone()),
            };
            if matches_query(&entry) {
                skills.push(entry);
            }
        }
    }

    Ok(CatalogResponse {
        project_root: canonical_root.to_string_lossy().into_owned(),
        mcp_servers,
        skills,
    })
}

/// Entrypoint for `irx serve-mcp` over stdio (MCP 2026-07-28 via `rmcp`).
pub async fn serve_stdio(sandbox: Arc<dyn SandboxBackend>) -> anyhow::Result<()> {
    let project_root = std::env::current_dir()?;
    serve_stdio_in(sandbox, project_root).await
}

/// Starts the stateless MCP 2026-07-28 stdio server scoped to `project_root`.
pub async fn serve_stdio_in(
    sandbox: Arc<dyn SandboxBackend>,
    project_root: PathBuf,
) -> anyhow::Result<()> {
    let server = IrxMcpServer::with_project_root(sandbox, project_root);
    let running = rmcp::service::serve_server(server, rmcp::transport::io::stdio_pipes()).await?;
    running.waiting().await?;
    Ok(())
}

/// Builds a stateless MCP 2026-07-28 Streamable HTTP `axum::Router` mounted at `/mcp`.
pub fn build_streamable_http_router(server: IrxMcpServer) -> Router {
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(NeverSessionManager::default()),
        StreamableHttpServerConfig::default()
            .with_legacy_session_mode(false)
            .with_json_response(true)
            .enforce_origin_validation(),
    );
    Router::new().nest_service("/mcp", service)
}

/// Starts the stateless MCP 2026-07-28 Streamable HTTP server on a loopback socket.
pub async fn serve_streamable_http(
    sandbox: Arc<dyn SandboxBackend>,
    project_root: PathBuf,
    bind_addr: SocketAddr,
) -> anyhow::Result<()> {
    if !bind_addr.ip().is_loopback() {
        anyhow::bail!(
            "refusing to bind irx Streamable HTTP server to non-loopback address {bind_addr}; bind to 127.0.0.1 or ::1"
        );
    }
    let server = IrxMcpServer::with_project_root(sandbox, project_root);
    let router = build_streamable_http_router(server);
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    tracing::info!(addr = %listener.local_addr()?, "irx Streamable HTTP MCP server listening");
    axum::serve(listener, router).await?;
    Ok(())
}

/// [`ProtocolBridge`] implementation wrapping [`IrxMcpServer`] over stdio.
pub struct IrxMcpBridge {
    sandbox: Arc<dyn SandboxBackend>,
    project_root: PathBuf,
}

impl IrxMcpBridge {
    /// Creates a new MCP 2026-07-28 bridge for `project_root`.
    pub fn new(sandbox: Arc<dyn SandboxBackend>, project_root: PathBuf) -> Self {
        Self {
            sandbox,
            project_root,
        }
    }
}

#[async_trait]
impl ProtocolBridge for IrxMcpBridge {
    fn protocol_name(&self) -> &'static str {
        "mcp-2026-07-28"
    }

    async fn serve(&self) -> anyhow::Result<()> {
        serve_stdio_in(Arc::clone(&self.sandbox), self.project_root.clone()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ir_core::testing::NoopSandboxBackend;
    use ir_core::{ExecutionOutcome, NetworkMode, SpawnSpec};
    use rmcp::model::TaskStatus;
    use std::process::Stdio;

    #[derive(Default)]
    struct DirectTestSandboxBackend;

    #[async_trait]
    impl SandboxBackend for DirectTestSandboxBackend {
        fn backend_name(&self) -> &'static str {
            "direct-test"
        }

        fn is_available(&self) -> anyhow::Result<()> {
            Ok(())
        }

        async fn execute_and_reap(&self, spec: SpawnSpec) -> anyhow::Result<ExecutionOutcome> {
            assert_eq!(spec.sandbox.network_mode, NetworkMode::Disabled);
            let mut cmd = tokio::process::Command::new(&spec.program);
            cmd.args(&spec.args)
                .current_dir(&spec.cwd)
                .env_clear()
                .envs(&spec.env)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            let child = cmd.spawn()?;
            let output = child.wait_with_output().await?;
            Ok(ExecutionOutcome {
                exit_code: output.status.code().unwrap_or(-1),
                stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            })
        }
    }

    fn write_sample_project(dir: &Path) {
        std::fs::create_dir_all(dir.join("skills/rust-audit")).unwrap();
        std::fs::write(
            dir.join("skills/rust-audit/SKILL.md"),
            "SECRET_SKILL_BODY_SHOULD_NOT_LOAD_IN_CATALOG",
        )
        .unwrap();

        std::fs::write(
            dir.join("infra-red.toml"),
            r#"
[project]
name = "sample-irx"

[mcp.github]
source = "npm:@modelcontextprotocol/server-github"
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]
secrets = { GITHUB_TOKEN = "keyring://infra-red/github" }

[mcp.filesystem]
source = "npm:@modelcontextprotocol/server-filesystem"
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem", "."]

[mcp.context7]
source = "registry:context7"
transport = "streamable-http"
url = "https://mcp.context7.com/mcp"

[skills.rust-audit]
source = "path:skills/rust-audit"
"#,
        )
        .unwrap();

        std::fs::write(
            dir.join("infra-red.lock"),
            r#"
lockfile_version = 1
manifest_digest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

[[package]]
id = "mcp:github"
kind = "mcp-server"
version = "1.0.0"
source = "npm:@modelcontextprotocol/server-github"
integrity = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[[package]]
id = "mcp:filesystem"
kind = "mcp-server"
version = "1.0.0"
source = "npm:@modelcontextprotocol/server-filesystem"
integrity = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

[[package]]
id = "skill:rust-audit"
kind = "skill"
version = "0.1.0"
source = "path:skills/rust-audit"
integrity = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
"#,
        )
        .unwrap();
    }

    fn write_executable_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&path, perms).unwrap();
        }
        path
    }

    #[test]
    fn build_catalog_uses_progressive_disclosure_and_filters_query() {
        let tmp = tempfile::tempdir().unwrap();
        write_sample_project(tmp.path());

        let full = build_catalog(tmp.path(), None).unwrap();
        assert_eq!(full.mcp_servers.len(), 3);
        assert_eq!(full.skills.len(), 1);
        assert!(full.mcp_servers.iter().any(|s| s.locked));

        let serialized = serde_json::to_string(&full).unwrap();
        assert!(!serialized.contains("SECRET_SKILL_BODY_SHOULD_NOT_LOAD_IN_CATALOG"));

        let filtered = build_catalog(tmp.path(), Some("audit")).unwrap();
        assert_eq!(filtered.mcp_servers.len(), 0);
        assert_eq!(filtered.skills.len(), 1);
        assert_eq!(filtered.skills[0].name, "rust-audit");
        assert!(filtered.skills[0].locked);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_isolated_materializes_hardlinks_runs_sandbox_and_cleans_up_tempdir() {
        let tmp = tempfile::tempdir().unwrap();
        write_sample_project(tmp.path());
        let script = write_executable_script(
            tmp.path(),
            "mock-agent.sh",
            r#"#!/bin/sh
set -eu
test "$IR_EPHEMERAL" = "1"
test "$HOME" = "$IR_EPHEMERAL_ROOT"
test -n "$PATH"
test -n "$IR_MCP_CONFIG"
grep -q "filesystem" "$IR_MCP_CONFIG"
case " $* " in
  *" --strict-mcp-config "*) ;;
  *) echo "missing --strict-mcp-config" >&2; exit 1 ;;
esac
SKILL_FILE="$IR_ENV_ROOT/config/claude/skills/rust-audit/SKILL.md"
test -f "$SKILL_FILE"
test ! -L "$SKILL_FILE"
printf 'EPHEMERAL_DIR:%s\n' "$IR_EPHEMERAL_ROOT"
printf '{"type":"assistant","message":{"content":[{"type":"text","text":"isolated-ok"}]}}\n'
"#,
        );

        let sandbox = Arc::new(DirectTestSandboxBackend);
        let outcome = run_ephemeral_task(
            Arc::clone(&sandbox) as Arc<dyn SandboxBackend>,
            tmp.path(),
            EphemeralTaskSpec {
                agent: "claude".to_string(),
                prompt: "audit crate".to_string(),
                with_mcp: vec!["mcp:filesystem".to_string()],
                with_skills: vec!["skill:rust-audit".to_string()],
                read_only: true,
                timeout: Some(Duration::from_secs(10)),
                runtime_binary_override: Some(script),
            },
        )
        .await
        .unwrap();

        assert_eq!(outcome.exit_code, 0, "stderr: {}", outcome.stderr);
        assert_eq!(outcome.attached_mcp, vec!["filesystem"]);
        assert_eq!(outcome.attached_skills, vec!["rust-audit"]);
        assert!(outcome.stdout.contains("isolated-ok"));
        assert!(!outcome.events.is_empty());

        let eph_line = outcome
            .stdout
            .lines()
            .find_map(|line| line.strip_prefix("EPHEMERAL_DIR:"))
            .expect("script should print IR_EPHEMERAL_ROOT");
        assert!(
            !Path::new(eph_line).exists(),
            "ephemeral root `{eph_line}` was left behind"
        );

        // Claude with empty `with_mcp` must STILL receive `--strict-mcp-config` + empty `mcp.json`.
        let empty_claude_script = write_executable_script(
            tmp.path(),
            "empty-claude.sh",
            r#"#!/bin/sh
set -eu
test -f "$IR_MCP_CONFIG"
grep -q '"mcpServers": {}' "$IR_MCP_CONFIG"
case " $* " in
  *" --strict-mcp-config "*) ;;
  *) echo "missing --strict-mcp-config on empty claude" >&2; exit 1 ;;
esac
"#,
        );
        let empty_res = run_ephemeral_task(
            Arc::clone(&sandbox) as Arc<dyn SandboxBackend>,
            tmp.path(),
            EphemeralTaskSpec {
                agent: "claude".to_string(),
                prompt: "no mcp".to_string(),
                with_mcp: Vec::new(),
                with_skills: Vec::new(),
                read_only: true,
                timeout: Some(Duration::from_secs(10)),
                runtime_binary_override: Some(empty_claude_script),
            },
        )
        .await
        .unwrap();
        assert_eq!(empty_res.exit_code, 0, "stderr: {}", empty_res.stderr);

        // Codex projects native `$CODEX_HOME/config.toml` with `[mcp_servers.<name>]`.
        let codex_script = write_executable_script(
            tmp.path(),
            "mock-codex.sh",
            r#"#!/bin/sh
set -eu
test -f "$CODEX_HOME/config.toml"
grep -q '\[mcp_servers\.filesystem\]' "$CODEX_HOME/config.toml"
"#,
        );
        let codex_res = run_ephemeral_task(
            Arc::clone(&sandbox) as Arc<dyn SandboxBackend>,
            tmp.path(),
            EphemeralTaskSpec {
                agent: "codex".to_string(),
                prompt: "codex check".to_string(),
                with_mcp: vec!["mcp:filesystem".to_string()],
                with_skills: Vec::new(),
                read_only: true,
                timeout: Some(Duration::from_secs(10)),
                runtime_binary_override: Some(codex_script),
            },
        )
        .await
        .unwrap();
        assert_eq!(codex_res.exit_code, 0, "stderr: {}", codex_res.stderr);

        // Secret-bearing stdio MCP server fails closed inside `NetworkMode::Disabled`.
        let secret_err = run_ephemeral_task(
            sandbox,
            tmp.path(),
            EphemeralTaskSpec {
                agent: "claude".to_string(),
                prompt: "blocked".to_string(),
                with_mcp: vec!["mcp:github".to_string()],
                with_skills: Vec::new(),
                read_only: true,
                timeout: Some(Duration::from_secs(10)),
                runtime_binary_override: None,
            },
        )
        .await
        .unwrap_err();
        assert!(secret_err.to_string().contains("ir exec-mcp"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mcp_task_manager_completes_and_cancels_ephemeral_runs() {
        let tmp = tempfile::tempdir().unwrap();
        write_sample_project(tmp.path());
        let fast_script =
            write_executable_script(tmp.path(), "fast-agent.sh", "#!/bin/sh\necho 'fast-done'\n");

        let server = IrxMcpServer::with_project_root(
            Arc::new(DirectTestSandboxBackend),
            tmp.path().to_path_buf(),
        )
        .with_runtime_binary_override(fast_script);

        let spec = EphemeralTaskSpec {
            agent: "claude".to_string(),
            prompt: "quick check".to_string(),
            with_mcp: Vec::new(),
            with_skills: Vec::new(),
            read_only: true,
            timeout: Some(Duration::from_secs(10)),
            runtime_binary_override: server.runtime_binary_override.clone(),
        };
        let sandbox = Arc::clone(&server.sandbox);
        let root = server.project_root.clone();
        let task = server.task_manager().spawn(
            TaskOptions::default().with_status_message("running"),
            move |_ctx| {
                Box::pin(async move {
                    let res = run_ephemeral_task(sandbox, &root, spec)
                        .await
                        .map_err(|e| {
                            TaskExit::Error(ErrorData::internal_error(e.to_string(), None))
                        })?;
                    outcome_to_tool_result(&res).map_err(TaskExit::Error)
                })
            },
        );

        let mut final_status = TaskStatus::Working;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let detailed = server.task_manager().get_task(&task.task_id).unwrap();
            final_status = detailed.task.status;
            if final_status == TaskStatus::Completed {
                break;
            }
        }
        assert_eq!(final_status, TaskStatus::Completed);

        // Now verify cooperative cancellation transitions a slow run to `cancelled`.
        let slow_script =
            write_executable_script(tmp.path(), "slow-agent.sh", "#!/bin/sh\nsleep 30\n");
        let slow_spec = EphemeralTaskSpec {
            agent: "claude".to_string(),
            prompt: "slow check".to_string(),
            with_mcp: Vec::new(),
            with_skills: Vec::new(),
            read_only: true,
            timeout: Some(Duration::from_secs(60)),
            runtime_binary_override: Some(slow_script),
        };
        let sandbox2 = Arc::clone(&server.sandbox);
        let root2 = server.project_root.clone();
        let slow_task = server.task_manager().spawn(
            TaskOptions::default().with_status_message("slow"),
            move |task_ctx| {
                Box::pin(async move {
                    let res = tokio::select! {
                        () = task_ctx.cancelled() => return Err(TaskExit::Cancelled),
                        out = run_ephemeral_task(sandbox2, &root2, slow_spec) => {
                            out.map_err(|e| TaskExit::Error(ErrorData::internal_error(e.to_string(), None)))?
                        }
                    };
                    outcome_to_tool_result(&res).map_err(TaskExit::Error)
                })
            },
        );

        tokio::time::sleep(Duration::from_millis(60)).await;
        server
            .task_manager()
            .cancel_task(&slow_task.task_id)
            .unwrap();
        let mut cancel_status = TaskStatus::Working;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let detailed = server.task_manager().get_task(&slow_task.task_id).unwrap();
            cancel_status = detailed.task.status;
            if cancel_status == TaskStatus::Cancelled {
                break;
            }
        }
        assert_eq!(cancel_status, TaskStatus::Cancelled);
    }

    #[tokio::test]
    async fn streamable_http_server_serves_tools_list_and_catalog_statelessly() {
        let tmp = tempfile::tempdir().unwrap();
        write_sample_project(tmp.path());

        let err = serve_streamable_http(
            Arc::new(NoopSandboxBackend::default()),
            tmp.path().to_path_buf(),
            "0.0.0.0:3847".parse().unwrap(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("non-loopback"));

        let server = IrxMcpServer::with_project_root(
            Arc::new(NoopSandboxBackend::default()),
            tmp.path().to_path_buf(),
        );
        let router = build_streamable_http_router(server);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let client = reqwest::Client::new();
        let endpoint = format!("http://{addr}/mcp");

        // 1. Stateless MCP 2026-07-28: direct tools/list without prior initialize.
        let list_resp = client
            .post(&endpoint)
            .header("Accept", "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2026-07-28")
            .header("Mcp-Method", "tools/list")
            .json(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {}
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(list_resp.status(), 200);
        let list_json: serde_json::Value = list_resp.json().await.unwrap();
        let tools = list_json["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == "irx_list_catalog"));
        assert!(tools.iter().any(|t| t["name"] == "irx_run_isolated"));

        // 2. Stateless MCP 2026-07-28: direct tools/call with SEP-2243 headers and _meta hints.
        let call_resp = client
            .post(&endpoint)
            .header("Accept", "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2026-07-28")
            .header("Mcp-Method", "tools/call")
            .header("Mcp-Name", "irx_list_catalog")
            .json(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {}
                    },
                    "name": "irx_list_catalog",
                    "arguments": { "query": "github" }
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(call_resp.status(), 200);
        let call_json: serde_json::Value = call_resp.json().await.unwrap();
        let text = call_json["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("mcp:github"));
        assert!(!text.contains("rust-audit"));

        // 3. Handshake compatibility: initialize negotiates LATEST_WITH_INITIALIZE (2025-11-25).
        let init_resp = client
            .post(&endpoint)
            .header("Accept", "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2025-11-25")
            .json(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": { "name": "irx-test", "version": "0.1.0" }
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(init_resp.status(), 200);
        let init_json: serde_json::Value = init_resp.json().await.unwrap();
        assert_eq!(init_json["result"]["protocolVersion"], "2025-11-25");

        // 4. Disallowed browser Origin header is rejected with 403 Forbidden.
        let evil_origin_resp = client
            .post(&endpoint)
            .header("Accept", "application/json, text/event-stream")
            .header("Origin", "https://evil.example")
            .header("MCP-Protocol-Version", "2026-07-28")
            .header("Mcp-Method", "tools/list")
            .json(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/list",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {}
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(evil_origin_resp.status(), 403);

        handle.abort();
    }
}
