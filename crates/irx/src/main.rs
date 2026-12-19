use clap::{Parser, Subcommand};
use ir_mcp_server::{EphemeralTaskSpec, run_ephemeral_task, serve_stdio_in, serve_streamable_http};
use ir_sandbox::{ReapConfig, select_backend_with_config};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

#[derive(Debug, Parser)]
#[command(
    name = "irx",
    version,
    about = "Infra-Red Ephemeral Runner: Stateless, OS-sandboxed one-shot agent execution & MCP 2026-07-28 server."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Project root containing `infra-red.toml` / `infra-red.lock` (defaults to current directory).
    #[arg(long, global = true, value_name = "PATH")]
    project_dir: Option<PathBuf>,

    /// Sandbox backend to enforce (`auto`, `bwrap`, `seatbelt`, `windows-job`, `oci`).
    #[arg(long, global = true, default_value = "auto", value_name = "BACKEND")]
    sandbox: String,

    /// Target coding agent runtime (e.g., `claude`, `codex`, `agy`).
    #[arg(long)]
    agent: Option<String>,

    /// Explicit minimal artifacts to attach (`mcp:<name>` or `skill:<name>`).
    #[arg(long = "with", value_name = "ARTIFACT")]
    with_artifacts: Vec<String>,

    /// Mount workspace read-only inside the ephemeral sandbox (default).
    #[arg(
        long,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = ".",
        value_name = "PATH"
    )]
    ro: Option<PathBuf>,

    /// Mount workspace read-write while keeping `.git` and `.infrared` read-only.
    #[arg(long, conflicts_with = "ro")]
    rw: bool,

    /// Optional wall-clock execution timeout in seconds.
    #[arg(long, value_name = "SECS")]
    timeout: Option<u64>,

    /// Prompt passed to the one-shot agent execution after `--`.
    #[arg(last = true)]
    prompt: Vec<String>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run `irx` as a stateless MCP 2026-07-28 server exposing `irx_list_catalog` and `irx_run_isolated`.
    ServeMcp {
        /// Transport to expose (`stdio` or `streamable-http`).
        #[arg(long, default_value = "stdio")]
        transport: String,

        /// Loopback socket address when `--transport streamable-http` is used.
        #[arg(long, default_value = "127.0.0.1:3847")]
        bind: String,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    match run_cli(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run_cli(cli: Cli) -> anyhow::Result<ExitCode> {
    let explicit_ro_path = cli.ro.clone().filter(|p| p != Path::new("."));
    if cli.project_dir.is_some() && explicit_ro_path.is_some() {
        anyhow::bail!(
            "cannot combine `--project-dir` with an explicit `--ro=<PATH>`; specify only one workspace path"
        );
    }
    let project_root = cli
        .project_dir
        .or(explicit_ro_path)
        .unwrap_or_else(|| PathBuf::from("."));

    let reap_timeout = cli.timeout.map(Duration::from_secs);
    let reap_config = ReapConfig {
        timeout: reap_timeout,
        ..ReapConfig::default()
    };
    let sandbox = select_backend_with_config(&cli.sandbox, reap_config)?;
    // Give the reaper's SIGTERM -> grace_period -> SIGKILL escalation room to complete
    // before the outer watchdog future fires.
    let watchdog_timeout =
        reap_timeout.map(|dur| dur + reap_config.grace_period + Duration::from_secs(3));

    match cli.command {
        Some(Commands::ServeMcp { transport, bind }) => {
            match transport.trim().to_ascii_lowercase().as_str() {
                "stdio" => {
                    serve_stdio_in(sandbox, project_root).await?;
                    Ok(ExitCode::SUCCESS)
                }
                "streamable-http" => {
                    let addr: SocketAddr = bind.parse().map_err(|err| {
                        anyhow::anyhow!("invalid --bind socket address `{bind}`: {err}")
                    })?;
                    serve_streamable_http(sandbox, project_root, addr).await?;
                    Ok(ExitCode::SUCCESS)
                }
                other => anyhow::bail!(
                    "unsupported MCP transport `{other}` (expected `stdio` or `streamable-http`)"
                ),
            }
        }
        None => {
            let Some(agent) = cli.agent else {
                anyhow::bail!("missing `--agent <claude|codex|agy>` for ephemeral execution");
            };
            let prompt = cli.prompt.join(" ");
            if prompt.trim().is_empty() {
                anyhow::bail!("missing prompt for ephemeral execution (pass `-- \"<prompt>\"`)");
            }

            let mut with_mcp = Vec::new();
            let mut with_skills = Vec::new();
            for item in &cli.with_artifacts {
                if let Some(name) = item.strip_prefix("mcp:") {
                    with_mcp.push(name.to_string());
                } else if let Some(name) = item.strip_prefix("skill:") {
                    with_skills.push(name.to_string());
                } else {
                    anyhow::bail!(
                        "invalid `--with` artifact `{item}`: expected `mcp:<name>` or `skill:<name>`"
                    );
                }
            }

            let read_only = !cli.rw;
            let result = run_ephemeral_task(
                sandbox,
                &project_root,
                EphemeralTaskSpec {
                    agent,
                    prompt,
                    with_mcp,
                    with_skills,
                    read_only,
                    timeout: watchdog_timeout,
                    runtime_binary_override: None,
                },
            )
            .await?;

            if !result.stdout.is_empty() {
                let mut stdout = std::io::stdout().lock();
                stdout.write_all(result.stdout.as_bytes())?;
                if !result.stdout.ends_with('\n') {
                    stdout.write_all(b"\n")?;
                }
                stdout.flush()?;
            }
            if !result.stderr.is_empty() {
                let mut stderr = std::io::stderr().lock();
                stderr.write_all(result.stderr.as_bytes())?;
                if !result.stderr.ends_with('\n') {
                    stderr.write_all(b"\n")?;
                }
                stderr.flush()?;
            }

            let code = if result.exit_code <= 0 {
                if result.exit_code == 0 { 0 } else { 1 }
            } else {
                u8::try_from(result.exit_code).unwrap_or(1)
            };
            Ok(ExitCode::from(code))
        }
    }
}
