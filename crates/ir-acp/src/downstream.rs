use anyhow::Context;
use ir_core::{ArtifactKind, ResolvedArtifact};
use ir_manifest::lockfile::Lockfile;
use ir_manifest::manifest::{McpServerSpec, ProjectManifest, SkillSpec};
use ir_runtime::{RuntimeMode, discover_runtime_binary, ensure_project_venv, runtime_for_id};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Fully resolved downstream ACP agent command and isolated runtime environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownstreamCommand {
    pub command: PathBuf,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
}

struct AcpTargetSpec {
    runtime_id: &'static str,
    binary_name: &'static str,
    default_args: &'static [&'static str],
    uses_runtime_id_for_discovery: bool,
}

fn map_acp_target(raw: &str) -> anyhow::Result<AcpTargetSpec> {
    match raw.trim() {
        "claude" | "claude-code" | "claude-agent-acp" => Ok(AcpTargetSpec {
            runtime_id: "claude",
            binary_name: "claude-agent-acp",
            default_args: &[],
            uses_runtime_id_for_discovery: false,
        }),
        "codex" | "codex-acp" => Ok(AcpTargetSpec {
            runtime_id: "codex",
            binary_name: "codex-acp",
            default_args: &[],
            uses_runtime_id_for_discovery: false,
        }),
        "agy" | "antigravity" | "agy-acp" => Ok(AcpTargetSpec {
            runtime_id: "agy",
            binary_name: "agy",
            default_args: &["acp"],
            uses_runtime_id_for_discovery: true,
        }),
        other => anyhow::bail!(
            "unsupported ACP agent `{other}` (expected one of: claude, codex, agy; or pass `--command <PATH>`)"
        ),
    }
}

/// Resolves the downstream ACP agent executable, arguments, and `.infrared/` isolated environment.
pub fn resolve_downstream_command(
    project_root: &Path,
    manifest: Option<&ProjectManifest>,
    agent_override: Option<&str>,
    profile: Option<&str>,
    explicit_command: Option<(PathBuf, Vec<String>)>,
) -> anyhow::Result<DownstreamCommand> {
    if let Some(profile_name) = profile
        && manifest.is_none()
    {
        anyhow::bail!("infra-red.toml is required when specifying `--profile {profile_name}`");
    }

    let (scoped_mcp, scoped_skills) = match manifest {
        Some(m) => m.filter_for_profile(profile)?,
        None => (BTreeMap::new(), BTreeMap::new()),
    };

    let env_root = ensure_project_venv(project_root)?;
    let locked_artifacts = collect_locked_artifacts(project_root, &scoped_mcp, &scoped_skills)?;
    let canonical_root = canonicalize_project_root(project_root);

    let raw_agent = agent_override
        .or_else(|| manifest.and_then(|m| m.env.default_runtime.as_deref()))
        .unwrap_or("claude");

    if let Some((cmd, args)) = explicit_command {
        let mut env = if let Ok(spec) = map_acp_target(raw_agent) {
            let runtime = runtime_for_id(spec.runtime_id)?;
            runtime.build_isolated_env(&env_root, &locked_artifacts)?
        } else if let Ok(runtime) = runtime_for_id(raw_agent) {
            runtime.build_isolated_env(&env_root, &locked_artifacts)?
        } else {
            let mut fallback = BTreeMap::new();
            fallback.insert(
                "IR_ENV_ROOT".to_string(),
                env_root.to_string_lossy().into_owned(),
            );
            if !locked_artifacts.is_empty() {
                let ids: Vec<&str> = locked_artifacts.iter().map(|a| a.id.as_str()).collect();
                fallback.insert("IR_LOCKED_ARTIFACTS".to_string(), ids.join(","));
            }
            fallback
        };
        env.insert(
            "IR_PROJECT_ROOT".to_string(),
            canonical_root.to_string_lossy().into_owned(),
        );
        if let Some(profile_name) = profile {
            env.insert("IR_PROFILE".to_string(), profile_name.to_string());
        }
        return Ok(DownstreamCommand {
            command: cmd,
            args,
            env,
        });
    }

    let spec = map_acp_target(raw_agent)?;
    let runtime = runtime_for_id(spec.runtime_id)?;
    let mode = manifest
        .and_then(|m| m.runtimes.get(spec.runtime_id))
        .map(|r| RuntimeMode::parse(&r.mode))
        .transpose()?
        .unwrap_or(RuntimeMode::Global);

    let binary = if spec.uses_runtime_id_for_discovery {
        discover_runtime_binary(spec.runtime_id, mode, &env_root).map_err(anyhow::Error::from)
    } else {
        discover_named_executable(spec.binary_name, mode, &env_root)
    }
    .with_context(|| {
        format!(
            "failed to locate ACP binary `{}` for agent `{}`; install it into `{}` or PATH, or pass `--command <PATH>`",
            spec.binary_name,
            raw_agent,
            env_root.join("bin").display()
        )
    })?;

    let mut env = runtime.build_isolated_env(&env_root, &locked_artifacts)?;
    env.insert(
        "IR_PROJECT_ROOT".to_string(),
        canonical_root.to_string_lossy().into_owned(),
    );
    if let Some(profile_name) = profile {
        env.insert("IR_PROFILE".to_string(), profile_name.to_string());
    }

    let args = spec.default_args.iter().map(|s| (*s).to_string()).collect();

    Ok(DownstreamCommand {
        command: binary,
        args,
        env,
    })
}

pub(crate) fn collect_locked_artifacts(
    project_root: &Path,
    scoped_mcp: &BTreeMap<String, McpServerSpec>,
    scoped_skills: &BTreeMap<String, SkillSpec>,
) -> anyhow::Result<Vec<ResolvedArtifact>> {
    let lock_path = project_root.join("infra-red.lock");
    if !lock_path.exists() {
        return Ok(Vec::new());
    }
    let lock = Lockfile::from_file(&lock_path)?;
    let cas = ir_store::CasStore::default_store()?;
    let mut active = Vec::new();

    for name in scoped_mcp.keys() {
        let id = format!("mcp:{name}");
        if let Some(pkg) = lock.find_package(&id) {
            let version = ir_core::semver::Version::parse(&pkg.version).with_context(|| {
                format!(
                    "invalid semver version `{}` for locked package `{}`",
                    pkg.version, pkg.id
                )
            })?;
            let cas_path = cas
                .object_path(&pkg.integrity)
                .unwrap_or_else(|_| project_root.to_path_buf());
            active.push(ResolvedArtifact {
                id: pkg.id.clone(),
                kind: ArtifactKind::McpServer,
                version,
                integrity_sha256: pkg.integrity.clone(),
                cas_path,
            });
        }
    }
    for name in scoped_skills.keys() {
        let id = format!("skill:{name}");
        if let Some(pkg) = lock.find_package(&id) {
            let version = ir_core::semver::Version::parse(&pkg.version).with_context(|| {
                format!(
                    "invalid semver version `{}` for locked package `{}`",
                    pkg.version, pkg.id
                )
            })?;
            let cas_path = cas
                .object_path(&pkg.integrity)
                .unwrap_or_else(|_| project_root.to_path_buf());
            active.push(ResolvedArtifact {
                id: pkg.id.clone(),
                kind: ArtifactKind::Skill,
                version,
                integrity_sha256: pkg.integrity.clone(),
                cas_path,
            });
        }
    }

    Ok(active)
}

/// Resolves the `ir` executable path for MCP trampolines launched by ACP agents, failing closed
/// if no executable binary can be located.
pub fn resolve_ir_executable() -> anyhow::Result<PathBuf> {
    ir_core::resolve_ir_binary_path(None).map_err(Into::into)
}

pub(crate) fn canonicalize_project_root(path: &Path) -> PathBuf {
    if path.exists() {
        ir_core::canonical_display_path(path)
    } else if path.is_relative() {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    }
}

pub(crate) fn find_on_path(bin_name: &str) -> Option<PathBuf> {
    ir_core::find_executable_on_path(bin_name)
}

fn discover_named_executable(
    bin_name: &str,
    mode: RuntimeMode,
    env_root: &Path,
) -> anyhow::Result<PathBuf> {
    let venv_bin = env_root.join("bin");
    if let Some(found) = ir_core::find_executable_in_dir(&venv_bin, bin_name) {
        return Ok(found);
    }

    match mode {
        RuntimeMode::Venv => anyhow::bail!(
            "ACP binary `{bin_name}` is configured in `venv` mode, but was not found in {}",
            venv_bin.display()
        ),
        RuntimeMode::Global => find_on_path(bin_name).ok_or_else(|| {
            anyhow::anyhow!(
                "ACP binary `{bin_name}` not found in {} or on PATH",
                venv_bin.display()
            )
        }),
    }
}
