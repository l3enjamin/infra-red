//! Shared ephemeral execution runner for `irx` CLI and `IrxMcpServer` (`IR-304`, `IR-305`).

use anyhow::Context;
use ir_core::{
    ArtifactKind, IrError, NetworkMode, ResolvedArtifact, SandboxBackend, SandboxPolicy, SpawnSpec,
};
use ir_manifest::lockfile::Lockfile;
use ir_manifest::manifest::{McpServerSpec, ProjectManifest, is_valid_manifest_name};
use ir_runtime::{
    RuntimeMode, StreamEvent, discover_runtime_binary, ensure_project_venv, parse_stream_json,
    runtime_for_id,
};
use ir_store::{CasStore, LinkStrategy, materialize_tree};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Parameters for executing a single isolated, ephemeral agent task.
#[derive(Debug, Clone)]
pub struct EphemeralTaskSpec {
    pub agent: String,
    pub prompt: String,
    pub with_mcp: Vec<String>,
    pub with_skills: Vec<String>,
    pub read_only: bool,
    pub timeout: Option<Duration>,
    pub runtime_binary_override: Option<PathBuf>,
}

/// Structured output returned by [`run_ephemeral_task`].
#[derive(Debug, Clone, Serialize)]
pub struct EphemeralTaskResult {
    pub agent: String,
    pub sandbox_backend: String,
    pub read_only: bool,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub events: Vec<StreamEvent>,
    pub attached_mcp: Vec<String>,
    pub attached_skills: Vec<String>,
}

/// Executes an ephemeral, sandboxed one-shot agent run inside a fresh temporary environment.
///
/// Guarantees the temporary environment directory is removed on completion or failure,
/// materializes requested skills with `LinkStrategy::CowOrHardlink` (zero symlinks),
/// mounts the workspace read-only by default, and disables egress network access.
pub async fn run_ephemeral_task(
    sandbox: Arc<dyn SandboxBackend>,
    project_root: &Path,
    spec: EphemeralTaskSpec,
) -> anyhow::Result<EphemeralTaskResult> {
    if spec.prompt.trim().is_empty() {
        anyhow::bail!("ephemeral task prompt must not be empty");
    }

    let runtime = runtime_for_id(&spec.agent)?;
    let runtime_id = runtime.runtime_id();
    sandbox.is_available()?;

    let canonical_project =
        std::fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());

    let manifest = if canonical_project.join("infra-red.toml").exists() {
        Some(ProjectManifest::load_with_local_override(
            &canonical_project,
        )?)
    } else {
        None
    };

    if (!spec.with_mcp.is_empty() || !spec.with_skills.is_empty()) && manifest.is_none() {
        anyhow::bail!(
            "infra-red.toml not found in {}; cannot resolve requested `--with` artifacts",
            canonical_project.display()
        );
    }

    let mut attached_mcp: Vec<String> = Vec::new();
    let mut selected_mcp: BTreeMap<String, McpServerSpec> = BTreeMap::new();
    let mut attached_skills: Vec<String> = Vec::new();

    if let Some(m) = &manifest {
        let mut seen_mcp = BTreeSet::new();
        for name in &spec.with_mcp {
            let clean = name.strip_prefix("mcp:").unwrap_or(name);
            let server = m.mcp.get(clean).ok_or_else(|| IrError::Manifest {
                path: canonical_project.join("infra-red.toml"),
                message: format!("unknown MCP server `{clean}` requested via `with_mcp`"),
            })?;
            if seen_mcp.insert(clean.to_string()) {
                attached_mcp.push(clean.to_string());
                selected_mcp.insert(clean.to_string(), server.clone());
            }
        }

        let mut seen_skills = BTreeSet::new();
        for name in &spec.with_skills {
            let clean = name.strip_prefix("skill:").unwrap_or(name);
            if !m.skills.contains_key(clean) {
                return Err(IrError::Manifest {
                    path: canonical_project.join("infra-red.toml"),
                    message: format!("unknown skill `{clean}` requested via `with_skills`"),
                }
                .into());
            }
            if !is_valid_manifest_name(clean) {
                return Err(IrError::Manifest {
                    path: canonical_project.join("infra-red.toml"),
                    message: format!("invalid skill identifier `{clean}`"),
                }
                .into());
            }
            if seen_skills.insert(clean.to_string()) {
                attached_skills.push(clean.to_string());
            }
        }
    }

    let lockfile = {
        let lock_path = canonical_project.join("infra-red.lock");
        if lock_path.exists() {
            Some(Lockfile::from_file(&lock_path)?)
        } else {
            None
        }
    };
    let cas = CasStore::default_store().ok();

    let ephemeral_dir = tempfile::Builder::new()
        .prefix("irx-ephemeral-")
        .tempdir()
        .context("failed to create ephemeral sandbox environment directory")?;
    let ephemeral_root = std::fs::canonicalize(ephemeral_dir.path())
        .unwrap_or_else(|_| ephemeral_dir.path().to_path_buf());
    let env_root = ensure_project_venv(&ephemeral_root)?;

    // Materialize requested skills using CoW/hardlinks (zero symlinks) inside the ephemeral env.
    if let Some(m) = &manifest {
        for skill_name in &attached_skills {
            let skill_spec = &m.skills[skill_name];
            let Some(src_dir) = resolve_skill_source_dir(
                &canonical_project,
                skill_name,
                &skill_spec.source,
                lockfile.as_ref(),
                cas.as_ref(),
            )?
            else {
                anyhow::bail!(
                    "skill `{skill_name}` source `{}` could not be resolved locally or in CAS",
                    skill_spec.source
                );
            };
            let dst = env_root
                .join("config")
                .join(runtime_id)
                .join("skills")
                .join(skill_name);
            materialize_tree(&src_dir, &dst, LinkStrategy::CowOrHardlink)?;
        }
    }

    let scoped_cfg_path = if !selected_mcp.is_empty() {
        Some(write_ephemeral_mcp_config(
            &env_root,
            runtime_id,
            &selected_mcp,
        )?)
    } else {
        None
    };

    let locked_artifacts = collect_locked_artifacts(
        &canonical_project,
        lockfile.as_ref(),
        cas.as_ref(),
        &attached_mcp,
        &attached_skills,
    );

    let mode = manifest
        .as_ref()
        .and_then(|m| m.runtimes.get(runtime_id))
        .map(|r| RuntimeMode::parse(&r.mode))
        .transpose()?
        .unwrap_or(RuntimeMode::Global);

    let binary = match &spec.runtime_binary_override {
        Some(b) => b.clone(),
        None => discover_runtime_binary(runtime_id, mode, &env_root)?,
    };

    let mut spawn_spec = runtime.build_headless_command(&binary, &spec.prompt, &env_root)?;
    let mut env = runtime.build_isolated_env(&env_root, &locked_artifacts)?;
    env.insert("IR_EPHEMERAL".to_string(), "1".to_string());
    env.insert(
        "IR_EPHEMERAL_ROOT".to_string(),
        ephemeral_root.to_string_lossy().into_owned(),
    );
    if !attached_mcp.is_empty() {
        env.insert("IR_WITH_MCP".to_string(), attached_mcp.join(","));
    }
    if !attached_skills.is_empty() {
        env.insert("IR_WITH_SKILLS".to_string(), attached_skills.join(","));
    }

    let mut effective_args = Vec::new();
    if let Some(cfg_path) = &scoped_cfg_path {
        env.insert(
            "IR_MCP_CONFIG".to_string(),
            cfg_path.to_string_lossy().into_owned(),
        );
        if runtime_id == "claude" {
            effective_args.push("--mcp-config".to_string());
            effective_args.push(cfg_path.to_string_lossy().into_owned());
            effective_args.push("--strict-mcp-config".to_string());
        }
    }
    effective_args.extend(spawn_spec.args);

    let mut read_only_paths = Vec::new();
    let mut read_write_paths = vec![ephemeral_root.clone()];
    if spec.read_only {
        read_only_paths.push(canonical_project.clone());
    } else {
        read_write_paths.push(canonical_project.clone());
    }

    spawn_spec = SpawnSpec {
        program: spawn_spec.program,
        args: effective_args,
        cwd: canonical_project.clone(),
        env,
        sandbox: SandboxPolicy {
            workspace_root: canonical_project,
            read_only_paths,
            read_write_paths,
            denied_paths: Vec::new(),
            network_mode: NetworkMode::Disabled,
        },
    };

    let exec_future = sandbox.execute_and_reap(spawn_spec);
    let outcome = match spec.timeout {
        Some(dur) => tokio::time::timeout(dur, exec_future)
            .await
            .map_err(|_| anyhow::anyhow!("ephemeral task timed out after {:?}", dur))??,
        None => exec_future.await?,
    };

    // Explicitly close and remove the ephemeral directory before returning.
    ephemeral_dir
        .close()
        .context("failed to clean up ephemeral sandbox environment")?;

    let events = parse_stream_json(&outcome.stdout);
    Ok(EphemeralTaskResult {
        agent: runtime_id.to_string(),
        sandbox_backend: sandbox.backend_name().to_string(),
        read_only: spec.read_only,
        exit_code: outcome.exit_code,
        stdout: outcome.stdout,
        stderr: outcome.stderr,
        events,
        attached_mcp,
        attached_skills,
    })
}

fn resolve_skill_source_dir(
    canonical_project: &Path,
    skill_name: &str,
    source: &str,
    lockfile: Option<&Lockfile>,
    cas: Option<&CasStore>,
) -> anyhow::Result<Option<PathBuf>> {
    if let Some(rel) = source.strip_prefix("path:") {
        let rel_path = Path::new(rel);
        if rel_path.is_absolute() {
            return Err(IrError::Manifest {
                path: canonical_project.join("infra-red.toml"),
                message: format!("skill `{skill_name}` path source `{rel}` must be relative"),
            }
            .into());
        }
        let candidate = canonical_project.join(rel_path);
        if !candidate.exists() {
            return Ok(None);
        }
        let canonical_src = std::fs::canonicalize(&candidate)?;
        if !canonical_src.starts_with(canonical_project) {
            return Err(IrError::Manifest {
                path: canonical_project.join("infra-red.toml"),
                message: format!("skill `{skill_name}` path source `{rel}` escapes project root"),
            }
            .into());
        }
        return Ok(Some(canonical_src));
    }

    if let (Some(lock), Some(cas_store)) = (lockfile, cas) {
        let pkg_id = format!("skill:{skill_name}");
        if let Some(pkg) = lock.find_package(&pkg_id)
            && pkg.integrity.starts_with("sha256:")
            && let Ok(obj_path) = cas_store.object_path(&pkg.integrity)
            && obj_path.exists()
        {
            CasStore::verify_integrity(&obj_path, &pkg.integrity)?;
            return Ok(Some(obj_path));
        }
    }

    Ok(None)
}

fn collect_locked_artifacts(
    project_root: &Path,
    lockfile: Option<&Lockfile>,
    cas: Option<&CasStore>,
    mcp_names: &[String],
    skill_names: &[String],
) -> Vec<ResolvedArtifact> {
    let Some(lock) = lockfile else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for name in mcp_names {
        let id = format!("mcp:{name}");
        if let Some(pkg) = lock.find_package(&id) {
            out.push(to_resolved_artifact(
                pkg,
                project_root,
                cas,
                ArtifactKind::McpServer,
            ));
        }
    }
    for name in skill_names {
        let id = format!("skill:{name}");
        if let Some(pkg) = lock.find_package(&id) {
            out.push(to_resolved_artifact(
                pkg,
                project_root,
                cas,
                ArtifactKind::Skill,
            ));
        }
    }
    out
}

fn to_resolved_artifact(
    pkg: &ir_manifest::lockfile::LockedPackage,
    project_root: &Path,
    cas: Option<&CasStore>,
    kind: ArtifactKind,
) -> ResolvedArtifact {
    let cas_path = cas
        .filter(|_| pkg.integrity.starts_with("sha256:"))
        .and_then(|c| c.object_path(&pkg.integrity).ok())
        .unwrap_or_else(|| project_root.to_path_buf());
    ResolvedArtifact {
        id: pkg.id.clone(),
        kind,
        version: ir_core::semver::Version::parse(&pkg.version)
            .unwrap_or_else(|_| ir_core::semver::Version::new(0, 0, 0)),
        integrity_sha256: pkg.integrity.clone(),
        cas_path,
    }
}

fn write_ephemeral_mcp_config(
    env_root: &Path,
    runtime_id: &str,
    servers: &BTreeMap<String, McpServerSpec>,
) -> anyhow::Result<PathBuf> {
    let cfg_dir = env_root.join("config").join(runtime_id);
    std::fs::create_dir_all(&cfg_dir)?;

    let mut map = Map::new();
    for (name, spec) in servers {
        let entry = if spec.transport == "streamable-http" || spec.transport == "http" {
            let mut obj = Map::new();
            obj.insert("type".to_string(), json!("streamable-http"));
            if let Some(url) = &spec.url {
                obj.insert("url".to_string(), json!(url));
            }
            if !spec.headers.is_empty() {
                obj.insert("headers".to_string(), json!(spec.headers));
            }
            Value::Object(obj)
        } else if !spec.secrets.is_empty() {
            json!({
                "command": "ir",
                "args": ["exec-mcp", name]
            })
        } else {
            let mut obj = Map::new();
            obj.insert(
                "command".to_string(),
                json!(spec.command.as_deref().unwrap_or("npx")),
            );
            if !spec.args.is_empty() {
                obj.insert("args".to_string(), json!(spec.args));
            }
            if !spec.env.is_empty() {
                obj.insert("env".to_string(), json!(spec.env));
            }
            Value::Object(obj)
        };
        map.insert(name.clone(), entry);
    }

    let path = cfg_dir.join("mcp.json");
    let rendered = serde_json::to_string_pretty(&json!({ "mcpServers": map }))?;
    ir_core::write_file_atomic(&path, rendered)?;
    Ok(path)
}
