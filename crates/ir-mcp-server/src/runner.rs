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
use std::ffi::OsString;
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

/// Ensures read-only CAS hardlink attributes are cleared before directory removal so
/// temporary ephemeral environments clean up cleanly on Windows as well as Unix, even on
/// cancellation, panic, or timeout.
struct EphemeralDirCleanup(Option<tempfile::TempDir>);

impl EphemeralDirCleanup {
    fn path(&self) -> &Path {
        self.0
            .as_ref()
            .expect("ephemeral directory still active")
            .path()
    }

    fn close(mut self) -> anyhow::Result<()> {
        if let Some(dir) = self.0.take() {
            clear_readonly_recursive(dir.path());
            dir.close()
                .context("failed to clean up ephemeral sandbox environment")?;
        }
        Ok(())
    }
}

impl Drop for EphemeralDirCleanup {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            clear_readonly_recursive(dir.path());
            let _ = dir.close();
        }
    }
}

fn clear_readonly_recursive(root: &Path) {
    #[allow(clippy::permissions_set_readonly_false)]
    if let Ok(meta) = std::fs::symlink_metadata(root) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(root, perms);
        }
        if meta.file_type().is_dir()
            && let Ok(entries) = std::fs::read_dir(root)
        {
            for entry in entries.flatten() {
                clear_readonly_recursive(&entry.path());
            }
        }
    }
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
            if !server.secrets.is_empty() && server.transport == "stdio" {
                anyhow::bail!(
                    "MCP server `{clean}` requires host keyring secrets via `ir exec-mcp`, which cannot be resolved inside a `NetworkMode::Disabled` ephemeral sandbox"
                );
            }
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

    let ephemeral_dir = EphemeralDirCleanup(Some(
        tempfile::Builder::new()
            .prefix("irx-ephemeral-")
            .tempdir()
            .context("failed to create ephemeral sandbox environment directory")?,
    ));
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

    // Project runtime-native MCP configuration cleanly (including empty config for claude
    // so `--strict-mcp-config` always overrides any host `.mcp.json`).
    let scoped_cfg_path = write_ephemeral_mcp_config(&env_root, runtime_id, &selected_mcp)?;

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

    let spawn_spec_base = runtime.build_headless_command(&binary, &spec.prompt, &env_root)?;
    let mut env = runtime.build_isolated_env(&env_root, &locked_artifacts)?;
    env.insert("IR_EPHEMERAL".to_string(), "1".to_string());
    let eph_str = ephemeral_root.to_string_lossy().into_owned();
    env.insert("IR_EPHEMERAL_ROOT".to_string(), eph_str.clone());
    env.insert("HOME".to_string(), eph_str.clone());
    env.insert("TMPDIR".to_string(), eph_str.clone());
    env.insert("TEMP".to_string(), eph_str.clone());
    env.insert("TMP".to_string(), eph_str);
    env.insert("PATH".to_string(), build_sandbox_path(&env_root, &binary));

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
    effective_args.extend(spawn_spec_base.args);

    let mut read_only_paths = Vec::new();
    let mut read_write_paths = vec![ephemeral_root.clone()];
    if spec.read_only {
        read_only_paths.push(canonical_project.clone());
    } else {
        read_write_paths.push(canonical_project.clone());
    }

    let spawn_spec = SpawnSpec {
        program: spawn_spec_base.program,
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

    ephemeral_dir.close()?;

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

fn build_sandbox_path(env_root: &Path, binary: &Path) -> String {
    let mut entries: Vec<PathBuf> = Vec::new();
    let venv_bin = env_root.join("bin");
    if venv_bin.is_dir() {
        entries.push(venv_bin);
    }
    if let Some(parent) = binary.parent()
        && !parent.as_os_str().is_empty()
        && !entries.contains(&parent.to_path_buf())
    {
        entries.push(parent.to_path_buf());
    }
    if let Some(host_path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&host_path).filter(|p| !p.as_os_str().is_empty()) {
            if !entries.contains(&dir) {
                entries.push(dir);
            }
        }
    }
    std::env::join_paths(entries)
        .unwrap_or_else(|_| OsString::from("/usr/local/bin:/usr/bin:/bin"))
        .to_string_lossy()
        .into_owned()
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

    if let (Some(lock), Some(store)) = (lockfile, cas) {
        let id = format!("skill:{skill_name}");
        if let Some(pkg) = lock.find_package(&id)
            && pkg.integrity.starts_with("sha256:")
            && let Ok(cas_path) = store.object_path(&pkg.integrity)
            && cas_path.exists()
        {
            return Ok(Some(cas_path));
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
) -> anyhow::Result<Option<PathBuf>> {
    let cfg_dir = env_root.join("config").join(runtime_id);
    std::fs::create_dir_all(&cfg_dir)?;

    match runtime_id {
        "codex" => {
            let path = cfg_dir.join("config.toml");
            let rendered = render_ephemeral_codex_toml(servers)?;
            ir_core::write_file_atomic(&path, rendered)?;
            Ok(Some(path))
        }
        "agy" => {
            if servers.is_empty() {
                return Ok(None);
            }
            let path = cfg_dir.join("mcp_config.json");
            let rendered = render_ephemeral_json_mcp(servers)?;
            ir_core::write_file_atomic(&path, rendered)?;
            Ok(Some(path))
        }
        "claude" => {
            // Always emit a config file (even when empty) so `--strict-mcp-config` prevents
            // falling back to the repository's `.mcp.json`.
            let path = cfg_dir.join("mcp.json");
            let rendered = render_ephemeral_json_mcp(servers)?;
            ir_core::write_file_atomic(&path, rendered)?;
            Ok(Some(path))
        }
        _ => {
            if servers.is_empty() {
                return Ok(None);
            }
            let path = cfg_dir.join("mcp.json");
            let rendered = render_ephemeral_json_mcp(servers)?;
            ir_core::write_file_atomic(&path, rendered)?;
            Ok(Some(path))
        }
    }
}

fn render_ephemeral_json_mcp(servers: &BTreeMap<String, McpServerSpec>) -> anyhow::Result<String> {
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
    Ok(serde_json::to_string_pretty(&json!({ "mcpServers": map }))?)
}

fn render_ephemeral_codex_toml(
    servers: &BTreeMap<String, McpServerSpec>,
) -> anyhow::Result<String> {
    let mut out = String::from("# Ephemeral Codex config generated by irx.\n");
    for (name, spec) in servers {
        let key = format_toml_key(name)?;
        out.push_str(&format!("\n[mcp_servers.{key}]\n"));
        if spec.transport == "streamable-http" || spec.transport == "http" {
            if let Some(url) = &spec.url {
                out.push_str(&format!("url = {}\n", serde_json::to_string(url)?));
            }
            if !spec.headers.is_empty() {
                out.push_str(&format!(
                    "http_headers = {}\n",
                    format_toml_inline_table(&spec.headers)?
                ));
            }
        } else {
            let cmd = spec.command.as_deref().unwrap_or("npx");
            out.push_str(&format!("command = {}\n", serde_json::to_string(cmd)?));
            if !spec.args.is_empty() {
                out.push_str(&format!("args = {}\n", serde_json::to_string(&spec.args)?));
            }
            if !spec.env.is_empty() {
                out.push_str(&format!("env = {}\n", format_toml_inline_table(&spec.env)?));
            }
        }
    }
    Ok(out)
}

fn format_toml_key(key: &str) -> anyhow::Result<String> {
    if !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Ok(key.to_string())
    } else {
        Ok(serde_json::to_string(key)?)
    }
}

fn format_toml_inline_table(map: &BTreeMap<String, String>) -> anyhow::Result<String> {
    let mut pairs = Vec::with_capacity(map.len());
    for (k, v) in map {
        pairs.push(format!(
            "{} = {}",
            format_toml_key(k)?,
            serde_json::to_string(v)?
        ));
    }
    Ok(format!("{{ {} }}", pairs.join(", ")))
}
