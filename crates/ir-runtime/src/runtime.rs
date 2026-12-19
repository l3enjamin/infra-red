//! Coding agent runtime implementations (`claude`, `codex`, `agy`) and binary discovery (`IR-203`).

use async_trait::async_trait;
use ir_core::{AgentRuntime, IrError, IrResult, ResolvedArtifact, SandboxPolicy, SpawnSpec};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Runtime binary resolution strategy configured in `[runtimes.<name>].mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RuntimeMode {
    /// Resolve the binary from `PATH` only (never execute repo-local `.infrared/bin/*`).
    #[default]
    Global,
    /// Require a non-symlink binary inside `.infrared/bin/<binary>` (never fall back to `PATH`).
    Venv,
}

impl RuntimeMode {
    pub fn parse(mode: &str) -> IrResult<Self> {
        match mode.trim().to_ascii_lowercase().as_str() {
            "global" => Ok(Self::Global),
            "venv" => Ok(Self::Venv),
            other => Err(IrError::Other(anyhow::anyhow!(
                "invalid runtime mode `{other}` (expected `global` or `venv`)"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Venv => "venv",
        }
    }
}

/// Supported first-class coding agent runtimes.
pub const SUPPORTED_RUNTIMES: &[&str] = &["claude", "codex", "agy"];

/// Instantiates the [`AgentRuntime`] implementation for `runtime_id`.
pub fn runtime_for_id(runtime_id: &str) -> IrResult<Box<dyn AgentRuntime>> {
    match runtime_id.trim() {
        "claude" => Ok(Box::new(ClaudeRuntime)),
        "codex" => Ok(Box::new(CodexRuntime)),
        "agy" => Ok(Box::new(AgyRuntime)),
        other => Err(IrError::Other(anyhow::anyhow!(
            "unsupported runtime `{other}` (expected one of: {})",
            SUPPORTED_RUNTIMES.join(", ")
        ))),
    }
}

/// Resolves the executable path for `runtime_id` under `mode` (`global` or `venv`).
pub fn discover_runtime_binary(
    runtime_id: &str,
    mode: RuntimeMode,
    env_root: &Path,
) -> IrResult<PathBuf> {
    let path_var = std::env::var_os("PATH");
    discover_runtime_binary_with_path(runtime_id, mode, env_root, path_var.as_deref())
}

pub(crate) fn discover_runtime_binary_with_path(
    runtime_id: &str,
    mode: RuntimeMode,
    env_root: &Path,
    path_var: Option<&std::ffi::OsStr>,
) -> IrResult<PathBuf> {
    let bin_name = runtime_binary_name(runtime_id)?;
    let venv_bin_dir = env_root.join("bin");

    match mode {
        RuntimeMode::Venv => {
            if let Some(found) = find_executable_in_dir(&venv_bin_dir, bin_name, true)? {
                return Ok(found);
            }
            Err(IrError::Other(anyhow::anyhow!(
                "runtime `{runtime_id}` is configured in `venv` mode, but `{bin_name}` was not found in {}",
                venv_bin_dir.display()
            )))
        }
        RuntimeMode::Global => {
            if let Some(path_var) = path_var {
                for dir in std::env::split_paths(path_var).filter(|d| !d.as_os_str().is_empty()) {
                    if let Some(found) = find_executable_in_dir(&dir, bin_name, false)? {
                        return Ok(found);
                    }
                }
            }
            Err(IrError::Other(anyhow::anyhow!(
                "runtime binary `{bin_name}` not found on PATH"
            )))
        }
    }
}

fn runtime_binary_name(runtime_id: &str) -> IrResult<&'static str> {
    match runtime_id.trim() {
        "claude" => Ok("claude"),
        "codex" => Ok("codex"),
        "agy" => Ok("agy"),
        other => Err(IrError::Other(anyhow::anyhow!(
            "unsupported runtime `{other}` (expected one of: {})",
            SUPPORTED_RUNTIMES.join(", ")
        ))),
    }
}

#[cfg(any(windows, test))]
pub(crate) fn windows_executable_candidates(bin_name: &str, pathext: Option<&str>) -> Vec<String> {
    let raw = pathext.unwrap_or(".COM;.EXE;.BAT;.CMD");
    let mut list = Vec::new();
    for ext in raw.split(';').filter(|e| !e.trim().is_empty()) {
        let normalized = ext.trim().trim_start_matches('.').to_ascii_lowercase();
        if !normalized.is_empty() {
            list.push(format!("{bin_name}.{normalized}"));
        }
    }
    if list.is_empty() {
        list.push(format!("{bin_name}.exe"));
    }
    list
}

fn find_executable_in_dir(
    dir: &Path,
    bin_name: &str,
    reject_symlinks: bool,
) -> IrResult<Option<PathBuf>> {
    #[cfg(windows)]
    let candidates: Vec<PathBuf> = {
        let pathext = std::env::var("PATHEXT").ok();
        windows_executable_candidates(bin_name, pathext.as_deref())
            .into_iter()
            .map(|name| dir.join(name))
            .collect()
    };
    #[cfg(not(windows))]
    let candidates: Vec<PathBuf> = vec![dir.join(bin_name)];

    for candidate in candidates {
        if reject_symlinks
            && let Ok(meta) = std::fs::symlink_metadata(&candidate)
            && meta.file_type().is_symlink()
        {
            return Err(IrError::Other(anyhow::anyhow!(
                "refusing to execute symlinked venv runtime binary `{}`",
                candidate.display()
            )));
        }
        if is_executable_file(&candidate) {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(any(windows, test))]
pub(crate) fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    if let Some(s) = path.to_str()
        && let Some(stripped) = s.strip_prefix(r"\\?\")
        && !stripped.starts_with(r"UNC\")
    {
        return PathBuf::from(stripped);
    }
    path
}

fn resolve_env_root(env_root: &Path) -> PathBuf {
    let resolved = std::fs::canonicalize(env_root).unwrap_or_else(|_| {
        if env_root.is_relative() {
            std::env::current_dir()
                .map(|cwd| cwd.join(env_root))
                .unwrap_or_else(|_| env_root.to_path_buf())
        } else {
            env_root.to_path_buf()
        }
    });
    #[cfg(windows)]
    {
        strip_windows_verbatim_prefix(resolved)
    }
    #[cfg(not(windows))]
    {
        resolved
    }
}

pub(crate) fn workspace_root_from_env(env_root: &Path) -> PathBuf {
    let resolved = resolve_env_root(env_root);
    if resolved.file_name().and_then(|n| n.to_str()) == Some(crate::venv::INFRARED_DIR) {
        resolved
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    } else {
        resolved
    }
}

fn base_isolated_env(
    runtime_id: &str,
    env_root: &Path,
    artifacts: &[ResolvedArtifact],
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let resolved_root = resolve_env_root(env_root);
    env.insert(
        "IR_ENV_ROOT".to_string(),
        resolved_root.to_string_lossy().into_owned(),
    );
    env.insert("IR_RUNTIME".to_string(), runtime_id.to_string());
    if !artifacts.is_empty() {
        let ids: Vec<&str> = artifacts.iter().map(|a| a.id.as_str()).collect();
        env.insert("IR_LOCKED_ARTIFACTS".to_string(), ids.join(","));
    }
    env
}

/// Runtime adapter for Claude Code (`CLAUDE_CONFIG_DIR` isolation).
#[derive(Debug, Default, Clone, Copy)]
pub struct ClaudeRuntime;

#[async_trait]
impl AgentRuntime for ClaudeRuntime {
    fn runtime_id(&self) -> &'static str {
        "claude"
    }

    fn supports_acp(&self) -> bool {
        false
    }

    fn build_isolated_env(
        &self,
        env_root: &Path,
        artifacts: &[ResolvedArtifact],
    ) -> anyhow::Result<BTreeMap<String, String>> {
        let mut env = base_isolated_env(self.runtime_id(), env_root, artifacts);
        let config_dir = resolve_env_root(env_root).join("config").join("claude");
        env.insert(
            "CLAUDE_CONFIG_DIR".to_string(),
            config_dir.to_string_lossy().into_owned(),
        );
        Ok(env)
    }

    fn build_headless_command(
        &self,
        binary: &Path,
        prompt: &str,
        env_root: &Path,
    ) -> anyhow::Result<SpawnSpec> {
        let cwd = workspace_root_from_env(env_root);
        Ok(SpawnSpec {
            program: binary.to_path_buf(),
            args: vec![
                "-p".to_string(),
                "--output-format".to_string(),
                "stream-json".to_string(),
                "--verbose".to_string(),
                "--".to_string(),
                prompt.to_string(),
            ],
            cwd: cwd.clone(),
            env: self.build_isolated_env(env_root, &[])?,
            sandbox: SandboxPolicy {
                workspace_root: cwd,
                ..SandboxPolicy::default()
            },
        })
    }
}

/// Runtime adapter for OpenAI Codex (`CODEX_HOME` isolation).
#[derive(Debug, Default, Clone, Copy)]
pub struct CodexRuntime;

#[async_trait]
impl AgentRuntime for CodexRuntime {
    fn runtime_id(&self) -> &'static str {
        "codex"
    }

    fn supports_acp(&self) -> bool {
        false
    }

    fn build_isolated_env(
        &self,
        env_root: &Path,
        artifacts: &[ResolvedArtifact],
    ) -> anyhow::Result<BTreeMap<String, String>> {
        let mut env = base_isolated_env(self.runtime_id(), env_root, artifacts);
        let config_dir = resolve_env_root(env_root).join("config").join("codex");
        env.insert(
            "CODEX_HOME".to_string(),
            config_dir.to_string_lossy().into_owned(),
        );
        Ok(env)
    }

    fn build_headless_command(
        &self,
        binary: &Path,
        prompt: &str,
        env_root: &Path,
    ) -> anyhow::Result<SpawnSpec> {
        let cwd = workspace_root_from_env(env_root);
        Ok(SpawnSpec {
            program: binary.to_path_buf(),
            args: vec![
                "exec".to_string(),
                "--json".to_string(),
                "--".to_string(),
                prompt.to_string(),
            ],
            cwd: cwd.clone(),
            env: self.build_isolated_env(env_root, &[])?,
            sandbox: SandboxPolicy {
                workspace_root: cwd,
                ..SandboxPolicy::default()
            },
        })
    }
}

/// Runtime adapter for Google Antigravity (`AGY_CONFIG_DIR` / `AGY_HOME` isolation).
#[derive(Debug, Default, Clone, Copy)]
pub struct AgyRuntime;

#[async_trait]
impl AgentRuntime for AgyRuntime {
    fn runtime_id(&self) -> &'static str {
        "agy"
    }

    fn supports_acp(&self) -> bool {
        true
    }

    fn build_isolated_env(
        &self,
        env_root: &Path,
        artifacts: &[ResolvedArtifact],
    ) -> anyhow::Result<BTreeMap<String, String>> {
        let mut env = base_isolated_env(self.runtime_id(), env_root, artifacts);
        let config_dir = resolve_env_root(env_root).join("config").join("agy");
        let config_str = config_dir.to_string_lossy().into_owned();
        env.insert("AGY_CONFIG_DIR".to_string(), config_str.clone());
        env.insert("AGY_HOME".to_string(), config_str);
        Ok(env)
    }

    fn build_headless_command(
        &self,
        binary: &Path,
        prompt: &str,
        env_root: &Path,
    ) -> anyhow::Result<SpawnSpec> {
        let cwd = workspace_root_from_env(env_root);
        Ok(SpawnSpec {
            program: binary.to_path_buf(),
            args: vec![
                "--prompt".to_string(),
                "--output-format".to_string(),
                "stream-json".to_string(),
                "--".to_string(),
                prompt.to_string(),
            ],
            cwd: cwd.clone(),
            env: self.build_isolated_env(env_root, &[])?,
            sandbox: SandboxPolicy {
                workspace_root: cwd,
                ..SandboxPolicy::default()
            },
        })
    }
}
