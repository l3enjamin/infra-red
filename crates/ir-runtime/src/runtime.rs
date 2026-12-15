//! Coding agent runtime implementations (`claude`, `codex`, `agy`) and binary discovery (`IR-203`).

use async_trait::async_trait;
use ir_core::{AgentRuntime, IrError, IrResult, ResolvedArtifact, SandboxPolicy, SpawnSpec};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Runtime binary resolution strategy configured in `[runtimes.<name>].mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RuntimeMode {
    /// Prefer `.infrared/bin/<binary>`, falling back to `PATH`.
    #[default]
    Global,
    /// Require the binary inside `.infrared/bin/<binary>` (never fall back to `PATH`).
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
    let bin_name = runtime_binary_name(runtime_id)?;
    let venv_bin_dir = env_root.join("bin");

    if let Some(found) = find_executable_in_dir(&venv_bin_dir, bin_name) {
        return Ok(found);
    }

    match mode {
        RuntimeMode::Venv => Err(IrError::Other(anyhow::anyhow!(
            "runtime `{runtime_id}` is configured in `venv` mode, but `{bin_name}` was not found in {}",
            venv_bin_dir.display()
        ))),
        RuntimeMode::Global => {
            if let Some(path_var) = std::env::var_os("PATH") {
                for dir in std::env::split_paths(&path_var) {
                    if let Some(found) = find_executable_in_dir(&dir, bin_name) {
                        return Ok(found);
                    }
                }
            }
            Err(IrError::Other(anyhow::anyhow!(
                "runtime binary `{bin_name}` not found in {} or on PATH",
                venv_bin_dir.display()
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

fn find_executable_in_dir(dir: &Path, bin_name: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    let candidates: Vec<PathBuf> = {
        let mut list = vec![dir.join(format!("{bin_name}.exe")), dir.join(bin_name)];
        if let Ok(pathext) = std::env::var("PATHEXT") {
            for ext in pathext.split(';').filter(|e| !e.is_empty()) {
                let normalized = ext.trim_start_matches('.');
                list.push(dir.join(format!("{bin_name}.{normalized}")));
            }
        }
        list
    };
    #[cfg(not(windows))]
    let candidates: Vec<PathBuf> = vec![dir.join(bin_name)];

    candidates.into_iter().find(|p| is_executable_file(p))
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

fn resolve_env_root(env_root: &Path) -> PathBuf {
    std::fs::canonicalize(env_root).unwrap_or_else(|_| env_root.to_path_buf())
}

fn workspace_root_from_env(env_root: &Path) -> PathBuf {
    let resolved = resolve_env_root(env_root);
    if resolved.file_name().and_then(|n| n.to_str()) == Some(crate::venv::INFRARED_DIR) {
        resolved.parent().map(Path::to_path_buf).unwrap_or(resolved)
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
                prompt.to_string(),
                "--output-format".to_string(),
                "stream-json".to_string(),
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
            args: vec!["exec".to_string(), "--json".to_string(), prompt.to_string()],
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
                prompt.to_string(),
                "--output-format".to_string(),
                "stream-json".to_string(),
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
