//! Project-scoped `.infrared/` virtual environment layout and `env.toml` descriptor (`IR-203`).

use ir_core::{IrError, IrResult, write_file_atomic};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Directory name for project-scoped isolated runtime state.
pub const INFRARED_DIR: &str = ".infrared";

/// Subdirectories created inside `.infrared/`.
const VENV_SUBDIRS: &[&str] = &[
    "config/claude",
    "config/codex",
    "config/agy",
    "state/sessions",
    "bin",
];

/// Descriptor persisted at `.infrared/env.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvDescriptor {
    pub schema_version: u32,
    pub isolation: String,
    pub project_root: String,
    pub config_dirs: EnvConfigDirs,
    pub sessions_dir: String,
    pub bin_dir: String,
}

/// Isolated config directory paths relative to `.infrared/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvConfigDirs {
    pub claude: String,
    pub codex: String,
    pub agy: String,
}

/// Metadata recorded per agent invocation in `.infrared/state/sessions/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecord {
    pub runtime: String,
    pub profile: Option<String>,
    pub pid: u32,
    pub started_at_epoch_ms: u128,
}

/// Maximum number of session JSON records retained in `.infrared/state/sessions/`.
const MAX_SESSION_RECORDS: usize = 100;

fn reject_symlink(path: &Path) -> IrResult<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(IrError::Other(anyhow::anyhow!(
            "refusing to follow symlink at `{}`",
            path.display()
        )));
    }
    Ok(())
}

/// Ensures `.infrared/` directory layout (`config/{claude,codex,agy}`, `state/sessions`, `bin`)
/// and `.infrared/env.toml` descriptor exist under `project_root`.
pub fn ensure_project_venv(project_root: &Path) -> IrResult<PathBuf> {
    let env_root = project_root.join(INFRARED_DIR);
    reject_symlink(&env_root)?;
    for sub in ["config", "state"] {
        reject_symlink(&env_root.join(sub))?;
    }
    for sub in VENV_SUBDIRS {
        let dir = env_root.join(sub);
        reject_symlink(&dir)?;
        std::fs::create_dir_all(&dir)?;
    }

    let env_toml_path = env_root.join("env.toml");
    reject_symlink(&env_toml_path)?;
    if !env_toml_path.exists() {
        let canonical =
            std::fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
        let descriptor = EnvDescriptor {
            schema_version: 1,
            isolation: "venv".to_string(),
            project_root: canonical.to_string_lossy().replace('\\', "/"),
            config_dirs: EnvConfigDirs {
                claude: "config/claude".to_string(),
                codex: "config/codex".to_string(),
                agy: "config/agy".to_string(),
            },
            sessions_dir: "state/sessions".to_string(),
            bin_dir: "bin".to_string(),
        };
        let rendered = toml::to_string_pretty(&descriptor)
            .map_err(|e| IrError::Other(anyhow::anyhow!("failed to serialize env.toml: {e}")))?;
        write_file_atomic(&env_toml_path, rendered)?;
    }

    Ok(env_root)
}

/// Loads `.infrared/env.toml` from `env_root`.
pub fn load_env_descriptor(env_root: &Path) -> IrResult<EnvDescriptor> {
    let path = env_root.join("env.toml");
    reject_symlink(&path)?;
    let raw = std::fs::read_to_string(&path)?;
    toml::from_str(&raw)
        .map_err(|e| IrError::Other(anyhow::anyhow!("invalid {}: {e}", path.display())))
}

/// Records an active agent session inside `.infrared/state/sessions/`.
pub fn record_session(
    env_root: &Path,
    runtime: &str,
    profile: Option<&str>,
    pid: u32,
) -> IrResult<PathBuf> {
    if runtime.is_empty()
        || !runtime
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(IrError::Other(anyhow::anyhow!(
            "invalid runtime identifier `{runtime}` for session filename"
        )));
    }

    reject_symlink(env_root)?;
    let state_dir = env_root.join("state");
    reject_symlink(&state_dir)?;
    let sessions_dir = state_dir.join("sessions");
    reject_symlink(&sessions_dir)?;
    std::fs::create_dir_all(&sessions_dir)?;

    let started_at_epoch_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);

    let record = SessionRecord {
        runtime: runtime.to_string(),
        profile: profile.map(ToString::to_string),
        pid,
        started_at_epoch_ms,
    };

    static SESSION_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SESSION_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let filename = format!("{started_at_epoch_ms}-{pid}-{seq}-{runtime}.json");
    let session_path = sessions_dir.join(filename);
    let json = serde_json::to_string_pretty(&record)
        .map_err(|e| IrError::Other(anyhow::anyhow!("failed to serialize session record: {e}")))?;
    write_file_atomic(&session_path, json)?;
    prune_old_sessions(&sessions_dir, MAX_SESSION_RECORDS);
    Ok(session_path)
}

fn prune_old_sessions(sessions_dir: &Path, max_keep: usize) {
    let Ok(entries) = std::fs::read_dir(sessions_dir) else {
        return;
    };
    let mut files: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                return None;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            Some((name, path))
        })
        .collect();
    if files.len() <= max_keep {
        return;
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let remove_count = files.len() - max_keep;
    for (_, path) in files.into_iter().take(remove_count) {
        let _ = std::fs::remove_file(path);
    }
}
