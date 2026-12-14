//! Ticket `IR-104`: Target file SHA-256 drift tracker stored in `.infrared/state/target-hashes.json`.

use ir_core::{IrError, IrResult, write_file_atomic};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct TargetHashState {
    pub files: BTreeMap<String, String>,
}

impl TargetHashState {
    pub fn state_path(project_root: &Path) -> std::path::PathBuf {
        project_root
            .join(".infrared")
            .join("state")
            .join("target-hashes.json")
    }

    pub fn load(project_root: &Path) -> IrResult<Self> {
        let path = Self::state_path(project_root);
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(&path)?;
        serde_json::from_str(&raw).map_err(|err| IrError::Manifest {
            path,
            message: format!(
                "corrupt drift state file (fix or remove it and re-run `ir sync --force`): {err}"
            ),
        })
    }

    pub fn save(&self, project_root: &Path) -> IrResult<()> {
        let path = Self::state_path(project_root);
        let json = serde_json::to_string_pretty(self).map_err(|e| IrError::Other(e.into()))?;
        write_file_atomic(&path, json)?;
        Ok(())
    }

    /// Returns `true` if `target_file` currently exists on disk and either:
    /// - has no recorded hash (an existing hand-written file that `ir sync` has never managed), or
    /// - its SHA-256 differs from the last recorded hash emitted by `ir sync`.
    pub fn has_manual_drift(&self, project_root: &Path, target_file: &Path) -> IrResult<bool> {
        if !target_file.exists() {
            return Ok(false);
        }
        let key = relative_key(project_root, target_file);
        let Some(recorded) = self.files.get(&key) else {
            return Ok(true);
        };
        let current = ir_store::sha256_path(target_file)?;
        Ok(&current != recorded)
    }

    pub fn record(&mut self, project_root: &Path, target_file: &Path) -> IrResult<()> {
        let key = relative_key(project_root, target_file);
        let digest = ir_store::sha256_path(target_file)?;
        self.files.insert(key, digest);
        Ok(())
    }

    /// Returns recorded relative paths that no longer exist on disk.
    pub fn missing_recorded_files(&self, project_root: &Path) -> Vec<String> {
        self.files
            .keys()
            .filter(|rel| !project_root.join(rel).exists())
            .cloned()
            .collect()
    }
}

pub fn relative_key(project_root: &Path, target_file: &Path) -> String {
    target_file
        .strip_prefix(project_root)
        .unwrap_or(target_file)
        .to_string_lossy()
        .replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn existing_unrecorded_file_is_treated_as_drift() {
        let dir = tempdir().unwrap();
        let mcp_path = dir.path().join(".mcp.json");
        std::fs::write(&mcp_path, "{\"mcpServers\": {}}\n").unwrap();

        let state = TargetHashState::default();
        assert!(state.has_manual_drift(dir.path(), &mcp_path).unwrap());
    }

    #[test]
    fn corrupt_state_file_surfaces_error() {
        let dir = tempdir().unwrap();
        let state_path = TargetHashState::state_path(dir.path());
        std::fs::create_dir_all(state_path.parent().unwrap()).unwrap();
        std::fs::write(&state_path, "{ not valid json").unwrap();

        let err = TargetHashState::load(dir.path()).unwrap_err();
        assert!(matches!(err, IrError::Manifest { .. }));
    }
}
