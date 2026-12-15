//! Versioned `v1` global content-addressable store (CAS) under platform cache directories (`IR-108`).

use crate::digest::sha256_path;
use crate::linker::{LinkStrategy, clear_readonly_recursive, mark_tree_readonly, materialize_tree};
use anyhow::Context;
use etcetera::BaseStrategy;
use ir_core::{IrError, IrResult, write_file_atomic};
use std::path::{Path, PathBuf};
use tempfile::tempdir_in;

/// Environment variable overriding the global CAS root (useful for isolated tests/CI).
pub const CAS_DIR_ENV: &str = "IR_CAS_DIR";

/// Versioned `v1` content-addressable store storing immutable, read-only artifact trees.
#[derive(Debug, Clone)]
pub struct CasStore {
    root: PathBuf,
}

impl CasStore {
    /// Opens the default `v1` CAS (`IR_CAS_DIR` if set, otherwise `<cache_dir>/infra-red/cas/v1`).
    pub fn default_store() -> IrResult<Self> {
        if let Ok(override_dir) = std::env::var(CAS_DIR_ENV)
            && !override_dir.trim().is_empty()
        {
            return Ok(Self::at_root(override_dir));
        }
        let strategy = etcetera::choose_base_strategy()
            .map_err(|e| IrError::Other(anyhow::anyhow!("failed to locate cache dir: {e}")))?;
        Ok(Self::at_root(
            strategy
                .cache_dir()
                .join("infra-red")
                .join("cas")
                .join("v1"),
        ))
    }

    /// Creates a `CasStore` rooted at `root`.
    pub fn at_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the immutable object path for a `sha256:<hex>` integrity digest.
    pub fn object_path(&self, integrity_sha256: &str) -> IrResult<PathBuf> {
        let hex = integrity_sha256
            .strip_prefix("sha256:")
            .unwrap_or(integrity_sha256);
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(IrError::Other(anyhow::anyhow!(
                "invalid sha256 digest `{integrity_sha256}`"
            )));
        }
        Ok(self.root.join("objects").join(hex))
    }

    /// Ingests a directory tree into the CAS, returning `(integrity_sha256, cas_path)`.
    ///
    /// - Rejects symlinks inside `src_dir`.
    /// - Marks all ingested CAS files read-only so downstream hardlinking cannot mutate the CAS.
    /// - Deduplicates by content hash: if the object already exists, verifies its integrity and
    ///   returns it without re-copying.
    pub fn ingest_dir(&self, src_dir: &Path) -> IrResult<(String, PathBuf)> {
        let digest = sha256_path(src_dir)?;
        let target = self.object_path(&digest)?;
        if target.exists() {
            Self::verify_integrity(&target, &digest)?;
            return Ok((digest, target));
        }

        let objects_dir = self.root.join("objects");
        std::fs::create_dir_all(&objects_dir)?;
        let stage = tempdir_in(&objects_dir)?;
        let stage_tree = stage.path().join("tree");
        materialize_tree(src_dir, &stage_tree, LinkStrategy::CowOrHardlink)?;
        mark_tree_readonly(&stage_tree)?;

        if target.exists() {
            clear_readonly_recursive(&stage_tree);
            Self::verify_integrity(&target, &digest)?;
            return Ok((digest, target));
        }

        if let Err(err) = std::fs::rename(&stage_tree, &target) {
            clear_readonly_recursive(&stage_tree);
            if !target.exists() {
                return Err(IrError::Io(err));
            }
        }

        Ok((digest, target))
    }

    /// Ingests a single metadata/manifest file (e.g. `server.json`) into a CAS object directory.
    pub fn ingest_single_file(
        &self,
        filename: &str,
        content: impl AsRef<[u8]>,
    ) -> IrResult<(String, PathBuf)> {
        let staging = tempfile::tempdir()?;
        let file_path = staging.path().join(filename);
        write_file_atomic(&file_path, content)?;
        self.ingest_dir(staging.path())
    }

    /// Verifies that `cas_path` exists and its sorted tree SHA-256 matches `expected_sha256`.
    pub fn verify_integrity(cas_path: &Path, expected_sha256: &str) -> IrResult<()> {
        if !cas_path.exists() {
            return Err(IrError::Other(anyhow::anyhow!(
                "missing CAS object at {}",
                cas_path.display()
            )));
        }
        let actual = sha256_path(cas_path)
            .with_context(|| format!("failed to hash CAS object at {}", cas_path.display()))?;
        if actual != expected_sha256 {
            return Err(IrError::Other(anyhow::anyhow!(
                "CAS integrity mismatch at {}: expected {expected_sha256}, got {actual}",
                cas_path.display()
            )));
        }
        Ok(())
    }
}
