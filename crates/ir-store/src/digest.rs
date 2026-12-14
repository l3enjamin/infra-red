//! Deterministic SHA-256 hashing over files and sorted directory trees.

use ir_core::IrResult;
use sha2::{Digest, Sha256};
use std::path::Path;

/// Computes a deterministic SHA-256 digest (`sha256:<hex>`) over a file or sorted directory tree.
pub fn sha256_path(path: &Path) -> IrResult<String> {
    let mut hasher = Sha256::new();
    hash_path_recursive(path, path, &mut hasher)?;
    let digest = hasher.finalize();
    Ok(format!("sha256:{}", hex_encode(&digest)))
}

fn hash_path_recursive(root: &Path, current: &Path, hasher: &mut Sha256) -> IrResult<()> {
    let meta = std::fs::symlink_metadata(current)?;
    if meta.file_type().is_symlink() {
        let rel = current
            .strip_prefix(root)
            .unwrap_or(current)
            .to_string_lossy()
            .replace('\\', "/");
        hasher.update(b"L\0");
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        let target = std::fs::read_link(current)?;
        hasher.update(target.to_string_lossy().as_bytes());
        hasher.update(b"\0");
    } else if meta.is_dir() {
        let mut entries: Vec<_> = std::fs::read_dir(current)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            hash_path_recursive(root, &entry.path(), hasher)?;
        }
    } else {
        let rel = current
            .strip_prefix(root)
            .unwrap_or(current)
            .to_string_lossy()
            .replace('\\', "/");
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        let bytes = std::fs::read(current)?;
        hasher.update(&bytes);
        hasher.update(b"\0");
    }
    Ok(())
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
