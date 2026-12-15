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

fn hash_len_bytes(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn hash_path_recursive(root: &Path, current: &Path, hasher: &mut Sha256) -> IrResult<()> {
    let meta = std::fs::symlink_metadata(current)?;
    let rel = current
        .strip_prefix(root)
        .unwrap_or(current)
        .to_string_lossy()
        .replace('\\', "/");

    if meta.file_type().is_symlink() {
        hasher.update(b"L");
        hash_len_bytes(hasher, rel.as_bytes());
        let target = std::fs::read_link(current)?;
        hash_len_bytes(hasher, target.to_string_lossy().as_bytes());
    } else if meta.is_dir() {
        if current != root {
            hasher.update(b"D");
            hash_len_bytes(hasher, rel.as_bytes());
        }
        let mut entries: Vec<_> = std::fs::read_dir(current)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            hash_path_recursive(root, &entry.path(), hasher)?;
        }
    } else {
        hasher.update(b"F");
        hash_len_bytes(hasher, rel.as_bytes());

        #[cfg(unix)]
        let executable = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o111 != 0
        };
        #[cfg(not(unix))]
        let executable = false;
        hasher.update([u8::from(executable)]);

        let file = std::fs::File::open(current)?;
        let len = file.metadata()?.len();
        hasher.update(len.to_le_bytes());
        let mut reader = std::io::BufReader::new(file);
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = std::io::Read::read(&mut reader, &mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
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
