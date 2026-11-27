//! `ir-store` manages the versioned global content-addressable store (`v1`),
//! Copy-on-Write / hardlink materialization (`IR-103`), and remote artifact fetchers (`IR-108`).

use ir_core::IrResult;
use sha2::{Digest, Sha256};
use std::path::Path;

/// Controls how files from the CAS or local skill trees are projected into target directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkStrategy {
    /// Creates a symlink pointing to the canonicalized `src` path.
    Symlink,
    /// Uses CoW `reflink-copy` where supported, falling back to `hard_link` (only when `src` is
    /// read-only to prevent write-through corruption of shared CAS files) and finally `copy`.
    /// Required for targets like VS Code Copilot that cannot traverse symlinks and on Windows
    /// where symlinks require Developer Mode or elevated privileges.
    CowOrHardlink,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MaterializeStats {
    pub files_reflinked: usize,
    pub files_hardlinked: usize,
    pub files_copied: usize,
    pub symlinks_created: usize,
}

/// Projects a file or directory tree from `src` to `dst` using `strategy`.
///
/// - When `LinkStrategy::Symlink` is selected, `src` is canonicalized first so relative paths
///   (e.g. `--project-dir .`) never produce broken symlinks.
/// - When `LinkStrategy::CowOrHardlink` is selected, **zero symlinks** are ever created:
///   1. On Unix (macOS APFS, Linux Btrfs/XFS), attempts `reflink_copy::reflink` (true CoW).
///   2. If reflink is unavailable and `src` is read-only (such as an immutable CAS entry),
///      attempts `std::fs::hard_link`. Hardlinks share an inode, so read-only permissions are
///      required to prevent edits to a projected file from silently mutating the CAS for other
///      projects (note: editors that unlink-and-replace on save break the hardlink safely).
///   3. Otherwise falls back to `std::fs::copy`, ensuring writable source files are never
///      mutated through a shared inode.
pub fn materialize_tree(
    src: &Path,
    dst: &Path,
    strategy: LinkStrategy,
) -> IrResult<MaterializeStats> {
    let mut stats = MaterializeStats::default();

    if strategy == LinkStrategy::Symlink {
        let canonical_src = std::fs::canonicalize(src)?;
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        remove_existing_path(dst)?;
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&canonical_src, dst)?;
            stats.symlinks_created += 1;
            return Ok(stats);
        }
        #[cfg(windows)]
        {
            if canonical_src.is_dir() {
                std::os::windows::fs::symlink_dir(&canonical_src, dst)?;
            } else {
                std::os::windows::fs::symlink_file(&canonical_src, dst)?;
            }
            stats.symlinks_created += 1;
            return Ok(stats);
        }
    }

    materialize_cow_recursive(src, dst, &mut stats)?;
    Ok(stats)
}

/// Recursively marks all files in `path` as read-only so immutable CAS entries can be safely
/// hardlinked without risk of write-through corruption.
pub fn mark_tree_readonly(path: &Path) -> IrResult<()> {
    if path.is_dir() {
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            mark_tree_readonly(&entry.path())?;
        }
    } else {
        let mut perms = std::fs::metadata(path)?.permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(path, perms)?;
    }
    Ok(())
}

fn materialize_cow_recursive(src: &Path, dst: &Path, stats: &mut MaterializeStats) -> IrResult<()> {
    if src.is_dir() {
        std::fs::create_dir_all(dst)?;
        let mut entries: Vec<_> = std::fs::read_dir(src)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let child_src = entry.path();
            let child_dst = dst.join(entry.file_name());
            materialize_cow_recursive(&child_src, &child_dst, stats)?;
        }
    } else {
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        remove_existing_path(dst)?;

        // On Windows NTFS, skip untested ReFS reflink assumptions and go straight to read-only hard_link -> copy.
        #[cfg(not(windows))]
        {
            if reflink_copy::reflink(src, dst).is_ok() {
                stats.files_reflinked += 1;
                return Ok(());
            }
        }

        let src_is_readonly = std::fs::metadata(src)?.permissions().readonly();
        if src_is_readonly && std::fs::hard_link(src, dst).is_ok() {
            stats.files_hardlinked += 1;
        } else {
            std::fs::copy(src, dst)?;
            stats.files_copied += 1;
        }
    }
    Ok(())
}

fn remove_existing_path(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || meta.is_file() {
                // On Windows, read-only files must have readonly cleared before removal.
                #[cfg(windows)]
                if meta.is_file() && meta.permissions().readonly() {
                    let mut perms = meta.permissions();
                    perms.set_readonly(false);
                    let _ = std::fs::set_permissions(path, perms);
                }
                std::fs::remove_file(path)
            } else {
                std::fs::remove_dir_all(path)
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Computes a deterministic SHA-256 digest (`sha256:<hex>`) over a file or sorted directory tree.
pub fn sha256_path(path: &Path) -> IrResult<String> {
    let mut hasher = Sha256::new();
    hash_path_recursive(path, path, &mut hasher)?;
    let digest = hasher.finalize();
    Ok(format!("sha256:{}", hex_encode(&digest)))
}

fn hash_path_recursive(root: &Path, current: &Path, hasher: &mut Sha256) -> IrResult<()> {
    if current.is_dir() {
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

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn cow_or_hardlink_materializes_tree_with_zero_symlinks_and_matching_digest() {
        let root = tempdir().unwrap();
        let src = root.path().join("cas-skill");
        let dst = root.path().join("vscode-skill");

        std::fs::create_dir_all(src.join("references")).unwrap();
        std::fs::write(src.join("SKILL.md"), "---\nname: demo\n---\n").unwrap();
        std::fs::write(src.join("references/guide.md"), "Guide content").unwrap();

        let stats = materialize_tree(&src, &dst, LinkStrategy::CowOrHardlink).unwrap();
        assert_eq!(stats.symlinks_created, 0);
        assert_eq!(
            stats.files_reflinked + stats.files_hardlinked + stats.files_copied,
            2
        );

        assert!(
            !std::fs::symlink_metadata(&dst)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            !std::fs::symlink_metadata(dst.join("SKILL.md"))
                .unwrap()
                .file_type()
                .is_symlink()
        );

        assert_eq!(sha256_path(&src).unwrap(), sha256_path(&dst).unwrap());
    }

    #[test]
    fn cow_or_hardlink_prevents_write_through_to_writable_source() {
        let root = tempdir().unwrap();
        let src = root.path().join("local-skill");
        let dst = root.path().join("projected-skill");

        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("SKILL.md"), "original content\n").unwrap();

        materialize_tree(&src, &dst, LinkStrategy::CowOrHardlink).unwrap();

        // Editing the projected file must never mutate the source file.
        std::fs::write(dst.join("SKILL.md"), "edited in target\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(src.join("SKILL.md")).unwrap(),
            "original content\n"
        );
    }

    #[test]
    fn cow_or_hardlink_allows_hardlinking_readonly_cas_files() {
        let root = tempdir().unwrap();
        let src = root.path().join("cas-entry");
        let dst = root.path().join("projected-entry");

        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("SKILL.md"), "immutable cas\n").unwrap();
        mark_tree_readonly(&src).unwrap();

        let stats = materialize_tree(&src, &dst, LinkStrategy::CowOrHardlink).unwrap();
        assert_eq!(stats.symlinks_created, 0);
        assert_eq!(
            stats.files_reflinked + stats.files_hardlinked + stats.files_copied,
            1
        );
        assert!(
            std::fs::metadata(dst.join("SKILL.md"))
                .unwrap()
                .permissions()
                .readonly()
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_canonicalizes_relative_source_path() {
        let root = tempdir().unwrap();
        let src = root.path().join("local-skills").join("demo");
        let dst = root
            .path()
            .join("nested")
            .join("deep")
            .join(".claude")
            .join("skills")
            .join("demo");

        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("SKILL.md"), "hello relative\n").unwrap();

        // Construct a path containing `..` to simulate non-canonical input.
        let non_canonical = src.join("..").join("demo");
        let stats = materialize_tree(&non_canonical, &dst, LinkStrategy::Symlink).unwrap();
        assert_eq!(stats.symlinks_created, 1);

        let link_target = std::fs::read_link(&dst).unwrap();
        assert!(link_target.is_absolute());
        assert_eq!(
            std::fs::read_to_string(dst.join("SKILL.md")).unwrap(),
            "hello relative\n"
        );
    }
}
