//! CoW reflink / hardlink / copy materialization ladder (`IR-103`).

use ir_core::IrResult;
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

    ensure_no_symlinks(src)?;
    remove_existing_path(dst)?;
    materialize_cow_recursive(src, dst, &mut stats)?;
    Ok(stats)
}

/// Recursively marks all files in `path` as read-only so immutable CAS entries can be safely
/// hardlinked without risk of write-through corruption.
pub fn mark_tree_readonly(path: &Path) -> IrResult<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(ir_core::IrError::Other(anyhow::anyhow!(
            "refusing to modify permissions through symlink {}",
            path.display()
        )));
    }
    if meta.is_dir() {
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            mark_tree_readonly(&entry.path())?;
        }
    } else {
        let mut perms = meta.permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(path, perms)?;
    }
    Ok(())
}

pub(crate) fn ensure_no_symlinks(src: &Path) -> IrResult<()> {
    let meta = std::fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return Err(ir_core::IrError::Other(anyhow::anyhow!(
            "refusing to traverse symlink {} under LinkStrategy::CowOrHardlink",
            src.display()
        )));
    }
    if meta.is_dir() {
        for entry in std::fs::read_dir(src)? {
            let entry = entry?;
            ensure_no_symlinks(&entry.path())?;
        }
    }
    Ok(())
}

fn materialize_cow_recursive(src: &Path, dst: &Path, stats: &mut MaterializeStats) -> IrResult<()> {
    let meta = std::fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return Err(ir_core::IrError::Other(anyhow::anyhow!(
            "refusing to traverse symlink {} under LinkStrategy::CowOrHardlink",
            src.display()
        )));
    }
    if meta.is_dir() {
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

        let src_is_readonly = meta.permissions().readonly();
        if src_is_readonly && std::fs::hard_link(src, dst).is_ok() {
            stats.files_hardlinked += 1;
        } else {
            std::fs::copy(src, dst)?;
            stats.files_copied += 1;
        }
    }
    Ok(())
}

pub(crate) fn clear_readonly_recursive(path: &Path) {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return;
        }
        if meta.is_dir() {
            if let Ok(entries) = std::fs::read_dir(path) {
                for entry in entries.flatten() {
                    clear_readonly_recursive(&entry.path());
                }
            }
        } else if meta.permissions().readonly() {
            let mut perms = meta.permissions();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                perms.set_mode(perms.mode() | 0o200);
            }
            #[cfg(not(unix))]
            {
                perms.set_readonly(false);
            }
            let _ = std::fs::set_permissions(path, perms);
        }
    }
}

pub(crate) fn remove_existing_path(path: &Path) -> std::io::Result<()> {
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
                #[cfg(windows)]
                clear_readonly_recursive(path);
                std::fs::remove_dir_all(path)
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}
