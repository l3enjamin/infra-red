//! Atomic filesystem write and executable discovery helpers shared across workspace crates.

use crate::error::{IrError, IrResult};
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

/// Atomically writes `content` to `path` by creating a temporary file in the same
/// parent directory, flushing it to disk, and renaming it into place.
pub fn write_file_atomic(path: &Path, content: impl AsRef<[u8]>) -> std::io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent)?;

    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(content.as_ref())?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|err| err.error)?;
    Ok(())
}

/// Canonicalizes `path` for display/config persistence, stripping Windows `\\?\` verbatim
/// prefixes while preserving `\\?\UNC\` network paths.
pub fn canonical_display_path(path: &Path) -> PathBuf {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    #[cfg(windows)]
    {
        strip_windows_verbatim_prefix(resolved)
    }
    #[cfg(not(windows))]
    {
        resolved
    }
}

#[cfg(windows)]
fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    if let Some(s) = path.to_str()
        && let Some(stripped) = s.strip_prefix(r"\\?\")
        && !stripped.starts_with(r"UNC\")
    {
        return PathBuf::from(stripped);
    }
    path
}

/// Returns `true` if `path` is an existing regular file (and executable on Unix).
pub fn is_executable_file(path: &Path) -> bool {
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

/// Searches `dir` for an executable named `bin_name` (respecting lowercase `PATHEXT` on Windows).
pub fn find_executable_in_dir(dir: &Path, bin_name: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    let candidates: Vec<PathBuf> = {
        let raw = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
        raw.split(';')
            .filter(|e| !e.trim().is_empty())
            .filter_map(|ext| {
                let norm = ext.trim().trim_start_matches('.').to_ascii_lowercase();
                (!norm.is_empty()).then(|| dir.join(format!("{bin_name}.{norm}")))
            })
            .collect()
    };
    #[cfg(not(windows))]
    let candidates: Vec<PathBuf> = vec![dir.join(bin_name)];

    candidates.into_iter().find(|p| is_executable_file(p))
}

/// Searches `PATH` for an executable named `bin_name`.
pub fn find_executable_on_path(bin_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var).filter(|d| !d.as_os_str().is_empty()) {
        if let Some(found) = find_executable_in_dir(&dir, bin_name) {
            return Some(found);
        }
    }
    None
}

/// Resolves an absolute path to the `ir` executable, failing closed when no executable binary
/// can be found.
pub fn resolve_ir_binary_path(override_path: Option<&Path>) -> IrResult<PathBuf> {
    let env_override = std::env::var("IR_BINARY_PATH").ok();
    let current_exe = std::env::current_exe().ok();
    let path_var = std::env::var_os("PATH");
    resolve_ir_binary_path_with_inputs(
        override_path,
        env_override.as_deref(),
        current_exe.as_deref(),
        path_var.as_deref(),
    )
}

/// Testable core of [`resolve_ir_binary_path`] with explicit inputs.
pub fn resolve_ir_binary_path_with_inputs(
    override_path: Option<&Path>,
    env_override: Option<&str>,
    current_exe: Option<&Path>,
    path_var: Option<&std::ffi::OsStr>,
) -> IrResult<PathBuf> {
    if let Some(explicit) = override_path {
        if !explicit.is_absolute() {
            return Err(IrError::Other(anyhow::anyhow!(
                "ACP binary path must be absolute, got `{}`",
                explicit.display()
            )));
        }
        return Ok(canonical_display_path(explicit));
    }

    if let Some(env_bin) = env_override {
        let trimmed = env_bin.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if !p.is_absolute() {
                return Err(IrError::Other(anyhow::anyhow!(
                    "IR_BINARY_PATH must be an absolute path, got `{trimmed}`"
                )));
            }
            return Ok(canonical_display_path(&p));
        }
    }

    #[cfg(windows)]
    let ir_bin_name = "ir.exe";
    #[cfg(not(windows))]
    let ir_bin_name = "ir";

    if let Some(exe) = current_exe {
        let is_ir = exe
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|stem| {
                #[cfg(windows)]
                {
                    stem.eq_ignore_ascii_case("ir")
                }
                #[cfg(not(windows))]
                {
                    stem == "ir"
                }
            });
        if is_ir && exe.is_absolute() {
            return Ok(canonical_display_path(exe));
        }
    }

    if let Some(path_var) = path_var {
        for dir in std::env::split_paths(path_var).filter(|d| !d.as_os_str().is_empty()) {
            if let Some(found) = find_executable_in_dir(&dir, "ir")
                && found.is_absolute()
            {
                return Ok(canonical_display_path(&found));
            }
        }
    }

    if let Some(exe) = current_exe
        && let Some(parent) = exe.parent()
    {
        let sibling = parent.join(ir_bin_name);
        if is_executable_file(&sibling) && sibling.is_absolute() {
            return Ok(canonical_display_path(&sibling));
        }
        if parent.file_name().and_then(|s| s.to_str()) == Some("deps")
            && let Some(grandparent) = parent.parent()
        {
            let target_bin = grandparent.join(ir_bin_name);
            if is_executable_file(&target_bin) && target_bin.is_absolute() {
                return Ok(canonical_display_path(&target_bin));
            }
        }
    }

    Err(IrError::Other(anyhow::anyhow!(
        "failed to resolve an absolute path for the `ir` executable (set `IR_BINARY_PATH` or place `ir` on PATH)"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn atomic_write_creates_and_replaces_file() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("nested").join("config.toml");

        write_file_atomic(&target, "first = true\n").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "first = true\n");

        write_file_atomic(&target, "second = true\n").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "second = true\n");
    }
}
