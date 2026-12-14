//! Atomic filesystem write helpers shared across workspace crates.

use std::io::Write;
use std::path::Path;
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
