//! Pure-Rust `gix` Git artifact fetcher with mandatory 40-char commit SHA pinning and `subdir` extraction (`IR-108`).

use crate::cas::CasStore;
use crate::linker::ensure_no_symlinks;
use anyhow::Context;
use async_trait::async_trait;
use gix::bstr::ByteSlice;
use ir_core::{ArtifactKind, ArtifactSource, ResolvedArtifact};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::AtomicBool;
use tempfile::tempdir;

/// Parsed `git:<url>#rev=<40-char-sha>[&subdir=<rel>]` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitSpec {
    pub url: String,
    pub rev: String,
    pub subdir: Option<String>,
}

/// Parses a `git:` artifact spec and enforces 40-char hex commit SHA pinning.
///
/// Supported forms:
/// - `git:https://github.com/org/repo.git#rev=<40-hex>&subdir=skills/audit`
/// - `git:file:///path/to/repo#rev=<40-hex>`
/// - `git:https://github.com/org/repo.git@<40-hex>`
pub fn parse_git_spec(spec: &str) -> anyhow::Result<GitSpec> {
    let raw = spec.strip_prefix("git:").unwrap_or(spec);
    let (url_part, rev, subdir) = if let Some((base, fragment)) = raw.split_once('#') {
        let mut found_rev = None;
        let mut found_subdir = None;
        for pair in fragment.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                match k {
                    "rev" => found_rev = Some(v.to_string()),
                    "subdir" if !v.is_empty() => found_subdir = Some(v.to_string()),
                    _ => {}
                }
            } else if found_rev.is_none() && !pair.is_empty() {
                found_rev = Some(pair.to_string());
            }
        }
        (base.to_string(), found_rev, found_subdir)
    } else if let Some((base, rev)) = raw.rsplit_once('@')
        && is_full_commit_sha(rev)
    {
        (base.to_string(), Some(rev.to_string()), None)
    } else {
        (raw.to_string(), None, None)
    };

    let rev = rev.ok_or_else(|| {
        anyhow::anyhow!(
            "git spec `{spec}` must pin a 40-character commit SHA (e.g. `#rev=<40-hex-sha>`)"
        )
    })?;
    if !is_full_commit_sha(&rev) {
        anyhow::bail!(
            "git revision `{rev}` must be a pinned 40-character hex commit SHA (mutable branches/tags are rejected)"
        );
    }

    if let Some(sub) = &subdir {
        validate_relative_subdir(sub)?;
    }

    Ok(GitSpec {
        url: url_part,
        rev,
        subdir,
    })
}

fn is_full_commit_sha(rev: &str) -> bool {
    rev.len() == 40 && rev.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_relative_subdir(subdir: &str) -> anyhow::Result<()> {
    let path = Path::new(subdir);
    if path.is_absolute() {
        anyhow::bail!("git subdir `{subdir}` must be relative");
    }
    for comp in path.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                anyhow::bail!("git subdir `{subdir}` must not contain parent or root traversal");
            }
        }
    }
    Ok(())
}

/// Pure-Rust `gix` implementation of [`ArtifactSource`] for `git:` repositories.
#[derive(Debug, Clone)]
pub struct GitArtifactSource {
    kind: ArtifactKind,
}

impl GitArtifactSource {
    pub fn new(kind: ArtifactKind) -> Self {
        Self { kind }
    }
}

#[async_trait]
impl ArtifactSource for GitArtifactSource {
    fn scheme(&self) -> &'static str {
        "git"
    }

    async fn resolve_metadata(&self, spec: &str) -> anyhow::Result<serde_json::Value> {
        let parsed = parse_git_spec(spec)?;
        Ok(serde_json::json!({
            "scheme": "git",
            "url": parsed.url,
            "rev": parsed.rev,
            "subdir": parsed.subdir,
        }))
    }

    async fn fetch_to_cas(&self, spec: &str, cas_root: &Path) -> anyhow::Result<ResolvedArtifact> {
        let parsed = parse_git_spec(spec)?;
        let kind = self.kind;
        let cas_root = cas_root.to_path_buf();
        let spec_owned = spec.to_string();

        tokio::task::spawn_blocking(move || {
            fetch_git_blocking(&spec_owned, &parsed, kind, &cas_root)
        })
        .await
        .context("git fetch task panicked")?
    }
}

fn fetch_git_blocking(
    spec: &str,
    parsed: &GitSpec,
    kind: ArtifactKind,
    cas_root: &Path,
) -> anyhow::Result<ResolvedArtifact> {
    let clone_tmp = tempdir().context("failed to create temporary git clone dir")?;
    let clone_dir = clone_tmp.path().join("repo");

    let mut prepare = gix::prepare_clone(parsed.url.as_str(), &clone_dir)
        .with_context(|| format!("failed to prepare gix clone for `{}`", parsed.url))?
        .with_revision(Some(parsed.rev.as_bytes().as_bstr()))
        .map_err(|e| anyhow::anyhow!("invalid git revision `{}`: {e}", parsed.rev))?;

    let interrupt = AtomicBool::new(false);
    let (mut checkout, _fetch_outcome) = prepare
        .fetch_then_checkout(gix::progress::Discard, &interrupt)
        .with_context(|| format!("failed to fetch git repository `{}`", parsed.url))?;
    let (repo, _checkout_outcome) = checkout
        .main_worktree(gix::progress::Discard, &interrupt)
        .with_context(|| format!("failed to checkout pinned commit `{}`", parsed.rev))?;

    let checked_out = repo
        .head_id()
        .context("failed to read checked-out HEAD commit")?;
    if !checked_out
        .to_hex()
        .to_string()
        .eq_ignore_ascii_case(&parsed.rev)
    {
        anyhow::bail!(
            "checked-out commit `{}` does not match pinned revision `{}`",
            checked_out,
            parsed.rev
        );
    }

    let source_dir: PathBuf = match &parsed.subdir {
        Some(sub) => {
            let candidate = clone_dir.join(sub);
            if !candidate.exists() {
                anyhow::bail!(
                    "subdir `{sub}` does not exist in `{}` at `{}`",
                    parsed.url,
                    parsed.rev
                );
            }
            let canonical_root = std::fs::canonicalize(&clone_dir)?;
            let canonical_sub = std::fs::canonicalize(&candidate)?;
            if !canonical_sub.starts_with(&canonical_root) {
                anyhow::bail!("subdir `{sub}` escapes repository root");
            }
            canonical_sub
        }
        None => {
            // Strip `.git` metadata before ingesting into the CAS.
            let dot_git = clone_dir.join(".git");
            if dot_git.exists() {
                std::fs::remove_dir_all(&dot_git)?;
            }
            clone_dir.clone()
        }
    };

    ensure_no_symlinks(&source_dir)?;
    let cas = CasStore::at_root(cas_root);
    let (integrity_sha256, cas_path) = cas.ingest_dir(&source_dir)?;

    Ok(ResolvedArtifact {
        id: spec.to_string(),
        kind,
        version: semver::Version::new(0, 0, 0),
        integrity_sha256,
        cas_path,
    })
}
