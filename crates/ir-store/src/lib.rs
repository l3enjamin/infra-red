//! `ir-store` manages the versioned global content-addressable store (`v1`),
//! Copy-on-Write / hardlink materialization (`IR-103`), and remote artifact fetchers (`IR-108`).

pub mod cas;
pub mod digest;
pub mod git;
pub mod linker;
pub mod registry;

pub use cas::{CAS_DIR_ENV, CasStore};
pub use digest::sha256_path;
pub use git::{GitArtifactSource, GitSpec, parse_git_spec};
pub use linker::{LinkStrategy, MaterializeStats, mark_tree_readonly, materialize_tree};
pub use registry::{
    McpRegistrySource, OFFICIAL_MCP_REGISTRY_URL, RegistryServerRecord, RegistrySpec,
    parse_registry_spec,
};

#[cfg(test)]
mod tests {
    use super::*;
    use ir_core::{ArtifactKind, ArtifactSource};
    use std::process::Command;
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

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

    #[test]
    fn cow_or_hardlink_removes_stale_files_on_re_materialize() {
        let root = tempdir().unwrap();
        let src = root.path().join("skill-v1");
        let dst = root.path().join("projected");

        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("SKILL.md"), "v1\n").unwrap();
        std::fs::write(src.join("obsolete.txt"), "stale\n").unwrap();
        materialize_tree(&src, &dst, LinkStrategy::CowOrHardlink).unwrap();
        assert!(dst.join("obsolete.txt").exists());

        std::fs::remove_file(src.join("obsolete.txt")).unwrap();
        std::fs::write(src.join("SKILL.md"), "v2\n").unwrap();
        materialize_tree(&src, &dst, LinkStrategy::CowOrHardlink).unwrap();
        assert!(!dst.join("obsolete.txt").exists());
        assert_eq!(
            std::fs::read_to_string(dst.join("SKILL.md")).unwrap(),
            "v2\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cow_or_hardlink_rejects_symlinks_and_sha256_avoids_symlink_cycles() {
        let root = tempdir().unwrap();
        let src = root.path().join("skill-with-link");
        let dst = root.path().join("projected");
        let outside = root.path().join("outside.txt");

        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(&outside, "host secret\n").unwrap();
        std::os::unix::fs::symlink(&outside, src.join("leak.txt")).unwrap();
        std::os::unix::fs::symlink(&src, src.join("loop")).unwrap();

        assert!(materialize_tree(&src, &dst, LinkStrategy::CowOrHardlink).is_err());
        assert!(!dst.exists());
        assert!(mark_tree_readonly(&src).is_err());

        // Hashing must not follow symlink cycles or panic.
        let digest = sha256_path(&src).unwrap();
        assert!(digest.starts_with("sha256:"));
    }

    #[test]
    fn cas_store_deduplicates_and_verifies_integrity() {
        let root = tempdir().unwrap();
        let cas = CasStore::at_root(root.path().join("cas/v1"));
        let src = root.path().join("skill-src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("SKILL.md"),
            "---\nname: demo\ndescription: x\n---\n",
        )
        .unwrap();

        let (digest1, path1) = cas.ingest_dir(&src).unwrap();
        let (digest2, path2) = cas.ingest_dir(&src).unwrap();
        assert_eq!(digest1, digest2);
        assert_eq!(path1, path2);
        assert!(
            std::fs::metadata(path1.join("SKILL.md"))
                .unwrap()
                .permissions()
                .readonly()
        );
        CasStore::verify_integrity(&path1, &digest1).unwrap();
        assert!(CasStore::verify_integrity(&path1, "sha256:0000").is_err());
    }

    #[tokio::test]
    async fn gix_fetcher_enforces_sha_pinning_and_extracts_subdir_to_cas() {
        let root = tempdir().unwrap();
        let repo_dir = root.path().join("upstream-repo");
        let cas_root = root.path().join("cas/v1");
        std::fs::create_dir_all(repo_dir.join("skills/rust-audit")).unwrap();
        std::fs::write(
            repo_dir.join("skills/rust-audit/SKILL.md"),
            "---\nname: rust-audit\ndescription: Audits Rust.\n---\n",
        )
        .unwrap();
        std::fs::write(repo_dir.join("README.md"), "root readme").unwrap();

        assert!(
            Command::new("git")
                .args(["init"])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(
            Command::new("git")
                .args(["config", "user.name", "Test"])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(
            Command::new("git")
                .args(["config", "user.email", "test@example.com"])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(
            Command::new("git")
                .args(["add", "."])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .status
                .success()
        );
        assert!(
            Command::new("git")
                .args(["commit", "-m", "init"])
                .current_dir(&repo_dir)
                .output()
                .unwrap()
                .status
                .success()
        );

        let rev_out = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&repo_dir)
            .output()
            .unwrap();
        let sha = String::from_utf8_lossy(&rev_out.stdout).trim().to_string();
        assert_eq!(sha.len(), 40);

        let source = GitArtifactSource::new(ArtifactKind::Skill);
        let repo_url = url::Url::from_directory_path(&repo_dir).unwrap();

        // Reject non-40-char branch ref and parent traversal in subdir.
        assert!(
            source
                .fetch_to_cas(&format!("git:{repo_url}#rev=main"), &cas_root)
                .await
                .is_err()
        );
        assert!(
            source
                .fetch_to_cas(
                    &format!("git:{repo_url}#rev={sha}&subdir=../../etc"),
                    &cas_root
                )
                .await
                .is_err()
        );

        // Fetch pinned SHA + subdir into CAS.
        let spec = format!("git:{repo_url}#rev={sha}&subdir=skills/rust-audit");
        let resolved = source.fetch_to_cas(&spec, &cas_root).await.unwrap();
        assert_eq!(resolved.kind, ArtifactKind::Skill);
        assert!(resolved.cas_path.join("SKILL.md").exists());
        assert!(!resolved.cas_path.join("README.md").exists());
        CasStore::verify_integrity(&resolved.cas_path, &resolved.integrity_sha256).unwrap();
    }

    #[tokio::test]
    async fn mcp_registry_source_fetches_server_json_to_cas() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let body = serde_json::json!({
                "server": {
                    "name": "io.github.github/github-mcp-server",
                    "version": "1.2.3",
                    "description": "GitHub MCP",
                    "packages": [{ "registryType": "npm", "identifier": "@modelcontextprotocol/server-github" }]
                }
            })
            .to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        });

        let root = tempdir().unwrap();
        let cas_root = root.path().join("cas/v1");
        let client = McpRegistrySource::new(format!("http://{addr}"));
        let resolved = client
            .fetch_to_cas(
                "registry:io.github.github/github-mcp-server@1.2.3",
                &cas_root,
            )
            .await
            .unwrap();

        assert_eq!(resolved.id, "io.github.github/github-mcp-server");
        assert_eq!(resolved.version, semver::Version::new(1, 2, 3));
        assert!(resolved.cas_path.join("server.json").exists());
        CasStore::verify_integrity(&resolved.cas_path, &resolved.integrity_sha256).unwrap();
        server_task.await.unwrap();
    }

    #[test]
    fn parse_git_spec_does_not_misparse_ssh_user_at_as_rev() {
        let err = parse_git_spec("git:ssh://git@github.com/org/repo.git").unwrap_err();
        assert!(
            err.to_string()
                .contains("must pin a 40-character commit SHA"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn sha256_path_avoids_boundary_collisions_and_tracks_executable_bit() {
        let root = tempdir().unwrap();
        let tree_a = root.path().join("tree_a");
        let tree_b = root.path().join("tree_b");
        std::fs::create_dir_all(&tree_a).unwrap();
        std::fs::create_dir_all(&tree_b).unwrap();

        std::fs::write(tree_a.join("a"), b"x").unwrap();
        std::fs::write(tree_a.join("b"), b"y").unwrap();
        std::fs::write(tree_b.join("a"), b"x\0b\0y").unwrap();

        assert_ne!(sha256_path(&tree_a).unwrap(), sha256_path(&tree_b).unwrap());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let script_dir = root.path().join("script");
            std::fs::create_dir_all(&script_dir).unwrap();
            let script = script_dir.join("hook.sh");
            std::fs::write(&script, "#!/bin/sh\necho hi\n").unwrap();
            let before = sha256_path(&script_dir).unwrap();
            let mut perms = std::fs::metadata(&script).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&script, perms).unwrap();
            let after = sha256_path(&script_dir).unwrap();
            assert_ne!(before, after);
        }
    }

    #[tokio::test]
    async fn gix_fetcher_checks_out_older_pinned_commit_not_head() {
        let root = tempdir().unwrap();
        let repo_dir = root.path().join("two-commit-repo");
        let cas_root = root.path().join("cas/v1");
        std::fs::create_dir_all(&repo_dir).unwrap();
        std::fs::write(repo_dir.join("SKILL.md"), "v1").unwrap();

        for args in [
            vec!["init"],
            vec!["config", "user.name", "Test"],
            vec!["config", "user.email", "test@example.com"],
            vec!["add", "."],
            vec!["commit", "-m", "v1"],
        ] {
            assert!(
                Command::new("git")
                    .args(args)
                    .current_dir(&repo_dir)
                    .output()
                    .unwrap()
                    .status
                    .success()
            );
        }

        let rev1_out = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&repo_dir)
            .output()
            .unwrap();
        let sha1 = String::from_utf8_lossy(&rev1_out.stdout).trim().to_string();

        std::fs::write(repo_dir.join("SKILL.md"), "v2").unwrap();
        for args in [vec!["add", "."], vec!["commit", "-m", "v2"]] {
            assert!(
                Command::new("git")
                    .args(args)
                    .current_dir(&repo_dir)
                    .output()
                    .unwrap()
                    .status
                    .success()
            );
        }

        let source = GitArtifactSource::new(ArtifactKind::Skill);
        let repo_url = url::Url::from_directory_path(&repo_dir).unwrap();
        let resolved = source
            .fetch_to_cas(&format!("git:{repo_url}#rev={sha1}"), &cas_root)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(resolved.cas_path.join("SKILL.md")).unwrap(),
            "v1"
        );
    }

    #[tokio::test]
    async fn mcp_registry_source_rejects_invalid_semver() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let body = serde_json::json!({
                "server": {
                    "name": "io.github.example/bad-ver",
                    "version": "not-a-semver"
                }
            })
            .to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        });

        let root = tempdir().unwrap();
        let cas_root = root.path().join("cas/v1");
        let client = McpRegistrySource::new(format!("http://{addr}"));
        let err = client
            .fetch_to_cas("registry:io.github.example/bad-ver", &cas_root)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("invalid semver"), "{err}");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn mcp_registry_source_rejects_oversized_response_body() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let oversized_len = 2 * 1024 * 1024 + 128;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {oversized_len}\r\nConnection: close\r\n\r\n"
            );
            let _ = socket.write_all(response.as_bytes()).await;
        });

        let root = tempdir().unwrap();
        let cas_root = root.path().join("cas/v1");
        let client = McpRegistrySource::new(format!("http://{addr}"));
        let err = client
            .fetch_to_cas("registry:io.github.example/oversized", &cas_root)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("exceeds maximum size"), "{err}");
        server_task.await.unwrap();
    }
}
