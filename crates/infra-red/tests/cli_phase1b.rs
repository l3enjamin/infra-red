use std::process::Command;
use tempfile::tempdir;

fn ir_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ir")
}

fn run_ir(
    project_dir: &std::path::Path,
    cas_dir: &std::path::Path,
    args: &[&str],
) -> std::process::Output {
    Command::new(ir_bin())
        .arg("--project-dir")
        .arg(project_dir)
        .args(args)
        .env("IR_CAS_DIR", cas_dir)
        .output()
        .expect("failed to execute ir binary")
}

#[test]
fn cli_add_path_and_git_skill_sync_frozen_and_remove() {
    let workspace = tempdir().unwrap();
    let project = workspace.path().join("project");
    let cas_dir = workspace.path().join("cas");
    std::fs::create_dir_all(&project).unwrap();

    // 1. ir init
    let out = run_ir(&project, &cas_dir, &["init"]);
    assert!(
        out.status.success(),
        "ir init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Create a local skill and add via `path:`
    let local_skill = project.join("skills/local-audit");
    std::fs::create_dir_all(&local_skill).unwrap();
    std::fs::write(
        local_skill.join("SKILL.md"),
        "---\nname: local-audit\ndescription: Local audit skill for testing.\n---\n# Local Audit\n",
    )
    .unwrap();

    let out = run_ir(&project, &cas_dir, &["add", "path:skills/local-audit"]);
    assert!(
        out.status.success(),
        "ir add path: failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 3. Create a local git repo with a subdir skill and add via `git:...#sha=<40hex>&subdir=...`
    let git_repo = workspace.path().join("upstream-repo");
    let git_skill = git_repo.join("skills/remote-helper");
    std::fs::create_dir_all(&git_skill).unwrap();
    std::fs::write(
        git_skill.join("SKILL.md"),
        "---\nname: remote-helper\ndescription: Git fetched skill.\n---\n# Remote Helper\n",
    )
    .unwrap();

    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&git_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["config", "user.email", "test@example.com"])
            .current_dir(&git_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["config", "user.name", "Test"])
            .current_dir(&git_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["add", "."])
            .current_dir(&git_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["commit", "-q", "-m", "initial"])
            .current_dir(&git_repo)
            .status()
            .unwrap()
            .success()
    );

    let rev_out = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&git_repo)
        .output()
        .unwrap();
    let sha = String::from_utf8(rev_out.stdout)
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(sha.len(), 40);

    let git_spec = format!(
        "git:file://{}#rev={sha}&subdir=skills/remote-helper",
        git_repo.display()
    );
    let out = run_ir(&project, &cas_dir, &["add", &git_spec]);
    assert!(
        out.status.success(),
        "ir add git: failed: {}\nstdout: {}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );

    // 4. ir sync & ir sync --frozen should succeed and project both skills
    let out = run_ir(&project, &cas_dir, &["sync"]);
    assert!(
        out.status.success(),
        "ir sync failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(project.join(".claude/skills/local-audit/SKILL.md").exists());
    assert!(
        project
            .join(".claude/skills/remote-helper/SKILL.md")
            .exists()
    );

    let out = run_ir(&project, &cas_dir, &["sync", "--frozen"]);
    assert!(
        out.status.success(),
        "ir sync --frozen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("2 CAS artifact integrity digest(s)"));

    // 5. Tamper with CAS object and verify `ir sync --frozen` fails
    let objects_dir = cas_dir.join("objects");
    let first_obj = std::fs::read_dir(&objects_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let tampered_file = first_obj.join("SKILL.md");
    let mut perms = std::fs::metadata(&tampered_file).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    {
        perms.set_readonly(false);
    }
    std::fs::set_permissions(&tampered_file, perms).unwrap();
    std::fs::write(&tampered_file, "TAMPERED").unwrap();

    let out = run_ir(&project, &cas_dir, &["sync", "--frozen"]);
    assert!(
        !out.status.success(),
        "ir sync --frozen unexpectedly passed after CAS tampering"
    );

    // 6. ir remove removes skill from manifest and lockfile
    let out = run_ir(&project, &cas_dir, &["remove", "skill:remote-helper"]);
    assert!(
        out.status.success(),
        "ir remove failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let manifest_text = std::fs::read_to_string(project.join("infra-red.toml")).unwrap();
    assert!(!manifest_text.contains("remote-helper"));
}

#[test]
fn cli_trust_plugin_quarantines_hooks_until_approved() {
    let workspace = tempdir().unwrap();
    let project = workspace.path().join("project");
    let cas_dir = workspace.path().join("cas");
    std::fs::create_dir_all(&project).unwrap();

    let out = run_ir(&project, &cas_dir, &["init"]);
    assert!(out.status.success());

    let plugin_dir = project.join("plugins/guard-plugin");
    std::fs::create_dir_all(plugin_dir.join(".claude-plugin")).unwrap();
    std::fs::write(
        plugin_dir.join(".claude-plugin/plugin.json"),
        r#"{"name":"guard-plugin","version":"1.0.0","hooks":{"PreToolUse":[{"command":"echo guard"}]}}"#,
    )
    .unwrap();

    let out = run_ir(&project, &cas_dir, &["add", "path:plugins/guard-plugin"]);
    assert!(
        out.status.success(),
        "ir add plugin failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Sync before trust: plugin must be quarantined and not materialized
    let out = run_ir(&project, &cas_dir, &["sync"]);
    assert!(out.status.success());
    let sync_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(sync_stdout.contains("Quarantined plugin `guard-plugin`"));
    assert!(!project.join(".claude/plugins/guard-plugin").exists());

    // Trust the plugin
    let out = run_ir(&project, &cas_dir, &["trust", "plugin:guard-plugin"]);
    assert!(
        out.status.success(),
        "ir trust plugin failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Sync after trust: plugin is materialized
    let out = run_ir(&project, &cas_dir, &["sync"]);
    assert!(out.status.success());
    assert!(
        project
            .join(".claude/plugins/guard-plugin/.claude-plugin/plugin.json")
            .exists()
    );
}
