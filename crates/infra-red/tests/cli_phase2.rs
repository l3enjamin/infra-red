use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

fn ir_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ir")
}

fn write_executable_stub(path: &Path, script: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).unwrap();
    }
}

#[test]
fn cli_venv_initializes_infrared_layout_and_gitignore() {
    let dir = tempdir().unwrap();

    let out = Command::new(ir_bin())
        .args(["--project-dir"])
        .arg(dir.path())
        .arg("venv")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ir venv failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let env_root = dir.path().join(".infrared");
    assert!(env_root.join("env.toml").is_file());
    assert!(env_root.join("config/claude").is_dir());
    assert!(env_root.join("config/codex").is_dir());
    assert!(env_root.join("config/agy").is_dir());
    assert!(env_root.join("state/sessions").is_dir());
    assert!(env_root.join("bin").is_dir());

    let gitignore = fs::read_to_string(dir.path().join(".gitignore")).unwrap();
    assert!(gitignore.lines().any(|l| l.trim() == ".infrared/"));
}

#[cfg(unix)]
#[test]
fn cli_run_isolates_two_repos_and_applies_profile_env() {
    let repo_a = tempdir().unwrap();
    let repo_b = tempdir().unwrap();

    fs::write(
        repo_a.path().join("infra-red.toml"),
        r#"[project]
name = "repo-a"
schema_version = 1

[env]
default_runtime = "claude"

[runtimes.claude]
mode = "venv"

[mcp.github]
source = "registry:io.github.github/github-mcp-server@1.0.0"
transport = "stdio"
command = "echo"

[profiles.minimal]
mcp = ["github"]
skills = []
sandbox = "strict"
"#,
    )
    .unwrap();

    fs::write(
        repo_b.path().join("infra-red.toml"),
        r#"[project]
name = "repo-b"
schema_version = 1

[runtimes.codex]
mode = "venv"
"#,
    )
    .unwrap();

    let dump_a = repo_a.path().join("env-a.txt");
    let dump_b = repo_b.path().join("env-b.txt");

    write_executable_stub(
        &repo_a.path().join(".infrared/bin/claude"),
        &format!(
            "#!/bin/sh\nprintf 'CLAUDE_CONFIG_DIR=%s\nIR_PROFILE=%s\nIR_PROFILE_MCP=%s\nIR_SANDBOX_PROFILE=%s\nARGS=%s\n' \"$CLAUDE_CONFIG_DIR\" \"$IR_PROFILE\" \"$IR_PROFILE_MCP\" \"$IR_SANDBOX_PROFILE\" \"$*\" > \"{}\"\n",
            dump_a.display()
        ),
    );
    write_executable_stub(
        &repo_b.path().join(".infrared/bin/codex"),
        &format!(
            "#!/bin/sh\nprintf 'CODEX_HOME=%s\nIR_RUNTIME=%s\n' \"$CODEX_HOME\" \"$IR_RUNTIME\" > \"{}\"\n",
            dump_b.display()
        ),
    );

    let run_a = Command::new(ir_bin())
        .args(["--project-dir"])
        .arg(repo_a.path())
        .args([
            "run",
            "claude",
            "--profile",
            "minimal",
            "--",
            "--flag",
            "val",
        ])
        .output()
        .unwrap();
    assert!(
        run_a.status.success(),
        "ir run repo_a failed: {}",
        String::from_utf8_lossy(&run_a.stderr)
    );

    let run_b = Command::new(ir_bin())
        .args(["--project-dir"])
        .arg(repo_b.path())
        .args(["run", "codex"])
        .output()
        .unwrap();
    assert!(
        run_b.status.success(),
        "ir run repo_b failed: {}",
        String::from_utf8_lossy(&run_b.stderr)
    );

    let captured_a = fs::read_to_string(&dump_a).unwrap();
    assert!(captured_a.contains(".infrared/config/claude"));
    assert!(captured_a.contains("IR_PROFILE=minimal"));
    assert!(captured_a.contains("IR_PROFILE_MCP=github"));
    assert!(captured_a.contains("IR_SANDBOX_PROFILE=strict"));
    assert!(captured_a.contains("ARGS=--flag val"));

    let captured_b = fs::read_to_string(&dump_b).unwrap();
    assert!(captured_b.contains(".infrared/config/codex"));
    assert!(captured_b.contains("IR_RUNTIME=codex"));
    assert!(!captured_b.contains(&repo_a.path().to_string_lossy().to_string()));

    // Session records exist in each repo's .infrared/state/sessions.
    let sessions_a: Vec<_> = fs::read_dir(repo_a.path().join(".infrared/state/sessions"))
        .unwrap()
        .collect();
    let sessions_b: Vec<_> = fs::read_dir(repo_b.path().join(".infrared/state/sessions"))
        .unwrap()
        .collect();
    assert_eq!(sessions_a.len(), 1);
    assert_eq!(sessions_b.len(), 1);

    // Unknown profile must fail.
    let bad_profile = Command::new(ir_bin())
        .args(["--project-dir"])
        .arg(repo_a.path())
        .args(["run", "claude", "--profile", "nonexistent"])
        .output()
        .unwrap();
    assert!(!bad_profile.status.success());
}
