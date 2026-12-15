use std::process::Command;
use tempfile::tempdir;

fn ir_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ir")
}

#[test]
fn end_to_end_init_sync_frozen_and_doctor() {
    let dir = tempdir().unwrap();

    // 1. `ir init`
    let init = Command::new(ir_bin())
        .args(["--project-dir", dir.path().to_str().unwrap(), "init"])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "init stderr: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert!(dir.path().join("infra-red.toml").exists());
    let gitignore = std::fs::read_to_string(dir.path().join(".gitignore")).unwrap();
    assert!(gitignore.contains(".infrared/"));

    // 2. `ir sync`
    let sync = Command::new(ir_bin())
        .args(["--project-dir", dir.path().to_str().unwrap(), "sync"])
        .output()
        .unwrap();
    assert!(
        sync.status.success(),
        "sync stderr: {}",
        String::from_utf8_lossy(&sync.stderr)
    );
    assert!(dir.path().join("infra-red.lock").exists());
    assert!(dir.path().join(".mcp.json").exists());
    assert!(dir.path().join(".codex/config.toml").exists());
    assert!(dir.path().join(".agents/mcp_config.json").exists());
    assert!(dir.path().join(".vscode/mcp.json").exists());
    assert!(dir.path().join(".cursor/mcp.json").exists());

    // 3. `ir sync --frozen` succeeds against matching lockfile and documents digest-only scope
    let frozen = Command::new(ir_bin())
        .args([
            "--project-dir",
            dir.path().to_str().unwrap(),
            "sync",
            "--frozen",
        ])
        .output()
        .unwrap();
    assert!(
        frozen.status.success(),
        "frozen stderr: {}",
        String::from_utf8_lossy(&frozen.stderr)
    );
    assert!(
        String::from_utf8_lossy(&frozen.stdout).contains("Verified infra-red.lock manifest digest")
    );

    // 4. `ir doctor --strict` succeeds on a clean workspace and labels token estimate as heuristic
    let doctor = Command::new(ir_bin())
        .args([
            "--project-dir",
            dir.path().to_str().unwrap(),
            "doctor",
            "--strict",
        ])
        .output()
        .unwrap();
    assert!(doctor.status.success());
    let doctor_out = String::from_utf8_lossy(&doctor.stdout);
    assert!(doctor_out.contains("Infra-Red Doctor Audit"));
    assert!(doctor_out.contains("heuristic"));
}

#[test]
fn frozen_sync_ignores_local_overlay_and_fails_on_manifest_drift() {
    let dir = tempdir().unwrap();

    let init = Command::new(ir_bin())
        .args(["--project-dir", dir.path().to_str().unwrap(), "init"])
        .output()
        .unwrap();
    assert!(init.status.success());

    let sync = Command::new(ir_bin())
        .args(["--project-dir", dir.path().to_str().unwrap(), "sync"])
        .output()
        .unwrap();
    assert!(sync.status.success());

    // Adding a gitignored `infra-red.local.toml` must NOT break `ir sync --frozen`.
    std::fs::write(
        dir.path().join("infra-red.local.toml"),
        "[env]\ndefault_runtime = \"codex\"\n",
    )
    .unwrap();

    let frozen_with_overlay = Command::new(ir_bin())
        .args([
            "--project-dir",
            dir.path().to_str().unwrap(),
            "sync",
            "--frozen",
        ])
        .output()
        .unwrap();
    assert!(
        frozen_with_overlay.status.success(),
        "frozen with overlay stderr: {}",
        String::from_utf8_lossy(&frozen_with_overlay.stderr)
    );

    // Modifying committed `infra-red.toml` MUST fail `ir sync --frozen`.
    let mut manifest = std::fs::read_to_string(dir.path().join("infra-red.toml")).unwrap();
    manifest.push_str(
        "\n[mcp.memory]\nsource = \"npm:@modelcontextprotocol/server-memory\"\ntransport = \"stdio\"\ncommand = \"npx\"\n",
    );
    std::fs::write(dir.path().join("infra-red.toml"), manifest).unwrap();

    let frozen_fail = Command::new(ir_bin())
        .args([
            "--project-dir",
            dir.path().to_str().unwrap(),
            "sync",
            "--frozen",
        ])
        .output()
        .unwrap();
    assert!(!frozen_fail.status.success());
    assert!(String::from_utf8_lossy(&frozen_fail.stderr).contains("lockfile drift"));
}

#[test]
fn sync_profile_filters_projected_servers() {
    let dir = tempdir().unwrap();
    std::fs::write(
        dir.path().join("infra-red.toml"),
        r#"
[project]
name = "profile-demo"
schema_version = 1

[mcp.memory]
source = "npm:@modelcontextprotocol/server-memory"
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-memory"]

[mcp.github]
source = "npm:@modelcontextprotocol/server-github"
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]

[profiles.minimal]
mcp = ["memory"]

[targets]
enabled = ["claude-code"]
"#,
    )
    .unwrap();

    let sync = Command::new(ir_bin())
        .args([
            "--project-dir",
            dir.path().to_str().unwrap(),
            "sync",
            "--profile",
            "minimal",
        ])
        .output()
        .unwrap();
    assert!(
        sync.status.success(),
        "sync --profile stderr: {}",
        String::from_utf8_lossy(&sync.stderr)
    );

    let mcp_json = std::fs::read_to_string(dir.path().join(".mcp.json")).unwrap();
    assert!(mcp_json.contains("memory"));
    assert!(!mcp_json.contains("github"));
}

#[test]
fn cli_drift_protects_existing_and_hand_edited_configs_and_doctor_strict_gates_ci() {
    let dir = tempdir().unwrap();
    std::fs::write(
        dir.path().join(".mcp.json"),
        "{\"mcpServers\": {\"hand-written\": {}}}\n",
    )
    .unwrap();

    let init = Command::new(ir_bin())
        .args(["--project-dir", dir.path().to_str().unwrap(), "init"])
        .output()
        .unwrap();
    assert!(init.status.success());

    // First sync without `--force` must NOT clobber pre-existing `.mcp.json`.
    let first_sync = Command::new(ir_bin())
        .args(["--project-dir", dir.path().to_str().unwrap(), "sync"])
        .output()
        .unwrap();
    assert!(first_sync.status.success());
    assert!(
        std::fs::read_to_string(dir.path().join(".mcp.json"))
            .unwrap()
            .contains("hand-written")
    );

    // Syncing with `--force` takes ownership of `.mcp.json`.
    let force_sync = Command::new(ir_bin())
        .args([
            "--project-dir",
            dir.path().to_str().unwrap(),
            "sync",
            "--force",
        ])
        .output()
        .unwrap();
    assert!(force_sync.status.success());
    assert!(
        !std::fs::read_to_string(dir.path().join(".mcp.json"))
            .unwrap()
            .contains("hand-written")
    );

    // Hand-editing `.mcp.json` afterwards causes `ir doctor --strict` to fail.
    std::fs::write(
        dir.path().join(".mcp.json"),
        "{\"mcpServers\": {\"manual-drift\": {}}}\n",
    )
    .unwrap();

    let doctor_fail = Command::new(ir_bin())
        .args([
            "--project-dir",
            dir.path().to_str().unwrap(),
            "doctor",
            "--strict",
        ])
        .output()
        .unwrap();
    assert!(!doctor_fail.status.success());
    assert!(String::from_utf8_lossy(&doctor_fail.stdout).contains("[DRIFT]"));
}

#[test]
fn end_to_end_migrate_trust_sync_and_exec_mcp() {
    let dir = tempdir().unwrap();

    #[cfg(unix)]
    let (cmd_name, cmd_args) = (
        "sh",
        r#"["-c", "printf '%s|%s' \"$GITHUB_TOKEN\" \"$1\"", "sh", "--token=hf_argsecret123"]"#,
    );
    #[cfg(not(unix))]
    let (cmd_name, cmd_args) = ("npx", r#"["-y", "@modelcontextprotocol/server-github"]"#);

    std::fs::write(
        dir.path().join(".mcp.json"),
        format!(
            r#"{{
                "mcpServers": {{
                    "github": {{
                        "command": "{cmd_name}",
                        "args": {cmd_args},
                        "env": {{
                            "GITHUB_TOKEN": "ghp_supersecret12345"
                        }}
                    }}
                }}
            }}"#
        ),
    )
    .unwrap();

    // 1. `ir migrate` scrubs plaintext token into logical key
    let migrate = Command::new(ir_bin())
        .args(["--project-dir", dir.path().to_str().unwrap(), "migrate"])
        .output()
        .unwrap();
    assert!(
        migrate.status.success(),
        "migrate stderr: {}",
        String::from_utf8_lossy(&migrate.stderr)
    );
    let stdout = String::from_utf8_lossy(&migrate.stdout);
    assert!(stdout.contains("Migrated 1 server(s)"));
    assert!(stdout.contains("ir secret set github/github_token"));

    let manifest = std::fs::read_to_string(dir.path().join("infra-red.toml")).unwrap();
    assert!(!manifest.contains("ghp_supersecret12345"));
    assert!(manifest.contains("github/github_token"));

    // 2. `ir doctor --strict` catches the remaining plaintext secret in `.mcp.json`
    let doctor_before = Command::new(ir_bin())
        .args([
            "--project-dir",
            dir.path().to_str().unwrap(),
            "doctor",
            "--strict",
        ])
        .output()
        .unwrap();
    assert!(!doctor_before.status.success());
    assert!(String::from_utf8_lossy(&doctor_before.stdout).contains("[SECRET]"));

    // 3. `ir sync --force` rewrites `.mcp.json` cleanly with `ir exec-mcp github` trampoline
    let sync = Command::new(ir_bin())
        .args([
            "--project-dir",
            dir.path().to_str().unwrap(),
            "sync",
            "--force",
        ])
        .output()
        .unwrap();
    assert!(
        sync.status.success(),
        "sync stderr: {}",
        String::from_utf8_lossy(&sync.stderr)
    );
    let mcp_json = std::fs::read_to_string(dir.path().join(".mcp.json")).unwrap();
    assert!(!mcp_json.contains("ghp_supersecret12345"));
    assert!(mcp_json.contains("exec-mcp"));

    // 4. `ir secret set` must reject `--value` CLI flag (no argv secret leaks)
    let bad_set = Command::new(ir_bin())
        .args([
            "--project-dir",
            dir.path().to_str().unwrap(),
            "secret",
            "set",
            "github/github_token",
            "--value",
            "ghp_supersecret12345",
        ])
        .output()
        .unwrap();
    assert!(!bad_set.status.success());

    // 5. `ir exec-mcp github` refuses to run untrusted server before `ir trust github`
    let untrusted_exec = Command::new(ir_bin())
        .env("IR_SECRET_GITHUB_GITHUB_TOKEN", "ghp_supersecret12345")
        .args([
            "--project-dir",
            dir.path().to_str().unwrap(),
            "exec-mcp",
            "github",
        ])
        .output()
        .unwrap();
    assert!(!untrusted_exec.status.success());
    assert!(String::from_utf8_lossy(&untrusted_exec.stderr).contains("ir trust"));

    // 6. `ir trust github` authorizes the command + declared secret allowlist
    let trust_out = Command::new(ir_bin())
        .args([
            "--project-dir",
            dir.path().to_str().unwrap(),
            "trust",
            "github",
        ])
        .output()
        .unwrap();
    assert!(
        trust_out.status.success(),
        "trust stderr: {}",
        String::from_utf8_lossy(&trust_out.stderr)
    );

    // 7. `ir exec-mcp github` injects CI env secret and expands scrubbed CLI arg secret
    #[cfg(unix)]
    {
        assert!(!manifest.contains("hf_argsecret123"));
        let exec_out = Command::new(ir_bin())
            .env("IR_SECRET_GITHUB_GITHUB_TOKEN", "ghp_supersecret12345")
            .env("IR_SECRET_GITHUB_ARG_SECRET_3", "hf_argsecret123")
            .args([
                "--project-dir",
                dir.path().to_str().unwrap(),
                "exec-mcp",
                "github",
            ])
            .output()
            .unwrap();
        assert!(
            exec_out.status.success(),
            "exec-mcp stderr: {}",
            String::from_utf8_lossy(&exec_out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&exec_out.stdout),
            "ghp_supersecret12345|--token=hf_argsecret123"
        );
    }
}
