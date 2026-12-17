use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};

fn write_sample_project(dir: &Path) {
    std::fs::create_dir_all(dir.join("skills/rust-audit")).unwrap();
    std::fs::write(
        dir.join("skills/rust-audit/SKILL.md"),
        "SENTINEL_SKILL_CONTENT_DO_NOT_EXPOSE_IN_CATALOG",
    )
    .unwrap();
    std::fs::write(
        dir.join("infra-red.toml"),
        r#"
[project]
name = "irx-cli-test"

[mcp.github]
source = "npm:@modelcontextprotocol/server-github"
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]
secrets = { GITHUB_TOKEN = "keyring://infra-red/github" }

[skills.rust-audit]
source = "path:skills/rust-audit"
"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("infra-red.lock"),
        r#"
lockfile_version = 1
manifest_digest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

[[package]]
id = "mcp:github"
kind = "mcp-server"
version = "1.0.0"
source = "npm:@modelcontextprotocol/server-github"
integrity = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
"#,
    )
    .unwrap();
}

#[test]
fn irx_help_and_serve_mcp_help_succeed() {
    let bin = env!("CARGO_BIN_EXE_irx");

    let out = Command::new(bin).arg("--help").output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--project-dir"));
    assert!(stdout.contains("--sandbox"));
    assert!(stdout.contains("--with"));
    assert!(stdout.contains("--ro"));
    assert!(stdout.contains("--rw"));
    assert!(stdout.contains("--timeout"));
    assert!(stdout.contains("serve-mcp"));

    let sub = Command::new(bin)
        .args(["serve-mcp", "--help"])
        .output()
        .unwrap();
    assert!(sub.status.success());
    let sub_stdout = String::from_utf8_lossy(&sub.stdout);
    assert!(sub_stdout.contains("--transport"));
    assert!(sub_stdout.contains("--bind"));
}

#[test]
fn irx_rejects_invalid_cli_arguments_cleanly() {
    let bin = env!("CARGO_BIN_EXE_irx");
    let tmp = tempfile::tempdir().unwrap();

    // Missing --agent
    let out = Command::new(bin)
        .args(["--project-dir"])
        .arg(tmp.path())
        .args(["--", "run check"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("missing `--agent"));

    // Invalid --with prefix
    let out = Command::new(bin)
        .args(["--project-dir"])
        .arg(tmp.path())
        .args([
            "--agent",
            "claude",
            "--with",
            "invalid:foo",
            "--",
            "run check",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("expected `mcp:<name>` or `skill:<name>`")
    );

    // Invalid --sandbox
    let out = Command::new(bin)
        .args([
            "--sandbox",
            "does-not-exist",
            "--agent",
            "claude",
            "--",
            "hi",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown sandbox backend"));

    // Invalid --transport
    let out = Command::new(bin)
        .args(["serve-mcp", "--transport", "bogus"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unsupported MCP transport"));

    // Non-loopback --bind rejected
    let out = Command::new(bin)
        .args([
            "serve-mcp",
            "--transport",
            "streamable-http",
            "--bind",
            "0.0.0.0:3847",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("non-loopback"));

    // `--ro` without `=` must not swallow `serve-mcp` subcommand
    let ro_sub = Command::new(bin)
        .args(["--ro", "serve-mcp", "--help"])
        .output()
        .unwrap();
    assert!(
        ro_sub.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ro_sub.stderr)
    );
    assert!(String::from_utf8_lossy(&ro_sub.stdout).contains("--transport"));

    // Conflicting `--project-dir` and explicit `--ro=<PATH>` fails cleanly
    let ro_conflict = Command::new(bin)
        .args(["--project-dir"])
        .arg(tmp.path())
        .args(["--ro=/other/path", "--agent", "claude", "--", "run"])
        .output()
        .unwrap();
    assert!(!ro_conflict.status.success());
    assert!(String::from_utf8_lossy(&ro_conflict.stderr).contains("cannot combine"));
}

#[test]
fn irx_serve_mcp_stdio_handles_initialize_list_and_catalog_call() {
    let tmp = tempfile::tempdir().unwrap();
    write_sample_project(tmp.path());

    let mut child = Command::new(env!("CARGO_BIN_EXE_irx"))
        .args(["serve-mcp", "--transport", "stdio", "--project-dir"])
        .arg(tmp.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    // 1. initialize
    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2026-07-28",
                "capabilities": {},
                "clientInfo": { "name": "cli-phase3-test", "version": "0.1.0" }
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();

    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let init_resp: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-11-25");

    // 2. notifications/initialized
    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        })
    )
    .unwrap();

    // 3. tools/list
    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        })
    )
    .unwrap();
    stdin.flush().unwrap();

    line.clear();
    reader.read_line(&mut line).unwrap();
    let list_resp: serde_json::Value = serde_json::from_str(&line).unwrap();
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().any(|t| t["name"] == "irx_list_catalog"));
    assert!(tools.iter().any(|t| t["name"] == "irx_run_isolated"));

    // 4. tools/call irx_list_catalog
    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "irx_list_catalog",
                "arguments": {}
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();

    line.clear();
    reader.read_line(&mut line).unwrap();
    let call_resp: serde_json::Value = serde_json::from_str(&line).unwrap();
    let text = call_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("mcp:github"));
    assert!(text.contains("skill:rust-audit"));
    assert!(!text.contains("SENTINEL_SKILL_CONTENT_DO_NOT_EXPOSE_IN_CATALOG"));

    // Closing stdin ends the stdio server cleanly.
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
