use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

fn ir_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ir")
}

#[test]
fn cli_acp_serve_help_lists_phase4_flags() {
    let out = Command::new(ir_bin())
        .args(["acp-serve", "--help"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ir acp-serve --help failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--project"), "missing --project: {stdout}");
    assert!(stdout.contains("--agent"), "missing --agent: {stdout}");
    assert!(stdout.contains("--profile"), "missing --profile: {stdout}");
    assert!(stdout.contains("--command"), "missing --command: {stdout}");
}

#[test]
fn cli_sync_zed_and_jetbrains_projects_configs_and_doctor_catches_leaks() {
    let dir = tempdir().unwrap();

    fs::write(
        dir.path().join("infra-red.toml"),
        r#"[project]
name = "phase4-cli-test"
schema_version = 1

[targets]
enabled = ["zed", "jetbrains"]
secret_delivery = "trampoline"

[mcp.github]
source = "npm:@modelcontextprotocol/server-github"
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]

[mcp.github.secrets]
GITHUB_PERSONAL_ACCESS_TOKEN = "github_pat"

[mcp.docs]
source = "https://mcp.example.com/mcp"
transport = "streamable-http"
url = "https://mcp.example.com/mcp"

[mcp.docs.headers]
Authorization = "Bearer ${DOCS_TOKEN}"
"#,
    )
    .unwrap();

    let sync_out = Command::new(ir_bin())
        .args(["--project-dir"])
        .arg(dir.path())
        .arg("sync")
        .output()
        .unwrap();
    assert!(
        sync_out.status.success(),
        "ir sync failed: {}",
        String::from_utf8_lossy(&sync_out.stderr)
    );

    let zed_raw = fs::read_to_string(dir.path().join(".zed/settings.json")).unwrap();
    let zed_json: serde_json::Value = serde_json::from_str(&zed_raw).unwrap();
    assert_eq!(
        zed_json["agent_servers"]["infra-red"]["args"][0],
        "acp-serve"
    );
    assert!(
        zed_json["context_servers"]["github"]["args"]
            .as_array()
            .unwrap()
            .windows(2)
            .any(|w| w[0] == "exec-mcp" && w[1] == "github"),
        "expected exec-mcp trampoline in Zed settings: {zed_raw}"
    );
    assert!(!zed_raw.contains("github_pat"));

    let jb_raw = fs::read_to_string(dir.path().join(".jetbrains/acp.json")).unwrap();
    let jb_json: serde_json::Value = serde_json::from_str(&jb_raw).unwrap();
    let jb_cmd = jb_json["agent_servers"]["infra-red"]["command"]
        .as_str()
        .unwrap();
    assert!(
        Path::new(jb_cmd).is_absolute(),
        "JetBrains ACP command must be absolute: {jb_cmd}"
    );
    assert_eq!(
        jb_json["agent_servers"]["infra-red"]["args"][0],
        "acp-serve"
    );
    assert_eq!(
        jb_json["agent_servers"]["infra-red"]["args"][1],
        "--project"
    );

    let doc_clean = Command::new(ir_bin())
        .args(["--project-dir"])
        .arg(dir.path())
        .args(["doctor", "--strict"])
        .output()
        .unwrap();
    assert!(
        doc_clean.status.success(),
        "ir doctor --strict unexpectedly failed: stdout={} stderr={}",
        String::from_utf8_lossy(&doc_clean.stdout),
        String::from_utf8_lossy(&doc_clean.stderr)
    );

    // Plant plaintext token in .zed/settings.json -> `ir doctor --strict` must catch it.
    let saved_zed = zed_raw;
    fs::write(
        dir.path().join(".zed/settings.json"),
        r#"{"context_servers":{"leak":{"env":{"TOKEN":"ghp_fake1234567890abcdef123456"}}}}"#,
    )
    .unwrap();
    let doc_zed = Command::new(ir_bin())
        .args(["--project-dir"])
        .arg(dir.path())
        .args(["doctor", "--strict"])
        .output()
        .unwrap();
    assert!(
        !doc_zed.status.success(),
        "doctor --strict must fail on Zed secret"
    );
    let zed_diag = format!(
        "{}{}",
        String::from_utf8_lossy(&doc_zed.stdout),
        String::from_utf8_lossy(&doc_zed.stderr)
    );
    assert!(
        zed_diag.contains(".zed/settings.json"),
        "expected .zed/settings.json finding: {zed_diag}"
    );

    // Restore clean Zed file, then plant plaintext token in .jetbrains/acp.json.
    fs::write(dir.path().join(".zed/settings.json"), saved_zed).unwrap();
    fs::write(
        dir.path().join(".jetbrains/acp.json"),
        r#"{"agent_servers":{"ir":{"env":{"KEY":"sk-proj-fake1234567890abcdef123456"}}}}"#,
    )
    .unwrap();
    let doc_jb = Command::new(ir_bin())
        .args(["--project-dir"])
        .arg(dir.path())
        .args(["doctor", "--strict"])
        .output()
        .unwrap();
    assert!(
        !doc_jb.status.success(),
        "doctor --strict must fail on JetBrains secret"
    );
    let jb_diag = format!(
        "{}{}",
        String::from_utf8_lossy(&doc_jb.stdout),
        String::from_utf8_lossy(&doc_jb.stderr)
    );
    assert!(
        jb_diag.contains(".jetbrains/acp.json"),
        "expected .jetbrains/acp.json finding: {jb_diag}"
    );
}
