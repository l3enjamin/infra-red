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

#[test]
fn cli_acp_serve_rejects_invalid_args_and_unknown_profile() {
    let dir = tempdir().unwrap();

    let extra_args_out = Command::new(ir_bin())
        .args(["acp-serve", "--", "--unexpected"])
        .output()
        .unwrap();
    assert!(!extra_args_out.status.success());
    let stderr = String::from_utf8_lossy(&extra_args_out.stderr);
    assert!(
        stderr.contains("--command"),
        "expected `--command` error hint: {stderr}"
    );

    fs::write(
        dir.path().join("infra-red.toml"),
        "[project]\nname = \"acp-err\"\nschema_version = 1\n",
    )
    .unwrap();
    let bad_profile = Command::new(ir_bin())
        .args(["acp-serve", "--project"])
        .arg(dir.path())
        .args(["--profile", "missing-profile", "--command"])
        .arg(ir_bin())
        .output()
        .unwrap();
    assert!(!bad_profile.status.success());
}

fn find_working_python() -> Option<&'static str> {
    for cand in ["python3", "python"] {
        if let Ok(out) = Command::new(cand).arg("--version").output()
            && out.status.success()
        {
            return Some(cand);
        }
    }
    None
}

#[test]
fn cli_acp_serve_stdio_round_trip_injects_profile_mcp_trampoline() {
    let Some(python) = find_working_python() else {
        // Cross-platform CI runners provide python3/python; skip cleanly if absent.
        return;
    };

    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("infra-red.toml"),
        r#"[project]
name = "acp-cli-e2e"
schema_version = 1

[targets]
secret_delivery = "trampoline"

[mcp.github]
source = "npm:@modelcontextprotocol/server-github"
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]

[mcp.github.secrets]
GITHUB_PERSONAL_ACCESS_TOKEN = "github_pat"

[mcp.extra]
source = "npm:extra"
transport = "stdio"
command = "npx"

[profiles.minimal]
mcp = ["github"]
"#,
    )
    .unwrap();

    let trust_out = Command::new(ir_bin())
        .args(["--project-dir"])
        .arg(dir.path())
        .args(["trust", "github"])
        .output()
        .unwrap();
    assert!(
        trust_out.status.success(),
        "ir trust github failed: {}",
        String::from_utf8_lossy(&trust_out.stderr)
    );

    let agent_script = dir.path().join("mock_acp_agent.py");
    fs::write(
        &agent_script,
        r#"import json, sys

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    msg_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params", {})
    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": params.get("protocolVersion", 1),
                "agentCapabilities": {
                    "loadSession": True,
                    "mcpCapabilities": {"http": True, "sse": False}
                },
                "authMethods": [{"id": "google-oauth", "name": "Google OAuth"}]
            }
        }
    elif method == "authenticate":
        resp = {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    elif method == "session/new":
        resp = {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "sessionId": "cli-sess-1",
                "_meta": {"receivedMcpServers": params.get("mcpServers", [])}
            }
        }
    else:
        resp = {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": "method not found"}
        }
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();

    let mut child = Command::new(ir_bin())
        .args(["acp-serve", "--project"])
        .arg(dir.path())
        .args(["--profile", "minimal", "--command", python, "--", "-u"])
        .arg(&agent_script)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let canonical_root = fs::canonicalize(dir.path()).unwrap();
    let init_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": 1}
    });
    let auth_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "authenticate",
        "params": {"methodId": "google-oauth"}
    });
    let custom_cmd = canonical_root.join("custom-mcp");
    let sess_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "session/new",
        "params": {
            "cwd": canonical_root,
            "mcpServers": [
                {"name": "custom", "command": custom_cmd, "args": [], "env": []}
            ]
        }
    });

    let read_next_response =
        |reader: &mut std::io::BufReader<std::process::ChildStdout>| -> serde_json::Value {
            use std::io::BufRead;
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).unwrap();
                assert!(n > 0, "acp-serve closed stdout unexpectedly");
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                return serde_json::from_str(trimmed).unwrap_or_else(|e| {
                    panic!("non-JSON-RPC line written to acp-serve stdout: `{trimmed}` ({e})")
                });
            }
        };

    let mut reader = std::io::BufReader::new(stdout);
    let write_req = |stdin: &mut std::process::ChildStdin, val: &serde_json::Value| {
        use std::io::Write;
        writeln!(stdin, "{val}").unwrap();
        stdin.flush().unwrap();
    };

    write_req(&mut stdin, &init_req);
    let init_resp = read_next_response(&mut reader);
    assert_eq!(init_resp["id"], 1, "unexpected init response: {init_resp}");
    assert_eq!(
        init_resp["result"]["authMethods"][0]["id"], "google-oauth",
        "unexpected init authMethods: {init_resp}"
    );

    write_req(&mut stdin, &auth_req);
    let auth_resp = read_next_response(&mut reader);
    assert_eq!(auth_resp["id"], 2, "unexpected auth response: {auth_resp}");
    assert!(
        auth_resp.get("error").is_none(),
        "auth returned error: {auth_resp}"
    );

    write_req(&mut stdin, &sess_req);
    let sess_resp = read_next_response(&mut reader);
    assert_eq!(
        sess_resp["id"], 3,
        "unexpected session/new response: {sess_resp}"
    );
    assert!(
        sess_resp.get("error").is_none(),
        "session/new returned error: {sess_resp}"
    );

    // Close client stdin once all responses have been observed, then wait with a bounded timeout.
    drop(stdin);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            panic!("ir acp-serve did not exit within 5s after closing stdin");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let mut trailing = String::new();
    {
        use std::io::Read;
        reader.read_to_string(&mut trailing).unwrap();
    }
    let mut stderr_buf = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        use std::io::Read;
        let _ = stderr.read_to_string(&mut stderr_buf);
    }
    assert!(
        status.success(),
        "ir acp-serve exited with {status}: stderr={stderr_buf}"
    );
    if let Some(line) = trailing.lines().find(|l| !l.trim().is_empty()) {
        panic!("unexpected trailing non-empty stdout line after responses: `{line}`");
    }

    assert_eq!(sess_resp["result"]["sessionId"], "cli-sess-1");

    let servers = sess_resp["result"]["_meta"]["receivedMcpServers"]
        .as_array()
        .unwrap();
    assert_eq!(
        servers.len(),
        2,
        "expected custom + github only: {servers:?}"
    );
    assert!(servers.iter().any(|s| s["name"] == "custom"));
    assert!(!servers.iter().any(|s| s["name"] == "extra"));

    let github = servers.iter().find(|s| s["name"] == "github").unwrap();
    let github_args: Vec<&str> = github["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        github_args.windows(2).any(|w| w == ["exec-mcp", "github"]),
        "expected `exec-mcp github` trampoline: {github}"
    );
    let serialized = serde_json::to_string(&[init_resp, auth_resp, sess_resp]).unwrap();
    assert!(!serialized.contains("github_pat"));
}
