//! `ir-runtime` manages `.infrared/` project-scoped isolated environments,
//! runtime binary discovery (`global` vs `venv` modes), and normalized stream-JSON events.
//!
//! Primary ticket: `IR-203`.

pub mod runtime;
pub mod stream;
pub mod venv;

pub use runtime::{
    AgyRuntime, ClaudeRuntime, CodexRuntime, RuntimeMode, SUPPORTED_RUNTIMES,
    discover_runtime_binary, runtime_for_id,
};
pub use stream::{StreamEvent, parse_stream_json, parse_stream_json_line};
pub use venv::{
    EnvConfigDirs, EnvDescriptor, INFRARED_DIR, SessionRecord, ensure_project_venv,
    load_env_descriptor, record_session,
};

#[cfg(test)]
mod tests {
    use super::*;
    use ir_core::AgentRuntime;
    use tempfile::tempdir;

    #[test]
    fn ensure_project_venv_creates_layout_and_env_toml() {
        let dir = tempdir().unwrap();
        let env_root = ensure_project_venv(dir.path()).unwrap();

        assert_eq!(env_root, dir.path().join(".infrared"));
        assert!(env_root.join("config/claude").is_dir());
        assert!(env_root.join("config/codex").is_dir());
        assert!(env_root.join("config/agy").is_dir());
        assert!(env_root.join("state/sessions").is_dir());
        assert!(env_root.join("bin").is_dir());
        assert!(env_root.join("env.toml").is_file());

        let desc = load_env_descriptor(&env_root).unwrap();
        assert_eq!(desc.schema_version, 1);
        assert_eq!(desc.isolation, "venv");
        assert_eq!(desc.config_dirs.claude, "config/claude");
        assert_eq!(desc.config_dirs.codex, "config/codex");
        assert_eq!(desc.config_dirs.agy, "config/agy");

        // Idempotent second call succeeds and preserves descriptor.
        let env_root2 = ensure_project_venv(dir.path()).unwrap();
        assert_eq!(env_root, env_root2);
    }

    #[test]
    fn isolated_envs_prevent_cross_project_config_contamination() {
        let repo_a = tempdir().unwrap();
        let repo_b = tempdir().unwrap();
        let env_a = ensure_project_venv(repo_a.path()).unwrap();
        let env_b = ensure_project_venv(repo_b.path()).unwrap();

        let claude = ClaudeRuntime;
        let claude_a = claude.build_isolated_env(&env_a, &[]).unwrap();
        let claude_b = claude.build_isolated_env(&env_b, &[]).unwrap();
        assert_ne!(
            claude_a.get("CLAUDE_CONFIG_DIR"),
            claude_b.get("CLAUDE_CONFIG_DIR")
        );
        assert!(
            claude_a["CLAUDE_CONFIG_DIR"].ends_with(".infrared/config/claude")
                || claude_a["CLAUDE_CONFIG_DIR"].ends_with(".infrared\\config\\claude")
        );

        let codex = CodexRuntime;
        let codex_a = codex.build_isolated_env(&env_a, &[]).unwrap();
        let codex_b = codex.build_isolated_env(&env_b, &[]).unwrap();
        assert_ne!(codex_a.get("CODEX_HOME"), codex_b.get("CODEX_HOME"));

        let agy = AgyRuntime;
        let agy_a = agy.build_isolated_env(&env_a, &[]).unwrap();
        assert!(agy_a.contains_key("AGY_CONFIG_DIR"));
        assert!(agy.supports_acp());
    }

    #[test]
    fn discover_runtime_binary_enforces_venv_mode_and_finds_bin() {
        let dir = tempdir().unwrap();
        let env_root = ensure_project_venv(dir.path()).unwrap();

        // Missing in venv mode must fail without falling back to PATH.
        let err = discover_runtime_binary("claude", RuntimeMode::Venv, &env_root).unwrap_err();
        assert!(err.to_string().contains("venv"));

        // Place an executable inside .infrared/bin/claude.
        #[cfg(windows)]
        let bin_path = env_root.join("bin/claude.exe");
        #[cfg(not(windows))]
        let bin_path = env_root.join("bin/claude");
        std::fs::write(&bin_path, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&bin_path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&bin_path, perms).unwrap();
        }

        let found = discover_runtime_binary("claude", RuntimeMode::Venv, &env_root).unwrap();
        assert_eq!(found, bin_path);
    }

    #[test]
    fn stream_json_parser_normalizes_claude_and_codex_events() {
        let input = r#"
{"type":"system","subtype":"init","session_id":"sess-1","model":"claude-sonnet"}
{"type":"content_block_delta","delta":{"type":"text_delta","text":"hello "}}
{"type":"assistant","message":{"content":[{"type":"tool_use","name":"bash","input":{"cmd":"ls"}}]}}
{"type":"result","is_error":false,"total_cost_usd":0.02,"usage":{"input_tokens":100,"output_tokens":50}}
{"type":"thread.started","thread_id":"th-9"}
{"type":"item.completed","item":{"type":"agent_message","text":"done"}}
{"type":"item.completed","item":{"type":"command_execution","command":"cargo test","exit_code":1}}
{"type":"turn.completed","usage":{"input_tokens":40,"output_tokens":10}}
"#;

        let events = parse_stream_json(input);
        assert_eq!(events.len(), 8);
        assert_eq!(
            events[0],
            StreamEvent::Init {
                session_id: Some("sess-1".into()),
                model: Some("claude-sonnet".into()),
            }
        );
        assert_eq!(
            events[1],
            StreamEvent::TextDelta {
                text: "hello ".into()
            }
        );
        assert!(matches!(
            &events[2],
            StreamEvent::ToolUse { name, .. } if name == "bash"
        ));
        assert_eq!(
            events[3],
            StreamEvent::Result {
                is_error: false,
                total_tokens: Some(150),
                cost_usd: Some(0.02),
            }
        );
        assert_eq!(
            events[4],
            StreamEvent::Init {
                session_id: Some("th-9".into()),
                model: None,
            }
        );
        assert_eq!(
            events[5],
            StreamEvent::TextDelta {
                text: "done".into()
            }
        );
        assert_eq!(
            events[6],
            StreamEvent::ToolResult {
                name: "cargo test".into(),
                is_error: true,
            }
        );
        assert_eq!(
            events[7],
            StreamEvent::Result {
                is_error: false,
                total_tokens: Some(50),
                cost_usd: None,
            }
        );
    }

    #[test]
    fn record_session_persists_metadata_in_state_sessions() {
        let dir = tempdir().unwrap();
        let env_root = ensure_project_venv(dir.path()).unwrap();
        let path = record_session(&env_root, "claude", Some("minimal"), 12345).unwrap();
        assert!(path.exists());
        let raw = std::fs::read_to_string(&path).unwrap();
        let parsed: SessionRecord = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed.runtime, "claude");
        assert_eq!(parsed.profile.as_deref(), Some("minimal"));
        assert_eq!(parsed.pid, 12345);
    }
}
