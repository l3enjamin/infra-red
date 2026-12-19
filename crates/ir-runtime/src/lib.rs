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
    use std::path::{Path, PathBuf};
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

        // Global mode must ignore repo-local .infrared/bin and search PATH only.
        assert!(
            runtime::discover_runtime_binary_with_path(
                "claude",
                RuntimeMode::Global,
                &env_root,
                Some(std::ffi::OsStr::new("")),
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn ensure_project_venv_and_venv_discovery_reject_symlinks() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join(".infrared")).unwrap();
        let err = ensure_project_venv(dir.path()).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");

        let clean = tempdir().unwrap();
        let env_root = ensure_project_venv(clean.path()).unwrap();
        let target_bin = outside.path().join("fake-claude");
        std::fs::write(&target_bin, "#!/bin/sh\nexit 0\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&target_bin).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&target_bin, perms).unwrap();
        std::os::unix::fs::symlink(&target_bin, env_root.join("bin/claude")).unwrap();

        let err = discover_runtime_binary("claude", RuntimeMode::Venv, &env_root).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
    }

    #[test]
    fn discover_runtime_binary_ignores_empty_path_segments() {
        let dir = tempdir().unwrap();
        let env_root = ensure_project_venv(dir.path()).unwrap();
        let path_dir = dir.path().join("system-bin");
        std::fs::create_dir_all(&path_dir).unwrap();

        #[cfg(windows)]
        let bin_path = path_dir.join("claude.exe");
        #[cfg(not(windows))]
        let bin_path = path_dir.join("claude");
        std::fs::write(&bin_path, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&bin_path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&bin_path, perms).unwrap();
        }

        // Leading, consecutive, and trailing separators must not resolve relative to CWD.
        let sep = if cfg!(windows) { ";" } else { ":" };
        let crafted_path = format!("{sep}{sep}{}{sep}", path_dir.display());
        let found = runtime::discover_runtime_binary_with_path(
            "claude",
            RuntimeMode::Global,
            &env_root,
            Some(std::ffi::OsStr::new(&crafted_path)),
        )
        .unwrap();
        assert_eq!(found, bin_path);

        let empty_only = format!("{sep}{sep}");
        assert!(
            runtime::discover_runtime_binary_with_path(
                "claude",
                RuntimeMode::Global,
                &env_root,
                Some(std::ffi::OsStr::new(&empty_only)),
            )
            .is_err()
        );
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
        let path1 = record_session(&env_root, "claude", Some("minimal"), 12345).unwrap();
        let path2 = record_session(&env_root, "claude", Some("minimal"), 12345).unwrap();
        assert!(path1.exists());
        assert!(path2.exists());
        assert_ne!(path1, path2);

        let raw = std::fs::read_to_string(&path1).unwrap();
        let parsed: SessionRecord = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed.runtime, "claude");
        assert_eq!(parsed.profile.as_deref(), Some("minimal"));
        assert_eq!(parsed.pid, 12345);

        assert!(record_session(&env_root, "../escape", None, 1).is_err());
        assert!(record_session(&env_root, "", None, 1).is_err());
    }

    #[test]
    fn windows_pathext_candidates_skip_extensionless_and_preserve_order() {
        assert_eq!(
            runtime::windows_executable_candidates("claude", Some(".COM;.EXE;.CMD")),
            vec!["claude.com", "claude.exe", "claude.cmd"]
        );
        assert_eq!(
            runtime::windows_executable_candidates("codex", None),
            vec!["codex.com", "codex.exe", "codex.bat", "codex.cmd"]
        );
    }

    #[test]
    fn verbatim_prefix_stripping_preserves_unc_and_strips_drive_prefix() {
        assert_eq!(
            runtime::strip_windows_verbatim_prefix(PathBuf::from(r"\\?\C:\repo")),
            PathBuf::from(r"C:\repo")
        );
        assert_eq!(
            runtime::strip_windows_verbatim_prefix(PathBuf::from(r"\\?\UNC\server\share")),
            PathBuf::from(r"\\?\UNC\server\share")
        );
    }

    #[test]
    fn workspace_root_from_relative_nonexistent_infrared_is_nonempty() {
        let ws = runtime::workspace_root_from_env(Path::new(".infrared"));
        assert!(!ws.as_os_str().is_empty());
        assert!(ws.is_absolute());
    }

    #[test]
    fn headless_command_builders_pass_required_flags_and_prompt_separator() {
        let dir = tempdir().unwrap();
        let env_root = ensure_project_venv(dir.path()).unwrap();

        let claude = ClaudeRuntime
            .build_headless_command(Path::new("claude"), "-dangerous-prompt", &env_root)
            .unwrap();
        assert_eq!(
            claude.args,
            vec![
                "-p",
                "--output-format",
                "stream-json",
                "--verbose",
                "--",
                "-dangerous-prompt"
            ]
        );

        let codex = CodexRuntime
            .build_headless_command(Path::new("codex"), "-dangerous-prompt", &env_root)
            .unwrap();
        assert_eq!(
            codex.args,
            vec!["exec", "--json", "--", "-dangerous-prompt"]
        );

        let agy = AgyRuntime
            .build_headless_command(Path::new("agy"), "-dangerous-prompt", &env_root)
            .unwrap();
        assert_eq!(
            agy.args,
            vec![
                "--prompt",
                "--output-format",
                "stream-json",
                "--",
                "-dangerous-prompt"
            ]
        );
    }

    #[test]
    fn stream_json_handles_multi_item_assistant_errors_zero_tokens_and_raw_roundtrip() {
        let input = r#"
{"type":"assistant","message":{"content":[{"type":"text","text":"thinking"},{"type":"tool_use","name":"read","input":{"path":"a.rs"}},{"type":"tool_use","name":"bash","input":{"cmd":"ls"}}]}}
{"type":"turn.failed","usage":{"input_tokens":0,"output_tokens":0}}
{"type":"error","message":"boom"}
123
{"kind":"already-has-kind","type":"custom"}
"#;

        let events = parse_stream_json(input);
        assert_eq!(events.len(), 7);
        assert_eq!(
            events[0],
            StreamEvent::TextDelta {
                text: "thinking".into()
            }
        );
        assert!(matches!(&events[1], StreamEvent::ToolUse { name, .. } if name == "read"));
        assert!(matches!(&events[2], StreamEvent::ToolUse { name, .. } if name == "bash"));
        assert_eq!(
            events[3],
            StreamEvent::Result {
                is_error: true,
                total_tokens: Some(0),
                cost_usd: None,
            }
        );
        assert_eq!(
            events[4],
            StreamEvent::Result {
                is_error: true,
                total_tokens: None,
                cost_usd: None,
            }
        );

        // Verify Raw variant serializes & round-trips cleanly even for scalars and objects with `"kind"`.
        for raw_ev in [&events[5], &events[6]] {
            let serialized = serde_json::to_string(raw_ev).unwrap();
            let roundtripped: StreamEvent = serde_json::from_str(&serialized).unwrap();
            assert_eq!(&roundtripped, raw_ev);
        }
    }
}
