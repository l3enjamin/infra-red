//! macOS `/usr/bin/sandbox-exec` Seatbelt (SBPL) backend (`IR-302`).

use crate::reaper::ReapConfig;
#[cfg(target_os = "macos")]
use crate::reaper::spawn_and_reap_with_guards;
use async_trait::async_trait;
use ir_core::{ExecutionOutcome, IrError, NetworkMode, SandboxBackend, SpawnSpec};
use std::path::Path;

/// Path to the system Seatbelt executable on macOS.
pub const SANDBOX_EXEC_PATH: &str = "/usr/bin/sandbox-exec";

/// macOS `/usr/bin/sandbox-exec` SBPL confinement backend.
#[derive(Debug, Clone)]
pub struct SeatbeltBackend {
    reap_config: ReapConfig,
}

impl Default for SeatbeltBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl SeatbeltBackend {
    pub fn new() -> Self {
        Self {
            reap_config: ReapConfig::default(),
        }
    }

    pub fn with_reap_config(mut self, reap_config: ReapConfig) -> Self {
        self.reap_config = reap_config;
        self
    }
}

fn escape_sbpl(input: &str) -> anyhow::Result<String> {
    if input.contains('\0') {
        anyhow::bail!("NUL byte is not allowed in SBPL profile string");
    }
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    Ok(out)
}

fn escape_path(p: &Path) -> anyhow::Result<String> {
    let s = p
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF-8 path for SBPL profile: {}", p.display()))?;
    escape_sbpl(s)
}

/// Generates a deterministic Seatbelt SBPL profile for `spec`.
///
/// Seatbelt evaluates rules with last-match-wins precedence for conflicting path rules,
/// so `.git`, `.infrared`, and `denied_paths` denies are emitted AFTER allow rules.
pub fn generate_sbpl_profile(spec: &SpawnSpec) -> anyhow::Result<String> {
    let mut lines = vec![
        "(version 1)".to_string(),
        "(deny default)".to_string(),
        "(allow process-exec)".to_string(),
        "(allow process-fork)".to_string(),
        "(allow signal (target self))".to_string(),
        "(allow sysctl-read)".to_string(),
        "(allow mach-lookup)".to_string(),
        "(allow file-read* (subpath \"/usr\") (subpath \"/bin\") (subpath \"/sbin\") (subpath \"/System\") (subpath \"/Library\") (subpath \"/private/var\") (subpath \"/private/etc\") (subpath \"/etc\") (subpath \"/dev\"))".to_string(),
        "(allow file-read* file-write* (subpath \"/private/tmp\") (subpath \"/tmp\") (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/random\") (literal \"/dev/urandom\"))".to_string(),
    ];

    let ws_has_content = !spec.sandbox.workspace_root.as_os_str().is_empty();
    let ws_is_rw = ws_has_content
        && spec
            .sandbox
            .read_write_paths
            .iter()
            .any(|p| p == &spec.sandbox.workspace_root);

    if ws_has_content {
        let ws = escape_path(&spec.sandbox.workspace_root)?;
        if ws_is_rw {
            lines.push(format!("(allow file-read* file-write* (subpath \"{ws}\"))"));
        } else {
            lines.push(format!("(allow file-read* (subpath \"{ws}\"))"));
        }
    }

    for ro in &spec.sandbox.read_only_paths {
        let s = escape_path(ro)?;
        lines.push(format!("(allow file-read* (subpath \"{s}\"))"));
    }

    for rw in &spec.sandbox.read_write_paths {
        if ws_has_content && rw == &spec.sandbox.workspace_root {
            continue;
        }
        let s = escape_path(rw)?;
        lines.push(format!("(allow file-read* file-write* (subpath \"{s}\"))"));
    }

    // Last-rule-wins denies for protected workspace subdirectories and denied paths.
    if ws_has_content {
        let git_path = escape_path(&spec.sandbox.workspace_root.join(".git"))?;
        let ir_path = escape_path(&spec.sandbox.workspace_root.join(".infrared"))?;
        lines.push(format!("(deny file-write* (subpath \"{git_path}\"))"));
        lines.push(format!("(deny file-write* (subpath \"{ir_path}\"))"));
    }

    for denied in &spec.sandbox.denied_paths {
        let s = escape_path(denied)?;
        lines.push(format!("(deny file-read* file-write* (subpath \"{s}\"))"));
    }

    match &spec.sandbox.network_mode {
        NetworkMode::Disabled => {
            lines.push("(deny network*)".to_string());
        }
        NetworkMode::ProxyAllowlist { proxy_addr, .. } => {
            lines.push("(deny network*)".to_string());
            let port = extract_proxy_port(proxy_addr).unwrap_or(8080);
            lines.push(format!(
                "(allow network-outbound (remote ip \"localhost:{port}\"))"
            ));
        }
        NetworkMode::Unrestricted => {
            lines.push("(allow network*)".to_string());
        }
    }

    Ok(lines.join("\n") + "\n")
}

fn extract_proxy_port(proxy_addr: &str) -> Option<u16> {
    let without_scheme = proxy_addr
        .split_once("://")
        .map_or(proxy_addr, |(_, rest)| rest);
    let authority = without_scheme.split('/').next().unwrap_or(without_scheme);
    let (_, port_str) = authority.rsplit_once(':')?;
    port_str.parse::<u16>().ok()
}

#[async_trait]
impl SandboxBackend for SeatbeltBackend {
    fn backend_name(&self) -> &'static str {
        "seatbelt"
    }

    fn is_available(&self) -> anyhow::Result<()> {
        #[cfg(not(target_os = "macos"))]
        {
            Err(IrError::SandboxUnavailable {
                backend: self.backend_name().to_string(),
                reason: "macOS Seatbelt (`/usr/bin/sandbox-exec`) is only available on macOS"
                    .to_string(),
            }
            .into())
        }
        #[cfg(target_os = "macos")]
        {
            if Path::new(SANDBOX_EXEC_PATH).is_file() {
                Ok(())
            } else {
                Err(IrError::SandboxUnavailable {
                    backend: self.backend_name().to_string(),
                    reason: format!("{SANDBOX_EXEC_PATH} does not exist"),
                }
                .into())
            }
        }
    }

    async fn execute_and_reap(&self, spec: SpawnSpec) -> anyhow::Result<ExecutionOutcome> {
        #[cfg(not(target_os = "macos"))]
        {
            let _ = spec;
            Err(IrError::SandboxUnavailable {
                backend: self.backend_name().to_string(),
                reason: "macOS Seatbelt (`/usr/bin/sandbox-exec`) is only available on macOS"
                    .to_string(),
            }
            .into())
        }
        #[cfg(target_os = "macos")]
        {
            use std::io::Write;
            self.is_available()?;
            let profile = generate_sbpl_profile(&spec)?;
            let mut tmp = tempfile::NamedTempFile::new()?;
            tmp.write_all(profile.as_bytes())?;
            tmp.flush()?;

            let mut cmd = tokio::process::Command::new(SANDBOX_EXEC_PATH);
            cmd.arg("-f")
                .arg(tmp.path())
                .arg(&spec.program)
                .args(&spec.args);
            if !spec.cwd.as_os_str().is_empty() {
                cmd.current_dir(&spec.cwd);
            }
            cmd.env_clear().envs(&spec.env);
            if let NetworkMode::ProxyAllowlist { proxy_addr, .. } = &spec.sandbox.network_mode {
                for key in [
                    "HTTP_PROXY",
                    "HTTPS_PROXY",
                    "ALL_PROXY",
                    "http_proxy",
                    "https_proxy",
                    "all_proxy",
                ] {
                    cmd.env(key, proxy_addr);
                }
            }

            let reaped =
                spawn_and_reap_with_guards(cmd, self.reap_config, None, vec![Box::new(tmp)])
                    .await?;
            Ok(reaped.outcome)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ir_core::SandboxPolicy;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    #[test]
    fn sbpl_profile_orders_denies_after_allows_and_escapes_paths() {
        let ws = PathBuf::from(r#"/Users/dev/my "quoted" repo"#);
        let spec = SpawnSpec {
            program: PathBuf::from("/usr/bin/true"),
            args: vec![],
            cwd: ws.clone(),
            env: BTreeMap::new(),
            sandbox: SandboxPolicy {
                workspace_root: ws.clone(),
                read_only_paths: vec![],
                read_write_paths: vec![ws.clone()],
                denied_paths: vec![PathBuf::from("/Users/dev/.ssh")],
                network_mode: NetworkMode::ProxyAllowlist {
                    domains: vec!["api.github.com".into()],
                    proxy_addr: "http://127.0.0.1:18080".into(),
                },
            },
        };

        let profile = generate_sbpl_profile(&spec).unwrap();
        assert!(profile.contains("(version 1)"));
        assert!(profile.contains("(deny default)"));
        assert!(profile.contains(r#"/Users/dev/my \"quoted\" repo"#));
        assert!(profile.contains("(allow network-outbound (remote ip \"localhost:18080\"))"));

        let allow_rw_pos = profile
            .find("(allow file-read* file-write* (subpath \"/Users")
            .unwrap();
        let deny_git_pos = profile
            .find("(deny file-write* (subpath \"/Users/dev/my \\\"quoted\\\" repo/.git\"))")
            .unwrap();
        let deny_ir_pos = profile
            .find("(deny file-write* (subpath \"/Users/dev/my \\\"quoted\\\" repo/.infrared\"))")
            .unwrap();
        let deny_ssh_pos = profile
            .find("(deny file-read* file-write* (subpath \"/Users/dev/.ssh\"))")
            .unwrap();

        assert!(deny_git_pos > allow_rw_pos);
        assert!(deny_ir_pos > allow_rw_pos);
        assert!(deny_ssh_pos > allow_rw_pos);
    }
}
