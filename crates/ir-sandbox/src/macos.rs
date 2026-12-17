//! macOS `/usr/bin/sandbox-exec` Seatbelt (SBPL) backend (`IR-302`).

use crate::reaper::ReapConfig;
#[cfg(target_os = "macos")]
use crate::reaper::spawn_and_reap_with_guards;
use async_trait::async_trait;
use ir_core::{ExecutionOutcome, IrError, NetworkMode, SandboxBackend, SpawnSpec};
use std::path::{Path, PathBuf};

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

/// Canonicalizes `p` (or its deepest existing ancestor + relative suffix) so symlinks such
/// as `/tmp` -> `/private/tmp` and `/var` -> `/private/var` never diverge between SBPL rules.
fn canonicalize_sbpl_path(p: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        if let Ok(canon) = std::fs::canonicalize(p) {
            return canon;
        }
        let mut suffix = Vec::new();
        let mut cursor = p;
        while let Some(name) = cursor.file_name() {
            suffix.push(name.to_os_string());
            let Some(parent) = cursor.parent() else {
                return p.to_path_buf();
            };
            if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                let mut out = canon_parent;
                for part in suffix.into_iter().rev() {
                    out.push(part);
                }
                return out;
            }
            cursor = parent;
        }
        p.to_path_buf()
    }
    #[cfg(not(unix))]
    {
        // On Windows, `std::fs::canonicalize("/")` resolves to `\\?\<drive>:\`, which corrupts
        // macOS POSIX SBPL paths during cross-platform tests.
        p.to_path_buf()
    }
}

fn escape_canonical_path(canonical: &Path) -> anyhow::Result<String> {
    let s = canonical.to_str().ok_or_else(|| {
        anyhow::anyhow!("non-UTF-8 path for SBPL profile: {}", canonical.display())
    })?;
    #[cfg(windows)]
    {
        // On Windows, `Path::join` uses `\` separators even when building POSIX SBPL paths.
        escape_sbpl(&s.replace('\\', "/"))
    }
    #[cfg(not(windows))]
    {
        escape_sbpl(s)
    }
}

fn escape_path(p: &Path) -> anyhow::Result<String> {
    let canonical = canonicalize_sbpl_path(p);
    escape_canonical_path(&canonical)
}

/// Generates a deterministic Seatbelt SBPL profile for `spec`.
///
/// Seatbelt evaluates rules with last-match-wins precedence for conflicting path rules,
/// so `.git`, `.infrared`, `read_only_paths` write-denies, and `denied_paths` denies are
/// emitted AFTER allow rules, with all paths symlink-canonicalized.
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
    let canon_ws = ws_has_content.then(|| canonicalize_sbpl_path(&spec.sandbox.workspace_root));
    let ws_is_rw = canon_ws.as_ref().is_some_and(|ws| {
        spec.sandbox
            .read_write_paths
            .iter()
            .any(|p| canonicalize_sbpl_path(p) == *ws)
    });

    if let Some(ws) = &canon_ws {
        let ws_s = escape_canonical_path(ws)?;
        if ws_is_rw {
            lines.push(format!(
                "(allow file-read* file-write* (subpath \"{ws_s}\"))"
            ));
        } else {
            lines.push(format!("(allow file-read* (subpath \"{ws_s}\"))"));
        }
    }

    for ro in &spec.sandbox.read_only_paths {
        let canon = canonicalize_sbpl_path(ro);
        if canon_ws.as_ref() == Some(&canon) {
            continue;
        }
        let s = escape_canonical_path(&canon)?;
        lines.push(format!("(allow file-read* (subpath \"{s}\"))"));
    }

    for rw in &spec.sandbox.read_write_paths {
        let canon = canonicalize_sbpl_path(rw);
        if canon_ws.as_ref() == Some(&canon) {
            continue;
        }
        let s = escape_canonical_path(&canon)?;
        lines.push(format!("(allow file-read* file-write* (subpath \"{s}\"))"));
    }

    // Last-rule-wins denies for read-only subpaths, protected `.git`/`.infrared`, and denied paths.
    for ro in &spec.sandbox.read_only_paths {
        let s = escape_path(ro)?;
        lines.push(format!("(deny file-write* (subpath \"{s}\"))"));
    }

    if let Some(ws) = &canon_ws {
        let git_path = escape_path(&ws.join(".git"))?;
        let ir_path = escape_path(&ws.join(".infrared"))?;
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
            let port = extract_proxy_port(proxy_addr).ok_or_else(|| {
                anyhow::anyhow!(
                    "NetworkMode::ProxyAllowlist requires an explicit valid proxy port in `{proxy_addr}`"
                )
            })?;
            lines.push("(deny network*)".to_string());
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
    let trimmed = proxy_addr.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_scheme = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
    let authority = without_scheme.split('/').next().unwrap_or(without_scheme);
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);

    if let Some(rest) = authority.strip_prefix('[') {
        let (_, after_bracket) = rest.split_once(']')?;
        let port_str = after_bracket.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        return (port > 0).then_some(port);
    }

    let (_, port_str) = authority.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    (port > 0).then_some(port)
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
            cmd.env_clear();
            if !spec.env.contains_key("PATH") {
                cmd.env("PATH", "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin");
            }
            cmd.envs(&spec.env);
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
        let ro_sub = ws.join("locked-dir");
        let spec = SpawnSpec {
            program: PathBuf::from("/usr/bin/true"),
            args: vec![],
            cwd: ws.clone(),
            env: BTreeMap::new(),
            sandbox: SandboxPolicy {
                workspace_root: ws.clone(),
                read_only_paths: vec![ro_sub],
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
        let deny_ro_sub = profile
            .find("(deny file-write* (subpath \"/Users/dev/my \\\"quoted\\\" repo/locked-dir\"))")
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

        assert!(deny_ro_sub > allow_rw_pos);
        assert!(deny_git_pos > allow_rw_pos);
        assert!(deny_ir_pos > allow_rw_pos);
        assert!(deny_ssh_pos > allow_rw_pos);
    }

    #[test]
    fn extract_proxy_port_rejects_missing_or_malformed_ports_and_ipv6_literals() {
        assert_eq!(extract_proxy_port("http://[::1]:9090"), Some(9090));
        assert_eq!(extract_proxy_port("http://[::1]"), None);
        assert_eq!(extract_proxy_port("http://127.0.0.1"), None);
        assert_eq!(extract_proxy_port("http://127.0.0.1:0"), None);

        let bad_spec = SpawnSpec {
            program: PathBuf::from("/usr/bin/true"),
            args: vec![],
            cwd: PathBuf::from("/tmp"),
            env: BTreeMap::new(),
            sandbox: SandboxPolicy {
                network_mode: NetworkMode::ProxyAllowlist {
                    domains: vec!["api.github.com".into()],
                    proxy_addr: "http://[::1]".into(),
                },
                ..SandboxPolicy::default()
            },
        };
        assert!(generate_sbpl_profile(&bad_spec).is_err());
    }
}
