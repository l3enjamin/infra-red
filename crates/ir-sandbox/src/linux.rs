//! Linux `bubblewrap` (`bwrap`) + seccomp sandbox backend (`IR-302`).

use crate::reaper::ReapConfig;
#[cfg(target_os = "linux")]
use crate::reaper::spawn_and_reap_with_guards;
#[cfg(target_os = "linux")]
use crate::seccomp::{generate_default_seccomp_bpf, host_seccomp_arch};
use async_trait::async_trait;
use ir_core::{ExecutionOutcome, IrError, NetworkMode, SandboxBackend, SpawnSpec};
use std::collections::BTreeMap;
use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use tokio::process::Command;

/// Linux `bwrap` + seccomp confinement backend.
#[derive(Debug, Clone)]
pub struct BubblewrapBackend {
    enable_seccomp: bool,
    reap_config: ReapConfig,
}

impl Default for BubblewrapBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl BubblewrapBackend {
    pub fn new() -> Self {
        Self {
            enable_seccomp: true,
            reap_config: ReapConfig::default(),
        }
    }

    pub fn with_reap_config(mut self, reap_config: ReapConfig) -> Self {
        self.reap_config = reap_config;
        self
    }

    pub fn with_seccomp(mut self, enabled: bool) -> Self {
        self.enable_seccomp = enabled;
        self
    }
}

fn validate_no_nul(s: &str, context: &str) -> anyhow::Result<()> {
    if s.contains('\0') {
        anyhow::bail!("NUL byte is not allowed in {context}");
    }
    Ok(())
}

fn path_str<'a>(p: &'a Path, context: &str) -> anyhow::Result<&'a str> {
    let s = p
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF-8 path in {context}: {}", p.display()))?;
    validate_no_nul(s, context)?;
    Ok(s)
}

fn paths_match(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

/// Constructs the deterministic `bwrap` CLI argument vector for `spec`.
///
/// Crucially, `.git` and `.infrared` are re-bound read-only (`--ro-bind-try`) AFTER
/// workspace and explicit read-write binds so sandboxed processes can never tamper
/// with repository history, hooks, or `.infrared/` runtime policies.
pub fn build_bwrap_args(spec: &SpawnSpec, seccomp_fd: Option<i32>) -> anyhow::Result<Vec<String>> {
    let mut args = vec![
        "--die-with-parent".to_string(),
        "--new-session".to_string(),
        "--unshare-pid".to_string(),
        "--unshare-ipc".to_string(),
        "--unshare-uts".to_string(),
    ];

    if matches!(spec.sandbox.network_mode, NetworkMode::Disabled) {
        args.push("--unshare-net".to_string());
    }

    for (flag, src, dst) in [
        ("--ro-bind", "/usr", "/usr"),
        ("--ro-bind-try", "/bin", "/bin"),
        ("--ro-bind-try", "/sbin", "/sbin"),
        ("--ro-bind-try", "/lib", "/lib"),
        ("--ro-bind-try", "/lib64", "/lib64"),
        ("--ro-bind-try", "/etc", "/etc"),
    ] {
        args.push(flag.to_string());
        args.push(src.to_string());
        args.push(dst.to_string());
    }
    args.extend([
        "--proc".to_string(),
        "/proc".to_string(),
        "--dev".to_string(),
        "/dev".to_string(),
        "--tmpfs".to_string(),
        "/tmp".to_string(),
    ]);

    let ws_has_content = !spec.sandbox.workspace_root.as_os_str().is_empty();
    let ws_is_rw = ws_has_content
        && spec
            .sandbox
            .read_write_paths
            .iter()
            .any(|p| paths_match(p, &spec.sandbox.workspace_root));

    if ws_has_content {
        let ws = path_str(&spec.sandbox.workspace_root, "workspace_root")?;
        args.push(if ws_is_rw { "--bind" } else { "--ro-bind" }.to_string());
        args.push(ws.to_string());
        args.push(ws.to_string());
    }

    for ro in &spec.sandbox.read_only_paths {
        if ws_has_content && paths_match(ro, &spec.sandbox.workspace_root) {
            continue;
        }
        let s = path_str(ro, "read_only_paths")?;
        args.push("--ro-bind-try".to_string());
        args.push(s.to_string());
        args.push(s.to_string());
    }

    for rw in &spec.sandbox.read_write_paths {
        if ws_has_content && paths_match(rw, &spec.sandbox.workspace_root) {
            continue;
        }
        let s = path_str(rw, "read_write_paths")?;
        args.push("--bind".to_string());
        args.push(s.to_string());
        args.push(s.to_string());
    }

    // Bind explicit program executable if it lives outside standard system roots.
    if spec.program.is_absolute()
        && let Some(prog_s) = spec.program.to_str()
        && !prog_s.starts_with("/usr/")
        && !prog_s.starts_with("/bin/")
        && !prog_s.starts_with("/sbin/")
        && !prog_s.starts_with("/lib")
    {
        validate_no_nul(prog_s, "program")?;
        args.push("--ro-bind-try".to_string());
        args.push(prog_s.to_string());
        args.push(prog_s.to_string());
    }

    // Mandatory read-only re-binds AFTER workspace/RW mounts.
    if ws_has_content {
        for protected in [".git", ".infrared"] {
            let sub = spec.sandbox.workspace_root.join(protected);
            let s = path_str(&sub, "protected workspace subpath")?;
            args.push("--ro-bind-try".to_string());
            args.push(s.to_string());
            args.push(s.to_string());
        }
    }

    for denied in &spec.sandbox.denied_paths {
        let s = path_str(denied, "denied_paths")?;
        if denied.is_dir() {
            args.push("--tmpfs".to_string());
            args.push(s.to_string());
        } else if denied.exists() {
            args.push("--ro-bind".to_string());
            args.push("/dev/null".to_string());
            args.push(s.to_string());
        }
    }

    args.push("--clearenv".to_string());
    let mut env_map: BTreeMap<String, String> = spec.env.clone();
    env_map
        .entry("PATH".to_string())
        .or_insert_with(|| "/usr/local/bin:/usr/bin:/bin".to_string());
    if !spec.cwd.as_os_str().is_empty() {
        env_map
            .entry("HOME".to_string())
            .or_insert_with(|| spec.cwd.to_string_lossy().into_owned());
    }
    if let NetworkMode::ProxyAllowlist { proxy_addr, .. } = &spec.sandbox.network_mode {
        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            env_map.insert(key.to_string(), proxy_addr.clone());
        }
    }

    for (k, v) in &env_map {
        validate_no_nul(k, "env key")?;
        validate_no_nul(v, "env value")?;
        args.push("--setenv".to_string());
        args.push(k.clone());
        args.push(v.clone());
    }

    if !spec.cwd.as_os_str().is_empty() {
        let cwd = path_str(&spec.cwd, "cwd")?;
        args.push("--chdir".to_string());
        args.push(cwd.to_string());
    }

    if let Some(fd) = seccomp_fd {
        args.push("--seccomp".to_string());
        args.push(fd.to_string());
    }

    args.push("--".to_string());
    args.push(path_str(&spec.program, "program")?.to_string());
    for arg in &spec.args {
        validate_no_nul(arg, "arg")?;
        args.push(arg.clone());
    }

    Ok(args)
}

#[cfg(target_os = "linux")]
fn find_bwrap_binary() -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var).filter(|d| !d.as_os_str().is_empty()) {
        let candidate = dir.join("bwrap");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn apparmor_userns_restricted() -> bool {
    std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

#[async_trait]
impl SandboxBackend for BubblewrapBackend {
    fn backend_name(&self) -> &'static str {
        "bubblewrap"
    }

    fn is_available(&self) -> anyhow::Result<()> {
        #[cfg(not(target_os = "linux"))]
        {
            Err(IrError::SandboxUnavailable {
                backend: self.backend_name().to_string(),
                reason: "bubblewrap is only supported on Linux".to_string(),
            }
            .into())
        }
        #[cfg(target_os = "linux")]
        {
            let Some(bwrap) = find_bwrap_binary() else {
                return Err(IrError::SandboxUnavailable {
                    backend: self.backend_name().to_string(),
                    reason: "`bwrap` binary not found on PATH (install `bubblewrap` or pass `--sandbox=oci`)".to_string(),
                }
                .into());
            };

            let probe = std::process::Command::new(&bwrap)
                .args(["--ro-bind", "/", "/", "--unshare-pid", "--", "true"])
                .output();
            match probe {
                Ok(out) if out.status.success() => Ok(()),
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    let restricted = apparmor_userns_restricted()
                        || stderr.contains("uid map")
                        || stderr.contains("Permission denied")
                        || stderr.contains("Operation not permitted")
                        || stderr.contains("namespace");
                    let reason = if restricted {
                        format!(
                            "unprivileged user namespaces appear restricted (Ubuntu AppArmor userns restriction: `{stderr}`). Create an AppArmor profile for `bwrap`, adjust `kernel.apparmor_restrict_unprivileged_userns`, or pass `--sandbox=oci`"
                        )
                    } else {
                        format!("`bwrap` probe failed: {stderr}")
                    };
                    Err(IrError::SandboxUnavailable {
                        backend: self.backend_name().to_string(),
                        reason,
                    }
                    .into())
                }
                Err(err) => Err(IrError::SandboxUnavailable {
                    backend: self.backend_name().to_string(),
                    reason: format!("failed executing `{}`: {err}", bwrap.display()),
                }
                .into()),
            }
        }
    }

    async fn execute_and_reap(&self, spec: SpawnSpec) -> anyhow::Result<ExecutionOutcome> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = spec;
            Err(IrError::SandboxUnavailable {
                backend: self.backend_name().to_string(),
                reason: "bubblewrap is only supported on Linux".to_string(),
            }
            .into())
        }
        #[cfg(target_os = "linux")]
        {
            use std::io::Write;
            use std::os::fd::AsRawFd;

            let bwrap = find_bwrap_binary().ok_or_else(|| IrError::SandboxUnavailable {
                backend: self.backend_name().to_string(),
                reason: "`bwrap` binary not found on PATH".to_string(),
            })?;

            let mut guards: Vec<Box<dyn std::any::Any + Send>> = Vec::new();
            let mut seccomp_raw_fd: Option<i32> = None;

            if self.enable_seccomp
                && let Some(arch) = host_seccomp_arch()
            {
                let bpf = generate_default_seccomp_bpf(arch);
                let mut tmp = tempfile::NamedTempFile::new()?;
                tmp.write_all(&bpf)?;
                tmp.flush()?;
                let ro_file = std::fs::File::open(tmp.path())?;
                seccomp_raw_fd = Some(ro_file.as_raw_fd());
                guards.push(Box::new(ro_file));
                guards.push(Box::new(tmp));
            }

            let args = build_bwrap_args(&spec, seccomp_raw_fd)?;
            let mut cmd = Command::new(bwrap);
            cmd.args(&args);

            if let Some(fd) = seccomp_raw_fd {
                // SAFETY: `pre_exec` runs right after fork in the child process before exec;
                // `libc::fcntl` is async-signal-safe and clears `FD_CLOEXEC` only in the child.
                unsafe {
                    cmd.pre_exec(move || {
                        if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
            }

            let reaped = spawn_and_reap_with_guards(cmd, self.reap_config, None, guards).await?;
            Ok(reaped.outcome)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ir_core::SandboxPolicy;
    use std::path::PathBuf;
    use tempfile::tempdir;

    #[test]
    fn build_bwrap_args_places_ro_git_and_infrared_after_rw_workspace_bind() {
        let dir = tempdir().unwrap();
        let ws = dir.path();
        let spec = SpawnSpec {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), "true".into()],
            cwd: ws.to_path_buf(),
            env: BTreeMap::from([("FOO".into(), "bar".into())]),
            sandbox: SandboxPolicy {
                workspace_root: ws.to_path_buf(),
                read_only_paths: vec![],
                read_write_paths: vec![ws.to_path_buf()],
                denied_paths: vec![],
                network_mode: NetworkMode::Disabled,
            },
        };

        let args = build_bwrap_args(&spec, Some(7)).unwrap();
        assert!(args.contains(&"--unshare-net".to_string()));
        assert!(args.windows(2).any(|w| w == ["--seccomp", "7"]));

        let ws_s = ws.to_string_lossy().into_owned();
        let git_s = ws.join(".git").to_string_lossy().into_owned();
        let ir_s = ws.join(".infrared").to_string_lossy().into_owned();

        let rw_pos = args
            .windows(3)
            .position(|w| w == ["--bind", &ws_s, &ws_s])
            .expect("workspace RW bind present");
        let git_pos = args
            .windows(3)
            .position(|w| w == ["--ro-bind-try", &git_s, &git_s])
            .expect(".git RO re-bind present");
        let ir_pos = args
            .windows(3)
            .position(|w| w == ["--ro-bind-try", &ir_s, &ir_s])
            .expect(".infrared RO re-bind present");

        assert!(git_pos > rw_pos);
        assert!(ir_pos > rw_pos);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn live_bwrap_protects_git_and_infrared_even_when_workspace_is_rw() {
        let backend = BubblewrapBackend::new();
        if backend.is_available().is_err() {
            return;
        }

        let dir = tempdir().unwrap();
        let ws = dir.path();
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        std::fs::create_dir_all(ws.join(".infrared")).unwrap();
        std::fs::write(ws.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(ws.join(".infrared/env.toml"), "schema_version = 1\n").unwrap();

        let spec = SpawnSpec {
            program: PathBuf::from("/bin/sh"),
            args: vec![
                "-c".into(),
                "echo ok > allowed.txt; (echo pwn > .git/HEAD 2>/dev/null && echo GIT_WRITABLE || echo GIT_RO); (echo pwn > .infrared/env.toml 2>/dev/null && echo IR_WRITABLE || echo IR_RO)".into(),
            ],
            cwd: ws.to_path_buf(),
            env: BTreeMap::new(),
            sandbox: SandboxPolicy {
                workspace_root: ws.to_path_buf(),
                read_only_paths: vec![],
                read_write_paths: vec![ws.to_path_buf()],
                denied_paths: vec![],
                network_mode: NetworkMode::Disabled,
            },
        };

        let out = backend.execute_and_reap(spec).await.unwrap();
        assert_eq!(out.exit_code, 0, "stderr: {}", out.stderr);
        assert!(out.stdout.contains("GIT_RO"), "stdout: {}", out.stdout);
        assert!(out.stdout.contains("IR_RO"), "stdout: {}", out.stdout);
        assert_eq!(
            std::fs::read_to_string(ws.join("allowed.txt"))
                .unwrap()
                .trim(),
            "ok"
        );
        assert_eq!(
            std::fs::read_to_string(ws.join(".git/HEAD")).unwrap(),
            "ref: refs/heads/main\n"
        );
    }
}
