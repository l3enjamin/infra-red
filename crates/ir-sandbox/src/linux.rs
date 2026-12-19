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

#[cfg(target_os = "linux")]
struct CreatedDirCleanup {
    paths: Vec<PathBuf>,
}

#[cfg(target_os = "linux")]
impl Drop for CreatedDirCleanup {
    fn drop(&mut self) {
        for p in self.paths.iter().rev() {
            // Only removes empty directories created as bwrap mountpoints.
            let _ = std::fs::remove_dir(p);
        }
    }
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
/// Protected `.git` and `.infrared` directories are overlaid read-only (or masked
/// read-only via `--tmpfs` + `--remount-ro` if absent) AFTER workspace and explicit RW binds.
pub fn build_bwrap_args(spec: &SpawnSpec, seccomp_fd: Option<i32>) -> anyhow::Result<Vec<String>> {
    if matches!(
        spec.sandbox.network_mode,
        NetworkMode::ProxyAllowlist { .. }
    ) {
        return Err(IrError::SandboxUnavailable {
            backend: "bubblewrap".to_string(),
            reason: "NetworkMode::ProxyAllowlist cannot be enforced cleanly inside --unshare-net without a namespace proxy bridge; use NetworkMode::Disabled or host proxy bridge".to_string(),
        }
        .into());
    }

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
        // Minimal /etc subset to avoid exposing host secrets (e.g. /etc/ssh, /etc/ssl/private).
        ("--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache"),
        ("--ro-bind-try", "/etc/ld.so.conf", "/etc/ld.so.conf"),
        ("--ro-bind-try", "/etc/ld.so.conf.d", "/etc/ld.so.conf.d"),
        ("--ro-bind-try", "/etc/ssl/certs", "/etc/ssl/certs"),
        (
            "--ro-bind-try",
            "/etc/ca-certificates",
            "/etc/ca-certificates",
        ),
        ("--ro-bind-try", "/etc/pki", "/etc/pki"),
        ("--ro-bind-try", "/etc/passwd", "/etc/passwd"),
        ("--ro-bind-try", "/etc/group", "/etc/group"),
        ("--ro-bind-try", "/etc/nsswitch.conf", "/etc/nsswitch.conf"),
        ("--ro-bind-try", "/etc/hosts", "/etc/hosts"),
        ("--ro-bind-try", "/etc/resolv.conf", "/etc/resolv.conf"),
        ("--ro-bind-try", "/etc/localtime", "/etc/localtime"),
        ("--ro-bind-try", "/etc/timezone", "/etc/timezone"),
        ("--ro-bind-try", "/etc/alternatives", "/etc/alternatives"),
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

    // Bind explicit program (and safe parent prefix such as nvm/pyenv/venv root) if outside system roots.
    if spec.program.is_absolute()
        && let Some(prog_s) = spec.program.to_str()
        && !prog_s.starts_with("/usr/")
        && !prog_s.starts_with("/bin/")
        && !prog_s.starts_with("/sbin/")
        && !prog_s.starts_with("/lib")
    {
        validate_no_nul(prog_s, "program")?;
        let mut bound_prefix = false;
        if let Some(parent) = spec.program.parent() {
            let bind_dir = if parent.file_name().and_then(|n| n.to_str()) == Some("bin")
                && let Some(grand) = parent.parent()
                && !is_broad_host_root(grand)
            {
                Some(grand)
            } else if !is_broad_host_root(parent) {
                Some(parent)
            } else {
                None
            };
            if let Some(dir) = bind_dir {
                let ds = path_str(dir, "program prefix")?;
                args.push("--ro-bind-try".to_string());
                args.push(ds.to_string());
                args.push(ds.to_string());
                bound_prefix = true;
            }
        }
        if !bound_prefix {
            args.push("--ro-bind-try".to_string());
            args.push(prog_s.to_string());
            args.push(prog_s.to_string());
        }
    }

    // Mandatory read-only overlays AFTER workspace and RW binds.
    if ws_has_content {
        for protected in [".git", ".infrared"] {
            let sub = spec.sandbox.workspace_root.join(protected);
            let s = path_str(&sub, "protected workspace subpath")?;
            match std::fs::symlink_metadata(&sub) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    anyhow::bail!(
                        "protected workspace subpath `{}` must not be a symlink",
                        sub.display()
                    );
                }
                Ok(meta) => {
                    args.push("--ro-bind".to_string());
                    args.push(s.to_string());
                    args.push(s.to_string());
                    if protected == ".git"
                        && meta.file_type().is_file()
                        && let Some(gitdir) =
                            resolve_gitdir_pointer(&spec.sandbox.workspace_root, &sub)
                        && is_within_bound_roots(&gitdir, spec)
                    {
                        let gs = path_str(&gitdir, "resolved gitdir")?;
                        args.push("--ro-bind".to_string());
                        args.push(gs.to_string());
                        args.push(gs.to_string());
                    }
                }
                Err(_) if ws_is_rw => {
                    // Mask absent `.git`/`.infrared` on writable workspaces as empty read-only tmpfs.
                    args.push("--perms".to_string());
                    args.push("0555".to_string());
                    args.push("--tmpfs".to_string());
                    args.push(s.to_string());
                    args.push("--remount-ro".to_string());
                    args.push(s.to_string());
                }
                Err(_) => {
                    // Read-only workspace cannot create new subdirectories on host anyway.
                }
            }
        }
    }

    for denied in &spec.sandbox.denied_paths {
        let s = path_str(denied, "denied_paths")?;
        if let Ok(meta) = std::fs::symlink_metadata(denied) {
            if meta.file_type().is_dir() {
                if is_within_bound_roots(denied, spec) {
                    args.push("--tmpfs".to_string());
                    args.push(s.to_string());
                }
            } else if meta.file_type().is_symlink() {
                if let Ok(canon) = std::fs::canonicalize(denied)
                    && is_within_bound_roots(&canon, spec)
                {
                    let cs = path_str(&canon, "denied_paths symlink target")?;
                    if denied.is_dir() {
                        args.push("--tmpfs".to_string());
                        args.push(cs.to_string());
                    } else {
                        args.push("--ro-bind".to_string());
                        args.push("/dev/null".to_string());
                        args.push(cs.to_string());
                    }
                }
            } else if is_within_bound_roots(denied, spec) {
                args.push("--ro-bind".to_string());
                args.push("/dev/null".to_string());
                args.push(s.to_string());
            }
        }
    }

    args.push("--clearenv".to_string());
    let mut env_map: BTreeMap<String, String> = spec.env.clone();
    env_map
        .entry("PATH".to_string())
        .or_insert_with(|| "/usr/local/bin:/usr/bin:/bin".to_string());
    let writable_home = spec
        .sandbox
        .read_write_paths
        .first()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "/tmp".to_string());
    env_map.entry("HOME".to_string()).or_insert(writable_home);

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

fn is_broad_host_root(p: &Path) -> bool {
    matches!(
        p.to_str(),
        Some("/" | "/tmp" | "/var" | "/home" | "/Users" | "/opt" | "/usr")
    )
}

fn resolve_gitdir_pointer(workspace_root: &Path, git_file: &Path) -> Option<std::path::PathBuf> {
    let content = std::fs::read_to_string(git_file).ok()?;
    let raw = content
        .lines()
        .find_map(|line| line.strip_prefix("gitdir:"))?
        .trim();
    if raw.is_empty() {
        return None;
    }
    let candidate = Path::new(raw);
    let resolved = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        workspace_root.join(candidate)
    };
    std::fs::canonicalize(resolved).ok()
}

fn is_within_bound_roots(target: &Path, spec: &SpawnSpec) -> bool {
    let target_canon = std::fs::canonicalize(target).ok();
    let check_root = |root: &Path| {
        if root.as_os_str().is_empty() {
            return false;
        }
        if target.starts_with(root) {
            return true;
        }
        match (target_canon.as_deref(), std::fs::canonicalize(root).ok()) {
            (Some(tc), Some(rc)) => tc.starts_with(&rc),
            _ => false,
        }
    };

    if check_root(&spec.sandbox.workspace_root) {
        return true;
    }
    if spec.sandbox.read_only_paths.iter().any(|p| check_root(p))
        || spec.sandbox.read_write_paths.iter().any(|p| check_root(p))
    {
        return true;
    }
    [
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/ssl/certs",
        "/etc/ca-certificates",
        "/etc/pki",
        "/etc/passwd",
        "/etc/group",
        "/etc/nsswitch.conf",
        "/etc/hosts",
        "/etc/resolv.conf",
        "/etc/localtime",
        "/etc/timezone",
        "/etc/alternatives",
    ]
    .iter()
    .any(|root| check_root(Path::new(root)))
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

            // Track absent `.git`/`.infrared` on writable workspaces so any empty mountpoint
            // created by `bwrap --tmpfs` is removed cleanly after the sandbox exits.
            let mut created_dirs = Vec::new();
            let ws_is_rw = !spec.sandbox.workspace_root.as_os_str().is_empty()
                && spec
                    .sandbox
                    .read_write_paths
                    .iter()
                    .any(|p| paths_match(p, &spec.sandbox.workspace_root));
            if ws_is_rw {
                for protected in [".git", ".infrared"] {
                    let sub = spec.sandbox.workspace_root.join(protected);
                    if std::fs::symlink_metadata(&sub).is_err() {
                        created_dirs.push(sub);
                    }
                }
            }
            let _mountpoint_cleanup = CreatedDirCleanup {
                paths: created_dirs,
            };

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
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        // Leave `.infrared` absent to test `--perms 0555 --tmpfs ... --remount-ro ...`.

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
            .position(|w| w == ["--ro-bind", &git_s, &git_s])
            .expect(".git RO re-bind present");
        let ir_pos = args
            .windows(4)
            .position(|w| w == ["--tmpfs", &ir_s, "--remount-ro", &ir_s])
            .expect("missing .infrared masked read-only");

        assert!(git_pos > rw_pos);
        assert!(ir_pos > rw_pos);
    }

    #[test]
    fn build_bwrap_args_narrows_etc_protects_gitdir_pointer_and_skips_unbound_denied_symlink() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join("worktree");
        let real_gitdir = dir.path().join("repo-gitdir");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&real_gitdir).unwrap();
        let real_gitdir_canon = std::fs::canonicalize(&real_gitdir).unwrap();
        std::fs::write(
            ws.join(".git"),
            format!("gitdir: {}\n", real_gitdir_canon.display()),
        )
        .unwrap();

        #[cfg(unix)]
        let (_outside_dir, denied_paths) = {
            let outside_dir = tempdir().unwrap();
            let outside_secret = outside_dir.path().join("outside.txt");
            std::fs::write(&outside_secret, "secret").unwrap();
            let outside_link = ws.join("outside_link");
            std::os::unix::fs::symlink(&outside_secret, &outside_link).unwrap();
            (outside_dir, vec![outside_link])
        };
        #[cfg(not(unix))]
        let denied_paths = vec![];

        let spec = SpawnSpec {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), "true".into()],
            cwd: ws.clone(),
            env: BTreeMap::new(),
            sandbox: SandboxPolicy {
                workspace_root: ws.clone(),
                read_only_paths: vec![],
                read_write_paths: vec![ws.clone(), real_gitdir_canon.clone()],
                denied_paths,
                network_mode: NetworkMode::Disabled,
            },
        };

        let args = build_bwrap_args(&spec, None).unwrap();
        // Full /etc must not be mounted.
        assert!(
            !args
                .windows(3)
                .any(|w| w == ["--ro-bind-try", "/etc", "/etc"])
        );
        assert!(
            args.windows(3)
                .any(|w| w == ["--ro-bind-try", "/etc/resolv.conf", "/etc/resolv.conf"])
        );

        let gd_s = real_gitdir_canon.to_string_lossy().into_owned();
        let rw_gd_pos = args
            .windows(3)
            .position(|w| w == ["--bind", &gd_s, &gd_s])
            .expect("gitdir RW bind present");
        let ro_gd_pos = args
            .windows(3)
            .position(|w| w == ["--ro-bind", &gd_s, &gd_s])
            .expect("gitdir RO re-bind present");
        assert!(ro_gd_pos > rw_gd_pos);

        // No /dev/null bind should be emitted for a symlink target outside all bound trees.
        assert!(!args.windows(2).any(|w| w == ["--ro-bind", "/dev/null"]));
    }

    #[test]
    fn build_bwrap_args_fails_closed_on_proxy_allowlist_and_ro_home() {
        let dir = tempdir().unwrap();
        let ws = dir.path();
        let spec = SpawnSpec {
            program: PathBuf::from("/bin/sh"),
            args: vec![],
            cwd: ws.to_path_buf(),
            env: BTreeMap::new(),
            sandbox: SandboxPolicy {
                workspace_root: ws.to_path_buf(),
                read_only_paths: vec![ws.to_path_buf()],
                read_write_paths: vec![],
                denied_paths: vec![],
                network_mode: NetworkMode::Disabled,
            },
        };
        let args = build_bwrap_args(&spec, None).unwrap();
        assert!(args.windows(2).any(|w| w == ["HOME", "/tmp"]));

        let proxy_spec = SpawnSpec {
            sandbox: SandboxPolicy {
                network_mode: NetworkMode::ProxyAllowlist {
                    domains: vec!["api.github.com".into()],
                    proxy_addr: "http://127.0.0.1:8080".into(),
                },
                ..spec.sandbox
            },
            ..spec
        };
        assert!(build_bwrap_args(&proxy_spec, None).is_err());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn live_bwrap_protects_git_and_infrared_even_when_workspace_is_rw() {
        let backend = BubblewrapBackend::new();
        if let Err(err) = backend.is_available() {
            eprintln!(
                "SKIPPED: live_bwrap_protects_git_and_infrared_even_when_workspace_is_rw: {err}"
            );
            return;
        }

        let dir = tempdir().unwrap();
        let ws = dir.path();
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        std::fs::write(ws.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        // Intentionally leave `.infrared` absent on host to verify RO mask & post-run cleanup.

        let secret_link = ws.join("secret_link");
        let secret_target = ws.join("real_secret.txt");
        std::fs::write(&secret_target, "top-secret\n").unwrap();
        std::os::unix::fs::symlink(&secret_target, &secret_link).unwrap();

        let spec = SpawnSpec {
            program: PathBuf::from("/bin/sh"),
            args: vec![
                "-c".into(),
                "echo ok > allowed.txt; (echo pwn > .git/HEAD 2>/dev/null && echo GIT_WRITABLE || echo GIT_RO); (mkdir -p .infrared/bin 2>/dev/null && echo IR_WRITABLE || echo IR_RO); cat secret_link 2>/dev/null || true".into(),
            ],
            cwd: ws.to_path_buf(),
            env: BTreeMap::new(),
            sandbox: SandboxPolicy {
                workspace_root: ws.to_path_buf(),
                read_only_paths: vec![],
                read_write_paths: vec![ws.to_path_buf()],
                denied_paths: vec![secret_link],
                network_mode: NetworkMode::Disabled,
            },
        };

        let out = backend.execute_and_reap(spec).await.unwrap();
        assert_eq!(out.exit_code, 0, "stderr: {}", out.stderr);
        assert!(out.stdout.contains("GIT_RO"), "stdout: {}", out.stdout);
        assert!(out.stdout.contains("IR_RO"), "stdout: {}", out.stdout);
        assert!(!out.stdout.contains("top-secret"));
        assert!(
            !ws.join(".infrared").exists(),
            "host .infrared mountpoint leaked"
        );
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
