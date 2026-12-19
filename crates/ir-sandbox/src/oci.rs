//! Opt-in rootless OCI container (`podman` / `docker`) sandbox backend (`IR-303`).

use crate::reaper::{ReapConfig, spawn_and_reap_command};
use async_trait::async_trait;
use ir_core::{ExecutionOutcome, IrError, NetworkMode, SandboxBackend, SpawnSpec};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use tokio::process::Command;

/// Default container image used by [`OciSandboxBackend`] when no custom image is configured.
pub const DEFAULT_OCI_IMAGE: &str = "debian:bookworm-slim";

/// Opt-in `--sandbox=oci` confinement backend delegating to `podman` or `docker`.
#[derive(Debug, Clone)]
pub struct OciSandboxBackend {
    runtime_override: Option<PathBuf>,
    image: String,
    reap_config: ReapConfig,
}

impl Default for OciSandboxBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl OciSandboxBackend {
    pub fn new() -> Self {
        Self {
            runtime_override: None,
            image: DEFAULT_OCI_IMAGE.to_string(),
            reap_config: ReapConfig::default(),
        }
    }

    pub fn with_image(mut self, image: impl Into<String>) -> Self {
        self.image = image.into();
        self
    }

    pub fn with_runtime(mut self, binary: impl Into<PathBuf>) -> Self {
        self.runtime_override = Some(binary.into());
        self
    }

    pub fn with_reap_config(mut self, reap_config: ReapConfig) -> Self {
        self.reap_config = reap_config;
        self
    }

    fn resolve_runtime(&self) -> anyhow::Result<PathBuf> {
        if let Some(bin) = &self.runtime_override {
            if bin.is_file() {
                return Ok(bin.clone());
            }
            return Err(IrError::SandboxUnavailable {
                backend: "oci".to_string(),
                reason: format!("configured OCI runtime `{}` was not found", bin.display()),
            }
            .into());
        }
        for name in ["podman", "docker"] {
            if let Some(found) = find_binary_on_path(name) {
                return Ok(found);
            }
        }
        Err(IrError::SandboxUnavailable {
            backend: "oci".to_string(),
            reason: "neither `podman` nor `docker` was found on PATH for `--sandbox=oci`"
                .to_string(),
        }
        .into())
    }
}

fn find_binary_on_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var).filter(|d| !d.as_os_str().is_empty()) {
        #[cfg(windows)]
        let candidates = [
            dir.join(format!("{name}.exe")),
            dir.join(format!("{name}.cmd")),
        ];
        #[cfg(not(windows))]
        let candidates = [dir.join(name)];
        if let Some(found) = candidates.into_iter().find(|p| p.is_file()) {
            return Some(found);
        }
    }
    None
}

fn path_string(p: &Path, context: &str) -> anyhow::Result<String> {
    let s = p
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF-8 path in {context}: {}", p.display()))?;
    if s.contains('\0') {
        anyhow::bail!("NUL byte not allowed in {context}");
    }
    Ok(s.to_string())
}

fn mount_path_string(p: &Path, context: &str) -> anyhow::Result<String> {
    let s = path_string(p, context)?;
    if s.contains([',', '"', '\n', '\r']) {
        anyhow::bail!(
            "unsupported character (`,`, `\"`, newline) in OCI mount path for {context}: {s}"
        );
    }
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

fn bind_mount_spec(src: &str, dst: &str, read_only: bool) -> String {
    if read_only {
        format!("type=bind,src={src},dst={dst},readonly")
    } else {
        format!("type=bind,src={src},dst={dst}")
    }
}

/// Drops/removes any container whose ID was written to `--cidfile` when the invocation is
/// cancelled, times out, or drops mid-flight so daemon-managed containers are never orphaned.
struct OciCidCleanup {
    runtime: PathBuf,
    cid_path: PathBuf,
    active: bool,
}

impl Drop for OciCidCleanup {
    fn drop(&mut self) {
        if self.active
            && let Ok(cid) = std::fs::read_to_string(&self.cid_path)
        {
            let cid = cid.trim();
            if !cid.is_empty() {
                let _ = std::process::Command::new(&self.runtime)
                    .args(["rm", "-f", cid])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
        }
        let _ = std::fs::remove_file(&self.cid_path);
    }
}

/// Builds container `run` arguments for `podman` / `docker` with all capabilities dropped,
/// `--no-new-privileges`, PID limits, network policy, `--mount` bind safety, `denied_paths`,
/// and `.git`/`.infrared` read-only overlays.
pub fn build_oci_args(image: &str, spec: &SpawnSpec) -> anyhow::Result<Vec<String>> {
    if matches!(
        spec.sandbox.network_mode,
        NetworkMode::ProxyAllowlist { .. }
    ) {
        return Err(IrError::SandboxUnavailable {
            backend: "oci".to_string(),
            reason: "NetworkMode::ProxyAllowlist cannot be enforced safely under --network=host; use NetworkMode::Disabled or a container network bridge".to_string(),
        }
        .into());
    }

    let mut args = vec![
        "run".to_string(),
        "--rm".to_string(),
        "--init".to_string(),
        "--cap-drop=ALL".to_string(),
        "--security-opt=no-new-privileges:true".to_string(),
        "--pids-limit=256".to_string(),
    ];

    let env_map: BTreeMap<String, String> = spec.env.clone();
    match &spec.sandbox.network_mode {
        NetworkMode::Disabled => args.push("--network=none".to_string()),
        NetworkMode::ProxyAllowlist { .. } => unreachable!("handled above"),
        NetworkMode::Unrestricted => {}
    }

    let ws_has_content = !spec.sandbox.workspace_root.as_os_str().is_empty();
    let ws_is_rw = ws_has_content
        && spec
            .sandbox
            .read_write_paths
            .iter()
            .any(|p| paths_match(p, &spec.sandbox.workspace_root));

    if ws_has_content {
        let ws = mount_path_string(&spec.sandbox.workspace_root, "workspace_root")?;
        args.push("--mount".to_string());
        args.push(bind_mount_spec(&ws, &ws, !ws_is_rw));
    }

    for ro in &spec.sandbox.read_only_paths {
        if ws_has_content && paths_match(ro, &spec.sandbox.workspace_root) {
            continue;
        }
        let s = mount_path_string(ro, "read_only_paths")?;
        args.push("--mount".to_string());
        args.push(bind_mount_spec(&s, &s, true));
    }

    for rw in &spec.sandbox.read_write_paths {
        if ws_has_content && paths_match(rw, &spec.sandbox.workspace_root) {
            continue;
        }
        let s = mount_path_string(rw, "read_write_paths")?;
        args.push("--mount".to_string());
        args.push(bind_mount_spec(&s, &s, false));
    }

    // Mount explicit host program executable read-only if outside standard container image roots.
    if spec.program.is_absolute()
        && let Some(prog_s) = spec.program.to_str()
        && !prog_s.starts_with("/usr/")
        && !prog_s.starts_with("/bin/")
        && !prog_s.starts_with("/sbin/")
        && !prog_s.starts_with("/lib")
        && spec.program.exists()
    {
        let p = mount_path_string(&spec.program, "program")?;
        args.push("--mount".to_string());
        args.push(bind_mount_spec(&p, &p, true));
    }

    if ws_has_content {
        for protected in [".git", ".infrared"] {
            let sub = spec.sandbox.workspace_root.join(protected);
            match std::fs::symlink_metadata(&sub) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    anyhow::bail!(
                        "protected workspace subpath `{}` must not be a symlink",
                        sub.display()
                    );
                }
                Ok(_) => {
                    let s = mount_path_string(&sub, "protected workspace subpath")?;
                    args.push("--mount".to_string());
                    args.push(bind_mount_spec(&s, &s, true));
                }
                Err(_) if ws_is_rw => {
                    let s = mount_path_string(&sub, "protected workspace subpath")?;
                    args.push("--mount".to_string());
                    args.push(format!("type=tmpfs,dst={s},readonly"));
                }
                Err(_) => {}
            }
        }
    }

    for denied in &spec.sandbox.denied_paths {
        if let Ok(meta) = std::fs::symlink_metadata(denied) {
            if meta.file_type().is_dir() {
                let s = mount_path_string(denied, "denied_paths")?;
                args.push("--mount".to_string());
                args.push(format!("type=tmpfs,dst={s},readonly"));
            } else if meta.file_type().is_symlink() {
                if let Ok(canon) = std::fs::canonicalize(denied) {
                    let cs = mount_path_string(&canon, "denied_paths symlink target")?;
                    if denied.is_dir() {
                        args.push("--mount".to_string());
                        args.push(format!("type=tmpfs,dst={cs},readonly"));
                    } else {
                        args.push("--mount".to_string());
                        args.push(bind_mount_spec("/dev/null", &cs, true));
                    }
                }
            } else {
                let s = mount_path_string(denied, "denied_paths")?;
                args.push("--mount".to_string());
                args.push(bind_mount_spec("/dev/null", &s, true));
            }
        }
    }

    if !spec.cwd.as_os_str().is_empty() {
        args.push("-w".to_string());
        args.push(path_string(&spec.cwd, "cwd")?);
    }

    for (k, v) in &env_map {
        if k.contains('\0') || v.contains('\0') {
            anyhow::bail!("NUL byte not allowed in env entry");
        }
        args.push("-e".to_string());
        args.push(format!("{k}={v}"));
    }

    args.push(image.to_string());
    args.push(path_string(&spec.program, "program")?);
    for arg in &spec.args {
        if arg.contains('\0') {
            anyhow::bail!("NUL byte not allowed in arg");
        }
        args.push(arg.clone());
    }

    Ok(args)
}

#[async_trait]
impl SandboxBackend for OciSandboxBackend {
    fn backend_name(&self) -> &'static str {
        "oci"
    }

    fn is_available(&self) -> anyhow::Result<()> {
        let _ = self.resolve_runtime()?;
        Ok(())
    }

    async fn execute_and_reap(&self, spec: SpawnSpec) -> anyhow::Result<ExecutionOutcome> {
        let runtime = self.resolve_runtime()?;
        let base_args = build_oci_args(&self.image, &spec)?;

        // Reserve a non-existent path for `--cidfile` so timed-out/cancelled runs remove the
        // container inside `dockerd` / `podman` instead of only killing the CLI client.
        let cid_temp = tempfile::Builder::new().prefix("ir-oci-").tempfile()?;
        let cid_path = cid_temp.into_temp_path().to_path_buf();
        let _ = std::fs::remove_file(&cid_path);

        let mut args = vec![base_args[0].clone()];
        args.push(format!("--cidfile={}", path_string(&cid_path, "cidfile")?));
        args.extend(base_args.into_iter().skip(1));

        let mut cleanup = OciCidCleanup {
            runtime: runtime.clone(),
            cid_path,
            active: true,
        };

        let mut cmd = Command::new(&runtime);
        cmd.args(&args);
        let reaped = spawn_and_reap_command(cmd, self.reap_config).await?;
        if !reaped.timed_out && !reaped.cancelled {
            cleanup.active = false;
        }
        Ok(reaped.outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ir_core::SandboxPolicy;
    use tempfile::tempdir;

    #[test]
    fn build_oci_args_hardens_capabilities_network_mounts_and_denied_paths() {
        let dir = tempdir().unwrap();
        let ws = dir.path();
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        std::fs::create_dir_all(ws.join("secrets_dir")).unwrap();
        std::fs::write(ws.join("secret.key"), "secret").unwrap();
        // Leave `.infrared` absent to test `--tmpfs <ws>/.infrared:ro,noexec,nosuid`.

        let spec = SpawnSpec {
            program: PathBuf::from("echo"),
            args: vec!["hi".into()],
            cwd: ws.to_path_buf(),
            env: BTreeMap::from([("A".into(), "1".into())]),
            sandbox: SandboxPolicy {
                workspace_root: ws.to_path_buf(),
                read_only_paths: vec![],
                read_write_paths: vec![ws.to_path_buf()],
                denied_paths: vec![ws.join("secrets_dir"), ws.join("secret.key")],
                network_mode: NetworkMode::Disabled,
            },
        };

        let args = build_oci_args("alpine:3.20", &spec).unwrap();
        assert!(args.contains(&"--cap-drop=ALL".to_string()));
        assert!(args.contains(&"--security-opt=no-new-privileges:true".to_string()));
        assert!(args.contains(&"--network=none".to_string()));

        let ws_s = ws.to_string_lossy().into_owned();
        let git_s = ws.join(".git").to_string_lossy().into_owned();
        let ir_s = ws.join(".infrared").to_string_lossy().into_owned();
        let secrets_dir_s = ws.join("secrets_dir").to_string_lossy().into_owned();
        let secret_key_s = ws.join("secret.key").to_string_lossy().into_owned();
        assert!(args.contains(&format!("type=bind,src={ws_s},dst={ws_s}")));
        assert!(args.contains(&format!("type=bind,src={git_s},dst={git_s},readonly")));
        assert!(args.contains(&format!("type=tmpfs,dst={ir_s},readonly")));
        assert!(args.contains(&format!("type=tmpfs,dst={secrets_dir_s},readonly")));
        assert!(args.contains(&format!(
            "type=bind,src=/dev/null,dst={secret_key_s},readonly"
        )));

        // Colons in bind paths do not confuse `--mount` syntax.
        // NTFS forbids `:` outside drive prefixes, so Windows tests `ws` (e.g. `C:\...`).
        #[cfg(unix)]
        let colon_ws = {
            let p = ws.join("dir:with:colons");
            std::fs::create_dir_all(&p).unwrap();
            p
        };
        #[cfg(windows)]
        let colon_ws = ws.to_path_buf();
        assert!(colon_ws.to_string_lossy().contains(':'));
        let colon_spec = SpawnSpec {
            sandbox: SandboxPolicy {
                workspace_root: colon_ws.clone(),
                read_write_paths: vec![colon_ws],
                ..SandboxPolicy::default()
            },
            ..spec.clone()
        };
        assert!(build_oci_args("alpine:3.20", &colon_spec).is_ok());

        // ProxyAllowlist fails closed cleanly.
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
        assert!(build_oci_args("alpine:3.20", &proxy_spec).is_err());
    }
}
