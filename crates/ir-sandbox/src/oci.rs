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

/// Builds container `run` arguments for `podman` / `docker` with all capabilities dropped,
/// `--no-new-privileges`, PID limits, network policy, and `.git`/`.infrared` read-only overlays.
pub fn build_oci_args(image: &str, spec: &SpawnSpec) -> anyhow::Result<Vec<String>> {
    let mut args = vec![
        "run".to_string(),
        "--rm".to_string(),
        "--init".to_string(),
        "--cap-drop=ALL".to_string(),
        "--security-opt=no-new-privileges:true".to_string(),
        "--pids-limit=256".to_string(),
    ];

    let mut env_map: BTreeMap<String, String> = spec.env.clone();
    match &spec.sandbox.network_mode {
        NetworkMode::Disabled => args.push("--network=none".to_string()),
        NetworkMode::ProxyAllowlist { proxy_addr, .. } => {
            args.push("--network=host".to_string());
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
        NetworkMode::Unrestricted => {}
    }

    let ws_has_content = !spec.sandbox.workspace_root.as_os_str().is_empty();
    let ws_is_rw = ws_has_content
        && spec
            .sandbox
            .read_write_paths
            .iter()
            .any(|p| p == &spec.sandbox.workspace_root);

    if ws_has_content {
        let ws = path_string(&spec.sandbox.workspace_root, "workspace_root")?;
        let mode = if ws_is_rw { "rw" } else { "ro" };
        args.push("-v".to_string());
        args.push(format!("{ws}:{ws}:{mode}"));
    }

    for ro in &spec.sandbox.read_only_paths {
        if ws_has_content && ro == &spec.sandbox.workspace_root {
            continue;
        }
        let s = path_string(ro, "read_only_paths")?;
        args.push("-v".to_string());
        args.push(format!("{s}:{s}:ro"));
    }

    for rw in &spec.sandbox.read_write_paths {
        if ws_has_content && rw == &spec.sandbox.workspace_root {
            continue;
        }
        let s = path_string(rw, "read_write_paths")?;
        args.push("-v".to_string());
        args.push(format!("{s}:{s}:rw"));
    }

    if ws_has_content {
        for protected in [".git", ".infrared"] {
            let sub = spec.sandbox.workspace_root.join(protected);
            if sub.exists() {
                let s = path_string(&sub, "protected workspace subpath")?;
                args.push("-v".to_string());
                args.push(format!("{s}:{s}:ro"));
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
        let args = build_oci_args(&self.image, &spec)?;
        let mut cmd = Command::new(runtime);
        cmd.args(&args);
        let reaped = spawn_and_reap_command(cmd, self.reap_config).await?;
        Ok(reaped.outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ir_core::SandboxPolicy;
    use tempfile::tempdir;

    #[test]
    fn build_oci_args_hardens_capabilities_network_and_protected_mounts() {
        let dir = tempdir().unwrap();
        let ws = dir.path();
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        std::fs::create_dir_all(ws.join(".infrared")).unwrap();

        let spec = SpawnSpec {
            program: PathBuf::from("echo"),
            args: vec!["hi".into()],
            cwd: ws.to_path_buf(),
            env: BTreeMap::from([("A".into(), "1".into())]),
            sandbox: SandboxPolicy {
                workspace_root: ws.to_path_buf(),
                read_only_paths: vec![],
                read_write_paths: vec![ws.to_path_buf()],
                denied_paths: vec![],
                network_mode: NetworkMode::Disabled,
            },
        };

        let args = build_oci_args("alpine:3.20", &spec).unwrap();
        assert!(args.contains(&"--cap-drop=ALL".to_string()));
        assert!(args.contains(&"--security-opt=no-new-privileges:true".to_string()));
        assert!(args.contains(&"--network=none".to_string()));
        let ws_s = ws.to_string_lossy().into_owned();
        assert!(args.contains(&format!("{ws_s}:{ws_s}:rw")));
        assert!(args.contains(&format!("{ws_s}/.git:{ws_s}/.git:ro")));
        assert!(args.contains(&format!("{ws_s}/.infrared:{ws_s}/.infrared:ro")));
    }
}
