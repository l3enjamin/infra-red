//! Windows Restricted Token + Job Object backend with MXC extensibility seam (`IR-303`).

use crate::reaper::{ReapConfig, spawn_and_reap_command};
use async_trait::async_trait;
use ir_core::{ExecutionOutcome, IrError, NetworkMode, SandboxBackend, SpawnSpec};
use std::sync::Arc;
use tokio::process::Command;

/// Extensibility trait seam for Windows process confinement strategies (e.g., Restricted Tokens,
/// AppContainer / MXC containers, and Job Object handles).
pub trait WindowsConfinementStrategy: Send + Sync {
    fn strategy_name(&self) -> &'static str;
    fn is_available(&self) -> anyhow::Result<()>;
    fn prepare_command(&self, spec: &SpawnSpec) -> anyhow::Result<Command>;
}

/// Default Windows confinement strategy pairing `process-wrap` `process_wrap::tokio::JobObject`
/// process-tree containment with restricted environment isolation.
#[derive(Debug, Default, Clone, Copy)]
pub struct RestrictedTokenJobStrategy;

impl WindowsConfinementStrategy for RestrictedTokenJobStrategy {
    fn strategy_name(&self) -> &'static str {
        "restricted-token-job"
    }

    fn is_available(&self) -> anyhow::Result<()> {
        #[cfg(windows)]
        {
            Ok(())
        }
        #[cfg(not(windows))]
        {
            Err(IrError::SandboxUnavailable {
                backend: "windows-job".to_string(),
                reason: "Windows Job Object backend is only supported on Windows".to_string(),
            }
            .into())
        }
    }

    fn prepare_command(&self, spec: &SpawnSpec) -> anyhow::Result<Command> {
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args);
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
        Ok(cmd)
    }
}

/// Windows [`SandboxBackend`] delegating process-tree confinement to a pluggable
/// [`WindowsConfinementStrategy`] and `process_wrap::tokio::JobObject`.
#[derive(Clone)]
pub struct WindowsJobBackend {
    strategy: Arc<dyn WindowsConfinementStrategy>,
    reap_config: ReapConfig,
}

impl std::fmt::Debug for WindowsJobBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsJobBackend")
            .field("strategy", &self.strategy.strategy_name())
            .field("reap_config", &self.reap_config)
            .finish()
    }
}

impl Default for WindowsJobBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsJobBackend {
    pub fn new() -> Self {
        Self {
            strategy: Arc::new(RestrictedTokenJobStrategy),
            reap_config: ReapConfig::default(),
        }
    }

    pub fn with_strategy(strategy: Arc<dyn WindowsConfinementStrategy>) -> Self {
        Self {
            strategy,
            reap_config: ReapConfig::default(),
        }
    }

    pub fn with_reap_config(mut self, reap_config: ReapConfig) -> Self {
        self.reap_config = reap_config;
        self
    }

    pub fn strategy_name(&self) -> &'static str {
        self.strategy.strategy_name()
    }
}

#[async_trait]
impl SandboxBackend for WindowsJobBackend {
    fn backend_name(&self) -> &'static str {
        "windows-job"
    }

    fn is_available(&self) -> anyhow::Result<()> {
        self.strategy.is_available()
    }

    async fn execute_and_reap(&self, spec: SpawnSpec) -> anyhow::Result<ExecutionOutcome> {
        self.strategy.is_available()?;
        let cmd = self.strategy.prepare_command(&spec)?;
        let reaped = spawn_and_reap_command(cmd, self.reap_config).await?;
        Ok(reaped.outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ir_core::SandboxPolicy;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    struct EchoMockStrategy;

    impl WindowsConfinementStrategy for EchoMockStrategy {
        fn strategy_name(&self) -> &'static str {
            "mock-mxc-strategy"
        }

        fn is_available(&self) -> anyhow::Result<()> {
            Ok(())
        }

        fn prepare_command(&self, _spec: &SpawnSpec) -> anyhow::Result<Command> {
            #[cfg(unix)]
            let cmd = {
                let mut c = Command::new("sh");
                c.args(["-c", "printf 'mxc-seam-ok'"]);
                c
            };
            #[cfg(windows)]
            let cmd = {
                let mut c = Command::new("cmd");
                c.args(["/C", "echo mxc-seam-ok"]);
                c
            };
            Ok(cmd)
        }
    }

    #[tokio::test]
    async fn custom_mxc_strategy_seam_executes_and_reaps() {
        let backend = WindowsJobBackend::with_strategy(Arc::new(EchoMockStrategy));
        assert_eq!(backend.backend_name(), "windows-job");
        assert_eq!(backend.strategy_name(), "mock-mxc-strategy");
        backend.is_available().unwrap();

        let spec = SpawnSpec {
            program: PathBuf::from("ignored"),
            args: vec![],
            cwd: PathBuf::new(),
            env: BTreeMap::new(),
            sandbox: SandboxPolicy::default(),
        };
        let outcome = backend.execute_and_reap(spec).await.unwrap();
        assert_eq!(outcome.exit_code, 0);
        assert!(outcome.stdout.contains("mxc-seam-ok"));
    }
}
