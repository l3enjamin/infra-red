//! `ir-sandbox` implements OS-native confinement (Linux `bwrap`+`seccomp`,
//! macOS `/usr/bin/sandbox-exec`, Windows Restricted Token/Job Objects, opt-in OCI)
//! and deterministic process-tree reaping via `process-wrap`.
//!
//! Tickets: `IR-301`, `IR-302`, `IR-303`.

pub mod linux;
pub mod macos;
pub mod oci;
pub mod reaper;
pub mod seccomp;
pub mod windows;

pub use linux::{BubblewrapBackend, build_bwrap_args};
pub use macos::{SeatbeltBackend, generate_sbpl_profile};
pub use oci::{DEFAULT_OCI_IMAGE, OciSandboxBackend, build_oci_args};
pub use reaper::{
    MAX_CAPTURED_STREAM_BYTES, ReapConfig, ReapResult, spawn_and_reap_cancellable,
    spawn_and_reap_command,
};
pub use seccomp::{SeccompArch, generate_default_seccomp_bpf, host_seccomp_arch};
pub use windows::{RestrictedTokenJobStrategy, WindowsConfinementStrategy, WindowsJobBackend};

use ir_core::{IrError, SandboxBackend};
use std::sync::Arc;

/// Selects the default OS-native [`SandboxBackend`] for the current platform.
pub fn default_backend() -> anyhow::Result<Arc<dyn SandboxBackend>> {
    #[cfg(target_os = "linux")]
    {
        Ok(Arc::new(BubblewrapBackend::new()))
    }
    #[cfg(target_os = "macos")]
    {
        Ok(Arc::new(SeatbeltBackend::new()))
    }
    #[cfg(target_os = "windows")]
    {
        Ok(Arc::new(WindowsJobBackend::new()))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Err(IrError::SandboxUnavailable {
            backend: "native".to_string(),
            reason: "no native sandbox backend is available for this operating system".to_string(),
        }
        .into())
    }
}

/// Selects a [`SandboxBackend`] by name (`auto`, `native`, `bwrap`, `bubblewrap`, `seatbelt`,
/// `windows-job`, or `oci`).
pub fn select_backend(name: &str) -> anyhow::Result<Arc<dyn SandboxBackend>> {
    select_backend_with_config(name, ReapConfig::default())
}

/// Selects a [`SandboxBackend`] by name with an explicit [`ReapConfig`] (timeout and grace wait).
pub fn select_backend_with_config(
    name: &str,
    reap_config: ReapConfig,
) -> anyhow::Result<Arc<dyn SandboxBackend>> {
    match name.trim().to_ascii_lowercase().as_str() {
        "auto" | "native" => {
            #[cfg(target_os = "linux")]
            {
                Ok(Arc::new(BubblewrapBackend::new().with_reap_config(reap_config)))
            }
            #[cfg(target_os = "macos")]
            {
                Ok(Arc::new(SeatbeltBackend::new().with_reap_config(reap_config)))
            }
            #[cfg(target_os = "windows")]
            {
                Ok(Arc::new(WindowsJobBackend::new().with_reap_config(reap_config)))
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
            {
                let _ = reap_config;
                default_backend()
            }
        }
        "bwrap" | "bubblewrap" => Ok(Arc::new(
            BubblewrapBackend::new().with_reap_config(reap_config),
        )),
        "seatbelt" => Ok(Arc::new(SeatbeltBackend::new().with_reap_config(reap_config))),
        "windows-job" | "windows" => Ok(Arc::new(
            WindowsJobBackend::new().with_reap_config(reap_config),
        )),
        "oci" => Ok(Arc::new(
            OciSandboxBackend::new().with_reap_config(reap_config),
        )),
        other => Err(IrError::SandboxUnavailable {
            backend: other.to_string(),
            reason: format!(
                "unknown sandbox backend `{other}` (expected auto, bwrap, seatbelt, windows-job, or oci)"
            ),
        }
        .into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_selection_resolves_native_and_named_backends() {
        let native = default_backend().unwrap();
        #[cfg(target_os = "linux")]
        assert_eq!(native.backend_name(), "bubblewrap");
        #[cfg(target_os = "macos")]
        assert_eq!(native.backend_name(), "seatbelt");
        #[cfg(target_os = "windows")]
        assert_eq!(native.backend_name(), "windows-job");

        assert_eq!(
            select_backend("bwrap").unwrap().backend_name(),
            "bubblewrap"
        );
        assert_eq!(
            select_backend("seatbelt").unwrap().backend_name(),
            "seatbelt"
        );
        assert_eq!(
            select_backend("windows-job").unwrap().backend_name(),
            "windows-job"
        );
        assert_eq!(select_backend("oci").unwrap().backend_name(), "oci");
        assert!(select_backend("unknown-backend").is_err());
    }
}
