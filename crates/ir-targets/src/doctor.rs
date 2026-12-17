//! Ticket `IR-106`: `ir doctor` context-window token-bloat heuristic estimator, target drift
//! checker, plaintext secret scanner, and MCP 2025-11-25 deprecation auditor.

use crate::drift::TargetHashState;
use crate::projectors::{canonical_target_id, render_target_config};
use crate::trust::TrustedMcpState;
use ir_core::{IrError, IrResult};
use ir_manifest::lockfile::Lockfile;
use ir_manifest::manifest::{ProjectManifest, contains_plaintext_secret};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

/// Rough heuristic estimate of upfront tool-definition tokens per attached MCP server
/// (not a live measurement; actual usage depends on each server's tool schema count).
pub const ESTIMATED_TOKENS_PER_MCP_SERVER: usize = 12_000;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub mcp_server_count: usize,
    /// Rough heuristic estimate (`mcp_server_count * 12_000`), not a live measurement.
    pub estimated_upfront_tokens: usize,
    pub drifted_files: Vec<String>,
    pub plaintext_secret_findings: Vec<String>,
    pub deprecation_warnings: Vec<String>,
    pub recommendations: Vec<String>,
}

impl DoctorReport {
    /// Returns `true` if the audit found issues that should fail CI in `--strict` mode
    /// (plaintext secrets or drifted target files).
    pub fn has_strict_failures(&self) -> bool {
        !self.plaintext_secret_findings.is_empty() || !self.drifted_files.is_empty()
    }
}

/// Runs all workspace health checks for `ir doctor`.
pub fn audit_repository(project_root: &Path) -> IrResult<DoctorReport> {
    let mut report = DoctorReport::default();
    let mut drifted_set = BTreeSet::new();

    let state = TargetHashState::load(project_root)?;
    for rel_path in state.files.keys() {
        let full = project_root.join(rel_path);
        if state.has_manual_drift(project_root, &full)? {
            drifted_set.insert(rel_path.clone());
        }
    }
    for missing_rel in state.missing_recorded_files(project_root) {
        drifted_set.insert(format!("{missing_rel} (missing on disk)"));
    }

    let manifest_path = project_root.join("infra-red.toml");
    let loaded_manifests = if manifest_path.exists() {
        match ProjectManifest::load_base_and_merged(project_root) {
            Ok((base, merged)) => Some((base, merged)),
            Err(IrError::PlaintextSecretDetected { key, hint }) => {
                report.plaintext_secret_findings.push(format!(
                    "Plaintext secret detected in manifest at `{key}`: {hint}"
                ));
                None
            }
            Err(err) => return Err(err),
        }
    } else {
        report.recommendations.push(
            "No infra-red.toml found. Run `ir migrate` to unify existing agent configs or `ir init` to start fresh."
                .to_string(),
        );
        None
    };

    if let Some((base_manifest, manifest)) = loaded_manifests {
        report.mcp_server_count = manifest.mcp.len();
        report.estimated_upfront_tokens = manifest.mcp.len() * ESTIMATED_TOKENS_PER_MCP_SERVER;

        if manifest.mcp.len() >= 3 && manifest.profiles.is_empty() {
            report.recommendations.push(format!(
                "{} MCP servers are attached globally (rough heuristic estimate: ~{} upfront tokens/turn at {} tokens/server, not measured). Define `[profiles.<name>]` in infra-red.toml to scope tools per task.",
                manifest.mcp.len(),
                report.estimated_upfront_tokens,
                ESTIMATED_TOKENS_PER_MCP_SERVER
            ));
        }

        let trust_state = TrustedMcpState::load(project_root)?;
        for (name, spec) in &manifest.mcp {
            if spec.transport == "sse" || spec.mcp_spec.as_deref() == Some("2025-11-25") {
                report.deprecation_warnings.push(format!(
                    "MCP server `{name}` uses legacy transport/spec (`{}`) eligible for removal after July 28, 2027; upgrade to `streamable-http` / `2026-07-28`.",
                    spec.mcp_spec.as_deref().unwrap_or(&spec.transport)
                ));
            }
            if !spec.secrets.is_empty()
                && spec.transport != "streamable-http"
                && spec.transport != "http"
                && trust_state.verify_trusted(name, spec).is_err()
            {
                report.recommendations.push(format!(
                    "MCP server `{name}` declares secrets for `ir exec-mcp` but is not yet trusted. Inspect its command and run `ir trust {name}`."
                ));
            }
        }

        let lock_path = project_root.join("infra-red.lock");
        if lock_path.exists() {
            let lock = Lockfile::from_file(&lock_path)?;
            if matches!(
                lock.verify_matches_manifest(&base_manifest),
                Err(IrError::LockfileDrift { .. })
            ) {
                drifted_set.insert(
                    "infra-red.lock (infra-red.toml modified without running `ir sync`)"
                        .to_string(),
                );
            }
        }

        let enabled: Vec<String> = if manifest.targets.enabled.is_empty() {
            vec![
                "claude-code".to_string(),
                "codex".to_string(),
                "antigravity".to_string(),
                "vscode".to_string(),
                "cursor".to_string(),
            ]
        } else {
            manifest.targets.enabled.clone()
        };
        let use_trampoline = manifest
            .targets
            .secret_delivery
            .as_deref()
            .unwrap_or("trampoline")
            == "trampoline";

        for target in &enabled {
            let Some(canonical) = canonical_target_id(target) else {
                continue;
            };
            if let Some((rel, _expected)) =
                render_target_config(canonical, &manifest.mcp, use_trampoline)?
            {
                let full = project_root.join(rel);
                if full.exists() && !state.files.contains_key(rel) {
                    drifted_set.insert(format!("{rel} (unmanaged pre-existing file)"));
                }
            }
        }
    }

    report.drifted_files = drifted_set.into_iter().collect();

    // Scan common repo config files for raw plaintext secrets
    let scan_paths = [
        ".mcp.json",
        ".codex/config.toml",
        ".agents/mcp_config.json",
        ".vscode/mcp.json",
        ".cursor/mcp.json",
        ".zed/settings.json",
        ".jetbrains/acp.json",
    ];
    for rel in scan_paths {
        let full = project_root.join(rel);
        if let Ok(content) = std::fs::read_to_string(&full) {
            let found = content
                .lines()
                .any(|line| line.split(['"', '\'']).any(contains_plaintext_secret));
            if found {
                report.plaintext_secret_findings.push(format!(
                    "Possible plaintext credential detected in `{rel}` (run `ir migrate` + `ir secret set`)"
                ));
            }
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::projectors::{ReconcileOptions, project_manifest_to_targets};
    use tempfile::tempdir;

    #[test]
    fn doctor_catches_manifest_secrets_missing_files_and_unmanaged_preexisting_configs() {
        let dir = tempdir().unwrap();

        // 1. Plaintext secret in infra-red.toml should be reported, not abort audit.
        std::fs::write(
            dir.path().join("infra-red.toml"),
            r#"
[project]
name = "demo"
schema_version = 1

[mcp.github]
source = "npm:@modelcontextprotocol/server-github"
transport = "stdio"
secrets = { GITHUB_TOKEN = "ghp_1234567890abcdef" }
"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join(".mcp.json"),
            "{\"mcpServers\": {\"github\": {\"env\": {\"GITHUB_TOKEN\": \"ghp_1234567890abcdef\"}}}}\n",
        )
        .unwrap();

        let secret_report = audit_repository(dir.path()).unwrap();
        assert!(secret_report.has_strict_failures());
        assert_eq!(secret_report.plaintext_secret_findings.len(), 2);

        // 2. Clean manifest with pre-existing unmanaged `.mcp.json` reports drift.
        std::fs::write(
            dir.path().join("infra-red.toml"),
            r#"
[project]
name = "demo"
schema_version = 1

[targets]
enabled = ["claude-code"]
"#,
        )
        .unwrap();
        std::fs::write(dir.path().join(".mcp.json"), "{\"mcpServers\": {}}\n").unwrap();
        let unmanaged_report = audit_repository(dir.path()).unwrap();
        assert!(
            unmanaged_report
                .drifted_files
                .iter()
                .any(|d| d.contains(".mcp.json"))
        );

        // 3. Sync with --force, then delete `.mcp.json`: doctor flags missing managed file.
        let manifest = ProjectManifest::load_with_local_override(dir.path()).unwrap();
        project_manifest_to_targets(
            dir.path(),
            &manifest,
            None,
            ReconcileOptions {
                dry_run: false,
                force: true,
            },
        )
        .unwrap();
        std::fs::remove_file(dir.path().join(".mcp.json")).unwrap();
        let missing_report = audit_repository(dir.path()).unwrap();
        assert!(
            missing_report
                .drifted_files
                .iter()
                .any(|d| d.contains(".mcp.json") && d.contains("missing"))
        );
    }
}
