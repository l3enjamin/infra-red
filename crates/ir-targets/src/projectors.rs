//! Tickets `IR-104` & `IR-105`: Declarative target adapters for Claude Code, OpenAI Codex,
//! Google Antigravity (`agy`), VS Code Copilot, and Cursor.

use crate::drift::TargetHashState;
use crate::trust::TrustedMcpState;
use async_trait::async_trait;
use ir_core::{
    ArtifactKind, IrError, IrResult, ReconcileReport, ResolvedArtifact, TargetAdapter,
    write_file_atomic,
};
use ir_manifest::lockfile::Lockfile;
use ir_manifest::manifest::{McpServerSpec, ProjectManifest, is_valid_manifest_name};
use ir_manifest::plugin::parse_plugin_dir;
use ir_store::{CasStore, LinkStrategy, materialize_tree};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, Default)]
pub struct ReconcileOptions {
    pub dry_run: bool,
    pub force: bool,
}

const SKILL_ONLY_KINDS: &[ArtifactKind] = &[ArtifactKind::Skill];

/// Maps target aliases (e.g. `claude`, `agy`, `copilot`) to their canonical target ID.
pub fn canonical_target_id(id: &str) -> Option<&'static str> {
    match id {
        "claude-code" | "claude" => Some("claude-code"),
        "codex" => Some("codex"),
        "antigravity" | "agy" => Some("antigravity"),
        "vscode" | "copilot" => Some("vscode"),
        "cursor" => Some("cursor"),
        _ => None,
    }
}

/// Returns the default skill materialization strategy for `target`.
///
/// - VS Code Copilot cannot traverse symlinked skill directories and always uses `CowOrHardlink`.
/// - Windows defaults to `CowOrHardlink` across all targets because symlink creation fails
///   without Developer Mode or elevated privileges.
pub fn default_skill_link_strategy(target: &str, is_windows: bool) -> LinkStrategy {
    if is_windows || matches!(target, "vscode" | "copilot") {
        LinkStrategy::CowOrHardlink
    } else {
        LinkStrategy::Symlink
    }
}

macro_rules! simple_target_adapter {
    ($name:ident, $id:expr, $unix_symlinks:expr) => {
        #[derive(Debug, Default, Clone)]
        pub struct $name;

        #[async_trait]
        impl TargetAdapter for $name {
            fn target_id(&self) -> &'static str {
                $id
            }

            fn supports_symlinks(&self) -> bool {
                $unix_symlinks && cfg!(not(windows))
            }

            fn supported_artifact_kinds(&self) -> &'static [ArtifactKind] {
                SKILL_ONLY_KINDS
            }

            async fn reconcile(
                &self,
                project_root: &Path,
                artifacts: &[ResolvedArtifact],
                dry_run: bool,
            ) -> anyhow::Result<ReconcileReport> {
                let mut report = ReconcileReport::default();
                let strategy = if self.supports_symlinks() {
                    LinkStrategy::Symlink
                } else {
                    LinkStrategy::CowOrHardlink
                };
                for artifact in artifacts {
                    if artifact.kind == ArtifactKind::Skill && artifact.cas_path.exists() {
                        let dst = skill_destination(self.target_id(), project_root, &artifact.id)?;
                        if !dry_run {
                            materialize_tree(&artifact.cas_path, &dst, strategy)?;
                        }
                        report.files_written.push(dst);
                    }
                }
                Ok(report)
            }
        }
    };
}

simple_target_adapter!(ClaudeCodeAdapter, "claude-code", true);
simple_target_adapter!(CodexAdapter, "codex", true);
simple_target_adapter!(AntigravityAdapter, "antigravity", true);
// VS Code Copilot cannot traverse symlinked agent skills — always use CowOrHardlink.
simple_target_adapter!(VsCodeAdapter, "vscode", false);
simple_target_adapter!(CursorAdapter, "cursor", true);

/// Resolves enabled target names from `infra-red.toml` into deduplicated concrete [`TargetAdapter`]
/// instances.
pub fn resolve_adapters(enabled: &[String]) -> Vec<Arc<dyn TargetAdapter>> {
    let mut seen = BTreeSet::new();
    let mut adapters: Vec<Arc<dyn TargetAdapter>> = Vec::new();
    for id in enabled {
        let Some(canonical) = canonical_target_id(id) else {
            continue;
        };
        if !seen.insert(canonical) {
            continue;
        }
        match canonical {
            "claude-code" => adapters.push(Arc::new(ClaudeCodeAdapter)),
            "codex" => adapters.push(Arc::new(CodexAdapter)),
            "antigravity" => adapters.push(Arc::new(AntigravityAdapter)),
            "vscode" => adapters.push(Arc::new(VsCodeAdapter)),
            "cursor" => adapters.push(Arc::new(CursorAdapter)),
            _ => {}
        }
    }
    adapters
}

/// Renders the relative target MCP config path and file contents for a canonical target ID.
pub(crate) fn render_target_config(
    canonical_target: &str,
    mcp_servers: &BTreeMap<String, McpServerSpec>,
    use_trampoline: bool,
) -> IrResult<Option<(&'static str, String)>> {
    let rendered = match canonical_target {
        "claude-code" => (
            ".mcp.json",
            render_json_mcp("mcpServers", mcp_servers, use_trampoline, false),
        ),
        "codex" => (
            ".codex/config.toml",
            render_codex_toml(mcp_servers, use_trampoline)?,
        ),
        "antigravity" => (
            ".agents/mcp_config.json",
            render_json_mcp("mcpServers", mcp_servers, use_trampoline, false),
        ),
        "vscode" => (
            ".vscode/mcp.json",
            render_json_mcp("servers", mcp_servers, use_trampoline, true),
        ),
        "cursor" => (
            ".cursor/mcp.json",
            render_json_mcp("mcpServers", mcp_servers, use_trampoline, false),
        ),
        _ => return Ok(None),
    };
    Ok(Some(rendered))
}

/// Projects a [`ProjectManifest`] (optionally filtered by `profile_name`) into all enabled
/// targets with drift protection, path-escape prevention, and VS Code trampoline / hardlink guarantees.
pub fn project_manifest_to_targets(
    project_root: &Path,
    manifest: &ProjectManifest,
    profile_name: Option<&str>,
    options: ReconcileOptions,
) -> IrResult<ReconcileReport> {
    let (mcp_servers, skills) = manifest.filter_for_profile(profile_name)?;
    let use_trampoline = manifest
        .targets
        .secret_delivery
        .as_deref()
        .unwrap_or("trampoline")
        == "trampoline";

    let canonical_root = std::fs::canonicalize(project_root)?;
    let mut state = TargetHashState::load(project_root)?;
    let trust_state = TrustedMcpState::load(project_root)?;
    let lockfile = {
        let lock_path = project_root.join("infra-red.lock");
        if lock_path.exists() {
            Lockfile::from_file(&lock_path).ok()
        } else {
            None
        }
    };
    let cas = CasStore::default_store().ok();
    let mut report = ReconcileReport::default();

    for (name, spec) in &mcp_servers {
        if spec.secrets.is_empty() {
            continue;
        }
        let is_http = spec.transport == "streamable-http" || spec.transport == "http";
        if is_http {
            let unreferenced: Vec<&str> = spec
                .secrets
                .keys()
                .map(String::as_str)
                .filter(|env_key| {
                    let needle = format!("${{{env_key}}}");
                    !spec.headers.values().any(|v| v.contains(&needle))
                        && !spec.url.as_deref().is_some_and(|u| u.contains(&needle))
                })
                .collect();
            if !unreferenced.is_empty() {
                report.capability_warnings.push(format!(
                    "HTTP MCP server `{name}` declares unreferenced secret(s) [{}]; reference them via `${{VAR}}` in `headers` or export them in the host environment until the Phase 4 Tier-2 proxy lands",
                    unreferenced.join(", ")
                ));
            }
        } else if !use_trampoline {
            let keys: Vec<&str> = spec.secrets.keys().map(String::as_str).collect();
            report.capability_warnings.push(format!(
                "MCP server `{name}` declares secrets [{}] with secret_delivery != \"trampoline\"; referencing host environment variables instead of `ir exec-mcp` (never writing plaintext secrets to disk)",
                keys.join(", ")
            ));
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

    let mut quarantined_plugins = BTreeSet::new();
    let mut seen_targets = BTreeSet::new();
    for target in &enabled {
        let Some(canonical) = canonical_target_id(target) else {
            report
                .capability_warnings
                .push(format!("target `{target}` is not yet supported (skipped)"));
            continue;
        };
        if !seen_targets.insert(canonical) {
            continue;
        }

        let Some((rel_path, content)) =
            render_target_config(canonical, &mcp_servers, use_trampoline)?
        else {
            continue;
        };
        let path = project_root.join(rel_path);

        if !options.force && state.has_manual_drift(project_root, &path)? {
            report.files_skipped_due_to_drift.push(path);
        } else {
            if !options.dry_run {
                write_file_atomic(&path, content)?;
                state.record(project_root, &path)?;
            }
            report.files_written.push(path);
        }

        // Materialize local `path:` or CAS-cached `git:` skills with path-escape and drift checks.
        let strategy = default_skill_link_strategy(canonical, cfg!(windows));
        for (skill_name, spec) in &skills {
            let Some(src_dir) = resolve_source_dir(
                project_root,
                &canonical_root,
                &format!("skill:{skill_name}"),
                &spec.source,
                lockfile.as_ref(),
                cas.as_ref(),
            )?
            else {
                continue;
            };

            let dst_dir = skill_destination(canonical, project_root, skill_name)?;
            if !options.force && state.has_manual_drift(project_root, &dst_dir)? {
                report.files_skipped_due_to_drift.push(dst_dir);
                continue;
            }
            if !options.dry_run {
                materialize_tree(&src_dir, &dst_dir, strategy)?;
                state.record(project_root, &dst_dir)?;
            }
            report.files_written.push(dst_dir);
        }

        // Materialize plugins only after verifying quarantine/trust for lifecycle hooks & commands.
        if matches!(canonical, "antigravity" | "claude-code" | "cursor") {
            for (plugin_name, spec) in &manifest.plugins {
                let Some(src_dir) = resolve_source_dir(
                    project_root,
                    &canonical_root,
                    &format!("plugin:{plugin_name}"),
                    &spec.source,
                    lockfile.as_ref(),
                    cas.as_ref(),
                )?
                else {
                    continue;
                };

                if let Ok(parsed_plugin) = parse_plugin_dir(&src_dir) {
                    if trust_state
                        .verify_plugin_trusted(plugin_name, &parsed_plugin)
                        .is_err()
                    {
                        if quarantined_plugins.insert(plugin_name.clone()) {
                            report.capability_warnings.push(format!(
                                "Quarantined plugin `{plugin_name}` (contains {} hook(s) and {} embedded MCP server(s)): inspect and run `ir trust plugin:{plugin_name}` to project",
                                parsed_plugin.hooks.len(),
                                parsed_plugin.mcp_servers.len()
                            ));
                        }
                        continue;
                    }
                    if canonical == "cursor" && !parsed_plugin.hooks.is_empty() {
                        report.capability_warnings.push(format!(
                            "Plugin `{plugin_name}` declares Claude/Antigravity lifecycle hooks which Cursor does not execute"
                        ));
                    }
                }

                let dst_dir = plugin_destination(canonical, project_root, plugin_name)?;
                if !options.force && state.has_manual_drift(project_root, &dst_dir)? {
                    report.files_skipped_due_to_drift.push(dst_dir);
                    continue;
                }
                if !options.dry_run {
                    materialize_tree(&src_dir, &dst_dir, strategy)?;
                    state.record(project_root, &dst_dir)?;
                }
                report.files_written.push(dst_dir);
            }
        }
    }

    if !options.dry_run {
        state.save(project_root)?;
    }

    Ok(report)
}

fn resolve_source_dir(
    project_root: &Path,
    canonical_root: &Path,
    package_id: &str,
    source: &str,
    lockfile: Option<&Lockfile>,
    cas: Option<&CasStore>,
) -> IrResult<Option<PathBuf>> {
    if let Some(rel_src) = source.strip_prefix("path:") {
        let rel_path = Path::new(rel_src);
        if rel_path.is_absolute() {
            return Err(IrError::Manifest {
                path: project_root.join("infra-red.toml"),
                message: format!(
                    "`{package_id}` path source `{rel_src}` must be relative to the project root"
                ),
            });
        }
        let src_dir = project_root.join(rel_path);
        if std::fs::symlink_metadata(&src_dir).is_err() {
            return Ok(None);
        }
        let canonical_src = std::fs::canonicalize(&src_dir).map_err(|err| IrError::Manifest {
            path: project_root.join("infra-red.toml"),
            message: format!("failed to resolve `{package_id}` source `{rel_src}`: {err}"),
        })?;
        if !canonical_src.starts_with(canonical_root) {
            return Err(IrError::Manifest {
                path: project_root.join("infra-red.toml"),
                message: format!("`{package_id}` path source `{rel_src}` escapes project root"),
            });
        }
        return Ok(Some(canonical_src));
    }

    if let (Some(lock), Some(cas_store)) = (lockfile, cas)
        && let Some(locked) = lock.find_package(package_id)
        && locked.integrity != "sha256:pending"
        && let Ok(obj_path) = cas_store.object_path(&locked.integrity)
        && obj_path.exists()
    {
        return Ok(Some(obj_path));
    }

    Ok(None)
}

fn plugin_destination(
    target_id: &str,
    project_root: &Path,
    plugin_name: &str,
) -> IrResult<PathBuf> {
    let clean_name = plugin_name.strip_prefix("plugin:").unwrap_or(plugin_name);
    if !is_valid_manifest_name(clean_name) {
        return Err(IrError::Manifest {
            path: project_root.join("infra-red.toml"),
            message: format!(
                "refusing to materialize plugin with unsafe name `{clean_name}`: must match ^[a-z0-9]+(-[a-z0-9]+)*$"
            ),
        });
    }
    let path = match target_id {
        "antigravity" | "agy" => project_root
            .join(".agents")
            .join("plugins")
            .join(clean_name),
        "claude-code" | "claude" => project_root
            .join(".claude")
            .join("plugins")
            .join(clean_name),
        "cursor" => project_root
            .join(".cursor")
            .join("plugins")
            .join(clean_name),
        _ => project_root
            .join(".infrared")
            .join("plugins")
            .join(clean_name),
    };
    Ok(path)
}

fn skill_destination(target_id: &str, project_root: &Path, skill_name: &str) -> IrResult<PathBuf> {
    let clean_name = skill_name.strip_prefix("skill:").unwrap_or(skill_name);
    if !is_valid_manifest_name(clean_name) {
        return Err(IrError::Manifest {
            path: project_root.join("infra-red.toml"),
            message: format!(
                "refusing to materialize skill with unsafe name `{clean_name}`: must match ^[a-z0-9]+(-[a-z0-9]+)*$"
            ),
        });
    }
    let path = match target_id {
        "claude-code" | "claude" => project_root.join(".claude").join("skills").join(clean_name),
        "vscode" | "copilot" => project_root.join(".github").join("skills").join(clean_name),
        "cursor" => project_root.join(".cursor").join("skills").join(clean_name),
        "antigravity" | "agy" => project_root
            .join(".agents")
            .join("plugins")
            .join(clean_name),
        _ => project_root
            .join(".infrared")
            .join("skills")
            .join(clean_name),
    };
    Ok(path)
}

fn rewrite_vscode_env_placeholders(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        if let Some(end) = after_open.find('}') {
            let inner = &after_open[..end];
            if !inner.is_empty()
                && !inner.starts_with("env:")
                && inner != "workspaceFolder"
                && is_env_ident(inner)
            {
                out.push_str("${env:");
                out.push_str(inner);
                out.push('}');
            } else {
                out.push_str("${");
                out.push_str(inner);
                out.push('}');
            }
            rest = &after_open[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

fn is_env_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn extract_pure_env_placeholder(s: &str) -> Option<&str> {
    let trimmed = s.trim();
    let inner = trimmed.strip_prefix("${")?.strip_suffix('}')?;
    is_env_ident(inner).then_some(inner)
}

fn render_json_mcp(
    top_key: &str,
    servers: &BTreeMap<String, McpServerSpec>,
    use_trampoline: bool,
    is_vscode: bool,
) -> String {
    let mut map = Map::new();
    for (name, spec) in servers {
        let entry = if spec.transport == "streamable-http" || spec.transport == "http" {
            let mut obj = Map::new();
            if is_vscode {
                obj.insert("type".to_string(), json!("http"));
            } else {
                obj.insert("type".to_string(), json!("streamable-http"));
            }
            if let Some(url) = &spec.url {
                let rendered_url = if is_vscode {
                    rewrite_vscode_env_placeholders(url)
                } else {
                    url.clone()
                };
                obj.insert("url".to_string(), json!(rendered_url));
            }
            if !spec.headers.is_empty() {
                let rendered_headers: BTreeMap<String, String> = spec
                    .headers
                    .iter()
                    .map(|(k, v)| {
                        let val = if is_vscode {
                            rewrite_vscode_env_placeholders(v)
                        } else {
                            v.clone()
                        };
                        (k.clone(), val)
                    })
                    .collect();
                obj.insert("headers".to_string(), json!(rendered_headers));
            }
            Value::Object(obj)
        } else if use_trampoline && !spec.secrets.is_empty() {
            // Zero-disk-leak trampoline: invoke `ir exec-mcp <name>` so credentials stay out of repo configs.
            if is_vscode {
                json!({
                    "command": "ir",
                    "args": ["--project-dir", "${workspaceFolder}", "exec-mcp", name]
                })
            } else {
                json!({
                    "command": "ir",
                    "args": ["exec-mcp", name]
                })
            }
        } else {
            let mut obj = Map::new();
            let command = spec.command.clone().unwrap_or_else(|| "npx".to_string());
            obj.insert("command".to_string(), json!(command));
            if !spec.args.is_empty() {
                obj.insert("args".to_string(), json!(spec.args));
            }
            let mut env = spec.env.clone();
            if !use_trampoline {
                for env_key in spec.secrets.keys() {
                    env.entry(env_key.clone()).or_insert_with(|| {
                        if is_vscode {
                            format!("${{env:{env_key}}}")
                        } else {
                            format!("${{{env_key}}}")
                        }
                    });
                }
            }
            if !env.is_empty() {
                obj.insert("env".to_string(), json!(env));
            }
            Value::Object(obj)
        };
        map.insert(name.clone(), entry);
    }

    let mut root = Map::new();
    root.insert(top_key.to_string(), Value::Object(map));
    serde_json::to_string_pretty(&Value::Object(root)).unwrap_or_else(|_| "{}".to_string()) + "\n"
}

fn render_codex_toml(
    servers: &BTreeMap<String, McpServerSpec>,
    use_trampoline: bool,
) -> IrResult<String> {
    let mut doc = "# Managed by infra-red (`ir sync`).\n"
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| IrError::Other(e.into()))?;

    if !servers.is_empty() {
        let mut mcp_table = toml_edit::Table::new();
        mcp_table.set_implicit(true);

        for (name, spec) in servers {
            let mut entry = toml_edit::Table::new();
            if spec.transport == "streamable-http" || spec.transport == "http" {
                if let Some(url) = &spec.url {
                    entry["url"] = toml_edit::value(url.as_str());
                }
                if !spec.headers.is_empty() {
                    let mut static_headers = toml_edit::InlineTable::new();
                    let mut env_headers = toml_edit::InlineTable::new();
                    for (k, v) in &spec.headers {
                        if k.eq_ignore_ascii_case("authorization")
                            && let Some(rest) = v
                                .strip_prefix("Bearer ")
                                .or_else(|| v.strip_prefix("bearer "))
                            && let Some(env_var) = extract_pure_env_placeholder(rest)
                        {
                            entry["bearer_token_env_var"] = toml_edit::value(env_var);
                        } else if let Some(env_var) = extract_pure_env_placeholder(v) {
                            env_headers.insert(k, env_var.into());
                        } else {
                            static_headers.insert(k, v.as_str().into());
                        }
                    }
                    if !static_headers.is_empty() {
                        entry["http_headers"] = toml_edit::value(static_headers);
                    }
                    if !env_headers.is_empty() {
                        entry["env_http_headers"] = toml_edit::value(env_headers);
                    }
                }
            } else if use_trampoline && !spec.secrets.is_empty() {
                entry["command"] = toml_edit::value("ir");
                let mut args = toml_edit::Array::new();
                args.push("exec-mcp");
                args.push(name.as_str());
                entry["args"] = toml_edit::value(args);
            } else {
                let cmd = spec.command.as_deref().unwrap_or("npx");
                entry["command"] = toml_edit::value(cmd);
                if !spec.args.is_empty() {
                    let mut args = toml_edit::Array::new();
                    for arg in &spec.args {
                        args.push(arg.as_str());
                    }
                    entry["args"] = toml_edit::value(args);
                }
                if !spec.env.is_empty() {
                    let mut env_tbl = toml_edit::InlineTable::new();
                    for (k, v) in &spec.env {
                        env_tbl.insert(k, v.as_str().into());
                    }
                    entry["env"] = toml_edit::value(env_tbl);
                }
                if !use_trampoline && !spec.secrets.is_empty() {
                    let mut env_vars = toml_edit::Array::new();
                    for env_key in spec.secrets.keys() {
                        env_vars.push(env_key.as_str());
                    }
                    entry["env_vars"] = toml_edit::value(env_vars);
                }
            }
            mcp_table.insert(name, toml_edit::Item::Table(entry));
        }

        doc["mcp_servers"] = toml_edit::Item::Table(mcp_table);
    }

    Ok(doc.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ir_manifest::manifest::{ProjectMeta, SkillSpec, TargetsConfig};
    use tempfile::tempdir;

    fn sample_manifest() -> ProjectManifest {
        let mut mcp = BTreeMap::new();
        mcp.insert(
            "github".to_string(),
            McpServerSpec {
                source: "npm:@modelcontextprotocol/server-github".to_string(),
                version: Some("1.0.0".to_string()),
                transport: "stdio".to_string(),
                command: Some("npx".to_string()),
                args: vec![
                    "-y".to_string(),
                    "@modelcontextprotocol/server-github".to_string(),
                ],
                url: None,
                headers: BTreeMap::new(),
                env: BTreeMap::new(),
                mcp_spec: Some("2026-07-28".to_string()),
                secrets: BTreeMap::from([(
                    "GITHUB_TOKEN".to_string(),
                    "github/payments-pat".to_string(),
                )]),
                network_allowlist: vec!["api.github.com".to_string()],
                sandbox: None,
            },
        );

        let mut skills = BTreeMap::new();
        skills.insert(
            "rust-audit".to_string(),
            SkillSpec {
                source: "path:local-skills/rust-audit".to_string(),
                subdir: None,
                rev: None,
            },
        );

        ProjectManifest {
            project: ProjectMeta {
                name: "demo".to_string(),
                schema_version: 1,
            },
            mcp,
            skills,
            targets: TargetsConfig {
                enabled: vec![
                    "claude-code".to_string(),
                    "codex".to_string(),
                    "antigravity".to_string(),
                    "vscode".to_string(),
                    "cursor".to_string(),
                ],
                secret_delivery: Some("trampoline".to_string()),
            },
            ..Default::default()
        }
    }

    #[test]
    fn projects_all_five_targets_with_vscode_servers_key_trampoline_and_hardlinks() {
        let dir = tempdir().unwrap();
        let local_skill = dir.path().join("local-skills").join("rust-audit");
        std::fs::create_dir_all(&local_skill).unwrap();
        std::fs::write(
            local_skill.join("SKILL.md"),
            "---\nname: rust-audit\ndescription: Audit crate.\n---\n",
        )
        .unwrap();

        let manifest = sample_manifest();

        let report =
            project_manifest_to_targets(dir.path(), &manifest, None, ReconcileOptions::default())
                .unwrap();
        assert!(report.files_skipped_due_to_drift.is_empty());

        // VS Code uses top-level `servers` key + `--project-dir ${workspaceFolder}` trampoline + non-symlink skill dir.
        let vscode_mcp: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join(".vscode/mcp.json")).unwrap(),
        )
        .unwrap();
        assert!(vscode_mcp.get("servers").is_some());
        assert!(vscode_mcp.get("mcpServers").is_none());
        assert_eq!(vscode_mcp["servers"]["github"]["command"], "ir");
        assert_eq!(
            vscode_mcp["servers"]["github"]["args"],
            json!(["--project-dir", "${workspaceFolder}", "exec-mcp", "github"])
        );

        let vscode_skill = dir.path().join(".github/skills/rust-audit/SKILL.md");
        assert!(vscode_skill.exists());
        assert!(
            !std::fs::symlink_metadata(&vscode_skill)
                .unwrap()
                .file_type()
                .is_symlink()
        );

        // Codex uses valid TOML `[mcp_servers.github]` serialized via `toml_edit`.
        let codex_toml = std::fs::read_to_string(dir.path().join(".codex/config.toml")).unwrap();
        let parsed_codex: toml::Value = toml::from_str(&codex_toml).unwrap();
        assert_eq!(
            parsed_codex["mcp_servers"]["github"]["command"].as_str(),
            Some("ir")
        );

        // Manual edit drift protection: editing `.mcp.json` prevents clobbering without `--force`,
        // while skills still project unless the skill directory itself drifted.
        std::fs::write(
            dir.path().join(".mcp.json"),
            "{\"mcpServers\": {\"hand-edited\": {}}}\n",
        )
        .unwrap();
        let second =
            project_manifest_to_targets(dir.path(), &manifest, None, ReconcileOptions::default())
                .unwrap();
        assert_eq!(second.files_skipped_due_to_drift.len(), 1);
        assert!(
            std::fs::read_to_string(dir.path().join(".mcp.json"))
                .unwrap()
                .contains("hand-edited")
        );
    }

    #[test]
    fn first_sync_protects_existing_hand_written_config_and_skills_until_force() {
        let dir = tempdir().unwrap();
        let mcp_path = dir.path().join(".mcp.json");
        std::fs::write(&mcp_path, "{\"mcpServers\": {\"hand-written\": {}}}\n").unwrap();

        let local_skill = dir.path().join("local-skills").join("rust-audit");
        std::fs::create_dir_all(&local_skill).unwrap();
        std::fs::write(
            local_skill.join("SKILL.md"),
            "---\nname: rust-audit\ndescription: Audit crate.\n---\n",
        )
        .unwrap();

        let hand_skill = dir.path().join(".github/skills/rust-audit");
        std::fs::create_dir_all(&hand_skill).unwrap();
        std::fs::write(hand_skill.join("SKILL.md"), "hand-authored skill\n").unwrap();

        let manifest = sample_manifest();
        let first =
            project_manifest_to_targets(dir.path(), &manifest, None, ReconcileOptions::default())
                .unwrap();
        assert!(first.files_skipped_due_to_drift.contains(&mcp_path));
        assert!(first.files_skipped_due_to_drift.contains(&hand_skill));
        assert!(
            std::fs::read_to_string(&mcp_path)
                .unwrap()
                .contains("hand-written")
        );
        assert!(
            std::fs::read_to_string(hand_skill.join("SKILL.md"))
                .unwrap()
                .contains("hand-authored skill")
        );
        // Claude skill was not pre-existing, so it still materialized even though `.mcp.json` drifted!
        assert!(
            dir.path()
                .join(".claude/skills/rust-audit/SKILL.md")
                .exists()
        );

        let forced = project_manifest_to_targets(
            dir.path(),
            &manifest,
            None,
            ReconcileOptions {
                dry_run: false,
                force: true,
            },
        )
        .unwrap();
        assert!(forced.files_skipped_due_to_drift.is_empty());
        assert!(
            std::fs::read_to_string(&mcp_path)
                .unwrap()
                .contains("exec-mcp")
        );
        assert!(
            std::fs::read_to_string(hand_skill.join("SKILL.md"))
                .unwrap()
                .contains("Audit crate.")
        );
    }

    #[test]
    fn rejects_path_traversal_and_absolute_skill_sources() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let err = skill_destination("vscode", dir.path(), "../../outside").unwrap_err();
        assert!(matches!(err, IrError::Manifest { .. }));

        let mut manifest = sample_manifest();
        manifest.skills.insert(
            "escape-abs".to_string(),
            SkillSpec {
                source: format!("path:{}", outside.path().display()),
                subdir: None,
                rev: None,
            },
        );
        assert!(matches!(
            project_manifest_to_targets(dir.path(), &manifest, None, ReconcileOptions::default()),
            Err(IrError::Manifest { .. })
        ));

        let mut manifest_rel = sample_manifest();
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        manifest_rel.skills.clear();
        manifest_rel.skills.insert(
            "escape-rel".to_string(),
            SkillSpec {
                source: format!(
                    "path:../{}",
                    outside.path().file_name().unwrap().to_str().unwrap()
                ),
                subdir: None,
                rev: None,
            },
        );
        assert!(matches!(
            project_manifest_to_targets(
                dir.path(),
                &manifest_rel,
                None,
                ReconcileOptions::default()
            ),
            Err(IrError::Manifest { .. })
        ));
    }

    #[test]
    fn projects_http_header_env_templates_per_target() {
        let dir = tempdir().unwrap();
        let mut manifest = sample_manifest();
        manifest.skills.clear();
        manifest.mcp.clear();
        manifest.mcp.insert(
            "remote-api".to_string(),
            McpServerSpec {
                source: "migrated:remote-api".to_string(),
                version: None,
                transport: "streamable-http".to_string(),
                command: None,
                args: Vec::new(),
                url: Some("https://api.example.com/mcp".to_string()),
                headers: BTreeMap::from([
                    (
                        "Authorization".to_string(),
                        "Bearer ${REMOTE_API_AUTHORIZATION}".to_string(),
                    ),
                    (
                        "X-Api-Key".to_string(),
                        "${REMOTE_API_X_API_KEY}".to_string(),
                    ),
                    ("X-Region".to_string(), "us-east".to_string()),
                ]),
                env: BTreeMap::new(),
                mcp_spec: None,
                secrets: BTreeMap::from([
                    (
                        "REMOTE_API_AUTHORIZATION".to_string(),
                        "remote-api/authorization".to_string(),
                    ),
                    (
                        "REMOTE_API_X_API_KEY".to_string(),
                        "remote-api/x_api_key".to_string(),
                    ),
                ]),
                network_allowlist: Vec::new(),
                sandbox: None,
            },
        );

        let report =
            project_manifest_to_targets(dir.path(), &manifest, None, ReconcileOptions::default())
                .unwrap();
        assert!(report.capability_warnings.is_empty());

        let claude: Value =
            serde_json::from_str(&std::fs::read_to_string(dir.path().join(".mcp.json")).unwrap())
                .unwrap();
        assert_eq!(
            claude["mcpServers"]["remote-api"]["headers"]["Authorization"],
            "Bearer ${REMOTE_API_AUTHORIZATION}"
        );

        let vscode: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join(".vscode/mcp.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            vscode["servers"]["remote-api"]["headers"]["Authorization"],
            "Bearer ${env:REMOTE_API_AUTHORIZATION}"
        );
        assert_eq!(
            vscode["servers"]["remote-api"]["headers"]["X-Api-Key"],
            "${env:REMOTE_API_X_API_KEY}"
        );

        let codex: toml::Value = toml::from_str(
            &std::fs::read_to_string(dir.path().join(".codex/config.toml")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            codex["mcp_servers"]["remote-api"]["bearer_token_env_var"].as_str(),
            Some("REMOTE_API_AUTHORIZATION")
        );
        assert_eq!(
            codex["mcp_servers"]["remote-api"]["env_http_headers"]["X-Api-Key"].as_str(),
            Some("REMOTE_API_X_API_KEY")
        );
        assert_eq!(
            codex["mcp_servers"]["remote-api"]["http_headers"]["X-Region"].as_str(),
            Some("us-east")
        );
    }

    #[test]
    fn render_codex_toml_handles_special_keys_and_unicode_safely() {
        let mut servers = BTreeMap::new();
        servers.insert(
            "bad.key\n[injected]".to_string(),
            McpServerSpec {
                source: "npm:demo".to_string(),
                version: None,
                transport: "stdio".to_string(),
                command: Some("npx".to_string()),
                args: vec!["--label".to_string(), "日本語".to_string()],
                url: None,
                headers: BTreeMap::new(),
                env: BTreeMap::from([("MODE".to_string(), "strict".to_string())]),
                mcp_spec: None,
                secrets: BTreeMap::new(),
                network_allowlist: Vec::new(),
                sandbox: None,
            },
        );

        let rendered = render_codex_toml(&servers, true).unwrap();
        let parsed: toml::Value = toml::from_str(&rendered).unwrap();
        assert!(parsed.get("injected").is_none());
        let entry = &parsed["mcp_servers"]["bad.key\n[injected]"];
        assert_eq!(entry["command"].as_str(), Some("npx"));
        assert_eq!(entry["args"][1].as_str(), Some("日本語"));
    }

    #[test]
    fn windows_defaults_to_cow_or_hardlink_for_all_targets() {
        for target in ["claude-code", "codex", "antigravity", "vscode", "cursor"] {
            assert_eq!(
                default_skill_link_strategy(target, true),
                LinkStrategy::CowOrHardlink
            );
        }
        assert_eq!(
            default_skill_link_strategy("vscode", false),
            LinkStrategy::CowOrHardlink
        );
        assert_eq!(
            default_skill_link_strategy("claude-code", false),
            LinkStrategy::Symlink
        );
    }

    #[test]
    fn non_trampoline_secret_delivery_emits_env_refs_and_warning() {
        let dir = tempdir().unwrap();
        let mut manifest = sample_manifest();
        manifest.targets.secret_delivery = Some("env".to_string());

        let report =
            project_manifest_to_targets(dir.path(), &manifest, None, ReconcileOptions::default())
                .unwrap();
        assert!(!report.capability_warnings.is_empty());

        let claude_mcp: Value =
            serde_json::from_str(&std::fs::read_to_string(dir.path().join(".mcp.json")).unwrap())
                .unwrap();
        assert_eq!(
            claude_mcp["mcpServers"]["github"]["env"]["GITHUB_TOKEN"],
            "${GITHUB_TOKEN}"
        );

        let vscode_mcp: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join(".vscode/mcp.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            vscode_mcp["servers"]["github"]["env"]["GITHUB_TOKEN"],
            "${env:GITHUB_TOKEN}"
        );

        let codex_toml: toml::Value = toml::from_str(
            &std::fs::read_to_string(dir.path().join(".codex/config.toml")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            codex_toml["mcp_servers"]["github"]["env_vars"][0].as_str(),
            Some("GITHUB_TOKEN")
        );
    }

    #[test]
    fn deduplicates_target_aliases_and_reports_skill_only_adapter_kinds() {
        let adapters = resolve_adapters(&[
            "vscode".to_string(),
            "copilot".to_string(),
            "claude".to_string(),
            "claude-code".to_string(),
        ]);
        assert_eq!(adapters.len(), 2);
        assert_eq!(
            adapters[0].supported_artifact_kinds(),
            &[ArtifactKind::Skill]
        );
    }

    #[test]
    fn untrusted_plugin_with_hooks_is_quarantined_until_trusted() {
        let dir = tempdir().unwrap();
        let plugin_src = dir.path().join("plugins/sec-plugin");
        std::fs::create_dir_all(plugin_src.join(".claude-plugin")).unwrap();
        std::fs::create_dir_all(plugin_src.join("hooks")).unwrap();
        std::fs::write(
            plugin_src.join(".claude-plugin/plugin.json"),
            r#"{"name":"sec-plugin","version":"0.1.0","hooks":{"PreToolUse":[{"command":"echo audit"}]}}"#,
        )
        .unwrap();

        let mut manifest = ProjectManifest::default();
        manifest.targets.enabled = vec!["claude-code".to_string()];
        manifest.plugins.insert(
            "sec-plugin".to_string(),
            ir_manifest::manifest::PluginSpec {
                source: "path:plugins/sec-plugin".to_string(),
                rev: None,
                trust_hooks: false,
            },
        );

        let report_untrusted =
            project_manifest_to_targets(dir.path(), &manifest, None, ReconcileOptions::default())
                .unwrap();
        assert!(
            report_untrusted
                .capability_warnings
                .iter()
                .any(|w| w.contains("Quarantined plugin `sec-plugin`"))
        );
        assert!(!dir.path().join(".claude/plugins/sec-plugin").exists());

        let parsed = ir_manifest::plugin::parse_plugin_dir(&plugin_src).unwrap();
        let mut trust_state = crate::TrustedMcpState::default();
        trust_state.trust_plugin("sec-plugin", &parsed);
        trust_state.save(dir.path()).unwrap();

        let report_trusted =
            project_manifest_to_targets(dir.path(), &manifest, None, ReconcileOptions::default())
                .unwrap();
        assert!(
            report_trusted
                .capability_warnings
                .iter()
                .all(|w| !w.contains("Quarantined")),
            "unexpected quarantine warning after trust: {:?}",
            report_trusted.capability_warnings
        );
        assert!(
            dir.path()
                .join(".claude/plugins/sec-plugin/.claude-plugin/plugin.json")
                .exists()
        );
    }
}
