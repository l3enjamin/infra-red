//! Ticket `IR-106`: `ir migrate` importer discovering scattered `.mcp.json`,
//! `.codex/config.toml`, `.agents/mcp_config.json`, `.vscode/mcp.json`, and `.cursor/mcp.json`
//! files and unifying them into `infra-red.toml` while scrubbing plaintext secrets.

use ir_core::IrResult;
use ir_manifest::manifest::{
    McpServerSpec, ProjectManifest, ProjectMeta, TargetsConfig, contains_plaintext_secret,
    is_secret_env_name, is_template_placeholder, is_valid_manifest_name,
    looks_like_plaintext_secret, sanitize_manifest_name,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Clone)]
pub struct MigrateReport {
    pub sources_imported: Vec<PathBuf>,
    pub servers_imported: usize,
    pub extracted_secrets: Vec<(String, String)>,
    pub conflicts: Vec<String>,
    pub warnings: Vec<String>,
    pub manifest: ProjectManifest,
}

/// Scans `project_root` for existing agent/IDE MCP configs and merges them into a unified
/// [`ProjectManifest`], replacing any detected plaintext secrets with logical keyring keys.
pub fn migrate_repository(project_root: &Path) -> IrResult<MigrateReport> {
    let canonical_root =
        std::fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
    let project_name = canonical_root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("infra-red-project")
        .to_string();

    let mut report = MigrateReport {
        manifest: ProjectManifest {
            project: ProjectMeta {
                name: project_name,
                schema_version: 1,
            },
            targets: TargetsConfig {
                enabled: Vec::new(),
                secret_delivery: Some("trampoline".to_string()),
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let mut defined_in: BTreeMap<String, PathBuf> = BTreeMap::new();

    let json_sources = [
        ("claude-code", project_root.join(".mcp.json"), "mcpServers"),
        (
            "antigravity",
            project_root.join(".agents").join("mcp_config.json"),
            "mcpServers",
        ),
        (
            "vscode",
            project_root.join(".vscode").join("mcp.json"),
            "servers",
        ),
        (
            "cursor",
            project_root.join(".cursor").join("mcp.json"),
            "mcpServers",
        ),
    ];

    for (target_id, path, top_key) in json_sources {
        if !path.exists() {
            continue;
        }
        let raw = std::fs::read_to_string(&path)?;
        let val = match serde_json::from_str::<Value>(&raw) {
            Ok(v) => v,
            Err(err) => {
                report.warnings.push(format!(
                    "Skipped `{}`: failed to parse JSON (if it uses JSONC comments or trailing commas, remove them and re-run `ir migrate`): {err}",
                    path.display()
                ));
                continue;
            }
        };
        let Some(servers) = val.get(top_key).and_then(|v| v.as_object()) else {
            continue;
        };

        report.sources_imported.push(path.clone());
        if !report
            .manifest
            .targets
            .enabled
            .iter()
            .any(|t| t == target_id)
        {
            report.manifest.targets.enabled.push(target_id.to_string());
        }
        for (raw_name, cfg) in servers {
            let name = normalize_imported_name(raw_name, &path, &mut report.warnings);
            let spec = json_server_to_spec(
                &name,
                cfg,
                &mut report.extracted_secrets,
                &mut report.warnings,
            );
            if is_exec_mcp_trampoline(spec.command.as_deref(), &spec.args) {
                report.warnings.push(format!(
                    "Skipped importing `ir exec-mcp` trampoline entry `{name}` from {} to avoid overwriting real server definitions",
                    path.display()
                ));
                continue;
            }
            if let Some(prev_path) = defined_in.get(&name) {
                report.conflicts.push(format!(
                    "Server `{name}` in {} conflicts with earlier definition in {} (kept earlier definition)",
                    path.display(),
                    prev_path.display()
                ));
                continue;
            }
            defined_in.insert(name.clone(), path.clone());
            report.manifest.mcp.insert(name, spec);
        }
    }

    let codex_path = project_root.join(".codex").join("config.toml");
    if codex_path.exists() {
        let raw = std::fs::read_to_string(&codex_path)?;
        match toml::from_str::<toml::Value>(&raw) {
            Ok(val) => {
                if let Some(servers) = val.get("mcp_servers").and_then(|v| v.as_table()) {
                    report.sources_imported.push(codex_path.clone());
                    if !report.manifest.targets.enabled.iter().any(|t| t == "codex") {
                        report.manifest.targets.enabled.push("codex".to_string());
                    }
                    for (raw_name, cfg) in servers {
                        let name =
                            normalize_imported_name(raw_name, &codex_path, &mut report.warnings);
                        let spec = codex_server_to_spec(
                            &name,
                            cfg,
                            &mut report.extracted_secrets,
                            &mut report.warnings,
                        );
                        if is_exec_mcp_trampoline(spec.command.as_deref(), &spec.args) {
                            report.warnings.push(format!(
                                "Skipped importing `ir exec-mcp` trampoline entry `{name}` from {} to avoid overwriting real server definitions",
                                codex_path.display()
                            ));
                            continue;
                        }
                        if let Some(prev_path) = defined_in.get(&name) {
                            report.conflicts.push(format!(
                                "Server `{name}` in {} conflicts with earlier definition in {} (kept earlier definition)",
                                codex_path.display(),
                                prev_path.display()
                            ));
                            continue;
                        }
                        defined_in.insert(name.clone(), codex_path.clone());
                        report.manifest.mcp.insert(name, spec);
                    }
                }
            }
            Err(err) => {
                report.warnings.push(format!(
                    "Skipped `{}`: failed to parse TOML: {err}",
                    codex_path.display()
                ));
            }
        }
    }

    report.servers_imported = report.manifest.mcp.len();
    Ok(report)
}

fn is_exec_mcp_trampoline(command: Option<&str>, args: &[String]) -> bool {
    let Some(cmd) = command else {
        return false;
    };
    let is_ir = Path::new(cmd)
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|stem| stem.eq_ignore_ascii_case("ir"));
    is_ir && args.iter().any(|a| a == "exec-mcp")
}

fn normalize_imported_name(raw: &str, source_path: &Path, warnings: &mut Vec<String>) -> String {
    if is_valid_manifest_name(raw) {
        raw.to_string()
    } else {
        let sanitized = sanitize_manifest_name(raw);
        warnings.push(format!(
            "Normalized server name `{raw}` from {} to `{sanitized}` to satisfy manifest identifier rules",
            source_path.display()
        ));
        sanitized
    }
}

fn json_server_to_spec(
    server_name: &str,
    cfg: &Value,
    extracted_secrets: &mut Vec<(String, String)>,
    warnings: &mut Vec<String>,
) -> McpServerSpec {
    let command = cfg
        .get("command")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let raw_args: Vec<String> = cfg
        .get("args")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();
    let raw_url = cfg
        .get("url")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let transport = cfg
        .get("type")
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            if raw_url.is_some() {
                "streamable-http".to_string()
            } else {
                "stdio".to_string()
            }
        });

    let mut env = BTreeMap::new();
    let mut headers = BTreeMap::new();
    let mut secrets = BTreeMap::new();

    if let Some(env_obj) = cfg.get("env").and_then(|v| v.as_object()) {
        for (k, v) in env_obj {
            if let Some(s) = v.as_str() {
                scrub_kv(server_name, k, s, &mut env, &mut secrets, extracted_secrets);
            }
        }
    }

    if let Some(hdr_obj) = cfg.get("headers").and_then(|v| v.as_object()) {
        for (k, v) in hdr_obj {
            if let Some(s) = v.as_str() {
                scrub_header(
                    server_name,
                    k,
                    s,
                    &mut headers,
                    &mut secrets,
                    extracted_secrets,
                    warnings,
                );
            }
        }
    }

    let args = scrub_args(
        server_name,
        raw_args,
        &mut secrets,
        extracted_secrets,
        warnings,
    );
    let url = raw_url.map(|u| scrub_url(server_name, u, &mut secrets, extracted_secrets, warnings));

    McpServerSpec {
        source: format!("migrated:{server_name}"),
        version: None,
        transport,
        command,
        args,
        url,
        headers,
        env,
        mcp_spec: None,
        secrets,
        network_allowlist: Vec::new(),
        sandbox: None,
    }
}

fn codex_server_to_spec(
    server_name: &str,
    cfg: &toml::Value,
    extracted_secrets: &mut Vec<(String, String)>,
    warnings: &mut Vec<String>,
) -> McpServerSpec {
    let command = cfg
        .get("command")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let raw_args: Vec<String> = cfg
        .get("args")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();
    let raw_url = cfg
        .get("url")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let transport = if raw_url.is_some() {
        "streamable-http".to_string()
    } else {
        "stdio".to_string()
    };

    let mut env = BTreeMap::new();
    let mut headers = BTreeMap::new();
    let mut secrets = BTreeMap::new();

    if let Some(env_tbl) = cfg.get("env").and_then(|v| v.as_table()) {
        for (k, v) in env_tbl {
            if let Some(s) = v.as_str() {
                scrub_kv(server_name, k, s, &mut env, &mut secrets, extracted_secrets);
            }
        }
    }

    for hdr_key in ["http_headers", "headers"] {
        if let Some(hdr_tbl) = cfg.get(hdr_key).and_then(|v| v.as_table()) {
            for (k, v) in hdr_tbl {
                if let Some(s) = v.as_str() {
                    scrub_header(
                        server_name,
                        k,
                        s,
                        &mut headers,
                        &mut secrets,
                        extracted_secrets,
                        warnings,
                    );
                }
            }
        }
    }

    if let Some(env_hdr_tbl) = cfg.get("env_http_headers").and_then(|v| v.as_table()) {
        for (k, v) in env_hdr_tbl {
            if let Some(env_var) = v.as_str() {
                headers
                    .entry(k.clone())
                    .or_insert_with(|| format!("${{{env_var}}}"));
            }
        }
    }

    if let Some(bearer_env) = cfg.get("bearer_token_env_var").and_then(|v| v.as_str()) {
        headers
            .entry("Authorization".to_string())
            .or_insert_with(|| format!("Bearer ${{{bearer_env}}}"));
    }

    let args = scrub_args(
        server_name,
        raw_args,
        &mut secrets,
        extracted_secrets,
        warnings,
    );
    let url = raw_url.map(|u| scrub_url(server_name, u, &mut secrets, extracted_secrets, warnings));

    McpServerSpec {
        source: format!("migrated:{server_name}"),
        version: None,
        transport,
        command,
        args,
        url,
        headers,
        env,
        mcp_spec: None,
        secrets,
        network_allowlist: Vec::new(),
        sandbox: None,
    }
}

fn scrub_kv(
    server_name: &str,
    k: &str,
    val: &str,
    env: &mut BTreeMap<String, String>,
    secrets: &mut BTreeMap<String, String>,
    extracted_secrets: &mut Vec<(String, String)>,
) {
    if is_template_placeholder(val) {
        env.insert(k.to_string(), val.to_string());
    } else if looks_like_plaintext_secret(val) || is_secret_env_name(k) {
        let logical_key = format!("{server_name}/{}", k.to_lowercase());
        secrets.insert(k.to_string(), logical_key.clone());
        extracted_secrets.push((format!("{server_name}.{k}"), logical_key));
    } else {
        env.insert(k.to_string(), val.to_string());
    }
}

fn scrub_header(
    server_name: &str,
    k: &str,
    val: &str,
    headers: &mut BTreeMap<String, String>,
    secrets: &mut BTreeMap<String, String>,
    extracted_secrets: &mut Vec<(String, String)>,
    warnings: &mut Vec<String>,
) {
    if is_template_placeholder(val) {
        headers.insert(k.to_string(), val.to_string());
    } else if looks_like_plaintext_secret(val) || is_secret_env_name(k) {
        let env_name = format!(
            "{}_{}",
            server_name.to_ascii_uppercase().replace('-', "_"),
            k.to_ascii_uppercase().replace('-', "_")
        );
        let logical_key = format!("{server_name}/{}", k.to_ascii_lowercase().replace('-', "_"));
        let template_val =
            if val.trim_start().starts_with("Bearer ") || val.trim_start().starts_with("bearer ") {
                format!("Bearer ${{{env_name}}}")
            } else {
                format!("${{{env_name}}}")
            };
        headers.insert(k.to_string(), template_val);
        secrets.insert(env_name.clone(), logical_key.clone());
        extracted_secrets.push((format!("{server_name}.headers.{k}"), logical_key));
        warnings.push(format!(
            "Scrubbed credential from HTTP header `{k}` on `{server_name}` into secret `{env_name}`"
        ));
    } else {
        headers.insert(k.to_string(), val.to_string());
    }
}

fn scrub_args(
    server_name: &str,
    raw_args: Vec<String>,
    secrets: &mut BTreeMap<String, String>,
    extracted_secrets: &mut Vec<(String, String)>,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let mut cleaned = Vec::with_capacity(raw_args.len());
    for (idx, arg) in raw_args.into_iter().enumerate() {
        if contains_plaintext_secret(&arg) {
            let env_name = format!("ARG_SECRET_{idx}");
            let logical_key = format!("{server_name}/arg_secret_{idx}");
            secrets.insert(env_name.clone(), logical_key.clone());
            extracted_secrets.push((format!("{server_name}.args[{idx}]"), logical_key));
            warnings.push(format!(
                "Scrubbed plaintext credential from `{server_name}` args[{idx}]; pass via secret `{env_name}` instead"
            ));
            if let Some((flag, _)) = arg.split_once('=') {
                cleaned.push(format!("{flag}=${{{env_name}}}"));
            } else {
                cleaned.push(format!("${{{env_name}}}"));
            }
        } else {
            cleaned.push(arg);
        }
    }
    cleaned
}

fn scrub_url(
    server_name: &str,
    raw_url: String,
    secrets: &mut BTreeMap<String, String>,
    extracted_secrets: &mut Vec<(String, String)>,
    warnings: &mut Vec<String>,
) -> String {
    if looks_like_plaintext_secret(&raw_url) {
        let logical_key = format!("{server_name}/url_password");
        secrets.insert("URL_PASSWORD".to_string(), logical_key.clone());
        extracted_secrets.push((format!("{server_name}.url"), logical_key));
        warnings.push(format!(
            "Stripped embedded credentials from `{server_name}` URL into secret `URL_PASSWORD`"
        ));
        if let Ok(mut parsed) = url::Url::parse(&raw_url) {
            let _ = parsed.set_password(None);
            return parsed.to_string();
        }
    }
    raw_url
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn migrates_multiple_configs_and_scrubs_plaintext_tokens() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join(".mcp.json"),
            r#"{
                "mcpServers": {
                    "github": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-github"],
                        "env": {
                            "GITHUB_TOKEN": "ghp_secretvalue123",
                            "LOG_LEVEL": "info"
                        }
                    }
                }
            }"#,
        )
        .unwrap();

        std::fs::create_dir_all(dir.path().join(".vscode")).unwrap();
        std::fs::write(
            dir.path().join(".vscode/mcp.json"),
            r#"{
                "servers": {
                    "memory": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-memory"]
                    }
                }
            }"#,
        )
        .unwrap();

        let report = migrate_repository(dir.path()).unwrap();
        assert_eq!(report.sources_imported.len(), 2);
        assert_eq!(report.servers_imported, 2);
        assert_eq!(report.extracted_secrets.len(), 1);
        assert!(report.conflicts.is_empty());
        assert_eq!(
            report.manifest.mcp["github"].secrets["GITHUB_TOKEN"],
            "github/github_token"
        );
        assert_eq!(report.manifest.mcp["github"].env["LOG_LEVEL"], "info");
        // Verify resulting manifest passes strict plaintext secret validation!
        report
            .manifest
            .validate(&dir.path().join("infra-red.toml"))
            .unwrap();
    }

    #[test]
    fn migrates_codex_env_headers_and_reports_duplicate_conflicts() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join(".mcp.json"),
            r#"{
                "mcpServers": {
                    "shared": {
                        "command": "npx",
                        "args": ["-y", "first-server"]
                    }
                }
            }"#,
        )
        .unwrap();

        std::fs::create_dir_all(dir.path().join(".codex")).unwrap();
        std::fs::write(
            dir.path().join(".codex/config.toml"),
            r#"
[mcp_servers.shared]
command = "npx"
args = ["-y", "second-server"]

[mcp_servers.codex-api]
url = "https://api.example.com/mcp"
http_headers = { Authorization = "Bearer glpat-1234567890abcdef", X-Region = "us-west" }
env = { DB_PASSWORD = "super-secret-password", LOG_LEVEL = "debug" }
"#,
        )
        .unwrap();

        let report = migrate_repository(dir.path()).unwrap();
        assert_eq!(report.conflicts.len(), 1);
        assert!(report.conflicts[0].contains("shared"));

        let codex_api = &report.manifest.mcp["codex-api"];
        assert_eq!(
            codex_api.env.get("LOG_LEVEL").map(String::as_str),
            Some("debug")
        );
        assert_eq!(
            codex_api.headers.get("X-Region").map(String::as_str),
            Some("us-west")
        );
        assert_eq!(
            codex_api.headers.get("Authorization").map(String::as_str),
            Some("Bearer ${CODEX_API_AUTHORIZATION}")
        );
        assert!(codex_api.secrets.contains_key("DB_PASSWORD"));
        assert!(codex_api.secrets.contains_key("CODEX_API_AUTHORIZATION"));
        report
            .manifest
            .validate(&dir.path().join("infra-red.toml"))
            .unwrap();
    }

    #[test]
    fn skips_trampolines_warns_on_malformed_jsonc_and_keeps_placeholders() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join(".mcp.json"),
            r#"{
                "mcpServers": {
                    "github": {
                        "command": "ir",
                        "args": ["exec-mcp", "github"]
                    },
                    "safe": {
                        "command": "npx",
                        "args": ["-y", "safe-mcp"],
                        "env": {
                            "GITHUB_TOKEN": "${GITHUB_TOKEN}"
                        }
                    }
                }
            }"#,
        )
        .unwrap();

        std::fs::create_dir_all(dir.path().join(".vscode")).unwrap();
        std::fs::write(
            dir.path().join(".vscode/mcp.json"),
            "{ /* JSONC comment */ \"servers\": {} }",
        )
        .unwrap();

        let report = migrate_repository(dir.path()).unwrap();
        assert!(!report.manifest.mcp.contains_key("github"));
        assert!(report.manifest.mcp.contains_key("safe"));
        assert!(report.extracted_secrets.is_empty());
        assert_eq!(
            report.manifest.mcp["safe"].env["GITHUB_TOKEN"],
            "${GITHUB_TOKEN}"
        );
        assert!(report.warnings.iter().any(|w| w.contains("trampoline")));
        assert!(report.warnings.iter().any(|w| w.contains("JSONC")));
    }
}
