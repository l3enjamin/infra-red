//! Ticket `IR-101`: `infra-red.toml` schema, local override merging, secret-leak guardrails,
//! and comment-preserving edits via `toml_edit`.

use ir_core::{IrError, IrResult, write_file_atomic};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

/// Literal token prefixes paired with a minimum total length to avoid short-prefix false positives.
const PLAINTEXT_SECRET_PREFIXES: &[(&str, usize)] = &[
    ("ghp_", 12),
    ("gho_", 12),
    ("ghu_", 12),
    ("ghs_", 12),
    ("github_pat_", 19),
    ("sk-", 12),
    ("sk_live_", 16),
    ("sk_test_", 16),
    ("AIza", 20),
    ("xoxb-", 13),
    ("xoxp-", 13),
    ("xoxa-", 13),
    ("xoxr-", 13),
    ("hf_", 10),
    ("glpat-", 12),
    ("npm_", 10),
    ("pypi-", 12),
];

/// Maximum length for manifest resource names (matches agentskills.io 64-char limit).
pub const MAX_MANIFEST_NAME_LEN: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectManifest {
    pub project: ProjectMeta,
    #[serde(default)]
    pub env: EnvConfig,
    #[serde(default)]
    pub runtimes: BTreeMap<String, RuntimeSpec>,
    #[serde(default)]
    pub mcp: BTreeMap<String, McpServerSpec>,
    #[serde(default)]
    pub skills: BTreeMap<String, SkillSpec>,
    #[serde(default)]
    pub plugins: BTreeMap<String, PluginSpec>,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileSpec>,
    #[serde(default)]
    pub targets: TargetsConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectMeta {
    pub name: String,
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
}

fn default_schema_version() -> u32 {
    1
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvConfig {
    pub isolation: Option<String>,
    pub default_runtime: Option<String>,
    pub sandbox_profile: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeSpec {
    pub mode: String,
    pub version: Option<String>,
    pub sandbox_override: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerSpec {
    pub source: String,
    pub version: Option<String>,
    pub transport: String,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub mcp_spec: Option<String>,
    #[serde(default)]
    pub secrets: BTreeMap<String, String>,
    #[serde(default)]
    pub network_allowlist: Vec<String>,
    pub sandbox: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillSpec {
    pub source: String,
    pub subdir: Option<String>,
    pub rev: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginSpec {
    pub source: String,
    pub rev: Option<String>,
    #[serde(default)]
    pub trust_hooks: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSpec {
    #[serde(default)]
    pub mcp: Vec<String>,
    #[serde(default)]
    pub skills: Vec<String>,
    pub sandbox: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetsConfig {
    #[serde(default)]
    pub enabled: Vec<String>,
    pub secret_delivery: Option<String>,
}

/// Returns `true` if `name` is a safe, canonical manifest identifier matching `^[a-z0-9]+(-[a-z0-9]+)*$`
/// (1..=64 ASCII characters). Prevents path traversal and TOML key injection.
pub fn is_valid_manifest_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_MANIFEST_NAME_LEN {
        return false;
    }
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    let mut prev_hyphen = false;
    for &b in bytes {
        if b == b'-' {
            if prev_hyphen {
                return false;
            }
            prev_hyphen = true;
        } else if b.is_ascii_lowercase() || b.is_ascii_digit() {
            prev_hyphen = false;
        } else {
            return false;
        }
    }
    true
}

/// Sanitizes an arbitrary external server or skill name (e.g. from `.mcp.json`) into a valid
/// manifest identifier matching `^[a-z0-9][a-z0-9-]*$`.
pub fn sanitize_manifest_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_MANIFEST_NAME_LEN));
    let mut prev_hyphen = false;
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() {
            out.push(lower);
            prev_hyphen = false;
        } else if !out.is_empty() && !prev_hyphen {
            out.push('-');
            prev_hyphen = true;
        }
        if out.len() >= MAX_MANIFEST_NAME_LEN {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "server".to_string()
    } else {
        out
    }
}

/// Returns `true` if an environment variable or HTTP header name strongly suggests a credential.
pub fn is_secret_env_name(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    [
        "TOKEN",
        "SECRET",
        "API_KEY",
        "APIKEY",
        "PASSWORD",
        "PASSWD",
        "PRIVATE_KEY",
        "ACCESS_KEY",
        "AUTHORIZATION",
        "AUTH_HEADER",
        "CREDENTIAL",
        "BEARER",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

/// Returns `true` if `value` matches a known plaintext credential format, AWS access key shape,
/// Bearer token, or URL with embedded password credentials.
pub fn looks_like_plaintext_secret(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() || is_template_placeholder(trimmed) {
        return false;
    }

    if PLAINTEXT_SECRET_PREFIXES
        .iter()
        .any(|(prefix, min_len)| trimmed.starts_with(prefix) && trimmed.len() >= *min_len)
    {
        return true;
    }

    if is_aws_access_key(trimmed) {
        return true;
    }

    if let Some(rest) = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))
    {
        let token = rest.trim();
        if token.len() >= 8 && !is_template_placeholder(token) {
            return true;
        }
    }

    has_embedded_url_credentials(trimmed)
}

/// Returns `true` if `value` itself or an embedded flag value (e.g. `--token=ghp_...`) looks like
/// a plaintext secret.
pub fn contains_plaintext_secret(value: &str) -> bool {
    if looks_like_plaintext_secret(value) {
        return true;
    }
    if let Some((_, rhs)) = value.split_once('=')
        && looks_like_plaintext_secret(rhs)
    {
        return true;
    }
    value.split_whitespace().any(looks_like_plaintext_secret)
}

/// Returns `true` if `s` is an environment variable template placeholder such as `${VAR}`,
/// `${env:VAR}`, or `$VAR`, or a `Bearer ${VAR}` header template.
pub fn is_template_placeholder(s: &str) -> bool {
    let trimmed = s.trim();
    if let Some(rest) = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))
    {
        return is_raw_placeholder(rest.trim());
    }
    is_raw_placeholder(trimmed)
}

fn is_raw_placeholder(s: &str) -> bool {
    (s.starts_with("${") && s.ends_with('}'))
        || (s.starts_with('$') && s.len() > 1 && !s.contains(char::is_whitespace))
}

/// AWS IAM access keys are strictly 20 uppercase ASCII alphanumeric characters starting with
/// `AKIA` (long-term) or `ASIA` (STS temporary). This avoids false positives on words like `ASIA`.
fn is_aws_access_key(s: &str) -> bool {
    s.len() == 20
        && (s.starts_with("AKIA") || s.starts_with("ASIA"))
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn has_embedded_url_credentials(s: &str) -> bool {
    if !s.contains("://") {
        return false;
    }
    let Ok(parsed) = url::Url::parse(s) else {
        return false;
    };
    let has_pass = matches!(
        parsed.password(),
        Some(pass) if !pass.is_empty() && !is_raw_placeholder(pass)
    );
    let user = parsed.username();
    let has_secret_user = !user.is_empty()
        && !is_raw_placeholder(user)
        && (looks_like_plaintext_secret(user) || parsed.password().is_none());
    let has_secret_query = parsed.query_pairs().any(|(k, v)| {
        looks_like_plaintext_secret(&v)
            || (is_secret_env_name(&k) && !v.is_empty() && !is_raw_placeholder(&v))
    });
    has_pass || has_secret_user || has_secret_query
}

impl ProjectManifest {
    /// Parses and validates `infra-red.toml` from disk.
    pub fn from_file(path: &Path) -> IrResult<Self> {
        let raw = std::fs::read_to_string(path)?;
        let manifest: Self = toml::from_str(&raw).map_err(|err| IrError::Manifest {
            path: path.to_path_buf(),
            message: err.to_string(),
        })?;
        manifest.validate(path)?;
        Ok(manifest)
    }

    /// Loads committed `infra-red.toml` and returns `(base, merged)` where `merged` incorporates
    /// optional machine-local overrides from `infra-red.local.toml`.
    ///
    /// Use `base` for lockfile digest computation/verification so gitignored local overlays never
    /// cause `--frozen` drift across machines.
    pub fn load_base_and_merged(project_root: &Path) -> IrResult<(Self, Self)> {
        let manifest_path = project_root.join("infra-red.toml");
        let base = Self::from_file(&manifest_path)?;
        let mut merged = base.clone();

        let local_path = project_root.join("infra-red.local.toml");
        if local_path.exists() {
            let local_raw = std::fs::read_to_string(&local_path)?;
            let local: PartialLocalOverlay =
                toml::from_str(&local_raw).map_err(|err| IrError::Manifest {
                    path: local_path.clone(),
                    message: err.to_string(),
                })?;

            if let Some(env) = local.env {
                if env.isolation.is_some() {
                    merged.env.isolation = env.isolation;
                }
                if env.default_runtime.is_some() {
                    merged.env.default_runtime = env.default_runtime;
                }
                if env.sandbox_profile.is_some() {
                    merged.env.sandbox_profile = env.sandbox_profile;
                }
            }
            merged.runtimes.extend(local.runtimes);
            merged.mcp.extend(local.mcp);
            merged.skills.extend(local.skills);
            merged.plugins.extend(local.plugins);
            merged.profiles.extend(local.profiles);
            if let Some(targets) = local.targets {
                if !targets.enabled.is_empty() {
                    merged.targets.enabled = targets.enabled;
                }
                if targets.secret_delivery.is_some() {
                    merged.targets.secret_delivery = targets.secret_delivery;
                }
            }
            merged.validate(&local_path)?;
        }

        Ok((base, merged))
    }

    /// Loads `infra-red.toml` and merges optional machine-local overrides from `infra-red.local.toml`.
    pub fn load_with_local_override(project_root: &Path) -> IrResult<Self> {
        Self::load_base_and_merged(project_root).map(|(_, merged)| merged)
    }

    /// Validates schema version, resource names (anti-path-traversal / anti-TOML-injection),
    /// and rejects plaintext credentials across `secrets`, `env`, `headers`, `args`, and `url`.
    pub fn validate(&self, path: &Path) -> IrResult<()> {
        if self.project.schema_version != 1 {
            return Err(IrError::Manifest {
                path: path.to_path_buf(),
                message: format!(
                    "unsupported schema_version {} (supported: 1)",
                    self.project.schema_version
                ),
            });
        }
        if self.project.name.trim().is_empty() {
            return Err(IrError::Manifest {
                path: path.to_path_buf(),
                message: "`project.name` must not be empty".to_string(),
            });
        }

        for (kind, name) in self
            .mcp
            .keys()
            .map(|k| ("mcp", k.as_str()))
            .chain(self.skills.keys().map(|k| ("skills", k.as_str())))
            .chain(self.plugins.keys().map(|k| ("plugins", k.as_str())))
            .chain(self.runtimes.keys().map(|k| ("runtimes", k.as_str())))
            .chain(self.profiles.keys().map(|k| ("profiles", k.as_str())))
        {
            if !is_valid_manifest_name(name) {
                return Err(IrError::Manifest {
                    path: path.to_path_buf(),
                    message: format!(
                        "invalid {kind} name `{name}`: must match ^[a-z0-9]+(-[a-z0-9]+)*$ (1..={MAX_MANIFEST_NAME_LEN} chars)"
                    ),
                });
            }
        }

        for (server_name, spec) in &self.mcp {
            for (env_key, logical_ref) in &spec.secrets {
                if looks_like_plaintext_secret(logical_ref) {
                    return Err(IrError::PlaintextSecretDetected {
                        key: format!("mcp.{server_name}.secrets.{env_key}"),
                        hint: format!(
                            "replace raw secret with a logical keyring key (e.g. \"{server_name}/{env_key}\") and run `ir secret set {server_name}/{env_key}`"
                        ),
                    });
                }
            }
            for (env_key, val) in &spec.env {
                if looks_like_plaintext_secret(val) {
                    return Err(IrError::PlaintextSecretDetected {
                        key: format!("mcp.{server_name}.env.{env_key}"),
                        hint: format!(
                            "move `{env_key}` into `[mcp.{server_name}.secrets]` using a logical keyring path instead of plaintext env"
                        ),
                    });
                }
            }
            for (header_key, val) in &spec.headers {
                if looks_like_plaintext_secret(val) {
                    return Err(IrError::PlaintextSecretDetected {
                        key: format!("mcp.{server_name}.headers.{header_key}"),
                        hint: format!(
                            "remove plaintext credential from HTTP header `{header_key}` and store it via `ir secret set`"
                        ),
                    });
                }
            }
            for (idx, arg) in spec.args.iter().enumerate() {
                if contains_plaintext_secret(arg) {
                    return Err(IrError::PlaintextSecretDetected {
                        key: format!("mcp.{server_name}.args[{idx}]"),
                        hint: "remove plaintext credential from command arguments and pass it via `[mcp.<name>.secrets]`".to_string(),
                    });
                }
            }
            if let Some(url) = &spec.url
                && looks_like_plaintext_secret(url)
            {
                return Err(IrError::PlaintextSecretDetected {
                    key: format!("mcp.{server_name}.url"),
                    hint: "remove embedded credentials from URL and supply authentication via `[mcp.<name>.secrets]`".to_string(),
                });
            }
        }
        Ok(())
    }

    /// Computes a deterministic SHA-256 digest of the canonicalized manifest (CRLF-normalized).
    pub fn canonical_digest(&self) -> IrResult<String> {
        let serialized = toml::to_string(self).map_err(|e| IrError::Other(e.into()))?;
        let normalized = serialized.replace("\r\n", "\n");
        let digest = Sha256::digest(normalized.as_bytes());
        Ok(format!("sha256:{}", hex_encode(&digest)))
    }

    /// Returns the subset of MCP servers and skills active for an optional named profile.
    pub fn filter_for_profile(
        &self,
        profile_name: Option<&str>,
    ) -> IrResult<(BTreeMap<String, McpServerSpec>, BTreeMap<String, SkillSpec>)> {
        let Some(name) = profile_name else {
            return Ok((self.mcp.clone(), self.skills.clone()));
        };
        let profile = self.profiles.get(name).ok_or_else(|| IrError::Manifest {
            path: std::path::PathBuf::from("infra-red.toml"),
            message: format!("unknown profile `{name}`"),
        })?;
        let mcp = self
            .mcp
            .iter()
            .filter(|(k, _)| profile.mcp.iter().any(|p| p == *k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let skills = self
            .skills
            .iter()
            .filter(|(k, _)| profile.skills.iter().any(|p| p == *k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        Ok((mcp, skills))
    }
}

#[derive(Debug, Default, Deserialize)]
struct PartialLocalOverlay {
    env: Option<EnvConfig>,
    #[serde(default)]
    runtimes: BTreeMap<String, RuntimeSpec>,
    #[serde(default)]
    mcp: BTreeMap<String, McpServerSpec>,
    #[serde(default)]
    skills: BTreeMap<String, SkillSpec>,
    #[serde(default)]
    plugins: BTreeMap<String, PluginSpec>,
    #[serde(default)]
    profiles: BTreeMap<String, ProfileSpec>,
    targets: Option<TargetsConfig>,
}

/// Inserts or updates `[mcp.<name>]` in `infra-red.toml` while preserving existing user comments.
pub fn upsert_mcp_entry(manifest_path: &Path, name: &str, spec: &McpServerSpec) -> IrResult<()> {
    if !is_valid_manifest_name(name) {
        return Err(IrError::Manifest {
            path: manifest_path.to_path_buf(),
            message: format!(
                "invalid mcp name `{name}`: must match ^[a-z0-9]+(-[a-z0-9]+)*$ (1..={MAX_MANIFEST_NAME_LEN} chars)"
            ),
        });
    }

    let raw = std::fs::read_to_string(manifest_path)?;
    let mut doc = raw
        .parse::<toml_edit::DocumentMut>()
        .map_err(|err| IrError::Manifest {
            path: manifest_path.to_path_buf(),
            message: err.to_string(),
        })?;

    if !doc.contains_key("mcp") {
        let mut mcp_table = toml_edit::Table::new();
        mcp_table.set_implicit(true);
        doc["mcp"] = toml_edit::Item::Table(mcp_table);
    }

    let mut entry = toml_edit::Table::new();
    entry["source"] = toml_edit::value(spec.source.as_str());
    if let Some(version) = &spec.version {
        entry["version"] = toml_edit::value(version.as_str());
    }
    entry["transport"] = toml_edit::value(spec.transport.as_str());
    if let Some(cmd) = &spec.command {
        entry["command"] = toml_edit::value(cmd.as_str());
    }
    if !spec.args.is_empty() {
        let mut arr = toml_edit::Array::new();
        for arg in &spec.args {
            arr.push(arg.as_str());
        }
        entry["args"] = toml_edit::value(arr);
    }
    if let Some(url) = &spec.url {
        entry["url"] = toml_edit::value(url.as_str());
    }
    if !spec.headers.is_empty() {
        let mut inline = toml_edit::InlineTable::new();
        for (k, v) in &spec.headers {
            inline.insert(k, v.as_str().into());
        }
        entry["headers"] = toml_edit::value(inline);
    }
    if !spec.env.is_empty() {
        let mut inline = toml_edit::InlineTable::new();
        for (k, v) in &spec.env {
            inline.insert(k, v.as_str().into());
        }
        entry["env"] = toml_edit::value(inline);
    }
    if let Some(mcp_spec) = &spec.mcp_spec {
        entry["mcp_spec"] = toml_edit::value(mcp_spec.as_str());
    }
    if !spec.secrets.is_empty() {
        let mut inline = toml_edit::InlineTable::new();
        for (k, v) in &spec.secrets {
            inline.insert(k, v.as_str().into());
        }
        entry["secrets"] = toml_edit::value(inline);
    }
    if !spec.network_allowlist.is_empty() {
        let mut arr = toml_edit::Array::new();
        for domain in &spec.network_allowlist {
            arr.push(domain.as_str());
        }
        entry["network_allowlist"] = toml_edit::value(arr);
    }
    if let Some(sandbox) = &spec.sandbox {
        entry["sandbox"] = toml_edit::value(sandbox.as_str());
    }

    doc["mcp"][name] = toml_edit::Item::Table(entry);
    validate_and_write_toml(manifest_path, &doc)
}

/// Inserts or updates `[skills.<name>]` in `infra-red.toml` while preserving existing user comments.
pub fn upsert_skill_entry(manifest_path: &Path, name: &str, spec: &SkillSpec) -> IrResult<()> {
    if !is_valid_manifest_name(name) {
        return Err(IrError::Manifest {
            path: manifest_path.to_path_buf(),
            message: format!(
                "invalid skill name `{name}`: must match ^[a-z0-9]+(-[a-z0-9]+)*$ (1..={MAX_MANIFEST_NAME_LEN} chars)"
            ),
        });
    }

    let raw = std::fs::read_to_string(manifest_path)?;
    let mut doc = raw
        .parse::<toml_edit::DocumentMut>()
        .map_err(|err| IrError::Manifest {
            path: manifest_path.to_path_buf(),
            message: err.to_string(),
        })?;

    if !doc.contains_key("skills") {
        let mut skills_table = toml_edit::Table::new();
        skills_table.set_implicit(true);
        doc["skills"] = toml_edit::Item::Table(skills_table);
    }

    let mut entry = toml_edit::Table::new();
    entry["source"] = toml_edit::value(spec.source.as_str());
    if let Some(subdir) = &spec.subdir {
        entry["subdir"] = toml_edit::value(subdir.as_str());
    }
    if let Some(rev) = &spec.rev {
        entry["rev"] = toml_edit::value(rev.as_str());
    }

    doc["skills"][name] = toml_edit::Item::Table(entry);
    validate_and_write_toml(manifest_path, &doc)
}

/// Inserts or updates `[plugins.<name>]` in `infra-red.toml` while preserving existing user comments.
pub fn upsert_plugin_entry(manifest_path: &Path, name: &str, spec: &PluginSpec) -> IrResult<()> {
    if !is_valid_manifest_name(name) {
        return Err(IrError::Manifest {
            path: manifest_path.to_path_buf(),
            message: format!(
                "invalid plugin name `{name}`: must match ^[a-z0-9]+(-[a-z0-9]+)*$ (1..={MAX_MANIFEST_NAME_LEN} chars)"
            ),
        });
    }

    let raw = std::fs::read_to_string(manifest_path)?;
    let mut doc = raw
        .parse::<toml_edit::DocumentMut>()
        .map_err(|err| IrError::Manifest {
            path: manifest_path.to_path_buf(),
            message: err.to_string(),
        })?;

    if !doc.contains_key("plugins") {
        let mut plugins_table = toml_edit::Table::new();
        plugins_table.set_implicit(true);
        doc["plugins"] = toml_edit::Item::Table(plugins_table);
    }

    let mut entry = toml_edit::Table::new();
    entry["source"] = toml_edit::value(spec.source.as_str());
    if let Some(rev) = &spec.rev {
        entry["rev"] = toml_edit::value(rev.as_str());
    }
    entry["trust_hooks"] = toml_edit::value(spec.trust_hooks);

    doc["plugins"][name] = toml_edit::Item::Table(entry);
    validate_and_write_toml(manifest_path, &doc)
}

/// Removes an entry from `[mcp]`, `[skills]`, or `[plugins]` in `infra-red.toml` while preserving
/// existing comments. Accepts `mcp:<name>`, `skill:<name>`, `plugin:<name>`, or a bare `<name>`.
/// Returns `Ok(true)` if at least one entry was removed.
pub fn remove_manifest_entry(manifest_path: &Path, target: &str) -> IrResult<bool> {
    let raw = std::fs::read_to_string(manifest_path)?;
    let mut doc = raw
        .parse::<toml_edit::DocumentMut>()
        .map_err(|err| IrError::Manifest {
            path: manifest_path.to_path_buf(),
            message: err.to_string(),
        })?;

    let (sections, name): (&[&str], &str) = if let Some(n) = target.strip_prefix("mcp:") {
        (&["mcp"], n)
    } else if let Some(n) = target.strip_prefix("skill:") {
        (&["skills"], n)
    } else if let Some(n) = target.strip_prefix("plugin:") {
        (&["plugins"], n)
    } else {
        (&["mcp", "skills", "plugins"], target)
    };

    let mut removed = false;
    for section in sections {
        if let Some(table) = doc.get_mut(section).and_then(|item| item.as_table_mut())
            && table.remove(name).is_some()
        {
            removed = true;
        }
    }

    if removed {
        validate_and_write_toml(manifest_path, &doc)?;
    }
    Ok(removed)
}

fn validate_and_write_toml(manifest_path: &Path, doc: &toml_edit::DocumentMut) -> IrResult<()> {
    let rendered = doc.to_string();
    let parsed: ProjectManifest = toml::from_str(&rendered).map_err(|err| IrError::Manifest {
        path: manifest_path.to_path_buf(),
        message: err.to_string(),
    })?;
    parsed.validate(manifest_path)?;
    write_file_atomic(manifest_path, rendered)?;
    Ok(())
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parses_manifest_and_merges_local_override() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("infra-red.toml"),
            r#"
# Top comment must survive edits
[project]
name = "payments-api"
schema_version = 1

[env]
default_runtime = "claude"

[mcp.memory]
source = "npm:@modelcontextprotocol/server-memory"
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-memory"]

[targets]
enabled = ["claude-code", "vscode"]
"#,
        )
        .unwrap();

        std::fs::write(
            dir.path().join("infra-red.local.toml"),
            r#"
[env]
default_runtime = "codex"
"#,
        )
        .unwrap();

        let (base, merged) = ProjectManifest::load_base_and_merged(dir.path()).unwrap();
        assert_eq!(base.env.default_runtime.as_deref(), Some("claude"));
        assert_eq!(merged.project.name, "payments-api");
        assert_eq!(merged.env.default_runtime.as_deref(), Some("codex"));
        assert!(merged.mcp.contains_key("memory"));
        assert_ne!(
            base.canonical_digest().unwrap(),
            merged.canonical_digest().unwrap()
        );
    }

    #[test]
    fn rejects_path_traversal_and_invalid_manifest_names() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("infra-red.toml");
        std::fs::write(
            &path,
            r#"
[project]
name = "demo"
schema_version = 1

[skills."../../escape"]
source = "path:local-skills/escape"
"#,
        )
        .unwrap();

        let err = ProjectManifest::from_file(&path).unwrap_err();
        assert!(matches!(err, IrError::Manifest { .. }));

        std::fs::write(
            &path,
            r#"
[project]
name = "demo"
schema_version = 1

[mcp."bad.name"]
source = "npm:demo"
transport = "stdio"
"#,
        )
        .unwrap();
        let err = ProjectManifest::from_file(&path).unwrap_err();
        assert!(matches!(err, IrError::Manifest { .. }));
    }

    #[test]
    fn rejects_plaintext_secrets_across_secrets_env_headers_args_and_url() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("infra-red.toml");

        // 1. Plaintext in secrets
        std::fs::write(
            &path,
            r#"
[project]
name = "demo"
schema_version = 1

[mcp.github]
source = "registry:io.github.github/github-mcp-server"
transport = "streamable-http"
secrets = { GITHUB_TOKEN = "ghp_1234567890abcdef" }
"#,
        )
        .unwrap();
        assert!(matches!(
            ProjectManifest::from_file(&path),
            Err(IrError::PlaintextSecretDetected { .. })
        ));

        // 2. Plaintext in HTTP header (Bearer)
        std::fs::write(
            &path,
            r#"
[project]
name = "demo"
schema_version = 1

[mcp.api]
source = "registry:example/api"
transport = "streamable-http"
url = "https://api.example.com/mcp"
headers = { Authorization = "Bearer glpat-1234567890abcdef" }
"#,
        )
        .unwrap();
        assert!(matches!(
            ProjectManifest::from_file(&path),
            Err(IrError::PlaintextSecretDetected { .. })
        ));

        // 3. Plaintext in CLI args
        std::fs::write(
            &path,
            r#"
[project]
name = "demo"
schema_version = 1

[mcp.hf]
source = "npm:hf-mcp"
transport = "stdio"
command = "npx"
args = ["--token=hf_1234567890abcdef"]
"#,
        )
        .unwrap();
        assert!(matches!(
            ProjectManifest::from_file(&path),
            Err(IrError::PlaintextSecretDetected { .. })
        ));

        // 4. Embedded credentials in URL
        std::fs::write(
            &path,
            r#"
[project]
name = "demo"
schema_version = 1

[mcp.db]
source = "registry:example/db"
transport = "streamable-http"
url = "https://admin:supersecret@db.example.com/mcp"
"#,
        )
        .unwrap();
        assert!(matches!(
            ProjectManifest::from_file(&path),
            Err(IrError::PlaintextSecretDetected { .. })
        ));
    }

    #[test]
    fn secret_detection_avoids_asia_false_positive_and_catches_new_prefixes() {
        assert!(!looks_like_plaintext_secret("ASIA"));
        assert!(!looks_like_plaintext_secret("ASIA-PACIFIC"));
        assert!(looks_like_plaintext_secret("ASIAIOSFODNN7EXAMPLE"));
        assert!(looks_like_plaintext_secret("AKIAIOSFODNN7EXAMPLE"));
        assert!(looks_like_plaintext_secret("hf_abcdefghijklmnop"));
        assert!(looks_like_plaintext_secret("glpat-1234567890abcdef"));
        assert!(looks_like_plaintext_secret("npm_1234567890abcdef"));
        assert!(looks_like_plaintext_secret(
            "https://user:s3cr3t@example.com/api"
        ));
        assert!(looks_like_plaintext_secret(
            "https://ghp_1234567890abcdef@example.com/api"
        ));
        assert!(looks_like_plaintext_secret(
            "https://api.example.com/mcp?token=sk-1234567890abcdef"
        ));
        assert!(!looks_like_plaintext_secret("https://example.com/api"));
        assert!(!looks_like_plaintext_secret(
            "https://api.example.com/mcp?token=${API_TOKEN}"
        ));
        assert!(is_secret_env_name("DB_PASSWORD"));
        assert!(is_secret_env_name("Authorization"));
        assert!(!is_valid_manifest_name("demo-"));
        assert!(!is_valid_manifest_name("-demo"));
        assert!(!is_valid_manifest_name("demo--skill"));
        assert!(is_valid_manifest_name("demo-skill-1"));
    }

    #[test]
    fn upsert_mcp_entry_preserves_comments_and_validates_all_fields() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("infra-red.toml");
        std::fs::write(
            &path,
            "# Important team header comment\n[project]\nname = \"demo\"\nschema_version = 1\n",
        )
        .unwrap();

        let spec = McpServerSpec {
            source: "npm:@modelcontextprotocol/server-memory".to_string(),
            version: Some("1.0.0".to_string()),
            transport: "stdio".to_string(),
            command: Some("npx".to_string()),
            args: vec![
                "-y".to_string(),
                "@modelcontextprotocol/server-memory".to_string(),
            ],
            url: None,
            headers: BTreeMap::new(),
            env: BTreeMap::new(),
            mcp_spec: Some("2026-07-28".to_string()),
            secrets: BTreeMap::new(),
            network_allowlist: vec!["api.github.com".to_string()],
            sandbox: Some("strict".to_string()),
        };

        upsert_mcp_entry(&path, "memory", &spec).unwrap();
        let updated = std::fs::read_to_string(&path).unwrap();
        assert!(updated.contains("# Important team header comment"));
        assert!(updated.contains("[mcp.memory]"));

        let parsed = ProjectManifest::from_file(&path).unwrap();
        assert_eq!(parsed.mcp["memory"].command.as_deref(), Some("npx"));
        assert_eq!(parsed.mcp["memory"].mcp_spec.as_deref(), Some("2026-07-28"));
        assert_eq!(
            parsed.mcp["memory"].network_allowlist,
            vec!["api.github.com"]
        );
        assert_eq!(parsed.mcp["memory"].sandbox.as_deref(), Some("strict"));

        // Plaintext secret in upserted entry must be rejected before writing.
        let mut bad_spec = spec;
        bad_spec.secrets.insert(
            "GITHUB_TOKEN".to_string(),
            "ghp_1234567890abcdef".to_string(),
        );
        assert!(matches!(
            upsert_mcp_entry(&path, "bad", &bad_spec),
            Err(IrError::PlaintextSecretDetected { .. })
        ));
        assert!(
            !std::fs::read_to_string(&path)
                .unwrap()
                .contains("[mcp.bad]")
        );
    }
}
