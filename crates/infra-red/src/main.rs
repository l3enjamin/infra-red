use anyhow::Context;
use clap::{Parser, Subcommand};
use ir_acp::AcpConductorBridge;
use ir_core::{
    ArtifactKind, ArtifactSource, ProtocolBridge, ResolvedArtifact, SecretProvider,
    write_file_atomic,
};
use ir_manifest::lockfile::Lockfile;
use ir_manifest::manifest::{
    McpServerSpec, PluginSpec, ProjectManifest, SkillSpec, remove_manifest_entry,
    sanitize_manifest_name, upsert_mcp_entry, upsert_plugin_entry, upsert_skill_entry,
};
use ir_manifest::plugin::parse_plugin_dir;
use ir_manifest::skill::{parse_and_validate_skill_dir, parse_and_validate_skill_dir_for_name};
use ir_runtime::{
    RuntimeMode, SUPPORTED_RUNTIMES, discover_runtime_binary, ensure_project_venv,
    load_env_descriptor, record_session, runtime_for_id,
};
use ir_secrets::DefaultSecretProvider;
use ir_store::{
    CasStore, GitArtifactSource, McpRegistrySource, parse_git_spec, parse_registry_spec,
};
use ir_targets::{
    ReconcileOptions, TrustedMcpState, audit_repository, migrate_repository,
    project_manifest_to_targets, render_target_config,
};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Debug)]
struct ProcessExitError(i32);

impl std::fmt::Display for ProcessExitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "child process exited with status {}", self.0)
    }
}

impl std::error::Error for ProcessExitError {}

#[derive(Debug, Parser)]
#[command(
    name = "ir",
    version,
    about = "Infra-Red: Unified package manager, environment isolator, and target projector for AI coding tooling."
)]
struct Cli {
    /// Override project directory (defaults to current working directory).
    #[arg(long, global = true)]
    project_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize a new infra-red.toml manifest in the current repository (Ticket IR-107).
    Init {
        /// Optional project name (defaults to directory name).
        #[arg(long)]
        name: Option<String>,
    },
    /// Import existing .mcp.json, .codex/config.toml, .agents/, .vscode/, and .cursor/ configs (Ticket IR-106).
    Migrate {
        /// Overwrite existing infra-red.toml if present.
        #[arg(long)]
        force: bool,
    },
    /// Audit MCP context-window token bloat, target drift, plaintext secrets, and deprecations (Ticket IR-106).
    Doctor {
        /// Exit non-zero if plaintext secrets or target file drift are detected (for CI gating).
        #[arg(long)]
        strict: bool,
    },
    /// Project infra-red.toml / infra-red.lock into all enabled IDE and agent targets (Tickets IR-107, IR-110).
    Sync {
        /// Verify infra-red.lock manifest digest and CAS sha256 integrity without regenerating the lockfile.
        #[arg(long)]
        frozen: bool,
        /// Show what would be written without modifying target files.
        #[arg(long)]
        dry_run: bool,
        /// Overwrite manually edited or drifted target files.
        #[arg(long)]
        force: bool,
        /// Apply a named manifest profile overlay.
        #[arg(long)]
        profile: Option<String>,
    },
    /// Add an MCP server, skill, or plugin from path:, git:, registry:, or flags to infra-red.toml (Ticket IR-110).
    Add {
        /// Artifact specifier (e.g. `path:skills/my-skill`, `git:https://...#rev=<40hex>&subdir=...`, `registry:io.github.user/server@1.0.0`, or `<name>`).
        spec: String,
        /// Explicit artifact kind (`skill`, `plugin`, or `mcp`).
        #[arg(long, value_parser = ["skill", "plugin", "mcp"])]
        kind: Option<String>,
        /// Override the manifest entry name.
        #[arg(long)]
        name: Option<String>,
        /// MCP transport (`stdio` or `streamable-http`).
        #[arg(long)]
        transport: Option<String>,
        /// MCP stdio command (e.g. `npx`).
        #[arg(long)]
        command: Option<String>,
        /// MCP stdio command arguments (repeatable).
        #[arg(long = "arg")]
        args: Vec<String>,
        /// MCP HTTP endpoint URL.
        #[arg(long)]
        url: Option<String>,
        /// Reject network fetches (`git:` / `registry:`) and operate offline only.
        #[arg(long)]
        offline: bool,
        /// Override the MCP Registry base URL (for testing or private registries).
        #[arg(long)]
        registry_url: Option<String>,
    },
    /// Remove an MCP server, skill, or plugin from infra-red.toml and infra-red.lock (Ticket IR-110).
    Remove {
        /// Entry name or `<kind>:<name>` (e.g. `github`, `skill:my-skill`, `plugin:sec`).
        name: String,
    },
    /// Review and approve quarantined MCP commands/secrets and plugin lifecycle hooks (Ticket IR-110).
    Trust {
        /// Package identifier (`mcp:<name>`, `plugin:<name>`, or `<name>`). Omit to list trust status.
        package: Option<String>,
    },
    /// Manage project-scoped OS-keyring secrets without writing plaintext credentials to disk (Ticket IR-202).
    Secret {
        #[command(subcommand)]
        action: SecretAction,
    },
    /// Internal trampoline invoked by IDEs to inject stored secrets into trusted stdio MCP servers (Ticket IR-202).
    ExecMcp { server: String },
    /// Create or inspect the isolated .infrared/ project environment (Ticket IR-204).
    Venv,
    /// Run a coding agent inside the isolated .infrared/ environment (Ticket IR-204).
    Run {
        agent: Option<String>,
        #[arg(long)]
        profile: Option<String>,
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Start the ACP v1 Conductor proxy for Zed and JetBrains IDEs (Ticket IR-401).
    AcpServe {
        /// Project root containing `infra-red.toml` (defaults to `--project-dir` or cwd).
        #[arg(long)]
        project: Option<PathBuf>,
        /// Target agent (`claude`, `codex`, `agy`).
        #[arg(long)]
        agent: Option<String>,
        /// Active profile from `infra-red.toml` scoping injected MCP servers.
        #[arg(long)]
        profile: Option<String>,
        /// Override the downstream ACP agent executable explicitly.
        #[arg(long)]
        command: Option<PathBuf>,
        /// Arguments passed to `--command` after `--`.
        #[arg(last = true)]
        args: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum SecretAction {
    /// Store a secret value for a logical key in the project-scoped OS vault (reads from stdin).
    Set { key: String },
    /// List stored logical secret keys for this project (never prints values).
    List,
    /// Delete a stored logical secret key from this project's OS vault.
    Delete { key: String },
}

fn main() -> std::process::ExitCode {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("Error: failed to initialize async runtime: {err}");
            return std::process::ExitCode::FAILURE;
        }
    };

    match rt.block_on(async_main()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            if let Some(exit) = err.downcast_ref::<ProcessExitError>() {
                let code = u8::try_from(exit.0).ok().filter(|&c| c != 0).unwrap_or(1);
                return std::process::ExitCode::from(code);
            }
            eprintln!("Error: {err:?}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn async_main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    let project_root = match cli.project_dir {
        Some(dir) => dir,
        None => std::env::current_dir().context("failed to determine current directory")?,
    };

    match cli.command {
        Commands::Init { name } => cmd_init(&project_root, name.as_deref())?,
        Commands::Migrate { force } => cmd_migrate(&project_root, force)?,
        Commands::Doctor { strict } => cmd_doctor(&project_root, strict)?,
        Commands::Sync {
            frozen,
            dry_run,
            force,
            profile,
        } => cmd_sync(&project_root, frozen, dry_run, force, profile.as_deref())?,
        Commands::Trust { package } => cmd_trust(&project_root, package.as_deref())?,
        Commands::Secret { action } => cmd_secret(&project_root, action).await?,
        Commands::ExecMcp { server } => cmd_exec_mcp(&project_root, &server).await?,
        Commands::Add {
            spec,
            kind,
            name,
            transport,
            command,
            args,
            url,
            offline,
            registry_url,
        } => {
            cmd_add(
                &project_root,
                AddOptions {
                    spec,
                    kind,
                    name,
                    transport,
                    command,
                    args,
                    url,
                    offline,
                    registry_url,
                },
            )
            .await?
        }
        Commands::Remove { name } => cmd_remove(&project_root, &name)?,
        Commands::Venv => cmd_venv(&project_root)?,
        Commands::Run {
            agent,
            profile,
            args,
        } => cmd_run(&project_root, agent.as_deref(), profile.as_deref(), &args).await?,
        Commands::AcpServe {
            project,
            agent,
            profile,
            command,
            args,
        } => {
            let acp_root = project.unwrap_or_else(|| project_root.clone());
            cmd_acp_serve(&acp_root, agent, profile, command, args).await?
        }
    }

    Ok(())
}

fn cmd_init(project_root: &Path, name_override: Option<&str>) -> anyhow::Result<()> {
    let manifest_path = project_root.join("infra-red.toml");
    if manifest_path.exists() {
        anyhow::bail!(
            "infra-red.toml already exists at {}",
            manifest_path.display()
        );
    }

    let canonical_root =
        std::fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
    let project_name = name_override
        .map(ToString::to_string)
        .or_else(|| {
            canonical_root
                .file_name()
                .and_then(|s| s.to_str())
                .map(ToString::to_string)
        })
        .unwrap_or_else(|| "infra-red-project".to_string());

    let mut doc = toml_edit::DocumentMut::new();

    let mut project_tbl = toml_edit::Table::new();
    project_tbl["name"] = toml_edit::value(project_name.as_str());
    project_tbl["schema_version"] = toml_edit::value(1);
    doc["project"] = toml_edit::Item::Table(project_tbl);

    let mut env_tbl = toml_edit::Table::new();
    env_tbl["isolation"] = toml_edit::value("project");
    env_tbl["default_runtime"] = toml_edit::value("claude");
    env_tbl["sandbox_profile"] = toml_edit::value("workspace-write");
    doc["env"] = toml_edit::Item::Table(env_tbl);

    let mut targets_tbl = toml_edit::Table::new();
    let mut enabled = toml_edit::Array::new();
    for t in ["claude-code", "codex", "antigravity", "vscode", "cursor"] {
        enabled.push(t);
    }
    targets_tbl["enabled"] = toml_edit::value(enabled);
    targets_tbl["secret_delivery"] = toml_edit::value("trampoline");
    doc["targets"] = toml_edit::Item::Table(targets_tbl);

    write_file_atomic(&manifest_path, doc.to_string())?;
    ensure_gitignore_entries(project_root)?;
    println!("Initialized {}", manifest_path.display());
    Ok(())
}

fn cmd_migrate(project_root: &Path, force: bool) -> anyhow::Result<()> {
    let manifest_path = project_root.join("infra-red.toml");
    if manifest_path.exists() && !force {
        anyhow::bail!(
            "infra-red.toml already exists at {} (pass --force to overwrite)",
            manifest_path.display()
        );
    }

    let report = migrate_repository(project_root)?;
    let serialized = toml::to_string_pretty(&report.manifest)?;
    write_file_atomic(&manifest_path, serialized)?;
    ensure_gitignore_entries(project_root)?;

    println!(
        "Migrated {} server(s) from {} existing config file(s) into {}",
        report.servers_imported,
        report.sources_imported.len(),
        manifest_path.display()
    );
    if !report.extracted_secrets.is_empty() {
        println!("Extracted plaintext credentials into logical secret references:");
        for (source_field, secret_key) in &report.extracted_secrets {
            println!("  - {source_field} -> run `ir secret set {secret_key}`");
        }
    }
    if !report.conflicts.is_empty() {
        println!("Conflicts detected while merging configs:");
        for conflict in &report.conflicts {
            println!("  - {conflict}");
        }
    }
    for warn in &report.warnings {
        println!("Warning: {warn}");
    }
    Ok(())
}

fn cmd_sync(
    project_root: &Path,
    frozen: bool,
    dry_run: bool,
    force: bool,
    profile: Option<&str>,
) -> anyhow::Result<()> {
    let (base_manifest, merged_manifest) = ProjectManifest::load_base_and_merged(project_root)?;
    let lock_path = project_root.join("infra-red.lock");

    if frozen {
        if !lock_path.exists() {
            anyhow::bail!("--frozen specified but infra-red.lock does not exist");
        }
        let lock = Lockfile::from_file(&lock_path)?;
        lock.verify_matches_manifest(&base_manifest)?;

        let cas = CasStore::default_store()?;
        let mut cas_verified = 0usize;
        for pkg in &lock.packages {
            if pkg.integrity.starts_with("sha256:") {
                let cas_path = cas.object_path(&pkg.integrity)?;
                CasStore::verify_integrity(&cas_path, &pkg.integrity).with_context(|| {
                    format!(
                        "CAS integrity verification failed for locked package `{}`",
                        pkg.id
                    )
                })?;
                cas_verified += 1;
            }
        }
        println!(
            "Verified infra-red.lock manifest digest and {cas_verified} CAS artifact integrity digest(s)."
        );
    } else if !dry_run {
        let mut lock = Lockfile::from_manifest(&base_manifest)?;
        if lock_path.exists()
            && let Ok(prev) = Lockfile::from_file(&lock_path)
        {
            for pkg in &mut lock.packages {
                if let Some(old) = prev.find_package(&pkg.id)
                    && old.source == pkg.source
                    && old.integrity.starts_with("sha256:")
                {
                    pkg.integrity = old.integrity.clone();
                    if !old.version.is_empty() {
                        pkg.version = old.version.clone();
                    }
                }
            }
        }
        lock.write_to_file(&lock_path)?;
    }

    let report = project_manifest_to_targets(
        project_root,
        &merged_manifest,
        profile,
        ReconcileOptions { dry_run, force },
    )?;

    println!(
        "Synced {} target path(s) (dry_run={dry_run}).",
        report.files_written.len()
    );
    if !report.files_skipped_due_to_drift.is_empty() {
        println!("Skipped manually edited or pre-existing file(s) (pass --force to overwrite):");
        for skipped in &report.files_skipped_due_to_drift {
            println!("  - {}", skipped.display());
        }
    }
    for warn in &report.capability_warnings {
        println!("Warning: {warn}");
    }
    Ok(())
}

fn cmd_doctor(project_root: &Path, strict: bool) -> anyhow::Result<()> {
    let report = audit_repository(project_root)?;
    println!("Infra-Red Doctor Audit");
    println!("  MCP servers declared: {}", report.mcp_server_count);
    println!(
        "  Estimated upfront tool tokens/turn (rough heuristic, not measured): ~{}",
        report.estimated_upfront_tokens
    );
    for finding in &report.plaintext_secret_findings {
        println!("  [SECRET] {finding}");
    }
    for drifted in &report.drifted_files {
        println!("  [DRIFT] {drifted}");
    }
    for dep in &report.deprecation_warnings {
        println!("  [DEPRECATED] {dep}");
    }
    for rec in &report.recommendations {
        println!("  [TIP] {rec}");
    }
    if strict && report.has_strict_failures() {
        anyhow::bail!(
            "doctor --strict failed: {} plaintext secret finding(s), {} drifted file(s)",
            report.plaintext_secret_findings.len(),
            report.drifted_files.len()
        );
    }
    Ok(())
}

fn resolve_plugin_dir_for_trust(
    project_root: &Path,
    plugin_name: &str,
    source: &str,
) -> anyhow::Result<PathBuf> {
    if let Some(rel) = source.strip_prefix("path:") {
        let rel_path = Path::new(rel);
        if rel_path.is_absolute()
            || rel_path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            anyhow::bail!("plugin `{plugin_name}` has unsafe path source `{source}`");
        }
        return Ok(project_root.join(rel_path));
    }
    if source.starts_with("git:") {
        let lock_path = project_root.join("infra-red.lock");
        if lock_path.exists() {
            let lock = Lockfile::from_file(&lock_path)?;
            let pkg_id = format!("plugin:{plugin_name}");
            if let Some(pkg) = lock.find_package(&pkg_id)
                && pkg.integrity.starts_with("sha256:")
            {
                let cas = CasStore::default_store()?;
                return Ok(cas.object_path(&pkg.integrity)?);
            }
        }
        anyhow::bail!(
            "plugin `{plugin_name}` is from git but not cached in infra-red.lock; run `ir add` or `ir sync` first"
        );
    }
    anyhow::bail!("unsupported plugin source `{source}` for `{plugin_name}`");
}

fn cmd_trust(project_root: &Path, package: Option<&str>) -> anyhow::Result<()> {
    let manifest = ProjectManifest::load_with_local_override(project_root)?;
    let mut trust_state = TrustedMcpState::load(project_root)?;

    let Some(raw_pkg) = package else {
        if manifest.mcp.is_empty() && manifest.plugins.is_empty() {
            println!("No MCP servers or plugins declared in infra-red.toml.");
            return Ok(());
        }
        for (name, spec) in &manifest.mcp {
            let status = if trust_state.verify_trusted(name, spec).is_ok() {
                "TRUSTED"
            } else {
                "UNTRUSTED"
            };
            println!(
                "  [{status}] mcp:{name} (command={}, secrets={})",
                spec.command.as_deref().unwrap_or("<http>"),
                spec.secrets.len()
            );
        }
        for (name, spec) in &manifest.plugins {
            let status = match resolve_plugin_dir_for_trust(project_root, name, &spec.source)
                .and_then(|dir| Ok(parse_plugin_dir(&dir)?))
            {
                Ok(parsed) => {
                    if trust_state.verify_plugin_trusted(name, &parsed).is_ok() {
                        "TRUSTED"
                    } else {
                        "UNTRUSTED"
                    }
                }
                Err(_) => "UNRESOLVED",
            };
            println!("  [{status}] plugin:{name} (source={})", spec.source);
        }
        return Ok(());
    };

    let is_explicit_plugin = raw_pkg.starts_with("plugin:");
    let is_explicit_mcp = raw_pkg.starts_with("mcp:");
    let stripped = raw_pkg
        .strip_prefix("plugin:")
        .or_else(|| raw_pkg.strip_prefix("mcp:"))
        .unwrap_or(raw_pkg);

    if is_explicit_plugin
        || (!is_explicit_mcp
            && !manifest.mcp.contains_key(stripped)
            && manifest.plugins.contains_key(stripped))
    {
        let spec = manifest
            .plugins
            .get(stripped)
            .ok_or_else(|| anyhow::anyhow!("plugin `{stripped}` not found in infra-red.toml"))?;
        let plugin_dir = resolve_plugin_dir_for_trust(project_root, stripped, &spec.source)?;
        let parsed = parse_plugin_dir(&plugin_dir)?;
        trust_state.trust_plugin(stripped, &parsed);
        trust_state.save(project_root)?;
        println!(
            "Trusted `plugin:{stripped}` ({} hook(s), {} embedded MCP server(s)).",
            parsed.hooks.len(),
            parsed.mcp_servers.len()
        );
        return Ok(());
    }

    let spec = manifest
        .mcp
        .get(stripped)
        .ok_or_else(|| anyhow::anyhow!("MCP server `{stripped}` not found in infra-red.toml"))?;

    trust_state.trust_server(stripped, spec);
    trust_state.save(project_root)?;

    println!(
        "Trusted `mcp:{stripped}` (command: `{}`, allowed secrets: {:?}).",
        spec.command.as_deref().unwrap_or("<none>"),
        spec.secrets.values().collect::<Vec<_>>()
    );
    Ok(())
}

struct AddOptions {
    spec: String,
    kind: Option<String>,
    name: Option<String>,
    transport: Option<String>,
    command: Option<String>,
    args: Vec<String>,
    url: Option<String>,
    offline: bool,
    registry_url: Option<String>,
}

fn update_lockfile_with_integrity(
    project_root: &Path,
    package_id: Option<(&str, &str, Option<String>)>,
) -> anyhow::Result<()> {
    let base_manifest = ProjectManifest::from_file(&project_root.join("infra-red.toml"))?;
    let lock_path = project_root.join("infra-red.lock");
    let mut lock = Lockfile::from_manifest(&base_manifest)?;
    if lock_path.exists()
        && let Ok(prev) = Lockfile::from_file(&lock_path)
    {
        for pkg in &mut lock.packages {
            if let Some(old) = prev.find_package(&pkg.id)
                && old.source == pkg.source
                && old.integrity.starts_with("sha256:")
            {
                pkg.integrity = old.integrity.clone();
                if !old.version.is_empty() {
                    pkg.version = old.version.clone();
                }
            }
        }
    }
    if let Some((pkg_id, digest, version)) = package_id {
        lock.set_package_integrity(pkg_id, digest, version);
    }
    lock.write_to_file(&lock_path)?;
    Ok(())
}

async fn cmd_add(project_root: &Path, opts: AddOptions) -> anyhow::Result<()> {
    let manifest_path = project_root.join("infra-red.toml");
    if !manifest_path.exists() {
        anyhow::bail!("infra-red.toml not found; run `ir init` first");
    }

    let cas = CasStore::default_store()?;

    if opts.spec.starts_with("registry:") {
        if opts.offline {
            anyhow::bail!("--offline cannot fetch registry artifact `{}`", opts.spec);
        }
        if matches!(opts.kind.as_deref(), Some("skill" | "plugin")) {
            anyhow::bail!("registry: specifiers only support MCP servers");
        }
        let parsed = parse_registry_spec(&opts.spec)?;
        let source = match &opts.registry_url {
            Some(url) => McpRegistrySource::new(url.clone()),
            None => McpRegistrySource::default(),
        };
        let resolved = source.fetch_to_cas(&opts.spec, cas.root()).await?;

        let raw_name = opts.name.as_deref().unwrap_or(&parsed.name);
        let entry_name = sanitize_manifest_name(raw_name.rsplit('/').next().unwrap_or(raw_name));
        let mcp_spec = McpServerSpec {
            transport: opts.transport.unwrap_or_else(|| {
                if opts.url.is_some() {
                    "streamable-http"
                } else {
                    "stdio"
                }
                .to_string()
            }),
            source: opts.spec.clone(),
            version: Some(resolved.version.to_string()),
            command: opts.command.or_else(|| {
                if opts.url.is_none() {
                    Some("npx".to_string())
                } else {
                    None
                }
            }),
            args: opts.args,
            url: opts.url,
            headers: BTreeMap::new(),
            env: BTreeMap::new(),
            mcp_spec: None,
            secrets: BTreeMap::new(),
            network_allowlist: Vec::new(),
            sandbox: None,
        };
        upsert_mcp_entry(&manifest_path, &entry_name, &mcp_spec)?;
        let pkg_id = format!("mcp:{entry_name}");
        update_lockfile_with_integrity(
            project_root,
            Some((
                &pkg_id,
                &resolved.integrity_sha256,
                Some(resolved.version.to_string()),
            )),
        )?;
        println!(
            "Added MCP server `{entry_name}` from registry (integrity: {}).",
            resolved.integrity_sha256
        );
        return Ok(());
    }

    if opts.spec.starts_with("git:") {
        if opts.offline {
            anyhow::bail!("--offline cannot fetch git artifact `{}`", opts.spec);
        }
        if opts.kind.as_deref() == Some("mcp") {
            anyhow::bail!("git: specifiers are for skill or plugin directory trees");
        }
        let parsed = parse_git_spec(&opts.spec)?;
        let initial_kind = if opts.kind.as_deref() == Some("plugin") {
            ArtifactKind::Plugin
        } else {
            ArtifactKind::Skill
        };
        let fetcher = GitArtifactSource::new(initial_kind);
        let resolved = fetcher.fetch_to_cas(&opts.spec, cas.root()).await?;

        let detected_kind = match opts.kind.as_deref() {
            Some("plugin") => "plugin",
            Some("skill") => "skill",
            _ => {
                if resolved
                    .cas_path
                    .join(".claude-plugin/plugin.json")
                    .exists()
                {
                    "plugin"
                } else {
                    "skill"
                }
            }
        };

        let raw_name = opts.name.as_deref().unwrap_or_else(|| {
            parsed
                .subdir
                .as_deref()
                .and_then(|s| s.rsplit('/').next())
                .unwrap_or_else(|| parsed.url.rsplit('/').next().unwrap_or("artifact"))
                .trim_end_matches(".git")
        });
        let entry_name = sanitize_manifest_name(raw_name);

        if detected_kind == "plugin" {
            let parsed_plugin = parse_plugin_dir(&resolved.cas_path)?;
            upsert_plugin_entry(
                &manifest_path,
                &entry_name,
                &PluginSpec {
                    source: opts.spec.clone(),
                    rev: Some(parsed.rev.clone()),
                    trust_hooks: false,
                },
            )?;
            let pkg_id = format!("plugin:{entry_name}");
            update_lockfile_with_integrity(
                project_root,
                Some((&pkg_id, &resolved.integrity_sha256, parsed_plugin.version)),
            )?;
            println!(
                "Added plugin `{entry_name}` (sha: {}, integrity: {}).",
                parsed.rev, resolved.integrity_sha256
            );
            if !parsed_plugin.hooks.is_empty() || !parsed_plugin.mcp_servers.is_empty() {
                println!(
                    "Note: plugin `{entry_name}` is quarantined until you run `ir trust plugin:{entry_name}`."
                );
            }
        } else {
            let (_meta, warnings) =
                parse_and_validate_skill_dir_for_name(&resolved.cas_path, Some(&entry_name))?;
            upsert_skill_entry(
                &manifest_path,
                &entry_name,
                &SkillSpec {
                    source: opts.spec.clone(),
                    rev: Some(parsed.rev.clone()),
                    subdir: parsed.subdir.clone(),
                },
            )?;
            let pkg_id = format!("skill:{entry_name}");
            update_lockfile_with_integrity(
                project_root,
                Some((&pkg_id, &resolved.integrity_sha256, None)),
            )?;
            println!(
                "Added skill `{entry_name}` (sha: {}, integrity: {}).",
                parsed.rev, resolved.integrity_sha256
            );
            for w in warnings {
                println!("Warning: {w:?}");
            }
        }
        return Ok(());
    }

    if let Some(rel) = opts.spec.strip_prefix("path:") {
        let rel_path = Path::new(rel);
        if rel_path.is_absolute()
            || rel_path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            anyhow::bail!(
                "path source `{}` must be relative to project root",
                opts.spec
            );
        }
        let src_dir = project_root.join(rel_path);
        if !src_dir.is_dir() {
            anyhow::bail!(
                "path source `{}` does not exist as a directory",
                src_dir.display()
            );
        }

        let detected_kind = match opts.kind.as_deref() {
            Some("plugin") => "plugin",
            Some("skill") => "skill",
            Some("mcp") => anyhow::bail!("path: specifiers are for skills or plugins"),
            _ => {
                if src_dir.join(".claude-plugin/plugin.json").exists() {
                    "plugin"
                } else {
                    "skill"
                }
            }
        };

        let raw_name = opts.name.as_deref().unwrap_or_else(|| {
            rel_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("artifact")
        });
        let entry_name = sanitize_manifest_name(raw_name);
        let (digest, _cas_path) = cas.ingest_dir(&src_dir)?;

        if detected_kind == "plugin" {
            let parsed_plugin = parse_plugin_dir(&src_dir)?;
            upsert_plugin_entry(
                &manifest_path,
                &entry_name,
                &PluginSpec {
                    source: opts.spec.clone(),
                    rev: None,
                    trust_hooks: false,
                },
            )?;
            let pkg_id = format!("plugin:{entry_name}");
            update_lockfile_with_integrity(
                project_root,
                Some((&pkg_id, &digest, parsed_plugin.version)),
            )?;
            println!(
                "Added plugin `{entry_name}` from `{}` (integrity: {digest}).",
                opts.spec
            );
            if !parsed_plugin.hooks.is_empty() || !parsed_plugin.mcp_servers.is_empty() {
                println!(
                    "Note: plugin `{entry_name}` is quarantined until you run `ir trust plugin:{entry_name}`."
                );
            }
        } else {
            let (_meta, warnings) = parse_and_validate_skill_dir(&src_dir)?;
            upsert_skill_entry(
                &manifest_path,
                &entry_name,
                &SkillSpec {
                    source: opts.spec.clone(),
                    rev: None,
                    subdir: None,
                },
            )?;
            let pkg_id = format!("skill:{entry_name}");
            update_lockfile_with_integrity(project_root, Some((&pkg_id, &digest, None)))?;
            println!(
                "Added skill `{entry_name}` from `{}` (integrity: {digest}).",
                opts.spec
            );
            for w in warnings {
                println!("Warning: {w:?}");
            }
        }
        return Ok(());
    }

    if matches!(opts.kind.as_deref(), Some("skill" | "plugin")) {
        anyhow::bail!("skills and plugins must use a `path:` or `git:` specifier");
    }

    let entry_name = sanitize_manifest_name(opts.name.as_deref().unwrap_or(&opts.spec));
    let transport = opts.transport.unwrap_or_else(|| {
        if opts.url.is_some() {
            "streamable-http".to_string()
        } else {
            "stdio".to_string()
        }
    });
    if transport == "stdio" && opts.command.is_none() {
        anyhow::bail!(
            "MCP server `{entry_name}` requires `--command <bin>` (or `--url <https://...> --transport streamable-http`)"
        );
    }

    let mcp_spec = McpServerSpec {
        transport,
        source: String::new(),
        version: None,
        command: opts.command,
        args: opts.args,
        url: opts.url,
        headers: BTreeMap::new(),
        env: BTreeMap::new(),
        mcp_spec: None,
        secrets: BTreeMap::new(),
        network_allowlist: Vec::new(),
        sandbox: None,
    };
    upsert_mcp_entry(&manifest_path, &entry_name, &mcp_spec)?;
    update_lockfile_with_integrity(project_root, None)?;
    println!("Added MCP server `{entry_name}` to infra-red.toml.");
    Ok(())
}

fn cmd_remove(project_root: &Path, name: &str) -> anyhow::Result<()> {
    let manifest_path = project_root.join("infra-red.toml");
    if !manifest_path.exists() {
        anyhow::bail!("infra-red.toml not found; run `ir init` first");
    }
    if !remove_manifest_entry(&manifest_path, name)? {
        anyhow::bail!("entry `{name}` not found in infra-red.toml");
    }
    update_lockfile_with_integrity(project_root, None)?;
    println!("Removed `{name}` from infra-red.toml and updated infra-red.lock.");
    Ok(())
}

async fn cmd_secret(project_root: &Path, action: SecretAction) -> anyhow::Result<()> {
    let provider = DefaultSecretProvider::for_project(project_root)?;
    match action {
        SecretAction::Set { key } => {
            let mut buf = Zeroizing::new(String::new());
            std::io::stdin()
                .read_to_string(&mut buf)
                .context("failed to read secret value from stdin")?;
            while buf.ends_with(['\r', '\n']) {
                buf.pop();
            }
            if buf.is_empty() {
                anyhow::bail!("secret value must not be empty");
            }
            provider.set_secret(&key, &buf).await?;
            println!("Stored secret `{key}` in project-scoped OS vault.");
        }
        SecretAction::List => {
            let keys = provider.list_keys()?;
            if keys.is_empty() {
                println!("No secrets stored for this project.");
            } else {
                for key in keys {
                    println!("{key}");
                }
            }
        }
        SecretAction::Delete { key } => {
            if provider.delete_secret(&key)? {
                println!("Deleted secret `{key}`.");
            } else {
                anyhow::bail!("secret `{key}` not found");
            }
        }
    }
    Ok(())
}

async fn cmd_exec_mcp(project_root: &Path, server_name: &str) -> anyhow::Result<()> {
    let provider = DefaultSecretProvider::for_project(project_root)?;
    let status = exec_mcp_with_provider(project_root, server_name, &provider).await?;
    if !status.success() {
        return Err(ProcessExitError(status.code().unwrap_or(1)).into());
    }
    Ok(())
}

async fn exec_mcp_with_provider(
    project_root: &Path,
    server_name: &str,
    provider: &dyn SecretProvider,
) -> anyhow::Result<std::process::ExitStatus> {
    let manifest = ProjectManifest::load_with_local_override(project_root)?;
    let spec = manifest
        .mcp
        .get(server_name)
        .ok_or_else(|| anyhow::anyhow!("MCP server `{server_name}` not found in infra-red.toml"))?;

    let trust_state = TrustedMcpState::load(project_root)?;
    trust_state.verify_trusted(server_name, spec)?;

    let command = spec.command.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "MCP server `{server_name}` has no `command` configured (transport `{}`)",
            spec.transport
        )
    })?;

    if Path::new(command)
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|stem| stem.eq_ignore_ascii_case("ir"))
        && spec.args.iter().any(|a| a == "exec-mcp")
    {
        anyhow::bail!("refusing recursive `ir exec-mcp` trampoline in `[mcp.{server_name}]`");
    }

    let mut resolved_secrets: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    for (env_key, logical_ref) in &spec.secrets {
        let secret = provider.get_secret(logical_ref).await?;
        resolved_secrets.insert(env_key.clone(), secret);
    }

    let (proxy_handle, child_secrets) = if !spec.network_allowlist.is_empty() {
        let bindings: Vec<ir_secrets::ProxySecretBinding> = resolved_secrets
            .iter()
            .map(|(env_key, secret)| ir_secrets::ProxySecretBinding {
                placeholder: format!("IR_PROXY_SECRET_{env_key}"),
                secret: secret.clone(),
                allowed_domains: spec.network_allowlist.clone(),
            })
            .collect();
        let placeholders: BTreeMap<String, Zeroizing<String>> = resolved_secrets
            .keys()
            .map(|env_key| {
                (
                    env_key.clone(),
                    Zeroizing::new(format!("IR_PROXY_SECRET_{env_key}")),
                )
            })
            .collect();
        let handle = ir_secrets::EgressProxyServer::start(ir_secrets::EgressProxyConfig {
            global_allowed_domains: spec.network_allowlist.clone(),
            bindings,
            ..ir_secrets::EgressProxyConfig::default()
        })
        .await?;
        (Some(handle), placeholders)
    } else {
        (None, resolved_secrets)
    };

    let expanded_args: Vec<Zeroizing<String>> = spec
        .args
        .iter()
        .map(|arg| expand_arg_secrets(arg, &child_secrets))
        .collect();

    let mut cmd = tokio::process::Command::new(command);
    cmd.current_dir(project_root);
    for arg in &expanded_args {
        cmd.arg(arg.as_str());
    }
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }
    for (env_key, secret) in &child_secrets {
        cmd.env(env_key, secret.as_str());
    }
    if let Some(handle) = &proxy_handle {
        for (k, v) in handle.proxy_env_vars() {
            cmd.env(k, v);
        }
    }

    let status = cmd
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .status()
        .await
        .with_context(|| format!("failed to spawn MCP server `{server_name}` (`{command}`)"));

    if let Some(handle) = proxy_handle {
        handle.shutdown().await;
    }
    status
}

fn expand_arg_secrets(
    arg: &str,
    secrets: &BTreeMap<String, Zeroizing<String>>,
) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(arg.len()));
    let mut rest = arg;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        if let Some(end) = after_open.find('}') {
            let key = &after_open[..end];
            if let Some(secret) = secrets.get(key) {
                out.push_str(secret.as_str());
            } else {
                out.push_str("${");
                out.push_str(key);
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

fn cmd_venv(project_root: &Path) -> anyhow::Result<()> {
    let env_root = ensure_project_venv(project_root)?;
    ensure_gitignore_entries(project_root)?;
    let desc = load_env_descriptor(&env_root)?;

    println!("Initialized isolated environment at {}", env_root.display());
    println!(
        "  env.toml: schema_version={}, isolation={}",
        desc.schema_version, desc.isolation
    );
    println!(
        "  config/claude: {}",
        env_root.join(&desc.config_dirs.claude).display()
    );
    println!(
        "  config/codex:  {}",
        env_root.join(&desc.config_dirs.codex).display()
    );
    println!(
        "  config/agy:    {}",
        env_root.join(&desc.config_dirs.agy).display()
    );
    println!(
        "  state/sessions: {}",
        env_root.join(&desc.sessions_dir).display()
    );
    println!(
        "  bin:           {}",
        env_root.join(&desc.bin_dir).display()
    );

    let manifest = if project_root.join("infra-red.toml").exists() {
        Some(ProjectManifest::load_with_local_override(project_root)?)
    } else {
        None
    };

    println!("  runtimes:");
    for rt in SUPPORTED_RUNTIMES {
        let mode = manifest
            .as_ref()
            .and_then(|m| m.runtimes.get(*rt))
            .map(|r| RuntimeMode::parse(&r.mode))
            .transpose()?
            .unwrap_or(RuntimeMode::Global);
        match discover_runtime_binary(rt, mode, &env_root) {
            Ok(path) => println!("    - {rt} ({}): {}", mode.as_str(), path.display()),
            Err(_) => println!("    - {rt} ({}): not found", mode.as_str()),
        }
    }

    Ok(())
}

fn collect_active_locked_artifacts(
    project_root: &Path,
    scoped_mcp: &BTreeMap<String, McpServerSpec>,
    scoped_skills: &BTreeMap<String, SkillSpec>,
) -> anyhow::Result<Vec<ResolvedArtifact>> {
    let lock_path = project_root.join("infra-red.lock");
    if !lock_path.exists() {
        return Ok(Vec::new());
    }
    let lock = Lockfile::from_file(&lock_path)?;
    let cas = CasStore::default_store().ok();
    let mut active = Vec::new();

    for name in scoped_mcp.keys() {
        let id = format!("mcp:{name}");
        if let Some(pkg) = lock.find_package(&id) {
            let cas_path = cas
                .as_ref()
                .filter(|_| pkg.integrity.starts_with("sha256:"))
                .and_then(|c| c.object_path(&pkg.integrity).ok())
                .unwrap_or_else(|| project_root.to_path_buf());
            active.push(ResolvedArtifact {
                id: pkg.id.clone(),
                kind: ArtifactKind::McpServer,
                version: ir_core::semver::Version::parse(&pkg.version)
                    .unwrap_or_else(|_| ir_core::semver::Version::new(0, 0, 0)),
                integrity_sha256: pkg.integrity.clone(),
                cas_path,
            });
        }
    }
    for name in scoped_skills.keys() {
        let id = format!("skill:{name}");
        if let Some(pkg) = lock.find_package(&id) {
            let cas_path = cas
                .as_ref()
                .filter(|_| pkg.integrity.starts_with("sha256:"))
                .and_then(|c| c.object_path(&pkg.integrity).ok())
                .unwrap_or_else(|| project_root.to_path_buf());
            active.push(ResolvedArtifact {
                id: pkg.id.clone(),
                kind: ArtifactKind::Skill,
                version: ir_core::semver::Version::parse(&pkg.version)
                    .unwrap_or_else(|_| ir_core::semver::Version::new(0, 0, 0)),
                integrity_sha256: pkg.integrity.clone(),
                cas_path,
            });
        }
    }
    Ok(active)
}

fn reject_symlink_path(path: &Path) -> anyhow::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        anyhow::bail!("refusing to follow symlink at `{}`", path.display());
    }
    Ok(())
}

fn write_scoped_runtime_config(
    env_root: &Path,
    runtime_id: &str,
    profile_name: Option<&str>,
    scoped_mcp: &BTreeMap<String, McpServerSpec>,
    use_trampoline: bool,
) -> anyhow::Result<Option<(PathBuf, Option<PathBuf>)>> {
    match runtime_id {
        "claude" => {
            let Some(profile) = profile_name else {
                return Ok(None);
            };
            let Some((_rel, rendered)) =
                render_target_config("claude-code", scoped_mcp, use_trampoline)?
            else {
                return Ok(None);
            };
            let cfg_path = env_root.join("config").join("claude").join(format!(
                "mcp-profile-{}.json",
                sanitize_manifest_name(profile)
            ));
            reject_symlink_path(&cfg_path)?;
            write_file_atomic(&cfg_path, rendered)?;
            Ok(Some((cfg_path, None)))
        }
        "codex" => {
            let Some((_rel, rendered)) = render_target_config("codex", scoped_mcp, use_trampoline)?
            else {
                return Ok(None);
            };
            let (cfg_dir, profile_home) = if let Some(profile) = profile_name {
                let d = env_root
                    .join("config")
                    .join("codex")
                    .join("profiles")
                    .join(sanitize_manifest_name(profile));
                (d.clone(), Some(d))
            } else {
                (env_root.join("config").join("codex"), None)
            };
            reject_symlink_path(&cfg_dir)?;
            let cfg_path = cfg_dir.join("config.toml");
            reject_symlink_path(&cfg_path)?;
            let final_toml = if cfg_path.exists() {
                let existing_raw = std::fs::read_to_string(&cfg_path)?;
                let mut existing_doc = existing_raw.parse::<toml_edit::DocumentMut>()?;
                let rendered_doc = rendered.parse::<toml_edit::DocumentMut>()?;
                if let Some(servers) = rendered_doc.get("mcp_servers") {
                    existing_doc["mcp_servers"] = servers.clone();
                } else {
                    existing_doc.remove("mcp_servers");
                }
                existing_doc.to_string()
            } else {
                rendered
            };
            write_file_atomic(&cfg_path, final_toml)?;
            Ok(Some((cfg_path, profile_home)))
        }
        "agy" => {
            let Some((_rel, rendered)) =
                render_target_config("antigravity", scoped_mcp, use_trampoline)?
            else {
                return Ok(None);
            };
            let (cfg_dir, profile_home) = if let Some(profile) = profile_name {
                let d = env_root
                    .join("config")
                    .join("agy")
                    .join("profiles")
                    .join(sanitize_manifest_name(profile));
                (d.clone(), Some(d))
            } else {
                (env_root.join("config").join("agy"), None)
            };
            reject_symlink_path(&cfg_dir)?;
            let cfg_path = cfg_dir.join("mcp_config.json");
            reject_symlink_path(&cfg_path)?;
            write_file_atomic(&cfg_path, rendered)?;
            Ok(Some((cfg_path, profile_home)))
        }
        _ => Ok(None),
    }
}

async fn cmd_run(
    project_root: &Path,
    agent: Option<&str>,
    profile: Option<&str>,
    args: &[String],
) -> anyhow::Result<()> {
    let manifest = if project_root.join("infra-red.toml").exists() {
        Some(ProjectManifest::load_with_local_override(project_root)?)
    } else {
        None
    };

    let raw_runtime_id = agent
        .or_else(|| {
            manifest
                .as_ref()
                .and_then(|m| m.env.default_runtime.as_deref())
        })
        .unwrap_or("claude");
    let runtime = runtime_for_id(raw_runtime_id)?;
    let runtime_id = runtime.runtime_id();

    let mode = manifest
        .as_ref()
        .and_then(|m| m.runtimes.get(runtime_id))
        .map(|r| RuntimeMode::parse(&r.mode))
        .transpose()?
        .unwrap_or(RuntimeMode::Global);

    let resolved_profile = if let Some(profile_name) = profile {
        let m = manifest.as_ref().ok_or_else(|| {
            anyhow::anyhow!("infra-red.toml is required when specifying `--profile {profile_name}`")
        })?;
        let prof = m
            .profiles
            .get(profile_name)
            .ok_or_else(|| ir_core::IrError::Manifest {
                path: project_root.join("infra-red.toml"),
                message: format!("unknown profile `{profile_name}`"),
            })?;
        for mcp_name in &prof.mcp {
            if !m.mcp.contains_key(mcp_name) {
                return Err(ir_core::IrError::Manifest {
                    path: project_root.join("infra-red.toml"),
                    message: format!(
                        "profile `{profile_name}` references unknown MCP server `{mcp_name}`"
                    ),
                }
                .into());
            }
        }
        for skill_name in &prof.skills {
            if !m.skills.contains_key(skill_name) {
                return Err(ir_core::IrError::Manifest {
                    path: project_root.join("infra-red.toml"),
                    message: format!(
                        "profile `{profile_name}` references unknown skill `{skill_name}`"
                    ),
                }
                .into());
            }
        }
        Some((profile_name, prof))
    } else {
        None
    };

    let (scoped_mcp, scoped_skills) = match &manifest {
        Some(m) => m.filter_for_profile(profile)?,
        None => (BTreeMap::new(), BTreeMap::new()),
    };
    let locked_artifacts =
        collect_active_locked_artifacts(project_root, &scoped_mcp, &scoped_skills)?;

    let env_root = ensure_project_venv(project_root)?;
    let binary = discover_runtime_binary(runtime_id, mode, &env_root)?;
    let mut env = runtime.build_isolated_env(&env_root, &locked_artifacts)?;

    if let Some((profile_name, resolved)) = resolved_profile {
        env.insert("IR_PROFILE".to_string(), profile_name.to_string());
        env.insert("IR_PROFILE_MCP".to_string(), resolved.mcp.join(","));
        env.insert("IR_PROFILE_SKILLS".to_string(), resolved.skills.join(","));
    }

    if let Some(sb) = resolved_profile
        .and_then(|(_, p)| p.sandbox.as_deref())
        .or_else(|| {
            manifest
                .as_ref()
                .and_then(|m| m.runtimes.get(runtime_id))
                .and_then(|r| r.sandbox_override.as_deref())
        })
        .or_else(|| {
            manifest
                .as_ref()
                .and_then(|m| m.env.sandbox_profile.as_deref())
        })
    {
        env.insert("IR_SANDBOX_PROFILE".to_string(), sb.to_string());
    }

    let mut effective_args = Vec::new();
    if let Some(m) = &manifest {
        let use_trampoline =
            m.targets.secret_delivery.as_deref().unwrap_or("trampoline") == "trampoline";
        if let Some((scoped_cfg_path, profile_home)) = write_scoped_runtime_config(
            &env_root,
            runtime_id,
            profile,
            &scoped_mcp,
            use_trampoline,
        )? {
            if let Some(home) = profile_home {
                let home_str = home.to_string_lossy().into_owned();
                match runtime_id {
                    "codex" => {
                        env.insert("CODEX_HOME".to_string(), home_str);
                    }
                    "agy" => {
                        env.insert("AGY_CONFIG_DIR".to_string(), home_str.clone());
                        env.insert("AGY_HOME".to_string(), home_str);
                    }
                    _ => {}
                }
            }
            env.insert(
                "IR_MCP_CONFIG".to_string(),
                scoped_cfg_path.to_string_lossy().into_owned(),
            );
            if runtime_id == "claude" && profile.is_some() {
                let has_mcp_flag = args
                    .iter()
                    .any(|a| a == "--mcp-config" || a.starts_with("--mcp-config="));
                if has_mcp_flag {
                    anyhow::bail!(
                        "cannot pass `--mcp-config` when `--profile` is set; profile scoping controls MCP configuration"
                    );
                }
                let has_strict_flag = args.iter().any(|a| a == "--strict-mcp-config");
                effective_args.push("--mcp-config".to_string());
                effective_args.push(scoped_cfg_path.to_string_lossy().into_owned());
                if !has_strict_flag {
                    effective_args.push("--strict-mcp-config".to_string());
                }
            }
        }
    }
    effective_args.extend(args.iter().cloned());

    let mut cmd = tokio::process::Command::new(&binary);
    for var in [
        "CLAUDE_CONFIG_DIR",
        "CODEX_HOME",
        "AGY_CONFIG_DIR",
        "AGY_HOME",
        "IR_ENV_ROOT",
        "IR_RUNTIME",
        "IR_PROFILE",
        "IR_PROFILE_MCP",
        "IR_PROFILE_SKILLS",
        "IR_SANDBOX_PROFILE",
        "IR_LOCKED_ARTIFACTS",
        "IR_MCP_CONFIG",
    ] {
        cmd.env_remove(var);
    }
    cmd.current_dir(project_root)
        .args(&effective_args)
        .envs(&env)
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn `{}` ({})", runtime_id, binary.display()))?;
    let pid = child.id().unwrap_or(0);
    if let Err(err) = record_session(&env_root, runtime_id, profile, pid) {
        tracing::warn!(%err, runtime = runtime_id, pid, "failed to record session metadata");
    }

    let status = child
        .wait()
        .await
        .with_context(|| format!("failed waiting on `{runtime_id}`"))?;
    if !status.success() {
        let code = status.code().unwrap_or_else(|| {
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                status.signal().map_or(1, |sig| 128 + sig)
            }
            #[cfg(not(unix))]
            {
                1
            }
        });
        return Err(ProcessExitError(code).into());
    }

    Ok(())
}

async fn cmd_acp_serve(
    project_root: &Path,
    agent: Option<String>,
    profile: Option<String>,
    command: Option<PathBuf>,
    args: Vec<String>,
) -> anyhow::Result<()> {
    if command.is_none() && !args.is_empty() {
        anyhow::bail!("extra trailing arguments require `--command <PATH>`");
    }

    let mut bridge = AcpConductorBridge::new(project_root.to_path_buf());
    if let Some(a) = agent {
        bridge = bridge.with_agent(a);
    }
    if let Some(p) = profile {
        bridge = bridge.with_profile(p);
    }
    if let Some(cmd) = command {
        bridge = bridge.with_downstream_command(cmd, args);
    }

    // Never print diagnostics to stdout: stdout is reserved exclusively for ACP JSON-RPC frames.
    tracing::info!(
        protocol = bridge.protocol_name(),
        project = %bridge.project_root.display(),
        "starting ACP v1 Conductor bridge"
    );
    bridge.serve().await
}

fn ensure_gitignore_entries(project_root: &Path) -> anyhow::Result<()> {
    let gitignore_path = project_root.join(".gitignore");
    let mut content = if gitignore_path.exists() {
        std::fs::read_to_string(&gitignore_path)?
    } else {
        String::new()
    };

    let mut changed = false;
    for entry in [".infrared/", "infra-red.local.toml"] {
        if !content.lines().any(|line| line.trim() == entry) {
            if !content.is_empty() && !content.ends_with('\n') {
                content.push('\n');
            }
            content.push_str(entry);
            content.push('\n');
            changed = true;
        }
    }
    if changed {
        write_file_atomic(&gitignore_path, content)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ir_core::IrError;
    use ir_secrets::{CiEnvSecretProvider, OsKeyringSecretStore, project_scope_id};
    use tempfile::tempdir;

    #[test]
    fn expands_only_declared_secret_placeholders_in_args() {
        let secrets = BTreeMap::from([(
            "ARG_SECRET_0".to_string(),
            Zeroizing::new("hf_supersecret123".to_string()),
        )]);
        assert_eq!(
            expand_arg_secrets("--token=${ARG_SECRET_0}", &secrets).as_str(),
            "--token=hf_supersecret123"
        );
        assert_eq!(
            expand_arg_secrets("--other=${UNDECLARED}", &secrets).as_str(),
            "--other=${UNDECLARED}"
        );
    }

    #[tokio::test]
    async fn exec_mcp_requires_trust_isolates_projects_and_blocks_recursion() {
        let dir_a = tempdir().unwrap();
        let dir_b = tempdir().unwrap();

        std::fs::write(
            dir_a.path().join("infra-red.toml"),
            r#"
[project]
name = "proj-a"
schema_version = 1

[mcp.demo]
source = "npm:demo"
transport = "stdio"
command = "true"
args = ["--token=${ARG_SECRET_0}"]
secrets = { ARG_SECRET_0 = "demo/arg_secret_0" }

[mcp.looped]
source = "migrated:looped"
transport = "stdio"
command = "ir"
args = ["exec-mcp", "looped"]
"#,
        )
        .unwrap();

        let mock_store = keyring_core::mock::Store::new().unwrap();
        let scope_a = project_scope_id(dir_a.path()).unwrap();
        let scope_b = project_scope_id(dir_b.path()).unwrap();

        let keyring_a = OsKeyringSecretStore::with_store(
            mock_store.clone(),
            &scope_a,
            dir_a.path().join(".infrared/state/secret-keys.json"),
        );
        keyring_a
            .set_secret("demo/arg_secret_0", "hf_secret_for_a")
            .await
            .unwrap();
        let provider_a = DefaultSecretProvider::with_keyring(
            CiEnvSecretProvider::for_project(&scope_a),
            keyring_a,
        );

        // 1. Untrusted server must be rejected with UntrustedArtifact.
        let err = exec_mcp_with_provider(dir_a.path(), "demo", &provider_a)
            .await
            .unwrap_err();
        assert!(matches!(
            err.downcast_ref::<IrError>(),
            Some(IrError::UntrustedArtifact { .. })
        ));

        // 2. Trusting `demo` allows execution with injected secrets.
        cmd_trust(dir_a.path(), Some("demo")).unwrap();
        #[cfg(unix)]
        {
            let status = exec_mcp_with_provider(dir_a.path(), "demo", &provider_a)
                .await
                .unwrap();
            assert!(status.success());
        }

        // 3. Trusting `looped` still rejects recursive `ir exec-mcp`.
        cmd_trust(dir_a.path(), Some("looped")).unwrap();
        let loop_err = exec_mcp_with_provider(dir_a.path(), "looped", &provider_a)
            .await
            .unwrap_err();
        assert!(loop_err.to_string().contains("recursive"));

        // 4. Project B with its own manifest & trust cannot read Project A's keyring secret.
        std::fs::write(
            dir_b.path().join("infra-red.toml"),
            r#"
[project]
name = "proj-b"
schema_version = 1

[mcp.demo]
source = "npm:demo"
transport = "stdio"
command = "true"
secrets = { ARG_SECRET_0 = "demo/arg_secret_0" }
"#,
        )
        .unwrap();
        cmd_trust(dir_b.path(), Some("demo")).unwrap();
        let keyring_b = OsKeyringSecretStore::with_store(
            mock_store,
            &scope_b,
            dir_b.path().join(".infrared/state/secret-keys.json"),
        );
        let provider_b = DefaultSecretProvider::with_keyring(
            CiEnvSecretProvider::for_project(&scope_b),
            keyring_b,
        );
        let iso_err = exec_mcp_with_provider(dir_b.path(), "demo", &provider_b)
            .await
            .unwrap_err();
        assert!(matches!(
            iso_err.downcast_ref::<IrError>(),
            Some(IrError::SecretNotFound { .. })
        ));
    }
}
