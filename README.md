# infra-red (`ir` & `irx`)

**infra-red** is a cross-platform Rust package manager, environment isolator, and protocol-bridging orchestrator for AI coding tooling.

From a single declarative manifest (`infra-red.toml`) and deterministic lockfile (`infra-red.lock`), `infra-red` manages four artifact classes—**MCP servers**, **`SKILL.md` Agent Skills**, **multi-component Plugins**, and **Agent CLI Runtimes**—and projects capability-matched configs into **Claude Code**, **OpenAI Codex**, **Google Antigravity (`agy`)**, **VS Code / Copilot**, **Cursor**, **Zed**, and **JetBrains IDEs**.

## Quick-Win Value Proposition

1. **Zero Config Drift (`ir migrate` + `ir sync`)**: Import scattered `.mcp.json`, `.codex/config.toml`, `.agents/mcp_config.json`, `.vscode/mcp.json`, and `.cursor/mcp.json` files into one `infra-red.toml` and project them cleanly across every tool (automatically using CoW reflinks/hardlinks for VS Code instead of broken symlinks).
2. **Stop Context-Window Token Bloat (`ir doctor` + `--profile`)**: Measure upfront MCP token tax and scope tools per project (`.infrared/`) or per task (`--profile pr-review`) so global MCP servers never burn scarce quotas.
3. **Zero Plaintext Secrets on Disk (`ir secret` + `ir exec-mcp`)**: Store credentials in the OS keyring and inject them in memory at runtime via a lightweight stdio trampoline.
4. **OS-Sandboxed Sub-Agent Delegation (`irx` + `irx serve-mcp`)**: Run stateless, one-shot isolated agent tasks with atomic process-tree reaping (`process-wrap`) and expose them to parent agents as a stateless MCP `2026-07-28` server.

## Workspace Layout

| Layer | Crate | Purpose |
| :---: | :--- | :--- |
| **L0** | [`crates/ir-core`](crates/ir-core) | Domain types, typed errors (`IrError`), 6 extensibility traits, and in-memory test mocks (`ir_core::testing`). |
| **L1** | [`crates/ir-manifest`](crates/ir-manifest) | `infra-red.toml`, `infra-red.lock`, `SKILL.md`, and plugin manifest parsing + `toml_edit` edits. |
| **L1** | [`crates/ir-resolver`](crates/ir-resolver) | PubGrub SAT solver with host virtual packages (`__os`, `__agent_*`, `__mcp_spec`). |
| **L1** | [`crates/ir-store`](crates/ir-store) | Versioned global CAS (`v1`), CoW/hardlink materializer, pure-Rust `gix` & MCP Registry fetchers. |
| **L1** | [`crates/ir-secrets`](crates/ir-secrets) | OS keyring vault (`keyring-core` + `zeroize`) and Tier-2 loopback secret-swapping proxy. |
| **L1** | [`crates/ir-sandbox`](crates/ir-sandbox) | Linux `bwrap`+`seccomp`, macOS `/usr/bin/sandbox-exec`, Windows Job Objects, and `process-wrap` reaping. |
| **L2** | [`crates/ir-targets`](crates/ir-targets) | Declarative IDE & agent config projections, drift detection, and `ir migrate`. |
| **L2** | [`crates/ir-runtime`](crates/ir-runtime) | `.infrared/` isolated project environments (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `agy`) and stream-JSON parser. |
| **L2** | [`crates/ir-acp`](crates/ir-acp) | ACP v1/v2 Conductor Proxy (`ir acp-serve`) and Client for Zed & JetBrains. |
| **L2** | [`crates/ir-mcp-server`](crates/ir-mcp-server) | Stateless MCP `2026-07-28` server (`irx serve-mcp`) with MCP Tasks support. |
| **L3** | [`crates/infra-red`](crates/infra-red) | Primary CLI binary (`ir`). |
| **L3** | [`crates/irx`](crates/irx) | Ephemeral one-shot runner & MCP server binary (`irx`). |

## Implemented CLI Commands (Phase 1A – Phase 4)

- `ir init`: Initialize a new `infra-red.toml` manifest.
- `ir migrate`: Import existing `.mcp.json`, `.codex/config.toml`, `.agents/`, `.vscode/`, and `.cursor/` configs into `infra-red.toml`, scrubbing plaintext secrets.
- `ir add <spec>`: Add skills, plugins, or MCP servers from `path:`, `git:<url>#rev=<40hex>[&subdir=...]`, `registry:<server>[@<version>]`, or explicit MCP flags into `infra-red.toml` and `infra-red.lock` (with `v1` CAS ingestion).
- `ir remove <name>`: Remove an MCP server, skill, or plugin from `infra-red.toml` and update `infra-red.lock`.
- `ir trust [package]`: Inspect and approve quarantined MCP commands/secret bindings (`mcp:<name>`) and plugin lifecycle hooks (`plugin:<name>`).
- `ir sync [--frozen] [--dry-run] [--force] [--profile <name>]`: Reconcile all enabled targets (including portable Zed `.zed/settings.json` JSON merging and JetBrains `.jetbrains/acp.json` with machine-specific absolute `ir` paths; note JetBrains IDE discovery against `~/.jetbrains/acp.json` vs `.jetbrains/acp.json` is not yet verified against a live IDE) with drift protection, CAS SHA-256 verification under `--frozen`, and plugin hook quarantine enforcement.
- `ir doctor [--strict]`: Audit MCP token bloat, target drift, plaintext secrets, and transport deprecations.
- `ir secret {set,list,delete}` & `ir exec-mcp <server>`: Manage project-scoped OS-keyring secrets and launch trusted stdio servers without disk leaks; when `network_allowlist` is configured, `ir exec-mcp` sets `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` to the `ir-secrets` Tier-2 loopback proxy (cooperative proxy env vars—OS-level network confinement requires `irx --sandbox`, and placeholder swapping applies to plaintext `http://` traffic rather than TLS-encrypted `CONNECT`/SOCKS5 tunnels).
- `ir venv` & `ir run [agent] [--profile <name>] [-- <args>...]`: Create `.infrared/` virtual environments and run coding agents inside isolated config roots (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `AGY_CONFIG_DIR`) with secret scrubbing.
- `ir acp-serve [--project <dir>] [--agent <id>] [--profile <name>] [--command <path> -- <args>...]`: Run the ACP v1 Conductor proxy for Zed and JetBrains IDEs driving `claude-agent-acp`, `codex-acp`, and `agy acp` with `ir trust`-gated, profile-scoped MCP injection.
- `irx --agent <id> [--with <mcp:name|skill:name>] [--sandbox <backend>] [--ro|--rw] [--timeout <secs>] -- <prompt>`: Run ephemeral one-shot sandboxed agent tasks cleanly.
- `irx serve-mcp [--transport <stdio|streamable-http>] [--bind <addr>]`: Expose `irx_list_catalog` and `irx_run_isolated` as a stateless MCP `2026-07-28` server with SEP-2663 MCP Tasks support.

## Quick Install

```bash
# macOS and Linux
curl -LsSf https://l3enjamin.github.io/infra-red/install.sh | sh

# Windows (PowerShell)
irm https://l3enjamin.github.io/infra-red/install.ps1 | iex
```

## Developer Onboarding & Documentation

- **[Documentation Site](https://l3enjamin.github.io/infra-red/)**: Guides, CLI reference, manifest schema, and installation instructions.
- **[Architecture & Dependency Rules](docs/ARCHITECTURE.md)**: Layering invariants, trait contracts, target projection matrix, and security boundaries.
- **[Releasing (`scripts/release.sh`)](docs/development/releasing.md)**: Repeatable GitHub Release procedure, CI/CD gates, and rollback runbook.
- **[Project Roadmap & Quick-Win Milestones](docs/ROADMAP.md)**: Phased delivery plan (`Phase 1A Quick-Win MVP` -> `Phase 4`) and exit verification gates.
- **[Junior Developer Task Board](docs/JUNIOR_DEV_TASKS.md)**: Self-contained tickets (`IR-101`–`IR-403`) with exact file paths, Rust signatures, edge-case checklists, and test commands.

## Build & Test

```bash
# Requires Rust 1.92+ (Edition 2024)
cargo check --workspace --all-targets
cargo test --workspace --all-targets --locked
```