# Junior Developer Task Board (`IR-101` – `IR-403`)

Every ticket below maps directly to `todo!("IR-XXX: ...")` anchors in the workspace.
Use the in-memory test doubles in `crates/ir-core/src/testing.rs` (`InMemorySecretProvider`, `NoopSandboxBackend`, `StubArtifactSource`, `MockAgentRuntime`) so your unit tests run without network access, OS keyrings, or kernel sandbox privileges.

---

## Phase 1A: Quick-Win MVP (Completed)

### `IR-101`: `infra-red.toml` & `infra-red.lock` Parser + `toml_edit` Editor
- **Crate**: `crates/ir-manifest` (`src/manifest.rs`, `src/lockfile.rs`)
- **Depends On**: `ir-core` (ready)
- **Tasks**:
  1. Implement `ProjectManifest::from_file` and `load_with_local_override` (merging optional `infra-red.local.toml`).
  2. Reject literal secret patterns (`ghp_`, `sk-`, `AIza`, `xoxb-`) in `[mcp.<name>.secrets]` with `IrError::PlaintextSecretDetected`.
  3. Implement `Lockfile::from_file`, `write_to_file`, and canonical sorted manifest SHA-256 digesting (normalizing CRLF -> LF).
  4. Add comment-preserving `upsert_mcp_entry` using `toml_edit`.
- **Verify**: `cargo test -p ir-manifest`

### `IR-102`: `SKILL.md` Frontmatter Validator & Plugin Parser
- **Crate**: `crates/ir-manifest` (`src/skill.rs`, `src/plugin.rs`)
- **Depends On**: `ir-core` (ready)
- **Tasks**:
  1. Parse `SKILL.md` YAML frontmatter per [agentskills.io](https://agentskills.io/specification): `name` (`^[a-z0-9-]+$`, 1–64 chars, must match parent dir), `description` (1–1024 chars), optional `compatibility` (<= 500 chars).
  2. Emit `SkillWarning::ProgressiveDisclosureExceeded` when `SKILL.md` > 500 lines.
  3. Parse `.claude-plugin/plugin.json`, `.plugin/plugin.json`, and `.agents/plugins/<name>/plugin.json` into `CanonicalPlugin`.
- **Verify**: `cargo test -p ir-manifest`

### `IR-103`: CoW Reflink / Hardlink Materializer & Tree Digest
- **Crate**: `crates/ir-store` (`src/lib.rs` -> split into `src/linker.rs`, `src/digest.rs`)
- **Depends On**: `ir-core` (ready)
- **Tasks**:
  1. Implement `materialize_tree(src, dst, strategy)` with ladder: `reflink_copy::reflink` -> `std::fs::hard_link` -> `std::fs::copy` when `LinkStrategy::CowOrHardlink`.
  2. Guarantee **zero symlinks** are created under `CowOrHardlink` (required for VS Code Copilot).
  3. Implement deterministic sorted directory tree SHA-256 (`sha256_path`).
- **Verify**: `cargo test -p ir-store`

### `IR-104`: CLI Agent Target Adapters (`claude-code`, `codex`, `antigravity`) + Drift Tracker
- **Crate**: `crates/ir-targets` (`src/{claude.rs, codex.rs, antigravity.rs, drift.rs}`)
- **Depends On**: `IR-101`, `IR-103`
- **Tasks**:
  1. Implement `TargetAdapter` for Claude Code (`.mcp.json`, `.claude/skills/`), Codex (`.codex/config.toml`, `AGENTS.md`), and Antigravity (`.agents/mcp_config.json`, `.agents/plugins/`, `.agents/hooks.json` only if trusted).
  2. Track SHA-256 hashes of emitted files in `.infrared/state/target-hashes.json` and refuse to overwrite hand-edited files unless `--force` is set.
- **Verify**: `cargo test -p ir-targets`

### `IR-105`: IDE Target Adapters (`vscode`, `cursor`)
- **Crate**: `crates/ir-targets` (`src/{vscode.rs, cursor.rs}`)
- **Depends On**: `IR-101`, `IR-103`
- **Tasks**:
  1. `VsCodeAdapter`: `supports_symlinks() -> false`, emit `.vscode/mcp.json` with top-level `"servers"` key and `${workspaceFolder}`, materialize `.github/skills/<name>/SKILL.md` via `CowOrHardlink`, rewrite secret-bearing servers to `ir exec-mcp <name>`.
  2. `CursorAdapter`: emit `.cursor/mcp.json` (`mcpServers`), link `.cursor/skills/<name>/SKILL.md`, emit non-fatal warnings for Claude-only hooks.
- **Verify**: `cargo test -p ir-targets`

### `IR-106`: `ir migrate` Importer & `ir doctor` Token-Bloat / Drift Auditor
- **Crates**: `crates/ir-targets`, `crates/infra-red`
- **Depends On**: `IR-101`, `IR-104`, `IR-105`
- **Tasks**:
  1. Scan existing `.mcp.json`, `.codex/config.toml`, `.agents/mcp_config.json`, `.vscode/mcp.json`, `.cursor/mcp.json` and merge into `infra-red.toml`, extracting plaintext secret values into logical keyring references.
  2. Implement `ir doctor` to estimate upfront MCP token overhead, detect target config drift, flag plaintext secrets, and warn on deprecated MCP `2025-11-25` transports.
- **Verify**: `cargo test -p infra-red`

### `IR-107`: Primary CLI (`ir init`, `ir sync`)
- **Crate**: `crates/infra-red` (`src/main.rs`)
- **Depends On**: `IR-104`, `IR-105`
- **Tasks**:
  1. Implement `ir init` (creates starter `infra-red.toml`, updates `.gitignore`).
  2. Implement `ir sync [--frozen] [--dry-run] [--force] [--profile <name>]`.
- **Verify**: `cargo test -p infra-red`

---

## Phase 1B: CAS, Remote Fetchers & PubGrub SAT Solver (Completed)

- **`IR-108` (`crates/ir-store`)**: Implemented versioned `v1` CAS (`CasStore` under `etcetera` cache dirs / `IR_CAS_DIR`), pure-Rust `gix` Git fetcher with mandatory 40-char SHA pinning + `subdir` extraction (`GitArtifactSource`), and Official MCP Registry HTTP client (`McpRegistrySource` / `server.json`).
- **`IR-109` (`crates/ir-resolver`)**: Implemented `pubgrub::solver::DependencyProvider` with host virtual packages (`__os`, `__arch`, `__agent_*`, `__mcp_spec`, `__sandbox`) and human-readable conflict diagnostics (`IrError::ResolutionConflict`).
- **`IR-110` (`crates/ir-manifest`, `crates/ir-targets`, `crates/infra-red`)**: Wired `ir add`, `ir remove`, `ir trust` quarantine approval for MCP servers and plugin lifecycle hooks, and `ir sync --frozen` CAS SHA-256 integrity verification.

---

## Phase 2: Secrets & Stateful `.infrared/` Environments (Completed)

- **`IR-201` (`crates/ir-secrets`)**: Implemented OS-native `keyring-core` provider (`OsKeyringSecretStore`) + `CiEnvSecretProvider` with `Zeroizing<String>` and `[REDACTED]` debug formatting.
- **`IR-202` (`crates/infra-red`)**: Implemented `ir secret set|list|delete` and `ir exec-mcp <server>` stdio trampoline.
- **`IR-203` (`crates/ir-runtime`)**: Implemented `.infrared/` layout & `env.toml` descriptor, `CLAUDE_CONFIG_DIR` / `CODEX_HOME` / `AGY_CONFIG_DIR` isolation (`ClaudeRuntime`, `CodexRuntime`, `AgyRuntime`), `global` vs `venv` runtime binary discovery, and normalized stream-JSON parser (`StreamEvent`).
- **`IR-204` (`crates/infra-red`)**: Wired `ir venv` and `ir run [agent] --profile <name>` with per-project session tracking in `.infrared/state/sessions/`.

---

## Phase 3: Sandboxing & Ephemeral `irx` (`IR-301`–`IR-305` Completed; `IR-306`–`IR-307` Deferred)

- **`IR-301` (`crates/ir-sandbox`)**: Implemented `process-wrap` process-group / Job Object reaping (`SIGTERM` -> grace wait -> `SIGKILL`) with orphan-process stress tests.
- **`IR-302` (`crates/ir-sandbox`)**: Implemented Linux `bwrap`+`seccomp` (with `.git`/`.infrared` read-only re-binds, `.git` worktree/submodule `gitdir:` protection, minimal `/etc` subset, and Ubuntu AppArmor userns diagnostic) and macOS `/usr/bin/sandbox-exec` SBPL generator.
- **`IR-303` (`crates/ir-sandbox`)**: Implemented Windows Restricted Token + Job Object backend (with MXC trait seam) and opt-in `--sandbox=oci` backend.
- **`IR-304` (`crates/ir-mcp-server`)**: Wired `IrxMcpServer` (`irx_list_catalog`, `irx_run_isolated`) over `rmcp` stdio + Streamable HTTP with MCP Tasks support (`irx_run_plugin` deferred to `IR-306`).
- **`IR-305` (`crates/irx`)**: Wired `irx --agent ... --with ...` one-shot CLI and `irx serve-mcp` (`irx --plugin <name>` deferred to `IR-306`).
- **`IR-306` (`crates/ir-manifest`, `crates/ir-targets`, `crates/ir-runtime`, `crates/ir-mcp-server`) [Deferred]**: Implement encapsulated plugin scopes (`visibility = "encapsulated"`, `entrypoint`, `subagents` in `CanonicalPlugin`) so internal MCPs/skills/subagents stay out of ambient workspace configs and materialize only inside a plugin-private isolated config root invoked via `irx_run_plugin` / `irx --plugin <name>`.
- **`IR-307` (`crates/ir-manifest`, `crates/ir-targets`, `crates/ir-runtime`, `crates/ir-sandbox`) [Deferred]**: Implement `[env].mask_upstream_configs` + `.infrared/overlay/` projection and runtime workspace masking (`bwrap` bind-over-mounts on Linux, SBPL read-deny + isolated config root on macOS, shadow workspace fallback on Windows) so forked repos hide unwanted upstream `.agents/skills` while tracking user skills portably in Git.

---

## Phase 4: ACP Conductor & Tier-2 Egress Proxy (Implemented, Pending Live IDE Verification)

- **`IR-401` (`crates/ir-acp`, `crates/infra-red`)**: Implemented ACP v1 Conductor bridge (`AcpConductorBridge`, `ir acp-serve`) dynamically injecting profile-scoped locked MCP servers (`stdio` trampolined via `ir exec-mcp` without raw secrets, plus capability-gated `http`/`sse`) into `session/new` / `session/load`, preserving `auth_methods`/`authenticate` handshakes, and relaying bidirectional JSON-RPC streams without blocking.
- **`IR-402` (`crates/ir-targets`)**: Implemented `ZedAdapter` (`.zed/settings.json`) and `JetBrainsAdapter` (`.jetbrains/acp.json` enforcing absolute `ir` binary paths via `resolve_ir_binary_path`) along with `ir doctor` plaintext scanning for Zed and JetBrains config files.
- **`IR-403` (`crates/ir-secrets`)**: Implemented Tier-2 loopback-only HTTP (`CONNECT` + HTTP proxy) and RFC 1928 SOCKS5 secret-swapping egress proxy (`EgressProxyServer`) with pre-DNS domain allowlisting, post-DNS SSRF IP validation, and chunk-boundary-safe `PlaceholderStreamFilter` zeroizing buffers. Note: proxy env vars in `ir exec-mcp` are advisory without OS netns/firewall enforcement, though real secrets remain withheld from the child process.
