# Infra-Red System Architecture

## 1. Core Architectural Invariants

1. **Strictly Acyclic 4-Layer Workspace**:
   - **Layer 0 (`ir-core`)**: Zero internal dependencies. Defines domain structs, `IrError`, the 6 trait seams, and `ir_core::testing` mocks.
   - **Layer 1 (`ir-manifest`, `ir-resolver`, `ir-store`, `ir-secrets`, `ir-sandbox`)**: Depend **only** on `ir-core`. Can be developed and unit-tested 100% in parallel.
   - **Layer 2 (`ir-targets`, `ir-runtime`, `ir-mcp-server`, `ir-acp`)**: Compose Layer 1 crates behind `ir-core` trait objects (`Arc<dyn ...>`).
   - **Layer 3 (`infra-red`, `irx`)**: Thin CLI entrypoints parsing flags via `clap` and wiring concrete implementations.
2. **Zero Plaintext Secrets on Disk**:
   - `infra-red.toml` only ever stores logical secret references (e.g., `GITHUB_TOKEN = "github/payments-pat"`).
   - Secrets are resolved in memory wrapped in `zeroize::Zeroizing<String>` and delivered either via the `ir exec-mcp` stdio trampoline (Tier 1) or the loopback secret-swapping proxy (Tier 2).
3. **Never Silently Clobber User Edits or Run Untrusted Hooks**:
   - Target config files emitted by `ir sync` are SHA-256 hashed into `.infrared/state/target-hashes.json`; hand-edited files require `--force`.
   - Lifecycle hooks and arbitrary stdio commands in cloned repositories remain quarantined until explicitly approved via `ir trust`.
4. **Encapsulated Plugin Capability Boundaries**:
   - Plugins declared with `visibility = "encapsulated"` (e.g., orchestrators owning private MCP servers, internal skills, and subagents) are never projected into ambient workspace configs.
   - Instead, `ir sync` exposes only a thin public entrypoint facade, while `irx` / `ir-runtime` materializes the plugin's private MCPs, skills, and top-level subagents inside an isolated plugin-private config root (`AGY_CONFIG_DIR` / `CLAUDE_CONFIG_DIR` / `CODEX_HOME`).
5. **Non-Destructive Upstream Config Masking for Forked Repos**:
   - Repositories declaring `[env].mask_upstream_configs` (e.g., `[".agents/skills"]`) never modify or delete git-tracked upstream files.
   - `ir sync` projects the user's replacement skills/configs into `.infrared/overlay/`, and `ir-sandbox` / `ir-runtime` masks the upstream paths at runtime (via Linux `bwrap` bind-over-mounts, macOS SBPL read-deny + isolated config root, or shadow workspace fallback).

## 2. Crate Dependency Graph

```mermaid
flowchart TD
    subgraph L3["Layer 3: CLI Binaries"]
        IR["infra-red (bin: ir)"]
        IRX["irx (bin: irx)"]
    end

    subgraph L2["Layer 2: Projections, Runtimes & Protocol Bridges"]
        TARGETS["ir-targets"]
        RUNTIME["ir-runtime"]
        MCP["ir-mcp-server"]
        ACP["ir-acp"]
    end

    subgraph L1["Layer 1: Independent Domain Engines"]
        MANIFEST["ir-manifest"]
        RESOLVER["ir-resolver"]
        STORE["ir-store"]
        SECRETS["ir-secrets"]
        SANDBOX["ir-sandbox"]
    end

    subgraph L0["Layer 0: Foundation Contracts"]
        CORE["ir-core"]
    end

    IR --> TARGETS & RUNTIME & ACP & MANIFEST & RESOLVER & STORE & SECRETS
    IRX --> MCP & RUNTIME & SANDBOX & STORE & SECRETS
    TARGETS --> MANIFEST & STORE & CORE
    RUNTIME --> SANDBOX & SECRETS & CORE
    MCP --> SANDBOX & RUNTIME & STORE & CORE
    ACP --> RUNTIME & MANIFEST & CORE
    MANIFEST & RESOLVER & STORE & SECRETS & SANDBOX --> CORE
```

## 3. The Six Extensibility Trait Seams (`crates/ir-core/src/traits.rs`)

| Seam | Trait | Purpose |
| :---: | :--- | :--- |
| 1 | `ArtifactSource` | Pluggable artifact fetchers (`registry:`, `git:`, `npm:`, `local:`) into the global CAS. |
| 2 | `TargetAdapter` | Declarative config projection and drift reconciliation per IDE / coding agent CLI. |
| 3 | `AgentRuntime` | Isolated `.infrared/` env construction (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `agy`) and headless command builders. |
| 4 | `SandboxBackend` | OS-native confinement (`bwrap`+`seccomp`, `/usr/bin/sandbox-exec`, Windows Job Objects, opt-in OCI) + `process-wrap` reaping. |
| 5 | `SecretProvider` | Zero-disk-leak credential retrieval (OS keyring, CI env, external vaults). |
| 6 | `ProtocolBridge` | Protocol servers/proxies (MCP `2026-07-28`, ACP v1/v2, future A2A v1 / AG-UI). |

## 4. Target Projection Matrix (`ir-targets`)

| Target | MCP Config Path & Key | Skills / Plugins Path | Platform Caveat Handled Automatically |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `.mcp.json` (`mcpServers`) | `.claude/skills/<name>/SKILL.md` | Isolates `~/.claude.json` via `CLAUDE_CONFIG_DIR`, passes `--strict-mcp-config`. |
| **OpenAI Codex** | `.codex/config.toml` (`[mcp_servers.<name>]`) | `AGENTS.md` pointers | Relocates via `CODEX_HOME`; wraps stdio MCP servers in sandbox. |
| **Google Antigravity** | `.agents/mcp_config.json` | `.agents/plugins/<name>/`, `.agents/hooks.json` | Never mixes `--sandbox` with `--dangerously-skip-permissions`. |
| **VS Code / Copilot** | `.vscode/mcp.json` (**`servers`** key) | `.github/skills/<name>/SKILL.md` | **Must use `CowOrHardlink` (never symlinks)**; rewrites secret servers to `ir exec-mcp`. |
| **Cursor** | `.cursor/mcp.json` (`mcpServers`) | `.cursor/skills/<name>/SKILL.md` | Deduplicates via CAS links; warns on unsupported Claude-only hooks. |
| **Zed & JetBrains** | Dynamic per ACP `session/new` | `settings.json` / `~/.jetbrains/acp.json` | **Writes absolute binary paths** for JetBrains (no login shell). |

---

## 5. Reference Use Cases & Architectural Requirements

These canonical scenarios serve as acceptance criteria for future phases and architectural reviews.

### Use Case A: Encapsulated Multi-Component Plugin Scopes (`IR-306`)

- **Problem**: A plugin bundles a primary orchestrator agent together with private MCP servers, internal skills, and specialized subagents that are designed to be invoked *only* by that primary agent. When projected flatly into ambient workspace directories (`.agents/`, `.mcp.json`, `.claude/`), any unrelated agent can invoke the private MCPs or subagents without the orchestrator's context or invariants. Conversely, nesting subagents inside a plugin subfolder prevents runtimes that only scan top-level subagent directories from discovering them.
- **Architectural Requirements**:
  1. **Visibility Declaration (`ir-manifest`)**: `[plugins.<name>]` must support `visibility = "encapsulated"` (default `"public"`) and an explicit `entrypoint` identifier; `CanonicalPlugin` must parse `subagents` alongside `hooks`, `skill_paths`, and `mcp_servers`.
  2. **Facade-Only Ambient Projection (`ir-targets`)**: When `visibility = "encapsulated"`, `ir sync` must not project the plugin's internal MCP servers, skills, or subagents into ambient workspace target configs. It may only expose a thin entrypoint facade (such as `irx_run_plugin`).
  3. **Plugin-Private Config Root (`ir-runtime`, `ir-mcp-server`, `irx`)**: Invoking the plugin via `irx_run_plugin` or `irx --plugin <name>` must materialize an isolated, ephemeral config root (`AGY_CONFIG_DIR` / `CLAUDE_CONFIG_DIR` / `CODEX_HOME`) where the plugin's private MCPs, skills, and top-level subagents are placed at standard discovery paths exclusively for that plugin's primary agent.

### Use Case B: Non-Destructive Upstream Config Masking in Forked Repositories (`IR-307`)

- **Problem**: A forked repository contains upstream `.agents/skills/` (or other target configs) that conflict with the developer's workflow. Deleting or editing those tracked files creates merge conflicts with upstream; running the agent from a parent directory or using `sparse-checkout` breaks workspace portability when the fork is pushed to and cloned from GitHub.
- **Architectural Requirements**:
  1. **Declarative Masking (`ir-manifest`)**: `[env]` must support `mask_upstream_configs = [...]` (e.g. `[".agents/skills"]`) in `infra-red.toml` so the user's own skills (sourced from non-conflicting paths or pinned `git:` specs) are tracked portably in Git without modifying upstream files.
  2. **Overlay Projection (`ir-targets`)**: `ir sync` must route projections for any masked target path to `.infrared/overlay/<target_path>` (gitignored) rather than writing into the git-tracked upstream path.
  3. **Runtime Path Masking (`ir-sandbox`, `ir-runtime`)**:
     - On Linux (`bwrap`), bind-over-mount `.infrared/overlay/<target_path>` (or an empty `tmpfs` if no replacement skills are configured) onto `<workspace>/<target_path>` so upstream files are invisible to the agent while `git status` remains clean.
     - On macOS (`sandbox-exec`), deny reads to `<workspace>/<target_path>` in SBPL and serve replacement skills from the isolated config root.
     - On Windows or non-sandboxed runs, construct a shadow workspace under `.infrared/workspace/` excluding masked upstream paths and exposing the overlay.

