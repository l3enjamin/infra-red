# infra-red (`ir` & `irx`)

<div class="ir-hero" markdown>
<p class="ir-hero-tagline">
A cross-platform Rust package manager, environment isolator, and protocol-bridging orchestrator for AI coding tooling — one declarative manifest, zero plaintext secrets, OS-sandboxed sub-agents.
</p>

<div class="ir-hero-actions" markdown>
[Get Started](getting-started/quickstart.md){ .md-button .md-button--primary }
[Install](getting-started/installation.md){ .md-button }
[CLI Reference](reference/cli.md){ .md-button }
</div>
</div>

## Install in one command

=== "macOS and Linux"

    ```bash
    curl -LsSf https://l3enjamin.github.io/infra-red/install.sh | sh
    ```

=== "Windows (PowerShell)"

    ```powershell
    irm https://l3enjamin.github.io/infra-red/install.ps1 | iex
    ```

=== "Cargo (from source)"

    ```bash
    cargo install --git https://github.com/l3enjamin/infra-red --locked infra-red irx
    ```

## Why infra-red?

From a single `infra-red.toml` manifest and deterministic `infra-red.lock` lockfile, `infra-red` manages **MCP servers**, **`SKILL.md` Agent Skills**, **multi-component Plugins**, and **Agent CLI Runtimes** — projecting capability-matched configs into **Claude Code**, **OpenAI Codex**, **Google Antigravity (`agy`)**, **VS Code / Copilot**, **Cursor**, **Zed**, and **JetBrains IDEs**.

<div class="ir-grid" markdown>

<div class="ir-card" markdown>
### Zero Config Drift
Import `.mcp.json`, `.codex/config.toml`, `.agents/`, `.vscode/`, and `.cursor/` with `ir migrate`, then reconcile every target via `ir sync` with SHA-256 drift protection and CoW reflinks/hardlinks.
</div>

<div class="ir-card" markdown>
### Token Bloat Control
Measure upfront MCP context-window tax with `ir doctor` and scope servers per project (`.infrared/`) or task (`--profile pr-review`) so unused tools never burn quota.
</div>

<div class="ir-card" markdown>
### Zero Plaintext Secrets
Store credentials in your OS keyring with `ir secret set` and inject them in memory at runtime via `ir exec-mcp` — never on disk in repo configs.
</div>

<div class="ir-card" markdown>
### OS-Sandboxed Sub-Agents
Run stateless, one-shot isolated agent tasks with `irx` (`bwrap`+`seccomp`, macOS `sandbox-exec`, Windows Job Objects, or OCI) and expose them as an MCP `2026-07-28` server.
</div>

</div>

## 30-second workflow

```bash
# Import existing IDE/agent configs and scrub plaintext secrets
ir migrate

# Audit token bloat, drift, and security findings
ir doctor

# Project infra-red.toml into all enabled IDE targets
ir sync

# Run a coding agent in an isolated .infrared/ environment
ir run claude --profile pr-review -- "Review the current diff"

# Execute a one-shot OS-sandboxed sub-agent task
irx --agent codex --with mcp:github --ro -- "Summarize open PRs"
```

## Explore the documentation

- **[Getting Started](getting-started/installation.md)**: Install `ir` and `irx` and walk through your first repository.
- **[Guides](guides/migrating.md)**: Migrating configs, OS keyring secrets, trust quarantine, profiles, sandboxing, and IDE integration via ACP.
- **[Reference](reference/cli.md)**: Full CLI flags, `infra-red.toml` / `infra-red.lock` schema, and target projection matrix.
- **[Development](ARCHITECTURE.md)**: 4-layer workspace architecture, roadmap, and [release procedure](development/releasing.md).

!!! tip "For AI coding agents"
    A compact index of this documentation site is published at [`/llms.txt`](https://l3enjamin.github.io/infra-red/llms.txt).
