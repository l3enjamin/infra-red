# Quickstart

Get `infra-red` managing your AI coding tooling in under five minutes.

## 1. Initialize or Migrate a Repository

If your repository already has `.mcp.json`, `.codex/config.toml`, `.agents/mcp_config.json`, `.vscode/mcp.json`, or `.cursor/mcp.json`, import them directly:

```bash
ir migrate
```

For a brand-new repository:

```bash
ir init
```

Both commands generate a declarative `infra-red.toml` manifest at the repository root.

## 2. Add an Artifact

Add a skill, plugin, or MCP server from a local path, pinned Git revision, Official MCP Registry, or explicit flags:

```bash
# Local skill directory
ir add path:skills/code-review

# Pinned Git skill (40-char commit SHA required for reproducibility)
ir add git:https://github.com/example/skills.git#rev=<40hex>&subdir=skills/rust-check

# Official MCP Registry server
ir add registry:io.github.user/server@1.0.0

# Explicit stdio MCP server
ir add github --kind mcp --transport stdio --command npx --arg -y --arg @modelcontextprotocol/server-github
```

## 3. Review & Approve Quarantined Packages

Untrusted stdio MCP commands, secret bindings, and plugin lifecycle hooks stay quarantined until you explicitly approve them:

```bash
# Inspect trust status
ir trust

# Approve a specific MCP server or plugin
ir trust mcp:github
ir trust plugin:security-kit
```

## 4. Reconcile Target Configs

Preview changes first, then project into all enabled IDE and agent targets:

```bash
ir sync --dry-run
ir sync
```

In CI, enforce lockfile and CAS integrity without mutating files:

```bash
ir sync --frozen
```

## 5. Audit Health & Token Tax

```bash
ir doctor
ir doctor --strict   # Non-zero exit if drift or plaintext secrets are found
```

## 6. Store Secrets Without Touching Disk

```bash
printf '%s' "$GITHUB_TOKEN" | ir secret set github/pat
ir secret list
```

See [Secrets & Trust Boundaries](../guides/secrets-and-trust.md) for how `ir exec-mcp` injects secrets in memory.

## 7. Run Isolated or Sandboxed

```bash
# Persistent project-scoped environment (.infrared/)
ir venv
ir run claude --profile pr-review -- "Review the current PR"

# Ephemeral OS-sandboxed one-shot task
irx --agent codex --with mcp:github --ro -- "List open bugs"
```
