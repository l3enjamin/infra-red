# IDE & Agent Integration (ACP)

`infra-red` projects declarative configs into file-based targets and provides an ACP v1 Conductor proxy (`ir acp-serve`) for Zed and JetBrains IDEs.

## File-Based Targets

Enable targets under `[targets]` in `infra-red.toml`, then run `ir sync`:

```toml
[targets]
enabled = ["claude", "codex", "agy", "vscode", "cursor", "zed", "jetbrains"]
```

- **VS Code / Copilot**: `ir sync` automatically uses CoW reflinks or hardlinks instead of symlinks for `.github/skills/` and uses the `servers` key in `.vscode/mcp.json`.
- **Claude Code / Cursor**: Standard `mcpServers` JSON configs projected with secret-scrubbed `ir exec-mcp` trampolines when secrets are bound.
- **OpenAI Codex**: Generates `.codex/config.toml` (`[mcp_servers.<name>]`).
- **Google Antigravity (`agy`)**: Generates `.agents/mcp_config.json` and projects trusted plugins/hooks.

## ACP Conductor Proxy (`ir acp-serve`)

For Zed and JetBrains IDEs, `ir acp-serve` acts as an ACP v1 Conductor proxy that drives downstream ACP agents (`claude-agent-acp`, `codex-acp`, `agy acp`) with `ir trust`-gated, profile-scoped MCP injection.

```bash
ir acp-serve --agent claude --profile pr-review
```

You can also override the downstream agent executable explicitly:

```bash
ir acp-serve --project . --agent codex --command /path/to/codex-acp -- --flag
```

### Target Config Locations

- **Zed**: Portable JSON merging into `.zed/settings.json`.
- **JetBrains**: Generates `.jetbrains/acp.json` with machine-specific absolute paths to `ir` (because JetBrains IDEs do not always inherit login shell `PATH`).

!!! note "Live IDE verification status"
    Zed and JetBrains ACP proxy paths are covered by automated mock stdio integration tests; live IDE discovery (e.g. `~/.jetbrains/acp.json` vs `.jetbrains/acp.json`) is pending verification against a live JetBrains IDE instance.
