# Target Projection Matrix

`ir sync` projects `infra-red.toml` and `infra-red.lock` into each enabled IDE and coding agent target while enforcing SHA-256 drift protection and platform-safe materialization.

| Target | MCP Config Path & Key | Skills / Plugins Path | Platform Caveat Handled Automatically |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `.mcp.json` (`mcpServers`) | `.claude/skills/<name>/SKILL.md` | Isolates `~/.claude.json` via `CLAUDE_CONFIG_DIR`, passes `--strict-mcp-config`. |
| **OpenAI Codex** | `.codex/config.toml` (`[mcp_servers.<name>]`) | `AGENTS.md` pointers | Relocates via `CODEX_HOME`; wraps stdio MCP servers in sandbox. |
| **Google Antigravity** | `.agents/mcp_config.json` | `.agents/plugins/<name>/`, `.agents/hooks.json` | Never mixes `--sandbox` with `--dangerously-skip-permissions`. |
| **VS Code / Copilot** | `.vscode/mcp.json` (**`servers`** key) | `.github/skills/<name>/SKILL.md` | **Uses CoW reflinks / hardlinks (never symlinks)**; rewrites secret servers to `ir exec-mcp`. |
| **Cursor** | `.cursor/mcp.json` (`mcpServers`) | `.cursor/skills/<name>/SKILL.md` | Deduplicates via CAS links; warns on unsupported Claude-only hooks. |
| **Zed** | Dynamic per ACP `session/new` | `.zed/settings.json` | Portable JSON merging for ACP integration. |
| **JetBrains IDEs** | Dynamic per ACP `session/new` | `.jetbrains/acp.json` | Writes absolute binary paths (no login shell). Live IDE discovery verification pending. |

## Drift Detection

Projected file digests are recorded in `.infrared/state/target-hashes.json`. If a developer edits a projected target file directly:

- `ir sync` refuses to overwrite it and reports drift.
- `ir sync --force` explicitly overwrites the drifted file.
- `ir doctor --strict` exits non-zero so CI catches drift automatically.
