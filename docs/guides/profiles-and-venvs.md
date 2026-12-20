# Profiles & Virtual Environments

Global MCP servers consume tens of thousands of tokens before your first prompt. `infra-red` solves this with **named profiles** and **isolated `.infrared/` virtual environments**.

## Profiles (`--profile`)

Define lightweight task overlays in `infra-red.toml`:

```toml
[profiles.pr-review]
mcp = ["github"]
skills = ["code-review"]
sandbox = "bwrap"

[profiles.docs]
mcp = []
skills = ["markdown-lint"]
```

Apply a profile when syncing or running an agent:

```bash
ir sync --profile pr-review
ir run claude --profile pr-review -- "Review the open PR"
ir acp-serve --agent claude --profile pr-review
```

## Isolated Project Environments (`.infrared/`)

`ir venv` creates a project-scoped environment under `.infrared/` (gitignored by default), preventing cross-project MCP or transcript contamination:

```bash
ir venv
```

When launching via `ir run`, `infra-red` isolates agent config roots automatically:

| Agent | Environment Variable Isolated |
| :--- | :--- |
| Claude Code (`claude`) | `CLAUDE_CONFIG_DIR` |
| OpenAI Codex (`codex`) | `CODEX_HOME` |
| Google Antigravity (`agy`) | `AGY_CONFIG_DIR` |

## Running Agents Inside the Environment

```bash
# Run default or named agent
ir run claude
ir run codex --profile pr-review -- "Fix the failing clippy lint"
ir run agy -- "Summarize docs/ARCHITECTURE.md"
```
