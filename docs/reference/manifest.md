# Manifest & Lockfile Schema

## `infra-red.toml`

`infra-red.toml` is the declarative, git-tracked source of truth for a repository's AI coding tooling.

### Naming Rules

All manifest identifiers (`[mcp.<name>]`, `[skills.<name>]`, `[plugins.<name>]`) must match `^[a-z0-9]+(-[a-z0-9]+)*$` (1–64 ASCII characters).

### Example

```toml
[project]
name = "my-service"
schema_version = 1

[env]
isolation = "project"
default_runtime = "claude"
sandbox_profile = "auto"

[targets]
enabled = ["claude", "codex", "agy", "vscode", "cursor"]
secret_delivery = "trampoline"

[mcp.github]
source = "registry:io.github.user/server@1.0.0"
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]
network_allowlist = ["api.github.com"]

[mcp.github.secrets]
GITHUB_TOKEN = "github/pat"

[skills.code-review]
source = "path:skills/code-review"

[plugins.security-kit]
source = "git:https://github.com/example/security-kit.git"
rev = "0123456789abcdef0123456789abcdef01234567"
trust_hooks = false

[profiles.pr-review]
mcp = ["github"]
skills = ["code-review"]
sandbox = "bwrap"
```

### Top-Level Sections

| Section | Fields | Purpose |
| :--- | :--- | :--- |
| `[project]` | `name`, `schema_version` | Project metadata (current schema version: `1`) |
| `[env]` | `isolation`, `default_runtime`, `sandbox_profile` | Default environment and runtime settings |
| `[runtimes.<id>]` | `mode`, `version`, `sandbox_override` | Per-agent CLI runtime overrides |
| `[mcp.<name>]` | `source`, `version`, `transport`, `command`, `args`, `url`, `headers`, `env`, `mcp_spec`, `secrets`, `network_allowlist`, `sandbox` | MCP server declarations |
| `[skills.<name>]` | `source`, `subdir`, `rev` | `SKILL.md` agent skill declarations |
| `[plugins.<name>]` | `source`, `rev`, `trust_hooks` | Multi-component plugin declarations |
| `[profiles.<name>]` | `mcp`, `skills`, `sandbox` | Task-scoped profile overlays |
| `[targets]` | `enabled`, `secret_delivery` | Enabled IDE/agent projection targets |

## Local Overrides (`infra-red.local.toml`)

Developer-specific overrides belong in `infra-red.local.toml`, which is gitignored by default.

## `infra-red.lock` & Global CAS (`v1`)

`infra-red.lock` pins exact resolved revisions, manifest digests, and SHA-256 content hashes for every fetched artifact stored in the versioned global content-addressed store (`v1`).

- Run `ir sync --frozen` in CI to verify the lockfile matches `infra-red.toml` and that CAS artifacts match their recorded SHA-256 digests without mutating files.
