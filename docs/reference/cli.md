# CLI Reference (`ir` & `irx`)

## `ir`

Global options:

- `--project-dir <PATH>`: Override the project directory (defaults to current working directory).
- `-h`, `--help` (or `ir help [SUBCOMMAND]`): Print concise or detailed help for `ir` or any subcommand.
- `-V`, `--version`: Print the `ir` version.

### `ir init`

Initialize a new `infra-red.toml` manifest in the current repository.

- `--name <NAME>`: Optional project name (defaults to directory name).

### `ir migrate`

Import existing `.mcp.json`, `.codex/config.toml`, `.agents/`, `.vscode/`, and `.cursor/` configs into `infra-red.toml`, scrubbing plaintext secrets.

- `--force`: Overwrite an existing `infra-red.toml` if present.

### `ir doctor`

Audit MCP context-window token bloat, target drift, plaintext secrets, and transport deprecations.

- `--strict`: Exit non-zero if plaintext secrets or target file drift are detected (recommended for CI gating).

### `ir sync`

Project `infra-red.toml` and `infra-red.lock` into all enabled IDE and agent targets.

- `--frozen`: Verify `infra-red.lock` manifest digest and CAS SHA-256 integrity without regenerating the lockfile.
- `--dry-run`: Show what would be written without modifying target files.
- `--force`: Overwrite manually edited or drifted target files.
- `--profile <NAME>`: Apply a named manifest profile overlay.

### `ir add <SPEC>`

Add an MCP server, skill, or plugin from `path:`, `git:`, `registry:`, or explicit flags into `infra-red.toml` and `infra-red.lock`.

- `--kind <skill|plugin|mcp>`: Explicit artifact kind.
- `--name <NAME>`: Override the manifest entry name.
- `--transport <stdio|streamable-http>`: MCP transport.
- `--command <CMD>`: MCP stdio command (e.g. `npx`).
- `--arg <ARG>`: MCP stdio command arguments (repeatable).
- `--url <URL>`: MCP HTTP endpoint URL.
- `--offline`: Reject network fetches (`git:` / `registry:`) and operate offline only.
- `--registry-url <URL>`: Override the MCP Registry base URL.

### `ir remove <NAME>`

Remove an MCP server, skill, or plugin (`<name>` or `<kind>:<name>`) from `infra-red.toml` and update `infra-red.lock`.

### `ir trust [PACKAGE]`

Inspect and approve quarantined MCP commands/secret bindings (`mcp:<name>`) and plugin lifecycle hooks (`plugin:<name>`). Omit `PACKAGE` to list current trust status.

### `ir secret`

Manage project-scoped OS-keyring secrets without writing plaintext credentials to disk.

- `ir secret set <KEY>`: Store a secret value for a logical key (reads from stdin).
- `ir secret list`: List stored logical secret keys for this project (never prints values).
- `ir secret delete <KEY>`: Delete a stored logical secret key from this project's OS vault.

### `ir exec-mcp <SERVER>`

Internal trampoline invoked by IDEs to inject stored secrets into trusted stdio MCP servers. When `network_allowlist` is configured, routes cooperative proxy env vars (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`) through the `ir-secrets` Tier-2 loopback proxy.

### `ir venv`

Create or inspect the isolated `.infrared/` project environment.

### `ir run [AGENT] [-- <ARGS>...]`

Run a coding agent inside the isolated `.infrared/` environment (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `AGY_CONFIG_DIR`).

- `--profile <NAME>`: Apply a named manifest profile overlay.

### `ir acp-serve`

Start the ACP v1 Conductor proxy for Zed and JetBrains IDEs.

- `--project <DIR>`: Project root containing `infra-red.toml`.
- `--agent <claude|codex|agy>`: Target agent.
- `--profile <NAME>`: Active profile scoping injected MCP servers.
- `--command <PATH>`: Override the downstream ACP agent executable explicitly.
- `-- <ARGS>...`: Arguments passed to `--command`.

---

## `irx`

Ephemeral, OS-sandboxed one-shot runner and stateless MCP `2026-07-28` server.

Global options:

- `-h`, `--help` (or `irx help [SUBCOMMAND]`): Print concise or detailed help for `irx` or any subcommand.
- `-V`, `--version`: Print the `irx` version.

### One-Shot Execution

```bash
irx [OPTIONS] -- <PROMPT>
```

- `--project-dir <PATH>`: Project root containing `infra-red.toml` / `infra-red.lock` (defaults to `.`).
- `--sandbox <auto|bwrap|seatbelt|windows-job|oci>`: Sandbox backend (default: `auto`).
- `--agent <claude|codex|agy>`: Target coding agent runtime.
- `--with <mcp:name|skill:name>`: Explicit minimal artifacts to attach (repeatable).
- `--ro[=<PATH>]`: Mount workspace read-only (default).
- `--rw`: Mount workspace read-write while keeping `.git` and `.infrared` read-only.
- `--timeout <SECS>`: Optional wall-clock execution timeout in seconds.

### `irx serve-mcp`

Expose `irx_list_catalog` and `irx_run_isolated` as a stateless MCP `2026-07-28` server with SEP-2663 MCP Tasks support.

- `--transport <stdio|streamable-http>`: Transport to expose (default: `stdio`).
- `--bind <ADDR>`: Loopback socket address for `streamable-http` (default: `127.0.0.1:3847`).
