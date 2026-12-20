# Sandboxing & Ephemeral Runs (`irx`)

`irx` executes stateless, one-shot coding agent tasks inside OS-native sandboxes with atomic process-tree reaping (`process-wrap`).

## One-Shot Execution

```bash
# Read-only workspace (default)
irx --agent codex --with mcp:github --with skill:code-review --ro -- "Audit Cargo.toml dependencies"

# Read-write workspace (keeps .git and .infrared read-only)
irx --agent claude --with skill:fix-lint --rw --timeout 120 -- "Fix clippy warnings"
```

## Sandbox Backends

Select a backend explicitly with `--sandbox <backend>` (default: `auto`):

| Backend | Platform | Mechanism |
| :--- | :--- | :--- |
| `auto` | All | Chooses the strongest native sandbox available on the host |
| `bwrap` | Linux | `bubblewrap` mount/PID/network namespaces + `seccomp` filter |
| `seatbelt` | macOS | `/usr/bin/sandbox-exec` SBPL profile |
| `windows-job` | Windows | Windows Job Objects with process-tree kill-on-close |
| `oci` | Linux/OCI | Opt-in container isolation backend |

!!! note "Linux prerequisite"
    Install `bubblewrap` on Linux (`sudo apt-get install -y bubblewrap` or `sudo pacman -S bubblewrap`) for the `bwrap` backend.

## Timeout & Process-Tree Reaping

When `--timeout <secs>` is specified, the reaper escalates cleanly (`SIGTERM` → grace period → `SIGKILL`) across the entire process tree so no orphaned grandchild processes remain.

## Stateless MCP `2026-07-28` Server (`irx serve-mcp`)

Expose `irx_list_catalog` and `irx_run_isolated` to parent agents with SEP-2663 MCP Tasks support:

```bash
# Stdio transport (default)
irx serve-mcp --transport stdio

# Loopback Streamable HTTP transport
irx serve-mcp --transport streamable-http --bind 127.0.0.1:3847
```
