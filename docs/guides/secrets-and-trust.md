# Secrets & Trust Boundaries

`infra-red` is built around two strict security invariants:

1. **Zero plaintext secrets on disk**: `infra-red.toml` only stores logical secret references (e.g. `GITHUB_TOKEN = "github/payments-pat"`).
2. **Quarantine by default**: Untrusted stdio MCP commands, secret bindings, and plugin lifecycle hooks cannot execute or project until approved via `ir trust`.

## Managing Secrets with `ir secret`

Secrets are stored in your OS keyring via `keyring-core` and wiped from memory using `zeroize::Zeroizing<String>`.

```bash
# Store a secret (reads value from stdin so it never hits shell history)
printf '%s' "$MY_TOKEN" | ir secret set github/pat

# List logical secret keys for this project (never prints values)
ir secret list

# Delete a stored secret
ir secret delete github/pat
```

## Runtime Injection via `ir exec-mcp`

When a stdio MCP server declares secret bindings in `infra-red.toml`, `ir sync` rewrites IDE target configs to invoke the `ir exec-mcp <server>` trampoline instead of exposing environment variables on disk.

```toml
[mcp.github]
source = "registry:io.github.user/server@1.0.0"
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]

[mcp.github.secrets]
GITHUB_TOKEN = "github/pat"
```

## Tier-2 Loopback Proxy (`network_allowlist`)

When an MCP server configures `network_allowlist`, `ir exec-mcp` starts the `ir-secrets` Tier-2 loopback proxy and sets `HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY` for the child process.

!!! warning "Security boundary caveats"
    - Proxy environment variables are cooperative; OS-level network confinement requires `irx --sandbox`.
    - Placeholder secret swapping applies to plaintext `http://` traffic rather than opaque TLS-encrypted `CONNECT`/SOCKS5 tunnels (real secrets remain withheld from the child process).

## Trust Quarantine (`ir trust`)

```bash
# List trusted and quarantined packages
ir trust

# Approve an MCP server's command and secret bindings
ir trust mcp:github

# Approve a plugin's lifecycle hooks
ir trust plugin:security-kit
```
