# Installation

`infra-red` ships two standalone Rust binaries with zero runtime dependencies:

- **`ir`**: Primary CLI for manifests, lockfiles, target projection, secrets, virtual environments, and ACP serving.
- **`irx`**: Ephemeral, OS-sandboxed one-shot runner and stateless MCP `2026-07-28` server.

## Standalone Installer (Recommended)

=== "macOS and Linux"

    ```bash
    curl -LsSf https://l3enjamin.github.io/infra-red/install.sh | sh
    ```

    To install a specific release version or custom directory:

    ```bash
    curl -LsSf https://l3enjamin.github.io/infra-red/install.sh | IR_VERSION=v0.1.0 IR_INSTALL_DIR="$HOME/.local/bin" sh
    ```

=== "Windows (PowerShell)"

    ```powershell
    irm https://l3enjamin.github.io/infra-red/install.ps1 | iex
    ```

    To pin a version or custom directory:

    ```powershell
    $env:IR_VERSION = "v0.1.0"
    $env:IR_INSTALL_DIR = "$env:LOCALAPPDATA\infra-red\bin"
    irm https://l3enjamin.github.io/infra-red/install.ps1 | iex
    ```

=== "Cargo (from source)"

    Requires Rust **1.92.0+** (Edition 2024):

    ```bash
    cargo install --git https://github.com/l3enjamin/infra-red --locked infra-red irx
    ```

Both installers download the matching release archive alongside its `.sha256` checksum and verify SHA-256 integrity before extracting `ir` and `irx`.

## Supported Platforms

| Platform | Target Triple | Archive | Build Mode |
| :--- | :--- | :--- | :--- |
| Linux (x86_64) | `x86_64-unknown-linux-musl` | `.tar.gz` | Static musl via `zigbuild` |
| Linux (ARM64) | `aarch64-unknown-linux-musl` | `.tar.gz` | Static musl via `zigbuild` |
| macOS (Intel) | `x86_64-apple-darwin` | `.tar.gz` | Native |
| macOS (Apple Silicon) | `aarch64-apple-darwin` | `.tar.gz` | Native |
| Windows (x86_64) | `x86_64-pc-windows-msvc` | `.zip` | Native |

## Manual Download & Verification

Download the archive and `.sha256` file for your platform from the [GitHub Releases](https://github.com/l3enjamin/infra-red/releases) page, then verify the checksum before extracting:

=== "Linux"

    ```bash
    sha256sum -c infra-red-x86_64-unknown-linux-musl.tar.gz.sha256
    tar -xzf infra-red-x86_64-unknown-linux-musl.tar.gz
    install -m 755 infra-red-x86_64-unknown-linux-musl/ir "$HOME/.local/bin/"
    install -m 755 infra-red-x86_64-unknown-linux-musl/irx "$HOME/.local/bin/"
    ```

=== "macOS"

    ```bash
    shasum -a 256 -c infra-red-aarch64-apple-darwin.tar.gz.sha256
    tar -xzf infra-red-aarch64-apple-darwin.tar.gz
    install -m 755 infra-red-aarch64-apple-darwin/ir "$HOME/.local/bin/"
    install -m 755 infra-red-aarch64-apple-darwin/irx "$HOME/.local/bin/"
    ```

=== "Windows"

    ```powershell
    $archive = "infra-red-x86_64-pc-windows-msvc.zip"
    $expected = (Get-Content "$archive.sha256").Split()[0].ToLower()
    $actual = (Get-FileHash $archive -Algorithm SHA256).Hash.ToLower()
    if ($actual -ne $expected) { throw "Checksum mismatch!" }
    Expand-Archive $archive -DestinationPath "$env:LOCALAPPDATA\infra-red\bin" -Force
    ```

## Optional Linux Sandbox Prerequisite

On Linux, `irx`'s default OS sandbox backend uses `bubblewrap` (`bwrap`) with `seccomp`:

```bash
# Debian / Ubuntu
sudo apt-get install -y bubblewrap

# Arch / CachyOS
sudo pacman -S bubblewrap
```

## Verify Installation

```bash
ir --version
irx --version
ir --help
```

## Upgrading & Uninstalling

- **Upgrade**: Re-run the standalone installer command — it atomically replaces `ir` and `irx` in place.
- **Uninstall**: Remove `ir` and `irx` from your install directory (default `~/.local/bin` on Unix or `%LOCALAPPDATA%\infra-red\bin` on Windows).
