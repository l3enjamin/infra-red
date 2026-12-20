# Changelog

All notable changes to `infra-red` (`ir` and `irx`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Phase 1A (Quick-Win MVP)**: `ir init`, `ir migrate` (with plaintext secret scrubbing), `ir sync` (drift protection, VS Code CoW/hardlink safety), and `ir doctor [--strict]`.
- **Phase 1B (CAS, Fetchers & SAT Solver)**: `ir add` (`path:`, `git:`, `registry:`, explicit flags), `ir remove`, `ir trust` quarantine approvals, versioned `v1` CAS, pure-Rust `gix` fetcher, `pubgrub` resolver, and `ir sync --frozen` SHA-256 integrity checks.
- **Phase 2 (Secrets & Virtual Environments)**: `ir secret {set,list,delete}` (OS keyring + `zeroize`), `ir exec-mcp` stdio trampoline, `ir venv`, and `ir run [agent] [--profile <name>]` isolating `.infrared/` config roots.
- **Phase 3 (Sandboxing & Ephemeral `irx`)**: OS-native sandboxes (`bwrap`+`seccomp`, macOS `/usr/bin/sandbox-exec`, Windows Job Objects, opt-in OCI) with `process-wrap` reaping, `irx` one-shot runner, and `irx serve-mcp` stateless MCP `2026-07-28` server with SEP-2663 MCP Tasks.
- **Phase 4 (ACP Conductor & Egress Proxy)**: `ir acp-serve` ACP v1 Conductor proxy for Zed and JetBrains IDEs, and Tier-2 loopback proxy integration in `ir exec-mcp` for `network_allowlist` servers.
- **Docs, CI/CD & Release Tooling**: Material for MkDocs GitHub Pages site, `.github/workflows/docs.yml`, hardened `.github/workflows/release.yml` (version verification, smoke tests, `SHA256SUMS.txt`, SLSA attestations), standalone installers (`scripts/install.sh`, `scripts/install.ps1`), `scripts/release.sh`, and `llms.txt` generation.
