#!/usr/bin/env python3
"""Generate llms.txt inside the built MkDocs site directory for AI coding agents."""

from __future__ import annotations

import argparse
from pathlib import Path

BASE_URL = "https://l3enjamin.github.io/infra-red"

PAGES = [
    ("Home", f"{BASE_URL}/", "Overview, one-line installation, and core value propositions."),
    ("Installation", f"{BASE_URL}/getting-started/installation/", "Standalone installers, platform matrix, manual SHA-256 verification, and Cargo source build."),
    ("Quickstart", f"{BASE_URL}/getting-started/quickstart/", "5-minute guide covering ir migrate/init, add, trust, sync, doctor, secret, run, and irx."),
    ("Migrating Existing Configs", f"{BASE_URL}/guides/migrating/", "Import .mcp.json, .codex/config.toml, .agents/, .vscode/, and .cursor/ with drift protection."),
    ("Secrets & Trust Boundaries", f"{BASE_URL}/guides/secrets-and-trust/", "OS keyring vault, ir exec-mcp trampoline, Tier-2 proxy caveats, and ir trust quarantine."),
    ("Profiles & Virtual Environments", f"{BASE_URL}/guides/profiles-and-venvs/", "Profile overlays and isolated .infrared/ project environments."),
    ("Sandboxing & Ephemeral Runs (irx)", f"{BASE_URL}/guides/sandboxing-and-irx/", "OS-native sandboxes, process-tree reaping, and stateless MCP 2026-07-28 server."),
    ("IDE & Agent Integration (ACP)", f"{BASE_URL}/guides/ide-integration/", "Target projections and ACP v1 Conductor proxy for Zed and JetBrains."),
    ("CLI Reference (ir & irx)", f"{BASE_URL}/reference/cli/", "Complete subcommands and flags for ir and irx."),
    ("Manifest & Lockfile Schema", f"{BASE_URL}/reference/manifest/", "infra-red.toml, infra-red.local.toml, and infra-red.lock schema."),
    ("Target Projection Matrix", f"{BASE_URL}/reference/targets/", "IDE config locations, key names, materialization modes, and drift tracking."),
    ("Architecture", f"{BASE_URL}/ARCHITECTURE/", "4-layer acyclic workspace invariants and trait seams."),
    ("Releasing", f"{BASE_URL}/development/releasing/", "Repeatable GitHub release procedure, scripts/release.sh, and rollback guide."),
    ("Roadmap", f"{BASE_URL}/ROADMAP/", "Phased delivery milestones and verification gates."),
]


def build_llms_txt() -> str:
    lines = [
        "# infra-red (ir & irx)",
        "",
        "> Cross-platform Rust package manager, environment isolator, and protocol-bridging orchestrator for AI coding tooling.",
        "",
        "## Install",
        "",
        "- macOS / Linux: `curl -LsSf https://l3enjamin.github.io/infra-red/install.sh | sh`",
        "- Windows (PowerShell): `irm https://l3enjamin.github.io/infra-red/install.ps1 | iex`",
        "- Cargo: `cargo install --git https://github.com/l3enjamin/infra-red --locked infra-red irx`",
        "",
        "## Documentation",
        "",
    ]
    for title, url, desc in PAGES:
        lines.append(f"- [{title}]({url}): {desc}")
    lines.extend(
        [
            "",
            "## Repository",
            "",
            "- GitHub: https://github.com/l3enjamin/infra-red",
            "- Releases: https://github.com/l3enjamin/infra-red/releases",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate llms.txt for the docs site.")
    parser.add_argument("--site-dir", default="site", help="Built MkDocs output directory")
    args = parser.parse_args()

    site_dir = Path(args.site_dir)
    site_dir.mkdir(parents=True, exist_ok=True)
    output = site_dir / "llms.txt"
    output.write_text(build_llms_txt(), encoding="utf-8")
    print(f"Generated {output}")


if __name__ == "__main__":
    main()
