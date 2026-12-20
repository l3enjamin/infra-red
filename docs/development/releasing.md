# Releasing `infra-red`

This runbook documents the repeatable GitHub Release procedure for `infra-red` (`ir` and `irx`).

## Versioning Policy

`infra-red` follows [Semantic Versioning](https://semver.org/):

- `vMAJOR.MINOR.PATCH` for stable releases (e.g. `v0.1.0`, `v0.2.0`).
- `vMAJOR.MINOR.PATCH-<pre>` for prereleases (e.g. `v0.2.0-rc.1`). Tags containing `-` are automatically marked as **prerelease** on GitHub Releases.

## Prerequisites

- Local checkout on `main`, clean working tree, up to date with `origin/main`.
- Rust toolchain matching `Cargo.toml` (`rust-version = "1.92.0"`).
- `git`, `python3`, and optionally `gh` CLI (to monitor workflow runs) and `mkdocs` (for local docs strict check).
- Updated release notes under `## [Unreleased]` in `CHANGELOG.md`.

## Automated Release Procedure

### 1. Dry-run first

Preview the version bump, `CHANGELOG.md` stamp, and preflight checks without creating a commit or tag:

```bash
./scripts/release.sh 0.1.0 --dry-run
```

### 2. Cut the release commit and tag

When you are ready to release:

```bash
./scripts/release.sh 0.1.0 --push
```

What `scripts/release.sh` does:

1. Validates SemVer format and checks that `main` is clean and synced with `origin/main`.
2. Ensures tag `v0.1.0` does not already exist locally or on `origin`.
3. Updates `[workspace.package].version` and all internal `ir-*` dependency versions in `Cargo.toml`, then refreshes `Cargo.lock`.
4. Stamps `CHANGELOG.md`, moving `## [Unreleased]` entries into `## [v0.1.0] - YYYY-MM-DD`.
5. Runs preflight gates:
   - `./scripts/verify-architecture.sh`
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
   - `cargo test --workspace --all-targets --locked`
   - `mkdocs build --strict` (if `mkdocs` is installed)
6. Creates commit `chore(release): v0.1.0` and annotated tag `v0.1.0`.
7. Prompts for confirmation before pushing `main` and `v0.1.0` to `origin`.

### 3. Monitor GitHub Actions

Pushing `v*` triggers `.github/workflows/release.yml`, which:

1. **`verify-release`**: Confirms the git tag matches `Cargo.toml` and `CHANGELOG.md`, and detects prereleases.
2. **`build-release`**: Builds 5 target archives (`linux-musl` x86_64/aarch64 via `zigbuild`, `apple-darwin` x86_64/aarch64, `windows-msvc` x86_64) and runs native `--version` smoke tests.
3. **`publish-release`**: Publishes all archives, per-archive `.sha256` files, consolidated `SHA256SUMS.txt`, `install.sh`, `install.ps1`, changelog-derived release notes, and SLSA build provenance attestations.

Publishing the GitHub Release also triggers `.github/workflows/docs.yml` to refresh GitHub Pages (including `install.sh`, `install.ps1`, and `llms.txt`).

Monitor the run with:

```bash
gh run list --workflow=release.yml --limit 5
gh run watch
```

### 4. Post-Release Verification

```bash
# Verify installer downloads and verifies checksums cleanly
curl -LsSf https://l3enjamin.github.io/infra-red/install.sh | sh
ir --version
irx --version
```

## Rollback / Hotfix Procedure

- **If `release.yml` fails before publishing**: Delete the remote tag (`git push origin :refs/tags/vX.Y.Z`), fix the issue on `main`, and re-run `./scripts/release.sh X.Y.Z --push`.
- **If a released binary has a critical bug**: Never force-move a published tag. Cut a patch release (`vX.Y.(Z+1)`) from `main`.

## Future: Crates.io Publishing

`v0.1.0` publishes **GitHub Releases only**. Before adding `cargo publish` automation later:

1. Reserve/verify crate names on `crates.io` (`ir-core`, `ir-manifest`, ..., `infra-red`, `irx`).
2. Configure trusted publishing or a scoped `CARGO_REGISTRY_TOKEN` GitHub secret.
3. Publish crates in topological layer order (L0 → L1 → L2 → L3).
