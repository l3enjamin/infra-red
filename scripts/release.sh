#!/usr/bin/env bash
set -euo pipefail

# Repeatable GitHub release script for infra-red (ir & irx).
# Usage: ./scripts/release.sh <version> [--dry-run] [--push] [--skip-tests] [--yes]

usage() {
  cat <<'EOF'
Usage: ./scripts/release.sh <version> [options]

Arguments:
  <version>      SemVer version without leading 'v' (e.g. 0.1.0, 0.2.0-rc.1)

Options:
  --dry-run      Preview version bump, CHANGELOG update, and checks without committing or tagging
  --push         Push main and the release tag to origin after confirmation
  --skip-tests   Skip cargo fmt, clippy, test, and architecture checks
  --yes, -y      Skip interactive confirmation prompt when used with --push
  -h, --help     Show this help message
EOF
}

if [[ $# -lt 1 ]]; then
  usage
  exit 1
fi

VERSION=""
DRY_RUN=0
DO_PUSH=0
SKIP_TESTS=0
AUTO_YES=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --push)
      DO_PUSH=1
      shift
      ;;
    --skip-tests)
      SKIP_TESTS=1
      shift
      ;;
    --yes|-y)
      AUTO_YES=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "error: unknown option: $1" >&2
      usage
      exit 1
      ;;
    *)
      if [[ -n "$VERSION" ]]; then
        echo "error: unexpected extra argument: $1" >&2
        usage
        exit 1
      fi
      VERSION="${1#v}"
      shift
      ;;
  esac
done

if [[ -z "$VERSION" ]]; then
  echo "error: missing version argument" >&2
  usage
  exit 1
fi

if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]; then
  echo "error: invalid SemVer version '$VERSION' (expected e.g. 0.1.0 or 0.2.0-rc.1)" >&2
  exit 1
fi

TAG="v${VERSION}"
DATE_UTC="$(date -u +%Y-%m-%d)"
REPO_ROOT="$(git rev-parse --show-toplevel)"

cd "$REPO_ROOT"

cleanup_dry_run() {
  if [[ "$DRY_RUN" -eq 1 && "${MODIFIED_FILES:-0}" -eq 1 ]]; then
    echo "Dry-run complete; restoring modified files..."
    git checkout -- Cargo.toml Cargo.lock CHANGELOG.md 2>/dev/null || true
  fi
}
trap cleanup_dry_run EXIT

echo "==> Preparing release ${TAG} (${DATE_UTC})"

# 1. Verify git repository state
if [[ "$DRY_RUN" -eq 0 ]]; then
  BRANCH="$(git rev-parse --abbrev-ref HEAD)"
  if [[ "$BRANCH" != "main" ]]; then
    echo "error: releases must be cut from 'main' (current branch: '$BRANCH')" >&2
    exit 1
  fi

  if [[ -n "$(git status --porcelain)" ]]; then
    echo "error: working tree is not clean; commit or stash changes first" >&2
    git status --short >&2
    exit 1
  fi

  if git remote get-url origin >/dev/null 2>&1; then
    echo "==> Fetching origin..."
    git fetch --tags origin main
    LOCAL_SHA="$(git rev-parse HEAD)"
    REMOTE_SHA="$(git rev-parse origin/main)"
    if [[ "$LOCAL_SHA" != "$REMOTE_SHA" ]]; then
      echo "error: local main ($LOCAL_SHA) is not synced with origin/main ($REMOTE_SHA)" >&2
      exit 1
    fi
  fi
fi

# 2. Ensure tag does not already exist
if git rev-parse -q --verify "refs/tags/${TAG}" >/dev/null; then
  echo "error: git tag '${TAG}' already exists locally" >&2
  exit 1
fi

if git remote get-url origin >/dev/null 2>&1; then
  if git ls-remote --tags origin "refs/tags/${TAG}" | grep -q .; then
    echo "error: git tag '${TAG}' already exists on origin" >&2
    exit 1
  fi
fi

# 3. Verify CHANGELOG.md exists and has an Unreleased section
if [[ ! -f CHANGELOG.md ]]; then
  echo "error: CHANGELOG.md not found in repository root" >&2
  exit 1
fi

# 4. Update Cargo.toml workspace version and internal crate versions
echo "==> Updating Cargo.toml to version ${VERSION}"
MODIFIED_FILES=1
python3 - "$VERSION" <<'PY'
import re
import sys
from pathlib import Path

version = sys.argv[1]
cargo_toml = Path("Cargo.toml")
text = cargo_toml.read_text(encoding="utf-8")

# Update [workspace.package] version
pkg_pattern = re.compile(
    r'(\[workspace\.package\].*?^version\s*=\s*")([^"]+)(")',
    re.MULTILINE | re.DOTALL,
)
text, n_pkg = pkg_pattern.subn(rf'\g<1>{version}\g<3>', text, count=1)
if n_pkg != 1:
    sys.exit("error: could not locate [workspace.package].version in Cargo.toml")

# Update internal workspace dependency versions: ir-* = { path = "crates/...", version = "..." }
dep_pattern = re.compile(
    r'^(ir-[a-z0-9-]+\s*=\s*\{\s*path\s*=\s*"crates/[^"]+"\s*,\s*version\s*=\s*")([^"]+)(")',
    re.MULTILINE,
)
text, n_deps = dep_pattern.subn(rf'\g<1>{version}\g<3>', text)
if n_deps == 0:
    sys.exit("error: no internal ir-* workspace dependencies updated in Cargo.toml")

cargo_toml.write_text(text, encoding="utf-8")
print(f"Updated workspace.package.version and {n_deps} internal crate entries to {version}.")
PY

# 5. Stamp CHANGELOG.md
echo "==> Stamping CHANGELOG.md for ${TAG}"
python3 - "$VERSION" "$DATE_UTC" <<'PY'
import re
import sys
from pathlib import Path

version, date_utc = sys.argv[1], sys.argv[2]
tag = f"v{version}"
path = Path("CHANGELOG.md")
text = path.read_text(encoding="utf-8")

if re.search(rf'^##\s+\[{re.escape(tag)}\]', text, re.MULTILINE):
    sys.exit(f"error: CHANGELOG.md already contains a section for [{tag}]")

pattern = re.compile(r'^##\s+\[Unreleased\]\s*$', re.MULTILINE)
match = pattern.search(text)
if not match:
    sys.exit("error: CHANGELOG.md is missing an '## [Unreleased]' header")

replacement = f"## [Unreleased]\n\n## [{tag}] - {date_utc}"
new_text = text[:match.start()] + replacement + text[match.end():]
path.write_text(new_text, encoding="utf-8")
print(f"Stamped CHANGELOG.md with ## [{tag}] - {date_utc}.")
PY

# 6. Refresh Cargo.lock
if command -v cargo >/dev/null 2>&1; then
  echo "==> Refreshing Cargo.lock"
  cargo update --workspace --offline >/dev/null 2>&1 || cargo update --workspace
else
  echo "warning: cargo not found; skipping Cargo.lock refresh" >&2
fi

# 7. Run preflight verification gates
if [[ "$SKIP_TESTS" -eq 0 ]]; then
  echo "==> Running preflight verification gates"
  ./scripts/verify-architecture.sh
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
  cargo test --workspace --all-targets --locked
  if command -v mkdocs >/dev/null 2>&1; then
    echo "==> Checking documentation build (mkdocs build --strict)"
    mkdocs build --strict
  fi
else
  echo "==> Skipping tests (--skip-tests)"
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo ""
  echo "==> Dry-run diff preview:"
  git diff --stat
  git diff Cargo.toml CHANGELOG.md
  echo ""
  echo "Dry-run succeeded for ${TAG}. Re-run without --dry-run to commit and tag."
  exit 0
fi

# 8. Commit and create annotated tag
echo "==> Creating release commit and annotated tag ${TAG}"
git add Cargo.toml Cargo.lock CHANGELOG.md
git commit -m "chore(release): ${TAG}"
git tag -a "${TAG}" -m "Release ${TAG}"
MODIFIED_FILES=0

echo "Created commit and tag ${TAG}."

# 9. Optionally push commit and tag
if [[ "$DO_PUSH" -eq 1 ]]; then
  if [[ "$AUTO_YES" -eq 0 ]]; then
    read -r -p "Push 'main' and tag '${TAG}' to origin? [y/N] " REPLY
    if [[ ! "$REPLY" =~ ^[Yy]$ ]]; then
      echo "Aborted push. Local commit and tag '${TAG}' remain ready."
      exit 0
    fi
  fi
  git push origin main
  git push origin "${TAG}"
  echo ""
  echo "Pushed main and ${TAG} to origin!"
  echo "Next steps:"
  echo "  gh run list --workflow=release.yml --limit 5"
  echo "  gh run watch"
  echo "  https://github.com/l3enjamin/infra-red/releases/tag/${TAG}"
else
  echo ""
  echo "Next steps to publish ${TAG}:"
  echo "  git push origin main"
  echo "  git push origin ${TAG}"
  echo "  gh run watch"
fi
