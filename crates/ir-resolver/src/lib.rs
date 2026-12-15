//! `ir-resolver` implements conflict-driven SAT solving via `pubgrub` with
//! synthetic host virtual packages (`__os`, `__arch`, `__agent_*`, `__mcp_spec`, `__sandbox`).
//!
//! Primary ticket: `IR-109`.

use ir_core::{IrError, IrResult};
use pubgrub::{
    DefaultStringReporter, OfflineDependencyProvider, PubGrubError, Ranges, Reporter,
    SemanticVersion, resolve,
};
use std::collections::BTreeMap;

/// Synthetic root package name used to anchor top-level manifest requirements in PubGrub.
const ROOT_PACKAGE: &str = "__root__";

/// Detected or injected host capabilities exposed to PubGrub as virtual packages.
#[derive(Debug, Clone, Default)]
pub struct HostCapabilities {
    pub virtual_packages: BTreeMap<String, semver::Version>,
}

impl HostCapabilities {
    /// Detects the current host OS, architecture, MCP spec, sandbox, and agent virtual packages.
    pub fn detect_host() -> Self {
        let mut virtual_packages = BTreeMap::new();
        virtual_packages.insert("__os".to_string(), os_family_version(std::env::consts::OS));
        virtual_packages.insert("__arch".to_string(), arch_version(std::env::consts::ARCH));
        virtual_packages.insert("__mcp_spec".to_string(), semver::Version::new(2026, 7, 28));
        virtual_packages.insert("__sandbox".to_string(), semver::Version::new(1, 0, 0));
        for agent in [
            "__agent_claude",
            "__agent_codex",
            "__agent_antigravity",
            "__agent_vscode",
            "__agent_cursor",
        ] {
            virtual_packages.insert(agent.to_string(), semver::Version::new(1, 0, 0));
        }
        Self { virtual_packages }
    }

    /// Encodes a host OS family (`"linux"`, `"macos"`, `"windows"`) into a canonical semver
    /// virtual package version for constraint matching.
    pub fn os_version(os: &str) -> semver::Version {
        os_family_version(os)
    }

    /// Encodes a CPU architecture (`"x86_64"`, `"aarch64"`) into a canonical semver virtual
    /// package version for constraint matching.
    pub fn arch_version(arch: &str) -> semver::Version {
        arch_version(arch)
    }
}

fn os_family_version(os: &str) -> semver::Version {
    match os {
        "linux" => semver::Version::new(1, 0, 0),
        "macos" => semver::Version::new(2, 0, 0),
        "windows" => semver::Version::new(3, 0, 0),
        _ => semver::Version::new(0, 1, 0),
    }
}

fn arch_version(arch: &str) -> semver::Version {
    match arch {
        "x86_64" => semver::Version::new(1, 0, 0),
        "aarch64" => semver::Version::new(2, 0, 0),
        _ => semver::Version::new(0, 1, 0),
    }
}

/// Catalog of available package versions and their dependency/capability constraints.
#[derive(Debug, Clone, Default)]
pub struct PackageCatalog {
    packages: BTreeMap<String, BTreeMap<semver::Version, BTreeMap<String, semver::VersionReq>>>,
}

impl PackageCatalog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a `(package, version)` release with its dependency and virtual-package constraints.
    pub fn add_release<I, K>(&mut self, name: impl Into<String>, version: semver::Version, deps: I)
    where
        I: IntoIterator<Item = (K, semver::VersionReq)>,
        K: Into<String>,
    {
        let dep_map: BTreeMap<String, semver::VersionReq> =
            deps.into_iter().map(|(k, v)| (k.into(), v)).collect();
        self.packages
            .entry(name.into())
            .or_default()
            .insert(version, dep_map);
    }
}

/// Solves a dependency graph for `roots` against `catalog` and `host` virtual capabilities using
/// `pubgrub`, returning the selected versions (excluding the synthetic root) or a causal conflict
/// report (`IrError::ResolutionConflict`).
pub fn solve_dependencies(
    host: &HostCapabilities,
    catalog: &PackageCatalog,
    roots: &[(String, semver::VersionReq)],
) -> IrResult<BTreeMap<String, semver::Version>> {
    let mut provider = OfflineDependencyProvider::<String, Ranges<SemanticVersion>>::new();

    // Register host virtual capability packages.
    for (virt_name, virt_ver) in &host.virtual_packages {
        provider.add_dependencies(
            virt_name.clone(),
            to_pubgrub_version(virt_ver)?,
            std::iter::empty::<(String, Ranges<SemanticVersion>)>(),
        );
    }

    // Register catalog packages.
    for (pkg_name, releases) in &catalog.packages {
        for (ver, deps) in releases {
            let mut converted_deps = Vec::with_capacity(deps.len());
            for (dep_name, req) in deps {
                converted_deps.push((dep_name.clone(), to_pubgrub_ranges(req)?));
            }
            provider.add_dependencies(pkg_name.clone(), to_pubgrub_version(ver)?, converted_deps);
        }
    }

    // Register synthetic root package anchored at 1.0.0.
    let mut root_deps = Vec::with_capacity(roots.len());
    for (pkg, req) in roots {
        root_deps.push((pkg.clone(), to_pubgrub_ranges(req)?));
    }
    provider.add_dependencies(ROOT_PACKAGE.to_string(), SemanticVersion::one(), root_deps);

    match resolve(&provider, ROOT_PACKAGE.to_string(), SemanticVersion::one()) {
        Ok(solution) => {
            let mut resolved = BTreeMap::new();
            for (pkg, ver) in solution {
                if pkg == ROOT_PACKAGE {
                    continue;
                }
                let (major, minor, patch) = ver.into();
                resolved.insert(
                    pkg,
                    semver::Version::new(u64::from(major), u64::from(minor), u64::from(patch)),
                );
            }
            Ok(resolved)
        }
        Err(PubGrubError::NoSolution(derivation_tree)) => {
            let report = DefaultStringReporter::report(&derivation_tree);
            Err(IrError::ResolutionConflict { report })
        }
        Err(err) => Err(IrError::Other(anyhow::anyhow!(
            "dependency solver failed: {err}"
        ))),
    }
}

/// Verifies and returns the baseline host capability solution (with no additional root packages).
pub fn solve_graph(host: &HostCapabilities) -> IrResult<BTreeMap<String, semver::Version>> {
    let catalog = PackageCatalog::new();
    solve_dependencies(host, &catalog, &[])
}

fn to_pubgrub_version(v: &semver::Version) -> IrResult<SemanticVersion> {
    let major = u32::try_from(v.major).map_err(|_| {
        IrError::Other(anyhow::anyhow!(
            "semver major version {} exceeds u32::MAX",
            v.major
        ))
    })?;
    let minor = u32::try_from(v.minor).map_err(|_| {
        IrError::Other(anyhow::anyhow!(
            "semver minor version {} exceeds u32::MAX",
            v.minor
        ))
    })?;
    let patch = u32::try_from(v.patch).map_err(|_| {
        IrError::Other(anyhow::anyhow!(
            "semver patch version {} exceeds u32::MAX",
            v.patch
        ))
    })?;
    Ok(SemanticVersion::new(major, minor, patch))
}

fn to_pubgrub_ranges(req: &semver::VersionReq) -> IrResult<Ranges<SemanticVersion>> {
    if req.comparators.is_empty() {
        return Ok(Ranges::full());
    }
    let mut combined = Ranges::full();
    for comp in &req.comparators {
        let r = comparator_to_range(comp)?;
        combined = combined.intersection(&r);
    }
    Ok(combined)
}

fn comparator_to_range(comp: &semver::Comparator) -> IrResult<Ranges<SemanticVersion>> {
    let major = u32::try_from(comp.major)
        .map_err(|_| IrError::Other(anyhow::anyhow!("major version overflow")))?;
    let minor = comp
        .minor
        .map(u32::try_from)
        .transpose()
        .map_err(|_| IrError::Other(anyhow::anyhow!("minor version overflow")))?;
    let patch = comp
        .patch
        .map(u32::try_from)
        .transpose()
        .map_err(|_| IrError::Other(anyhow::anyhow!("patch version overflow")))?;

    let ver = SemanticVersion::new(major, minor.unwrap_or(0), patch.unwrap_or(0));

    let range = match comp.op {
        semver::Op::Exact => match (minor, patch) {
            (Some(_), Some(_)) => Ranges::singleton(ver),
            (Some(m), None) => Ranges::between(ver, SemanticVersion::new(major, m + 1, 0)),
            (None, _) => Ranges::between(ver, SemanticVersion::new(major + 1, 0, 0)),
        },
        semver::Op::Greater => match (minor, patch) {
            (Some(_), Some(_)) => Ranges::strictly_higher_than(ver),
            (Some(m), None) => Ranges::higher_than(SemanticVersion::new(major, m + 1, 0)),
            (None, _) => Ranges::higher_than(SemanticVersion::new(major + 1, 0, 0)),
        },
        semver::Op::GreaterEq => Ranges::higher_than(ver),
        semver::Op::Less => Ranges::strictly_lower_than(ver),
        semver::Op::LessEq => match (minor, patch) {
            (Some(_), Some(_)) => Ranges::lower_than(ver),
            (Some(m), None) => Ranges::strictly_lower_than(SemanticVersion::new(major, m + 1, 0)),
            (None, _) => Ranges::strictly_lower_than(SemanticVersion::new(major + 1, 0, 0)),
        },
        semver::Op::Tilde => match (minor, patch) {
            (Some(m), _) => Ranges::between(ver, SemanticVersion::new(major, m + 1, 0)),
            (None, _) => Ranges::between(ver, SemanticVersion::new(major + 1, 0, 0)),
        },
        semver::Op::Caret => {
            let upper = if major > 0 {
                SemanticVersion::new(major + 1, 0, 0)
            } else if let Some(m) = minor {
                if m > 0 {
                    SemanticVersion::new(0, m + 1, 0)
                } else if let Some(p) = patch {
                    SemanticVersion::new(0, 0, p + 1)
                } else {
                    SemanticVersion::new(0, 1, 0)
                }
            } else {
                SemanticVersion::new(1, 0, 0)
            };
            Ranges::between(ver, upper)
        }
        semver::Op::Wildcard => match (minor, patch) {
            (Some(m), Some(_)) => Ranges::singleton(SemanticVersion::new(major, m, 0)),
            (Some(m), None) => Ranges::between(ver, SemanticVersion::new(major, m + 1, 0)),
            (None, _) => Ranges::between(ver, SemanticVersion::new(major + 1, 0, 0)),
        },
        _ => Ranges::full(),
    };
    Ok(range)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_compatible_graph_with_virtual_host_capabilities() {
        let host = HostCapabilities::detect_host();
        let mut catalog = PackageCatalog::new();

        catalog.add_release(
            "mcp:github",
            semver::Version::new(1, 2, 0),
            [
                (
                    "__mcp_spec",
                    semver::VersionReq::parse(">=2026.7.28").unwrap(),
                ),
                ("__agent_claude", semver::VersionReq::parse("^1.0").unwrap()),
                ("skill:git-flow", semver::VersionReq::parse("^2.0").unwrap()),
            ],
        );
        catalog.add_release(
            "skill:git-flow",
            semver::Version::new(2, 1, 0),
            [("__sandbox", semver::VersionReq::parse(">=1.0.0").unwrap())],
        );
        catalog.add_release(
            "skill:git-flow",
            semver::Version::new(1, 5, 0),
            Vec::<(String, semver::VersionReq)>::new(),
        );

        let solution = solve_dependencies(
            &host,
            &catalog,
            &[(
                "mcp:github".to_string(),
                semver::VersionReq::parse("^1.0").unwrap(),
            )],
        )
        .unwrap();

        assert_eq!(solution["mcp:github"], semver::Version::new(1, 2, 0));
        assert_eq!(solution["skill:git-flow"], semver::Version::new(2, 1, 0));
    }

    #[test]
    fn reports_causal_conflict_for_incompatible_constraints_or_virtual_caps() {
        let host = HostCapabilities::detect_host();
        let mut catalog = PackageCatalog::new();

        // Package A requires shared ^1.0, Package B requires shared ^2.0 -> conflict.
        catalog.add_release(
            "pkg-a",
            semver::Version::new(1, 0, 0),
            [("shared", semver::VersionReq::parse("^1.0").unwrap())],
        );
        catalog.add_release(
            "pkg-b",
            semver::Version::new(1, 0, 0),
            [("shared", semver::VersionReq::parse("^2.0").unwrap())],
        );
        catalog.add_release(
            "shared",
            semver::Version::new(1, 0, 0),
            Vec::<(String, semver::VersionReq)>::new(),
        );
        catalog.add_release(
            "shared",
            semver::Version::new(2, 0, 0),
            Vec::<(String, semver::VersionReq)>::new(),
        );

        let err = solve_dependencies(
            &host,
            &catalog,
            &[
                ("pkg-a".to_string(), semver::VersionReq::parse("*").unwrap()),
                ("pkg-b".to_string(), semver::VersionReq::parse("*").unwrap()),
            ],
        )
        .unwrap_err();

        match err {
            IrError::ResolutionConflict { report } => {
                assert!(report.contains("pkg-a"));
                assert!(report.contains("pkg-b"));
                assert!(report.contains("shared"));
            }
            other => panic!("expected ResolutionConflict, got {other:?}"),
        }

        // Virtual capability mismatch: requires __mcp_spec >= 2027.0.0.
        catalog.add_release(
            "future-mcp",
            semver::Version::new(1, 0, 0),
            [(
                "__mcp_spec",
                semver::VersionReq::parse(">=2027.0.0").unwrap(),
            )],
        );
        let cap_err = solve_dependencies(
            &host,
            &catalog,
            &[(
                "future-mcp".to_string(),
                semver::VersionReq::parse("*").unwrap(),
            )],
        )
        .unwrap_err();
        assert!(matches!(cap_err, IrError::ResolutionConflict { .. }));
    }
}
