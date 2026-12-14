//! Ticket `IR-102`: `SKILL.md` frontmatter parser and agentskills.io specification linter.

use crate::manifest::is_valid_manifest_name;
use ir_core::{IrError, IrResult};
use serde::{Deserialize, Serialize};
use std::path::Path;

const RECOMMENDED_MAX_SKILL_LINES: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillMetadata {
    pub name: String,
    pub description: String,
    pub license: Option<String>,
    pub compatibility: Option<String>,
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    pub line_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkillWarning {
    ProgressiveDisclosureExceeded {
        lines: usize,
        recommended_max: usize,
    },
}

#[derive(Debug, Default, Deserialize)]
struct RawSkillFrontmatter {
    name: Option<String>,
    description: Option<String>,
    license: Option<String>,
    compatibility: Option<String>,
    #[serde(rename = "allowed-tools", alias = "allowed_tools", default)]
    allowed_tools: Option<AllowedToolsField>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AllowedToolsField {
    List(Vec<String>),
    Delimited(String),
}

impl AllowedToolsField {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::List(items) => items
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            Self::Delimited(raw) => raw
                .split([',', ' '])
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
        }
    }
}

/// Validates a `SKILL.md` directory against the agentskills.io specification:
/// - `SKILL.md` must exist with YAML frontmatter delimited by `---`
/// - `name`: 1..=64 chars, `^[a-z0-9][a-z0-9-]*$`, must match parent directory name
/// - `description`: 1..=1024 Unicode scalar values (chars)
/// - `compatibility`: optional, <= 500 Unicode scalar values (chars)
/// - Emits a non-fatal warning if `SKILL.md` exceeds 500 lines
pub fn parse_and_validate_skill_dir(
    skill_dir: &Path,
) -> IrResult<(SkillMetadata, Vec<SkillWarning>)> {
    parse_and_validate_skill_dir_for_name(skill_dir, None)
}

/// Validates a `SKILL.md` directory against the agentskills.io specification, optionally overriding
/// the expected directory name (used for content-addressed CAS directories).
pub fn parse_and_validate_skill_dir_for_name(
    skill_dir: &Path,
    expected_name: Option<&str>,
) -> IrResult<(SkillMetadata, Vec<SkillWarning>)> {
    let skill_file = skill_dir.join("SKILL.md");
    let content = std::fs::read_to_string(&skill_file).map_err(|_| IrError::InvalidSkill {
        path: skill_file.clone(),
        reason: "missing SKILL.md".to_string(),
    })?;

    let normalized = content.replace("\r\n", "\n");
    let line_count = normalized.lines().count();

    let frontmatter = extract_frontmatter(&normalized).ok_or_else(|| IrError::InvalidSkill {
        path: skill_file.clone(),
        reason: "SKILL.md must begin with YAML frontmatter delimited by `---`".to_string(),
    })?;

    let parsed: RawSkillFrontmatter = if frontmatter.trim().is_empty() {
        RawSkillFrontmatter::default()
    } else {
        serde_yaml_ng::from_str(frontmatter).map_err(|err| IrError::InvalidSkill {
            path: skill_file.clone(),
            reason: format!("invalid YAML frontmatter: {err}"),
        })?
    };

    let name = parsed
        .name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| IrError::InvalidSkill {
            path: skill_file.clone(),
            reason: "frontmatter missing required `name` field".to_string(),
        })?;
    let description = parsed
        .description
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| IrError::InvalidSkill {
            path: skill_file.clone(),
            reason: "frontmatter missing required `description` field".to_string(),
        })?;
    let license = parsed
        .license
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let compatibility = parsed
        .compatibility
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let allowed_tools = parsed
        .allowed_tools
        .map(AllowedToolsField::into_vec)
        .unwrap_or_default();

    if !is_valid_manifest_name(&name) {
        return Err(IrError::InvalidSkill {
            path: skill_file.clone(),
            reason: format!(
                "invalid skill name `{name}`: must be 1..=64 chars matching ^[a-z0-9]+(-[a-z0-9]+)*$"
            ),
        });
    }

    if let Some(expected) = expected_name {
        if expected != name {
            return Err(IrError::InvalidSkill {
                path: skill_file.clone(),
                reason: format!("skill name `{name}` must match expected skill name `{expected}`"),
            });
        }
    } else {
        let canonical_dir =
            std::fs::canonicalize(skill_dir).map_err(|err| IrError::InvalidSkill {
                path: skill_file.clone(),
                reason: format!("failed to canonicalize skill directory: {err}"),
            })?;
        let dir_name = canonical_dir
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| IrError::InvalidSkill {
                path: skill_file.clone(),
                reason: "skill directory must have a valid UTF-8 directory name".to_string(),
            })?;
        if dir_name != name {
            return Err(IrError::InvalidSkill {
                path: skill_file.clone(),
                reason: format!(
                    "skill name `{name}` must match parent directory name `{dir_name}`"
                ),
            });
        }
    }

    let desc_chars = description.chars().count();
    if desc_chars == 0 || desc_chars > 1024 {
        return Err(IrError::InvalidSkill {
            path: skill_file.clone(),
            reason: "skill `description` must be 1..=1024 characters".to_string(),
        });
    }

    if let Some(compat) = &compatibility
        && compat.chars().count() > 500
    {
        return Err(IrError::InvalidSkill {
            path: skill_file,
            reason: "skill `compatibility` must be at most 500 characters".to_string(),
        });
    }

    let mut warnings = Vec::new();
    if line_count > RECOMMENDED_MAX_SKILL_LINES {
        warnings.push(SkillWarning::ProgressiveDisclosureExceeded {
            lines: line_count,
            recommended_max: RECOMMENDED_MAX_SKILL_LINES,
        });
    }

    Ok((
        SkillMetadata {
            name,
            description,
            license,
            compatibility,
            allowed_tools,
            line_count,
        },
        warnings,
    ))
}

/// Extracts YAML frontmatter delimited by exact `---` lines (and optional `...` terminator).
/// Does not confuse `----` with a delimiter and handles empty frontmatter (`---\n---`).
fn extract_frontmatter(doc: &str) -> Option<&str> {
    let mut lines = doc.split_inclusive('\n');
    let first = lines.next()?;
    if first.trim_end_matches(['\n', '\r', ' ', '\t']) != "---" {
        return None;
    }

    let start = first.len();
    let mut offset = start;
    for line in lines {
        let trimmed = line.trim_end_matches(['\n', '\r', ' ', '\t']);
        if trimmed == "---" || trimmed == "..." {
            return Some(&doc[start..offset]);
        }
        offset += line.len();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn validates_compliant_skill_dir() {
        let root = tempdir().unwrap();
        let skill_dir = root.path().join("rust-security-audit");
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: rust-security-audit\ndescription: Audits Rust crates for CVEs.\nlicense: MIT\nallowed-tools: [bash, read_file]\n---\n# Instructions\nRun cargo audit.\n",
        )
        .unwrap();

        let (meta, warnings) = parse_and_validate_skill_dir(&skill_dir).unwrap();
        assert_eq!(meta.name, "rust-security-audit");
        assert_eq!(meta.allowed_tools, vec!["bash", "read_file"]);
        assert!(warnings.is_empty());
    }

    #[test]
    fn parses_multiline_description_and_ignores_nested_metadata_name() {
        let root = tempdir().unwrap();
        let skill_dir = root.path().join("yaml-skill");
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::write(
            skill_dir.join("SKILL.md"),
            r#"---
name: yaml-skill
description: >
  Audits Rust workspaces and checks
  for security regressions.
metadata:
  name: nested-must-not-overwrite
  note: "----"
allowed-tools: bash read_file
---
# Body
"#,
        )
        .unwrap();

        let (meta, warnings) = parse_and_validate_skill_dir(&skill_dir).unwrap();
        assert_eq!(meta.name, "yaml-skill");
        assert_eq!(
            meta.description,
            "Audits Rust workspaces and checks for security regressions."
        );
        assert_eq!(meta.allowed_tools, vec!["bash", "read_file"]);
        assert!(warnings.is_empty());
    }

    #[test]
    fn counts_description_and_compatibility_by_chars_not_bytes() {
        let root = tempdir().unwrap();
        let skill_dir = root.path().join("cjk-skill");
        std::fs::create_dir_all(&skill_dir).unwrap();
        // 500 CJK chars = 1500 UTF-8 bytes (> 1024 bytes, <= 1024 chars)
        let cjk_desc = "技".repeat(500);
        let cjk_compat = "兼".repeat(400);
        std::fs::write(
            skill_dir.join("SKILL.md"),
            format!(
                "---\nname: cjk-skill\ndescription: {cjk_desc}\ncompatibility: {cjk_compat}\n---\n"
            ),
        )
        .unwrap();

        let (meta, _) = parse_and_validate_skill_dir(&skill_dir).unwrap();
        assert_eq!(meta.description.chars().count(), 500);
        assert_eq!(meta.compatibility.as_deref().unwrap().chars().count(), 400);

        // 1025 CJK chars must be rejected
        let too_long = "技".repeat(1025);
        std::fs::write(
            skill_dir.join("SKILL.md"),
            format!("---\nname: cjk-skill\ndescription: {too_long}\n---\n"),
        )
        .unwrap();
        assert!(matches!(
            parse_and_validate_skill_dir(&skill_dir),
            Err(IrError::InvalidSkill { .. })
        ));
    }

    #[test]
    fn extract_frontmatter_handles_empty_and_four_hyphens() {
        assert_eq!(extract_frontmatter("---\n---\nbody"), Some(""));
        assert_eq!(
            extract_frontmatter("---\nname: demo\n----\ndescription: ok\n---\n"),
            Some("name: demo\n----\ndescription: ok\n")
        );
        assert_eq!(extract_frontmatter("----\nname: demo\n---\n"), None);
    }

    #[test]
    fn warns_when_skill_exceeds_500_lines() {
        let root = tempdir().unwrap();
        let skill_dir = root.path().join("big-skill");
        std::fs::create_dir_all(&skill_dir).unwrap();
        let body = "line\n".repeat(505);
        std::fs::write(
            skill_dir.join("SKILL.md"),
            format!("---\nname: big-skill\ndescription: Large skill.\n---\n{body}"),
        )
        .unwrap();

        let (_meta, warnings) = parse_and_validate_skill_dir(&skill_dir).unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(matches!(
            warnings[0],
            SkillWarning::ProgressiveDisclosureExceeded { .. }
        ));
    }

    #[test]
    fn rejects_mismatched_directory_name() {
        let root = tempdir().unwrap();
        let skill_dir = root.path().join("wrong-folder");
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: right-name\ndescription: Desc.\n---\n",
        )
        .unwrap();

        let err = parse_and_validate_skill_dir(&skill_dir).unwrap_err();
        assert!(matches!(err, IrError::InvalidSkill { .. }));
    }
}
