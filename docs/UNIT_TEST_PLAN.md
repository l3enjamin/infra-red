# Infra-Red Phased Unit & Integration Test Plan

This document defines the unit and integration test matrix across all implementation phases of `infra-red`. Tests use the deterministic Layer 0 test doubles in `crates/ir-core/src/testing.rs` (`InMemorySecretProvider`, `NoopSandboxBackend`) and isolated `tempfile::tempdir()` fixtures so every test runs offline and cross-platform.

---

## Phase 1A: Quick-Win MVP (`IR-101` – `IR-107`)

**Target Crates:** `ir-core`, `ir-manifest`, `ir-store`, `ir-targets`, `infra-red`

| Crate / Suite | Test Case | Invariant Verified | Status |
| :--- | :--- | :--- | :---: |
| `ir-core` | `atomic_write_creates_and_replaces_file` | Atomic temp-file write + rename never leaves partial files | Implemented |
| `ir-core` | `in_memory_secret_provider_roundtrip_and_redaction` | `Debug` output redacts secret values (`[REDACTED]`) | Implemented |
| `ir-manifest` | `parses_manifest_and_merges_local_override` | `infra-red.local.toml` merges cleanly over `infra-red.toml` | Implemented |
| `ir-manifest` | `rejects_path_traversal_and_invalid_manifest_names` | Manifest identifiers block `..`, `/`, and TOML injection | Implemented |
| `ir-manifest` | `rejects_plaintext_secrets_across_secrets_env_headers_args_and_url` | Rejects raw tokens (`ghp_`, `sk-`, `AKIA`, etc.) anywhere in manifest | Implemented |
| `ir-manifest` | `secret_detection_avoids_asia_false_positive_and_catches_new_prefixes` | No false positives on benign words while catching provider prefixes | Implemented |
| `ir-manifest` | `upsert_mcp_entry_preserves_comments_and_validates_all_fields` | `toml_edit` edits preserve user comments and formatting | Implemented |
| `ir-manifest` | `lockfile_roundtrip_and_frozen_verification` | `infra-red.lock` round-trips and detects manifest hash drift | Implemented |
| `ir-manifest` | `validates_compliant_skill_dir` / `rejects_mismatched_directory_name` / `warns_when_skill_exceeds_500_lines` | Agent Skills spec validation (frontmatter, char limits, line warnings) | Implemented |
| `ir-manifest` | `parses_claude_plugin_manifest` | Normalizes `.claude-plugin/plugin.json` and `plugin.json` | Implemented |
| `ir-store` | `cow_or_hardlink_materializes_tree_with_zero_symlinks_and_matching_digest` | Zero symlinks emitted under `CowOrHardlink` (VS Code safety) | Implemented |
| `ir-store` | `cow_or_hardlink_prevents_write_through_to_writable_source` | Editing projected writable file never mutates source | Implemented |
| `ir-store` | `cow_or_hardlink_rejects_symlinks_and_sha256_avoids_symlink_cycles` | Symlinks rejected during copy; hashing never loops on cycles | Implemented |
| `ir-targets` | `projects_all_five_targets_with_vscode_servers_key_trampoline_and_hardlinks` | Correct schemas for Claude, Codex, Antigravity, VS Code (`servers`), Cursor | Implemented |
| `ir-targets` | `first_sync_protects_existing_hand_written_config_and_skills_until_force` | Drift protection refuses to clobber unrecorded user files | Implemented |
| `ir-targets` | `migrates_multiple_configs_and_scrubs_plaintext_tokens` | `ir migrate` imports all 5 formats and replaces tokens with logical refs | Implemented |
| `ir-targets` | `doctor_catches_manifest_secrets_missing_files_and_unmanaged_preexisting_configs` | `ir doctor` flags secrets, missing files, and token bloat | Implemented |
| `infra-red` | `cli_phase1a` (5 integration tests) | End-to-end `init`, `migrate`, `sync --frozen`, `sync --profile`, `doctor --strict` | Implemented |

---

## Phase 1B: CAS, Fetchers & PubGrub SAT Solver (`IR-108` – `IR-110`)

**Target Crates:** `ir-store`, `ir-resolver`, `ir-targets`, `infra-red`

| Crate / Suite | Test Case | Invariant Verified | Status |
| :--- | :--- | :--- | :---: |
| `ir-store` | `cas_store_deduplicates_and_verifies_integrity` | Identical trees share one read-only CAS object; corrupt hash fails | Implemented |
| `ir-store` | `sha256_path_avoids_boundary_collisions_and_tracks_executable_bit` | Length-prefixed type-tagged hashing prevents boundary collisions and detects `+x` changes | Implemented |
| `ir-store` | `gix_fetcher_enforces_sha_pinning_and_extracts_subdir_to_cas` | Rejects mutable branches and `../` traversal; extracts `subdir` to CAS | Implemented |
| `ir-store` | `gix_fetcher_checks_out_older_pinned_commit_not_head` | Verifies checked-out commit matches pinned 40-char SHA, not branch tip | Implemented |
| `ir-store` | `parse_git_spec_does_not_misparse_ssh_user_at_as_rev` | `git:ssh://git@host/repo` reports missing SHA instead of bogus rev | Implemented |
| `ir-store` | `mcp_registry_source_fetches_server_json_to_cas` / `mcp_registry_source_rejects_invalid_semver` | Official MCP Registry `server.json` ingestion and strict semver validation | Implemented |
| `ir-store` | `mcp_registry_source_rejects_oversized_response_body` | Enforces `MAX_SERVER_JSON_BYTES` cap on streaming HTTP response | Planned |
| `ir-resolver` | `resolves_compatible_graph_with_virtual_host_capabilities` | PubGrub solves graph with `__os`, `__arch`, `__agent_*`, `__mcp_spec`, `__sandbox` | Implemented |
| `ir-resolver` | `reports_causal_conflict_for_incompatible_constraints_or_virtual_caps` | Human-readable causal conflict proof chain on unsatisfiable constraints | Implemented |
| `ir-targets` | `untrusted_plugin_with_hooks_is_quarantined_until_trusted` | Untrusted plugin hooks/embedded MCPs are blocked until `ir trust` | Implemented |
| `infra-red` | `cli_phase1b` (2 integration tests) | `ir add` (path + git), `ir sync --frozen` CAS verification, `ir remove`, `ir trust` | Implemented |

---

## Phase 2: Secrets & Stateful `.infrared/` Environments (`IR-201` – `IR-204`)

**Target Crates:** `ir-secrets`, `ir-runtime`, `infra-red`

| Crate / Suite | Test Case | Invariant Verified | Status |
| :--- | :--- | :--- | :---: |
| `ir-secrets` | `normalizes_secret_keys_for_ci_env` | Logical keys map deterministically to `IR_SECRET_*` env vars | Implemented |
| `ir-secrets` | `os_keyring_store_isolates_projects_lists_deletes_and_redacts_debug` | Per-project keyring scoping, list/delete, and `[REDACTED]` debug | Implemented |
| `ir-secrets` | `ci_env_provider_prefers_project_scoped_var_over_global_var` | `IR_SECRET_<SCOPE>_<KEY>` overrides unscoped `IR_SECRET_<KEY>` | Planned |
| `ir-runtime` | `ensure_project_venv_creates_layout_and_env_toml` | Creates `.infrared/{config/{claude,codex,agy},state/sessions,bin,env.toml}` idempotently | Implemented |
| `ir-runtime` | `isolated_envs_prevent_cross_project_config_contamination` | Distinct repos emit distinct `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `AGY_CONFIG_DIR` | Implemented |
| `ir-runtime` | `discover_runtime_binary_enforces_venv_mode_and_finds_bin` | `venv` mode never falls back to `PATH`; finds `.infrared/bin/<agent>` | Implemented |
| `ir-runtime` | `stream_json_parser_normalizes_claude_and_codex_events` | Parses Claude and Codex NDJSON lines into `StreamEvent` variants | Implemented |
| `ir-runtime` | `record_session_persists_metadata_in_state_sessions` | Writes session JSON metadata under `.infrared/state/sessions/` | Implemented |
| `infra-red` | `expands_only_declared_secret_placeholders_in_args` | Only `${KEY}` declared in `[mcp.<name>.secrets]` is expanded | Implemented |
| `infra-red` | `exec_mcp_requires_trust_isolates_projects_and_blocks_recursion` | `ir exec-mcp` enforces trust, project isolation, and anti-recursion | Implemented |
| `infra-red` | `cli_phase2` (2 integration tests) | `ir venv` layout + `.gitignore`; `ir run` cross-repo isolation + `--profile` | Implemented |

---

## Phase 3: Sandboxing, Ephemeral `irx`, Encapsulated Plugins & Workspace Masking (`IR-301` – `IR-307`)

**Target Crates:** `ir-sandbox`, `ir-manifest`, `ir-targets`, `ir-runtime`, `ir-mcp-server`, `irx`

| Crate / Suite | Test Case | Invariant Verified | Status |
| :--- | :--- | :--- | :---: |
| `ir-sandbox` (`IR-301`) | `process_wrap_reaps_grandchild_tree_on_timeout_and_sigint` | Zero orphaned grandchild processes after timeout or `SIGINT` (`SIGTERM` -> grace -> `SIGKILL`) | Planned |
| `ir-sandbox` (`IR-302`) | `bwrap_argv_generator_enforces_ro_git_infrared_and_network_disabled` | Linux `bwrap` spec binds `.git` and `.infrared` read-only and adds `--unshare-net` when `NetworkMode::Disabled` | Planned |
| `ir-sandbox` (`IR-302`) | `bwrap_apparmor_userns_diagnostic_actionable_error` | Detects Ubuntu AppArmor userns restriction and emits remediation guidance | Planned |
| `ir-sandbox` (`IR-302`) | `seatbelt_sbpl_generator_denies_outside_workspace_and_network` | macOS SBPL profile enforces workspace read/write bounds and network policy | Planned |
| `ir-sandbox` (`IR-303`) | `windows_job_object_terminates_process_tree_on_close` | Windows `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` prevents orphans | Planned |
| `ir-sandbox` (`IR-303`) | `oci_backend_spec_mounts_workspace_and_drops_capabilities` | Opt-in `--sandbox=oci` drops Linux caps and applies read-only rootfs | Planned |
| `ir-mcp-server` (`IR-304`) | `irx_list_catalog_filters_locked_artifacts_without_leaking_secrets` | Progressive disclosure returns metadata only, zero credentials | Planned |
| `ir-mcp-server` (`IR-304`) | `irx_run_isolated_attaches_only_requested_mcp_and_skills` | Ephemeral run mounts minimal requested tools and cleans up temp dir on drop | Planned |
| `irx` (`IR-305`) | `cli_irx_oneshot_cleans_up_ephemeral_root_on_success_and_error` | Zero leftover temp directories after `irx --agent ... --with ...` | Planned |
| `ir-manifest` + `ir-targets` (`IR-306`) | `encapsulated_plugin_omits_private_mcp_skills_subagents_from_ambient_targets` | `visibility = "encapsulated"` never projects internal MCPs/skills/subagents to workspace `.agents/` or `.mcp.json` | Planned |
| `ir-runtime` + `ir-mcp-server` (`IR-306`) | `irx_run_plugin_materializes_private_config_root_with_subagents` | Plugin-private isolated config root exposes internal MCPs, skills, and top-level subagents exclusively to the plugin's entrypoint agent | Planned |
| `ir-targets` + `ir-sandbox` (`IR-307`) | `masked_upstream_paths_project_to_overlay_without_modifying_tracked_files` | `mask_upstream_configs = [".agents/skills"]` leaves upstream files untouched in Git and projects user skills to `.infrared/overlay/` | Planned |
| `ir-sandbox` (`IR-307`) | `bwrap_overmounts_masked_upstream_skills_with_user_overlay` | Inside sandbox, `.agents/skills` contains only user's overlay skills; upstream skills are invisible while `git status` stays clean | Planned |
| `ir-runtime` (`IR-307`) | `shadow_workspace_fallback_excludes_masked_paths_on_non_bwrap_hosts` | Non-`bwrap` fallback (macOS/Windows) excludes masked upstream dirs and exposes user overlay skills | Planned |

---

## Phase 4: ACP Conductor & Tier-2 Egress Proxy (`IR-401` – `IR-403`)

**Target Crates:** `ir-acp`, `ir-targets`, `ir-secrets`

| Crate / Suite | Test Case | Invariant Verified | Status |
| :--- | :--- | :--- | :---: |
| `ir-acp` (`IR-401`) | `acp_conductor_injects_locked_mcp_servers_into_session_new_and_load` | `session/new` and `session/load` receive only locked (and profile-scoped) MCP servers | Planned |
| `ir-acp` (`IR-401`) | `acp_conductor_handles_agy_auth_handshake_without_leaking_tokens` | Negotiates `agy acp` auth flow cleanly and redacts credentials in traces | Planned |
| `ir-targets` (`IR-402`) | `jetbrains_adapter_writes_absolute_binary_paths` | Rejects relative binary names in `~/.jetbrains/acp.json` (no login shell) | Planned |
| `ir-targets` (`IR-402`) | `zed_adapter_projects_acp_conductor_into_settings_json` | Merges `ir acp-serve` entry into Zed `settings.json` with drift protection | Planned |
| `ir-secrets` (`IR-403`) | `egress_proxy_swaps_placeholder_only_on_allowlisted_domains` | Placeholder token swapped on allowlisted host; stripped/blocked on non-allowlisted host | Planned |
| `ir-secrets` (`IR-403`) | `egress_proxy_blocks_dns_rebinding_and_private_ip_targets` | Post-policy DNS resolution rejects loopback/RFC1918/link-local targets | Planned |
| `ir-secrets` (`IR-403`) | `egress_proxy_redacts_swapped_secret_from_logs_and_errors` | Zero plaintext secret leakage in proxy tracing or error responses | Planned |
