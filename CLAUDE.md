# GitHub Actions Supply Chain Security Analyzer

## Project Purpose
A comprehensive security scanning and threat modeling tool for GitHub Actions CI/CD pipelines. Detects supply-chain vulnerabilities at scale using graph analysis, vector KB, and LLM reasoning.

## Attacker Model (CRITICAL — applies everywhere in this codebase)
The assumed attacker is a **first-time, external contributor** with:
- **No write access** to the target repository
- **No maintainer account or token** — we never assume credential theft
- **No ability to trigger most workflows without approval**

| Trigger | External attacker can trigger? |
|---------|-------------------------------|
| `pull_request_target` | YES — runs automatically in base-repo context for fork PRs |
| `issue_comment` | YES — anyone can comment on an issue/PR |
| `workflow_run` | YES (indirectly, via fork PR) |
| `discussion` | YES — anyone can create or edit a GitHub Discussion |
| `discussion_comment` | YES — anyone can comment on a Discussion |
| `issues` | YES — anyone can open or edit an issue |
| `fork` | YES — anyone can fork a public repository |
| `watch` | Partial — anyone can star/watch, but event carries no payload; lower risk |
| `pull_request` | NO — requires maintainer approval for first-time contributors |
| `push` | NO — requires write/merge access |
| `workflow_dispatch` | NO — requires write access |
| `release` | NO — requires write access |
| `schedule` | NO external trigger |

**Consequence for findings:** Injection or privilege-escalation findings on `pull_request`, `push`, `workflow_dispatch`, or `release`-only workflows are **hardening gaps** (not active attack paths). Their severity must be capped at `low` and their tier set to `TIER_HARDENING_GAP`. Externally-reachable injection surfaces for a zero-privilege attacker: `pull_request_target`, `issue_comment`, `workflow_run`, `discussion`, `discussion_comment`, `issues`, `fork`.

This is enforced in:
- `kb/threat_modeling.py` — `external_attacker_can_trigger` field in `SecurityFacts`, demotion logic in `generate_threat_models()`, `_assign_tier()`, `_compute_severity()`
- `kb/llm_analyst.py` — explicit attacker model section in `DEFAULT_SYSTEM_PROMPT`

## Architecture / Data Flow
```
GitHub Repository
    ↓ (git clone)
Workflow YAML files
    ↓ (parse_workflow)
ParsedWorkflow objects
    ├→ Graph Ingestor → Neo4j (visualization at localhost:7474)
    └→ Threat Modeling Engine
         ├→ extract_security_facts()   ← SecurityFacts dataclass (114 fields)
         ├→ match_threat_patterns()    ← 109 ThreatPatterns
         └→ ThreatModel objects
            ├→ ChromaDB Query → Attack KB
            └→ (optional) LLM Analyst → Final JSON Report
```

## Key Files
| File | Purpose |
|------|---------|
| `main.py` | CLI entry point; orchestrates analysis |
| `graph/ingestor.py` | Neo4j ingestion of workflow/action graph |
| `kb/threat_modeling.py` | Core threat engine: SecurityFacts, THREAT_PATTERNS (109), _DERIVED_CHECK_MAP (42 entries), fact extraction |
| `graph/parser/workflow_parser.py` | YAML parsing; triggers, permissions, expressions, package installs (npm/pip/go/cargo/maven/nuget) |
| `kb/llm_analyst.py` | LLM-based threat contextualization/deduplication |
| `graph/parser/action_parser.py` | Parses action.yml metadata |
| `kb/chroma_store.py` | ChromaDB vector store for historical attack cases |
| `graph/parser/dep_resolver.py` | GitHub API; fetches remote action definitions |
| `kb/github_repo_metadata.py` | GitHub API; branch/env protections, permissions |
| `kb/retrieval.py` | Query builder for ChromaDB semantic search |
| `data/attack_cases.sample.json` | Real-world supply-chain attack incident database |

## Technologies
- **Python 3.12** — primary language
- **Neo4j** — property graph DB for dependency visualization
- **ChromaDB** — vector DB for semantic attack KB search
- **GitHub API** — repo cloning, action fetching, security metadata
- **OpenAI API / OpenRouter** — GPT-4o-mini for LLM analysis
- **zizmor** — GitHub Actions security linting integration
- **PyYAML, tree-sitter, networkx, rich** — parsing and utilities

## CLI Usage (main.py)
```
python main.py <owner/repo>                  # analyze single repo
python main.py --repo-list-file repos.txt    # batch mode
python main.py --threat-models               # generate threat models
python main.py --attack-kb-file data/...     # index attack cases into Chroma
python main.py --attack-kb-query "..."       # query the attack KB
python main.py --llm-analyst                 # enable LLM expert analysis
python main.py --github-repo-metadata        # fetch GitHub security settings
python main.py --threat-model-output-file out.json
python main.py --threat-model-summary-csv out.csv
```

## Threat Pattern Engine

### How It Works
1. `extract_security_facts()` — parses each workflow into a flat `SecurityFacts` dataclass (114 boolean/set fields)
2. `_extract_step_facts()` — per-step regex and structural analysis
3. `_extract_cross_cutting_facts()` — full-workflow analysis (cross-job artifact lineage, env var overlaps, SBOM gaps)
4. `match_threat_patterns()` — evaluates each of 109 `ThreatPattern`s against `SecurityFacts` via `_DERIVED_CHECK_MAP`

### Pattern Categories and Severity Bases
| Category | Base Severity | Example Patterns |
|----------|--------------|-----------------|
| `trigger_abuse` | high | pull_request_target, workflow_run abuse |
| `injection` | high | shell injection, github-script injection |
| `source_integrity` | high | commit signing, Dependabot auto-merge |
| `secret_exposure` | medium | debug logging, printenv, OIDC leakage |
| `registry_risk` | medium | pip/go/cargo/maven/nuget supply chain |
| `artifact_integrity` | medium | cache poisoning, SBOM missing, fork artifacts |
| `dependency_trust` | medium | mutable actions, unverified publishers |
| `runner_risk` | medium | self-hosted persistence, network isolation |
| `release_abuse` | medium | release pipeline, SLSA provenance |
| `cloud_auth` | medium | OIDC misconfiguration |
| `container_security` | medium | image compromise, entrypoint override |
| `build_system` | low | compiler poisoning, build farm |
| `observability` | low | audit logging gaps |

### All 109 Threat Patterns (grouped by domain)

#### CI/CD Workflow Abuse (Injection & Trigger)
- `attacker_controlled_input_to_shell`
- `context_expression_injection_via_github_context`
- `unintended_variable_overwrite`
- `insecure_github_script_usage`
- `issue_comment_command_injection`
- `pull_request_target_privilege_abuse`
- `cross_workflow_privilege_escalation`
- `schedule_trigger_with_dangerous_permissions`
- `repository_dispatch_privilege_abuse`
- `webhook_trigger_replay_or_redirection`
- `dynamic_trigger_pattern_matching`
- `expression_evaluation_order_confusion`
- `conditional_execution_logic_bypass_via_event_data`
- `error_handling_logic_inversion`
- `step_continuation_after_failure_implicit`

#### Action & Reusable Workflow Trust
- `mutable_third_party_action_compromise`
- `transitive_action_dependency_unpinned`
- `untrusted_reusable_workflow`
- `recursive_reusable_workflow_expansion`
- `composite_action_secret_leakage`
- `inherited_secrets_from_reusable_workflow`
- `matrix_strategy_bypass_or_overwrite`
- `concurrency_limit_race_condition`
- `dynamic_job_generation_via_output`
- `implicit_job_dependency_via_artifact`
- `**unverified_publisher_action**` ← NEW

#### Source Code Integrity ← NEW DOMAIN
- `**missing_commit_signature_verification**` ← NEW
- `**dependabot_auto_merge_abuse**` ← NEW
- `**dependabot_secret_isolation_missing**` ← NEW

#### Package Registry / Dependency Trust
- `malicious_dependency_install_in_ci`
- `malicious_package_in_ci`
- `dependency_confusion_in_ci`
- `typosquatting_or_name_confusion`
- `loose_dependency_versions`
- `semver_caret_tilde_vulnerability`
- `npm_workspace_or_monorepo_attack`
- `conditional_dependency_installation`
- `git_dependency_branch_or_ref_exploitation`
- `automated_tarball_repackaging`
- `upstream_dependency_registry_compromise`
- `downstream_consumer_supply_chain_attack`
- `financial_motive_dependency_attack`
- `maintainer_token_phishing_publish_wave`
- `package_account_takeover_token_theft`
- `surveillance_dependency_payload`
- `self_propagating_dependency_compromise`
- `**pip_install_without_require_hashes**` ← NEW (PyPI integrity)
- `**go_get_mutable_module_ref**` ← NEW (Go modules)
- `**cargo_install_without_locked**` ← NEW (Rust/crates.io)
- `**maven_nuget_unverified_install**` ← NEW (JVM/.NET)
- `**missing_package_signature_verification**` ← NEW (npm/PyPI provenance)

#### Secret & Credential Exposure
- `potential_secret_logging`
- `git_credentials_exposed`
- `secrets_in_action_inputs_or_parameters`
- `secrets_in_step_outputs_or_logs`
- `secrets_in_job_outputs_or_summaries`
- `github_token_scope_leakage_via_logging`
- `organization_level_secret_exposure`
- `central_ci_secret_store_compromise`
- `inherited_secrets_from_reusable_workflow`
- `over_permissive_github_token_default`
- `**actions_step_debug_secret_exposure**` ← NEW (ACTIONS_STEP_DEBUG=true)
- `**printenv_env_command_secret_leak**` ← NEW (env dump)

#### Artifact & Release Integrity
- `artifact_trust_boundary_violation`
- `artifact_content_poisoning`
- `artifact_tampering_via_upload_action_manipulation`
- `cross_environment_artifact_boundary`
- `implicit_job_dependency_via_artifact`
- `artifact_retention_policy_not_enforced`
- `zip_slip_insecure_artifact_extraction`
- `release_pipeline_abuse`
- `release_without_provenance_or_signing`
- `release_lacks_slsa_provenance`
- `release_artifact_signature_key_exposure`
- `release_to_multiple_registries_with_different_auth`
- `trusted_update_mechanism_compromise`
- `**artifact_id_enumeration_public_repo**` ← NEW (public repo artifact IDs)
- `**missing_sbom_generation**` ← NEW (no SBOM for releases)
- `**public_repo_fork_cache_poisoning**` ← NEW (fork cache isolation)
- `**cross_fork_artifact_boundary**` ← NEW (fork artifact trust)

#### OIDC / Cloud Auth
- `oidc_cloud_privilege_exposure`
- `oidc_token_exchange_race_condition`
- `token_exchange_via_oidc_to_non_default_audiences`
- `deployment_environment_secret_access_before_approval`
- `environment_secret_accessible_before_approval`
- `environment_approval_bypass`

#### Self-Hosted Runner
- `self_hosted_runner_persistence`
- `untrusted_execution_on_self_hosted_runner`
- `self_hosted_runner_network_isolation_missing`
- `runner_cleanup_incomplete_or_skipped`

#### Container Security
- `container_image_dependency_chain_compromise`
- `container_entrypoint_override`
- `container_network_policy_evasion`
- `public_container_image_compromise`

#### Build System / Infrastructure
- `compiler_or_build_tool_poisoning`
- `build_farm_trust_break`
- `cache_poisoning`
- `cache_or_workspace_poisoning`
- `parallel_build_race_condition`
- `source_code_build_artifact_divergence`
- `internet_exposed_ci_server_takeover`

#### GitHub Platform Integration
- `github_app_permission_escalation_via_workflow`
- `github_status_check_impersonation`
- `github_api_rate_limit_bypass_via_multiple_tokens`
- `branch_protection_rule_bypass_via_workflow_permissions`
- `release_branch_protection_bypass`
- `source_control_infrastructure_compromise`

#### Observability
- `workflow_execution_not_audited_or_logged`
- `missing_workflow_execution_monitoring`
- `remote_script_execution_in_privileged_job`

## SecurityFacts Extraction

Key regex signals used in `_extract_step_facts()`:

| Signal | Regex / Logic | Fact Set |
|--------|--------------|----------|
| GPG/SSH commit signing | `_GPG_SSH_COMMIT_SIGN_RE` | `missing_commit_signing` |
| Dependabot auto-merge | `_DEPENDABOT_AUTO_MERGE_RE` | `dependabot_auto_merge_present` |
| pip without hashes | `_PIP_INSTALL_RE` + absence of `--require-hashes` | `pip_install_without_hashes` |
| go get mutable ref | `_GO_GET_MUTABLE_RE` | `go_get_mutable_ref` |
| cargo without --locked | `_CARGO_INSTALL_RE` + absence of `--locked` | `cargo_install_without_locked` |
| Maven install | `_MVN_INSTALL_RE` | `maven_install` |
| NuGet install | `_NUGET_INSTALL_RE` | `nuget_install` |
| npm without --verify-signatures | npm install + absence of flag | `missing_npm_signature_verification` |
| SBOM tool | `_SBOM_RUN_RE` / action name match | `has_sbom_tool` |
| SBOM verify | `_SBOM_VERIFY_RE` | `sbom_verified` |
| ACTIONS_STEP_DEBUG=true | `_ACTIONS_STEP_DEBUG_SET_RE` + env vars | `actions_step_debug_enabled` |
| printenv / bare env | `_PRINTENV_LEAK_RE` | `printenv_or_env_leak` |
| Cache in public repo | `step.uses_cache + public_repo` | `fork_cache_poisoning_risk` |
| Upload in public repo + dangerous trigger | combined | `cross_fork_artifact_risk` |
| Upload in public repo | `step.uploads_artifacts + public_repo` | `artifact_id_enumerable` |
| Release without SBOM | `release_or_publish_capability + !has_sbom_tool` (cross-cutting) | `missing_sbom` |
| Unrecognized action publisher | `!_TRUSTED_ACTION_ORGS.match(action_base)` | `uses_unverified_publisher_action` |

Trusted publisher allowlist: `actions/`, `github/`, `aws-actions/`, `azure/`, `google-github-actions/`, `slsa-framework/`, `sigstore/`, `docker/`, `hashicorp/`, `codecov/`, `coverallsapp/`, `snyk/`, `aquasecurity/`, `anchore/`, `ossf/`, `step-security/`

## Outputs
- **Neo4j Graph** — interactive visualization at `http://localhost:7474`
- **Threat Models JSON** — detailed findings with evidence and KB matches
- **Summary CSV** — high-level threat summary per repository
- **LLM Report JSON** — expert analysis with remediation steps
- **Console output** — human-readable summaries with top patterns and risky workflows

## Environment Variables (.env)
- Neo4j URI, username, password
- GitHub personal access token
- OpenAI / OpenRouter API key
