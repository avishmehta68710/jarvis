"""Tests for the threat modeling engine: fact extraction, pattern matching, KB integration."""

import json
import yaml
from pathlib import Path

import pytest

from graph.parser.workflow_parser import parse_workflow_data
from kb.threat_modeling import (
    SecurityFacts,
    ThreatModel,
    ThreatPattern,
    THREAT_PATTERNS,
    _DERIVED_CHECK_MAP,
    _evaluate_check,
    extract_security_facts,
    generate_threat_models,
    generate_repo_threat_models,
    serialize_repo_threat_models,
    summarize_repo_threat_models,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_workflow(yaml_str: str, path: str = ".github/workflows/test.yml"):
    data = yaml.safe_load(yaml_str)
    return parse_workflow_data(data, path)


def _facts(yaml_str: str, **kwargs):
    wf = _make_workflow(yaml_str)
    return extract_security_facts(wf, **kwargs)


# ---------------------------------------------------------------------------
# Fact extraction: triggers
# ---------------------------------------------------------------------------

class TestTriggerFacts:
    def test_pull_request_target(self):
        f = _facts("name: t\non: pull_request_target\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi")
        assert "pull_request_target" in f.trigger_types
        assert f.dangerous_trigger is True

    def test_high_throughput_trigger(self):
        f = _facts("name: t\non:\n  push:\n  pull_request:\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi")
        assert f.high_throughput_trigger is True

    def test_webhook_trigger(self):
        f = _facts("name: t\non:\n  repository_dispatch:\n    types: [deploy]\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi")
        assert f.webhook_trigger_used is True

    def test_workflow_run_trigger(self):
        f = _facts("name: t\non: workflow_run\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi")
        assert f.cross_workflow_trigger is True


# ---------------------------------------------------------------------------
# Fact extraction: job-level
# ---------------------------------------------------------------------------

class TestJobFacts:
    def test_matrix_strategy(self):
        f = _facts("""
name: t
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        node: [14, 16]
    steps:
      - run: echo hi
""")
        assert f.uses_matrix is True

    def test_service_container(self):
        f = _facts("""
name: t
on: push
jobs:
  test:
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:15
    steps:
      - run: echo hi
""")
        assert f.is_service_container is True

    def test_self_hosted_no_timeout(self):
        f = _facts("""
name: t
on: push
jobs:
  build:
    runs-on: self-hosted
    steps:
      - run: echo hi
""")
        assert f.is_self_hosted is True
        assert f.has_no_timeout_self_hosted is True

    def test_concurrency(self):
        f = _facts("""
name: t
on: push
concurrency:
  group: ci-${{ github.ref }}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
""")
        assert f.uses_concurrency is True

    def test_job_if_condition(self):
        f = _facts("""
name: t
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    if: ${{ github.event.action == 'deploy' }}
    steps:
      - run: echo hi
""")
        assert f.conditional_if_statement is True
        assert f.event_data_controls_condition is True


# ---------------------------------------------------------------------------
# Fact extraction: step-level
# ---------------------------------------------------------------------------

class TestStepFacts:
    def test_github_api_calls(self):
        f = _facts("""
name: t
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: gh api repos/foo/bar
""")
        assert f.github_api_calls is True

    def test_git_dependency(self):
        f = _facts("""
name: t
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: pip install git+https://github.com/foo/bar
""")
        assert f.git_dependency is True

    def test_loose_semver(self):
        f = _facts("""
name: t
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: npm install foo@^1.2.3
""")
        assert f.loose_semver_constraints is True

    def test_npm_workspaces(self):
        f = _facts("""
name: t
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: npm install --workspace=packages/core
""")
        assert f.npm_workspaces is True

    def test_step_output(self):
        f = _facts("""
name: t
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - id: gen
        run: echo "val=1" >> $GITHUB_OUTPUT
""")
        assert f.step_uses_output is True
        assert f.job_output_or_summary is True

    def test_step_summary(self):
        f = _facts("""
name: t
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo "## Test" >> $GITHUB_STEP_SUMMARY
""")
        assert f.job_output_or_summary is True

    def test_if_failure_condition(self):
        f = _facts("""
name: t
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo test
      - if: failure()
        run: echo cleanup
""")
        assert f.if_failure_condition is True

    def test_github_app_auth(self):
        f = _facts("""
name: t
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: tibdex/github-app-token@v1
        with:
          app_id: 123
""")
        assert f.github_app_auth is True

    def test_passes_secret_to_external_action(self):
        f = _facts("""
name: t
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: some-org/deploy@v1
        with:
          token: ${{ secrets.DEPLOY_TOKEN }}
""")
        assert f.passes_secret_to_external_action is True

    def test_sets_status_check(self):
        f = _facts("""
name: t
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: gh api repos/foo/bar/statuses/abc123
""")
        assert f.sets_status_check is True

    def test_wildcard_artifact(self):
        f = _facts("""
name: t
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/upload-artifact@v3
        with:
          name: build-*
          path: dist/
""")
        assert f.has_wildcard_artifact_pattern is True


# ---------------------------------------------------------------------------
# Fact extraction: cross-cutting
# ---------------------------------------------------------------------------

class TestCrossCuttingFacts:
    def test_multiple_env_definitions(self):
        f = _facts("""
name: t
on: push
env:
  NODE_ENV: production
jobs:
  j:
    runs-on: ubuntu-latest
    env:
      NODE_ENV: development
    steps:
      - run: echo hi
""")
        assert f.multiple_env_definitions is True

    def test_multiple_secrets(self):
        f = _facts("""
name: t
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo ${{ secrets.TOKEN_A }}
      - run: echo ${{ secrets.TOKEN_B }}
""")
        assert f.multiple_token_secrets is True

    def test_non_gated_job_with_write_perms(self):
        f = _facts("""
name: t
on: push
permissions:
  contents: write
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: echo deploy
""")
        assert f.non_gated_job is True

    def test_artifact_producer_unknown(self):
        f = _facts("""
name: t
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v3
        with:
          name: external-build
""")
        assert f.artifact_producer_unknown is True


# ---------------------------------------------------------------------------
# _evaluate_check
# ---------------------------------------------------------------------------

class TestEvaluateCheck:
    def test_direct_bool_field(self):
        facts = SecurityFacts(workflow_path="test")
        facts.is_self_hosted = True
        assert _evaluate_check(facts, "is_self_hosted") is True
        assert _evaluate_check(facts, "uses_matrix") is False

    def test_derived_check(self):
        facts = SecurityFacts(workflow_path="test")
        facts.execution_sinks.add("shell")
        assert _evaluate_check(facts, "has_execution_sink") is True

    def test_unknown_check(self):
        facts = SecurityFacts(workflow_path="test")
        assert _evaluate_check(facts, "nonexistent_check_xyz") is False

    def test_set_field(self):
        facts = SecurityFacts(workflow_path="test")
        facts.external_actions.add("actions/checkout@v3")
        assert _evaluate_check(facts, "external_actions") is True
        facts2 = SecurityFacts(workflow_path="test")
        assert _evaluate_check(facts2, "external_actions") is False


# ---------------------------------------------------------------------------
# Pattern matching
# ---------------------------------------------------------------------------

class TestPatternMatching:
    def test_script_injection_matches(self):
        wf = _make_workflow("""
name: pr
on: pull_request_target
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
""")
        models = generate_threat_models(wf)
        pattern_ids = {m.pattern_id for m in models}
        assert "attacker_controlled_input_to_shell" in pattern_ids

    def test_pr_target_checkout_matches(self):
        wf = _make_workflow("""
name: pr
on: pull_request_target
permissions:
  contents: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm test
""")
        models = generate_threat_models(wf)
        pattern_ids = {m.pattern_id for m in models}
        assert "pull_request_target_privilege_abuse" in pattern_ids

    def test_no_matches_for_safe_workflow(self):
        wf = _make_workflow("""
name: safe
on: push
permissions: read-all
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@a5ac7e51b41094c92402da3b24376905380afc29
      - run: echo "hello"
""")
        models = generate_threat_models(wf)
        # Should have very few or no critical matches
        critical = [m for m in models if m.severity == "critical"]
        assert len(critical) == 0

    def test_severity_ordering(self):
        wf = _make_workflow("""
name: mixed
on:
  pull_request_target:
    types: [opened]
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@v3
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "${{ github.event.pull_request.title }}"
""")
        models = generate_threat_models(wf)
        severities = [m.severity for m in models]
        rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        ranks = [rank.get(s, 0) for s in severities]
        assert ranks == sorted(ranks, reverse=True), "Models should be sorted by severity desc"

    def test_evidence_populated(self):
        wf = _make_workflow("""
name: t
on: push
jobs:
  j:
    runs-on: self-hosted
    steps:
      - run: echo hi
""")
        models = generate_threat_models(wf)
        self_hosted_models = [m for m in models if "is_self_hosted" in m.matched_facts]
        for m in self_hosted_models:
            assert len(m.evidence) > 0


# ---------------------------------------------------------------------------
# Repo-level threat models
# ---------------------------------------------------------------------------

class TestRepoThreatModels:
    def test_generate_repo_models(self):
        wf1 = _make_workflow("""
name: ci
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - run: npm test
""", ".github/workflows/ci.yml")

        wf2 = _make_workflow("""
name: deploy
on: push
permissions:
  contents: write
jobs:
  deploy:
    runs-on: self-hosted
    steps:
      - run: ./deploy.sh
""", ".github/workflows/deploy.yml")

        repo_models = generate_repo_threat_models([wf1, wf2])
        assert ".github/workflows/ci.yml" in repo_models
        assert ".github/workflows/deploy.yml" in repo_models

    def test_serialize_and_summarize(self):
        wf = _make_workflow("""
name: ci
on: push
permissions:
  contents: write
jobs:
  build:
    runs-on: self-hosted
    steps:
      - uses: actions/checkout@v3
      - run: npm test
""")
        repo_models = generate_repo_threat_models([wf])
        payload = serialize_repo_threat_models("test/repo", repo_models)
        assert payload["repo_name"] == "test/repo"
        assert "workflows" in payload
        assert "summary" in payload
        summary = payload["summary"]
        assert "severity_counts" in summary
        assert "top_patterns" in summary


# ---------------------------------------------------------------------------
# KB integration
# ---------------------------------------------------------------------------

class TestKBIntegration:
    @pytest.fixture
    def kb(self, tmp_path):
        from kb.chroma_store import AttackKnowledgeBase, load_attack_cases
        _kb = AttackKnowledgeBase(persist_dir=tmp_path / "kb")
        cases = load_attack_cases(Path(__file__).parent.parent / "data" / "attack_cases.sample.json")
        _kb.upsert_cases(cases)
        return _kb

    def test_kb_enrichment(self, kb):
        wf = _make_workflow("""
name: pr
on: pull_request_target
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
""")
        models = generate_threat_models(wf, kb=kb, kb_results=3)
        injection_models = [m for m in models if m.pattern_id == "attacker_controlled_input_to_shell"]
        assert len(injection_models) > 0
        model = injection_models[0]
        assert len(model.kb_matches) > 0
        assert "metadata" in model.kb_matches[0]

    def test_kb_metadata_filter(self, kb):
        from kb.retrieval import build_kb_metadata_filter
        model = ThreatModel(
            threat_id="test::script_injection",
            pattern_id="attacker_controlled_input_to_shell",
            name="Test",
            category="injection",
            workflow_path="test.yml",
            matched_facts=["attacker_controlled_input_to_shell"],
            evidence=["test evidence"],
            kb_lookup_terms=["script injection"],
        )
        where = build_kb_metadata_filter(model)
        assert where is not None
        assert "pattern_ids" in where
        results = kb.query("script injection shell", n_results=3, where=where)
        for r in results:
            assert "attacker_controlled_input_to_shell" in r["metadata"].get("pattern_ids", "")

    def test_kb_fallback_without_filter(self, kb):
        results = kb.query("supply chain attack github actions", n_results=5)
        assert len(results) > 0


# ---------------------------------------------------------------------------
# KB store: where filtering
# ---------------------------------------------------------------------------

class TestKBWhereFilter:
    def test_fallback_where_match(self):
        from kb.chroma_store import AttackCase, _fallback_where_match
        case = AttackCase(
            attack_id="test-1",
            title="Test Case",
            summary="A test",
            pattern_ids=["script_injection", "pr_target_checkout"],
            github_actions_features={
                "trigger_types": [],
                "runner_types": [],
                "execution_primitives": [],
                "trust_issues": [],
            },
        )
        assert _fallback_where_match(case, {"pattern_ids": {"$contains": "script_injection"}})
        assert not _fallback_where_match(case, {"pattern_ids": {"$contains": "nonexistent"}})


# ---------------------------------------------------------------------------
# Pattern coverage
# ---------------------------------------------------------------------------

class TestPatternCoverage:
    def test_no_duplicate_pattern_ids(self):
        ids = [p.pattern_id for p in THREAT_PATTERNS]
        assert len(ids) == len(set(ids)), f"Duplicate pattern_ids: {[x for x in ids if ids.count(x) > 1]}"

    def test_all_required_checks_resolvable(self):
        """All required_checks should resolve to either a SecurityFacts field or a derived check."""
        from dataclasses import fields
        fact_fields = {f.name for f in fields(SecurityFacts)}
        derived = set(_DERIVED_CHECK_MAP.keys())
        known_external = {"no_lock_file", "push_to_protected_branch"}

        unresolvable = set()
        for p in THREAT_PATTERNS:
            for check in p.required_checks:
                if check not in fact_fields and check not in derived and check not in known_external:
                    unresolvable.add(check)
        assert not unresolvable, f"Unresolvable required_checks: {unresolvable}"

    def test_all_patterns_have_required_fields(self):
        for p in THREAT_PATTERNS:
            assert p.pattern_id, f"Pattern missing pattern_id: {p.name}"
            assert p.name, f"Pattern {p.pattern_id} missing name"
            assert p.category, f"Pattern {p.pattern_id} missing category"
            assert p.required_checks, f"Pattern {p.pattern_id} has no required_checks"


# ---------------------------------------------------------------------------
# Retrieval query building
# ---------------------------------------------------------------------------

class TestRetrieval:
    def test_build_attack_query_for_threat_model(self):
        from kb.retrieval import build_attack_query_for_threat_model
        model = ThreatModel(
            threat_id="test::injection",
            pattern_id="attacker_controlled_input_to_shell",
            name="Script injection via untrusted input",
            category="injection",
            workflow_path="test.yml",
            matched_facts=["attacker_controlled_input_to_shell"],
            evidence=["test"],
            kb_lookup_terms=["shell injection", "command injection"],
            attack_path=["Attacker submits PR with malicious title"],
            impact=["arbitrary_code_execution"],
        )
        query = build_attack_query_for_threat_model(model)
        assert "injection" in query.lower()
        assert len(query) > 20

    def test_build_attack_query_for_workflow(self):
        from kb.retrieval import build_attack_query_for_workflow
        wf = _make_workflow("""
name: pr
on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
""")
        query = build_attack_query_for_workflow(wf)
        assert "injection" in query.lower() or "shell" in query.lower() or "pull_request_target" in query.lower()


# ---------------------------------------------------------------------------
# LLM analyst prompt building
# ---------------------------------------------------------------------------

class TestLLMAnalyst:
    def test_build_prompt_contains_repo_and_yaml(self):
        from kb.llm_analyst import LLMAnalystConfig, LLMThreatAnalyst
        config = LLMAnalystConfig(provider="mock")
        analyst = LLMThreatAnalyst(config)

        wf = _make_workflow("""
name: ci
on: push
permissions:
  contents: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo test
""")
        models = generate_threat_models(wf)
        repo_models = {wf.relative_path: models}
        summary = summarize_repo_threat_models(repo_models)

        prompt = analyst._build_prompt("test/repo", repo_models, summary, [wf])
        assert "test/repo" in prompt
        assert len(prompt) > 100
        # Should contain reconstructed YAML
        assert "```yaml" in prompt
        assert "actions/checkout@v4" in prompt

    def test_build_prompt_groups_findings(self):
        from kb.llm_analyst import LLMAnalystConfig, LLMThreatAnalyst
        config = LLMAnalystConfig(provider="mock")
        analyst = LLMThreatAnalyst(config)

        wf = _make_workflow("""
name: release
on: push
permissions:
  contents: write
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - run: npm publish
        env:
          TOKEN: ${{ secrets.NPM_TOKEN }}
""")
        models = generate_threat_models(wf)
        repo_models = {wf.relative_path: models}
        summary = summarize_repo_threat_models(repo_models)

        prompt = analyst._build_prompt("test/repo", repo_models, summary, [wf])
        # Should have grouped section headers, not 30+ individual pattern headers
        section_count = prompt.count("### [")
        assert section_count < len(models), f"Expected grouped findings, got {section_count} sections for {len(models)} models"

    def test_build_prompt_labels_infrastructure_patterns(self):
        from kb.llm_analyst import LLMAnalystConfig, LLMThreatAnalyst
        config = LLMAnalystConfig(provider="mock")
        analyst = LLMThreatAnalyst(config)

        wf = _make_workflow("""
name: ci
on: push
permissions:
  contents: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo ${{ secrets.TOKEN }}
""")
        models = generate_threat_models(wf)
        repo_models = {wf.relative_path: models}
        summary = summarize_repo_threat_models(repo_models)

        prompt = analyst._build_prompt("test/repo", repo_models, summary, [wf])
        # Infrastructure patterns should be labeled
        if "central_ci_secret_store_compromise" in prompt:
            assert "INFRASTRUCTURE-LEVEL" in prompt

    def test_build_prompt_excludes_synthetic_kb(self):
        from kb.llm_analyst import LLMAnalystConfig, LLMThreatAnalyst
        from pathlib import Path
        from kb.chroma_store import AttackKnowledgeBase, load_attack_cases
        config = LLMAnalystConfig(provider="mock")
        analyst = LLMThreatAnalyst(config)

        kb = AttackKnowledgeBase(persist_dir=Path("/tmp/test_kb_synth"))
        cases = load_attack_cases(Path(__file__).parent.parent / "data" / "attack_cases.sample.json")
        kb.upsert_cases(cases)

        wf = _make_workflow("""
name: ci
on: push
permissions:
  contents: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - run: npm test
""")
        models = generate_threat_models(wf, kb=kb)
        repo_models = {wf.relative_path: models}
        summary = summarize_repo_threat_models(repo_models)

        prompt = analyst._build_prompt("test/repo", repo_models, summary, [wf])
        # Synthetic entries should be filtered from prompt
        assert "[Synthetic]" not in prompt

    def test_parse_response_new_format(self):
        from kb.llm_analyst import LLMAnalystConfig, LLMThreatAnalyst
        config = LLMAnalystConfig(provider="mock")
        analyst = LLMThreatAnalyst(config)

        raw = json.dumps({
            "executive_summary": "This repo has critical issues.",
            "findings": [
                {
                    "title": "Mutable action refs",
                    "severity": "high",
                    "workflow_path": "ci.yml",
                    "description": "Uses unpinned actions",
                    "exploitability": "Medium - requires upstream compromise",
                    "evidence": ["uses: actions/checkout@v3"],
                    "remediation": "Pin to SHA",
                    "related_incidents": ["reviewdog 2025"],
                    "false_positive_notes": "actions/checkout is GitHub-owned"
                },
            ],
            "workflow_insights": [
                {"workflow_path": "ci.yml", "risk_level": "high", "insight": "Uses mutable refs"},
            ],
        })
        result = analyst._parse_response(raw)
        assert result.repo_analysis == "This repo has critical issues."
        assert len(result.findings) == 1
        assert result.findings[0].title == "Mutable action refs"
        assert result.findings[0].exploitability == "Medium - requires upstream compromise"
        assert len(result.workflow_insights) == 1
        assert result.workflow_insights[0].risk_level == "high"

    def test_parse_response_old_format_compat(self):
        from kb.llm_analyst import LLMAnalystConfig, LLMThreatAnalyst
        config = LLMAnalystConfig(provider="mock")
        analyst = LLMThreatAnalyst(config)

        raw = json.dumps({
            "repo_analysis": "Old format analysis.",
            "workflow_insights": [
                {"workflow_path": "ci.yml", "insight": "Uses mutable refs"},
            ],
        })
        result = analyst._parse_response(raw)
        assert result.repo_analysis == "Old format analysis."
        assert len(result.workflow_insights) == 1

    def test_parse_response_markdown_wrapped(self):
        from kb.llm_analyst import LLMAnalystConfig, LLMThreatAnalyst
        config = LLMAnalystConfig(provider="mock")
        analyst = LLMThreatAnalyst(config)

        raw = '```json\n{"executive_summary": "test", "findings": [], "workflow_insights": []}\n```'
        result = analyst._parse_response(raw)
        assert result.repo_analysis == "test"

    def test_parse_response_plain_text(self):
        from kb.llm_analyst import LLMAnalystConfig, LLMThreatAnalyst
        config = LLMAnalystConfig(provider="mock")
        analyst = LLMThreatAnalyst(config)

        result = analyst._parse_response("This is plain text analysis.")
        assert result.repo_analysis == "This is plain text analysis."
        assert result.workflow_insights == []
