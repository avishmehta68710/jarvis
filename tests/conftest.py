"""Shared test infrastructure for parametric attack scenario testing.

Provides:
- AttackScenario dataclass — specifies trigger, tainted source, sink, and expected outcomes
- generate_workflow_yaml() — builds a minimal YAML dict for a given scenario
- run_pipeline() — parses YAML, extracts facts, generates threat models
- PipelineResult — holds results with helper accessors
- assert_patterns_fired() / assert_patterns_absent() — assertion helpers
- no_network autouse fixture — mocks dep_resolver to prevent GitHub API calls
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from graph.parser.workflow_parser import parse_workflow_data
from kb.threat_modeling import (
    SecurityFacts,
    ThreatModel,
    extract_security_facts,
    generate_threat_models,
)


# ---------------------------------------------------------------------------
# AttackScenario dataclass
# ---------------------------------------------------------------------------

@dataclass
class AttackScenario:
    """Specification of an attack scenario to generate and test."""
    name: str
    trigger: str                        # e.g. "pull_request_target", "issue_comment"
    tainted_source: str                 # e.g. "github.head_ref", "github.event.comment.body"
    sink: str                           # "shell", "github_script", "env", "uses_ref", "if_condition", "with_input"
    permissions: dict[str, str]         # e.g. {"contents": "write"}
    expected_patterns: list[str]        # pattern_ids that MUST fire
    forbidden_patterns: list[str]       # pattern_ids that must NOT fire
    expected_tier: str                  # tier for the primary expected pattern
    expected_severity: str              # severity for the primary expected pattern
    expected_facts: dict[str, bool] = field(default_factory=dict)  # optional SecurityFacts assertions
    description: str = ""


# ---------------------------------------------------------------------------
# YAML workflow generator
# ---------------------------------------------------------------------------

def generate_workflow_yaml(scenario: AttackScenario) -> dict[str, Any]:
    """Build a minimal GitHub Actions YAML dict for the given attack scenario.

    Produces a workflow with a single job and a single step that places
    `${{ tainted_source }}` in the specified sink location.
    """
    src = scenario.tainted_source  # e.g. "github.head_ref"
    expr = f"${{{{ {src} }}}}"    # e.g. "${{ github.head_ref }}"

    # Build the trigger block
    on_block: Any
    if scenario.trigger == "schedule":
        on_block = {"schedule": [{"cron": "0 0 * * *"}]}
    elif scenario.trigger in ("pull_request_target", "pull_request", "push",
                               "issue_comment", "workflow_run", "workflow_dispatch",
                               "release", "repository_dispatch"):
        on_block = {scenario.trigger: {}}
    else:
        on_block = {scenario.trigger: {}}

    # Build the step(s) based on the sink type
    steps: list[dict[str, Any]]

    if scenario.sink == "shell":
        steps = [{"name": "test-step", "run": f"echo {expr}"}]

    elif scenario.sink == "github_script":
        steps = [{
            "name": "test-step",
            "uses": "actions/github-script@v7",
            "with": {
                "github-token": "${{ secrets.GITHUB_TOKEN }}",
                "script": f'github.rest.issues.createComment({{body: "{expr}"}})',
            },
        }]

    elif scenario.sink == "env":
        # Write tainted value into step-level env, then echo to GITHUB_ENV
        steps = [{
            "name": "test-step",
            "env": {"TAINTED_VAR": expr},
            "run": 'echo "TAINTED_VAR=$TAINTED_VAR" >> $GITHUB_ENV',
        }]

    elif scenario.sink == "uses_ref":
        # Dynamic uses: reference with tainted expression in the ref portion
        steps = [{
            "name": "test-step",
            "uses": f"some-org/some-action@{expr}",
        }]

    elif scenario.sink == "if_condition":
        # Tainted expression in if: condition; step also has a run so it's meaningful
        steps = [{
            "name": "test-step",
            "if": f"{expr} == 'bot'",
            "run": "echo privileged",
        }]

    elif scenario.sink == "with_input":
        steps = [{
            "name": "test-step",
            "uses": "some-org/some-action@v1",
            "with": {"input-value": expr},
        }]

    else:
        raise ValueError(f"Unknown sink type: {scenario.sink!r}")

    # Compose the full workflow dict
    workflow: dict[str, Any] = {
        "name": f"test-{scenario.name}",
        "on": on_block,
        "permissions": scenario.permissions,
        "jobs": {
            "test-job": {
                "runs-on": "ubuntu-latest",
                "steps": steps,
            }
        },
    }
    return workflow


# ---------------------------------------------------------------------------
# PipelineResult
# ---------------------------------------------------------------------------

@dataclass
class PipelineResult:
    """Holds the full output of running the analysis pipeline on a scenario."""
    scenario: AttackScenario
    workflow: Any          # ParsedWorkflow
    facts: SecurityFacts
    models: list[ThreatModel]

    def pattern_ids(self) -> set[str]:
        return {m.pattern_id for m in self.models}

    def get_model(self, pattern_id: str) -> ThreatModel | None:
        for m in self.models:
            if m.pattern_id == pattern_id:
                return m
        return None

    def tier_for(self, pattern_id: str) -> str | None:
        m = self.get_model(pattern_id)
        return m.tier if m else None

    def severity_for(self, pattern_id: str) -> str | None:
        m = self.get_model(pattern_id)
        return m.severity if m else None

    def summary(self) -> str:
        lines = [f"Scenario: {self.scenario.name}"]
        for m in sorted(self.models, key=lambda x: x.pattern_id):
            lines.append(f"  {m.pattern_id:55s} tier={m.tier:15s} sev={m.severity}")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Pipeline runner
# ---------------------------------------------------------------------------

def run_pipeline(scenario: AttackScenario) -> PipelineResult:
    """Generate YAML for the scenario, parse it, extract facts, and match patterns."""
    yaml_dict = generate_workflow_yaml(scenario)
    workflow = parse_workflow_data(yaml_dict, Path(f"test-{scenario.name}.yml"))
    facts = extract_security_facts(workflow)
    models = generate_threat_models(workflow)
    return PipelineResult(scenario=scenario, workflow=workflow, facts=facts, models=models)


# ---------------------------------------------------------------------------
# Assertion helpers
# ---------------------------------------------------------------------------

def assert_patterns_fired(result: PipelineResult, expected: list[str]) -> None:
    """Assert that all expected pattern_ids appear in the result's matched models."""
    fired = result.pattern_ids()
    missing = [p for p in expected if p not in fired]
    if missing:
        raise AssertionError(
            f"Expected patterns did not fire for scenario '{result.scenario.name}':\n"
            f"  Missing: {missing}\n"
            f"  Fired:   {sorted(fired)}\n\n"
            f"{result.summary()}"
        )


def assert_patterns_absent(result: PipelineResult, forbidden: list[str]) -> None:
    """Assert that none of the forbidden pattern_ids appear in the result."""
    fired = result.pattern_ids()
    unexpected = [p for p in forbidden if p in fired]
    if unexpected:
        raise AssertionError(
            f"Forbidden patterns fired for scenario '{result.scenario.name}':\n"
            f"  Unexpected: {unexpected}\n"
            f"  All fired:  {sorted(fired)}\n\n"
            f"{result.summary()}"
        )


def assert_tier(result: PipelineResult, pattern_id: str, expected_tier: str) -> None:
    actual = result.tier_for(pattern_id)
    if actual is None:
        raise AssertionError(
            f"Pattern '{pattern_id}' did not fire for scenario '{result.scenario.name}'.\n"
            f"Fired patterns: {sorted(result.pattern_ids())}"
        )
    assert actual == expected_tier, (
        f"Tier mismatch for '{pattern_id}' in scenario '{result.scenario.name}':\n"
        f"  Expected: {expected_tier}\n"
        f"  Actual:   {actual}\n"
        f"  SecurityFacts.external_attacker_can_trigger = {result.facts.external_attacker_can_trigger}\n"
        f"  SecurityFacts.has_write_token = {result.facts.has_write_token}\n"
        f"  SecurityFacts.dangerous_trigger = {result.facts.dangerous_trigger}"
    )


def assert_severity(result: PipelineResult, pattern_id: str, expected_severity: str) -> None:
    actual = result.severity_for(pattern_id)
    if actual is None:
        raise AssertionError(
            f"Pattern '{pattern_id}' did not fire for scenario '{result.scenario.name}'.\n"
            f"Fired patterns: {sorted(result.pattern_ids())}"
        )
    assert actual == expected_severity, (
        f"Severity mismatch for '{pattern_id}' in scenario '{result.scenario.name}':\n"
        f"  Expected: {expected_severity}\n"
        f"  Actual:   {actual}\n"
        f"  SecurityFacts.external_attacker_can_trigger = {result.facts.external_attacker_can_trigger}"
    )


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Prevent any real GitHub API calls during tests.

    dep_resolver.fetch_action_definition and fetch_reusable_workflow_definition
    are called by threat_modeling._load_remote_action_metadata /
    _load_remote_reusable_workflow when a step uses an external action.
    Patching them to return None keeps all code paths valid without network access.
    Also clears the LRU caches so previous calls don't bleed between tests.
    """
    import kb.threat_modeling as tm

    monkeypatch.setattr(
        "graph.parser.dep_resolver.fetch_action_definition",
        lambda *a, **kw: None,
    )
    monkeypatch.setattr(
        "graph.parser.dep_resolver.fetch_reusable_workflow_definition",
        lambda *a, **kw: None,
    )
    # Clear LRU caches so monkeypatches take effect
    tm._load_remote_action_metadata.cache_clear()
    tm._load_remote_reusable_workflow.cache_clear()
    yield
    tm._load_remote_action_metadata.cache_clear()
    tm._load_remote_reusable_workflow.cache_clear()
