"""Unit tests for SecurityFacts field population.

For each tainted_source/sink combination, generates a minimal workflow,
runs extract_security_facts(), and asserts specific boolean fields are
set correctly. These tests validate the parser → fact extractor pipeline
independently of pattern matching.
"""
import pytest
from pathlib import Path

from graph.parser.workflow_parser import parse_workflow_data
from kb.threat_modeling import extract_security_facts

from tests.conftest import AttackScenario, generate_workflow_yaml, run_pipeline


def _facts_for(trigger: str, tainted_source: str, sink: str, permissions=None):
    """Helper: build a scenario, parse it, and return the SecurityFacts."""
    scenario = AttackScenario(
        name=f"fact_test_{trigger}_{sink}",
        trigger=trigger,
        tainted_source=tainted_source,
        sink=sink,
        permissions=permissions or {"contents": "write"},
        expected_patterns=[],
        forbidden_patterns=[],
        expected_tier="",
        expected_severity="",
    )
    result = run_pipeline(scenario)
    return result.facts


class TestPerVariablePerSinkFacts:
    """Verify each of the 17 SecurityFacts Domain 8 boolean fields is populated correctly."""

    @pytest.mark.fact_extraction
    def test_head_ref_in_shell(self):
        f = _facts_for("pull_request_target", "github.head_ref", "shell")
        assert f.head_ref_in_shell is True
        assert f.pr_title_in_shell is False
        assert f.pr_body_in_shell is False
        assert f.comment_body_in_shell is False

    @pytest.mark.fact_extraction
    def test_head_ref_in_env(self):
        f = _facts_for("pull_request_target", "github.head_ref", "env")
        assert f.head_ref_in_env is True
        assert f.head_ref_in_shell is False

    @pytest.mark.fact_extraction
    def test_pr_title_in_shell(self):
        f = _facts_for("pull_request_target", "github.event.pull_request.title", "shell")
        assert f.pr_title_in_shell is True
        assert f.pr_body_in_shell is False
        assert f.head_ref_in_shell is False

    @pytest.mark.fact_extraction
    def test_pr_title_in_github_script(self):
        f = _facts_for("pull_request_target", "github.event.pull_request.title", "github_script")
        assert f.pr_title_in_github_script is True
        assert f.pr_body_in_github_script is False
        assert f.pr_title_in_shell is False

    @pytest.mark.fact_extraction
    def test_pr_title_in_env(self):
        f = _facts_for("pull_request_target", "github.event.pull_request.title", "env")
        assert f.pr_title_in_env is True
        assert f.pr_body_in_env is False

    @pytest.mark.fact_extraction
    def test_pr_body_in_shell(self):
        f = _facts_for("pull_request_target", "github.event.pull_request.body", "shell")
        assert f.pr_body_in_shell is True
        assert f.pr_title_in_shell is False

    @pytest.mark.fact_extraction
    def test_pr_body_in_github_script(self):
        f = _facts_for("pull_request_target", "github.event.pull_request.body", "github_script")
        assert f.pr_body_in_github_script is True
        assert f.pr_title_in_github_script is False
        assert f.pr_body_in_shell is False
        # Generic fact should also fire
        assert f.insecure_github_script_usage is True

    @pytest.mark.fact_extraction
    def test_pr_body_in_env(self):
        f = _facts_for("pull_request_target", "github.event.pull_request.body", "env")
        assert f.pr_body_in_env is True
        assert f.pr_title_in_env is False
        # Generic env fact should also fire
        assert f.attacker_controlled_input_to_env_or_output is True

    @pytest.mark.fact_extraction
    def test_comment_body_in_shell(self):
        f = _facts_for("issue_comment", "github.event.comment.body", "shell")
        assert f.comment_body_in_shell is True
        assert f.issue_body_in_shell is False
        assert f.pr_body_in_shell is False

    @pytest.mark.fact_extraction
    def test_comment_body_in_github_script(self):
        f = _facts_for("issue_comment", "github.event.comment.body", "github_script")
        assert f.comment_body_in_github_script is True
        assert f.comment_body_in_shell is False

    @pytest.mark.fact_extraction
    def test_issue_body_in_shell(self):
        f = _facts_for("issue_comment", "github.event.issue.body", "shell")
        assert f.issue_body_in_shell is True
        assert f.comment_body_in_shell is False

    @pytest.mark.fact_extraction
    def test_issue_body_in_github_script(self):
        f = _facts_for("issue_comment", "github.event.issue.body", "github_script")
        assert f.issue_body_in_github_script is True
        assert f.comment_body_in_github_script is False

    @pytest.mark.fact_extraction
    def test_actor_in_shell(self):
        f = _facts_for("pull_request_target", "github.actor", "shell")
        assert f.actor_in_shell is True
        assert f.head_ref_in_shell is False

    @pytest.mark.fact_extraction
    def test_client_payload_in_shell(self):
        f = _facts_for("repository_dispatch", "github.event.client_payload.action", "shell")
        assert f.client_payload_in_shell is True
        assert f.pr_body_in_shell is False

    @pytest.mark.fact_extraction
    def test_tainted_input_in_uses_ref(self):
        f = _facts_for("pull_request_target", "github.head_ref", "uses_ref")
        assert f.tainted_input_in_uses_ref is True
        assert f.head_ref_in_shell is False

    @pytest.mark.fact_extraction
    def test_tainted_input_in_if_condition(self):
        f = _facts_for("pull_request_target", "github.event.pull_request.title", "if_condition")
        assert f.tainted_input_in_if_condition is True
        assert f.pr_title_in_shell is False

    @pytest.mark.fact_extraction
    def test_tainted_input_in_with_input(self):
        f = _facts_for("pull_request_target", "github.head_ref", "with_input")
        assert f.tainted_input_in_with_input is True
        assert f.head_ref_in_shell is False


class TestPrVariableSinkPairs:
    """Verify pr_variable_sink_pairs contains the expected group:sink_key entries."""

    @pytest.mark.fact_extraction
    def test_head_ref_run_pair(self):
        f = _facts_for("pull_request_target", "github.head_ref", "shell")
        assert "head_ref:run" in f.pr_variable_sink_pairs

    @pytest.mark.fact_extraction
    def test_pr_body_github_script_pair(self):
        f = _facts_for("pull_request_target", "github.event.pull_request.body", "github_script")
        assert "pr_body:github_script" in f.pr_variable_sink_pairs

    @pytest.mark.fact_extraction
    def test_pr_body_env_pair(self):
        f = _facts_for("pull_request_target", "github.event.pull_request.body", "env")
        assert "pr_body:env" in f.pr_variable_sink_pairs

    @pytest.mark.fact_extraction
    def test_comment_body_run_pair(self):
        f = _facts_for("issue_comment", "github.event.comment.body", "shell")
        assert "comment_body:run" in f.pr_variable_sink_pairs

    @pytest.mark.fact_extraction
    def test_no_false_positive_pair(self):
        """A workflow with no tainted input should produce an empty pr_variable_sink_pairs."""
        raw = {
            "name": "clean",
            "on": {"push": {}},
            "jobs": {"j": {"runs-on": "ubuntu-latest", "steps": [{"run": "echo hello"}]}},
        }
        wf = parse_workflow_data(raw, Path("clean.yml"))
        f = extract_security_facts(wf)
        assert len(f.pr_variable_sink_pairs) == 0


class TestExternalAttackerCanTrigger:
    """Verify external_attacker_can_trigger is set correctly based on trigger type."""

    @pytest.mark.fact_extraction
    @pytest.mark.parametrize("trigger,expected", [
        ("pull_request_target", True),
        ("issue_comment", True),
        ("workflow_run", True),
        ("pull_request", False),
        ("push", False),
        ("workflow_dispatch", False),
        ("release", False),
        ("schedule", False),
    ])
    def test_external_attacker_can_trigger(self, trigger: str, expected: bool):
        f = _facts_for(trigger, "github.head_ref", "shell")
        assert f.external_attacker_can_trigger is expected, (
            f"trigger={trigger}: expected external_attacker_can_trigger={expected} "
            f"but got {f.external_attacker_can_trigger}"
        )

    @pytest.mark.fact_extraction
    def test_mixed_triggers_prt_and_push(self):
        """When pull_request_target and push are both present, external_attacker_can_trigger=True."""
        raw = {
            "name": "mixed",
            "on": {"pull_request_target": {}, "push": {}},
            "jobs": {"j": {"runs-on": "ubuntu-latest", "steps": [{"run": "echo hi"}]}},
        }
        wf = parse_workflow_data(raw, Path("mixed.yml"))
        f = extract_security_facts(wf)
        assert f.external_attacker_can_trigger is True


class TestGenericInjectionFacts:
    """Generic injection facts (pre-Domain 8) still fire correctly alongside the new facts."""

    @pytest.mark.fact_extraction
    def test_attacker_controlled_input_to_shell_fires_with_head_ref(self):
        f = _facts_for("pull_request_target", "github.head_ref", "shell")
        assert f.attacker_controlled_input_to_shell is True

    @pytest.mark.fact_extraction
    def test_attacker_controlled_input_to_shell_fires_with_pr_title(self):
        f = _facts_for("pull_request_target", "github.event.pull_request.title", "shell")
        assert f.attacker_controlled_input_to_shell is True

    @pytest.mark.fact_extraction
    def test_insecure_github_script_fires_with_pr_body(self):
        f = _facts_for("pull_request_target", "github.event.pull_request.body", "github_script")
        assert f.insecure_github_script_usage is True

    @pytest.mark.fact_extraction
    def test_clean_workflow_has_no_injection_facts(self):
        """A clean workflow with no tainted inputs must not set any Domain 8 injection facts."""
        raw = {
            "name": "clean",
            "on": {"pull_request_target": {}},
            "permissions": {"contents": "write"},
            "jobs": {"j": {"runs-on": "ubuntu-latest", "steps": [{"run": "echo hello"}]}},
        }
        wf = parse_workflow_data(raw, Path("clean.yml"))
        f = extract_security_facts(wf)
        domain8_bools = [
            f.head_ref_in_shell, f.head_ref_in_env,
            f.pr_title_in_shell, f.pr_title_in_github_script, f.pr_title_in_env,
            f.pr_body_in_shell, f.pr_body_in_github_script, f.pr_body_in_env,
            f.comment_body_in_shell, f.comment_body_in_github_script,
            f.issue_body_in_shell, f.issue_body_in_github_script,
            f.actor_in_shell, f.client_payload_in_shell,
            f.tainted_input_in_uses_ref, f.tainted_input_in_if_condition,
            f.tainted_input_in_with_input,
        ]
        assert not any(domain8_bools), (
            f"Clean workflow unexpectedly set Domain 8 injection facts: "
            f"{[name for name, val in zip(['head_ref_in_shell','head_ref_in_env','pr_title_in_shell','pr_title_in_github_script','pr_title_in_env','pr_body_in_shell','pr_body_in_github_script','pr_body_in_env','comment_body_in_shell','comment_body_in_github_script','issue_body_in_shell','issue_body_in_github_script','actor_in_shell','client_payload_in_shell','tainted_input_in_uses_ref','tainted_input_in_if_condition','tainted_input_in_with_input'], domain8_bools) if val]}"
        )
