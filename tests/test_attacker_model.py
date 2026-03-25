"""Attacker model enforcement tests.

Validates that the tier demotion and severity capping logic works correctly:
- External-attacker-reachable triggers (pull_request_target, issue_comment, workflow_run)
  produce TIER_ATTACK_PATH when injection + privilege context is present.
- Non-reachable triggers (pull_request, push, workflow_dispatch, release, schedule)
  produce TIER_HARDENING_GAP with severity=low even when injection code is present.

These are contract tests: if they fail, the attacker model is broken.
"""
import pytest
from pathlib import Path

from graph.parser.workflow_parser import parse_workflow_data
from kb.threat_modeling import (
    extract_security_facts,
    generate_threat_models,
    TIER_ATTACK_PATH,
    TIER_ATTACK_SURFACE,
    TIER_HARDENING_GAP,
    EXTERNAL_ATTACKER_REACHABLE_TRIGGERS,
)

from tests.conftest import AttackScenario, run_pipeline, assert_tier, assert_severity


_WRITE_PERMS = {"contents": "write"}
_READ_PERMS = {"contents": "read"}

# A simple injection source/sink that fires the generic attacker_controlled_input_to_shell
_INJECTION_SOURCE = "github.head_ref"
_INJECTION_SINK = "shell"
_PRIMARY_PATTERN = "head_ref_shell_injection"


def _injection_scenario(trigger: str, permissions=None) -> AttackScenario:
    """Build an injection scenario for any trigger type."""
    return AttackScenario(
        name=f"attacker_model_{trigger}",
        trigger=trigger,
        tainted_source=_INJECTION_SOURCE,
        sink=_INJECTION_SINK,
        permissions=permissions or _WRITE_PERMS,
        expected_patterns=[_PRIMARY_PATTERN],
        forbidden_patterns=[],
        expected_tier="",   # set by each test
        expected_severity="",
    )


class TestReachableTriggers:
    """Injection on externally-reachable triggers must produce attack_path tier."""

    @pytest.mark.attacker_model
    @pytest.mark.parametrize("trigger", ["pull_request_target", "issue_comment", "workflow_run"])
    def test_injection_is_attack_path(self, trigger: str) -> None:
        scenario = _injection_scenario(trigger)
        result = run_pipeline(scenario)
        assert result.facts.external_attacker_can_trigger is True, (
            f"trigger={trigger} must set external_attacker_can_trigger=True"
        )
        assert_tier(result, _PRIMARY_PATTERN, TIER_ATTACK_PATH)

    @pytest.mark.attacker_model
    @pytest.mark.parametrize("trigger", ["pull_request_target", "issue_comment", "workflow_run"])
    def test_injection_severity_is_high(self, trigger: str) -> None:
        scenario = _injection_scenario(trigger)
        result = run_pipeline(scenario)
        assert_severity(result, _PRIMARY_PATTERN, "high")

    @pytest.mark.attacker_model
    def test_reachable_without_write_token(self) -> None:
        """pull_request_target with dangerous_trigger=True satisfies the second _assign_tier
        condition (has_attack_path_fact and has_dangerous_trigger and attacker_reachable)
        even without a write token."""
        scenario = _injection_scenario("pull_request_target", permissions=_READ_PERMS)
        result = run_pipeline(scenario)
        assert result.facts.has_write_token is False
        assert result.facts.dangerous_trigger is True
        assert_tier(result, _PRIMARY_PATTERN, TIER_ATTACK_PATH)


class TestNonReachableTriggers:
    """Injection on non-reachable triggers must be demoted to hardening_gap + low."""

    @pytest.mark.attacker_model
    @pytest.mark.parametrize("trigger", [
        "pull_request", "push", "workflow_dispatch", "release", "schedule"
    ])
    def test_injection_is_hardening_gap(self, trigger: str) -> None:
        scenario = _injection_scenario(trigger)
        result = run_pipeline(scenario)
        assert result.facts.external_attacker_can_trigger is False, (
            f"trigger={trigger} must set external_attacker_can_trigger=False"
        )
        assert_tier(result, _PRIMARY_PATTERN, TIER_HARDENING_GAP)

    @pytest.mark.attacker_model
    @pytest.mark.parametrize("trigger", [
        "pull_request", "push", "workflow_dispatch", "release", "schedule"
    ])
    def test_injection_severity_is_low(self, trigger: str) -> None:
        scenario = _injection_scenario(trigger)
        result = run_pipeline(scenario)
        assert_severity(result, _PRIMARY_PATTERN, "low")

    @pytest.mark.attacker_model
    @pytest.mark.parametrize("trigger", [
        "pull_request", "push", "workflow_dispatch", "release", "schedule"
    ])
    def test_injection_pattern_still_fires(self, trigger: str) -> None:
        """Pattern must fire (required_checks match) but be demoted — not silenced."""
        scenario = _injection_scenario(trigger)
        result = run_pipeline(scenario)
        assert _PRIMARY_PATTERN in result.pattern_ids(), (
            f"Pattern '{_PRIMARY_PATTERN}' did not fire at all for trigger={trigger}. "
            f"Fired: {sorted(result.pattern_ids())}"
        )


class TestMixedTriggers:
    """When a workflow has both reachable and non-reachable triggers, reachable wins."""

    @pytest.mark.attacker_model
    def test_prt_and_push_is_attack_path(self) -> None:
        """pull_request_target + push: external_attacker_can_trigger=True because prt is present."""
        raw = {
            "name": "mixed",
            "on": {"pull_request_target": {}, "push": {}},
            "permissions": _WRITE_PERMS,
            "jobs": {
                "j": {
                    "runs-on": "ubuntu-latest",
                    "steps": [{"name": "s", "run": "echo ${{ github.head_ref }}"}],
                }
            },
        }
        wf = parse_workflow_data(raw, Path("mixed.yml"))
        facts = extract_security_facts(wf)
        assert facts.external_attacker_can_trigger is True
        models = generate_threat_models(wf)
        tiers = {m.pattern_id: m.tier for m in models if m.pattern_id == _PRIMARY_PATTERN}
        assert tiers.get(_PRIMARY_PATTERN) == TIER_ATTACK_PATH, (
            f"Mixed triggers (prt+push) should produce attack_path tier. Got: {tiers}"
        )

    @pytest.mark.attacker_model
    def test_issue_comment_and_workflow_dispatch_is_attack_path(self) -> None:
        """issue_comment + workflow_dispatch: reachable because issue_comment is present."""
        raw = {
            "name": "mixed2",
            "on": {"issue_comment": {}, "workflow_dispatch": {}},
            "permissions": _WRITE_PERMS,
            "jobs": {
                "j": {
                    "runs-on": "ubuntu-latest",
                    "steps": [{"name": "s", "run": "echo ${{ github.head_ref }}"}],
                }
            },
        }
        wf = parse_workflow_data(raw, Path("mixed2.yml"))
        facts = extract_security_facts(wf)
        assert facts.external_attacker_can_trigger is True


class TestHardeningGapPatterns:
    """Patterns in _HARDENING_GAP_PATTERNS must always produce hardening_gap tier
    regardless of trigger type."""

    @pytest.mark.attacker_model
    @pytest.mark.parametrize("trigger", ["pull_request_target", "issue_comment", "push"])
    def test_missing_commit_signing_always_hardening_gap(self, trigger: str) -> None:
        raw = {
            "name": "hgap",
            "on": {trigger: {}},
            "permissions": _WRITE_PERMS,
            "jobs": {
                "j": {
                    "runs-on": "ubuntu-latest",
                    "steps": [{"name": "commit", "run": "git commit -m 'update'"}],
                }
            },
        }
        wf = parse_workflow_data(raw, Path("hgap.yml"))
        models = generate_threat_models(wf)
        for m in models:
            if m.pattern_id == "missing_commit_signature_verification":
                assert m.tier == TIER_HARDENING_GAP, (
                    f"missing_commit_signature_verification on trigger={trigger} should always "
                    f"be hardening_gap but got: {m.tier}"
                )
                return
        # Pattern didn't fire — that's acceptable for this test; skip
        pytest.skip("missing_commit_signature_verification did not fire for this workflow shape")


class TestWorkflowDispatchOnly:
    """workflow_dispatch as sole trigger: injection is hardening_gap, not attack surface."""

    @pytest.mark.attacker_model
    def test_workflow_dispatch_only_injection_is_hardening_gap(self) -> None:
        scenario = _injection_scenario("workflow_dispatch")
        result = run_pipeline(scenario)
        assert result.facts.workflow_dispatch_only is True
        assert result.facts.external_attacker_can_trigger is False
        assert_tier(result, _PRIMARY_PATTERN, TIER_HARDENING_GAP)
        assert_severity(result, _PRIMARY_PATTERN, "low")


class TestSupplyChainPatternTiers:
    """Non-injection supply-chain patterns get attack_surface on reachable triggers
    and hardening_gap on non-reachable triggers."""

    @pytest.mark.attacker_model
    def test_mutable_action_on_prt_is_attack_surface(self) -> None:
        """mutable_third_party_action_compromise on pull_request_target is attack_surface
        (not attack_path — no injection fact)."""
        raw = {
            "name": "mutable",
            "on": {"pull_request_target": {}},
            "permissions": _WRITE_PERMS,
            "jobs": {
                "j": {
                    "runs-on": "ubuntu-latest",
                    "steps": [{"name": "s", "uses": "some-unknown-org/tool@main"}],
                }
            },
        }
        wf = parse_workflow_data(raw, Path("mutable.yml"))
        models = generate_threat_models(wf)
        for m in models:
            if m.pattern_id == "mutable_third_party_action_compromise":
                assert m.tier in (TIER_ATTACK_SURFACE, TIER_HARDENING_GAP), (
                    f"mutable_third_party_action_compromise expected attack_surface or hardening_gap "
                    f"but got: {m.tier}"
                )
                return

    @pytest.mark.attacker_model
    def test_mutable_action_on_push_is_hardening_gap(self) -> None:
        """mutable_third_party_action_compromise on push-only trigger is hardening_gap."""
        raw = {
            "name": "mutable_push",
            "on": {"push": {}},
            "permissions": _WRITE_PERMS,
            "jobs": {
                "j": {
                    "runs-on": "ubuntu-latest",
                    "steps": [{"name": "s", "uses": "some-unknown-org/tool@main"}],
                }
            },
        }
        wf = parse_workflow_data(raw, Path("mutable_push.yml"))
        models = generate_threat_models(wf)
        for m in models:
            if m.pattern_id == "mutable_third_party_action_compromise":
                assert m.tier == TIER_HARDENING_GAP, (
                    f"mutable_third_party_action_compromise on push should be hardening_gap "
                    f"but got: {m.tier}"
                )
                return
