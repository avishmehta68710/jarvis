"""Parametric end-to-end attack scenario tests.

For each scenario, generates a minimal GitHub Actions workflow YAML, runs it through
the full analysis pipeline, and asserts that the expected threat patterns fire with
the correct tier and severity.

Test classes:
  TestDomain8PositiveCases     — each of the 8 new PR-variable injection patterns
  TestAttackerModelDemotion    — same injections on non-reachable triggers → hardening_gap + low
  TestCrossVariableMatrix      — all 14 entries in _VAR_SINK_FACT_MAP verified end-to-end
  TestGenericInjectionPatterns — the 4 pre-existing generic injection patterns still fire
"""
import pytest

from tests.conftest import (
    AttackScenario,
    PipelineResult,
    run_pipeline,
    assert_patterns_fired,
    assert_patterns_absent,
    assert_tier,
    assert_severity,
)

# ---------------------------------------------------------------------------
# Scenario definitions
# ---------------------------------------------------------------------------

_WRITE_PERMS = {"contents": "write"}
_READ_PERMS = {"contents": "read"}


# --- Domain 8: positive cases on externally-reachable triggers ---
DOMAIN8_POSITIVE_SCENARIOS = [
    AttackScenario(
        name="head_ref_shell_prt",
        trigger="pull_request_target",
        tainted_source="github.head_ref",
        sink="shell",
        permissions=_WRITE_PERMS,
        expected_patterns=["head_ref_shell_injection"],
        forbidden_patterns=[],
        expected_tier="attack_path",
        expected_severity="high",
        description="github.head_ref in shell on pull_request_target → attack_path/high",
    ),
    AttackScenario(
        name="pr_title_shell_prt",
        trigger="pull_request_target",
        tainted_source="github.event.pull_request.title",
        sink="shell",
        permissions=_WRITE_PERMS,
        expected_patterns=["pr_title_shell_injection"],
        forbidden_patterns=[],
        expected_tier="attack_path",
        expected_severity="high",
        description="PR title in shell on pull_request_target → attack_path/high",
    ),
    AttackScenario(
        name="pr_body_github_script_prt",
        trigger="pull_request_target",
        tainted_source="github.event.pull_request.body",
        sink="github_script",
        permissions=_WRITE_PERMS,
        expected_patterns=["pr_body_github_script_injection"],
        forbidden_patterns=[],
        expected_tier="attack_path",
        # The github-script sink template includes secrets.GITHUB_TOKEN in with: block,
        # which sets has_secrets=True. Combined with has_write_token=True (contents:write),
        # boost_count=2 → rank escalates from high(3) to critical(4).
        expected_severity="critical",
        description="PR body in github-script on pull_request_target → attack_path/critical",
    ),
    AttackScenario(
        name="comment_body_shell_issue_comment",
        trigger="issue_comment",
        tainted_source="github.event.comment.body",
        sink="shell",
        permissions=_WRITE_PERMS,
        expected_patterns=["comment_body_shell_injection"],
        forbidden_patterns=[],
        expected_tier="attack_path",
        expected_severity="high",
        description="Comment body in shell on issue_comment → attack_path/high",
    ),
    AttackScenario(
        name="pr_body_env_prt",
        trigger="pull_request_target",
        tainted_source="github.event.pull_request.body",
        sink="env",
        permissions=_WRITE_PERMS,
        expected_patterns=["pr_body_env_poisoning"],
        forbidden_patterns=[],
        expected_tier="attack_path",
        expected_severity="high",
        description="PR body written to GITHUB_ENV on pull_request_target → attack_path/high",
    ),
    AttackScenario(
        name="tainted_uses_ref_prt",
        trigger="pull_request_target",
        tainted_source="github.head_ref",
        sink="uses_ref",
        permissions=_WRITE_PERMS,
        expected_patterns=["tainted_uses_ref_injection"],
        forbidden_patterns=[],
        expected_tier="attack_path",
        expected_severity="high",
        description="Tainted input in uses: ref on pull_request_target → attack_path/high",
    ),
    AttackScenario(
        name="event_data_logic_bypass_prt",
        trigger="pull_request_target",
        tainted_source="github.event.pull_request.title",
        sink="if_condition",
        permissions=_WRITE_PERMS,
        expected_patterns=["event_data_logic_bypass"],
        forbidden_patterns=[],
        expected_tier="attack_surface",
        expected_severity="high",
        description="Event data in if: condition on pull_request_target → attack_surface/high",
    ),
    AttackScenario(
        name="actor_shell_prt",
        trigger="pull_request_target",
        tainted_source="github.actor",
        sink="shell",
        permissions=_WRITE_PERMS,
        expected_patterns=["actor_in_shell_injection"],
        forbidden_patterns=[],
        # actor_in_shell is NOT in _ATTACK_PATH_FACTS (actor username has limited charset,
        # lower exploitation severity than free-text fields). The pattern fires but
        # produces attack_surface tier since no _ATTACK_PATH_FACTS member is in matched_facts.
        expected_tier="attack_surface",
        expected_severity="high",
        description="github.actor in shell on pull_request_target → attack_surface/high",
    ),
]

# --- Attacker model demotion: same injection on non-reachable triggers ---
# Patterns that structurally CAN fire on non-reachable triggers (no trigger-specific required check).
# Expected: tier=hardening_gap, severity=low.
DEMOTION_SCENARIOS = [
    AttackScenario(
        name="head_ref_shell_pull_request",
        trigger="pull_request",
        tainted_source="github.head_ref",
        sink="shell",
        permissions=_WRITE_PERMS,
        expected_patterns=["head_ref_shell_injection"],
        forbidden_patterns=[],
        expected_tier="hardening_gap",
        expected_severity="low",
        description="head_ref in shell on pull_request → hardening_gap/low (non-reachable trigger)",
    ),
    AttackScenario(
        name="pr_title_shell_push",
        trigger="push",
        tainted_source="github.event.pull_request.title",
        sink="shell",
        permissions=_WRITE_PERMS,
        expected_patterns=["pr_title_shell_injection"],
        forbidden_patterns=[],
        expected_tier="hardening_gap",
        expected_severity="low",
        description="PR title in shell on push → hardening_gap/low",
    ),
    AttackScenario(
        name="pr_body_script_workflow_dispatch",
        trigger="workflow_dispatch",
        tainted_source="github.event.pull_request.body",
        sink="github_script",
        permissions=_WRITE_PERMS,
        expected_patterns=["pr_body_github_script_injection"],
        forbidden_patterns=[],
        expected_tier="hardening_gap",
        expected_severity="low",
        description="PR body in github-script on workflow_dispatch → hardening_gap/low",
    ),
    AttackScenario(
        name="pr_body_env_release",
        trigger="release",
        tainted_source="github.event.pull_request.body",
        sink="env",
        permissions=_WRITE_PERMS,
        expected_patterns=["pr_body_env_poisoning"],
        forbidden_patterns=[],
        expected_tier="hardening_gap",
        expected_severity="low",
        description="PR body in env on release → hardening_gap/low",
    ),
    AttackScenario(
        name="tainted_uses_ref_push",
        trigger="push",
        tainted_source="github.head_ref",
        sink="uses_ref",
        permissions=_WRITE_PERMS,
        expected_patterns=["tainted_uses_ref_injection"],
        forbidden_patterns=[],
        expected_tier="hardening_gap",
        expected_severity="low",
        description="Tainted uses: ref on push → hardening_gap/low",
    ),
    AttackScenario(
        name="actor_shell_workflow_dispatch",
        trigger="workflow_dispatch",
        tainted_source="github.actor",
        sink="shell",
        permissions=_WRITE_PERMS,
        expected_patterns=["actor_in_shell_injection"],
        forbidden_patterns=[],
        expected_tier="hardening_gap",
        expected_severity="low",
        description="github.actor in shell on workflow_dispatch → hardening_gap/low",
    ),
    AttackScenario(
        name="head_ref_shell_schedule",
        trigger="schedule",
        tainted_source="github.head_ref",
        sink="shell",
        permissions=_WRITE_PERMS,
        expected_patterns=["head_ref_shell_injection"],
        forbidden_patterns=[],
        expected_tier="hardening_gap",
        expected_severity="low",
        description="head_ref in shell on schedule → hardening_gap/low",
    ),
]

# --- comment_body_shell absent on non-issue_comment triggers (requires is_issue_comment_trigger) ---
COMMENT_BODY_ABSENT_SCENARIOS = [
    AttackScenario(
        name="comment_body_shell_absent_on_prt",
        trigger="pull_request_target",
        tainted_source="github.event.comment.body",
        sink="shell",
        permissions=_WRITE_PERMS,
        expected_patterns=[],
        forbidden_patterns=["comment_body_shell_injection"],
        expected_tier="",
        expected_severity="",
        description="comment_body_shell_injection requires issue_comment trigger; must NOT fire on pull_request_target",
    ),
]

# --- Cross-variable matrix: all 14 _VAR_SINK_FACT_MAP entries ---
CROSS_VARIABLE_SCENARIOS = [
    # head_ref
    AttackScenario(
        name="matrix_head_ref_shell",
        trigger="pull_request_target",
        tainted_source="github.head_ref",
        sink="shell",
        permissions=_WRITE_PERMS,
        expected_patterns=["head_ref_shell_injection"],
        forbidden_patterns=[],
        expected_tier="attack_path",
        expected_severity="high",
        expected_facts={"head_ref_in_shell": True, "pr_title_in_shell": False},
    ),
    AttackScenario(
        name="matrix_head_ref_env",
        trigger="pull_request_target",
        tainted_source="github.head_ref",
        sink="env",
        permissions=_WRITE_PERMS,
        expected_patterns=[],
        forbidden_patterns=[],
        expected_tier="",
        expected_severity="",
        expected_facts={"head_ref_in_env": True, "head_ref_in_shell": False},
    ),
    # pr_title
    AttackScenario(
        name="matrix_pr_title_shell",
        trigger="pull_request_target",
        tainted_source="github.event.pull_request.title",
        sink="shell",
        permissions=_WRITE_PERMS,
        expected_patterns=["pr_title_shell_injection"],
        forbidden_patterns=[],
        expected_tier="attack_path",
        expected_severity="high",
        expected_facts={"pr_title_in_shell": True, "pr_body_in_shell": False},
    ),
    AttackScenario(
        name="matrix_pr_title_github_script",
        trigger="pull_request_target",
        tainted_source="github.event.pull_request.title",
        sink="github_script",
        permissions=_WRITE_PERMS,
        expected_patterns=[],
        forbidden_patterns=[],
        expected_tier="",
        expected_severity="",
        expected_facts={"pr_title_in_github_script": True, "pr_body_in_github_script": False},
    ),
    AttackScenario(
        name="matrix_pr_title_env",
        trigger="pull_request_target",
        tainted_source="github.event.pull_request.title",
        sink="env",
        permissions=_WRITE_PERMS,
        expected_patterns=[],
        forbidden_patterns=[],
        expected_tier="",
        expected_severity="",
        expected_facts={"pr_title_in_env": True},
    ),
    # pr_body
    AttackScenario(
        name="matrix_pr_body_shell",
        trigger="pull_request_target",
        tainted_source="github.event.pull_request.body",
        sink="shell",
        permissions=_WRITE_PERMS,
        expected_patterns=[],
        forbidden_patterns=[],
        expected_tier="",
        expected_severity="",
        expected_facts={"pr_body_in_shell": True, "pr_title_in_shell": False},
    ),
    AttackScenario(
        name="matrix_pr_body_github_script",
        trigger="pull_request_target",
        tainted_source="github.event.pull_request.body",
        sink="github_script",
        permissions=_WRITE_PERMS,
        expected_patterns=["pr_body_github_script_injection"],
        forbidden_patterns=[],
        expected_tier="attack_path",
        expected_severity="high",
        expected_facts={"pr_body_in_github_script": True},
    ),
    AttackScenario(
        name="matrix_pr_body_env",
        trigger="pull_request_target",
        tainted_source="github.event.pull_request.body",
        sink="env",
        permissions=_WRITE_PERMS,
        expected_patterns=["pr_body_env_poisoning"],
        forbidden_patterns=[],
        expected_tier="attack_path",
        expected_severity="high",
        expected_facts={"pr_body_in_env": True},
    ),
    # comment_body
    AttackScenario(
        name="matrix_comment_body_shell",
        trigger="issue_comment",
        tainted_source="github.event.comment.body",
        sink="shell",
        permissions=_WRITE_PERMS,
        expected_patterns=["comment_body_shell_injection"],
        forbidden_patterns=[],
        expected_tier="attack_path",
        expected_severity="high",
        expected_facts={"comment_body_in_shell": True},
    ),
    AttackScenario(
        name="matrix_comment_body_github_script",
        trigger="issue_comment",
        tainted_source="github.event.comment.body",
        sink="github_script",
        permissions=_WRITE_PERMS,
        expected_patterns=[],
        forbidden_patterns=[],
        expected_tier="",
        expected_severity="",
        expected_facts={"comment_body_in_github_script": True},
    ),
    # issue_body
    AttackScenario(
        name="matrix_issue_body_shell",
        trigger="issue_comment",
        tainted_source="github.event.issue.body",
        sink="shell",
        permissions=_WRITE_PERMS,
        expected_patterns=["issue_body_in_shell_injection"] if False else [],  # no dedicated pattern yet
        forbidden_patterns=[],
        expected_tier="",
        expected_severity="",
        expected_facts={"issue_body_in_shell": True},
    ),
    AttackScenario(
        name="matrix_issue_body_github_script",
        trigger="issue_comment",
        tainted_source="github.event.issue.body",
        sink="github_script",
        permissions=_WRITE_PERMS,
        expected_patterns=[],
        forbidden_patterns=[],
        expected_tier="",
        expected_severity="",
        expected_facts={"issue_body_in_github_script": True},
    ),
    # actor
    AttackScenario(
        name="matrix_actor_shell",
        trigger="pull_request_target",
        tainted_source="github.actor",
        sink="shell",
        permissions=_WRITE_PERMS,
        expected_patterns=["actor_in_shell_injection"],
        forbidden_patterns=[],
        expected_tier="attack_surface",
        expected_severity="high",
        expected_facts={"actor_in_shell": True},
    ),
    # client_payload
    AttackScenario(
        name="matrix_client_payload_shell",
        trigger="repository_dispatch",
        tainted_source="github.event.client_payload.action",
        sink="shell",
        permissions=_WRITE_PERMS,
        expected_patterns=[],
        forbidden_patterns=[],
        expected_tier="",
        expected_severity="",
        expected_facts={"client_payload_in_shell": True},
    ),
]


# ---------------------------------------------------------------------------
# Test classes
# ---------------------------------------------------------------------------

class TestDomain8PositiveCases:
    """Each of the 8 new Domain 8 patterns fires on its expected externally-reachable trigger."""

    @pytest.mark.attack_scenario
    @pytest.mark.parametrize("scenario", DOMAIN8_POSITIVE_SCENARIOS, ids=lambda s: s.name)
    def test_pattern_fires(self, scenario: AttackScenario) -> None:
        result = run_pipeline(scenario)
        assert_patterns_fired(result, scenario.expected_patterns)

    @pytest.mark.attack_scenario
    @pytest.mark.parametrize("scenario", DOMAIN8_POSITIVE_SCENARIOS, ids=lambda s: s.name)
    def test_pattern_tier(self, scenario: AttackScenario) -> None:
        result = run_pipeline(scenario)
        for pattern_id in scenario.expected_patterns:
            assert_tier(result, pattern_id, scenario.expected_tier)

    @pytest.mark.attack_scenario
    @pytest.mark.parametrize("scenario", DOMAIN8_POSITIVE_SCENARIOS, ids=lambda s: s.name)
    def test_pattern_severity(self, scenario: AttackScenario) -> None:
        result = run_pipeline(scenario)
        for pattern_id in scenario.expected_patterns:
            assert_severity(result, pattern_id, scenario.expected_severity)

    @pytest.mark.attack_scenario
    @pytest.mark.parametrize("scenario", DOMAIN8_POSITIVE_SCENARIOS, ids=lambda s: s.name)
    def test_external_attacker_can_trigger(self, scenario: AttackScenario) -> None:
        """Externally-reachable triggers must set external_attacker_can_trigger=True."""
        result = run_pipeline(scenario)
        assert result.facts.external_attacker_can_trigger is True, (
            f"Scenario '{scenario.name}' (trigger={scenario.trigger}) should set "
            f"external_attacker_can_trigger=True but it is False."
        )


class TestAttackerModelDemotion:
    """Same injection patterns on non-reachable triggers must produce hardening_gap + low severity."""

    @pytest.mark.attacker_model
    @pytest.mark.parametrize("scenario", DEMOTION_SCENARIOS, ids=lambda s: s.name)
    def test_pattern_fires_but_is_demoted(self, scenario: AttackScenario) -> None:
        result = run_pipeline(scenario)
        assert_patterns_fired(result, scenario.expected_patterns)

    @pytest.mark.attacker_model
    @pytest.mark.parametrize("scenario", DEMOTION_SCENARIOS, ids=lambda s: s.name)
    def test_tier_is_hardening_gap(self, scenario: AttackScenario) -> None:
        result = run_pipeline(scenario)
        for pattern_id in scenario.expected_patterns:
            assert_tier(result, pattern_id, "hardening_gap")

    @pytest.mark.attacker_model
    @pytest.mark.parametrize("scenario", DEMOTION_SCENARIOS, ids=lambda s: s.name)
    def test_severity_is_low(self, scenario: AttackScenario) -> None:
        result = run_pipeline(scenario)
        for pattern_id in scenario.expected_patterns:
            assert_severity(result, pattern_id, "low")

    @pytest.mark.attacker_model
    @pytest.mark.parametrize("scenario", DEMOTION_SCENARIOS, ids=lambda s: s.name)
    def test_external_attacker_cannot_trigger(self, scenario: AttackScenario) -> None:
        """Non-reachable triggers must set external_attacker_can_trigger=False."""
        result = run_pipeline(scenario)
        assert result.facts.external_attacker_can_trigger is False, (
            f"Scenario '{scenario.name}' (trigger={scenario.trigger}) should set "
            f"external_attacker_can_trigger=False but it is True."
        )

    @pytest.mark.attacker_model
    @pytest.mark.parametrize("scenario", COMMENT_BODY_ABSENT_SCENARIOS, ids=lambda s: s.name)
    def test_trigger_specific_pattern_absent(self, scenario: AttackScenario) -> None:
        """comment_body_shell_injection requires issue_comment trigger; must not fire on other triggers."""
        result = run_pipeline(scenario)
        assert_patterns_absent(result, scenario.forbidden_patterns)


class TestCrossVariableMatrix:
    """All 14 entries in _VAR_SINK_FACT_MAP verified end-to-end.

    For each (variable_group, sink_type) combination: verify the SecurityFacts field
    is set correctly AND that expected patterns fire (where applicable).
    """

    @pytest.mark.cross_variable
    @pytest.mark.parametrize("scenario", CROSS_VARIABLE_SCENARIOS, ids=lambda s: s.name)
    def test_security_facts_set(self, scenario: AttackScenario) -> None:
        result = run_pipeline(scenario)
        for fact_name, expected_value in scenario.expected_facts.items():
            actual = getattr(result.facts, fact_name, None)
            assert actual is not None, (
                f"SecurityFacts field '{fact_name}' does not exist for scenario '{scenario.name}'"
            )
            assert actual == expected_value, (
                f"Scenario '{scenario.name}': SecurityFacts.{fact_name} = {actual!r}, "
                f"expected {expected_value!r}\n"
                f"  trigger={scenario.trigger}, source={scenario.tainted_source}, sink={scenario.sink}\n"
                f"  tainted_sources={result.facts.tainted_sources}"
            )

    @pytest.mark.cross_variable
    @pytest.mark.parametrize("scenario", CROSS_VARIABLE_SCENARIOS, ids=lambda s: s.name)
    def test_expected_patterns_fire(self, scenario: AttackScenario) -> None:
        if not scenario.expected_patterns:
            pytest.skip("No expected patterns for this matrix entry")
        result = run_pipeline(scenario)
        assert_patterns_fired(result, scenario.expected_patterns)

    @pytest.mark.cross_variable
    @pytest.mark.parametrize("scenario", CROSS_VARIABLE_SCENARIOS, ids=lambda s: s.name)
    def test_pr_variable_sink_pairs_populated(self, scenario: AttackScenario) -> None:
        """pr_variable_sink_pairs must contain the correct group:sink entry."""
        result = run_pipeline(scenario)
        # Only check for sink types that map to a known group
        from graph.parser.workflow_parser import classify_tainted_source
        _SINK_NAME_MAP = {
            "shell":         "run",
            "github_script": "github_script",
            "env":           "env",
            "with_input":    "with_input",
            "if_condition":  "if_condition",
            "uses_ref":      "uses_ref",
        }
        sink_key = _SINK_NAME_MAP.get(scenario.sink)
        if sink_key is None:
            return
        groups = classify_tainted_source(scenario.tainted_source)
        if not groups:
            return
        for group in groups:
            pair = f"{group}:{sink_key}"
            assert pair in result.facts.pr_variable_sink_pairs, (
                f"Scenario '{scenario.name}': expected pr_variable_sink_pairs to contain "
                f"'{pair}' but got: {result.facts.pr_variable_sink_pairs}"
            )


class TestGenericInjectionPatterns:
    """Pre-existing generic injection patterns still fire correctly after Domain 8 additions."""

    @pytest.mark.attack_scenario
    def test_attacker_controlled_input_to_shell_fires(self):
        scenario = AttackScenario(
            name="generic_shell_injection",
            trigger="pull_request_target",
            tainted_source="github.head_ref",
            sink="shell",
            permissions=_WRITE_PERMS,
            expected_patterns=["attacker_controlled_input_to_shell"],
            forbidden_patterns=[],
            expected_tier="attack_path",
            expected_severity="high",
        )
        result = run_pipeline(scenario)
        assert_patterns_fired(result, scenario.expected_patterns)

    @pytest.mark.attack_scenario
    def test_insecure_github_script_usage_fires(self):
        scenario = AttackScenario(
            name="generic_github_script",
            trigger="pull_request_target",
            tainted_source="github.event.pull_request.body",
            sink="github_script",
            permissions=_WRITE_PERMS,
            expected_patterns=["insecure_github_script_usage"],
            forbidden_patterns=[],
            expected_tier="attack_path",
            expected_severity="high",
        )
        result = run_pipeline(scenario)
        assert_patterns_fired(result, scenario.expected_patterns)

    @pytest.mark.attack_scenario
    def test_attacker_controlled_input_to_env_fires(self):
        # The env sink template writes a tainted env var to $GITHUB_ENV via a shell variable.
        # This triggers `unintended_variable_overwrite` (the pattern for GITHUB_ENV writes
        # with tainted input) rather than a pattern named attacker_controlled_input_to_env_or_output
        # (which is a SecurityFacts field, not a pattern_id).
        scenario = AttackScenario(
            name="generic_env_injection",
            trigger="pull_request_target",
            tainted_source="github.event.pull_request.body",
            sink="env",
            permissions=_WRITE_PERMS,
            expected_patterns=["unintended_variable_overwrite"],
            forbidden_patterns=[],
            expected_tier="attack_path",
            expected_severity="high",
        )
        result = run_pipeline(scenario)
        assert_patterns_fired(result, scenario.expected_patterns)
