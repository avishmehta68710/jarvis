from typing import Any

from graph.parser.workflow_parser import ParsedWorkflow
from kb.threat_modeling import SecurityFacts, ThreatModel, extract_security_facts


def build_attack_query_for_workflow(workflow: ParsedWorkflow) -> str:
    """Build a focused query for ChromaDB from a workflow's security-relevant features."""
    facts = extract_security_facts(workflow)
    return _build_facts_query(facts, workflow.name, workflow.relative_path)


def _build_facts_query(facts: SecurityFacts, name: str = "", path: str = "") -> str:
    """Build a concise, focused ChromaDB query from SecurityFacts.

    Keeps the query short to avoid signal dilution — prioritizes the most
    security-relevant terms rather than dumping everything.
    """
    parts: list[str] = []
    if name:
        parts.append(f"GitHub Actions workflow {name}")

    # Prioritize the most security-critical signals first
    critical: list[str] = []
    if facts.attacker_controlled_input_to_shell:
        critical.append("shell injection untrusted input command execution")
    if facts.checks_out_pr_head_in_privileged_context:
        critical.append("pull_request_target checkout PR head privilege escalation")
    if facts.insecure_github_script_usage:
        critical.append("github-script injection untrusted input javascript")
    if facts.attacker_controlled_input_to_env_or_output:
        critical.append("GITHUB_ENV overwrite environment variable injection")
    if facts.attacker_controlled_input_to_path:
        critical.append("GITHUB_PATH hijacking PATH poisoning binary shadowing command substitution")
    if facts.attacker_controlled_input_to_summary:
        critical.append("GITHUB_STEP_SUMMARY markdown injection UI spoofing phishing reviewer deception")
    if facts.cross_workflow_artifact_boundary:
        critical.append("artifact trust boundary cross-workflow poisoning")
    if facts.insecure_artifact_extraction:
        critical.append("zip slip path traversal artifact extraction")
    # Domain 8: granular PR-variable injection sink signals
    if facts.head_ref_in_shell:
        critical.append("github.head_ref branch name shell injection command substitution fork PR")
    if facts.pr_title_in_shell or facts.pr_body_in_shell:
        critical.append("PR title body shell injection pull_request_target event payload")
    if facts.pr_body_in_github_script or facts.pr_title_in_github_script:
        critical.append("github-script injection PR body javascript template literal escape")
    if facts.comment_body_in_shell or facts.comment_body_in_github_script:
        critical.append("issue_comment chatops command injection comment body shell")
    if facts.tainted_input_in_uses_ref:
        critical.append("dynamic action reference injection uses: attacker-controlled action loading")
    if critical:
        parts.append(". ".join(critical))

    # Key context signals (kept brief)
    context: list[str] = []
    if facts.dangerous_trigger:
        context.append(f"triggers: {' '.join(sorted(facts.trigger_types & {'pull_request_target', 'workflow_run', 'issue_comment', 'repository_dispatch'}))}")
    if facts.is_self_hosted:
        context.append("self-hosted runner")
    if facts.release_or_publish_capability:
        context.append("release/publish capability")
    if facts.oidc_used:
        context.append("OIDC cloud auth")
    if facts.package_installs:
        context.append("dependency installation")
    if facts.downloads_remote_script:
        context.append("remote script execution")
    if context:
        parts.append(", ".join(context))

    return ". ".join(parts)


def build_attack_query_for_threat_model(threat_model: ThreatModel) -> str:
    """Build a focused per-pattern ChromaDB query from a single ThreatModel.

    This is the primary retrieval function — it produces a tightly scoped query
    for each matched threat pattern rather than one monolithic query per workflow.
    """
    # Lead with the pattern identity and lookup terms — these are the strongest signals
    parts = [
        threat_model.name,
        f"pattern: {threat_model.pattern_id.replace('_', ' ')}",
    ]
    if threat_model.kb_lookup_terms:
        parts.append(" ".join(threat_model.kb_lookup_terms))
    if threat_model.impact:
        parts.append(f"impact: {' '.join(threat_model.impact[:3])}")
    # Keep attack path short — just the first step for context
    if threat_model.attack_path:
        parts.append(threat_model.attack_path[0])
    return ". ".join(parts)


def build_kb_metadata_filter(threat_model: ThreatModel) -> dict[str, Any] | None:
    """Build an optional ChromaDB where-filter for structured metadata matching.

    Returns a Chroma `where` dict or None if no meaningful filter can be built.
    This complements the semantic query with exact-match filtering on pattern_ids.
    """
    pattern_id = threat_model.pattern_id
    if pattern_id:
        return {"pattern_ids": {"$contains": pattern_id}}
    return None


def find_workflow_for_retrieval(
    workflows: list[ParsedWorkflow],
    relative_path: str | None = None,
    file_name: str | None = None,
) -> ParsedWorkflow | None:
    if relative_path:
        for workflow in workflows:
            if workflow.relative_path == relative_path:
                return workflow
    if file_name:
        matches = [workflow for workflow in workflows if workflow.file_name == file_name]
        if len(matches) == 1:
            return matches[0]
    return None
