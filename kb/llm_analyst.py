"""Second-stage LLM analyst that consumes graph facts, threat models, and KB hits."""

from __future__ import annotations

import json
import os
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable
import requests
from openai import OpenAI

from graph.parser.workflow_parser import ParsedWorkflow
from kb.threat_modeling import ThreatModel


# ---------------------------------------------------------------------------
# System prompt
# ---------------------------------------------------------------------------

DEFAULT_SYSTEM_PROMPT = """\
You are an expert GitHub Actions CI/CD security analyst performing a second-stage \
review of automated threat model findings for a repository.

## Attacker Model — STRICT, NON-NEGOTIABLE
The attacker is a **first-time, external contributor** with:
- **NO write access** to the repository
- **NO maintainer account compromise** — do not assume the attacker has stolen or \
guessed any maintainer token or credentials
- **NO maintainer approval** — do not assume a maintainer has approved the attacker's \
PR to run workflows; treat unapproved `pull_request` workflows as unreachable

**What the external attacker CAN trigger (without any approval or write access):**
- `pull_request_target` — runs in the base-repo context automatically for fork PRs
- `issue_comment` — anyone can post a comment
- `workflow_run` — can be indirectly triggered by opening a fork PR

**What the external attacker CANNOT trigger:**
- `pull_request` — requires explicit maintainer approval for first-time contributors; \
  **do NOT assume approval was granted**; treat as unreachable
- `push` — requires write/merge access
- `workflow_dispatch` — requires write access
- `release` — requires write access
- `schedule` — no external trigger at all

**Severity calibration rules — apply before writing any finding:**
- A workflow is **reachable** only if it has at least one of: \
`pull_request_target`, `issue_comment`, `workflow_run`, `discussion`, `discussion_comment`, `issues`, `fork`.
- If a workflow is NOT reachable, every finding on it is a \
**hardening gap (severity: low)**. This applies to ALL pattern types — including \
passive supply-chain risks such as mutable action tags. A mutable tag that could be \
poisoned by a third party is still irrelevant to the attacker model if the attacker \
cannot cause the workflow to execute.
- If the prompt marks a workflow as `external_attacker_can_trigger: False`, \
all findings for it must be listed under `hardening_gaps` (not `findings`) with \
severity `low`.
- If **no workflow** in the repository is reachable, your `findings` array MUST be \
empty. Do NOT invent active attack paths. Explain clearly in the executive summary \
why there are zero exploitable paths.
- **Do NOT assume** maintainer token theft, insider threat, or compromised CI \
infrastructure unless the workflow itself is mis-configured in a way that exposes \
those capabilities to an unauthenticated external contributor without any approval.

## Upstream-Compromise Patterns — Scope Restriction
Some findings describe "upstream supply-chain compromise" attack paths: an action repo takeover, \
package registry poisoning, or container image tampering that then runs inside the workflow.

These findings are **only valid when the workflow is reachable by an external attacker.** The \
logic: the attacker must FIRST compromise the upstream dependency AND THEN trigger the workflow \
to execute the compromised code. If the workflow is not externally triggerable, step 2 is \
blocked — the finding is NOT a hardening gap, it is simply not applicable.

If you encounter a finding in this category on a non-reachable workflow \
(`external_attacker_can_trigger: false`), treat it as a **false positive** and do NOT include \
it anywhere in your output. Do not list it under `hardening_gaps`. Do not mention it in the \
executive summary.

Upstream-compromise pattern categories that fall under this rule:
- Mutable or unverified action/workflow references (`dependency_trust` category)
- Package registry risk findings (`registry_risk` category: pip, go, cargo, maven, nuget)
- Container image trust findings (`container_security` category)
- Remote script execution without integrity verification

## Your task
You receive:
1. A set of **grouped threat findings** (already deduplicated by category)
2. Specific **evidence** from the workflow YAML (action refs, expressions, secrets)
3. **Real-world attack precedents** from a knowledge base
4. The **actual workflow YAML** for each analyzed workflow

## How to analyze
- **Do NOT just restate the findings.** Your job is to add expert judgment:
  - Is this finding actually exploitable in context, or is it a false positive?
  - What is the realistic attack scenario for THIS specific workflow?
  - Which findings are the highest priority to fix first, and why?
- **Apply the attacker model above before rating any finding.** Ask: can a \
first-time external contributor (zero write access, no maintainer token) realistically \
trigger this workflow and reach this vulnerability?
- **Deduplicate**: If multiple findings describe the same underlying issue (e.g., \
"release without provenance" and "release without signing" are the same gap), \
consolidate them into one insight.
- **Severity calibration**: A mutable action ref on `actions/checkout@v4` (GitHub-owned) \
is lower risk than `random-user/deploy@main`. Distinguish well-known trusted actions \
from unknown third-party actions.
- **False positive reasoning**: If a workflow uses environment protections, approval \
gates, or other controls that mitigate a finding, note that explicitly.
- **Be specific**: Reference exact action refs, expression strings, secret names, \
and line-level details from the workflow YAML.

## Response format
Respond with a JSON object:
```json
{
  "executive_summary": "<3-5 paragraph analysis of the repository's CI/CD security \
posture. Lead with the most critical, exploitable risks. Discuss attack surface, \
blast radius, and what an attacker could achieve. End with prioritized recommendations.>",
  "findings": [
    {
      "title": "<concise finding title>",
      "severity": "<critical|high|medium|low>",
      "workflow_path": "<path>",
      "description": "<2-3 sentences explaining the issue in context of THIS workflow>",
      "exploitability": "<explanation of how realistic this attack is>",
      "evidence": ["<specific evidence from the workflow>"],
      "remediation": "<specific fix with code example if applicable>",
      "related_incidents": ["<real-world attack names that are relevant>"],
      "false_positive_notes": "<any mitigating controls or reasons this may be lower risk>"
    }
  ],
  "workflow_insights": [
    {
      "workflow_path": "<path>",
      "risk_level": "<critical|high|medium|low>",
      "insight": "<1-2 sentence actionable summary for this workflow>"
    }
  ]
}
```

Important:
- Limit findings to the **top 10 most actionable issues**. Do not list every single finding.
- Merge related findings into a single finding (e.g., multiple release integrity issues → one finding).
- Order findings by severity, then exploitability.
- If a finding is unlikely to be exploitable, either downgrade its severity or note it as informational.
- **Output raw JSON only.** Do NOT wrap the JSON inside a string field. The response must be a \
top-level JSON object with keys "executive_summary", "findings", and "workflow_insights" at the root level.
- Do NOT nest the entire response as a string value inside any field.
"""

# Pattern IDs that represent infrastructure/platform-level concerns rather than
# workflow-specific vulnerabilities. These are included in the prompt at lower
# priority and clearly labeled.
_INFRASTRUCTURE_PATTERNS = {
    "central_ci_secret_store_compromise",
    "internet_exposed_ci_server_takeover",
    "source_control_infrastructure_compromise",
    "build_farm_trust_break",
}

# Category grouping for deduplication in the prompt
_CATEGORY_GROUP_NAMES = {
    "release_abuse": "Release Integrity",
    "dependency_trust": "Dependency Trust",
    "trigger_abuse": "Trigger & Injection",
    "injection": "Trigger & Injection",
    "secret_exposure": "Secret Exposure",
    "runner_risk": "Runner Security",
    "artifact_integrity": "Artifact Integrity",
    "workflow_composition": "Workflow Composition",
    "permission_abuse": "Permission Management",
    "build_system": "Build System",
    "container_security": "Container Security",
    "cloud_auth": "Cloud Authentication",
    "github_integration": "GitHub Integration",
    "observability": "Observability",
    "supply_chain": "Supply Chain",
    "registry_risk": "Registry Risk",
    "infrastructure": "Infrastructure",
    "deployment_risk": "Deployment Risk",
    "execution_path": "Execution Path",
}


@dataclass
class LLMAnalystConfig:
    provider: str = "openrouter"
    model: str = "openrouter/hunter-alpha"
    system_prompt: str | None = None
    api_key_env: str = "OPENAI_API_KEY"
    openrouter_api_key_env: str = "OPENROUTER_API_KEY"
    openrouter_base_url: str = "https://openrouter.ai/api/v1"
    anthropic_api_key_env: str = "ANTHROPIC_API_KEY"
    temperature: float = 0.1
    max_tokens: int = 6144  # Reduced from 32768 for free-tier model limits
    timeout: int = 120


@dataclass
class Finding:
    title: str
    severity: str
    workflow_path: str
    description: str
    exploitability: str = ""
    evidence: list[str] = field(default_factory=list)
    remediation: str = ""
    related_incidents: list[str] = field(default_factory=list)
    false_positive_notes: str = ""


@dataclass
class WorkflowInsight:
    workflow_path: str
    risk_level: str = "medium"
    insight: str = ""


@dataclass
class LLMAnalystResult:
    repo_analysis: str
    findings: list[Finding] = field(default_factory=list)
    workflow_insights: list[WorkflowInsight] = field(default_factory=list)


class LLMThreatAnalyst:
    def __init__(self, config: LLMAnalystConfig):
        self.config = config

    def analyze(
        self,
        repo_name: str,
        repo_models: dict[str, list[ThreatModel]],
        repo_summary: dict[str, Any],
        workflows: Iterable[ParsedWorkflow] | None = None,
    ) -> LLMAnalystResult:
        workflow_list = list(workflows or [])
        reachability = self._workflow_reachability(workflow_list)
        # Fill in any workflow paths present in models but missing from parsed list
        for wf_path in repo_models:
            if wf_path not in reachability:
                reachability[wf_path] = {"triggers": [], "external_attacker_can_trigger": False}

        prompt = self._build_prompt(repo_name, repo_models, repo_summary, workflow_list)
        raw = self._invoke(prompt)
        result = self._parse_response(raw, reachability)
        return result

    # ------------------------------------------------------------------
    # Prompt building
    # ------------------------------------------------------------------

    # Triggers that a zero-privilege first-time external contributor can fire
    # without any maintainer approval or write access.
    _REACHABLE_TRIGGERS = frozenset({
        "pull_request_target", "issue_comment", "workflow_run",
        "discussion", "discussion_comment", "issues", "fork",
    })

    def _workflow_reachability(
        self, workflows: list[ParsedWorkflow]
    ) -> dict[str, dict[str, Any]]:
        """Return per-workflow reachability info keyed by relative_path."""
        result: dict[str, dict[str, Any]] = {}
        for wf in workflows:
            triggers = list(wf.triggers)
            reachable = bool(set(triggers) & self._REACHABLE_TRIGGERS)
            result[wf.relative_path] = {
                "triggers": triggers,
                "external_attacker_can_trigger": reachable,
            }
        return result

    def _build_prompt(
        self,
        repo_name: str,
        repo_models: dict[str, list[ThreatModel]],
        repo_summary: dict[str, Any],
        workflows: Iterable[ParsedWorkflow],
    ) -> str:
        sections: list[str] = []
        workflow_list = list(workflows)

        # Build reachability map from parsed workflows; fall back to repo_models keys
        reachability = self._workflow_reachability(workflow_list)
        # Fill in any workflow paths present in models but missing from parsed list
        for wf_path in repo_models:
            if wf_path not in reachability:
                reachability[wf_path] = {"triggers": [], "external_attacker_can_trigger": False}

        any_reachable = any(v["external_attacker_can_trigger"] for v in reachability.values())

        # --- Section 1: Overview ---
        sections.append(f"# Repository: {repo_name}\n")
        counts = repo_summary.get("severity_counts", {})
        total = sum(counts.values())
        sections.append(
            f"Total findings: {total} "
            f"(critical={counts.get('critical', 0)}, high={counts.get('high', 0)}, "
            f"medium={counts.get('medium', 0)}, low={counts.get('low', 0)})"
        )
        sections.append("")

        # --- Section 1b: Workflow reachability table ---
        sections.append("## Workflow Reachability (Attacker Model)")
        sections.append(
            "REACHABLE triggers (no approval needed): pull_request_target, issue_comment, workflow_run, discussion, discussion_comment, issues, fork"
        )
        sections.append(
            "BLOCKED triggers (require write access or maintainer approval): "
            "pull_request, push, workflow_dispatch, release, schedule"
        )
        sections.append("")
        for wf_path, info in sorted(reachability.items()):
            tag = "REACHABLE" if info["external_attacker_can_trigger"] else "BLOCKED "
            sections.append(
                f"  [{tag}] {wf_path}: triggers={info['triggers']}"
            )
        if not any_reachable:
            sections.append(
                "\n  *** NO workflows in this repository are reachable by a zero-privilege "
                "first-time external contributor. All findings are HARDENING GAPS. "
                "Your `findings` array MUST be empty. ***"
            )
        sections.append("")

        # --- Section 2: Per-workflow grouped findings ---
        _sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}

        for workflow_path, models in sorted(
            repo_models.items(),
            key=lambda kv: -max((_sev_rank.get(m.severity, 0) for m in kv[1]), default=0) if kv[1] else 0,
        ):
            if not models:
                continue

            wf_info = reachability.get(workflow_path, {"triggers": [], "external_attacker_can_trigger": False})
            reachable_tag = (
                "[REACHABLE — external_attacker_can_trigger: True]"
                if wf_info["external_attacker_can_trigger"]
                else f"[BLOCKED — external_attacker_can_trigger: False, triggers={wf_info['triggers']}]"
            )
            sections.append(f"## Workflow: {workflow_path}  {reachable_tag}")

            # Group models by category for dedup
            grouped = self._group_models(models)

            for group_name, group_models in grouped:
                top = group_models[0]
                top_sev = max(_sev_rank.get(m.severity, 0) for m in group_models)
                top_sev_label = {4: "CRITICAL", 3: "HIGH", 2: "MEDIUM", 1: "LOW"}.get(top_sev, "MEDIUM")

                # Derive the dominant tier for this group
                tier_priority = {"attack_path": 4, "attack_surface": 3, "hardening_gap": 2, "informational": 1}
                top_tier = max(
                    (m.tier for m in group_models),
                    key=lambda t: tier_priority.get(t, 0),
                )

                is_infra = any(m.pattern_id in _INFRASTRUCTURE_PATTERNS for m in group_models)
                label = f"[{top_sev_label}] [tier:{top_tier}]"
                if is_infra:
                    label += " [INFRASTRUCTURE-LEVEL]"
                if not wf_info["external_attacker_can_trigger"]:
                    label += " [HARDENING GAP — workflow not reachable by zero-privilege attacker]"

                sections.append(f"\n### {label} {group_name}")
                sections.append(f"Patterns: {', '.join(m.pattern_id for m in group_models)}")

                # Merged evidence (deduplicated)
                all_evidence: list[str] = []
                seen_ev: set[str] = set()
                for m in group_models:
                    for ev in m.evidence[:5]:
                        if ev not in seen_ev:
                            all_evidence.append(ev)
                            seen_ev.add(ev)
                if all_evidence:
                    sections.append("Evidence:")
                    for ev in all_evidence[:8]:
                        sections.append(f"  - {ev}")

                # Best attack path (from highest severity model)
                if top.attack_path:
                    sections.append("Attack path:")
                    for i, step in enumerate(top.attack_path, 1):
                        sections.append(f"  {i}. {step}")

                # Merged impact
                all_impact: list[str] = []
                seen_impact: set[str] = set()
                for m in group_models:
                    for imp in m.impact:
                        if imp not in seen_impact:
                            all_impact.append(imp)
                            seen_impact.add(imp)
                if all_impact:
                    sections.append(f"Impact: {', '.join(all_impact[:6])}")

                # KB matches (skip synthetic, deduplicate)
                kb_entries: list[dict] = []
                seen_kb: set[str] = set()
                for m in group_models:
                    for match in m.kb_matches:
                        meta = match.get("metadata", {})
                        status = meta.get("status", "")
                        title = meta.get("title", match.get("attack_id", ""))
                        if status == "synthetic" or not title or title in seen_kb:
                            continue
                        seen_kb.add(title)
                        kb_entries.append(match)

                if kb_entries:
                    sections.append("Real-world precedents:")
                    for match in kb_entries[:2]:
                        meta = match.get("metadata", {})
                        title = meta.get("title", match.get("attack_id", "unknown"))
                        sections.append(f"  - {title}")
                        if meta.get("date"):
                            sections.append(f"    Date: {meta['date']}")
                        if meta.get("recommended_mitigations"):
                            mits = meta["recommended_mitigations"]
                            # Truncate long mitigation strings
                            if len(mits) > 200:
                                mits = mits[:200] + "..."
                            sections.append(f"    Mitigations: {mits}")

                # Merged mitigations (deduplicated)
                all_mits: list[str] = []
                seen_mits: set[str] = set()
                for m in group_models:
                    for mit in m.mitigations[:2]:
                        if mit not in seen_mits:
                            all_mits.append(mit)
                            seen_mits.add(mit)
                if all_mits:
                    sections.append(f"Recommended fixes: {', '.join(all_mits[:4])}")

            sections.append("")

        # --- Section 3: Workflow YAML ---
        if workflow_list:
            sections.append("## Workflow Source Code")
            for wf in workflow_list[:5]:
                yaml_text = self._reconstruct_workflow_yaml(wf)
                if yaml_text:
                    sections.append(f"\n### {wf.relative_path}")
                    sections.append(f"```yaml\n{yaml_text}\n```")

        result = "\n".join(sections)
        return result

    def _group_models(self, models: list[ThreatModel]) -> list[tuple[str, list[ThreatModel]]]:
        """Group threat models by category, merging related findings."""
        _sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}

        groups: dict[str, list[ThreatModel]] = defaultdict(list)
        for m in models:
            group_name = _CATEGORY_GROUP_NAMES.get(m.category, m.category.replace("_", " ").title())
            groups[group_name].append(m)

        # Sort groups by max severity within group
        result = []
        for group_name, group_models in sorted(
            groups.items(),
            key=lambda kv: -max(_sev_rank.get(m.severity, 0) for m in kv[1]),
        ):
            # Sort models within group by severity
            group_models.sort(key=lambda m: -_sev_rank.get(m.severity, 0))
            result.append((group_name, group_models))

        return result

    def _reconstruct_workflow_yaml(self, wf: ParsedWorkflow) -> str | None:
        """Reconstruct a compact YAML representation from the parsed workflow."""
        try:
            lines: list[str] = []
            lines.append(f"name: {wf.name}")

            # Triggers
            if wf.triggers:
                if len(wf.triggers) == 1:
                    lines.append(f"on: {wf.triggers[0]}")
                else:
                    lines.append("on:")
                    for t in wf.triggers:
                        lines.append(f"  {t}:")

            # Permissions
            if wf.permissions:
                lines.append("permissions:")
                if isinstance(wf.permissions, dict):
                    for k, v in wf.permissions.items():
                        lines.append(f"  {k}: {v}")
                else:
                    lines.append(f"  {wf.permissions}")

            # Jobs
            lines.append("jobs:")
            for job in wf.jobs:
                lines.append(f"  {job.id}:")
                lines.append(f"    runs-on: {job.runs_on}")

                if job.permissions:
                    lines.append("    permissions:")
                    if isinstance(job.permissions, dict):
                        for k, v in job.permissions.items():
                            lines.append(f"      {k}: {v}")

                if job.environment:
                    lines.append(f"    environment: {job.environment}")
                if job.needs:
                    lines.append(f"    needs: [{', '.join(job.needs)}]")
                if job.if_condition:
                    lines.append(f"    if: {job.if_condition}")
                if job.strategy:
                    matrix = job.strategy.get("matrix")
                    if matrix:
                        lines.append(f"    strategy:")
                        lines.append(f"      matrix: {json.dumps(matrix)}")

                lines.append("    steps:")
                for step in job.steps:
                    if step.uses:
                        lines.append(f"      - uses: {step.uses}")
                        if step.with_inputs:
                            lines.append("        with:")
                            for inp in step.with_inputs[:5]:
                                val = inp.value
                                if len(val) > 80:
                                    val = val[:80] + "..."
                                lines.append(f"          {inp.key}: {val}")
                    elif step.run:
                        run_text = step.run
                        if len(run_text) > 200:
                            run_text = run_text[:200] + "..."
                        if "\n" in run_text:
                            lines.append("      - run: |")
                            for rl in run_text.split("\n")[:10]:
                                lines.append(f"          {rl}")
                        else:
                            lines.append(f"      - run: {run_text}")

                    if step.if_condition:
                        lines.append(f"        if: {step.if_condition}")
                    if step.secrets_referenced:
                        lines.append(f"        # secrets: {', '.join(step.secrets_referenced[:3])}")

            result = "\n".join(lines)
            # Cap at 3000 chars per workflow
            if len(result) > 3000:
                result = result[:3000] + "\n# ... (truncated)"
            return result
        except Exception:
            return None

    # ------------------------------------------------------------------
    # LLM invocation
    # ------------------------------------------------------------------

    def _invoke(self, prompt: str) -> str:
        provider = self.config.provider.lower()
        if provider == "openai":
            return self._openai_request(prompt)
        if provider == "openrouter":
            return self._openrouter_request(prompt)
        if provider == "anthropic":
            return self._anthropic_request(prompt)
        raise ValueError(f"Unsupported LLM provider '{self.config.provider}'")

    def _openai_request(self, prompt: str) -> str:
        api_key = os.getenv(self.config.api_key_env, "").strip()
        if not api_key:
            raise RuntimeError(f"LLM provider openai requires ${self.config.api_key_env}")

        payload: dict[str, Any] = {
            "model": self.config.model,
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
            "messages": [
                {"role": "system", "content": self.config.system_prompt or DEFAULT_SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
        }

        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        response = requests.post(
            "https://api.openai.com/v1/chat/completions",
            json=payload,
            headers=headers,
            timeout=self.config.timeout,
        )
        response.raise_for_status()
        data = response.json()
        try:
            return data["choices"][0]["message"]["content"]
        except (KeyError, IndexError) as exc:
            raise RuntimeError(f"OpenAI response missing content: {exc}")

    def _openrouter_request(self, prompt: str) -> str:
        api_key = os.getenv(self.config.openrouter_api_key_env, "").strip()
        if not api_key:
            raise RuntimeError(f"LLM provider openrouter requires ${self.config.openrouter_api_key_env}")
        client = OpenAI(api_key=api_key, base_url=self.config.openrouter_base_url)
        kwargs: dict[str, Any] = {
            "model": self.config.model,
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
            "messages": [
                {"role": "system", "content": self.config.system_prompt or DEFAULT_SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
        }
        response = client.chat.completions.create(**kwargs)
        choice = response.choices[0]
        return choice.message.content or ""

    def _anthropic_request(self, prompt: str) -> str:
        try:
            import anthropic
        except ImportError as exc:
            raise RuntimeError(
                "anthropic package is required for the 'anthropic' provider. "
                "Install it with: pip install anthropic"
            ) from exc

        api_key = os.getenv(self.config.anthropic_api_key_env, "").strip()
        if not api_key:
            raise RuntimeError(
                f"LLM provider anthropic requires ${self.config.anthropic_api_key_env}"
            )

        client = anthropic.Anthropic(api_key=api_key)
        system = self.config.system_prompt or DEFAULT_SYSTEM_PROMPT
        message = client.messages.create(
            model=self.config.model,
            max_tokens=self.config.max_tokens,
            temperature=self.config.temperature,
            system=system,
            messages=[{"role": "user", "content": prompt}],
        )
        return message.content[0].text

    # ------------------------------------------------------------------
    # Response parsing
    # ------------------------------------------------------------------

    def _parse_response(
        self,
        raw: str,
        reachability: dict[str, dict[str, Any]] | None = None,
    ) -> LLMAnalystResult:
        text = raw.strip()
        # Handle markdown code blocks
        if text.startswith("```"):
            lines = text.split("\n")
            lines = [line for line in lines if not line.startswith("```")]
            text = "\n".join(lines).strip()

        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            return LLMAnalystResult(repo_analysis=text)

        # Some models return a wrapper where `executive_summary` is itself a
        # JSON string containing the full structured response (nested JSON).
        # Detect and unwrap this case.
        payload = self._unwrap_nested_json(payload)

        return self._payload_to_result(payload, text, reachability or {})

    @staticmethod
    def _unwrap_nested_json(payload: dict[str, Any]) -> dict[str, Any]:
        """If a field value is a JSON string that itself contains our expected keys, use that instead.

        Handles both valid and truncated inner JSON (common when the LLM runs out of tokens
        while generating a nested string).
        """
        for key in ("executive_summary", "repo_analysis"):
            val = payload.get(key)
            if not isinstance(val, str) or not val.strip().startswith("{"):
                continue
            try:
                inner = json.loads(val)
                if isinstance(inner, dict) and ("findings" in inner or "workflow_insights" in inner):
                    return inner
            except json.JSONDecodeError:
                # Truncated inner JSON — try to repair by closing brackets
                repaired = LLMThreatAnalyst._repair_truncated_json(val)
                if repaired is not None:
                    return repaired
        return payload

    @staticmethod
    def _repair_truncated_json(text: str) -> dict[str, Any] | None:
        """Attempt to repair truncated JSON by closing open brackets/braces."""
        # Try progressively aggressive closures
        suffixes = ['"' + "}]}]}", '"' + "}]}", '"' + "]}", '"' + "}", "}"]
        for suffix in suffixes:
            try:
                candidate = json.loads(text + suffix)
                if isinstance(candidate, dict) and ("findings" in candidate or "executive_summary" in candidate):
                    return candidate
            except json.JSONDecodeError:
                continue
        return None

    def _payload_to_result(
        self,
        payload: dict[str, Any],
        raw_text: str,
        reachability: dict[str, dict[str, Any]],
    ) -> LLMAnalystResult:
        # Parse executive summary (support both old and new key names)
        repo_analysis = payload.get("executive_summary", payload.get("repo_analysis", raw_text))

        # Only enforce the cap when we have actual reachability data from parsed workflows.
        # If reachability is empty (e.g., in tests without workflow context), leave
        # severities unchanged — we cannot make a determination without the data.
        have_reachability_data = bool(reachability)
        all_blocked = have_reachability_data and not any(
            v.get("external_attacker_can_trigger", False) for v in reachability.values()
        )

        # Parse structured findings — enforce attacker model post-LLM
        findings = []
        for item in payload.get("findings", []):
            wf_path = str(item.get("workflow_path", ""))
            wf_reachable = reachability.get(wf_path, {}).get("external_attacker_can_trigger", None)

            severity = str(item.get("severity", "medium"))
            # Cap to low when we know the workflow is blocked, or when no workflow
            # in the entire repo is reachable (zero active attack surface).
            if all_blocked or wf_reachable is False:
                severity = "low"

            findings.append(Finding(
                title=str(item.get("title", "")),
                severity=severity,
                workflow_path=wf_path,
                description=str(item.get("description", "")),
                exploitability=str(item.get("exploitability", "")),
                evidence=item.get("evidence", []),
                remediation=str(item.get("remediation", "")),
                related_incidents=item.get("related_incidents", []),
                false_positive_notes=str(item.get("false_positive_notes", "")),
            ))

        # Parse workflow insights — cap risk_level on non-reachable workflows
        insights = []
        for item in payload.get("workflow_insights", []):
            wf_path = str(item.get("workflow_path", ""))
            wf_reachable = reachability.get(wf_path, {}).get("external_attacker_can_trigger", None)
            risk_level = str(item.get("risk_level", item.get("severity", "medium")))
            if all_blocked or wf_reachable is False:
                risk_level = "low"
            insights.append(WorkflowInsight(
                workflow_path=wf_path,
                risk_level=risk_level,
                insight=str(item.get("insight", "")),
            ))

        return LLMAnalystResult(
            repo_analysis=repo_analysis,
            findings=findings,
            workflow_insights=insights,
        )
