import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import yaml


@dataclass
class ParsedExpression:
    raw: str
    contexts: list[str] = field(default_factory=list)
    tainted_sources: list[str] = field(default_factory=list)


@dataclass
class ParsedEnvVar:
    key: str
    value: str
    scope: str
    expressions: list[ParsedExpression] = field(default_factory=list)
    tainted_sources: list[str] = field(default_factory=list)


@dataclass
class ParsedInput:
    key: str
    value: str
    expressions: list[ParsedExpression] = field(default_factory=list)
    tainted_sources: list[str] = field(default_factory=list)


@dataclass
class ParsedOutput:
    key: str
    value: str
    scope: str
    expressions: list[ParsedExpression] = field(default_factory=list)
    tainted_sources: list[str] = field(default_factory=list)


@dataclass
class ParsedStep:
    index: int
    id: str
    name: str
    uses: Optional[str] = None
    run: Optional[str] = None
    if_condition: Optional[str] = None
    shell: Optional[str] = None
    working_directory: Optional[str] = None
    env_writes: list[str] = field(default_factory=list)
    path_writes: list[str] = field(default_factory=list)
    output_writes: list[str] = field(default_factory=list)
    secrets_referenced: list[str] = field(default_factory=list)
    expressions_in_run: list[str] = field(default_factory=list)
    expressions: list[ParsedExpression] = field(default_factory=list)
    env: list[ParsedEnvVar] = field(default_factory=list)
    with_inputs: list[ParsedInput] = field(default_factory=list)
    outputs: list[ParsedOutput] = field(default_factory=list)
    ref_type: Optional[str] = None
    ref_value: Optional[str] = None
    is_mutable_ref: bool = False
    is_external_action: bool = False
    is_local_action: bool = False
    is_reusable_workflow: bool = False
    dynamic_uses_ref: bool = False
    tainted_sources: list[str] = field(default_factory=list)
    sink_types: list[str] = field(default_factory=list)
    downloads_remote_script: bool = False
    extracts_archive: bool = False
    package_installs: list[str] = field(default_factory=list)
    container_image_refs: list[str] = field(default_factory=list)
    container_ref_modes: list[str] = field(default_factory=list)
    publishes_artifacts: list[str] = field(default_factory=list)
    uploads_artifacts: bool = False
    downloads_artifacts: bool = False
    artifact_names: list[str] = field(default_factory=list)
    uses_cache: bool = False
    cache_keys: list[str] = field(default_factory=list)
    checks_out_repo: bool = False
    checkout_ref_is_pr_head: bool = False
    checkout_persist_credentials: bool = False
    requests_oidc_token: bool = False
    cloud_auth_actions: list[str] = field(default_factory=list)
    signing_tools: list[str] = field(default_factory=list)
    provenance_tools: list[str] = field(default_factory=list)
    continue_on_error: bool = False
    timeout_minutes: Optional[int] = None
    # Per-sink taint tracking — which PR-controlled sources appear in each specific sink.
    # Populated in extract_step() using direct (non-propagated) taint from each location.
    tainted_in_run: list[str] = field(default_factory=list)
    tainted_in_if: list[str] = field(default_factory=list)
    tainted_in_with: list[str] = field(default_factory=list)
    tainted_in_env: list[str] = field(default_factory=list)
    tainted_in_uses: list[str] = field(default_factory=list)
    tainted_in_name: list[str] = field(default_factory=list)
    tainted_in_github_script: list[str] = field(default_factory=list)


@dataclass
class ParsedJob:
    id: str
    name: str
    runs_on: str
    is_self_hosted: bool
    permissions: dict[str, Any]
    steps: list[ParsedStep]
    env: list[ParsedEnvVar] = field(default_factory=list)
    outputs: list[ParsedOutput] = field(default_factory=list)
    environment: Optional[str] = None
    needs: list[str] = field(default_factory=list)
    if_condition: Optional[str] = None
    strategy: dict[str, Any] = field(default_factory=dict)
    container: dict[str, Any] = field(default_factory=dict)
    services: dict[str, Any] = field(default_factory=dict)
    uses: Optional[str] = None
    with_inputs: list[ParsedInput] = field(default_factory=list)
    secrets_inherited: bool = False
    expressions: list[ParsedExpression] = field(default_factory=list)
    continue_on_error: bool = False
    timeout_minutes: Optional[int] = None
    concurrency: Optional[str] = None
    concurrency_cancel_in_progress: bool = False


@dataclass
class ParsedWorkflow:
    name: str
    path: str
    repo_root: str
    file_name: str
    relative_path: str
    triggers: list[str]
    has_pull_request_target: bool
    jobs: list[ParsedJob]
    permissions: dict[str, Any]
    env: list[ParsedEnvVar]
    inputs: list[ParsedInput] = field(default_factory=list)
    outputs: list[ParsedOutput] = field(default_factory=list)
    concurrency: Optional[str] = None
    concurrency_cancel_in_progress: bool = False
    defaults_shell: Optional[str] = None
    defaults_working_directory: Optional[str] = None
    # workflow_run_branches: the branches: filter from on.workflow_run, if present.
    # None means no filter (any branch can trigger — externally reachable via fork PR).
    # A non-empty list means the workflow_run only fires when the parent workflow ran
    # on one of these branches. If all entries are non-wildcard branch names (e.g. "main"),
    # an external attacker cannot trigger it without write/merge access to that branch.
    workflow_run_branches: list[str] | None = None


SHA_PATTERN = re.compile(r"^[a-f0-9]{40}$")
EXPRESSION_PATTERN = re.compile(r"\$\{\{\s*([^}]+?)\s*\}\}")
GITHUB_ENV_PATTERN = re.compile(r">>\s*(?:\$GITHUB_ENV|\$\{GITHUB_ENV\})")
GITHUB_PATH_PATTERN = re.compile(r">>\s*(?:\$GITHUB_PATH|\$\{GITHUB_PATH\})")
GITHUB_OUTPUT_PATTERN = re.compile(r">>\s*(?:\$GITHUB_OUTPUT|\$\{GITHUB_OUTPUT\})")
GITHUB_STEP_SUMMARY_PATTERN = re.compile(r">>\s*(?:\$GITHUB_STEP_SUMMARY|\$\{GITHUB_STEP_SUMMARY\})|GITHUB_STEP_SUMMARY")
CONTEXT_PATTERN = re.compile(
    r"(github\.[A-Za-z0-9_.-]+|inputs\.[A-Za-z0-9_.-]+|vars\.[A-Za-z0-9_.-]+|"
    r"secrets\.[A-Za-z0-9_.-]+|env\.[A-Za-z0-9_.-]+|matrix\.[A-Za-z0-9_.-]+|"
    r"needs\.[A-Za-z0-9_.-]+|steps\.[A-Za-z0-9_.-]+|runner\.[A-Za-z0-9_.-]+)"
)
SECRET_PATTERN = re.compile(r"\$\{\{\s*secrets\.[A-Za-z0-9_.-]+\s*\}\}")
# Remote script execution: curl/wget piped to a shell, or downloaded then executed.
# Outbound-only requests (curl -X POST, curl -d) are NOT script downloads.
REMOTE_EXEC_PATTERN = re.compile(
    r"(?:curl|wget)\b[^|&\n]*\|\s*(?:bash|sh|python\d*|node|ruby|perl)\b"  # pipe to shell
    r"|bash\s+<\s*\((?:curl|wget)\b"                                        # bash <(curl ...)
    r"|(?:curl|wget)\b[^&\n]*&&\s*(?:bash|sh|chmod\b)",                     # download then exec
    re.IGNORECASE,
)
OUTPUT_WRITE_PATTERN = re.compile(
    r"""(?P<key>[A-Za-z_][A-Za-z0-9_-]*)=(?P<value>.*?)(?:>>\s*(?:\$GITHUB_OUTPUT|\$\{GITHUB_OUTPUT\}))""",
    re.MULTILINE,
)
ENV_WRITE_PATTERN = re.compile(
    r"""(?P<key>[A-Za-z_][A-Za-z0-9_-]*)=(?P<value>.*?)(?:>>\s*(?:\$GITHUB_ENV|\$\{GITHUB_ENV\}))""",
    re.MULTILINE,
)
PATH_WRITE_PATTERN = re.compile(
    r"""(?P<value>.*?)(?:>>\s*(?:\$GITHUB_PATH|\$\{GITHUB_PATH\}))""",
    re.MULTILINE,
)
TAINTED_PREFIXES = (
    "github.event.",
    "github.head_ref",
    # github.base_ref is intentionally excluded: it is the PR's target branch,
    # which must already exist in the base repo and is therefore maintainer-
    # controlled. External attackers (no write access) cannot create branches
    # with malicious names, so this field is not an injection vector.
    "github.ref_name",
    "github.actor",
    "inputs.",
    "matrix.",
    # NOTE: "needs." and "steps." are intentionally excluded here.
    # Their taint is determined by _propagate_workflow_taint() / _merge_taint_sources(),
    # which traces taint from upstream steps/jobs.  Including them as blanket prefixes
    # causes false positives: e.g. ${{ steps.X.outputs.Y }} is marked tainted even when
    # step X only ran git commands and produced no attacker-controlled output.
)

# Fields within github.event.* that are GitHub-controlled (auto-generated integers,
# timestamps, booleans, node IDs) and cannot contain attacker-supplied free text.
# These are excluded from taint tracking to prevent false positives.
_SAFE_GITHUB_EVENT_FIELDS: frozenset[str] = frozenset({
    # Pull request — numeric/boolean/timestamp fields
    "github.event.pull_request.number",
    "github.event.pull_request.id",
    "github.event.pull_request.node_id",
    "github.event.pull_request.state",
    "github.event.pull_request.locked",
    "github.event.pull_request.draft",
    "github.event.pull_request.merged",
    "github.event.pull_request.mergeable",
    "github.event.pull_request.rebaseable",
    "github.event.pull_request.additions",
    "github.event.pull_request.deletions",
    "github.event.pull_request.changed_files",
    "github.event.pull_request.commits",
    "github.event.pull_request.comments",
    "github.event.pull_request.review_comments",
    "github.event.pull_request.created_at",
    "github.event.pull_request.updated_at",
    "github.event.pull_request.closed_at",
    "github.event.pull_request.merged_at",
    "github.event.pull_request.auto_merge",
    # PR base — repo-controlled target branch metadata
    "github.event.pull_request.base.sha",
    "github.event.pull_request.base.ref",
    # Issue — numeric/boolean/timestamp fields
    "github.event.issue.number",
    "github.event.issue.id",
    "github.event.issue.node_id",
    "github.event.issue.state",
    "github.event.issue.locked",
    "github.event.issue.comments",
    "github.event.issue.created_at",
    "github.event.issue.updated_at",
    "github.event.issue.closed_at",
    # workflow_run — GitHub-assigned IDs and status fields
    "github.event.workflow_run.id",
    "github.event.workflow_run.run_number",
    "github.event.workflow_run.run_attempt",
    "github.event.workflow_run.status",
    "github.event.workflow_run.conclusion",
    "github.event.workflow_run.created_at",
    "github.event.workflow_run.updated_at",
    # Release — GitHub-assigned metadata
    "github.event.release.id",
    "github.event.release.node_id",
    "github.event.release.created_at",
    "github.event.release.published_at",
    "github.event.release.draft",
    "github.event.release.prerelease",
    # Sender / repository / organization — platform-controlled identifiers
    "github.event.sender.id",
    "github.event.sender.node_id",
    "github.event.sender.type",
    "github.event.sender.site_admin",
    "github.event.repository.id",
    "github.event.repository.node_id",
    "github.event.repository.size",
    "github.event.repository.stargazers_count",
    "github.event.repository.watchers_count",
    "github.event.repository.forks_count",
    "github.event.repository.open_issues_count",
    "github.event.repository.private",
    "github.event.repository.fork",
    "github.event.repository.archived",
    "github.event.repository.disabled",
    "github.event.repository.pushed_at",
    "github.event.repository.created_at",
    "github.event.repository.updated_at",
    "github.event.organization.id",
    # Check run / check suite
    "github.event.check_run.id",
    "github.event.check_run.status",
    "github.event.check_run.conclusion",
    "github.event.check_suite.id",
    "github.event.check_suite.status",
    "github.event.check_suite.conclusion",
    # Deployment
    "github.event.deployment.id",
    # Installation
    "github.event.installation.id",
})

# ---------------------------------------------------------------------------
# PR-Controlled Variable Classification
# ---------------------------------------------------------------------------
# Maps group names to the exact context variable strings they represent.
# Used by classify_tainted_source() to identify which attacker-controlled
# PR variable is present in a given sink location.
PR_CONTROLLED_VARIABLE_GROUPS: dict[str, frozenset[str]] = {
    "head_ref":              frozenset({"github.head_ref"}),
    "pr_title":              frozenset({"github.event.pull_request.title"}),
    "pr_body":               frozenset({"github.event.pull_request.body"}),
    "issue_body":            frozenset({"github.event.issue.body"}),
    "issue_title":           frozenset({"github.event.issue.title"}),
    "comment_body":          frozenset({"github.event.comment.body"}),
    # discussion trigger — body/title of the discussion post itself
    "discussion_body":       frozenset({"github.event.discussion.body"}),
    "discussion_title":      frozenset({"github.event.discussion.title"}),
    "actor":                 frozenset({"github.actor"}),
    "pr_head_label":         frozenset({"github.event.pull_request.head.label"}),
    "pr_head_sha":           frozenset({"github.event.pull_request.head.sha"}),
    # Fork repo full name — attacker controls this; dangerous in git clone / docker pull
    # e.g. git clone https://github.com/${{ github.event.pull_request.head.repo.full_name }}
    "repo_full_name":        frozenset({"github.event.pull_request.head.repo.full_name"}),
    # Commit message from push events — attacker-controlled via git commit -m
    "commit_message":        frozenset({
        "github.event.head_commit.message",
        "github.event.commits",
    }),
    # workflow_run head_branch — attacker controls via fork PR branch name;
    # identical injection risk to head_ref but in workflow_run-chained workflows
    "workflow_run_head_branch": frozenset({
        "github.event.workflow_run.head_branch",
        "github.event.workflow_run.head_commit.message",
    }),
    # Release body — author-controlled free text used in release notes generation
    "release_body":          frozenset({"github.event.release.body", "github.event.release.name"}),
}

# Prefix-matched groups — any source starting with this prefix belongs to the group.
_PR_CONTROLLED_PREFIXES: dict[str, str] = {
    "github.event.client_payload": "client_payload",
    "github.event.commits":        "commit_message",   # commits[0].message etc.
}


def classify_tainted_source(source: str) -> set[str]:
    """Map a tainted context variable string to its PR-controlled variable group(s).

    Returns a set of group names (e.g. {"head_ref"}, {"pr_body"}, {"client_payload"}).
    Returns an empty set if the source is not a PR-controlled attacker-supplied variable.
    """
    groups: set[str] = set()
    for group, exact_sources in PR_CONTROLLED_VARIABLE_GROUPS.items():
        if source in exact_sources:
            groups.add(group)
    for prefix, group in _PR_CONTROLLED_PREFIXES.items():
        if source.startswith(prefix):
            groups.add(group)
    return groups


def classify_ref(ref: str) -> tuple[str, bool]:
    if SHA_PATTERN.match(ref):
        return "sha", False
    if ref.startswith("v") or re.match(r"^\d+\.\d+", ref):
        return "tag", True
    return "branch", True


def classify_container_ref(image: str) -> tuple[str, bool]:
    normalized = image.strip()
    if not normalized:
        return "unknown", False
    if "@sha256:" in normalized:
        return "digest", False
    if ":" in normalized.rsplit("/", 1)[-1]:
        return "tag", True
    return "implicit_latest", True


def extract_container_refs(container_block: Any) -> tuple[list[str], list[str]]:
    if not container_block:
        return [], []

    images: list[str] = []
    ref_modes: list[str] = []

    candidates: list[str] = []
    if isinstance(container_block, str):
        candidates.append(container_block)
    elif isinstance(container_block, dict):
        image = container_block.get("image")
        if image:
            candidates.append(str(image))

    for image in candidates:
        ref_type, is_mutable = classify_container_ref(image)
        images.append(image)
        ref_modes.append("mutable_tag_reference" if is_mutable else ref_type)

    return sorted(set(images)), sorted(set(ref_modes))


def _load_yaml_file(filepath: Path) -> dict[str, Any] | None:
    with open(filepath) as f:
        raw = yaml.safe_load(f)
    if not raw:
        return None
    return raw


def extract_expressions(value: Any) -> list[ParsedExpression]:
    expressions: list[ParsedExpression] = []
    text = "" if value is None else str(value)
    for match in EXPRESSION_PATTERN.finditer(text):
        expr_body = match.group(1).strip()
        contexts = sorted(set(CONTEXT_PATTERN.findall(expr_body)))
        tainted_sources = [
            ctx for ctx in contexts
            if ctx.startswith(TAINTED_PREFIXES) and ctx not in _SAFE_GITHUB_EVENT_FIELDS
        ]
        expressions.append(
            ParsedExpression(
                raw=match.group(0),
                contexts=contexts,
                tainted_sources=tainted_sources,
            )
        )
    return expressions


def _parse_env_block(env_block: dict[str, Any] | None, scope: str) -> list[ParsedEnvVar]:
    env_vars: list[ParsedEnvVar] = []
    for key, value in (env_block or {}).items():
        expressions = extract_expressions(value)
        tainted_sources = sorted(
            {source for expr in expressions for source in expr.tainted_sources}
        )
        env_vars.append(
            ParsedEnvVar(
                key=str(key),
                value="" if value is None else str(value),
                scope=scope,
                expressions=expressions,
                tainted_sources=tainted_sources,
            )
        )
    return env_vars


def _parse_inputs_block(block: dict[str, Any] | None) -> list[ParsedInput]:
    inputs: list[ParsedInput] = []
    for key, value in (block or {}).items():
        expressions = extract_expressions(value)
        tainted_sources = sorted(
            {source for expr in expressions for source in expr.tainted_sources}
        )
        inputs.append(
            ParsedInput(
                key=str(key),
                value="" if value is None else str(value),
                expressions=expressions,
                tainted_sources=tainted_sources,
            )
        )
    return inputs


def _parse_outputs_block(block: dict[str, Any] | None, scope: str) -> list[ParsedOutput]:
    outputs: list[ParsedOutput] = []
    for key, value in (block or {}).items():
        raw_value = value.get("value") if isinstance(value, dict) else value
        expressions = extract_expressions(raw_value)
        tainted_sources = sorted(
            {source for expr in expressions for source in expr.tainted_sources}
        )
        outputs.append(
            ParsedOutput(
                key=str(key),
                value="" if raw_value is None else str(raw_value),
                scope=scope,
                expressions=expressions,
                tainted_sources=tainted_sources,
            )
        )
    return outputs


def _extract_inline_outputs(run: str) -> list[ParsedOutput]:
    outputs: list[ParsedOutput] = []
    for match in OUTPUT_WRITE_PATTERN.finditer(run):
        value = match.group("value").strip()
        expressions = extract_expressions(value)
        tainted_sources = sorted(
            {source for expr in expressions for source in expr.tainted_sources}
        )
        outputs.append(
            ParsedOutput(
                key=match.group("key"),
                value=value,
                scope="step-run",
                expressions=expressions,
                tainted_sources=tainted_sources,
            )
        )
    return outputs


def _extract_sink_types(run: str, expressions: list[ParsedExpression]) -> list[str]:
    sink_types: set[str] = set()
    if run:
        sink_types.add("shell")
    if GITHUB_ENV_PATTERN.search(run):
        sink_types.add("github_env")
    if GITHUB_PATH_PATTERN.search(run):
        sink_types.add("github_path")
    if GITHUB_OUTPUT_PATTERN.search(run):
        sink_types.add("github_output")
    if GITHUB_STEP_SUMMARY_PATTERN.search(run):
        sink_types.add("step_summary")
    if any(expr.tainted_sources for expr in expressions):
        sink_types.add("dynamic_expression")
    return sorted(sink_types)


def _merge_taint_sources(
    expressions: list[ParsedExpression],
    env_taint: dict[str, list[str]] | None = None,
    step_output_taint: dict[str, list[str]] | None = None,
    step_output_fallback_taint: dict[str, list[str]] | None = None,
    need_output_taint: dict[str, list[str]] | None = None,
) -> list[str]:
    aggregate: set[str] = set()
    for expr in expressions:
        tainted = set(expr.tainted_sources)
        for context in expr.contexts:
            if context.startswith("env."):
                tainted.update((env_taint or {}).get(context.split(".", 1)[1], []))
            elif context.startswith("steps."):
                tainted.update((step_output_taint or {}).get(context, []))
                if ".outputs." in context:
                    fallback_key = context.split(".outputs.", 1)[0] + ".outputs"
                    tainted.update((step_output_fallback_taint or {}).get(fallback_key, []))
            elif context.startswith("needs."):
                tainted.update((need_output_taint or {}).get(context, []))
        expr.tainted_sources = sorted(tainted)
        aggregate.update(expr.tainted_sources)
    return sorted(aggregate)


def extract_step(raw_step: dict[str, Any], step_index: int) -> ParsedStep:
    step_id = str(raw_step.get("id", f"step_{step_index}"))
    name = str(raw_step.get("name", step_id))
    uses = raw_step.get("uses")
    run = raw_step.get("run", "")
    if_condition = raw_step.get("if")
    step_env = _parse_env_block(raw_step.get("env"), "step")
    with_block = raw_step.get("with") or {}
    with_inputs = _parse_inputs_block(with_block)
    expressions = extract_expressions(run) + extract_expressions(if_condition)
    for env_var in step_env:
        expressions.extend(env_var.expressions)
    for input_var in with_inputs:
        expressions.extend(input_var.expressions)

    step = ParsedStep(
        index=step_index,
        id=step_id,
        name=name,
        uses=uses,
        run=run,
        if_condition="" if if_condition is None else str(if_condition),
        shell=raw_step.get("shell"),
        working_directory=raw_step.get("working-directory"),
        expressions=expressions,
        env=step_env,
        with_inputs=with_inputs,
        outputs=_extract_inline_outputs(run),
        continue_on_error=bool(raw_step.get("continue-on-error", False)),
        timeout_minutes=raw_step.get("timeout-minutes"),
    )

    if uses and "@" in uses:
        _, ref = uses.rsplit("@", 1)
        step.ref_type, step.is_mutable_ref = classify_ref(ref)
        step.ref_value = ref

    if uses:
        step.is_local_action = uses.startswith("./")
        step.is_external_action = not step.is_local_action and not uses.startswith("docker://")
        step.is_reusable_workflow = "/.github/workflows/" in uses
        step.dynamic_uses_ref = bool(extract_expressions(uses))
        expressions.extend(extract_expressions(uses))
        normalized_uses = uses.lower()
        if uses.startswith("docker://"):
            image = uses[len("docker://") :]
            ref_type, is_mutable = classify_container_ref(image)
            step.container_image_refs.append(image)
            step.container_ref_modes.append("mutable_tag_reference" if is_mutable else ref_type)
        if normalized_uses.startswith("actions/checkout@"):
            step.checks_out_repo = True
            persist_credentials = with_block.get("persist-credentials")
            step.checkout_persist_credentials = str(persist_credentials).lower() != "false"
            ref_value = with_block.get("ref")
            ref_expressions = extract_expressions(ref_value)
            if any(
                "github.event.pull_request.head" in context
                or "github.head_ref" in context
                for expr in ref_expressions
                for context in expr.contexts
            ):
                step.checkout_ref_is_pr_head = True
        if normalized_uses.startswith("actions/upload-artifact@"):
            step.uploads_artifacts = True
            artifact_name = with_block.get("name")
            if artifact_name:
                step.artifact_names.append(str(artifact_name))
        if normalized_uses.startswith("actions/download-artifact@"):
            step.downloads_artifacts = True
            artifact_name = with_block.get("name")
            if artifact_name:
                step.artifact_names.append(str(artifact_name))
        if normalized_uses.startswith("actions/cache@"):
            step.uses_cache = True
            cache_key = with_block.get("key")
            if cache_key:
                step.cache_keys.append(str(cache_key))
        if normalized_uses.startswith("actions/github-script@"):
            if "script" in with_block:
                step.sink_types.append("github_script")
        if normalized_uses.startswith("aws-actions/configure-aws-credentials@"):
            step.requests_oidc_token = True
            step.cloud_auth_actions.append("aws_oidc")
        if normalized_uses.startswith("azure/login@"):
            step.requests_oidc_token = True
            step.cloud_auth_actions.append("azure_oidc")
        if normalized_uses.startswith("google-github-actions/auth@"):
            step.requests_oidc_token = True
            step.cloud_auth_actions.append("gcp_oidc")
        if normalized_uses.startswith("actions/attest-build-provenance@"):
            step.provenance_tools.append("github_attest_build_provenance")
        if normalized_uses.startswith("sigstore/cosign-installer@"):
            step.signing_tools.append("cosign_installer")
        if normalized_uses.startswith("slsa-framework/slsa-github-generator/"):
            step.provenance_tools.append("slsa_generator")

    if run:
        if GITHUB_ENV_PATTERN.search(run):
            step.env_writes.append("GITHUB_ENV")
            for match in ENV_WRITE_PATTERN.finditer(run):
                value = match.group("value").strip()
                step.env.append(
                    ParsedEnvVar(
                        key=match.group("key"),
                        value=value,
                        scope="step-run",
                        expressions=extract_expressions(value),
                        tainted_sources=sorted(
                            {
                                source
                                for expr in extract_expressions(value)
                                for source in expr.tainted_sources
                            }
                        ),
                    )
                )
        if GITHUB_PATH_PATTERN.search(run):
            step.path_writes.append("GITHUB_PATH")
            for match in PATH_WRITE_PATTERN.finditer(run):
                step.path_writes.append(match.group("value").strip())
        if GITHUB_OUTPUT_PATTERN.search(run):
            step.output_writes.append("GITHUB_OUTPUT")

        step.expressions_in_run = [
            expr.raw for expr in extract_expressions(run) if expr.tainted_sources
        ]

        lowered_run = run.lower()
        if REMOTE_EXEC_PATTERN.search(run) or "invoke-webrequest" in lowered_run:
            step.downloads_remote_script = True
        if "unzip " in lowered_run or "tar " in lowered_run or "7z " in lowered_run:
            step.extracts_archive = True

        package_install_commands = {
            "npm install": "npm",
            "npm ci": "npm",
            "pnpm install": "pnpm",
            "yarn install": "yarn",
            "pip install": "pip",
            "python -m pip install": "pip",
            # Local-install forms that execute fork's build backend (setup.py / pyproject.toml hooks)
            "pip install .": "pip_local",
            "pip install -e": "pip_local",
            "python setup.py": "pip_local",
            "python -m build": "pip_local",
            "uv sync": "pip_local",
            "uv pip install": "pip_local",
            "poetry install": "poetry",
            "bundle install": "bundler",
            "go get ": "go",
            "cargo install": "cargo",
            # Local cargo commands that execute build.rs from the checked-out source tree
            "cargo build": "cargo_local",
            "cargo test": "cargo_local",
            "cargo run": "cargo_local",
            "cargo check": "cargo_local",
            "cargo bench": "cargo_local",
            "composer install": "composer",
            "mvn install": "maven",
            "mvn package": "maven",
            "mvn compile": "maven",
            "mvnw install": "maven",
            "mvnw package": "maven",
            "mvnw compile": "maven",
            "dotnet restore": "nuget",
            "dotnet build": "nuget",
            "nuget install": "nuget",
            "dotnet add package": "nuget",
        }
        for token, ecosystem in package_install_commands.items():
            if token in lowered_run:
                step.package_installs.append(ecosystem)

        publish_commands = {
            "npm publish": "npm_publish",
            "gh release": "gh_release",
            "docker push": "docker_push",
            "twine upload": "twine_upload",
            "cargo publish": "cargo_publish",
            "gem push": "gem_push",
            "gcloud artifacts": "gcloud_artifacts",
        }
        for token, publish_type in publish_commands.items():
            if token in lowered_run:
                step.publishes_artifacts.append(publish_type)

        if "docker pull" in lowered_run:
            step.container_image_refs.append("docker_pull")
            step.container_ref_modes.append("mutable_tag_reference")
        if any(token in lowered_run for token in ("aws sts assume-role-with-web-identity", "azure/login", "gcloud iam workload-identity-pools", "google-github-actions/auth")):
            step.requests_oidc_token = True
        signing_commands = {
            "cosign sign": "cosign",
            "gpg --sign": "gpg",
            "gpg --detach-sign": "gpg",
            "minisign -s": "minisign",
        }
        for token, tool in signing_commands.items():
            if token in lowered_run:
                step.signing_tools.append(tool)
        provenance_commands = {
            "gh attestation sign": "github_attestation",
            "gh attestation verify": "github_attestation_verify",
            "cosign attest": "cosign_attest",
            "slsa-verifier": "slsa_verifier",
            "in-toto": "in_toto",
            "provenance": "provenance",
        }
        for token, tool in provenance_commands.items():
            if token in lowered_run:
                step.provenance_tools.append(tool)

    existing_sink_types = list(step.sink_types)
    step.sink_types = _extract_sink_types(run, expressions)
    step.sink_types.extend(existing_sink_types)
    step.tainted_sources = sorted(
        {
            source
            for expr in expressions
            for source in expr.tainted_sources
        }
    )

    for val in [run, if_condition, uses]:
        step.secrets_referenced.extend(SECRET_PATTERN.findall("" if val is None else str(val)))
    for env_var in step_env:
        step.secrets_referenced.extend(SECRET_PATTERN.findall(env_var.value))
    for input_var in with_inputs:
        step.secrets_referenced.extend(SECRET_PATTERN.findall(input_var.value))
    step.secrets_referenced = sorted(set(step.secrets_referenced))
    step.package_installs = sorted(set(step.package_installs))
    step.container_image_refs = sorted(set(step.container_image_refs))
    step.container_ref_modes = sorted(set(step.container_ref_modes))
    step.publishes_artifacts = sorted(set(step.publishes_artifacts))
    step.artifact_names = sorted(set(step.artifact_names))
    step.cache_keys = sorted(set(step.cache_keys))
    step.cloud_auth_actions = sorted(set(step.cloud_auth_actions))
    step.signing_tools = sorted(set(step.signing_tools))
    step.provenance_tools = sorted(set(step.provenance_tools))
    step.sink_types = sorted(set(step.sink_types))

    # --- Per-sink taint classification ---
    # Capture which PR-controlled source variables appear in each specific sink location.
    # These use direct (pre-propagation) taint for run/if/uses/name; with_inputs and
    # step_env taint is also direct here (propagation updates their tainted_sources later).
    _run_exprs = extract_expressions(run) if run else []
    step.tainted_in_run = sorted({
        src for expr in _run_exprs for src in expr.tainted_sources
    })
    _if_exprs = extract_expressions(if_condition) if if_condition else []
    step.tainted_in_if = sorted({
        src for expr in _if_exprs for src in expr.tainted_sources
    })
    step.tainted_in_with = sorted({
        src for inp in with_inputs for src in inp.tainted_sources
    })
    step.tainted_in_env = sorted({
        src for env_var in step_env for src in env_var.tainted_sources
    })
    if uses:
        _uses_exprs = extract_expressions(uses)
        step.tainted_in_uses = sorted({
            src for expr in _uses_exprs for src in expr.tainted_sources
        })
    _name_exprs = extract_expressions(name)
    step.tainted_in_name = sorted({
        src for expr in _name_exprs for src in expr.tainted_sources
    })
    if uses and uses.lower().startswith("actions/github-script@") and "script" in with_block:
        _script_exprs = extract_expressions(with_block["script"])
        step.tainted_in_github_script = sorted({
            src for expr in _script_exprs for src in expr.tainted_sources
        })

    return step


def _normalize_needs(needs: Any) -> list[str]:
    if isinstance(needs, list):
        return [str(item) for item in needs]
    if needs:
        return [str(needs)]
    return []


def _parse_workflow_inputs(on_block: Any) -> list[ParsedInput]:
    if not isinstance(on_block, dict):
        return []

    inputs: list[ParsedInput] = []
    for trigger_name in ("workflow_dispatch", "workflow_call"):
        trigger = on_block.get(trigger_name, {})
        trigger_inputs = trigger.get("inputs", {}) if isinstance(trigger, dict) else {}
        for key, value in trigger_inputs.items():
            normalized = value if isinstance(value, dict) else {"value": value}
            serialized = yaml.safe_dump(normalized, sort_keys=True).strip()
            expressions = extract_expressions(serialized)
            tainted_sources = sorted(
                {source for expr in expressions for source in expr.tainted_sources}
            )
            inputs.append(
                ParsedInput(
                    key=str(key),
                    value=serialized,
                    expressions=expressions,
                    tainted_sources=tainted_sources,
                )
            )
    return inputs


def _propagate_workflow_taint(workflow: ParsedWorkflow) -> None:
    workflow_env_taint = {env.key: env.tainted_sources for env in workflow.env}
    job_output_lookup: dict[str, list[str]] = {}

    for job in workflow.jobs:
        job_env_taint = dict(workflow_env_taint)
        for env_var in job.env:
            env_var.tainted_sources = _merge_taint_sources(
                env_var.expressions,
                env_taint=job_env_taint,
                need_output_taint=job_output_lookup,
            )
            job_env_taint[env_var.key] = env_var.tainted_sources

        step_output_lookup: dict[str, list[str]] = {}
        step_output_fallback_lookup: dict[str, list[str]] = {}
        for step in job.steps:
            step_env_taint = dict(job_env_taint)
            for env_var in step.env:
                env_var.tainted_sources = _merge_taint_sources(
                    env_var.expressions,
                    env_taint=step_env_taint,
                    step_output_taint=step_output_lookup,
                    step_output_fallback_taint=step_output_fallback_lookup,
                    need_output_taint=job_output_lookup,
                )
                step_env_taint[env_var.key] = env_var.tainted_sources

            for input_var in step.with_inputs:
                input_var.tainted_sources = _merge_taint_sources(
                    input_var.expressions,
                    env_taint=step_env_taint,
                    step_output_taint=step_output_lookup,
                    step_output_fallback_taint=step_output_fallback_lookup,
                    need_output_taint=job_output_lookup,
                )

            for output_var in step.outputs:
                output_var.tainted_sources = _merge_taint_sources(
                    output_var.expressions,
                    env_taint=step_env_taint,
                    step_output_taint=step_output_lookup,
                    step_output_fallback_taint=step_output_fallback_lookup,
                    need_output_taint=job_output_lookup,
                )
                step_output_lookup[f"steps.{step.id}.outputs.{output_var.key}"] = output_var.tainted_sources

            step.tainted_sources = _merge_taint_sources(
                step.expressions,
                env_taint=step_env_taint,
                step_output_taint=step_output_lookup,
                step_output_fallback_taint=step_output_fallback_lookup,
                need_output_taint=job_output_lookup,
            )

            if step.is_external_action or step.is_reusable_workflow:
                fallback_sources = sorted(
                    {
                        *step.tainted_sources,
                        *(source for input_var in step.with_inputs for source in input_var.tainted_sources),
                        *(source for env_var in step.env for source in env_var.tainted_sources),
                    }
                )
                if fallback_sources:
                    step_output_fallback_lookup[f"steps.{step.id}.outputs"] = fallback_sources

        for output_var in job.outputs:
            output_var.tainted_sources = _merge_taint_sources(
                output_var.expressions,
                env_taint=job_env_taint,
                step_output_taint=step_output_lookup,
                step_output_fallback_taint=step_output_fallback_lookup,
                need_output_taint=job_output_lookup,
            )
            job_output_lookup[f"needs.{job.id}.outputs.{output_var.key}"] = output_var.tainted_sources

        _merge_taint_sources(
            job.expressions,
            env_taint=job_env_taint,
            step_output_taint=step_output_lookup,
            step_output_fallback_taint=step_output_fallback_lookup,
            need_output_taint=job_output_lookup,
        )

    for output_var in workflow.outputs:
        output_var.tainted_sources = _merge_taint_sources(
            output_var.expressions,
            env_taint=workflow_env_taint,
            need_output_taint=job_output_lookup,
        )


def parse_workflow(filepath: Path, repo_root: Path | None = None) -> ParsedWorkflow | None:
    raw = _load_yaml_file(filepath)
    if not raw:
        return None
    return parse_workflow_data(raw, filepath, repo_root)


def parse_workflow_data(
    raw: dict[str, Any],
    source_path: Path | str,
    repo_root: Path | None = None,
) -> ParsedWorkflow | None:
    if not raw:
        return None

    source_path = Path(source_path)
    on_block = raw.get("on", raw.get(True, {}))
    triggers = list(on_block.keys()) if isinstance(on_block, dict) else [str(on_block)]
    has_prt = "pull_request_target" in triggers
    workflow_env = _parse_env_block(raw.get("env"), "workflow")

    # Parse concurrency
    concurrency_raw = raw.get("concurrency", {})
    if isinstance(concurrency_raw, str):
        workflow_concurrency = concurrency_raw
        workflow_concurrency_cancel = False
    elif isinstance(concurrency_raw, dict):
        workflow_concurrency = str(concurrency_raw.get("group", ""))
        workflow_concurrency_cancel = bool(concurrency_raw.get("cancel-in-progress", False))
    else:
        workflow_concurrency = None
        workflow_concurrency_cancel = False

    # Parse defaults
    defaults_raw = raw.get("defaults", {}) or {}
    defaults_run = defaults_raw.get("run", {}) or {} if isinstance(defaults_raw, dict) else {}
    defaults_shell = str(defaults_run.get("shell", "")) or None if isinstance(defaults_run, dict) else None
    defaults_working_dir = str(defaults_run.get("working-directory", "")) or None if isinstance(defaults_run, dict) else None

    # Extract workflow_run branches filter — used to determine external reachability.
    # If workflow_run.branches is absent the workflow fires for any branch (reachable);
    # if it lists specific non-wildcard branches it requires write/merge to trigger.
    workflow_run_branches: list[str] | None = None
    if isinstance(on_block, dict) and "workflow_run" in on_block:
        wr_config = on_block.get("workflow_run") or {}
        if isinstance(wr_config, dict) and "branches" in wr_config:
            raw_branches = wr_config["branches"]
            if isinstance(raw_branches, list):
                workflow_run_branches = [str(b) for b in raw_branches]
            elif isinstance(raw_branches, str):
                workflow_run_branches = [raw_branches]

    workflow_inputs = _parse_workflow_inputs(on_block)
    workflow_outputs = []
    if isinstance(on_block, dict):
        workflow_call = on_block.get("workflow_call", {})
        if isinstance(workflow_call, dict):
            workflow_outputs = _parse_outputs_block(
                workflow_call.get("outputs"), "workflow"
            )

    # Detect composite action files (action.yml with runs.using: composite).
    # These have no jobs block — steps live under runs.steps[].
    # Synthesize a single job so steps flow through the normal analysis pipeline.
    runs_block = raw.get("runs", {}) or {}
    is_composite_action = str(runs_block.get("using", "")).lower() == "composite"

    jobs: list[ParsedJob] = []
    if is_composite_action:
        triggers = []
        has_prt = False
        composite_steps_raw = runs_block.get("steps", []) or []
        composite_steps = [
            extract_step(step, index)
            for index, step in enumerate(composite_steps_raw)
            if step
        ]
        jobs = [
            ParsedJob(
                id="_composite_action",
                name="_composite_action",
                runs_on="",
                is_self_hosted=False,
                permissions={},
                steps=composite_steps,
                env=[],
                outputs=[],
                environment=None,
                needs=[],
                if_condition="",
                strategy={},
                container={},
                services={},
                uses=None,
                with_inputs=[],
                secrets_inherited=False,
                expressions=[],
                continue_on_error=False,
                timeout_minutes=None,
                concurrency=None,
                concurrency_cancel_in_progress=False,
            )
        ]

    for job_id, job_raw in ({} if is_composite_action else (raw.get("jobs", {}) or {})).items():
        if not job_raw:
            continue

        job_uses = job_raw.get("uses")
        job_env = _parse_env_block(job_raw.get("env"), "job")
        job_outputs = _parse_outputs_block(job_raw.get("outputs"), "job")
        job_inputs = _parse_inputs_block(job_raw.get("with"))
        job_expressions = extract_expressions(job_raw.get("if")) + extract_expressions(job_uses)
        for env_var in job_env:
            job_expressions.extend(env_var.expressions)
        for job_input in job_inputs:
            job_expressions.extend(job_input.expressions)
        for output_var in job_outputs:
            job_expressions.extend(output_var.expressions)

        steps_raw = [] if job_uses else (job_raw.get("steps", []) or [])
        steps = [extract_step(step, index) for index, step in enumerate(steps_raw) if step]

        # Job-level concurrency
        job_concurrency_raw = job_raw.get("concurrency", {})
        if isinstance(job_concurrency_raw, str):
            job_concurrency = job_concurrency_raw
            job_concurrency_cancel = False
        elif isinstance(job_concurrency_raw, dict):
            job_concurrency = str(job_concurrency_raw.get("group", ""))
            job_concurrency_cancel = bool(job_concurrency_raw.get("cancel-in-progress", False))
        else:
            job_concurrency = None
            job_concurrency_cancel = False

        jobs.append(
            ParsedJob(
                id=str(job_id),
                name=str(job_raw.get("name", job_id)),
                runs_on=str(job_raw.get("runs-on", "")),
                is_self_hosted="self-hosted" in str(job_raw.get("runs-on", "")),
                permissions=job_raw.get("permissions", {}) or {},
                steps=steps,
                env=job_env,
                outputs=job_outputs,
                environment=job_raw.get("environment"),
                needs=_normalize_needs(job_raw.get("needs")),
                if_condition="" if job_raw.get("if") is None else str(job_raw.get("if")),
                strategy=job_raw.get("strategy", {}) or {},
                container=job_raw.get("container", {}) or {},
                services=job_raw.get("services", {}) or {},
                uses=job_uses,
                with_inputs=job_inputs,
                secrets_inherited=job_raw.get("secrets") == "inherit",
                expressions=job_expressions,
                continue_on_error=bool(job_raw.get("continue-on-error", False)),
                timeout_minutes=job_raw.get("timeout-minutes"),
                concurrency=job_concurrency,
                concurrency_cancel_in_progress=job_concurrency_cancel,
            )
        )

    relative_path = str(source_path)
    if repo_root is not None:
        try:
            relative_path = str(source_path.resolve().relative_to(repo_root.resolve()))
        except ValueError:
            relative_path = str(source_path)

    workflow = ParsedWorkflow(
        name=str(raw.get("name", source_path.name)),
        path=str(source_path),
        repo_root="" if repo_root is None else str(repo_root),
        file_name=source_path.name,
        relative_path=relative_path,
        triggers=triggers,
        has_pull_request_target=has_prt,
        jobs=jobs,
        permissions=raw.get("permissions", {}) or {},
        env=workflow_env,
        inputs=workflow_inputs,
        outputs=workflow_outputs,
        concurrency=workflow_concurrency,
        concurrency_cancel_in_progress=workflow_concurrency_cancel,
        defaults_shell=defaults_shell,
        defaults_working_directory=defaults_working_dir,
        workflow_run_branches=workflow_run_branches,
    )
    _propagate_workflow_taint(workflow)
    return workflow


def parse_repo(repo_path: Path) -> list[ParsedWorkflow]:
    workflows: list[ParsedWorkflow] = []
    for pattern in (".github/workflows/*.yml", ".github/workflows/*.yaml"):
        for wf_file in repo_path.glob(pattern):
            parsed = parse_workflow(wf_file, repo_path)
            if parsed:
                workflows.append(parsed)
    return workflows
