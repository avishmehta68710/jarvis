from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


def _extract_dockerfile_signals(dockerfile_path: Path) -> dict[str, Any]:
    if not dockerfile_path.exists() or not dockerfile_path.is_file():
        return {}

    text = dockerfile_path.read_text(errors="ignore")
    lowered = text.lower()
    container_image_refs: list[str] = []
    container_ref_modes: list[str] = []
    package_installs: list[str] = []
    publishes_artifacts: list[str] = []
    cloud_auth_actions: list[str] = []
    downloads_remote_script = False

    from graph.parser.workflow_parser import classify_container_ref

    for line in text.splitlines():
        stripped = line.strip()
        upper = stripped.upper()
        if upper.startswith("FROM "):
            image = stripped[5:].split(" AS ", 1)[0].strip()
            if image:
                ref_type, is_mutable = classify_container_ref(image)
                container_image_refs.append(image)
                container_ref_modes.append("mutable_tag_reference" if is_mutable else ref_type)

    if "curl " in lowered or "wget " in lowered or "invoke-webrequest" in lowered:
        downloads_remote_script = True

    package_install_commands = {
        "npm install": "npm",
        "npm ci": "npm",
        "pnpm install": "pnpm",
        "yarn install": "yarn",
        "pip install": "pip",
        "python -m pip install": "pip",
        "poetry install": "poetry",
        "bundle install": "bundler",
        "go get ": "go",
        "cargo install": "cargo",
        "composer install": "composer",
        "apt-get install": "apt",
        "apk add": "apk",
        "yum install": "yum",
    }
    for token, ecosystem in package_install_commands.items():
        if token in lowered:
            package_installs.append(ecosystem)

    publish_commands = {
        "npm publish": "npm_publish",
        "docker push": "docker_push",
        "twine upload": "twine_upload",
        "cargo publish": "cargo_publish",
        "gem push": "gem_push",
    }
    for token, publish_type in publish_commands.items():
        if token in lowered:
            publishes_artifacts.append(publish_type)

    if "aws sts assume-role-with-web-identity" in lowered:
        cloud_auth_actions.append("aws_oidc")
    if "gcloud iam workload-identity-pools" in lowered:
        cloud_auth_actions.append("gcp_oidc")
    if "azure/login" in lowered:
        cloud_auth_actions.append("azure_oidc")

    return {
        "container_image_refs": sorted(set(container_image_refs)),
        "container_ref_modes": sorted(set(container_ref_modes)),
        "package_installs": sorted(set(package_installs)),
        "publishes_artifacts": sorted(set(publishes_artifacts)),
        "cloud_auth_actions": sorted(set(cloud_auth_actions)),
        "downloads_remote_script": downloads_remote_script,
    }


@dataclass
class ParsedActionMetadata:
    name: str
    path: str
    description: str
    inputs: list[dict[str, Any]] = field(default_factory=list)
    outputs: list[dict[str, Any]] = field(default_factory=list)
    runs_using: str = ""
    runs_main: str = ""
    runs_post: str = ""
    nested_external_uses: list[str] = field(default_factory=list)
    nested_reusable_workflows: list[str] = field(default_factory=list)
    nested_mutable_ref_modes: list[str] = field(default_factory=list)
    nested_sink_types: list[str] = field(default_factory=list)
    downloads_remote_script: bool = False
    package_installs: list[str] = field(default_factory=list)
    publishes_artifacts: list[str] = field(default_factory=list)
    requests_oidc_token: bool = False
    cloud_auth_actions: list[str] = field(default_factory=list)
    container_image_refs: list[str] = field(default_factory=list)
    container_ref_modes: list[str] = field(default_factory=list)
    checks_out_repo: bool = False
    uses_cache: bool = False
    cache_keys: list[str] = field(default_factory=list)
    signing_tools: list[str] = field(default_factory=list)
    provenance_tools: list[str] = field(default_factory=list)


def discover_action_files(repo_path: Path) -> list[Path]:
    action_files: list[Path] = []
    for pattern in ("**/action.yml", "**/action.yaml"):
        action_files.extend(repo_path.glob(pattern))
    return sorted({path.resolve() for path in action_files})


def find_owning_action_file(workflow_path: Path, repo_path: Path) -> Path | None:
    workflow_path = workflow_path.resolve()
    repo_path = repo_path.resolve()
    current = workflow_path.parent

    while True:
        for candidate_name in ("action.yml", "action.yaml"):
            candidate = current / candidate_name
            if candidate.exists():
                return candidate.resolve()
        if current == repo_path or current.parent == current:
            break
        current = current.parent

    for candidate_name in ("action.yml", "action.yaml"):
        candidate = repo_path / candidate_name
        if candidate.exists():
            return candidate.resolve()
    return None


def _parse_action_metadata(
    raw: dict[str, Any],
    path: str,
    default_name: str,
    base_dir: Path | None = None,
) -> ParsedActionMetadata | None:
    if not raw:
        return None

    inputs = []
    for key, value in (raw.get("inputs", {}) or {}).items():
        normalized = value if isinstance(value, dict) else {"value": value}
        inputs.append(
            {
                "key": str(key),
                "description": str(normalized.get("description", "")),
                "required": bool(normalized.get("required", False)),
                "default": "" if normalized.get("default") is None else str(normalized.get("default")),
            }
        )

    outputs = []
    for key, value in (raw.get("outputs", {}) or {}).items():
        normalized = value if isinstance(value, dict) else {"value": value}
        outputs.append(
            {
                "key": str(key),
                "description": str(normalized.get("description", "")),
                "value": "" if normalized.get("value") is None else str(normalized.get("value")),
            }
        )

    runs = raw.get("runs", {}) or {}
    nested_external_uses: list[str] = []
    nested_reusable_workflows: list[str] = []
    nested_mutable_ref_modes: list[str] = []
    nested_sink_types: list[str] = []
    package_installs: list[str] = []
    publishes_artifacts: list[str] = []
    cloud_auth_actions: list[str] = []
    container_image_refs: list[str] = []
    container_ref_modes: list[str] = []
    cache_keys: list[str] = []
    signing_tools: list[str] = []
    provenance_tools: list[str] = []
    downloads_remote_script = False
    requests_oidc_token = False
    checks_out_repo = False
    uses_cache = False

    if runs.get("using") == "composite":
        from graph.parser.workflow_parser import extract_step

        for index, step_raw in enumerate(runs.get("steps") or []):
            if not isinstance(step_raw, dict):
                continue
            step = extract_step(step_raw, index)
            if step.uses and step.is_external_action:
                nested_external_uses.append(step.uses)
                if step.is_reusable_workflow:
                    nested_reusable_workflows.append(step.uses)
                if step.is_mutable_ref:
                    nested_mutable_ref_modes.append("mutable_tag_reference")
                elif step.ref_type:
                    nested_mutable_ref_modes.append(step.ref_type)
            if step.uses and step.is_reusable_workflow:
                nested_reusable_workflows.append(step.uses)
            nested_sink_types.extend(step.sink_types)
            package_installs.extend(step.package_installs)
            publishes_artifacts.extend(step.publishes_artifacts)
            cloud_auth_actions.extend(step.cloud_auth_actions)
            container_image_refs.extend(step.container_image_refs)
            container_ref_modes.extend(step.container_ref_modes)
            cache_keys.extend(step.cache_keys)
            signing_tools.extend(step.signing_tools)
            provenance_tools.extend(step.provenance_tools)
            downloads_remote_script = downloads_remote_script or step.downloads_remote_script
            requests_oidc_token = requests_oidc_token or step.requests_oidc_token
            checks_out_repo = checks_out_repo or step.checks_out_repo
            uses_cache = uses_cache or step.uses_cache
    elif runs.get("using") == "docker":
        from graph.parser.workflow_parser import classify_container_ref

        image = str(runs.get("image", "")).strip()
        if image:
            if image.startswith("Dockerfile") and base_dir is not None:
                dockerfile_signals = _extract_dockerfile_signals(base_dir / image)
                container_image_refs.extend(dockerfile_signals.get("container_image_refs", []))
                container_ref_modes.extend(dockerfile_signals.get("container_ref_modes", []))
                package_installs.extend(dockerfile_signals.get("package_installs", []))
                publishes_artifacts.extend(dockerfile_signals.get("publishes_artifacts", []))
                cloud_auth_actions.extend(dockerfile_signals.get("cloud_auth_actions", []))
                downloads_remote_script = downloads_remote_script or dockerfile_signals.get("downloads_remote_script", False)
            elif not image.startswith("Dockerfile"):
                ref_type, is_mutable = classify_container_ref(image)
                container_image_refs.append(image)
                container_ref_modes.append("mutable_tag_reference" if is_mutable else ref_type)
        nested_sink_types.append("docker_action")
    elif str(runs.get("using", "")).startswith("node"):
        nested_sink_types.append("node_action")

    return ParsedActionMetadata(
        name=str(raw.get("name", default_name)),
        path=path,
        description=str(raw.get("description", "")),
        inputs=inputs,
        outputs=outputs,
        runs_using=str(runs.get("using", "")),
        runs_main=str(runs.get("main", "")),
        runs_post=str(runs.get("post", "")),
        nested_external_uses=sorted(set(nested_external_uses)),
        nested_reusable_workflows=sorted(set(nested_reusable_workflows)),
        nested_mutable_ref_modes=sorted(set(nested_mutable_ref_modes)),
        nested_sink_types=sorted(set(nested_sink_types)),
        downloads_remote_script=downloads_remote_script,
        package_installs=sorted(set(package_installs)),
        publishes_artifacts=sorted(set(publishes_artifacts)),
        requests_oidc_token=requests_oidc_token,
        cloud_auth_actions=sorted(set(cloud_auth_actions)),
        container_image_refs=sorted(set(container_image_refs)),
        container_ref_modes=sorted(set(container_ref_modes)),
        checks_out_repo=checks_out_repo,
        uses_cache=uses_cache,
        cache_keys=sorted(set(cache_keys)),
        signing_tools=sorted(set(signing_tools)),
        provenance_tools=sorted(set(provenance_tools)),
    )


def parse_action_file(filepath: Path) -> ParsedActionMetadata | None:
    with open(filepath) as f:
        raw = yaml.safe_load(f)
    return _parse_action_metadata(raw, str(filepath), filepath.parent.name, filepath.parent)


def parse_action_definition(raw: dict[str, Any], source_id: str) -> ParsedActionMetadata | None:
    default_name = source_id.rsplit("/", 1)[-1] or source_id
    return _parse_action_metadata(raw, source_id, default_name)
