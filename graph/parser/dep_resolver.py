# parser/dep_resolver.py
import requests
import yaml
import os
import base64
from functools import lru_cache

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")
HEADERS = {"Authorization": f"token {GITHUB_TOKEN}",
           "Accept": "application/vnd.github.v3+json"}

@lru_cache(maxsize=1024)
def fetch_repo_file_definition(owner_repo: str, path: str, ref: str) -> dict | None:
    url = f"https://api.github.com/repos/{owner_repo}/contents/{path}?ref={ref}"
    try:
        r = requests.get(url, headers=HEADERS, timeout=10)
    except requests.RequestException:
        return None
    if r.status_code == 200:
        content = base64.b64decode(r.json()["content"]).decode()
        return yaml.safe_load(content)
    return None


def _parse_action_ref(uses: str) -> tuple[str, str, str] | None:
    """Parse 'owner/repo/subpath@ref' into (owner_repo, sub_path, ref).
    Returns None for docker:// or ./ references."""
    if uses.startswith("docker://") or uses.startswith("./"):
        return None
    if "@" not in uses:
        return None
    owner_repo_path, ref = uses.rsplit("@", 1)
    parts = owner_repo_path.split("/")
    if len(parts) < 2:
        return None
    owner_repo = f"{parts[0]}/{parts[1]}"
    sub_path = "/".join(parts[2:]) if len(parts) > 2 else ""
    return (owner_repo, sub_path, ref)


@lru_cache(maxsize=512)
def fetch_action_definition(owner_repo: str, ref: str, sub_path: str = "") -> dict | None:
    """
    Fetches action.yml or action.yaml from a GitHub action repo.
    Supports sub-path actions (e.g., actions/cache/save -> save/action.yml).
    Returns parsed YAML or None.
    """
    prefix = f"{sub_path}/" if sub_path else ""
    for filename in ["action.yml", "action.yaml"]:
        action_def = fetch_repo_file_definition(owner_repo, f"{prefix}{filename}", ref)
        if action_def:
            return action_def
    return None


@lru_cache(maxsize=512)
def fetch_reusable_workflow_definition(owner_repo: str, workflow_path: str, ref: str) -> dict | None:
    return fetch_repo_file_definition(owner_repo, workflow_path, ref)

def resolve_transitive_deps(uses: str, depth: int = 0, max_depth: int = 3, _seen: set | None = None) -> list[dict]:
    """
    Returns a flat list of all transitive action dependencies.
    Each entry: {uses, owner_repo, sub_path, ref, ref_type, is_mutable, depth}
    Handles sub-path actions like actions/cache/save@v4.
    Includes cycle detection via _seen set.
    """
    if _seen is None:
        _seen = set()
    if depth > max_depth or uses in _seen:
        return []
    _seen.add(uses)

    parsed = _parse_action_ref(uses)
    if parsed is None:
        return []

    owner_repo, sub_path, ref = parsed

    from graph.parser.workflow_parser import classify_ref
    ref_type, is_mutable = classify_ref(ref)

    deps = [{
        "uses": uses,
        "owner_repo": owner_repo,
        "sub_path": sub_path,
        "ref": ref,
        "ref_type": ref_type,
        "is_mutable": is_mutable,
        "depth": depth,
    }]

    action_def = fetch_action_definition(owner_repo, ref, sub_path)
    if not action_def:
        return deps

    runs = action_def.get("runs", {})

    # Composite actions have nested steps
    if runs.get("using") == "composite":
        for step in (runs.get("steps") or []):
            child_uses = step.get("uses")
            if child_uses:
                deps.extend(resolve_transitive_deps(child_uses, depth + 1, max_depth, _seen))

    return deps
