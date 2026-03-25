from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

import requests


@dataclass
class EnvironmentProtection:
    name: str
    wait_timer: int = 0
    required_reviewers: int = 0
    custom_deployment_rules: int = 0
    protected_branches: bool = False


@dataclass
class BranchProtection:
    name: str
    protected: bool = False
    required_pull_request_reviews: bool = False
    required_status_checks: bool = False
    enforce_admins: bool = False


@dataclass
class RepoSecurityMetadata:
    environments: dict[str, EnvironmentProtection] = field(default_factory=dict)
    protected_branches: dict[str, BranchProtection] = field(default_factory=dict)
    default_workflow_permissions: str = ""  # "read" or "write"
    is_public: bool = False
    has_org_secrets: bool = False


class GitHubRepoMetadataClient:
    def __init__(self, token: str, api_base_url: str = "https://api.github.com"):
        self.api_base_url = api_base_url.rstrip("/")
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": "2022-11-28",
            }
        )

    def _get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any] | list[Any]:
        response = self.session.get(f"{self.api_base_url}{path}", params=params, timeout=20)
        response.raise_for_status()
        return response.json()

    def fetch_repo_security_metadata(self, owner: str, repo: str) -> RepoSecurityMetadata:
        metadata = RepoSecurityMetadata()
        metadata.environments = self._fetch_environments(owner, repo)
        metadata.protected_branches = self._fetch_protected_branches(owner, repo)
        self._fetch_repo_settings(owner, repo, metadata)
        return metadata

    def _fetch_repo_settings(self, owner: str, repo: str, metadata: RepoSecurityMetadata) -> None:
        """Fetch repo-level settings: visibility, default workflow permissions, org secrets."""
        try:
            repo_data = self._get(f"/repos/{owner}/{repo}")
            metadata.is_public = repo_data.get("visibility") == "public" or not repo_data.get("private", True)
        except requests.HTTPError:
            pass

        try:
            actions_data = self._get(f"/repos/{owner}/{repo}/actions/permissions/workflow")
            metadata.default_workflow_permissions = actions_data.get("default_workflow_permissions", "")
        except requests.HTTPError:
            pass

        try:
            org = owner
            secrets_data = self._get(f"/orgs/{org}/actions/secrets", params={"per_page": 1})
            metadata.has_org_secrets = int(secrets_data.get("total_count", 0)) > 0
        except requests.HTTPError:
            pass

    def _fetch_environments(self, owner: str, repo: str) -> dict[str, EnvironmentProtection]:
        payload = self._get(f"/repos/{owner}/{repo}/environments")
        environments: dict[str, EnvironmentProtection] = {}
        for item in payload.get("environments", []):
            name = str(item.get("name", "")).strip()
            if not name:
                continue
            protection_rules = item.get("protection_rules", []) or []
            env = EnvironmentProtection(
                name=name,
                wait_timer=sum(
                    int(rule.get("wait_timer", 0))
                    for rule in protection_rules
                    if rule.get("type") == "wait_timer"
                ),
                required_reviewers=sum(
                    len(rule.get("reviewers", []) or [])
                    for rule in protection_rules
                    if rule.get("type") == "required_reviewers"
                ),
                protected_branches=bool((item.get("deployment_branch_policy") or {}).get("protected_branches")),
            )

            custom_rules = self._fetch_deployment_protection_rules(owner, repo, name)
            env.custom_deployment_rules = custom_rules
            environments[name] = env
        return environments

    def _fetch_deployment_protection_rules(self, owner: str, repo: str, environment_name: str) -> int:
        encoded = quote(environment_name, safe="")
        try:
            payload = self._get(
                f"/repos/{owner}/{repo}/environments/{encoded}/deployment_protection_rules"
            )
        except requests.HTTPError:
            return 0
        return int(payload.get("total_count", 0))

    def _fetch_protected_branches(self, owner: str, repo: str) -> dict[str, BranchProtection]:
        payload = self._get(
            f"/repos/{owner}/{repo}/branches",
            params={"protected": "true", "per_page": 100},
        )
        branches: dict[str, BranchProtection] = {}
        for item in payload if isinstance(payload, list) else []:
            name = str(item.get("name", "")).strip()
            if not name:
                continue
            protection = item.get("protection", {}) or {}
            required_status_checks = bool(protection.get("required_status_checks"))
            branch = BranchProtection(
                name=name,
                protected=bool(item.get("protected")),
                required_status_checks=required_status_checks,
            )
            branches[name] = branch

        for branch_name, branch in list(branches.items()):
            try:
                detail = self._get(f"/repos/{owner}/{repo}/branches/{quote(branch_name, safe='')}/protection")
            except requests.HTTPError:
                continue
            branch.required_pull_request_reviews = bool(detail.get("required_pull_request_reviews"))
            branch.required_status_checks = bool(detail.get("required_status_checks"))
            branch.enforce_admins = bool((detail.get("enforce_admins") or {}).get("enabled"))

        return branches
