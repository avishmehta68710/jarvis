"""Knowledge-base helpers."""

from kb.chroma_store import AttackCase, AttackKnowledgeBase, load_attack_cases
from kb.github_repo_metadata import (
    BranchProtection,
    EnvironmentProtection,
    GitHubRepoMetadataClient,
    RepoSecurityMetadata,
)
from kb.retrieval import build_attack_query_for_threat_model, build_attack_query_for_workflow, find_workflow_for_retrieval
from kb.llm_analyst import LLMAnalystConfig, LLMAnalystResult, LLMThreatAnalyst
from kb.threat_modeling import (
    ThreatModel,
    ThreatPattern,
    build_artifact_lineage,
    extract_security_facts,
    generate_repo_threat_models,
    generate_threat_models,
    serialize_repo_threat_models,
    summarize_repo_threat_models,
)

__all__ = [
    "AttackCase",
    "AttackKnowledgeBase",
    "BranchProtection",
    "EnvironmentProtection",
    "GitHubRepoMetadataClient",
    "RepoSecurityMetadata",
    "build_attack_query_for_threat_model",
    "build_attack_query_for_workflow",
    "ThreatModel",
    "ThreatPattern",
    "build_artifact_lineage",
    "extract_security_facts",
    "find_workflow_for_retrieval",
    "generate_repo_threat_models",
    "generate_threat_models",
    "load_attack_cases",
    "serialize_repo_threat_models",
    "summarize_repo_threat_models",
    "LLMAnalystConfig",
    "LLMAnalystResult",
    "LLMThreatAnalyst",
]
