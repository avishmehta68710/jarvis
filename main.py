import argparse
import csv
import json
import os
import subprocess
from pathlib import Path

from dotenv import load_dotenv

from graph.ingestor import GraphIngestor


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build a GitHub Actions pipeline graph for a repository.")
    parser.add_argument(
        "repo_name",
        nargs="?",
        help="GitHub repository in owner/name form, for example actions/checkout",
    )
    parser.add_argument(
        "--repo-list-file",
        default=None,
        help="Optional file with one owner/name repository per line for batch processing",
    )
    parser.add_argument(
        "--repos-dir",
        default="repos",
        help="Directory where repositories are cloned or reused",
    )
    parser.add_argument(
        "--ref",
        default=None,
        help="Optional git ref to clone or check out",
    )
    parser.add_argument(
        "--attack-kb-file",
        default=None,
        help="Optional JSON or JSONL file of historical supply-chain attacks to index into Chroma",
    )
    parser.add_argument(
        "--chroma-dir",
        default=".chroma",
        help="Directory for the persistent Chroma database",
    )
    parser.add_argument(
        "--attack-kb-query",
        default=None,
        help="Optional query to run against the Chroma attack knowledge base after indexing",
    )
    parser.add_argument(
        "--attack-kb-workflow-path",
        default=None,
        help="Repo-relative workflow path to convert into a Chroma query, for example .github/workflows/test.yml",
    )
    parser.add_argument(
        "--attack-kb-workflow-file",
        default=None,
        help="Workflow file name to convert into a Chroma query when the name is unique, for example test.yml",
    )
    parser.add_argument(
        "--attack-kb-results",
        type=int,
        default=5,
        help="Number of Chroma matches to return for --attack-kb-query",
    )
    parser.add_argument(
        "--threat-models",
        action="store_true",
        help="Generate deterministic threat models from parsed workflows",
    )
    parser.add_argument(
        "--threat-model-workflow-path",
        default=None,
        help="Repo-relative workflow path to threat-model, for example .github/workflows/release.yml",
    )
    parser.add_argument(
        "--threat-model-workflow-file",
        default=None,
        help="Workflow file name to threat-model when the name is unique, for example release.yml",
    )
    parser.add_argument(
        "--threat-model-kb-results",
        type=int,
        default=3,
        help="Number of KB matches to attach to each threat model",
    )
    parser.add_argument(
        "--threat-model-output",
        choices=["text", "json"],
        default="text",
        help="Threat model output format",
    )
    parser.add_argument(
        "--threat-model-output-file",
        default=None,
        help="Optional path to write structured threat model output as JSON",
    )
    parser.add_argument(
        "--threat-model-summary-csv",
        default=None,
        help="Optional path to write repo-level threat summaries as CSV",
    )
    parser.add_argument(
        "--llm-analyst",
        action="store_true",
        help="Run a second-stage LLM analyst over the generated threat information",
    )
    parser.add_argument(
        "--llm-provider",
        choices=["openai", "openrouter", "anthropic"],
        default="mock",
        help="LLM provider to execute when --llm-analyst is enabled",
    )
    parser.add_argument(
        "--llm-model",
        default="gpt-4o-mini",
        help="LLM model identifier for providers that require it",
    )
    parser.add_argument(
        "--llm-system-prompt",
        default=None,
        help="Optional system prompt to supply to the LLM",
    )
    parser.add_argument(
        "--llm-temperature",
        type=float,
        default=0.0,
        help="Sampling temperature for the LLM (mock ignores this)",
    )
    parser.add_argument(
        "--llm-max-tokens",
        type=int,
        default=512,
        help="Maximum response tokens to request from the LLM",
    )
    parser.add_argument(
        "--llm-api-key-env",
        default="OPENAI_API_KEY",
        help="Environment variable containing the API key for the selected LLM provider",
    )
    parser.add_argument(
        "--llm-openrouter-api-key-env",
        default="OPENROUTER_API_KEY",
        help="Environment variable containing the API key for the openrouter provider",
    )
    parser.add_argument(
        "--llm-openrouter-base-url",
        default="https://openrouter.ai/v1/chat/completions",
        help="Base URL for the openrouter chat completions endpoint",
    )
    parser.add_argument(
        "--llm-anthropic-api-key-env",
        default="ANTHROPIC_API_KEY",
        help="Environment variable containing the API key for the anthropic provider",
    )
    parser.add_argument(
        "--llm-include-all-workflows",
        action="store_true",
        help="Pass every parsed workflow to the analyst even when --threat-model-workflow-* is used",
    )
    parser.add_argument(
        "--llm-output-file",
        default=None,
        help="Optional path to write the LLM analyst output as JSON",
    )
    parser.add_argument(
        "--github-repo-metadata",
        action="store_true",
        help="Fetch GitHub repository settings such as environment protections and branch protections for threat modeling",
    )
    parser.add_argument(
        "--github-token-env",
        default="GITHUB_TOKEN",
        help="Environment variable containing the GitHub token used for --github-repo-metadata",
    )
    parser.add_argument(
        "--workflow-file",
        default=None,
        help=(
            "Path to a local workflow YAML file or a directory containing workflow files. "
            "When set, skips git cloning and analyzes the provided file(s) directly. "
            "Example: --workflow-file .github/workflows/release.yml"
        ),
    )
    parser.add_argument(
        "--no-graph",
        action="store_true",
        help="Skip Neo4j graph ingestion (useful when Neo4j is unavailable or not needed)",
    )
    return parser.parse_args()


def repo_name_to_dir(repo_name: str) -> str:
    return repo_name.replace("/", "__")


def ensure_repo(repo_name: str, base_dir: Path, ref: str | None = None) -> Path:
    base_dir.mkdir(parents=True, exist_ok=True)
    repo_dir = base_dir / repo_name_to_dir(repo_name)
    if not repo_dir.exists():
        clone_url = f"https://github.com/{repo_name}.git"
        clone_cmd = ["git", "clone", "--depth", "1", "--filter=blob:none", clone_url, str(repo_dir)]
        if ref:
            clone_cmd = [
                "git",
                "clone",
                clone_url,
                str(repo_dir),
            ]
        subprocess.run(clone_cmd, check=True)
    elif ref:
        subprocess.run(["git", "fetch", "--all", "--tags"], cwd=str(repo_dir), check=True)
        subprocess.run(["git", "checkout", ref], cwd=str(repo_dir), check=True)
    return repo_dir


def load_repo_names(args: argparse.Namespace) -> list[str]:
    repo_names: list[str] = []
    if args.repo_name:
        repo_names.append(args.repo_name)

    if args.repo_list_file:
        lines = Path(args.repo_list_file).read_text().splitlines()
        repo_names.extend(
            line.strip()
            for line in lines
            if line.strip() and not line.strip().startswith("#")
        )

    deduped: set[str] = set(repo_names)
    return list(deduped)


def summarize_batch_results(batch_payload: dict[str, list[dict]]) -> dict[str, object]:
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    repo_summaries: list[dict[str, object]] = []

    for repo_name, payload in batch_payload.items():
        summary = payload["summary"]
        for severity, count in summary["severity_counts"].items():
            severity_counts[severity] = severity_counts.get(severity, 0) + count
        repo_summaries.append(
            {
                "repo_name": repo_name,
                "threat_model_count": payload["threat_model_count"],
                "workflow_count": payload["workflow_count"],
                "top_severity": next(
                    (
                        severity
                        for severity in ("critical", "high", "medium", "low")
                        if summary["severity_counts"].get(severity, 0) > 0
                    ),
                    "low",
                ),
                "top_patterns": summary["top_patterns"][:3],
            }
        )

    severity_rank = {"critical": 3, "high": 2, "medium": 1, "low": 0}
    repo_summaries.sort(
        key=lambda item: (
            severity_rank.get(str(item["top_severity"]), 0),
            int(item["threat_model_count"]),
        ),
        reverse=True,
    )
    return {
        "repo_count": len(batch_payload),
        "severity_counts": severity_counts,
        "repos": repo_summaries,
    }


def write_repo_summary_csv(output_path: Path, batch_summary: dict[str, object]) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="") as csvfile:
        writer = csv.DictWriter(
            csvfile,
            fieldnames=[
                "repo_name",
                "top_severity",
                "threat_model_count",
                "workflow_count",
                "top_pattern_1",
                "top_pattern_2",
                "top_pattern_3",
            ],
        )
        writer.writeheader()
        for repo in batch_summary.get("repos", []):
            top_patterns = repo.get("top_patterns", [])
            writer.writerow(
                {
                    "repo_name": repo.get("repo_name", ""),
                    "top_severity": repo.get("top_severity", ""),
                    "threat_model_count": repo.get("threat_model_count", 0),
                    "workflow_count": repo.get("workflow_count", 0),
                    "top_pattern_1": _format_top_pattern(top_patterns, 0),
                    "top_pattern_2": _format_top_pattern(top_patterns, 1),
                    "top_pattern_3": _format_top_pattern(top_patterns, 2),
                }
            )


def _format_top_pattern(top_patterns: list[dict[str, object]], index: int) -> str:
    if index >= len(top_patterns):
        return ""
    item = top_patterns[index]
    return f"{item.get('pattern_id', '')}:{item.get('count', 0)}"


def _run_analysis(
    args: argparse.Namespace,
    display_name: str,
    workflows: list,
    kb,
    repo_metadata,
) -> tuple[dict | None, dict | None]:
    """Run KB queries, threat modeling, and LLM analysis for one set of workflows.

    Returns (batch_payload_entry, llm_result_entry) so the caller can aggregate
    across multiple repos.  Either entry may be None if the relevant flag is off.
    """
    batch_entry: dict | None = None
    llm_entry: dict | None = None

    if args.attack_kb_query or args.attack_kb_workflow_path or args.attack_kb_workflow_file:
        from kb.retrieval import build_attack_query_for_workflow, find_workflow_for_retrieval

        query_text = args.attack_kb_query
        if not query_text and (args.attack_kb_workflow_path or args.attack_kb_workflow_file):
            workflow = find_workflow_for_retrieval(
                workflows,
                relative_path=args.attack_kb_workflow_path,
                file_name=args.attack_kb_workflow_file,
            )
            if workflow is None:
                print("No unique workflow matched for attack-KB retrieval")
            else:
                query_text = build_attack_query_for_workflow(workflow)
                print(f"Generated Chroma query from workflow: {workflow.relative_path}")

        if kb is not None and query_text:
            matches = kb.query(query_text, n_results=args.attack_kb_results)
            print(f"Chroma matches for query: {query_text}")
            for match in matches:
                title = match["metadata"].get("title", match["attack_id"])
                print(f"  {match['attack_id']}: {title}")

    if args.threat_models:
        from kb.retrieval import find_workflow_for_retrieval
        from kb.threat_modeling import (
            TIER_ATTACK_PATH,
            TIER_HARDENING_GAP,
            TIER_INFORMATIONAL,
            detect_attack_chains,
            generate_repo_threat_models,
            serialize_repo_threat_models,
            summarize_repo_threat_models,
        )

        selected_workflows = workflows
        if args.threat_model_workflow_path or args.threat_model_workflow_file:
            workflow = find_workflow_for_retrieval(
                workflows,
                relative_path=args.threat_model_workflow_path,
                file_name=args.threat_model_workflow_file,
            )
            if workflow is None:
                print("No unique workflow matched for threat modeling")
                selected_workflows = []
            else:
                selected_workflows = [workflow]

        repo_models = generate_repo_threat_models(
            workflows,
            kb=kb,
            kb_results=args.threat_model_kb_results,
            repo_metadata=repo_metadata,
        )

        selected_repo_models = {
            wf.relative_path: repo_models.get(wf.relative_path, [])
            for wf in selected_workflows
        }
        selected_summary = summarize_repo_threat_models(selected_repo_models)
        attack_chains = detect_attack_chains(selected_repo_models)

        payload = serialize_repo_threat_models(display_name, selected_repo_models)
        payload["attack_chains"] = [c.to_dict() for c in attack_chains]
        batch_entry = payload

        if args.threat_model_output == "text":
            print(f"\n{'='*70}")
            print(f"  THREAT REPORT: {display_name}")
            print(f"{'='*70}")
            print(f"  Severities: {selected_summary['severity_counts']}")
            if selected_summary["top_patterns"]:
                top_patterns = ", ".join(
                    f"{item['pattern_id']} ({item['count']})"
                    for item in selected_summary["top_patterns"][:5]
                )
                print(f"  Top patterns: {top_patterns}")
            if selected_summary["risky_workflows"]:
                top_workflows = ", ".join(
                    f"{item['workflow_path']} [{item['top_severity']}/{item['threat_count']}]"
                    for item in selected_summary["risky_workflows"][:5]
                )
                print(f"  Riskiest workflows: {top_workflows}")

            if attack_chains:
                print(f"\n  *** {len(attack_chains)} ATTACK CHAIN(S) DETECTED ***")
                for chain in attack_chains:
                    print(f"\n  [CHAIN/{chain.severity.upper()}] {chain.name}")
                    print(f"    Workflows: {', '.join(chain.workflow_paths)}")
                    for line in chain.attack_narrative:
                        print(f"    {line}")
                    print(f"    Steps: {' → '.join(s.pattern_id for s in chain.steps)}")

            _TIER_LABEL = {
                TIER_ATTACK_PATH: "ATTACK PATH",
                "attack_surface": "ATTACK SURFACE",
                TIER_HARDENING_GAP: "HARDENING GAP",
                TIER_INFORMATIONAL: "INFORMATIONAL",
            }
            _TIER_ORDER = [TIER_ATTACK_PATH, "attack_surface", TIER_HARDENING_GAP, TIER_INFORMATIONAL]

            for wf in selected_workflows:
                models = selected_repo_models.get(wf.relative_path, [])
                if not models:
                    continue
                non_info = [m for m in models if m.tier != TIER_INFORMATIONAL]
                info_count = len(models) - len(non_info)
                print(f"\nWorkflow: {wf.relative_path}  ({len(models)} findings, {info_count} informational)")

                by_tier: dict[str, list] = {t: [] for t in _TIER_ORDER}
                for m in models:
                    by_tier.setdefault(m.tier, []).append(m)

                for tier in _TIER_ORDER:
                    tier_models = by_tier.get(tier, [])
                    if not tier_models:
                        continue
                    label = _TIER_LABEL.get(tier, tier.upper())
                    print(f"\n  ── {label} ({len(tier_models)}) ──")
                    for model in tier_models:
                        print(f"  [{model.severity}/{model.likelihood}] {model.name}")
                        print(f"    Pattern: {model.pattern_id}")
                        if model.matched_facts:
                            print(f"    Matched facts: {', '.join(model.matched_facts)}")
                        if model.evidence:
                            print(f"    Evidence: {model.evidence[0]}")
                        if model.impact:
                            print(f"    Impact: {', '.join(model.impact)}")
                        if model.exploit_primitive and tier == TIER_ATTACK_PATH:
                            print(f"    Exploit: {model.exploit_primitive}")
                        if model.kb_matches:
                            match_titles = [
                                item["metadata"].get("title", item["attack_id"])
                                for item in model.kb_matches
                            ]
                            print(f"    KB matches: {', '.join(match_titles)}")
                        if model.mitigations:
                            print(f"    Mitigations: {', '.join(model.mitigations[:3])}")

        if args.llm_analyst:
            from kb.llm_analyst import LLMAnalystConfig, LLMThreatAnalyst

            config = LLMAnalystConfig(
                provider=args.llm_provider,
                model=args.llm_model,
                system_prompt=args.llm_system_prompt,
                api_key_env=args.llm_api_key_env,
                openrouter_api_key_env=args.llm_openrouter_api_key_env,
                openrouter_base_url="https://openrouter.ai/api/v1",
                anthropic_api_key_env=args.llm_anthropic_api_key_env,
                temperature=args.llm_temperature,
                max_tokens=args.llm_max_tokens,
                timeout=120,
            )
            analyst = LLMThreatAnalyst(config)
            llm_workflows = workflows if args.llm_include_all_workflows else selected_workflows
            llm_result = analyst.analyze(display_name, selected_repo_models, selected_summary, llm_workflows)
            print("LLM analyst summary:")
            print(f"  {llm_result.repo_analysis[:500]}")
            if llm_result.findings:
                print(f"\n  Top findings ({len(llm_result.findings)}):")
                for finding in llm_result.findings[:5]:
                    print(f"    [{finding.severity.upper()}] {finding.title}")
                    if finding.description:
                        print(f"      {finding.description[:120]}")
            for insight in llm_result.workflow_insights:
                print(f"    {insight.workflow_path} [{insight.risk_level}]: {insight.insight}")
            if args.llm_output_file:
                from dataclasses import asdict
                llm_entry = {
                    "repo_name": display_name,
                    "executive_summary": llm_result.repo_analysis,
                    "findings": [asdict(f) for f in llm_result.findings],
                    "workflow_insights": [asdict(i) for i in llm_result.workflow_insights],
                }

    return batch_entry, llm_entry


def _write_outputs(
    args: argparse.Namespace,
    batch_payload: dict[str, dict],
    llm_results_payload: dict[str, dict],
) -> None:
    """Write JSON / CSV output files for the completed batch."""
    if args.threat_models and batch_payload:
        batch_summary = summarize_batch_results(batch_payload)
        if args.threat_model_output == "json":
            if len(batch_payload) == 1:
                rendered = json.dumps(next(iter(batch_payload.values())), indent=2, sort_keys=True)
            else:
                rendered = json.dumps(
                    {"summary": batch_summary, "repos": batch_payload},
                    indent=2,
                    sort_keys=True,
                )
            print(rendered)
            if args.threat_model_output_file:
                output_path = Path(args.threat_model_output_file)
                output_path.parent.mkdir(parents=True, exist_ok=True)
                output_path.write_text(rendered + "\n")
                print(f"Wrote threat model JSON to {output_path}")
        elif args.threat_model_output_file:
            payload = (
                next(iter(batch_payload.values()))
                if len(batch_payload) == 1
                else {"summary": batch_summary, "repos": batch_payload}
            )
            output_path = Path(args.threat_model_output_file)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
            print(f"Wrote threat model JSON to {output_path}")

        if args.threat_model_summary_csv:
            csv_path = Path(args.threat_model_summary_csv)
            write_repo_summary_csv(csv_path, batch_summary)
            print(f"Wrote threat summary CSV to {csv_path}")

    if llm_results_payload and args.llm_output_file:
        llm_path = Path(args.llm_output_file)
        llm_path.parent.mkdir(parents=True, exist_ok=True)
        if len(llm_results_payload) == 1:
            output = next(iter(llm_results_payload.values()))
        else:
            output = {"repos": llm_results_payload}
        llm_path.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n")
        print(f"Wrote LLM analyst report to {llm_path}")


def _load_local_workflows(workflow_path: Path) -> list:
    """Parse one or more local workflow YAML files without cloning a repo."""
    import yaml
    from graph.parser.workflow_parser import parse_repo, parse_workflow_data

    if workflow_path.is_dir():
        return parse_repo(workflow_path)

    if not workflow_path.exists():
        raise SystemExit(f"Workflow file not found: {workflow_path}")
    if workflow_path.suffix not in (".yml", ".yaml"):
        raise SystemExit(f"Expected a .yml/.yaml file, got: {workflow_path}")

    raw = yaml.safe_load(workflow_path.read_text())
    if not isinstance(raw, dict):
        raise SystemExit(f"Workflow file did not parse to a mapping: {workflow_path}")
    return [parse_workflow_data(raw, workflow_path)]


def main() -> None:
    load_dotenv()
    args = parse_args()
    from graph.parser.workflow_parser import parse_repo

    # ── Local workflow file mode ──────────────────────────────────────────────
    if args.workflow_file:
        workflow_path = Path(args.workflow_file)
        workflows = _load_local_workflows(workflow_path)
        # repo_path is the directory that contains the workflow(s)
        repo_path = workflow_path if workflow_path.is_dir() else workflow_path.parent
        local_name = str(workflow_path)
        print(f"Parsed {len(workflows)} workflow(s) from {local_name}")

        if not args.no_graph:
            ingestor = GraphIngestor()
            ingestor.setup_schema()
            ingestor.ingest_action_files(local_name, repo_path)

        for wf in workflows:
            GraphIngestor().ingest_workflow(wf, local_name, repo_path)
            print(f"  Ingested workflow: {wf.relative_path}")
            
        kb = None
        if args.attack_kb_file:
            from kb.chroma_store import AttackKnowledgeBase, load_attack_cases

            kb = AttackKnowledgeBase(Path(args.chroma_dir))
            cases = load_attack_cases(Path(args.attack_kb_file))
            indexed = kb.upsert_cases(cases)
            print(f"Indexed {indexed} supply-chain attack cases into Chroma")

        batch_payload: dict[str, dict] = {}
        llm_results_payload: dict[str, dict] = {}
        batch_entry, llm_entry = _run_analysis(args, local_name, workflows, kb=kb, repo_metadata=None)
        if batch_entry is not None:
            batch_payload[local_name] = batch_entry
        if llm_entry is not None:
            llm_results_payload[local_name] = llm_entry
        _write_outputs(args, batch_payload, llm_results_payload)
        return

    # ── Remote repo mode (original behaviour) ────────────────────────────────
    repo_names = load_repo_names(args)
    if not repo_names:
        raise SystemExit("Provide repo_name, --repo-list-file, or --workflow-file")

    kb = None
    if args.attack_kb_file:
        from kb.chroma_store import AttackKnowledgeBase, load_attack_cases

        kb = AttackKnowledgeBase(Path(args.chroma_dir))
        cases = load_attack_cases(Path(args.attack_kb_file))
        indexed = kb.upsert_cases(cases)
        print(f"Indexed {indexed} supply-chain attack cases into Chroma")

    batch_payload: dict[str, dict] = {}
    llm_results_payload: dict[str, dict] = {}
    for repo_name in repo_names:
        repo_path = ensure_repo(repo_name, Path(args.repos_dir), ref=args.ref)

        if not args.no_graph:
            ingestor = GraphIngestor()
            ingestor.setup_schema()
            ingestor.ingest_action_files(repo_name, repo_path)

        workflows = parse_repo(repo_path)
        print(f"Parsed {len(workflows)} workflows from {repo_name}")
        for wf in workflows:
            GraphIngestor().ingest_workflow(wf, repo_name, repo_path)
            print(f"  Ingested workflow: {wf.relative_path}")

        repo_metadata = None
        if args.github_repo_metadata:
            from kb.github_repo_metadata import GitHubRepoMetadataClient

            token = os.getenv(args.github_token_env, "").strip()
            owner, repo = repo_name.split("/", 1)
            repo_metadata = GitHubRepoMetadataClient(token).fetch_repo_security_metadata(owner, repo)
            print(
                "Fetched GitHub repo metadata: "
                f"{len(repo_metadata.environments)} environments, "
                f"{len(repo_metadata.protected_branches)} protected branches"
            )

        batch_entry, llm_entry = _run_analysis(args, repo_name, workflows, kb=kb, repo_metadata=repo_metadata)
        if batch_entry is not None:
            batch_payload[repo_name] = batch_entry
        if llm_entry is not None:
            llm_results_payload[repo_name] = llm_entry

    _write_outputs(args, batch_payload, llm_results_payload)

if __name__ == "__main__":
    main()
