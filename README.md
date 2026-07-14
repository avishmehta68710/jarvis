# Jarvis — GitHub Actions Supply-Chain Security Analyzer

A security scanning and **threat-modeling** engine for GitHub Actions CI/CD pipelines. Jarvis clones (or reads) a repository's workflows, parses them into a structured model, and reasons about **supply-chain attack paths** the way a real attacker would — combining deterministic pattern matching, a graph database, a vector knowledge base of real-world incidents, and optional LLM analysis.

> The goal isn't to flag every YAML smell. It's to answer a sharper question: **"Can a zero-privilege external contributor actually exploit this pipeline today?"**

---

## Table of Contents

- [Why this exists](#why-this-exists)
- [The attacker model (the core idea)](#the-attacker-model-the-core-idea)
- [How it works](#how-it-works)
- [Findings tiers & severity](#findings-tiers--severity)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Usage examples](#usage-examples)
- [Output formats](#output-formats)
- [Project structure](#project-structure)
- [Configuration](#configuration)
- [Testing](#testing)

---

## Why this exists

Modern CI/CD pipelines run *attacker-influenced* code and hold *powerful* credentials (deploy keys, OIDC cloud roles, package-registry publish tokens, `GITHUB_TOKEN`). A single misconfigured trigger — e.g. `pull_request_target` combined with an untrusted checkout and a shell step that interpolates a PR title — can hand a first-time contributor the keys to production.

Generic linters produce hundreds of "harden this" warnings with no notion of *reachability*. Jarvis's differentiator is that it **distinguishes real, externally-reachable attack paths from theoretical hardening gaps**, and it grounds its findings in a database of 200+ real supply-chain incidents (e.g. the `reviewdog/action-setup` and `tj-actions/changed-files` tag compromises).

---

## The attacker model (the core idea)

Every finding is evaluated against one fixed, realistic adversary:

> **A first-time, external contributor** with **no write access**, **no maintainer token** (we never assume credential theft), and **no ability to trigger most workflows without approval**.

The crucial consequence is **trigger reachability**. A shell-injection bug only matters if the attacker can actually *fire* the workflow:

| Trigger | External attacker can trigger? |
|---------|-------------------------------|
| `pull_request_target` | ✅ YES — runs automatically in base-repo context for fork PRs |
| `issue_comment` | ✅ YES — anyone can comment |
| `workflow_run` | ✅ YES (indirectly, via a fork PR) |
| `issues` / `discussion` / `discussion_comment` / `fork` | ✅ YES |
| `pull_request` | ❌ NO — needs maintainer approval for first-time contributors |
| `push` / `workflow_dispatch` / `release` | ❌ NO — needs write access |
| `schedule` | ❌ NO external trigger |

**So the same injection bug is triaged differently depending on the trigger:**

- On `pull_request_target` → **active attack path**, severity as-is.
- On `push`-only → **hardening gap**, severity capped at `low`, tier set to `TIER_HARDENING_GAP`.

This demotion logic lives in `kb/threat_modeling.py` (`external_attacker_can_trigger`, `_assign_tier()`, `_compute_severity()`) and is mirrored in the LLM system prompt (`kb/llm_analyst.py`), so both the deterministic engine and the LLM reason from the same rules.

---

## How it works

```
GitHub Repository
    │  git clone (--depth 1)  ── or ──  --workflow-file <local.yml>
    ▼
Workflow YAML files
    │  parse_workflow()
    ▼
ParsedWorkflow objects
    ├─▶ Graph Ingestor ──▶ Neo4j   (interactive graph at http://localhost:7474)
    │
    └─▶ Threat Modeling Engine
          ├─ extract_security_facts()   → SecurityFacts (114 fields, per workflow)
          ├─ match_threat_patterns()    → matches vs. 109 ThreatPatterns
          ├─ _assign_tier() / _compute_severity()   (attacker-model demotion)
          ├─ detect_attack_chains()     → multi-step, cross-workflow escalation
          ├─ ChromaDB query             → nearest real-world attack cases
          └─ (optional) LLM Analyst     → contextualized report + remediation
```

**The pipeline in words:**

1. **Parse** — `graph/parser/workflow_parser.py` turns each `.github/workflows/*.yml` into a `ParsedWorkflow`: triggers, permissions, jobs, steps, expressions, and package installs (npm/pip/go/cargo/maven/nuget).
2. **Extract facts** — `extract_security_facts()` flattens a workflow into a `SecurityFacts` dataclass of 114 boolean/set signals (e.g. `pip_install_without_hashes`, `uses_unverified_publisher_action`, `actions_step_debug_enabled`).
3. **Match patterns** — `match_threat_patterns()` evaluates **109 threat patterns** across 13 domains (injection, trigger abuse, secret exposure, registry risk, artifact integrity, OIDC/cloud auth, self-hosted runners, containers, and more).
4. **Triage** — each match is assigned a **tier** and **severity** using the attacker model above.
5. **Chain** — `detect_attack_chains()` links findings across jobs/workflows into narrated multi-step attack paths.
6. **Ground** — each finding is matched against a **ChromaDB vector KB** of real supply-chain incidents for "this looks like *X* that actually happened."
7. **(Optional) Explain** — an LLM analyst deduplicates, contextualizes, and writes remediation steps.

---

## Findings tiers & severity

Findings are bucketed into four tiers so you can read the real risks first and ignore the noise:

| Tier | Meaning |
|------|---------|
| `attack_path` | Exploitable **right now** by the external attacker; multiple corroborating facts |
| `attack_surface` | Reachable trigger, but exploitation needs additional conditions |
| `hardening_gap` | A missing control that isn't directly exploitable (severity capped `low`) |
| `informational` | A single generic fact with no privilege context |

Severity bases per category (`critical`/`high`/`medium`/`low`) are defined in `kb/threat_modeling.py`; e.g. `injection` and `trigger_abuse` start at `high`, `secret_exposure`/`registry_risk` at `medium`, `build_system`/`observability` at `low`.

---

## Installation

**Requirements:** Python 3.12+, `git`. Neo4j is **optional** (use `--no-graph` to skip it).

```bash
git clone <this-repo> jarvis && cd jarvis

python3 -m venv .venv
source .venv/bin/activate           # Windows: .venv\Scripts\activate

pip install -r requirements.txt
```

Dependencies: `PyYAML`, `neo4j`, `requests`, `tree-sitter` (+ `tree-sitter-languages`), `python-dotenv`, `rich`, `networkx`, `zizmor`, `chromadb`, `openai`.

Create a `.env` file for the optional integrations:

```dotenv
# Neo4j (only if you use the graph)
NEO4J_URI=bolt://localhost:7687
NEO4J_USERNAME=neo4j
NEO4J_PASSWORD=your-password

# GitHub API (only for --github-repo-metadata and remote action resolution)
GITHUB_TOKEN=ghp_...

# LLM (only for --llm-analyst)
OPENAI_API_KEY=sk-...
OPENROUTER_API_KEY=...
ANTHROPIC_API_KEY=...
```

---

## Quick start

Analyze a single repository's threat model, without needing Neo4j:

```bash
python main.py actions/checkout --threat-models --no-graph
```

Analyze a **local workflow file** you're editing (no cloning, no network):

```bash
python main.py --workflow-file .github/workflows/release.yml --threat-models --no-graph
```

---

## Usage examples

### 1. Full threat model for one repo, grounded in the attack KB

```bash
python main.py google/dwh-migration-tools \
  --threat-models \
  --attack-kb-file data/attack_cases.sample.json \
  --threat-model-kb-results 3 \
  --no-graph
```

This clones the repo, extracts facts from every workflow, matches the 109 patterns, and attaches the 3 nearest real-world incidents to each finding.

### 2. Batch-scan many repos and export a CSV summary

```bash
# repos.txt: one owner/name per line (# comments allowed)
python main.py \
  --repo-list-file repos.txt \
  --threat-models \
  --threat-model-output json \
  --threat-model-output-file outputs/batch_threat_models.json \
  --threat-model-summary-csv outputs/repo_summary.csv \
  --no-graph
```

`outputs/repo_summary.csv` gives one ranked row per repo:

```csv
repo_name,top_severity,threat_model_count,workflow_count,top_pattern_1,top_pattern_2,top_pattern_3
google/dwh-migration-tools,low,10,5,branch_protection_rule_bypass_via_workflow_permissions:2,secrets_in_action_inputs_or_parameters:2,artifact_retention_policy_not_enforced:2
```

### 3. Threat-model a single workflow inside a repo

```bash
python main.py actions/checkout \
  --threat-models \
  --threat-model-workflow-path .github/workflows/test.yml \
  --no-graph
```

### 4. Add LLM expert analysis on top of the deterministic findings

```bash
python main.py org/repo \
  --threat-models --llm-analyst \
  --llm-provider anthropic \
  --llm-model claude-opus-4-8 \
  --llm-anthropic-api-key-env ANTHROPIC_API_KEY \
  --llm-output-file outputs/llm_report.json \
  --no-graph
```

Providers: `openai`, `openrouter`, `anthropic` (default is a deterministic `mock` for offline runs).

### 5. Pull live GitHub security settings into the model

```bash
python main.py org/repo \
  --threat-models --github-repo-metadata \
  --github-token-env GITHUB_TOKEN \
  --no-graph
```

Environment protections, branch protections, and default token permissions are folded into the fact extraction so, e.g., an approval-gated environment can downgrade an OIDC finding.

### 6. Build the graph and query the attack KB directly

```bash
# Ingest workflow + action graph into Neo4j (drop --no-graph), then browse http://localhost:7474
python main.py actions/checkout --threat-models

# Ask the vector KB about a scenario
python main.py --attack-kb-file data/attack_cases.sample.json \
  --attack-kb-query "malicious tag retargeting of a third-party action leaking secrets" \
  --attack-kb-results 5 --no-graph
```

---

## Output formats

| Output | Flag | Description |
|--------|------|-------------|
| **Console report** | (default) | Human-readable, grouped by tier, with evidence, matched facts, impact, KB matches, and mitigations |
| **Threat model JSON** | `--threat-model-output json` / `--threat-model-output-file` | Full structured findings, per-workflow, plus detected attack chains |
| **Summary CSV** | `--threat-model-summary-csv` | One ranked row per repo — ideal for fleet-wide triage |
| **LLM report JSON** | `--llm-analyst --llm-output-file` | Executive summary, findings, and per-workflow insights |
| **Neo4j graph** | (default, unless `--no-graph`) | Interactive dependency/trust graph at `http://localhost:7474` |

Example console excerpt:

```
======================================================================
  THREAT REPORT: google/dwh-migration-tools
======================================================================
  Severities: {'critical': 0, 'high': 0, 'medium': 0, 'low': 10}
  Top patterns: branch_protection_rule_bypass_via_workflow_permissions (2), ...

Workflow: .github/workflows/tests.yml  (1 findings, 0 informational)

  ── HARDENING GAP (1) ──
  [low/low] Branch protection bypass via workflow permissions
    Pattern: branch_protection_rule_bypass_via_workflow_permissions
    Matched facts: contents_write_permission, push_trigger
    Impact: unauthorized commits to protected branch
    Mitigations: use least-privilege permissions, require PR review
```

---

## Project structure

```
main.py                          CLI entry point; orchestrates the full pipeline
graph/
  ingestor.py                    Neo4j ingestion of the workflow/action graph
  parser/
    workflow_parser.py           YAML → ParsedWorkflow (triggers, perms, steps, installs)
    action_parser.py             Parses action.yml metadata
    dep_resolver.py              GitHub API: fetches remote action definitions
kb/
  threat_modeling.py             Core engine: SecurityFacts, 109 ThreatPatterns, tiering
  llm_analyst.py                 LLM contextualization / deduplication
  chroma_store.py                ChromaDB vector store of historical attacks
  retrieval.py                   Query builder for semantic search
  github_repo_metadata.py        GitHub API: branch/env protections, permissions
data/
  attack_cases.sample.json       200+ real-world supply-chain incident database
tests/                           pytest suite (attacker model, fact extraction, scenarios)
```

---

## Configuration

Most behavior is driven by CLI flags (run `python main.py --help` for the full list). Key ones:

- `--no-graph` — skip Neo4j entirely (recommended if you just want threat models).
- `--workflow-file <path|dir>` — analyze local YAML directly, no git clone.
- `--repo-list-file <file>` — batch mode.
- `--chroma-dir <dir>` — where the persistent Chroma DB lives (default `.chroma`).
- `--llm-provider {openai,openrouter,anthropic}` + `--llm-model` — pick your analyst.

Secrets and endpoints come from `.env` (see [Installation](#installation)).

---

## Testing

```bash
pytest
```

The suite (`pytest.ini`) covers four areas via markers:

- `attacker_model` — tier demotion and severity capping on non-reachable triggers
- `fact_extraction` — `SecurityFacts` field population
- `attack_scenario` — end-to-end parametric attack scenarios
- `cross_variable` — cross-variable / cross-sink matrix tests

Run one group, e.g.:

```bash
pytest -m attacker_model
```

---

## License

See repository for license details.
