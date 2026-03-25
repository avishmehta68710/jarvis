import json
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


def _coerce_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value if str(item)]
    if isinstance(value, str):
        return [value] if value else []
    return [str(value)]


def _coerce_reference_urls(value: Any) -> list[str]:
    refs: list[str] = []
    for item in value or []:
        if isinstance(item, dict):
            url = str(item.get("url", "")).strip()
            if url:
                refs.append(url)
        else:
            text = str(item).strip()
            if text:
                refs.append(text)
    return refs


def _flatten_patterns(value: Any) -> tuple[list[str], list[str], list[str]]:
    pattern_ids: list[str] = []
    pattern_names: list[str] = []
    mitigations: list[str] = []

    for item in value or []:
        if isinstance(item, dict):
            pattern_id = str(item.get("pattern_id", "")).strip()
            pattern_name = str(item.get("name", "")).strip()
            if pattern_id:
                pattern_ids.append(pattern_id)
            if pattern_name:
                pattern_names.append(pattern_name)
            mitigations.extend(_coerce_str_list(item.get("recommended_mitigations")))
        else:
            text = str(item).strip()
            if text:
                pattern_names.append(text)

    return pattern_ids, pattern_names, mitigations


def _join(values: list[str]) -> str:
    return ", ".join(value for value in values if value)


def _tokenize(text: str) -> set[str]:
    return {token for token in re.split(r"[^A-Za-z0-9_]+", text.lower()) if token}


def _dedupe_cases(cases: list["AttackCase"]) -> list["AttackCase"]:
    deduped: list[AttackCase] = []
    seen_ids: dict[str, int] = {}
    seen_signatures: set[tuple[str, str, str]] = set()

    for case in cases:
        signature = (case.attack_id, case.title, case.summary)
        if signature in seen_signatures:
            continue

        seen_signatures.add(signature)
        count = seen_ids.get(case.attack_id, 0)
        if count == 0:
            deduped.append(case)
        else:
            deduped.append(
                AttackCase(
                    attack_id=f"{case.attack_id}__dup{count + 1}",
                    title=case.title,
                    summary=case.summary,
                    attack_type=case.attack_type,
                    ecosystem=list(case.ecosystem),
                    date=case.date,
                    year=case.year,
                    status=case.status,
                    scope=case.scope,
                    initial_access_vector=case.initial_access_vector,
                    supply_chain_stage=list(case.supply_chain_stage),
                    attack_steps=list(case.attack_steps),
                    preconditions=list(case.preconditions),
                    impacts=list(case.impacts),
                    detection_signals=list(case.detection_signals),
                    affected_assets=list(case.affected_assets),
                    references=list(case.references),
                    narrative_for_retrieval=case.narrative_for_retrieval,
                    pattern_ids=list(case.pattern_ids),
                    pattern_names=list(case.pattern_names),
                    recommended_mitigations=list(case.recommended_mitigations),
                    github_actions_features={
                        key: list(value)
                        for key, value in case.github_actions_features.items()
                    },
                    legacy_techniques=list(case.legacy_techniques),
                    legacy_indicators=list(case.legacy_indicators),
                    legacy_impacted_components=list(case.legacy_impacted_components),
                    legacy_tags=list(case.legacy_tags),
                )
            )
        seen_ids[case.attack_id] = count + 1

    return deduped


@dataclass
class AttackCase:
    attack_id: str
    title: str
    summary: str
    attack_type: str = ""
    ecosystem: list[str] = field(default_factory=list)
    date: str = ""
    year: str = ""
    status: str = ""
    scope: str = ""
    initial_access_vector: str = ""
    supply_chain_stage: list[str] = field(default_factory=list)
    attack_steps: list[str] = field(default_factory=list)
    preconditions: list[str] = field(default_factory=list)
    impacts: list[str] = field(default_factory=list)
    detection_signals: list[str] = field(default_factory=list)
    affected_assets: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    narrative_for_retrieval: str = ""
    pattern_ids: list[str] = field(default_factory=list)
    pattern_names: list[str] = field(default_factory=list)
    recommended_mitigations: list[str] = field(default_factory=list)
    github_actions_features: dict[str, list[str]] = field(default_factory=dict)
    legacy_techniques: list[str] = field(default_factory=list)
    legacy_indicators: list[str] = field(default_factory=list)
    legacy_impacted_components: list[str] = field(default_factory=list)
    legacy_tags: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "AttackCase":
        attack_id = str(
            raw.get("incident_id")
            or raw.get("attack_id")
            or raw.get("id")
            or raw.get("title")
        )

        ecosystem = _coerce_str_list(raw.get("ecosystem"))
        date = str(raw.get("date", "")).strip()
        year = str(raw.get("year", "")).strip() or (date[:4] if len(date) >= 4 else "")

        references = _coerce_reference_urls(raw.get("references"))
        pattern_ids, pattern_names, mitigations = _flatten_patterns(raw.get("derived_threat_patterns"))

        legacy_indicators = _coerce_str_list(raw.get("indicators"))
        detection_signals = _coerce_str_list(raw.get("detection_signals")) or legacy_indicators

        legacy_impacted_components = _coerce_str_list(raw.get("impacted_components"))
        affected_assets = _coerce_str_list(raw.get("affected_assets")) or legacy_impacted_components

        return cls(
            attack_id=attack_id,
            title=str(raw.get("title", attack_id)),
            summary=str(raw.get("summary", "")),
            attack_type=str(raw.get("attack_type", "")),
            ecosystem=ecosystem,
            date=date,
            year=year,
            status=str(raw.get("status", "")),
            scope=str(raw.get("scope", "")),
            initial_access_vector=str(raw.get("initial_access_vector", "")),
            supply_chain_stage=_coerce_str_list(raw.get("supply_chain_stage")),
            attack_steps=_coerce_str_list(raw.get("attack_steps")),
            preconditions=_coerce_str_list(raw.get("preconditions")),
            impacts=_coerce_str_list(raw.get("impacts")),
            detection_signals=detection_signals,
            affected_assets=affected_assets,
            references=references,
            narrative_for_retrieval=str(raw.get("narrative_for_retrieval", "")),
            pattern_ids=pattern_ids,
            pattern_names=pattern_names,
            recommended_mitigations=mitigations,
            github_actions_features={
                "trigger_types": _coerce_str_list((raw.get("github_actions_features") or {}).get("trigger_types")),
                "runner_types": _coerce_str_list((raw.get("github_actions_features") or {}).get("runner_types")),
                "execution_primitives": _coerce_str_list(
                    (raw.get("github_actions_features") or {}).get("execution_primitives")
                ),
                "trust_issues": _coerce_str_list((raw.get("github_actions_features") or {}).get("trust_issues")),
            },
            legacy_techniques=_coerce_str_list(raw.get("techniques")),
            legacy_indicators=legacy_indicators,
            legacy_impacted_components=legacy_impacted_components,
            legacy_tags=_coerce_str_list(raw.get("tags")),
        )

    def to_document(self) -> str:
        sections = [
            f"Title: {self.title}",
            f"Summary: {self.summary}",
            f"Retrieval narrative: {self.narrative_for_retrieval}",
            f"Attack type: {self.attack_type}",
            f"Scope: {self.scope}",
            f"Status: {self.status}",
            f"Date: {self.date}",
            f"Ecosystems: {_join(self.ecosystem)}",
            f"Initial access vector: {self.initial_access_vector}",
            f"Supply-chain stages: {_join(self.supply_chain_stage)}",
            f"Preconditions: {_join(self.preconditions)}",
            f"Attack steps: {_join(self.attack_steps)}",
            f"Impacts: {_join(self.impacts)}",
            f"Detection signals: {_join(self.detection_signals)}",
            f"Affected assets: {_join(self.affected_assets)}",
            f"GitHub Actions triggers: {_join(self.github_actions_features['trigger_types'])}",
            f"GitHub Actions runners: {_join(self.github_actions_features['runner_types'])}",
            f"GitHub Actions execution primitives: {_join(self.github_actions_features['execution_primitives'])}",
            f"GitHub Actions trust issues: {_join(self.github_actions_features['trust_issues'])}",
            f"Threat pattern ids: {_join(self.pattern_ids)}",
            f"Threat pattern names: {_join(self.pattern_names)}",
            f"Recommended mitigations: {_join(self.recommended_mitigations)}",
            f"Legacy techniques: {_join(self.legacy_techniques)}",
            f"Legacy indicators: {_join(self.legacy_indicators)}",
            f"Legacy impacted components: {_join(self.legacy_impacted_components)}",
            f"Legacy tags: {_join(self.legacy_tags)}",
            f"References: {_join(self.references)}",
        ]
        return "\n".join(section for section in sections if not section.endswith(": "))

    def to_metadata(self) -> dict[str, Any]:
        return {
            "attack_id": self.attack_id,
            "title": self.title,
            "attack_type": self.attack_type,
            "scope": self.scope,
            "status": self.status,
            "date": self.date,
            "year": self.year,
            "ecosystem": _join(self.ecosystem),
            "initial_access_vector": self.initial_access_vector,
            "supply_chain_stage": _join(self.supply_chain_stage),
            "preconditions": _join(self.preconditions),
            "impacts": _join(self.impacts),
            "detection_signals": _join(self.detection_signals),
            "affected_assets": _join(self.affected_assets),
            "pattern_ids": _join(self.pattern_ids),
            "pattern_names": _join(self.pattern_names),
            "recommended_mitigations": _join(self.recommended_mitigations),
            "gha_trigger_types": _join(self.github_actions_features["trigger_types"]),
            "gha_runner_types": _join(self.github_actions_features["runner_types"]),
            "gha_execution_primitives": _join(self.github_actions_features["execution_primitives"]),
            "gha_trust_issues": _join(self.github_actions_features["trust_issues"]),
            "reference_count": len(self.references),
        }


def load_attack_cases(dataset_path: Path) -> list[AttackCase]:
    with open(dataset_path) as f:
        raw_text = f.read().strip()

    if not raw_text:
        return []

    if dataset_path.suffix == ".jsonl":
        rows = [json.loads(line) for line in raw_text.splitlines() if line.strip()]
    else:
        payload = json.loads(raw_text)
        rows = payload if isinstance(payload, list) else (
            payload.get("attacks")
            or payload.get("incidents")
            or payload.get("cases")
            or []
        )

    return _dedupe_cases([AttackCase.from_dict(row) for row in rows])


def _fallback_where_match(case: AttackCase, where: dict[str, Any]) -> bool:
    """Check if an AttackCase matches a ChromaDB-style where filter (fallback mode).

    Supports the subset of ChromaDB where syntax used by build_kb_metadata_filter:
    {"field": {"$contains": "value"}} — checks if value is a substring of the metadata field.
    """
    metadata = case.to_metadata()
    for field_name, condition in where.items():
        if isinstance(condition, dict):
            for op, val in condition.items():
                if op == "$contains":
                    field_val = str(metadata.get(field_name, ""))
                    if str(val) not in field_val:
                        return False
                # Other ops could be added here
        else:
            if str(metadata.get(field_name, "")) != str(condition):
                return False
    return True


class AttackKnowledgeBase:
    def __init__(self, persist_dir: Path, collection_name: str = "supply_chain_attacks"):
        self.persist_dir = persist_dir
        self.collection_name = collection_name
        self._fallback_cases: list[AttackCase] = []
        self._fallback_index: list[tuple[AttackCase, set[str]]] = []
        self._use_chroma = False

        try:
            import chromadb

            self.client = chromadb.PersistentClient(path=str(persist_dir))
            self.collection = self.client.get_or_create_collection(name=collection_name)
            self._use_chroma = True
        except ModuleNotFoundError:
            self.client = None
            self.collection = None

    def upsert_cases(self, cases: list[AttackCase]) -> int:
        if not cases:
            return 0

        if self._use_chroma:
            self.collection.upsert(
                ids=[case.attack_id for case in cases],
                documents=[case.to_document() for case in cases],
                metadatas=[case.to_metadata() for case in cases],
            )
        else:
            self._fallback_cases = cases
            self._fallback_index = [(case, _tokenize(case.to_document())) for case in cases]
        return len(cases)

    def query(self, query_text: str, n_results: int = 5, where: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        if self._use_chroma:
            kwargs: dict[str, Any] = {"query_texts": [query_text], "n_results": n_results}
            if where is not None:
                kwargs["where"] = where
            result = self.collection.query(**kwargs)
            documents = result.get("documents", [[]])[0]
            ids = result.get("ids", [[]])[0]
            metadatas = result.get("metadatas", [[]])[0]
            distances = result.get("distances", [[]])[0]

            matches = []
            for attack_id, document, metadata, distance in zip(ids, documents, metadatas, distances):
                matches.append(
                    {
                        "attack_id": attack_id,
                        "document": document,
                        "metadata": metadata or {},
                        "distance": distance,
                    }
                )
            return matches

        query_tokens = _tokenize(query_text)
        scored: list[tuple[float, AttackCase]] = []
        for case, doc_tokens in self._fallback_index:
            # Apply where filter on fallback path (supports $contains on pattern_ids)
            if where is not None:
                if not _fallback_where_match(case, where):
                    continue
            overlap = len(query_tokens & doc_tokens)
            if overlap == 0:
                continue
            score = overlap / math.sqrt(max(len(query_tokens), 1) * max(len(doc_tokens), 1))
            scored.append((score, case))

        scored.sort(key=lambda item: item[0], reverse=True)
        matches = []
        for score, case in scored[:n_results]:
            matches.append(
                {
                    "attack_id": case.attack_id,
                    "document": case.to_document(),
                    "metadata": case.to_metadata(),
                    "distance": 1 - score,
                }
            )
        return matches
