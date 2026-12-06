"""Reproducible allowlisted Fraud Memory corpus builder."""
from __future__ import annotations

import hashlib
import json
from datetime import date
from pathlib import Path

from fraudguard.fraud_memory import CORPUS_VERSION, MemoryDocument

ROOT = Path(__file__).resolve().parents[2]
RULES_PATH = ROOT / "config" / "rules.json"
POLICY_PATH = ROOT / "knowledge" / "fraud_memory" / "policies.md"
SYNTHETIC_PATH = ROOT / "knowledge" / "fraud_memory" / "synthetic_cases.md"


def _document(document_id: str, source: str, document_type: str, provenance: str,
              content: str, *, valid_from: date | None = None, valid_to: date | None = None):
    content_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
    return MemoryDocument(document_id=document_id, source=source, source_version=CORPUS_VERSION,
        document_type=document_type, provenance=provenance, content=content,
        content_hash=content_hash, valid_from=valid_from, valid_to=valid_to)


def build_corpus() -> list[MemoryDocument]:
    rules = json.loads(RULES_PATH.read_text(encoding="utf-8")).get("reglas", {})
    docs = []
    for rule_id, definition in sorted(rules.items()):
        if rule_id not in {f"R{i:02}" for i in range(1, 13)}:
            continue
        body = (f"# {rule_id}: {definition['nombre']}\n\n"
                f"Identificador de regla: {rule_id}. Nombre configurado: {definition['nombre']}. "
                f"Peso configurado: {definition['peso']}. Regla dura: {str(definition['dura']).lower()}.\n\n"
                "Este documento explica la configuración del proyecto; no es una observación de un caso.")
        docs.append(_document(f"rule-{rule_id.lower()}", f"config/rules.json#{rule_id}",
            "business_rule", "authorized_project_configuration", body))
    for heading, body in _split_sections(POLICY_PATH.read_text(encoding="utf-8")):
        key = heading.casefold()
        slug = ("categories" if "categories" in key or "categor" in key else
                "hitl" if "human review" in key or "escalation" in key else
                "fraud-dna-limitations" if "fraud dna" in key else
                "fraud-network-limitations" if "fraud network" in key else
                "evidence-boundaries" if "knowledge" in key or "observed facts" in key else
                "corpus-overview")
        docs.append(_document(f"policy-{slug}", f"knowledge/fraud_memory/policies.md#{slug}",
            "policy", "curated_authorized_documentation", f"{heading}\n\n{body}"))
    for index, (heading, body) in enumerate(_split_sections(SYNTHETIC_PATH.read_text(encoding="utf-8"))):
        slug = "synthetic-intro" if "synthetic case examples" in heading.casefold() else f"synthetic-example-{index:03d}"
        docs.append(_document(slug, f"knowledge/fraud_memory/synthetic_cases.md#{slug}",
            "synthetic_case", "fabricated_synthetic_example", f"{heading}\n\n{body}"))
    return docs


def _split_sections(markdown: str) -> list[tuple[str, str]]:
    sections: list[tuple[str, list[str]]] = []
    heading = ""
    lines: list[str] = []
    for line in markdown.splitlines():
        if line.startswith("#"):
            if heading:
                sections.append((heading, lines))
            heading, lines = line.strip("# "), []
        elif heading:
            lines.append(line)
    if heading:
        sections.append((heading, lines))
    return [(title, "\n".join(body).strip()) for title, body in sections if body]


def manifest(documents: list[MemoryDocument], *, model_id: str, revision: str,
             dimensions: int, chunk_count: int) -> dict:
    return {"corpus_version": CORPUS_VERSION, "documents": len(documents), "chunks": chunk_count,
        "embedding_model": model_id, "embedding_revision": revision, "dimensions": dimensions,
        "rag_enabled_default": False, "operational_retrieval_strategy_default": "lexical",
        "provenance": sorted({doc.provenance for doc in documents}),
        "sources": [{"document_id": doc.document_id, "source": doc.source,
            "source_version": doc.source_version, "document_type": doc.document_type,
            "provenance": doc.provenance, "content_hash": doc.content_hash,
            "valid_from": doc.valid_from.isoformat() if doc.valid_from else None,
            "valid_to": doc.valid_to.isoformat() if doc.valid_to else None} for doc in documents],
        "privacy": {"customer_records": False, "real_personal_data": False,
            "real_fraud_labels": False, "synthetic_examples_explicitly_labeled": True}}
