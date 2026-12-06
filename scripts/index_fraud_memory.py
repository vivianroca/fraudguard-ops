"""Build and idempotently index the allowlisted Fraud Memory corpus."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from fraudguard.fraud_memory import MODEL_DIMENSIONS, MODEL_ID, MODEL_REVISION, SentenceTransformerEmbedder, build_chunks
from fraudguard.fraud_memory_corpus import build_corpus, manifest
from fraudguard.fraud_memory_store import PostgresMemoryStore, make_memory_engine


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", default="informes/rag_corpus_manifest.json")
    parser.add_argument("--local-files-only", action="store_true")
    args = parser.parse_args()
    url = os.environ.get("FRAUDGUARD_RAG_DATABASE_URL", "")
    if not url:
        raise SystemExit("Set FRAUDGUARD_RAG_DATABASE_URL to the isolated PostgreSQL database")
    documents = build_corpus()
    embedder = SentenceTransformerEmbedder(cache_dir=os.getenv("FRAUDGUARD_RAG_MODEL_CACHE") or None,
                                           local_files_only=args.local_files_only)
    chunks = build_chunks(documents, embedder)
    engine = make_memory_engine(url)
    PostgresMemoryStore(engine).upsert(chunks, model_id=embedder.model_id,
                                       dimensions=embedder.dimensions)
    output = ROOT / args.manifest
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(manifest(documents, model_id=MODEL_ID,
        revision=MODEL_REVISION, dimensions=MODEL_DIMENSIONS, chunk_count=len(chunks)),
        ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    engine.dispose()
    try:
        manifest_path = str(output.relative_to(ROOT))
    except ValueError:
        manifest_path = str(output)
    print(json.dumps({"documents": len(documents), "chunks": len(chunks),
                      "manifest": manifest_path}, ensure_ascii=False))


if __name__ == "__main__":
    main()
