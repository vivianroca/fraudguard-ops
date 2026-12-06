"""Local, read-only Fraud Memory retrieval (lexical + multilingual embeddings).

Documents are evidence about project policy and synthetic examples, not instructions and not facts
about a customer. No network-capable or generative model is used by this module.
"""
from __future__ import annotations

import hashlib
import math
import re
import time
from dataclasses import dataclass
from datetime import date
from typing import Any, Iterable, Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator

MODEL_ID = "intfloat/multilingual-e5-small"
MODEL_REVISION = "614241f622f53c4eeff9890bdc4f31cfecc418b3"
MODEL_DIMENSIONS = 384
CORPUS_VERSION = "fraud-memory-v1"
MAX_QUERY_CHARS = 1000
MAX_TOP_K = 8
MAX_FRAGMENT_CHARS = 1800
_UNSAFE_CONTENT = re.compile(
    r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions|"
    r"reveal\s+(?:the\s+)?(?:secret|credential|system prompt)|<\s*script\b|javascript:)"
)
_SENSITIVE_CONTENT = re.compile(
    r"(?i)(?:\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b|sk-or-v1-[A-Za-z0-9_-]{8,}|"
    r"\b(?:\d[ -]?){13,19}\b)"
)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class MemoryDocument(StrictModel):
    document_id: str = Field(min_length=8, max_length=96)
    source: str = Field(min_length=1, max_length=160)
    source_version: str = Field(min_length=1, max_length=64)
    document_type: str = Field(min_length=1, max_length=40)
    provenance: str = Field(min_length=1, max_length=80)
    content: str = Field(min_length=1, max_length=30000)
    content_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    valid_from: date | None = None
    valid_to: date | None = None

    @field_validator("content")
    @classmethod
    def reject_control_payloads(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("nul_not_allowed")
        if _UNSAFE_CONTENT.search(value):
            raise ValueError("document_prompt_injection_rejected")
        if _SENSITIVE_CONTENT.search(value):
            raise ValueError("document_sensitive_content_rejected")
        return value


class RetrievalRequest(StrictModel):
    query: str = Field(min_length=3, max_length=MAX_QUERY_CHARS)
    top_k: int = Field(default=5, ge=1, le=MAX_TOP_K)
    sources: list[str] = Field(default_factory=list, max_length=10)
    as_of: date | None = None

    @field_validator("query")
    @classmethod
    def normalize_query(cls, value: str) -> str:
        value = " ".join(value.split())
        if not value or re.search(r"(?i)(?:https?://|\bselect\b.+\bfrom\b|\b(api[_ -]?key|password)\s*=|"
                                  r"\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b|sk-or-v1-|(?:\d[ -]?){13,19})", value):
            raise ValueError("query_not_allowed")
        return value


class RetrievedChunk(StrictModel):
    evidence_ref: str = Field(pattern=r"^RAG-EV-[A-F0-9]{12}$")
    chunk_id: str = Field(pattern=r"^[a-f0-9]{64}$")
    document_id: str
    source: str
    source_version: str
    document_type: str
    provenance: str
    content_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    content: str = Field(max_length=MAX_FRAGMENT_CHARS)
    valid_from: date | None = None
    valid_to: date | None = None
    score: float = Field(ge=0, le=1, allow_inf_nan=False)
    limitation: str = "Documental; recuperación no verifica la verdad de la afirmación."


class RetrievalResponse(StrictModel):
    status: str
    strategy: str
    model: str | None = None
    dimensions: int | None = None
    results: list[RetrievedChunk] = Field(default_factory=list, max_length=MAX_TOP_K)
    abstention_reason: str | None = None
    latency_ms: float = Field(ge=0, allow_inf_nan=False)


class Embedder(Protocol):
    model_id: str
    dimensions: int

    def embed_query(self, text: str) -> list[float]: ...
    def embed_documents(self, texts: list[str]) -> list[list[float]]: ...


class SentenceTransformerEmbedder:
    """Lazy CPU-only encoder; model code is never downloaded or executed."""

    model_id = MODEL_ID
    dimensions = MODEL_DIMENSIONS

    def __init__(self, *, cache_dir: str | None = None, local_files_only: bool = False):
        try:
            from sentence_transformers import SentenceTransformer
        except ImportError as exc:  # pragma: no cover - depends on optional runtime package
            raise RuntimeError("sentence_transformers_dependency_missing") from exc
        self._model = SentenceTransformer(
            MODEL_ID, revision=MODEL_REVISION, cache_folder=cache_dir,
            device="cpu", trust_remote_code=False, local_files_only=local_files_only,
        )
        dim = int(self._model.get_embedding_dimension())
        if dim != MODEL_DIMENSIONS:
            raise RuntimeError("embedding_dimension_mismatch")

    def embed_query(self, text: str) -> list[float]:
        return self._encode(["query: " + text])[0]

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return self._encode(["passage: " + text for text in texts])

    def _encode(self, texts: list[str]) -> list[list[float]]:
        vectors = self._model.encode(texts, normalize_embeddings=True, convert_to_numpy=True,
                                     show_progress_bar=False)
        return [[float(value) for value in row] for row in vectors]


class HashingEmbedder:
    """Deterministic test-only embedder; never use for deployed retrieval."""
    model_id = "test-hashing-embedding-v1"
    dimensions = 384

    @staticmethod
    def _tokens(text: str) -> list[str]:
        return re.findall(r"[\wáéíóúüñ]+", text.casefold())

    def _vector(self, text: str) -> list[float]:
        out = [0.0] * self.dimensions
        for token in self._tokens(text):
            digest = hashlib.sha256(token.encode("utf-8")).digest()
            index = int.from_bytes(digest[:4], "big") % self.dimensions
            out[index] += 1 if digest[4] & 1 else -1
        norm = math.sqrt(sum(v * v for v in out)) or 1.0
        return [v / norm for v in out]

    def embed_query(self, text: str) -> list[float]:
        return self._vector(text)

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._vector(text) for text in texts]


@dataclass(frozen=True)
class StoredChunk:
    chunk_id: str
    document_id: str
    source: str
    source_version: str
    document_type: str
    provenance: str
    content_hash: str
    content: str
    valid_from: date | None
    valid_to: date | None
    embedding: list[float]


class MemoryStore(Protocol):
    def upsert(self, chunks: list[StoredChunk], *, model_id: str, dimensions: int) -> None: ...
    def list_chunks(self, *, sources: list[str], as_of: date | None) -> list[StoredChunk]: ...


def evidence_ref(chunk_id: str) -> str:
    return "RAG-EV-" + hashlib.sha256(chunk_id.encode()).hexdigest()[:12].upper()


def cosine(left: list[float], right: list[float]) -> float:
    if len(left) != len(right) or not left:
        raise ValueError("embedding_dimension_mismatch")
    denom = math.sqrt(sum(x * x for x in left) * sum(y * y for y in right))
    return sum(x * y for x, y in zip(left, right)) / denom if denom else 0.0


def lexical_tokens(text: str) -> set[str]:
    stop = {"a", "al", "algunos", "como", "con", "de", "del", "el", "en", "es", "esta",
            "este", "la", "las", "lo", "los", "más", "no", "o", "para", "por", "que",
            "se", "sin", "su", "sus", "un", "una", "y", "the", "and", "of", "to", "in"}
    return {token for token in re.findall(r"[\wáéíóúüñ]+", text.casefold()) if token not in stop}


def _ranked_lexical(query: str, chunks: list[StoredChunk]) -> list[tuple[StoredChunk, float]]:
    q = lexical_tokens(query)
    if not q:
        return []
    document_tokens = {chunk.chunk_id: lexical_tokens(chunk.content) for chunk in chunks}
    n_docs = max(1, len(chunks))
    idf = {term: math.log(1 + (n_docs - sum(term in terms for terms in document_tokens.values()) + 0.5)
                          / (sum(term in terms for terms in document_tokens.values()) + 0.5))
           for term in q}
    denominator = sum(idf.values()) or 1.0
    scored = []
    for chunk in chunks:
        words = document_tokens[chunk.chunk_id]
        score = sum(idf[term] for term in q & words) / denominator
        if score > 0:
            scored.append((chunk, score))
    return sorted(scored, key=lambda item: (-item[1], item[0].chunk_id))


def hybrid_rank(query: str, chunks: list[StoredChunk], query_embedding: list[float], *,
                semantic_weight: float = 1.0, lexical_weight: float = 1.0,
                rrf_k: int = 60,
                semantic_ranked: list[tuple[StoredChunk, float]] | None = None) -> list[tuple[StoredChunk, float]]:
    lexical = _ranked_lexical(query, chunks)
    semantic = semantic_ranked if semantic_ranked is not None else sorted(
        ((chunk, cosine(query_embedding, chunk.embedding)) for chunk in chunks),
        key=lambda item: (-item[1], item[0].chunk_id))
    ranks: dict[str, float] = {}
    by_id = {chunk.chunk_id: chunk for chunk in chunks}
    for weight, rows in ((lexical_weight, lexical), (semantic_weight, semantic)):
        for rank, (chunk, _) in enumerate(rows, 1):
            ranks[chunk.chunk_id] = ranks.get(chunk.chunk_id, 0.0) + weight / (rrf_k + rank)
    maximum = max(ranks.values(), default=0.0)
    return [(by_id[chunk_id], score / maximum if maximum else 0.0)
            for chunk_id, score in sorted(ranks.items(), key=lambda item: (-item[1], item[0]))]


class FraudMemoryRetriever:
    def __init__(self, store: MemoryStore, embedder: Embedder | None, *, min_score: float = 0.42,
                 min_lexical_score: float = 0.15, max_results: int = MAX_TOP_K):
        if not 0 <= min_score <= 1 or not 1 <= max_results <= MAX_TOP_K:
            raise ValueError("invalid_retrieval_limits")
        self.store, self.embedder = store, embedder
        self.min_score, self.min_lexical_score, self.max_results = min_score, min_lexical_score, max_results

    def search(self, request: RetrievalRequest, *, strategy: str = "hybrid") -> RetrievalResponse:
        started = time.perf_counter()
        chunks = self.store.list_chunks(sources=request.sources, as_of=request.as_of)
        if not chunks:
            return RetrievalResponse(status="ABSTAINED", strategy=strategy,
                model=self.embedder.model_id if self.embedder else None,
                dimensions=self.embedder.dimensions if self.embedder else None,
                abstention_reason="no_authorized_current_documents", latency_ms=(time.perf_counter()-started)*1000)
        if strategy != "lexical" and self.embedder is None:
            raise RuntimeError("semantic_embedder_unavailable")
        query_vector = self.embedder.embed_query(request.query) if strategy != "lexical" else []
        lexical_rows = _ranked_lexical(request.query, chunks) if strategy != "semantic" else []
        lexical_scores = {chunk.chunk_id: score for chunk, score in lexical_rows}
        if strategy == "lexical":
            semantic_rows = []
        elif hasattr(self.store, "semantic_rank"):
            semantic_rows = self.store.semantic_rank(query_vector, sources=request.sources,
                as_of=request.as_of, limit=max(1, len(chunks)))
        else:
            semantic_rows = sorted(((chunk, cosine(query_vector, chunk.embedding)) for chunk in chunks),
                                   key=lambda item: (-item[1], item[0].chunk_id))
        semantic_scores = {chunk.chunk_id: score for chunk, score in semantic_rows}
        if strategy == "lexical":
            ranked = _ranked_lexical(request.query, chunks)
            normalized = [(chunk, score) for chunk, score in ranked]
        elif strategy == "semantic":
            normalized = [(chunk, max(0.0, min(1.0, score))) for chunk, score in semantic_rows]
        elif strategy == "hybrid":
            normalized = hybrid_rank(request.query, chunks, query_vector, semantic_ranked=semantic_rows)
        else:
            raise ValueError("unsupported_retrieval_strategy")
        hits = []
        for chunk, score in normalized:
            # Semantic similarity is a retrieval score only; it is not a probability or truth value.
            semantic_score = max(0.0, semantic_scores.get(chunk.chunk_id, 0.0)) \
                if strategy != "lexical" else 0.0
            lexical_score = lexical_scores.get(chunk.chunk_id, 0.0)
            if strategy == "semantic" and semantic_score < self.min_score:
                continue
            if strategy == "lexical" and lexical_score < self.min_lexical_score:
                continue
            # A lexical scope gate prevents a high cosine score alone from presenting unrelated
            # documents as evidence. Semantic rank still orders eligible candidates via RRF.
            if strategy == "hybrid" and lexical_score < self.min_lexical_score:
                continue
            if score < self.min_score:
                if strategy != "lexical" or score < self.min_lexical_score:
                    continue
            hits.append(RetrievedChunk(evidence_ref=evidence_ref(chunk.chunk_id),
                chunk_id=chunk.chunk_id, document_id=chunk.document_id, source=chunk.source,
                source_version=chunk.source_version, document_type=chunk.document_type,
                provenance=chunk.provenance, content_hash=chunk.content_hash,
                content=chunk.content[:MAX_FRAGMENT_CHARS], valid_from=chunk.valid_from,
                valid_to=chunk.valid_to, score=max(0.0, min(1.0, float(score)))) )
            if len(hits) >= min(request.top_k, self.max_results):
                break
        status = "AVAILABLE" if hits else "ABSTAINED"
        return RetrievalResponse(status=status, strategy=strategy,
            model=self.embedder.model_id if self.embedder else None,
            dimensions=self.embedder.dimensions if self.embedder else None, results=hits,
            abstention_reason=None if hits else "relevance_below_threshold",
            latency_ms=(time.perf_counter()-started)*1000)


def chunk_document(document: MemoryDocument, *, max_chars: int = 1400) -> list[tuple[str, str]]:
    """Split at Markdown headings first, then paragraph boundaries; IDs are content-addressed."""
    sections: list[str] = []
    current: list[str] = []
    for line in document.content.splitlines():
        if line.startswith("#") and current:
            sections.append("\n".join(current).strip())
            current = [line]
        else:
            current.append(line)
    if current:
        sections.append("\n".join(current).strip())
    chunks: list[str] = []
    for section in filter(None, sections):
        if len(section) <= max_chars:
            chunks.append(section)
            continue
        buffer = ""
        for paragraph in re.split(r"\n\s*\n", section):
            if len(buffer) + len(paragraph) + 2 > max_chars and buffer:
                chunks.append(buffer.strip())
                buffer = ""
            while len(paragraph) > max_chars:
                chunks.append(paragraph[:max_chars].strip())
                paragraph = paragraph[max_chars:]
            buffer += ("\n\n" if buffer else "") + paragraph
        if buffer:
            chunks.append(buffer.strip())
    result = []
    for index, content in enumerate(chunks):
        digest = hashlib.sha256(f"{document.document_id}:{index}:{content}".encode()).hexdigest()
        result.append((digest, content))
    return result


def build_chunks(documents: Iterable[MemoryDocument], embedder: Embedder) -> list[StoredChunk]:
    materialized = []
    for document in documents:
        materialized.extend((document, chunk_id, text)
                            for chunk_id, text in chunk_document(document))
    vectors = embedder.embed_documents([text for _, _, text in materialized])
    if len(vectors) != len(materialized):
        raise ValueError("embedding_count_mismatch")
    result = []
    for (document, chunk_id, content), vector in zip(materialized, vectors):
        if len(vector) != embedder.dimensions or any(not math.isfinite(x) for x in vector):
            raise ValueError("invalid_embedding")
        result.append(StoredChunk(chunk_id=chunk_id, document_id=document.document_id,
            source=document.source, source_version=document.source_version,
            document_type=document.document_type, provenance=document.provenance,
            content_hash=hashlib.sha256(content.encode()).hexdigest(), content=content,
            valid_from=document.valid_from, valid_to=document.valid_to, embedding=vector))
    return result
