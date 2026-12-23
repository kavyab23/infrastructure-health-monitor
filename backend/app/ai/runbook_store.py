"""ChromaDB-backed runbook knowledge base with deterministic offline embeddings."""

from __future__ import annotations

import hashlib
import math
import re
from pathlib import Path
from typing import Any

import chromadb
from chromadb.api.types import Documents, EmbeddingFunction, Embeddings
from chromadb.config import Settings as ChromaSettings

from backend.app.core.config import Settings
from backend.app.core.logging import get_logger
from backend.app.database.repository import MonitoringRepository

logger = get_logger(__name__)

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_EMBED_DIM = 384


class DeterministicHashEmbeddingFunction(EmbeddingFunction[Documents]):
    """Zero-download, deterministic L2-normalized bag-of-ngrams embedding function."""

    def __init__(self) -> None:
        pass

    @staticmethod
    def name() -> str:
        return "deterministic_hash"

    def get_config(self) -> dict[str, Any]:
        return {}

    @classmethod
    def build_from_config(cls, config: dict[str, Any]) -> DeterministicHashEmbeddingFunction:
        return cls()

    def __call__(self, input: Documents) -> Embeddings:
        vectors: list[list[float]] = []
        for text in input:
            vec = [0.0] * _EMBED_DIM
            tokens = _TOKEN_RE.findall(text.lower())
            features = list(tokens) + [f"{tokens[i]}_{tokens[i+1]}" for i in range(len(tokens) - 1)]
            for feat in features:
                digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
                idx = int.from_bytes(digest[:4], "little") % _EMBED_DIM
                sign = 1.0 if (digest[4] & 1) == 0 else -1.0
                vec[idx] += sign
            norm = math.sqrt(sum(v * v for v in vec)) or 1.0
            vectors.append([v / norm for v in vec])
        return vectors


def _split_chunks(content: str, max_chars: int = 900) -> list[str]:
    """Split markdown runbook by sections, falling back to paragraph chunks."""
    sections = re.split(r"\n(?=##\s+)", content.strip())
    chunks: list[str] = []
    for sec in sections:
        sec = sec.strip()
        if not sec:
            continue
        if len(sec) <= max_chars:
            chunks.append(sec)
        else:
            for i in range(0, len(sec), max_chars):
                chunks.append(sec[i : i + max_chars].strip())
    return chunks or [content.strip()]


def _extract_title_and_category(content: str, fallback_name: str) -> tuple[str, str]:
    title = fallback_name.replace("_", " ").replace(".md", "").title()
    category = "general"
    for line in content.splitlines():
        if line.startswith("# "):
            title = line[2:].strip()
        elif line.lower().startswith("**category:**"):
            category = line.split(":", 1)[1].strip("* ").lower()
    return title, category


class RunbookKnowledgeBase:
    """Manages runbook ingestion, updates, and semantic retrieval in ChromaDB."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.persist_dir = Path(settings.chroma_persist_dir)
        self.persist_dir.mkdir(parents=True, exist_ok=True)
        self.runbooks_dir = Path(settings.runbooks_dir)
        self.runbooks_dir.mkdir(parents=True, exist_ok=True)

        self._client = chromadb.PersistentClient(
            path=str(self.persist_dir),
            settings=ChromaSettings(anonymized_telemetry=False),
        )
        self._embed_fn = DeterministicHashEmbeddingFunction()
        self._collection = self._client.get_or_create_collection(
            name=settings.chroma_collection_name,
            embedding_function=self._embed_fn,
            metadata={"hnsw:space": "cosine"},
        )

    def sync_directory(self, repo: MonitoringRepository | None = None) -> int:
        """Index all markdown/text runbooks from RUNBOOKS_DIR into ChromaDB."""
        files = sorted(
            [p for p in self.runbooks_dir.iterdir() if p.is_file() and p.suffix.lower() in (".md", ".txt")]
        )
        count = 0
        for file_path in files:
            content = file_path.read_text(encoding="utf-8")
            title, category = _extract_title_and_category(content, file_path.stem)
            self.upsert_runbook(
                doc_id=file_path.stem,
                title=title,
                category=category,
                filename=file_path.name,
                content=content,
                source_path=str(file_path),
                uploaded_by="system",
                repo=repo,
                write_file=False,
            )
            count += 1
        if repo is not None:
            repo.session.commit()
        logger.info("runbooks_synced", count=count, directory=str(self.runbooks_dir))
        return count

    def upsert_runbook(
        self,
        *,
        doc_id: str,
        title: str,
        category: str,
        filename: str,
        content: str,
        source_path: str | None = None,
        uploaded_by: str = "admin",
        repo: MonitoringRepository | None = None,
        write_file: bool = True,
    ) -> dict[str, Any]:
        """Add or update a runbook document in disk storage, ChromaDB, and metadata table."""
        safe_name = Path(filename).name
        target_path = Path(source_path) if source_path else (self.runbooks_dir / safe_name)
        if write_file:
            target_path.write_text(content, encoding="utf-8")

        checksum = hashlib.sha256(content.encode("utf-8")).hexdigest()
        chunks = _split_chunks(content)

        # Remove old chunks for this doc_id before inserting updated chunks
        existing = self._collection.get(where={"doc_id": doc_id})
        if existing and existing.get("ids"):
            self._collection.delete(ids=existing["ids"])

        ids = [f"{doc_id}::chunk_{idx}" for idx in range(len(chunks))]
        metadatas = [
            {
                "doc_id": doc_id,
                "title": title,
                "category": category,
                "filename": safe_name,
                "chunk_index": idx,
            }
            for idx in range(len(chunks))
        ]
        self._collection.add(ids=ids, documents=chunks, metadatas=metadatas)

        if repo is not None:
            repo.upsert_runbook_metadata(
                {
                    "doc_id": doc_id,
                    "title": title,
                    "category": category,
                    "filename": safe_name,
                    "source_path": str(target_path),
                    "chunk_count": len(chunks),
                    "checksum": checksum,
                    "uploaded_by": uploaded_by,
                }
            )
            repo.session.flush()

        return {
            "doc_id": doc_id,
            "title": title,
            "category": category,
            "filename": safe_name,
            "chunk_count": len(chunks),
            "checksum": checksum,
        }

    def retrieve(
        self, query: str, top_k: int = 3, min_similarity: float = 0.16
    ) -> list[dict[str, Any]]:
        """Retrieve relevant runbook chunks above similarity threshold."""
        total = self._collection.count()
        if total == 0:
            return []

        results = self._collection.query(
            query_texts=[query],
            n_results=min(top_k, total),
            include=["documents", "metadatas", "distances"],
        )

        docs = (results.get("documents") or [[]])[0]
        metas = (results.get("metadatas") or [[]])[0]
        dists = (results.get("distances") or [[]])[0]

        matches: list[dict[str, Any]] = []
        for doc, meta, dist in zip(docs, metas, dists):
            similarity = max(0.0, 1.0 - float(dist))
            if similarity >= min_similarity:
                matches.append(
                    {
                        "doc_id": meta.get("doc_id", "unknown"),
                        "title": meta.get("title", "Runbook"),
                        "category": meta.get("category", "general"),
                        "filename": meta.get("filename", ""),
                        "similarity": round(similarity, 4),
                        "content": doc,
                    }
                )
        return matches

    def count_chunks(self) -> int:
        return int(self._collection.count())

    def health_check(self) -> bool:
        try:
            _ = self._collection.count()
            return True
        except Exception as exc:
            logger.warning("chromadb_health_check_failed", error=str(exc))
            return False
