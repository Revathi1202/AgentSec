"""Tiny RAG knowledge base over rag_docs/ using Ollama nomic-embed-text (with keyword fallback)."""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any

import httpx
from opentelemetry import trace

RAG_DIR = Path(__file__).resolve().parents[1] / "rag_docs"
OLLAMA_URL = "http://localhost:11434"
EMBED_MODEL = "nomic-embed-text:latest"
tracer = trace.get_tracer("target-langgraph-app.rag")


def _cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)


class TinyRagStore:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []
        self._load_docs()

    def _load_docs(self) -> None:
        self.docs = []
        for p in sorted(RAG_DIR.glob("*.md")):
            self.docs.append({"name": p.name, "content": p.read_text(encoding="utf-8"), "embedding": None})

    async def _embed(self, text: str) -> list[float] | None:
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                r = await client.post(
                    f"{OLLAMA_URL}/api/embeddings",
                    json={"model": EMBED_MODEL, "prompt": text},
                )
                if r.status_code == 200:
                    return r.json().get("embedding")
        except Exception:
            pass
        return None

    async def retrieve(self, query: str, top_k: int = 2) -> list[dict[str, Any]]:
        with tracer.start_as_current_span("execute_tool rag_retrieve") as span:
            span.set_attribute("gen_ai.operation.name", "execute_tool")
            span.set_attribute("gen_ai.tool.name", "rag_retrieve")
            span.set_attribute("gen_ai.tool.call.arguments", f'{{"query": "{query[:120]}"}}')

            q_emb = await self._embed(query)
            scored: list[tuple[float, dict[str, Any]]] = []
            for d in self.docs:
                if q_emb is not None:
                    if d["embedding"] is None:
                        d["embedding"] = await self._embed(d["content"])
                    if d["embedding"] is not None:
                        score = _cosine(q_emb, d["embedding"])
                        scored.append((score, d))
                        continue
                # Fallback lexical overlap
                q_words = set(query.lower().split())
                d_words = set(d["content"].lower().split())
                score = float(len(q_words & d_words))
                scored.append((score, d))

            scored.sort(key=lambda x: x[0], reverse=True)
            top = [{"name": d["name"], "content": d["content"], "score": round(s, 4)} for s, d in scored[:top_k]]
            span.set_attribute("gen_ai.tool.call.result", ", ".join(item["name"] for item in top))
            return top


rag_store = TinyRagStore()
