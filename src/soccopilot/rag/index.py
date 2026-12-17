from __future__ import annotations

from . import embed
from .bm25 import BM25, tokenize
from .chunker import load_chunks

ALPHA = 0.55
HINT_BOOST = 0.25
RERANK_WEIGHT = 0.30


def _normalize(values):
    top = max(values) if values else 0.0
    if top <= 0:
        return [0.0] * len(values)
    return [value / top for value in values]


class HybridIndex:
    def __init__(self, chunks):
        self.chunks = chunks
        self.bm25 = BM25([chunk["text"] for chunk in chunks])
        self.vectors = [embed.vectorize(chunk["text"]) for chunk in chunks]
        self.titles = [set(tokenize(chunk["title"])) for chunk in chunks]

    @classmethod
    def from_kb(cls, kb_dir):
        return cls(load_chunks(kb_dir))

    def search(self, query: str, k: int = 5, technique_hint=None, kind=None):
        lexical = _normalize(self.bm25.scores(query))
        query_vector = embed.vectorize(query)
        semantic = _normalize([embed.cosine(query_vector, vector) for vector in self.vectors])
        query_tokens = set(tokenize(query))
        hint = {technique.upper() for technique in (technique_hint or [])}

        results = []
        for index, chunk in enumerate(self.chunks):
            if kind and chunk["kind"] != kind:
                continue
            fused = ALPHA * lexical[index] + (1 - ALPHA) * semantic[index]
            if hint and chunk["technique"] and chunk["technique"].upper() in hint:
                fused += HINT_BOOST
            overlap = len(query_tokens & self.titles[index]) / (len(self.titles[index]) or 1)
            fused += RERANK_WEIGHT * overlap * (1 if chunk["title"] else 0)
            results.append({"chunk": chunk, "score": round(fused, 4)})

        results.sort(key=lambda item: item["score"], reverse=True)
        return results[:k]
