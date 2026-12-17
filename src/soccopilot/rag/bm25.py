from __future__ import annotations

import math
import re
from collections import Counter

TOKEN_RE = re.compile(r"[a-z0-9]{2,}")
STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
    "has", "have", "had", "not", "but", "its", "into", "then", "than", "when",
    "which", "who", "will", "can", "may", "any", "all", "one", "two", "our",
    "your", "you", "their", "they", "them", "there", "here", "also", "been",
    "being", "does", "did", "doing", "more", "most", "such", "only", "over",
    "after", "before", "while", "where", "what", "how", "why", "other", "same",
    "some", "each", "every", "must", "should", "would", "could", "about", "above",
}


def tokenize(text: str) -> list[str]:
    return [token for token in TOKEN_RE.findall((text or "").lower())
            if token not in STOPWORDS]


class BM25:
    def __init__(self, documents, k1=1.5, b=0.75):
        self.documents = [tokenize(document) for document in documents]
        self.k1 = k1
        self.b = b
        self.frequencies = [Counter(doc) for doc in self.documents]
        self.lengths = [len(doc) for doc in self.documents]
        self.average = sum(self.lengths) / len(self.lengths) if self.lengths else 0.0
        self.document_frequency: Counter = Counter()
        for doc in self.documents:
            for token in set(doc):
                self.document_frequency[token] += 1
        self.total = len(self.documents)

    def idf(self, token: str) -> float:
        frequency = self.document_frequency.get(token, 0)
        return math.log(1 + (self.total - frequency + 0.5) / (frequency + 0.5))

    def scores(self, query: str) -> list[float]:
        terms = tokenize(query)
        out = [0.0] * self.total
        for index in range(self.total):
            length = self.lengths[index] or 1
            frequency = self.frequencies[index]
            total = 0.0
            for term in terms:
                count = frequency.get(term, 0)
                if not count:
                    continue
                denominator = count + self.k1 * (1 - self.b + self.b * length / (self.average or 1))
                total += self.idf(term) * count * (self.k1 + 1) / denominator
            out[index] = total
        return out
