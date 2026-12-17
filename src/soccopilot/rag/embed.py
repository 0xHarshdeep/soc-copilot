from __future__ import annotations

import hashlib
import math
from collections import Counter

from .bm25 import tokenize

DIM = 512


def _bucket(token: str, salt: str) -> tuple[int, float]:
    digest = hashlib.blake2b(token.encode(), digest_size=8, salt=salt.encode()).digest()
    value = int.from_bytes(digest, "big")
    index = value % DIM
    sign = 1.0 if (value >> 63) & 1 else -1.0
    return index, sign


def vectorize(text: str) -> dict[int, float]:
    tokens = tokenize(text)
    counts = Counter(tokens)
    for first, second in zip(tokens, tokens[1:]):
        counts[f"{first}_{second}"] += 1
    vector: dict[int, float] = {}
    for token, count in counts.items():
        index, sign = _bucket(token, "soc")
        vector[index] = vector.get(index, 0.0) + sign * (1.0 + math.log(count))
    norm = math.sqrt(sum(value * value for value in vector.values())) or 1.0
    return {index: value / norm for index, value in vector.items()}


def cosine(left: dict[int, float], right: dict[int, float]) -> float:
    if len(left) > len(right):
        left, right = right, left
    return sum(value * right.get(index, 0.0) for index, value in left.items())
