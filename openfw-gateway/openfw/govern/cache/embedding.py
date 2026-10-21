"""Cheap, pure-Python text embedding for the semantic cache layer.

No heavy dependency (no numpy, no sentence-transformers). We use the classic
*feature-hashing bag-of-words* trick: every token is hashed into one of a fixed
number of buckets and its count accumulated. The result is a deterministic,
sparse term-frequency vector, represented as ``dict[int, float]`` to stay small.

Similarity between two such vectors is plain cosine similarity. This is enough
to catch near-duplicate paraphrases that share most of their words, while
keeping the implementation dependency-free and process-independent (the hash is
``zlib.crc32``, not the salted builtin ``hash``, so two processes — and the
Redis-backed store — agree).
"""

from __future__ import annotations

import math
import re
import zlib

# Vector dimensionality for the hashing trick. Large enough that collisions
# between distinct tokens are rare for prompt-sized texts.
_DIMENSIONS = 1024

_TOKEN_RE = re.compile(r"[a-z0-9]+")

# Vector is a sparse term-frequency map: bucket index -> count.
Embedding = dict[int, float]


def _tokenize(text: str) -> list[str]:
    """Lowercase and split ``text`` into alphanumeric word tokens."""
    return _TOKEN_RE.findall(text.lower())


def embed(text: str) -> Embedding:
    """Return a sparse feature-hashed bag-of-words vector for ``text``.

    Deterministic across processes: tokens are hashed with ``zlib.crc32`` into
    ``_DIMENSIONS`` buckets and their occurrences counted.
    """
    vector: Embedding = {}
    for token in _tokenize(text):
        bucket = zlib.crc32(token.encode("utf-8")) % _DIMENSIONS
        vector[bucket] = vector.get(bucket, 0.0) + 1.0
    return vector


def cosine_similarity(a: Embedding, b: Embedding) -> float:
    """Cosine similarity of two sparse embeddings, in ``[0.0, 1.0]``.

    Returns ``0.0`` if either vector is empty.
    """
    if not a or not b:
        return 0.0
    # Iterate the smaller vector for the dot product.
    small, large = (a, b) if len(a) <= len(b) else (b, a)
    dot = sum(weight * large.get(bucket, 0.0) for bucket, weight in small.items())
    if dot == 0.0:
        return 0.0
    norm_a = math.sqrt(sum(w * w for w in a.values()))
    norm_b = math.sqrt(sum(w * w for w in b.values()))
    return dot / (norm_a * norm_b)
