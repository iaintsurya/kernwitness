"""Search over kernel documentation: keyword + vector search, merged, then reranked."""

import hashlib
import re
import sqlite3
from functools import lru_cache

import numpy as np

from .data import CACHE

EMBED_MODEL = "BAAI/bge-small-en-v1.5"
RERANK_MODEL = "jinaai/jina-reranker-v1-turbo-en"
CHUNK_CHARS = 1200
# the parts of the docs that say who may use an interface and how to restrict it
CORPUS = (
    "Documentation/admin-guide/sysctl/", "Documentation/admin-guide/LSM/Yama.rst", "Documentation/admin-guide/namespaces/",
    "Documentation/admin-guide/perf-security.rst", "Documentation/networking/ip-sysctl.rst",
    "Documentation/userspace-api/landlock.rst", "Documentation/userspace-api/no_new_privs.rst",
    "Documentation/userspace-api/seccomp_filter.rst", "Documentation/userspace-api/unshare.rst",
)
HEADING = re.compile(r"^(?=[^\s].*\n([=\-~^\"'*+#])\1{2,}\s*$)", re.M)
# ip-sysctl.rst lists hundreds of settings under one heading, as "name - TYPE"
SETTING = re.compile(r"^(?=[\w/.-]+ - [A-Z][A-Za-z ,()0-9]+$)", re.M)


@lru_cache(1)
def _embedder():
    from fastembed import TextEmbedding

    return TextEmbedding(EMBED_MODEL, cache_dir=str(CACHE / "models"))


@lru_cache(1)
def _reranker():
    from fastembed.rerank.cross_encoder import TextCrossEncoder

    return TextCrossEncoder(RERANK_MODEL, cache_dir=str(CACHE / "models"))


def embed(texts):
    """Unit vectors for texts, cached on disk by content."""
    key = hashlib.sha256("\0".join([EMBED_MODEL, *texts]).encode()).hexdigest()[:24]
    path = CACHE / "vectors" / f"{key}.npy"
    if path.exists():
        return np.load(path)
    vectors = np.array(list(_embedder().embed(texts, batch_size=32)), dtype=np.float32)
    path.parent.mkdir(parents=True, exist_ok=True)
    np.save(path, vectors)
    return vectors


def chunk_docs(docs):
    """[(source, text)] split at headings, then by size."""
    chunks = []
    for name, text in sorted(docs.items()):
        if not name.startswith(CORPUS):
            continue
        starts = sorted({0, len(text), *(m.start() for p in (HEADING, SETTING) for m in p.finditer(text))})
        for start, end in zip(starts, starts[1:]):
            section = text[start:end].strip()
            title = next((line.strip() for line in section.split("\n") if re.search(r"\w", line)), "")
            for offset in range(0, len(section), CHUNK_CHARS):
                piece = section[offset : offset + CHUNK_CHARS]
                if len(piece) > 80:
                    chunks.append((f"{name.removeprefix('Documentation/')}#{title}", piece))
    return chunks


class Index:
    def __init__(self, chunks):
        self.chunks = chunks
        # setting names read better as words: "io uring disabled"
        self.texts = [f"{source.split('#', 1)[1]}\n{text}".replace("_", " ") for source, text in chunks]
        self.vectors = embed(self.texts)
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.db.execute("CREATE VIRTUAL TABLE docs USING fts5(source, text, tokenize='porter unicode61')")
        self.db.executemany("INSERT INTO docs(rowid, source, text) VALUES (?, ?, ?)",
                            [(i, s.replace("_", " "), t.replace("_", " ")) for i, (s, t) in enumerate(chunks)])

    def keyword(self, query, k):
        words = {w for w in re.findall(r"[a-z0-9]+", query.lower()) if len(w) > 2}
        if not words:
            return []
        match = " OR ".join(f'"{w}"' for w in sorted(words))
        rows = self.db.execute("SELECT rowid FROM docs WHERE docs MATCH ? ORDER BY bm25(docs, 4.0, 1.0) LIMIT ?", (match, k))
        return [row[0] for row in rows]

    def vector(self, query, k):
        scores = self.vectors @ embed([query])[0]
        return [int(i) for i in np.argsort(-scores)[:k]]

    def hybrid(self, query, k):
        """Reciprocal rank fusion of both searches."""
        scores = {}
        for ranking in (self.keyword(query, 30), self.vector(query, 30)):
            for rank, i in enumerate(ranking):
                scores[i] = scores.get(i, 0) + 1 / (60 + rank)
        return sorted(scores, key=lambda i: -scores[i])[:k]

    def reranked(self, query, k):
        candidates = self.hybrid(query, 30)
        if not candidates:
            return []
        scores = list(_reranker().rerank(query, [self.texts[i] for i in candidates]))
        return [i for _, i in sorted(zip(scores, candidates), key=lambda pair: -pair[0])][:k]

    def search(self, query, k=3, method="reranked"):
        return [self.chunks[i] for i in getattr(self, method)(query, k)]
