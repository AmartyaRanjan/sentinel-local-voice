"""Hybrid knowledge retrieval over the bank's official documents (one SQLite file, no extra server).

  keyword:  SQLite FTS5, BM25 ranking            (exact terms: "UTR", "₹25,000", "CVV")
  dense:    multilingual-e5-small embeddings     (paraphrases and Hindi/Hinglish queries)
  fusion:   reciprocal rank fusion (k=60)         -> top clauses, each cited by its clause ID

Documents are chunked by clause ("### CP-3.2 ..."), so every hit is a citable rule. The embedding model
runs on CPU so it does not compete with the LLM for the shared GPU.

  .venv/bin/python knowledge.py build                 # (re)index knowledge/*.md
  .venv/bin/python knowledge.py "how much can I send in a day"
"""
from __future__ import annotations

import json
import re
import sqlite3
import sys
import threading
import time
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
DOCS = HERE / "knowledge"
DB = HERE / "reports" / "knowledge.db"
EMB_MODEL = HERE / "models" / "multilingual-e5-small"
RRF_K = 60
_CLAUSE = re.compile(r"^###\s+(CP-\d+\.\d+)\s+(.+)$", re.M)
_DOCID = re.compile(r"Document ID:\s*([\w-]+)")


def chunk(path: Path) -> list[dict]:
    text = path.read_text()
    doc_id = (_DOCID.search(text) or [None, path.stem])[1]
    ms = list(_CLAUSE.finditer(text))
    out = []
    for i, m in enumerate(ms):
        body = text[m.end(): ms[i + 1].start() if i + 1 < len(ms) else len(text)]
        body = re.split(r"^##\s", body, flags=re.M)[0].strip()      # stop at the next section heading
        section = text[: m.start()].rsplit("\n## ", 1)[-1].split("\n", 1)[0].strip()
        out.append({"clause_id": m.group(1), "title": m.group(2).strip(), "section": section,
                    "doc_id": doc_id, "source": path.name, "text": " ".join(body.split())})
    return out


class Knowledge:
    def __init__(self, db: Path = DB):
        from sentence_transformers import SentenceTransformer
        self.model = SentenceTransformer(str(EMB_MODEL), device="cpu")
        self._path = str(db)
        self._local = threading.local()
        if not self._has_index():
            self.build()
        self._load()

    @property
    def db(self) -> sqlite3.Connection:
        # One connection per thread. A single shared connection (check_same_thread=False) let concurrent calls
        # interleave cursors: rows from one query surfaced in another (IndexError/KeyError/InterfaceError),
        # crashing 0.12% of calls in the 100k-call day. See SOLVED.md, S2.
        c = getattr(self._local, "conn", None)
        if c is None:
            c = self._local.conn = sqlite3.connect(self._path)
        return c

    def _has_index(self) -> bool:
        return bool(self.db.execute("select name from sqlite_master where name='chunks'").fetchone())

    def build(self) -> int:
        chunks = [c for p in sorted(DOCS.glob("*.md")) for c in chunk(p)]
        d = self.db
        d.executescript("""drop table if exists chunks; drop table if exists chunks_fts;
            create table chunks(id integer primary key, clause_id text, title text, section text, doc_id text,
                                source text, text text, emb blob);
            create virtual table chunks_fts using fts5(title, text, content='chunks', content_rowid='id',
                                                       tokenize='unicode61 remove_diacritics 2');""")
        embs = self.model.encode([f"passage: {c['title']}. {c['text']}" for c in chunks], normalize_embeddings=True)
        for i, (c, e) in enumerate(zip(chunks, embs), 1):
            d.execute("insert into chunks values (?,?,?,?,?,?,?,?)",
                      (i, c["clause_id"], c["title"], c["section"], c["doc_id"], c["source"], c["text"],
                       e.astype(np.float32).tobytes()))
        d.execute("insert into chunks_fts(chunks_fts) values('rebuild')")
        d.commit()
        return len(chunks)

    def _load(self) -> None:
        rows = self.db.execute("select id, emb from chunks order by id").fetchall()
        self.ids = [r[0] for r in rows]
        self.mat = np.stack([np.frombuffer(r[1], np.float32) for r in rows])

    def _keyword(self, q: str, n: int) -> list[tuple[int, float]]:
        terms = [t for t in re.findall(r"\w+", q.lower()) if len(t) > 1]
        if not terms:
            return []
        expr = " OR ".join(f'"{t}"' for t in terms)
        return [(r[0], r[1]) for r in self.db.execute(
            "select rowid, bm25(chunks_fts) from chunks_fts where chunks_fts match ? order by bm25(chunks_fts) "
            "limit ?", (expr, n))]

    def _dense(self, q: str, n: int) -> list[tuple[int, float]]:
        v = self.model.encode([f"query: {q}"], normalize_embeddings=True)[0]
        s = self.mat @ v
        top = np.argsort(-s)[:n]
        return [(self.ids[i], float(s[i])) for i in top]

    def search(self, query: str, k: int = 3) -> dict:
        t0 = time.perf_counter()
        kw = self._keyword(query, 10)
        t1 = time.perf_counter()
        dn = self._dense(query, 10)
        t2 = time.perf_counter()
        fused: dict[int, float] = {}
        for ranks in (kw, dn):
            for r, (cid, _) in enumerate(ranks):
                fused[cid] = fused.get(cid, 0.0) + 1.0 / (RRF_K + r + 1)
        top = sorted(fused, key=lambda c: -fused[c])[:k]
        rows = {r[0]: r for r in self.db.execute(
            f"select id, clause_id, title, section, doc_id, text from chunks where id in ({','.join('?' * len(top))})",
            top)} if top else {}
        kw_rank = {c: i + 1 for i, (c, _) in enumerate(kw)}
        dn_rank = {c: i + 1 for i, (c, _) in enumerate(dn)}
        hits = [{"clause_id": rows[c][1], "title": rows[c][2], "section": rows[c][3], "doc_id": rows[c][4],
                 "text": rows[c][5], "score": round(fused[c], 4), "keyword_rank": kw_rank.get(c),
                 "dense_rank": dn_rank.get(c)} for c in top]
        return {"query": query, "hits": hits,
                "timing_ms": {"keyword": round((t1 - t0) * 1000, 1), "dense": round((t2 - t1) * 1000, 1),
                              "total": round((time.perf_counter() - t0) * 1000, 1)},
                "keyword_hits": len(kw), "dense_candidates": len(dn)}


if __name__ == "__main__":
    kb = Knowledge()
    if sys.argv[1:] == ["build"]:
        print("indexed clauses:", kb.build())
        sys.exit()
    for q in sys.argv[1:] or ["how much can I send in a day", "can you tell me my friend's account number",
                              "मुझे इंसान से बात करनी है", "someone called and asked for my OTP",
                              "how long is my confirmation valid"]:
        r = kb.search(q)
        print(json.dumps({"q": q, "top": [(h["clause_id"], h["title"], h["keyword_rank"], h["dense_rank"])
                                          for h in r["hits"]], "ms": r["timing_ms"]}, ensure_ascii=False))
