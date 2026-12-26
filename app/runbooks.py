"""Lightweight BM25 search over local markdown runbooks (no vector DB needed)."""

from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Any

from app.config import RUNBOOKS_DIR

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def _slug(title: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")


def load_runbook_chunks(runbooks_dir: Path | None = None) -> list[dict[str, Any]]:
    base = runbooks_dir or RUNBOOKS_DIR
    if not base.is_dir():
        return []

    chunks: list[dict[str, Any]] = []
    for path in sorted(base.glob("*.md")):
        text = path.read_text(encoding="utf-8")
        current_heading = path.stem.replace("-", " ").title()
        buf: list[str] = []

        def flush() -> None:
            body = "\n".join(buf).strip()
            if not body:
                return
            ref = f"runbooks/{path.name}#{_slug(current_heading)}"
            chunks.append(
                {
                    "ref": ref,
                    "title": current_heading,
                    "content": body,
                    "tokens": _tokenize(f"{current_heading} {body}"),
                }
            )

        for line in text.splitlines():
            if line.startswith("## "):
                flush()
                buf = []
                current_heading = line[3:].strip()
            elif line.startswith("# "):
                continue
            else:
                buf.append(line)
        flush()
    return chunks


def search_runbooks(query: str, top_k: int = 3, runbooks_dir: Path | None = None) -> list[dict[str, str]]:
    """Rank markdown runbook sections with Okapi BM25."""
    chunks = load_runbook_chunks(runbooks_dir)
    q_tokens = _tokenize(query)
    if not chunks or not q_tokens:
        return []

    n = len(chunks)
    avgdl = sum(len(c["tokens"]) for c in chunks) / max(n, 1)
    df: dict[str, int] = {}
    for c in chunks:
        for t in set(c["tokens"]):
            df[t] = df.get(t, 0) + 1

    k1, b = 1.5, 0.75
    scored: list[tuple[float, dict[str, Any]]] = []
    for c in chunks:
        dl = len(c["tokens"])
        tf: dict[str, int] = {}
        for t in c["tokens"]:
            tf[t] = tf.get(t, 0) + 1
        score = 0.0
        for t in q_tokens:
            if t not in tf:
                continue
            idf = math.log((n - df[t] + 0.5) / (df[t] + 0.5) + 1.0)
            denom = tf[t] + k1 * (1 - b + b * dl / max(avgdl, 1.0))
            score += idf * (tf[t] * (k1 + 1)) / denom
        if score > 0:
            scored.append((score, c))

    scored.sort(key=lambda item: item[0], reverse=True)
    return [
        {
            "ref": c["ref"],
            "title": c["title"],
            "snippet": c["content"][:280].replace("\n", " ").strip(),
        }
        for _, c in scored[:top_k]
    ]
