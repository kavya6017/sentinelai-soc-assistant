from __future__ import annotations

import re
from pathlib import Path

from pydantic import BaseModel

STOP = {"the", "and", "for", "from", "with", "that", "this", "are", "was", "any", "into", "when"}


class Chunk(BaseModel):
    chunk_id: str
    doc: str
    section: str
    text: str


def _tokens(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9]+", text.lower()) if len(t) > 2 and t not in STOP}


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def load_chunks(kb_dir: str | Path) -> list[Chunk]:
    """Split each Markdown playbook into chunks, one per '## ' section."""
    chunks: list[Chunk] = []
    for path in sorted(Path(kb_dir).glob("*.md")):
        text = path.read_text(encoding="utf-8-sig")
        parts = re.split(r"^## ", text, flags=re.M)[1:]  # first part is just the title
        for part in parts:
            heading, _, body = part.partition("\n")
            heading = heading.strip()
            chunks.append(
                Chunk(
                    chunk_id=f"{path.stem}#{_slug(heading)}",
                    doc=path.stem,
                    section=heading,
                    text=f"{path.stem.replace('_', ' ')} - {heading}\n{body.strip()}",
                )
            )
    return chunks


def retrieve(query: str, chunks: list[Chunk], k: int = 3) -> list[Chunk]:
    """Keyword-overlap retrieval. Returns real chunks only, so citations cannot be invented."""
    q = _tokens(query)
    scored = [(len(q & _tokens(c.text)), c) for c in chunks]
    scored = [s for s in scored if s[0] > 0]
    scored.sort(key=lambda s: (-s[0], s[1].chunk_id))
    return [c for _, c in scored[:k]]
