"""Compact digest of a case board, for an agent's prompt (bounded context).

Agents never get the whole board in the prompt. They get this digest: the
current actor, decisions, open questions and the strongest findings and facts,
then pull details with ``bb_read`` / ``bb_query``. Superseded entries are left out.
"""

from __future__ import annotations

from harness.blackboard.store import Blackboard, Entry

MAX_DIGEST_CHARS = 3000
_PER_ENTRY = 240


def _line(e: Entry) -> str:
    conf = f" ({e.confidence:.2f})" if e.confidence is not None else ""
    ev = f" [{', '.join(e.evidence_ids[:4])}{'…' if len(e.evidence_ids) > 4 else ''}]" \
        if e.evidence_ids else ""
    text = " ".join(e.content.split())
    if len(text) > _PER_ENTRY:
        text = text[:_PER_ENTRY] + "…"
    flag = " BLOCKING" if e.kind == "question" and e.blocking else ""
    return f"- bb:{e.id} {e.kind}{flag}{conf} by {e.author}: {text}{ev}"


def digest(board: Blackboard, case_id: str) -> str:
    """Plain-text digest, or "" if the case has no entries."""
    entries = board.read(case_id)
    if not entries:
        return ""
    by = {k: [e for e in entries if e.kind == k] for k in
          ("actor", "decision", "question", "finding", "fact", "hypothesis", "note")}
    open_q = [q for q in by["question"] if q.resolved_by is None]
    sections: list[tuple[str, list[Entry]]] = [
        ("Actor (latest)", by["actor"][-1:]),
        ("Decisions", by["decision"][-3:]),
        ("Open questions", open_q[:8]),
        ("Top findings", sorted(by["finding"], key=lambda e: -(e.confidence or 0))[:8]),
        ("Facts", by["fact"][-10:]),
        ("Hypotheses", by["hypothesis"][-5:]),
    ]
    out = [f"Case {case_id}: {len(entries)} current entries "
           f"({len(open_q)} open question(s)). Use bb_read / bb_query for details."]
    for title, items in sections:
        if items:
            out.append(f"{title}:")
            out.extend(_line(e) for e in items)
    text = "\n".join(out)
    if len(text) > MAX_DIGEST_CHARS:
        text = text[:MAX_DIGEST_CHARS] + "\n…(digest truncated; use bb_read)"
    return text
