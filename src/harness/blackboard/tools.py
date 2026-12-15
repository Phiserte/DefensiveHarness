"""Blackboard tools for agents: bb_write, bb_read, bb_query, bb_resolve.

They are harness built-ins (like ``load_skill``), so every call goes through
the policy gate and the run log. The gate checks which entry kinds this agent
may write; the board checks everything else (schema, evidence ids exist,
size limits). The case is always the run's own ``ctx.case_id``: an agent
cannot read or write another case.

Board content is partly derived from telemetry, so the runtime shows it to
models inside <tool_data> blocks like any other tool result.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Awaitable, Callable

from harness.blackboard.store import KINDS, Blackboard, BlackboardError, Entry, NewEntry, parse_ref
from harness.mcp_servers.common import error_envelope
from harness.toolbus.envelope import ToolInfo

if TYPE_CHECKING:
    from harness.policy.gate import RunContext

Handler = Callable[[dict[str, Any], "RunContext"], Awaitable[dict[str, Any]]]

BB_WRITE, BB_READ, BB_QUERY, BB_RESOLVE = "bb_write", "bb_read", "bb_query", "bb_resolve"
READ_TOOLS = frozenset({BB_READ, BB_QUERY})
WRITE_TOOLS = frozenset({BB_WRITE, BB_RESOLVE})
MAX_ENTRIES_PER_CALL = 10

_REF = {"type": ["string", "integer"], "description": "Entry reference, e.g. \"bb:12\"."}

_SCHEMAS: dict[str, tuple[str, dict[str, Any], bool]] = {
    BB_WRITE: (
        "Add entries to this case's shared blackboard (append-only; other agents on the case "
        "read them). Batch up to 10 entries in one call; each entry is checked on its own, so "
        "a bad one is refused (with the reason) and the rest are still written. Kinds: fact "
        "(an observed CloudTrail event; must cite its event id), finding (your interpretation; "
        "evidence + confidence), hypothesis (unproven idea), question (open work for any "
        "agent), actor (who is really behind it; evidence + confidence), decision (starts with "
        "dismiss/escalate/urgent; confidence), note (anything without an event id, e.g. "
        "IAM/config details from lookup_principal). A fact with no event id is stored as a "
        "note. evidence_ids must be event ids seen in tool results. To correct an entry, write "
        "a new one with supersedes=\"bb:<id>\". To answer an open question, set "
        "answers=\"bb:<question id>\" on the entry that answers it. Mark a question "
        "blocking=true when its answer could change the verdict.",
        {
            "type": "object",
            "properties": {
                "entries": {
                    "type": "array", "minItems": 1, "maxItems": MAX_ENTRIES_PER_CALL,
                    "items": {
                        "type": "object",
                        "properties": {
                            "kind": {"type": "string", "enum": list(KINDS)},
                            "content": {"type": "string", "minLength": 1, "maxLength": 2000},
                            "evidence_ids": {"type": "array", "items": {"type": "string"},
                                             "maxItems": 50},
                            "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                            "supersedes": _REF,
                            "answers": _REF,
                            "blocking": {"type": "boolean",
                                         "description": "questions only: true if the answer "
                                                        "could change the verdict, so the case "
                                                        "must not close until an agent works "
                                                        "on it"},
                        },
                        "required": ["kind", "content"],
                        "additionalProperties": False,
                    },
                },
            },
            "required": ["entries"],
            "additionalProperties": False,
        },
        False,
    ),
    BB_READ: (
        "Read this case's blackboard (current entries, oldest first; corrected entries hidden). "
        "Optional: kinds to filter, since=\"bb:<id>\" for only newer entries.",
        {
            "type": "object",
            "properties": {
                "kinds": {"type": "array", "items": {"type": "string", "enum": list(KINDS)}},
                "since": _REF,
                "include_superseded": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
        True,
    ),
    BB_QUERY: (
        "Search this case's blackboard by text and/or by an event id an entry cites.",
        {
            "type": "object",
            "properties": {
                "text": {"type": "string", "maxLength": 200},
                "evidence_id": {"type": "string", "maxLength": 200},
            },
            "additionalProperties": False,
        },
        True,
    ),
    BB_RESOLVE: (
        "Mark an open question on this case's blackboard as answered by another entry.",
        {
            "type": "object",
            "properties": {"question": _REF, "answer": _REF},
            "required": ["question", "answer"],
            "additionalProperties": False,
        },
        False,
    ),
}


def tool_infos() -> dict[str, ToolInfo]:
    """Board tools are internal: they write only the local case board, never outward."""
    return {
        name: ToolInfo(name=name, description=desc, input_schema=schema, server="builtin",
                       read_only=read_only, escalation="none", requires_target=False,
                       tags=("builtin", "blackboard"), kind="builtin", version="1")
        for name, (desc, schema, read_only) in _SCHEMAS.items()
    }


def _author(ctx: "RunContext") -> str:
    v = getattr(ctx, "agent_version", "") or ""
    return f"{ctx.policy.agent}@{v}" if v else ctx.policy.agent


def _view(e: Entry) -> dict[str, Any]:
    d: dict[str, Any] = {"ref": f"bb:{e.id}", "kind": e.kind, "content": e.content,
                         "author": e.author}
    if e.evidence_ids:
        d["evidence_ids"] = e.evidence_ids
    if e.confidence is not None:
        d["confidence"] = e.confidence
    if e.supersedes:
        d["supersedes"] = f"bb:{e.supersedes}"
    if e.superseded_by:
        d["superseded_by"] = f"bb:{e.superseded_by}"
    if e.kind == "question":
        d["resolved_by"] = f"bb:{e.resolved_by}" if e.resolved_by else None
        d["blocking"] = e.blocking
    return d


def _ok(data: dict[str, Any], source: str, truncated: bool = False) -> dict[str, Any]:
    return {"ok": True, "data": data, "findings": [], "source": source,
            "truncated": truncated, "error": None}


def make_handlers(board: Blackboard) -> dict[str, Handler]:
    def _case(ctx: "RunContext") -> str:
        if not ctx.case_id:
            raise BlackboardError("this run has no case; the blackboard is unavailable")
        return ctx.case_id

    async def bb_write(args: dict[str, Any], ctx: "RunContext") -> dict[str, Any]:
        """Each entry stands or falls on its own: a bad one doesn't sink the batch,
        so the model never has to resend (and pay for) entries that were fine."""
        source = "builtin:bb_write"
        raw = args.get("entries") or []
        try:
            case = _case(ctx)
        except BlackboardError as exc:
            return error_envelope(f"nothing written: {exc}", source=source)

        refused: dict[int, str] = {}
        answers: dict[int, int] = {}          # entry index -> question id it answers
        for i, e in enumerate(raw):
            if e.get("answers") in (None, ""):
                continue
            try:
                q = board.get(parse_ref(e["answers"]))
                if q is None or q.case_id != case:
                    raise BlackboardError(f"answers {e['answers']!r} is not an entry of this case")
                if q.kind != "question":
                    raise BlackboardError(f"answers {e['answers']!r} is a {q.kind}, not a question")
                if q.resolved_by is not None:
                    raise BlackboardError(f"question bb:{q.id} is already answered by bb:{q.resolved_by}")
                if q.id in answers.values():
                    raise BlackboardError(f"another entry in this batch already answers bb:{q.id}")
                answers[i] = q.id
            except BlackboardError as exc:
                refused[i] = str(exc)

        todo = [i for i in range(len(raw)) if i not in refused]
        items = [NewEntry(kind=str(raw[i].get("kind", "")), content=str(raw[i].get("content", "")),
                          evidence_ids=list(raw[i].get("evidence_ids") or []),
                          confidence=raw[i].get("confidence"), supersedes=raw[i].get("supersedes"),
                          blocking=raw[i].get("blocking") is True)
                 for i in todo]
        written: dict[int, Any] = {}
        if items:
            try:
                outcomes = board.write_each(
                    case, items, author=_author(ctx), run_id=ctx.run_id, provenance="model",
                    # only if this agent may write notes (the gate checked the kinds it asked for)
                    facts_without_evidence_as_notes="note" in ctx.policy.bb_write)
            except BlackboardError as exc:
                return error_envelope(f"nothing written: {exc}", source=source)
            for o in outcomes:
                i = todo[o.index]
                if o.error is not None:
                    refused[i] = o.error
                else:
                    written[i] = o

        out = []
        for i in sorted(written):
            o, e = written[i], written[i].entry
            item: dict[str, Any] = {"entry": i, "ref": f"bb:{e.id}", "kind": e.kind}
            if o.stored_as_note:
                item["stored_as"] = "note (fact cited no event id)"
            if i in answers:
                try:
                    board.resolve(case, answers[i], e.id, author=_author(ctx), run_id=ctx.run_id)
                    item["answered"] = f"bb:{answers[i]}"
                except BlackboardError as exc:      # e.g. answered meanwhile by another agent
                    item["answer_not_linked"] = str(exc)[:200]
            out.append(item)
        bad = [{"entry": i, "kind": str(raw[i].get("kind", "")), "error": refused[i][:300]}
               for i in sorted(refused)]
        if not out:
            return error_envelope("nothing written: " + "; ".join(
                f"entry {b['entry']} ({b['kind']}): {b['error']}" for b in bad)[:1500], source=source)
        data: dict[str, Any] = {"written": out}
        if bad:
            data["refused"] = bad
            data["note"] = (f"{len(out)} written, {len(bad)} refused. Resend only the refused "
                            "entries, fixed, if they still matter.")
        return _ok(data, source)

    async def bb_read(args: dict[str, Any], ctx: "RunContext") -> dict[str, Any]:
        source = "builtin:bb_read"
        try:
            since = parse_ref(args["since"]) if args.get("since") not in (None, "", 0) else 0
            rows = board.read(_case(ctx), kinds=args.get("kinds") or None, since_id=since,
                              include_superseded=bool(args.get("include_superseded")))
        except BlackboardError as exc:
            return error_envelope(str(exc), source=source)
        return _ok({"case_id": ctx.case_id, "count": len(rows),
                    "entries": [_view(e) for e in rows]}, source)

    async def bb_query(args: dict[str, Any], ctx: "RunContext") -> dict[str, Any]:
        source = "builtin:bb_query"
        try:
            rows = board.query(_case(ctx), text=str(args.get("text") or "").strip(),
                               evidence_id=str(args.get("evidence_id") or "").strip())
        except BlackboardError as exc:
            return error_envelope(str(exc), source=source)
        return _ok({"count": len(rows), "entries": [_view(e) for e in rows]}, source)

    async def bb_resolve(args: dict[str, Any], ctx: "RunContext") -> dict[str, Any]:
        source = "builtin:bb_resolve"
        try:
            q, a = parse_ref(args.get("question")), parse_ref(args.get("answer"))
            board.resolve(_case(ctx), q, a, author=_author(ctx), run_id=ctx.run_id)
        except BlackboardError as exc:
            return error_envelope(str(exc), source=source)
        return _ok({"resolved": f"bb:{q}", "answer": f"bb:{a}"}, source)

    return {BB_WRITE: bb_write, BB_READ: bb_read, BB_QUERY: bb_query, BB_RESOLVE: bb_resolve}
