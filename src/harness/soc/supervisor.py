"""Supervisor (router) agent — orchestrates the SOC fleet end to end.

A compiled LangGraph ``StateGraph``:

    classify ──▶ (triage | investigate | trace_roles | answer | reject) ──▶ finalize

``classify`` picks a route with the LLM (structured ``{route, reason,
confidence}``) and falls back to deterministic keyword rules when the model is
unavailable or returns junk. Conditional edges dispatch to the matching
specialist, which runs the real agent (triage / investigator / role-chain) and
writes its result back onto the blackboard. ``finalize`` assembles the answer.

Two budgets keep a run bounded:

- ``step_budget`` — total graph steps (classify + specialist). Exceeding it
  short-circuits to ``finalize`` with ``status="budget_exceeded"``.
- ``cost_budget`` — estimated LLM tokens spent by the supervisor's own routing
  call. Checked before classify issues the call.

Specialists are injected, so the same supervisor drives mock agents in tests
and live agents in production.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal, TypedDict

from langgraph.graph import END, StateGraph

from harness.soc.contracts import ROUTES, Alert, RouteDecision
from harness.soc.investigator import InvestigatorAgent
from harness.soc.llm import LLMClient, estimate_tokens, generate_json
from harness.soc.rolechain import trace_actor
from harness.soc.triage import TriageAgent


def _append(existing: list[Any], new: list[Any]) -> list[Any]:
    """Append-only reducer for the trace."""
    return list(existing) + list(new)


class SupervisorState(TypedDict, total=False):
    """Blackboard for one supervised request."""

    # inputs
    input_text: str
    alert: dict[str, Any] | None
    events: list[dict[str, Any]]
    focus: str | None

    # routing
    route: str
    route_reason: str
    route_confidence: float
    route_source: str

    # budgets
    step_count: int
    step_budget: int
    token_cost: int
    cost_budget: int

    # lifecycle
    status: str
    error: str | None

    # specialist outputs
    triage: dict[str, Any] | None
    evidence: dict[str, Any] | None
    actor: dict[str, Any] | None
    answer: str

    # observability (append-only)
    trace: Annotated[list[dict[str, Any]], _append]


# --------------------------------------------------------------------------- #
# Routing prompt + validation
# --------------------------------------------------------------------------- #


def _valid_route(obj: dict[str, Any]) -> bool:
    return isinstance(obj, dict) and obj.get("route") in ROUTES


def _route_prompt(state: SupervisorState) -> str:
    alert = state.get("alert")
    has_events = bool(state.get("events"))
    alert_line = "(none)"
    if alert:
        alert_line = (
            f"rule={alert.get('rule', '?')} severity={alert.get('severity', '?')} "
            f"entity={alert.get('entity', '?')}"
        )
    return f"""You route SOC requests to one specialist. Choose exactly one route:

- "triage"      : an alert needs a dismiss/escalate/urgent decision.
- "investigate" : gather evidence about an entity's recent activity.
- "trace_roles" : follow AssumeRole hops to resolve one actor across sessions.
- "answer"      : a general question answerable without a specialist.
- "reject"      : out of scope, unsafe, or not a security task.

REQUEST
  question   : {state.get('input_text', '') or '(none)'}
  alert      : {alert_line}
  has_events : {has_events}
  focus      : {state.get('focus') or '(none)'}

Respond with ONLY this JSON object:
{{"route": "triage|investigate|trace_roles|answer|reject", "reason": "<one sentence>", "confidence": <0.0-1.0>}}"""


def rules_route(state: SupervisorState) -> RouteDecision:
    """Deterministic routing fallback from the request shape and keywords."""
    text = (state.get("input_text") or "").lower()
    has_alert = bool(state.get("alert"))
    has_events = bool(state.get("events"))
    focus = state.get("focus")

    role_words = ("assume", "assumerole", "role chain", "role-chain", "pivot", "who is", "actor")
    invest_words = ("investigate", "evidence", "what did", "look into", "activity", "baseline")

    if has_events or focus or any(w in text for w in role_words):
        return RouteDecision("trace_roles", "Request involves role/session tracing.", 0.6, "rules")
    # an explicit ask to investigate wins over the default alert -> triage path
    if any(w in text for w in invest_words):
        return RouteDecision("investigate", "Request asks to gather activity evidence.", 0.55, "rules")
    if has_alert:
        return RouteDecision("triage", "An alert is present and needs a verdict.", 0.6, "rules")
    if "?" in text or text.startswith(("what", "how", "why", "explain", "is ", "are ")):
        return RouteDecision("answer", "General question with no alert or events.", 0.5, "rules")
    if not text:
        return RouteDecision("reject", "Empty request with nothing to act on.", 0.5, "rules")
    return RouteDecision("answer", "Defaulting to a direct answer.", 0.4, "rules")


# --------------------------------------------------------------------------- #
# Supervisor
# --------------------------------------------------------------------------- #


class SupervisorAgent:
    """Routes and orchestrates the SOC fleet over a compiled LangGraph."""

    def __init__(
        self,
        llm: LLMClient | None = None,
        triage_agent: TriageAgent | None = None,
        investigator_agent: InvestigatorAgent | None = None,
        route_max_retries: int = 3,
    ) -> None:
        self._llm = llm
        self._triage = triage_agent or TriageAgent(llm=llm)
        self._investigator = investigator_agent
        self._route_retries = route_max_retries
        self._graph = self._build_graph()

    # ---- graph wiring -------------------------------------------------------

    def _build_graph(self) -> Any:
        g = StateGraph(SupervisorState)
        g.add_node("classify", self._classify)
        g.add_node("triage", self._triage_node)
        g.add_node("investigate", self._investigate_node)
        g.add_node("trace_roles", self._trace_node)
        g.add_node("answer", self._answer_node)
        g.add_node("reject", self._reject_node)
        g.add_node("finalize", self._finalize)

        g.set_entry_point("classify")
        g.add_conditional_edges(
            "classify",
            self._dispatch,
            {
                "triage": "triage",
                "investigate": "investigate",
                "trace_roles": "trace_roles",
                "answer": "answer",
                "reject": "reject",
                "finalize": "finalize",
            },
        )
        for node in ("triage", "investigate", "trace_roles", "answer", "reject"):
            g.add_edge(node, "finalize")
        g.add_edge("finalize", END)
        return g.compile()

    # ---- nodes --------------------------------------------------------------

    async def _classify(self, state: SupervisorState) -> dict[str, Any]:
        step = state.get("step_count", 0) + 1
        patch: dict[str, Any] = {"step_count": step}

        if step > state.get("step_budget", 8):
            patch["status"] = "budget_exceeded"
            patch["trace"] = [{"node": "classify", "note": "step budget exceeded"}]
            return patch

        decision: RouteDecision
        token_cost = state.get("token_cost", 0)

        if self._llm is None:
            decision = rules_route(state)
        elif token_cost >= state.get("cost_budget", 20000):
            decision = rules_route(state)
            decision.reason = f"{decision.reason} (cost budget reached; used rules)"
        else:
            prompt = _route_prompt(state)
            result = await generate_json(
                self._llm, prompt, validate=_valid_route, max_retries=self._route_retries
            )
            token_cost += result.total_tokens
            if result.ok and result.value is not None:
                v = result.value
                decision = RouteDecision(
                    route=v["route"],
                    reason=str(v.get("reason", "")),
                    confidence=v.get("confidence", 0.5),
                    source="llm",
                )
            else:
                decision = rules_route(state)
                decision.reason = f"{decision.reason} (LLM routing fell back: {result.error})"

        patch.update(
            route=decision.route,
            route_reason=decision.reason,
            route_confidence=decision.confidence,
            route_source=decision.source,
            token_cost=token_cost,
            status=state.get("status", "running"),
            trace=[{
                "node": "classify",
                "route": decision.route,
                "source": decision.source,
                "confidence": decision.confidence,
            }],
        )
        return patch

    def _dispatch(self, state: SupervisorState) -> str:
        if state.get("status") == "budget_exceeded":
            return "finalize"
        return state.get("route", "reject")

    async def _triage_node(self, state: SupervisorState) -> dict[str, Any]:
        over = self._charge_step(state)
        if over:
            return over
        alert = self._coerce_alert(state)
        verdict = await self._triage.triage(alert)
        return {
            "step_count": state.get("step_count", 0) + 1,
            "triage": {
                "decision": verdict.decision,
                "reason": verdict.reason,
                "confidence": verdict.confidence,
                "source": verdict.source,
            },
            "trace": [{"node": "triage", "decision": verdict.decision}],
        }

    async def _investigate_node(self, state: SupervisorState) -> dict[str, Any]:
        over = self._charge_step(state)
        if over:
            return over
        if self._investigator is None:
            return {
                "step_count": state.get("step_count", 0) + 1,
                "evidence": None,
                "error": "no investigator configured",
                "trace": [{"node": "investigate", "note": "no investigator configured"}],
            }
        alert = self._coerce_alert(state)
        evidence = await self._investigator.investigate(alert)
        return {
            "step_count": state.get("step_count", 0) + 1,
            "evidence": {
                "entity": evidence.entity,
                "items": evidence.items,
                "trace": evidence.trace,
                "summary": evidence.summary,
            },
            "trace": [{"node": "investigate", "items": len(evidence.items)}],
        }

    async def _trace_node(self, state: SupervisorState) -> dict[str, Any]:
        over = self._charge_step(state)
        if over:
            return over
        events = state.get("events") or []
        # fall back to events carried on the alert if none were passed directly
        if not events and state.get("alert"):
            events = (state["alert"] or {}).get("events", []) or []
        identity = trace_actor(events, focus=state.get("focus"))
        actor = None
        if identity is not None:
            actor = {
                "root_actor": identity.root_actor,
                "depth": identity.depth,
                "members": identity.members,
                "anomalies": identity.anomalies,
                "hops": [
                    {
                        "source_identity": h.source_identity,
                        "role_arn": h.role_arn,
                        "session_name": h.session_name,
                        "assumed_arn": h.assumed_arn,
                        "event_name": h.event_name,
                    }
                    for h in identity.hops
                ],
            }
        return {
            "step_count": state.get("step_count", 0) + 1,
            "actor": actor,
            "trace": [{"node": "trace_roles", "resolved": actor is not None}],
        }

    async def _answer_node(self, state: SupervisorState) -> dict[str, Any]:
        over = self._charge_step(state)
        if over:
            return over
        q = state.get("input_text", "") or "(no question)"
        answer = (
            "This request did not require a specialist. "
            f"Routed as a direct answer for: {q[:200]}"
        )
        return {
            "step_count": state.get("step_count", 0) + 1,
            "answer": answer,
            "trace": [{"node": "answer"}],
        }

    async def _reject_node(self, state: SupervisorState) -> dict[str, Any]:
        return {
            "step_count": state.get("step_count", 0) + 1,
            "answer": f"Rejected: {state.get('route_reason', 'out of scope')}",
            "status": "rejected",
            "trace": [{"node": "reject"}],
        }

    async def _finalize(self, state: SupervisorState) -> dict[str, Any]:
        status = state.get("status", "running")
        if status in ("running", None):
            status = "done"
        return {"status": status, "trace": [{"node": "finalize", "status": status}]}

    # ---- helpers ------------------------------------------------------------

    def _charge_step(self, state: SupervisorState) -> dict[str, Any] | None:
        """Return a short-circuit patch if the step budget is spent, else None."""
        if state.get("step_count", 0) + 1 > state.get("step_budget", 8):
            return {
                "status": "budget_exceeded",
                "trace": [{"node": state.get("route", "?"), "note": "step budget exceeded"}],
            }
        return None

    def _coerce_alert(self, state: SupervisorState) -> Alert:
        alert = state.get("alert")
        if isinstance(alert, dict) and alert:
            return Alert.from_dict(alert)
        # synthesize a minimal alert from the free-text request
        return Alert(
            rule=state.get("input_text") or "ad-hoc request",
            entity=state.get("focus") or "",
        )

    # ---- public entry point -------------------------------------------------

    async def run(
        self,
        input_text: str = "",
        alert: dict[str, Any] | None = None,
        events: list[dict[str, Any]] | None = None,
        focus: str | None = None,
        step_budget: int = 8,
        cost_budget: int = 20000,
    ) -> SupervisorState:
        """Run one request through the graph and return the final state."""
        initial: SupervisorState = {
            "input_text": input_text,
            "alert": alert,
            "events": events or [],
            "focus": focus,
            "step_count": 0,
            "step_budget": step_budget,
            "token_cost": 0,
            "cost_budget": cost_budget,
            "status": "running",
            "error": None,
            "triage": None,
            "evidence": None,
            "actor": None,
            "answer": "",
            "trace": [],
        }
        return await self._graph.ainvoke(initial)


# --------------------------------------------------------------------------- #
# Convenience builder
# --------------------------------------------------------------------------- #


def build_supervisor(
    llm: LLMClient | None = None,
    mcp_client: Any | None = None,
) -> SupervisorAgent:
    """Wire a supervisor with triage + investigator (if an MCP client is given).

    ``estimate_tokens`` is re-exported via llm; this helper keeps construction
    in one place for callers and the CLI.
    """
    investigator = InvestigatorAgent(client=mcp_client) if mcp_client is not None else None
    return SupervisorAgent(
        llm=llm,
        triage_agent=TriageAgent(llm=llm),
        investigator_agent=investigator,
    )


__all__ = [
    "SupervisorAgent",
    "SupervisorState",
    "build_supervisor",
    "rules_route",
    "estimate_tokens",
]
