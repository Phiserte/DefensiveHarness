from typing import Any

from langgraph.graph import END, StateGraph

from harness.state.schema import AgentState


def _plan(state: AgentState) -> dict[str, Any]:
    """Initialize a run without changing any caller-provided state."""
    return {"status": state.get("status", "running")}


def _execute(state: AgentState) -> dict[str, Any]:
    """Execution placeholder; a configured executor can replace this node."""
    return {
        "iteration_count": state.get("iteration_count", 0) + 1,
        "last_result": state.get("last_result", ""),
    }


def _evaluate(state: AgentState) -> dict[str, Any]:
    """Mark the current attempt complete unless the caller requests a retry."""
    return {"status": state.get("status", "done")}


def _route_after_evaluate(state: AgentState) -> str:
    """Route retry requests back to execution; all other states finish."""
    return "execute" if state.get("status") == "retry" else END


def build_graph() -> Any:
    """Build and compile the plan/execute/evaluate harness graph."""
    graph = StateGraph(AgentState)
    graph.add_node("plan", _plan)
    graph.add_node("execute", _execute)
    graph.add_node("evaluate", _evaluate)
    graph.set_entry_point("plan")
    graph.add_edge("plan", "execute")
    graph.add_edge("execute", "evaluate")
    graph.add_conditional_edges("evaluate", _route_after_evaluate)
    return graph.compile()
