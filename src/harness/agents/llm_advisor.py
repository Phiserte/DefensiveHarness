"""LLM Advisor — internal component of the Supervisor Agent.

The supervisor calls this when it needs a recommendation on what to do next.
The advisor reads the tool registry and campaign memory, then suggests a tool
and params. It has no authority — it only advises.

Backend: ollama REST (default). Swap to transformers by changing backend param.
Structured output: parse + retry up to MAX_RETRIES on JSON parse failure.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import yaml

MAX_RETRIES = 3
DEFAULT_OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434/api/generate")
DEFAULT_MODEL = os.getenv("ADVISOR_MODEL", "llama3.1:8b")

_REGISTRY_PATH = Path(__file__).parent.parent / "tools" / "registry.yaml"


# --------------------------------------------------------------------------- #
# Data contracts
# --------------------------------------------------------------------------- #


@dataclass
class AdvisorResponse:
    """What the LLM advisor returns to the supervisor."""
    tool: str                        # skill name: "header_audit" | "lockout_validator" | "done"
    reasoning: str                   # why this tool was chosen
    suggested_params: dict[str, Any] = field(default_factory=dict)
    raw: str = ""                    # raw model output (for audit)


# --------------------------------------------------------------------------- #
# Registry loader
# --------------------------------------------------------------------------- #


def load_registry(path: Path | None = None) -> list[dict]:
    """Load tools from registry.yaml and return as a list of dicts."""
    p = path or _REGISTRY_PATH
    data = yaml.safe_load(p.read_text())
    return data.get("tools", [])


def _registry_summary(tools: list[dict]) -> str:
    """Format registry as a compact text block for the prompt."""
    lines = []
    for t in tools:
        lines.append(f"TOOL: {t['name']}")
        lines.append(f"  purpose    : {t['purpose'].strip()}")
        lines.append(f"  when_to_use: {t['when_to_use'].strip()}")
        lines.append(f"  requires   : {', '.join(t.get('requires', []))}")
        params = t.get("key_params", [])
        if params:
            param_strs = []
            for p in params:
                if isinstance(p, dict):
                    param_strs.append(list(p.keys())[0])
                else:
                    param_strs.append(str(p))
            lines.append(f"  key_params : {', '.join(param_strs)}")
        lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Prompt builder
# --------------------------------------------------------------------------- #


def _build_prompt(
    registry_text: str,
    target_host: str,
    campaign_goal: str,
    completed_steps: list[dict],
    iteration: int,
) -> str:
    memory_text = "None yet."
    if completed_steps:
        parts = []
        for i, step in enumerate(completed_steps, 1):
            tool = step.get("tool", "unknown")
            status = step.get("status", "unknown")
            summary = step.get("summary", "")
            parts.append(f"  Step {i}: ran {tool!r} → status={status}. {summary}")
        memory_text = "\n".join(parts)

    return f"""You are a defensive security advisor for an authorized control-validation assessment.
Your job is to recommend the next read-only check to run based on the assessment goal and what has already been done.

TARGET: {target_host}
GOAL: {campaign_goal}
ITERATION: {iteration}

AVAILABLE TOOLS:
{registry_text}

CAMPAIGN MEMORY (what has been done so far):
{memory_text}

Based on the goal and memory, recommend the next action.
If the goal has been achieved or no further action makes sense, set tool to "done".

Respond with ONLY a JSON object in this exact format:
{{
  "tool": "<tool name or done>",
  "reasoning": "<one or two sentences explaining why>",
  "suggested_params": {{}}
}}

Do not include any text outside the JSON object."""


# --------------------------------------------------------------------------- #
# Ollama backend
# --------------------------------------------------------------------------- #


async def _call_ollama(
    prompt: str,
    model: str,
    ollama_url: str,
    timeout: float = 60.0,
) -> str:
    """Call ollama REST API and return the generated text.

    If HF_TOKEN is set in the environment, it is sent as a Bearer token —
    allowing the same code path to hit a HuggingFace-compatible endpoint
    (e.g. HF Inference API or TGI) by pointing OLLAMA_URL at it.
    """
    payload = {
        "model": model,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": 0.1, "num_predict": 512},
    }
    headers: dict[str, str] = {}
    hf_token = os.getenv("HF_TOKEN", "").strip()
    if hf_token:
        headers["Authorization"] = f"Bearer {hf_token}"

    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.post(ollama_url, json=payload, headers=headers)
        resp.raise_for_status()
        data = resp.json()
        return data.get("response", "")


# --------------------------------------------------------------------------- #
# JSON parser
# --------------------------------------------------------------------------- #


def _parse_response(raw: str) -> dict[str, Any] | None:
    """Extract JSON from model output. Returns None on failure."""
    raw = raw.strip()
    # try direct parse first
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        pass
    # try to find JSON block inside text
    match = re.search(r"\{.*\}", raw, re.DOTALL)
    if match:
        try:
            return json.loads(match.group())
        except json.JSONDecodeError:
            pass
    return None


# --------------------------------------------------------------------------- #
# Main advisor
# --------------------------------------------------------------------------- #


class MockAdvisor:
    """Simple mock advisor — no LLM needed. Returns a fixed recommendation.

    Used for testing the harness end-to-end without an LLM running.
    Set advisor_model="mock" in campaign config to use this.
    """

    def __init__(self, tool: str = "header_audit", reasoning: str = "mock advisor for testing") -> None:
        self._tool = tool
        self._reasoning = reasoning

    async def advise(
        self,
        target_host: str,
        campaign_goal: str,
        completed_steps: list[dict],
        iteration: int = 1,
    ) -> AdvisorResponse:
        # After first step completes, say done
        if completed_steps:
            return AdvisorResponse(
                tool="done",
                reasoning="mock: step completed, ending campaign",
            )
        return AdvisorResponse(
            tool=self._tool,
            reasoning=self._reasoning,
            suggested_params={},
        )


class LLMAdvisor:
    """LLM-backed advisor the supervisor uses to get tool recommendations.

    Args:
        model:       ollama model name (e.g. "llama3.1:8b", "mistral:7b")
        ollama_url:  ollama REST endpoint
        registry_path: path to registry.yaml (default: auto-detected)
    """

    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        ollama_url: str = DEFAULT_OLLAMA_URL,
        registry_path: Path | None = None,
    ) -> None:
        self._model = model
        self._ollama_url = ollama_url
        self._registry = load_registry(registry_path)
        self._registry_text = _registry_summary(self._registry)

    async def advise(
        self,
        target_host: str,
        campaign_goal: str,
        completed_steps: list[dict],
        iteration: int = 1,
    ) -> AdvisorResponse:
        """Ask the LLM for a recommendation. Retries up to MAX_RETRIES on parse failure."""
        prompt = _build_prompt(
            registry_text=self._registry_text,
            target_host=target_host,
            campaign_goal=campaign_goal,
            completed_steps=completed_steps,
            iteration=iteration,
        )

        last_raw = ""
        last_error = ""

        for attempt in range(1, MAX_RETRIES + 1):
            try:
                raw = await _call_ollama(prompt, self._model, self._ollama_url)
                last_raw = raw
                parsed = _parse_response(raw)
                if parsed and "tool" in parsed:
                    return AdvisorResponse(
                        tool=parsed.get("tool", "done"),
                        reasoning=parsed.get("reasoning", ""),
                        suggested_params=parsed.get("suggested_params", {}),
                        raw=raw,
                    )
                last_error = f"missing 'tool' key in response: {raw[:200]}"
            except Exception as exc:
                last_error = repr(exc)

            if attempt < MAX_RETRIES:
                # append retry instruction to prompt
                prompt = prompt + f"\n\nPrevious attempt failed to produce valid JSON: {last_error}\nTry again with ONLY a JSON object."

        # all retries exhausted — return safe fallback
        return AdvisorResponse(
            tool="done",
            reasoning=f"LLM advisor failed after {MAX_RETRIES} attempts: {last_error}",
            raw=last_raw,
        )
