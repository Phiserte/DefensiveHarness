# DefensiveHarness: SOC agent fleet for AWS CloudTrail

A defensive, read-only harness in which LLM agents triage and investigate AWS
CloudTrail alerts the way a SOC team would. The agents share one case
blackboard, every tool call goes through a fail-closed policy gate, and every
verdict must cite real event ids. It is tested end to end against a small,
free-tier AWS lab that generates real telemetry, including a staged incident.

Detailed design: [`docs/HARNESS_PLAN.md`](docs/HARNESS_PLAN.md).
Phase log: [`docs/PROGRESS.md`](docs/PROGRESS.md).

---

## How it fits together

```
 alert ──▶ soc-supervisor ──ask──▶ soc-triage ───────┐   (agents are YAML, not code:
              │   ▲                                  │    agents/*.yaml)
              │   └──────ask──▶ soc-investigator ────┤
              │                                      ▼
              │                         ┌──────── policy gate ────────┐
              │                         │ allowlist · schema · scope  │
              │                         │ budgets · blackboard rules  │
              ▼                         └──────────────┬──────────────┘
      case blackboard  ◀── bb_write / bb_read ─────────┤
      (append-only SQLite,                             ▼
       evidence-checked)                  MCP tool servers (read-only)
                                           telemetry · identity ·
                                           analytics (role chains,
                                           baselines) · skills
                                                       ▲
                                     ingest ◀── CloudTrail LookupEvents
                                                (read-only lab role)
```

| Piece | Where | What it does |
|---|---|---|
| Agent runtime | `src/harness/runtime/` | Generic LangGraph ReAct loop: agent → tools → validate. Budgets, SQLite checkpointing, run logs. |
| Agents | `agents/*.yaml` | Prompt, model profile, allowed tools, skills, blackboard rights, exit checks and budgets. No agent-specific code. |
| Policy gate | `src/harness/policy/gate.py` | Every tool call: allowlist, argument schema, scope fence, budgets, blackboard kinds and answer rights. Fails closed. |
| Blackboard | `src/harness/blackboard/` | One case per alert. Typed, append-only entries (fact, finding, question, actor, decision, note). Evidence ids must exist in the event store. |
| Tool servers | `src/harness/mcp_servers/` | MCP servers over the local telemetry store: events, identities, role-chain tracing, behaviour baselines. |
| Models | `src/harness/models/`, `config/models.yaml` | OpenAI-compatible provider (OpenRouter or Google Gemini). Agents name a profile, never a model id. |
| E2E test | `scripts/e2e.sh` | preflight → MCP tokens → model check → ingest → tool servers → one agent run, with all run logs and the case board saved. |

Run the full multi-agent test against the lab incident:

```bash
MAX_EVENTS=2000 ALERT=../cloud-lab/incident_alert.json AGENT=soc-supervisor scripts/e2e.sh
```

---

## Challenges faced and how they were solved

Each of these came out of a real end-to-end run against the AWS lab. The rule
followed throughout was to **fix the system, not the symptom**. Checks look at
the state of the case, never at which agent ran, so no agent is hard-wired to
another.

### 1. The baseline counted the attack as normal behaviour
**Symptom.** Triage reported the denied `CreateAccessKey` / `PutUserPolicy` and
the activity in an unusual region as *typical* for the user.
**Cause.** `compare_to_baseline` defaulted to "now". The alert was a day old,
so the "recent" window was empty and the incident fell inside the baseline
window. The tool returned no findings and no warning.
**Fix.**
- The recent window is anchored on the alert time (`as_of`) and reaches a little
  past it, to catch what the actor did just after the alert.
- An empty recent window now returns a loud `coverage` finding that tells the
  agent to pass the alert time, instead of silently comparing nothing.
- The alert message shows the alert's own time and tells agents to use it as
  `as_of`. The skills were updated to match.

**Result.** The next run passed `as_of` by itself and flagged the denied calls,
the new region, the new IP and the off-hours activity.

### 2. The supervisor closed cases without investigating
**Symptom.** Triage said *urgent* and left open questions, but the supervisor
copied triage's summary and stopped. The investigator was never called.
**Why not a hard-coded rule.** "If triage says X, call the investigator" ties
the supervisor to specific agents. That coupling was rejected on purpose.
**Fix.** A case-level exit check, enabled per agent in YAML
(`exit_checks: {open_questions: resolve_or_acknowledge}`). A final answer is
refused while any open question on the board is neither answered nor explicitly
listed as unresolved, with a reason and lower confidence. The model still
decides *how* to satisfy it.

### 3. The supervisor rubber-stamped questions
**Symptom.** With the check in place, the supervisor "answered" triage's
question itself, with a note restating triage's findings. It has no data tools,
so its answer could not contain anything new.
**Fix.** A blackboard right, `answer_questions: false`, for coordinator agents.
The gate refuses `answers=` and `bb_resolve` from them, so they must delegate.
A prompt line that had suggested the shortcut was removed.

### 4. Signalling "this needs a deeper look" without magic keywords
**Idea considered.** Have triage put keywords in its questions that trigger
deeper investigation.
**Rejected because** board text is partly derived from attacker-controlled log
fields (session names, user agents). Keyword triggers could be forged or
suppressed, and they couple agents through magic words.
**Fix.** A structured `blocking` flag on question entries: its own database
column, never parsed from text. A blocking question may be left unresolved
only after an agent has been asked to work on it since it was posted.

**Result.** Triage flagged its question as blocking, the supervisor delegated it
to the investigator quoting `bb:<id>`, and the investigator answered it on the
board.

### 5. One bad blackboard entry wasted a whole turn and blew the budget
**Symptom.** Triage wrote 8 entries in one call. One `fact` (IAM details from
`lookup_principal`) had no event id, so the whole batch was refused, including
the open questions. The retry needed one more model turn, which the token
budget no longer had room for.
**Why checkpointing doesn't help.** LangGraph checkpointing saves *our* state
(resume, approvals, crash recovery). The model is stateless, so every turn
re-sends the whole conversation, and a retry costs a full turn.
**Fix.** Don't need the retry:
- **Per-entry writes.** Valid entries are written, and each bad one is refused
  on its own with its reason.
- **Automatic downgrade.** A `fact` with no event id is stored as a `note`,
  which makes no evidence claim, so nothing unproven becomes a fact.
- **Kept strict.** Invented event ids and every other rule are still refused.

**Result.** The next triage wrote all of its entries in one call.

### 6. Free-model limits: daily quota and weak instruction-following
**Symptom.** OpenRouter's free tier allows 50 requests a day (about 2 full
cases), and the free model often ignored its prompt rules.
**Measured, not guessed.** From the run logs, a full case uses about 20-25
requests and at most about 10 requests a minute. Agents run one at a time.
Each call sends 3-9k tokens, so peak use is about 60-90k tokens a minute.
**Fix.** The provider now also speaks to Google's Gemini OpenAI-compatible
endpoint, and `config/models.yaml` switched to `gemini-3.5-flash-lite`
(free tier: 15 requests a minute, 250K tokens a minute, 500 requests a day).
Agent files did not change, because they name a profile, not a model.

### 7. Gemini rejected multi-turn tool calls
**Symptom.** HTTP 400: *"Function call is missing a thought_signature"*.
**Cause.** Gemini attaches an opaque signature to each tool call that must be
sent back unchanged, and the harness dropped unknown fields.
**Fix.** `ToolCall.extra` carries provider data through the checkpointed state
and sends it back as `extra_content`. Gemini's error bodies, which come as a
JSON list, are parsed too.

### 8. Earlier fixes (first live runs)
- **Truncated tool calls.** A 1500-token output cap cut a tool call off
  mid-arguments, so profiles now allow 4000 output tokens.
- **Token-budget look-ahead.** Another turn is allowed only if that turn plus a
  forced final answer still fit. The model sees how many tokens it has left.
- **Role search.** Searching events for a role also finds who assumed it (new
  `target_role` column). Baselines still count only what the entity itself did.

### 9. Two generations of code side by side
**Symptom.** The repo had both `mcp/` (an in-process imitation of MCP used by
the first, hand-coded agents) and `mcp_servers/` (real MCP servers over HTTP),
plus an unused Phase 0 graph. It was confusing to read, and one old test
kept failing.
**Fix (phase 9).** The first-generation agents, the fake MCP layer, the old
check-skill loader and the unused graph were removed (about 3,300 lines). The
one piece still in use, the role-chain tracer, moved to `analysis/rolechain.py`.
The scope fence and approval gate were kept, as required. All tests pass.

### 10. Keeping the public repo clean
The repository is public. Ingested telemetry, run logs and the blackboard live
in git-ignored `data/`. API keys live outside the repo. The e2e script derives
the lab account id from the current AWS credentials instead of hard-coding it.

---

## Where it stands (2026-12-06)

The full flow works on Gemini's free tier:
**supervisor → triage (flags a blocking question) → supervisor delegates →
investigator answers it on the board → verdict**, in about 17 model calls and
about 96k tokens. 120 tests pass.

## Open issues / next steps
- **IAM evidence can't be cited.** Role policies and trust relationships from
  `lookup_principal` have no event id, and an investigator once invented ids for
  them. Plan: give identity lookups their own citeable ids, accepted only if
  that lookup really happened in the case.
- **Investigations are shallow.** The investigator settled a question with one
  lookup and overclaimed ("confirmed compromise" at 0.95). Next: try a stronger
  model, and tighten the investigator prompt.
- **E2E auto-picked alerts are poor.** Without `ALERT=`, the script's ranking
  treats `''` as an error code and picks routine AWS service activity. Use an
  explicit alert file until it is fixed.
- **The `case` command doesn't show the `blocking` flag yet.**
- **Prompt caching** isn't tracked yet. It would cut cost substantially on paid
  models.
