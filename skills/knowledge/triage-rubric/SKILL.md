---
name: triage-rubric
description: Use for every new alert to decide dismiss, escalate or urgent. Scores privilege, sensitivity, deviation from baseline and evidence quality, and lists known-benign patterns.
version: 1
tools: [lookup_principal, compare_to_baseline, query_events, trace_roles]
---

# Triage rubric

Goal: a fast, evidence-backed decision. Triage is not a full investigation; use
at most a few tool calls, then decide.

## 1. Gather the minimum
1. `lookup_principal(entity)`: is it privileged? MFA? A role session?
2. If the entity is an assumed-role session (`arn:aws:sts::...:assumed-role/...`),
   call `trace_roles(focus=entity)` to find the real actor behind it.
3. `compare_to_baseline(entity, as_of=<alert time>)` (for a role session, use the root actor from step 2).

## 2. Score four factors (0-2 each)

| Factor | 0 | 1 | 2 |
|---|---|---|---|
| **Privilege** | read-only, narrow | can change some resources | admin / IAM write / can assume admin roles |
| **Sensitivity of the action** | routine reads (List/Describe) | data reads, config changes | secrets, credentials (CreateAccessKey), IAM policy changes, logging changes |
| **Deviation** | matches baseline | one new region/IP/API, or weak baseline | several deviations, or denied sensitive attempts |
| **Chain / identity** | direct, known principal | one role hop | 2+ hops, cross-account, or unknown origin |

## 3. Decide

| Total | Decision |
|---|---|
| 0-2 | **dismiss**, unless any factor is 2 |
| 3-5, or any single factor = 2 | **escalate** |
| 6-8, or ANY of the hard triggers below | **urgent** |

**Hard triggers (always urgent):**
- Logging changed: `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`.
- A secret was read **and** the actor reached it through a role chain or from a new region/IP.
- Successful IAM privilege change (`PutUserPolicy`, `AttachUserPolicy`, `AttachRolePolicy`,
  `UpdateAssumeRolePolicy`) by a principal that does not normally do IAM work.
- Root account activity other than a known, planned task.

**Denied attempts matter.** A denied `CreateAccessKey` or `PutUserPolicy` is
an attacker testing what the stolen identity can do. Treat it as at least
escalate.

## 4. Known-benign patterns (check before escalating)
- AWS service-linked roles acting as themselves (`/aws-service-role/` path).
- A security tool assuming its own read-only role (in this lab:
  `soc-lab-harness-readonly`).
- Infrastructure-as-code runs (Terraform) by the designated operator, when the
  calls match the change being made.
- `GetCallerIdentity` alone is never suspicious.

Benign only if the evidence shows it. "Looks like admin work" is not evidence.

## 5. Output
State: decision, the factor scores, the 1-3 facts that drove it (each with event
ids), and what is still unknown.
