---
name: investigate-privilege-escalation
description: Use for IAM changes or attempts that could grant more access or keep access - CreateAccessKey, PutUserPolicy, AttachUserPolicy/RolePolicy, UpdateAssumeRolePolicy, CreateLoginProfile, AddUserToGroup - whether they succeeded or were denied.
version: 1
tools: [query_events, get_event, lookup_principal, compare_to_baseline, trace_roles, trust_policy_audit]
---

# Investigate privilege escalation and persistence

Two goals look alike in the logs:
- **Escalation**: give an identity more permissions (`PutUserPolicy`,
  `AttachUserPolicy`, `AttachRolePolicy`, `PutRolePolicy`, `AddUserToGroup`,
  `UpdateAssumeRolePolicy`).
- **Persistence**: keep access after the first foothold is found
  (`CreateAccessKey`, `CreateLoginProfile`, `UpdateLoginProfile`, `CreateUser`).

**Denied attempts are as important as successes.** An attacker with a stolen,
low-privilege key tries these calls to see what works. A burst of denied IAM
writes from an identity that never does IAM work is a strong signal.

## Steps
1. `get_event(<alert event id>)`: read exactly what was attempted.
   - `PutUserPolicy` / `PutRolePolicy`: `requestParameters.policyDocument`.
     Look for `"Action": "*"`, `"iam:*"`, `"sts:AssumeRole"` on `"*"`.
   - `Attach*Policy`: `policyArn` (AdministratorAccess? IAMFullAccess?).
   - `CreateAccessKey`: `requestParameters.userName`. Creating a key **for
     another user** is more suspicious than for yourself.
   - `UpdateAssumeRolePolicy`: who was added to the trust policy.
   - `errorCode`: empty = it worked; `AccessDenied` = attempted.
2. `query_events(entity=<actor>, error_only=true, since_hours=24)`: other
   denied calls (the probing pattern).
3. `query_events(entity=<actor>, event_name_prefix="Create", since_hours=24)` and
   `event_name_prefix="Put"`, `"Attach"`: the full set of IAM writes.
4. If the actor is a role session: `trace_roles(focus=<actor>)` for the root.
5. `lookup_principal(<actor>)` and `compare_to_baseline(<actor>, as_of=<alert time>)`: does this
   identity normally do IAM work at all?
6. If a trust policy changed, or roles look broadly assumable:
   `trust_policy_audit(role=<role>)`.
7. If a change **succeeded**: look for its use afterwards (the new key's id in
   `query_events(entity=<new key id>)`, or new actions by the escalated identity).

## What is suspicious
- IAM writes by a principal whose baseline has none.
- Denied IAM writes followed by a successful one by another route.
- A new access key for a user other than the caller.
- A policy granting `*` or IAM write; a trust policy opened to `*` or another account.
- Several of these within minutes.

## Record
- Each attempt: API, target user/role/policy, success or denied (evidence ids).
- Whether the actor normally does IAM work (baseline).
- Any use of what was created (new key used, new permissions used).

## Decide
Successful escalation or new credential by an unexpected actor -> **urgent**.
Denied attempts only -> **escalate** and note the identity is likely compromised
(it is being tested).
