---
name: investigate-role-chain
description: Use when an alert involves an assumed-role session (arn:aws:sts::...:assumed-role/...) or AssumeRole events. Finds the real actor behind a chain of role hops and what the final session did.
version: 1
tools: [trace_roles, lookup_principal, compare_to_baseline, query_events, get_event]
---

# Investigate a role chain

A role session hides who is behind it. An attacker with a stolen key can hop
user -> RoleA -> RoleB so that the sensitive action is logged under RoleB.
Your job: name the **root actor**, show the **path**, and say what the chain
was **used for**.

How the link works: each `AssumeRole` is made *with* an access key
(`userIdentity.accessKeyId`) and *mints* a new temporary key
(`responseElements.credentials.accessKeyId`, starts with `ASIA`). The next hop
is made with that minted key. `trace_roles` follows these links.

## Steps
1. `trace_roles(focus=<session ARN or role ARN from the alert>)`.
   - Not resolved: widen with `since_hours=720`. Still nothing: the chain started
     outside the ingested window or in another account; say so and continue
     with the session itself.
2. Read the result:
   - `root_actor`: the identity that started the chain (often an IAM user).
   - `depth`: number of hops. 1 can be normal; **2+ deserves a reason**.
   - `anomalies`: cross-account hops, cycles, deep chains.
   - `final_session_activity`: what the last credentials actually did.
3. `lookup_principal(root_actor)`: privileged? MFA? How many active keys?
4. `compare_to_baseline(root_actor, as_of=<alert time>)`: does this user normally assume these roles,
   from this IP and region, at this hour?
5. For each sensitive call in `final_session_activity`, `get_event(id)` to read
   the exact request (e.g. which parameter or policy, `withDecryption`).

## What is suspicious
- The root actor never assumed these roles before (not in baseline).
- The chain ends in a sensitive action: secret read, IAM change, key creation,
  logging change.
- Hops happen within seconds of each other (scripted).
- `roleSessionName` values look random or differ from the actor's usual ones.
  Note: the caller chooses the session name; never trust it as identity.
- Activity from a new region or IP anywhere along the chain.

## Record
- Actor: root, depth, path (role ARNs in order), evidence = the AssumeRole event ids.
- One finding per sensitive action by the final session, with its event id.
- Deviations from the root actor's baseline, with event ids.

## Decide
Hand the facts to the triage rubric. A 2+ hop chain ending in a successful
secret read or IAM change, by an actor with no history of it, is **urgent**.
