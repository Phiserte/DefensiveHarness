---
name: investigate-secret-access
description: Use for alerts on reading secrets - SSM GetParameter/GetParameters (SecureString) or Secrets Manager GetSecretValue. Establishes who read which secret, how they got access, and whether it is normal for them.
version: 1
tools: [query_events, get_event, trace_roles, lookup_principal, compare_to_baseline]
---

# Investigate secret access

A secret read is often the **goal** of an intrusion: credentials, API keys,
database passwords. Answer four questions: **what** was read, **who** really
read it, **how** they got the permission, **is it normal**.

## Steps
1. **What**: `get_event(<alert event id>)`.
   - `requestParameters.name` / `names` / `secretId`: which secret(s).
   - `requestParameters.withDecryption: true` means the plaintext value was returned.
   - `errorCode` empty means it succeeded; `AccessDenied` means it was attempted.
2. **Who**: if the caller is an assumed-role session, follow the
   `investigate-role-chain` steps: `trace_roles(focus=<caller ARN>)` -> root actor.
3. **How**: `lookup_principal` on the role that made the call. Which policy
   grants the read? Was it granted recently? Search for IAM changes before the read:
   `query_events(event_name_prefix="Put", since_hours=48)` and
   `query_events(event_name_prefix="Attach", since_hours=48)`.
4. **Normal?**: `compare_to_baseline(<root actor>, as_of=<alert time>)` and
   `query_events(event_name="GetParameter", entity=<root actor or role>, since_hours=720)`
   to see whether it has ever read this secret before.
5. **Before and after**: `query_events(entity=<root actor>, since_hours=6)`.
   Look for recon before (List/Describe bursts, `GetCallerIdentity`) and for
   use of the secret after (new logins, new keys, unusual services).

## What is suspicious
- First-ever read of this secret by this actor.
- Read through a role chain the actor doesn't normally use.
- Reads of several secrets in a burst (`GetParameters`, or many `GetParameter`s).
- Denied reads of other secrets around the same time (probing).
- New region or IP compared to baseline.

## Record
- The secret name(s), whether decrypted, success/denied: evidence = event ids.
- Root actor and path.
- Anything that granted access shortly before, with event ids.

## Decide
Successful decrypted read + (role chain OR new region/IP OR first-ever read)
-> **urgent**. A denied read alone -> **escalate** (probing).
