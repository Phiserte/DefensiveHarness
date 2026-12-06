---
name: trust_policy_audit
description: Audit IAM role trust policies (who is allowed to assume each role). Flags roles anyone can assume, roles trusted by other AWS accounts without an ExternalId, and roles trusted by a whole account. Reads the IAM snapshot; read-only.
version: 1
---

# trust_policy_audit

Answers: **"Who can become this role?"** A role's trust policy lists the
principals allowed to call `sts:AssumeRole` on it. Over-broad trust is a common
way attackers move between identities and accounts.

## Checks and severities

| Trust policy allows | Severity | Why |
|---|---|---|
| `"AWS": "*"` (anyone), no condition | critical | Any AWS principal anywhere may try to assume it |
| Another AWS account, no `sts:ExternalId` condition | high | Cross-account trust without confused-deputy protection |
| Another AWS account, with `sts:ExternalId` | medium | Cross-account trust; review it is intended |
| This account's root (`arn:aws:iam::<acct>:root`) | medium | Any principal in the account with an IAM allow can assume it |
| A federated identity provider | low | Review the provider's conditions |
| A specific user or role in this account | info | Narrow trust (normal) |
| An AWS service (e.g. `lambda.amazonaws.com`) | info | Normal for service roles |

## Inputs

- `role` (optional): one role name or ARN; empty audits every role.
- `include_service_roles` (default false): include AWS service-linked roles.
- `min_severity` (default low): hide findings below this level.

## Output

`data.roles` lists each role with its trusted principals. Each `finding` has
`kind: trust_policy`, a severity in `data.severity`, the role, and the
trusted principal. Findings come from the IAM snapshot, so they carry no event ids;
`data.snapshot_at` says how fresh the snapshot is.
