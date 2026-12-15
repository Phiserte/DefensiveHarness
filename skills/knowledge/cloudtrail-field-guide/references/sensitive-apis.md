# Sensitive AWS API calls by attack stage (MITRE ATT&CK cloud)

| Stage | API calls | ATT&CK |
|---|---|---|
| Discovery | `GetCallerIdentity`, `ListUsers`, `ListRoles`, `ListAttachedUserPolicies`, `GetAccountAuthorizationDetails`, `DescribeInstances`, `ListBuckets` in bursts | T1087.004 Cloud Account discovery; T1580 Cloud Infrastructure Discovery |
| Credential access | `GetSecretValue`, `GetParameter(s)` with decryption | T1555.006 Cloud Secrets Management Stores |
| Privilege escalation | `PutUserPolicy`, `AttachUserPolicy`, `AttachRolePolicy`, `PutRolePolicy`, `AddUserToGroup`, `UpdateAssumeRolePolicy`, `PassRole` + create compute | T1098.003 Additional Cloud Roles; T1548.005 Temporary Elevated Cloud Access |
| Lateral movement / hiding identity | `AssumeRole` chains, cross-account `AssumeRole` | T1078.004 Valid Accounts: Cloud Accounts |
| Persistence | `CreateAccessKey`, `CreateLoginProfile`, `UpdateLoginProfile`, `CreateUser` | T1098.001 Additional Cloud Credentials; T1136.003 Create Cloud Account |
| Defense evasion | `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, `DeleteFlowLogs` | T1562.008 Disable or Modify Cloud Logs |
| Impact / abuse | `RunInstances` in unusual regions or sizes, `DeleteBucket`, mass `DeleteObject` | T1496 Resource Hijacking; T1485 Data Destruction |

Notes:
- `GetObject` / `PutObject` are S3 **data events**; they only appear if the trail
  logs data events (this lab's trail logs management events only).
- A denied call in any stage still shows intent.
