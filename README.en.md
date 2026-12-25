# aws-credential-exposure-triage

[日本語](README.md)

A read-only bash toolkit that automates first-response triage when an AWS access key is suspected to be leaked (Credential Exposure) or misused. Just `git clone` it into AWS CloudShell or onto your own machine and run it.

Starting from the reported key, it gathers the facts you need to answer questions like these and writes them to a Markdown report:

- Whose key was used, from where, and for what?
- What was created or changed with that key?
- Was the key swapped for temporary credentials, or used to sign in to the console?
- Are there signs of abuse that show up in your bill, such as Bedrock misuse (LLMjacking)?

The report only lays out facts. It does not score risk or conclude whether a third party was involved.

> **Note:** The generated report and the script's console messages are currently in Japanese.

## Quick start

### In AWS CloudShell

Open CloudShell from the AWS Management Console of the account you want to investigate, then run:

```bash
git clone https://github.com/kazzpapa3/aws-credential-exposure-triage.git
cd aws-credential-exposure-triage
bin/triage.sh --access-key-id AKIAXXXXXXXXXXXXXXXX
```

- The script uses your CloudShell credentials as-is, so no AssumeRole is needed. You can omit the account ID.
- The report is written to `output/<account-id>_<timestamp>/report.md`. Download it with **Actions** > **Download file**.
- Results stay in that account's CloudShell home directory. If you'd rather not leave investigation results in a possibly compromised account, delete them after downloading, or investigate from a different account using AssumeRole (see below).
- CloudShell ends your session after about 20–30 minutes without keyboard or mouse activity, and any running process is stopped with it. A running command doesn't count as activity, so press an arrow key every so often until the run finishes.
- In CloudShell, the script traces all keys in a single pass so it never stops to wait for input (unless you set `--key-batch` yourself).

### On your own machine

```bash
git clone https://github.com/kazzpapa3/aws-credential-exposure-triage.git
cd aws-credential-exposure-triage

# Investigate the account your current credentials belong to (AWS_PROFILE, SSO, environment variables, etc.)
bin/triage.sh --profile my-admin --access-key-id AKIAXXXXXXXXXXXXXXXX

# Assume a role in the target account, for example from a dedicated security account
bin/triage.sh --profile security-audit --role-name IncidentTriageReadOnly \
  --access-key-id AKIAXXXXXXXXXXXXXXXX 123456789012
```

## Requirements

| Item | Details |
|---|---|
| Shell | bash 3.2 or later (the stock bash on macOS works). Runs on Linux, macOS, and AWS CloudShell |
| Required commands | `aws` (AWS CLI v2), `jq` (1.6 or later), `xargs`, `awk`, `sed`, `grep`, `sort`, `tr`, `cut`, `head`, `wc`, `mktemp`. All are preinstalled in CloudShell |
| Optional | `curl` (fetches AWS's published IP ranges; the script works without it) and `caffeinate` (macOS; used automatically to keep the machine awake) |
| Network | Access to AWS APIs. HTTPS access to `ip-ranges.amazonaws.com` is optional |
| Partition | Commercial AWS Regions (`aws`) only. China Regions and GovCloud aren't supported |
| Permissions | Read-only. See [Required permissions](#required-permissions) |

Having the following on hand will speed things up:

- The access key ID from the notification (20 characters, starting with `AKIA` or `ASIA`)
- The target account ID (when using AssumeRole)
- A list of your organization's office and VPN egress IPs (you can match against them with `--known-ips`)

## Required permissions

The credentials used for the investigation (or the investigation role, when using AssumeRole) need permission for the following API actions. All of them are read-only; the script never calls an action that changes anything.

| Service | Actions | Used for |
|---|---|---|
| STS | `sts:GetCallerIdentity` | Verifying credentials and the account |
| IAM | `iam:GetAccountSummary`<br>`iam:GetCredentialReport`<br>`iam:ListUsers`<br>`iam:ListRoles`<br>`iam:ListAccessKeys`<br>`iam:GetAccessKeyLastUsed`<br>`iam:ListMFADevices`<br>`iam:GetLoginProfile`<br>`iam:ListAttachedUserPolicies`<br>`iam:ListUserPolicies`<br>`iam:ListGroupsForUser`<br>`iam:ListAttachedGroupPolicies`<br>`iam:ListGroupPolicies`<br>`iam:ListServiceSpecificCredentials` | Users, access keys, MFA, login profiles, permissions, roles, service-specific credentials (such as Bedrock API keys), and an existing credential report |
| CloudTrail | `cloudtrail:LookupEvents`<br>`cloudtrail:DescribeTrails`<br>`cloudtrail:GetTrailStatus` | Searching event history; trail and logging status |
| Cost Explorer | `ce:GetCostAndUsage` | Daily cost by Region, service, and usage type |
| GuardDuty | `guardduty:ListDetectors`<br>`guardduty:GetDetector`<br>`guardduty:ListFindings`<br>`guardduty:GetFindings` | Detector status and findings |
| EC2 | `ec2:DescribeRegions`<br>`ec2:DescribeInstances`<br>`ec2:DescribeSpotInstanceRequests`<br>`ec2:DescribeSpotFleetRequests`<br>`ec2:DescribeKeyPairs`<br>`ec2:DescribeSecurityGroups`<br>`ec2:DescribeNetworkInterfaces`<br>`ec2:DescribeAddresses` | Enabled Regions, instances, Spot, key pairs, security groups open to the internet, and the account's own public IPs |
| ECS | `ecs:ListClusters`<br>`ecs:DescribeClusters` | Clusters and running task counts |
| EKS | `eks:ListClusters` | Clusters |
| RDS | `rds:DescribeDBInstances` | DB instances |
| Lambda | `lambda:ListFunctions` | Functions |
| Lightsail | `lightsail:GetInstances` | Instances |
| SageMaker | `sagemaker:ListNotebookInstances`<br>`sagemaker:ListTrainingJobs` | Notebooks and in-progress training jobs |
| Auto Scaling | `autoscaling:DescribeAutoScalingGroups` | Auto Scaling groups |

- When using AssumeRole, the source credentials also need `sts:AssumeRole` on the investigation role.
- To get started quickly, the AWS managed policy `ReadOnlyAccess` covers nearly everything. An IAM policy scoped to exactly the actions above is in [docs/iam/triage-readonly-policy.json](docs/iam/triage-readonly-policy.json), and a sample trust policy is in [docs/permissions.md](docs/permissions.md) (Japanese).
- Anything the script isn't allowed to read is recorded as unavailable in chapter 8 of the report, and the rest of the investigation continues (exit code 3). Actions denied by an SCP or a permissions boundary can't be read even if the permissions above are granted.

## Authentication

| Method | Options | Target account | Typical use |
|---|---|---|---|
| Current credentials | None, or `--profile` | The account the credentials belong to | CloudShell, or an account admin investigating their own account |
| AssumeRole (role name) | `--role-name <name>` plus the account ID | The account you specify | Investigating from a security account or an MSP's jump account |
| AssumeRole (ARN) | `--role-arn <ARN>` | The account in the ARN | Roles with a path, or roles that require an external ID |

- The source credentials for AssumeRole are resolved in this order: `--profile`, `AWS_PROFILE`, environment variables, then the CLI's default chain (SSO, CloudShell, and so on).
- You can also set an external ID (`--external-id`), session name (`--session-name`), and duration (`--duration`).
- Temporary credentials from AssumeRole are kept only in environment variables and process memory and are never written to disk. They're refreshed automatically before they expire.
- With `--expect-caller-account`, the script warns you if the source credentials belong to an unexpected account (to avoid using the wrong jump account).
- Actions taken by the AssumeRole role are labeled "（運用者）" (operator) in the report. To label other investigator or operator principals too, add a regular expression with `--operator-pattern`.

## Common examples

| Goal | Command |
|---|---|
| Start from the key in the notification (recommended) | `bin/triage.sh --access-key-id AKIAXXXXXXXXXXXXXXXX` |
| You don't know the key (check IAM keys plus keys that appear in events) | `bin/triage.sh` |
| Match against your office and VPN IPs | `bin/triage.sh --known-ips ips.txt` |
| Distinguish investigator roles, such as an MSP's | `bin/triage.sh --operator-pattern '^(OpsRole\|SupportRole)$'` |
| Keep the raw JSON as well | `bin/triage.sh --raw` |
| Look up Bedrock callers regardless of cost | `bin/triage.sh --bedrock` |
| Trace additional keys only (follow-up run) | `bin/triage.sh --keys-only --access-key-id AKIA...,AKIA...` |
| Look back over fewer days | `bin/triage.sh --days 30` |

Run `bin/triage.sh --help` for the full list of options.

### Environment variables

| Variable | Default | Description |
|---|---|---|
| `TRIAGE_OUTPUT_DIR` | `<repo>/output` | Base output directory (same as `--output-dir`) |
| `OPERATOR_PATTERN` | None | Same as `--operator-pattern` |
| `KEY_AGE_DAYS` / `DORMANT_DAYS` | 90 / 90 | Thresholds in days for old keys and dormant users |
| `CT_INTERVAL` | 0.6 | Delay in seconds between `lookup-events` calls. The API allows about 2 calls per second |
| `KEY_MAX_EVENTS` | 1000 | Maximum events to fetch per key per Region |
| `KEY_WINDOW_DAYS` / `KEY_WINDOW_EVENTS` / `KEY_WINDOW_MAX` | 10 / 200 / 9 | Backfill after truncation (window size, events per window, maximum number of windows) |
| `EXTRA_KEY_CAP` | 10 | Maximum number of keys to trace that appear in events but no longer exist in IAM |
| `DERIVED_CAP` | 20 | Maximum number of derived keys (temporary credentials and so on) to trace |
| `FED_CAP` | 10 | Maximum number of federation sessions to trace |
| `BEDROCK_USAGE_PATTERN` | `(^\|-)MP:\|_tokens\|bedrock\|Bedrock` | Cost usage-type pattern that triggers the extra Bedrock lookup |
| `REFRESH_MARGIN` | 600 | Refresh AssumeRole credentials when fewer than this many seconds remain |
| `AWSIP_URL` | AWS's published `ip-ranges.json` | Source for IP ranges (tests point this at a `file://` URL) |
| `TRIAGE_NO_CAFFEINATE` | None | Set to 1 to skip `caffeinate` on macOS |
| `USAGE_WRITE_MAX` | 10000 | Cap on write events fetched in one pass for the usage lookup. The script estimates the total from the first 50 events and, in Regions expected to exceed the cap, searches by event name from the start |

With a supporting version of the AWS CLI, the script's API calls carry `app/aws-credential-exposure-triage` in the CloudTrail user agent (via `AWS_SDK_UA_APP_ID`). The report excludes calls with this marker, including those from earlier runs, and notes how many were excluded in section 8.2.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Completed with nothing unavailable |
| 1 | Invalid arguments or missing prerequisites (missing command, malformed key ID, account mismatch, etc.) |
| 2 | Authentication failed |
| 3 | Completed, but some items were unavailable or errors occurred while building the report |

Truncation at the event cap (TRUNCATED), partial backfill (SAMPLED), and Regions denied by an SCP don't count as unavailable.

## How it works

| Phase | What it does |
|---|---|
| 0–2 | Verifies credentials, assumes the role if needed, and lists enabled Regions (skipping Regions that aren't opted in) |
| 2b | Makes one test call per Region and drops Regions denied by an SCP |
| 3 | IAM (users, keys, permissions, roles), Cost Explorer, and CloudTrail for IAM and account-level events |
| 4 | Per Region: CloudTrail for resource usage, a resource inventory, GuardDuty, and CloudTrail trails |
| 4c | If your bill shows Bedrock or Marketplace token charges, looks up who called Bedrock |
| 4b | Traces the keys, the keys derived from them, the key owners, and federation sessions |
| 5 | Retries tasks that failed because credentials expired |
| 6 | Builds the report |

### Key tracing

- With `--access-key-id`, the script searches CloudTrail by the AccessKeyId attribute in every enabled Region.
- Without it, keys are traced in this order:
  1. Keys that no longer exist in IAM but appear in events (as the target of a deactivation or deletion, as a Bedrock caller, and so on). Admins who notice a leak often deactivate or delete the key before anyone investigates.
  2. All active IAM keys, most recently used first.
- With many keys, the script traces them in batches set by `--key-batch` (10 by default). If keys remain and you're running in a terminal, it asks whether to keep going. Otherwise, it lists the untraced keys and a command to resume in section 4.5 of the report.
- Temporary keys issued by a traced key (GetSessionToken, AssumeRole, and so on) and access keys it created are traced one level deep.
- The owner of each traced key (the IAM user) is also searched by the Username attribute, to catch activity that didn't use the key, such as console sign-ins.
- Temporary credentials from `GetFederationToken` show up under a different key ID once they're exchanged for a console session. The script searches by the session name in the Username attribute to capture that console activity.

## Output

Files are written to `output/<account-id>_<timestamp>/`.

| File | Contents |
|---|---|
| `report.md` | The investigation report |
| `status.tsv` | Items that failed or are incomplete (collector, Region, API, status, message) |
| `execution.log` | Every API call made and its result |
| `report_errors.log` | Errors raised while building the report (only if any) |
| `raw/` | Raw data (only with `--raw`) |

The output includes IP addresses, user names, and key IDs. Directories are created with mode 700 and files with mode 600, and `output/` is excluded from git. Be careful about what you copy out when sharing results.

### Report structure

| Chapter | Contents |
|---|---|
| 1 | Overview (target, investigator, authentication method, environment, lookback period) |
| 2 | Key indicators; 2.1 timeline of notable events |
| 3 | IAM (users, keys, roles, user permissions, roles that trust external principals) |
| 4 | CloudTrail findings (IAM changes; resource creation, defense evasion, and temporary credentials; console sign-ins; key tracing; federation sessions; root activity; Bedrock) |
| 5 | Resources (by Region, GuardDuty, trails) |
| 6 | Cost (daily, by Region, by service, by usage type) |
| 7 | Source IP summary |
| 8 | What couldn't be checked |
| 9 | Standard questions for the account's admins |
| 10 | Appendix (API call summary) |

### Reading the tables

- **AWS-owned (AWS 由来)**: Whether the IP falls within AWS's published IPv4 ranges. This helps spot NAT gateways, jump hosts, and VPN egress points running on AWS, but you still need to confirm whether it's your organization's legitimate egress. **【自アカウント】** marks IPs that match the target account's own ENIs or Elastic IPs (as assigned at the time of the investigation).
- **【ヘッドレス】** (headless): The user agent belongs to a headless browser such as HeadlessChrome.
- **（運用者）** (operator): Actions by the AssumeRole role or by principals that match `--operator-pattern`.
- **TRUNCATED / SAMPLED**: The search hit the event cap, or older periods were split into windows and only partly backfilled. Events before the "oldest retrieved" time aren't fully covered.
- **Service-specific credentials**: Credentials separate from access keys, such as long-term Bedrock API keys. Their use isn't reflected in last-used timestamps, so users that have them are excluded from the dormant-user check.
- **AccessDenied errors**: These rise during permission probing, but also when an SCP, a permissions boundary, or an MFA-required policy explicitly denies a call. Check the error message breakdown for each key to tell them apart.

## Caveats and limitations

- If an SCP restricts which Regions can be used, denied Regions aren't investigated and are listed in section 8.3. They don't count as unavailable.
- The script is read-only. It doesn't deactivate keys, change resources, download S3 objects, or generate a credential report (`generate-credential-report`).
- CloudTrail searches cover management events from the last 90 days. Data events (such as S3 object access) and anything older than 90 days can't be traced. Event history covers those 90 days even if no trail is configured.
- Each key is capped at 1,000 events per Region, so for keys in constant use, older activity may be missing (backfill is only partial).
- After a key is used to assume a role in another account, that activity is logged in the other account's CloudTrail and can't be traced from here.
- IPv6 addresses aren't checked against AWS IP ranges. The account's own IPs reflect only what's assigned at the time of the investigation.
- Containment work may already be underway in the target account while you investigate. Read the timeline alongside what the account's admins tell you.
- This report alone can't establish whether a third party was involved.

## Troubleshooting

| Symptom | What to do |
|---|---|
| Exit code 2 | Check your credentials (`aws sts get-caller-identity`, `aws sso login`, etc.). In CloudShell, reload the browser tab |
| 「現在の認証情報のアカウント…と異なります」 (the account differs from your current credentials) | To investigate a different account, use `--role-name` or `--role-arn` |
| AssumeRole fails | Check the role name, its trust policy, and the external ID |
| Exit code 3 | Check `status.tsv` and section 8.1 of the report for what was unavailable. If `report_errors.log` exists, check it too |
| Fails with `Signature expired` | The machine may have slept, or its clock may be off. The script treats this as expired credentials and retries once automatically |
| Too many keys, some left untraced | Run the `--keys-only` command shown in section 4.5 of the report to continue |

## Testing

You can run the whole flow without touching a real account by using an `aws` stub that returns fixed JSON (`tests/stub/aws`, requires `python3`).

```bash
tests/run_stub.sh                    # Current-credentials method
tests/run_stub.sh assume             # AssumeRole method
tests/run_stub.sh assume --key-batch 5
```

Static analysis:

```bash
shellcheck -x -s bash -S warning -e SC1091,SC2034,SC2329 bin/triage.sh libexec/task.sh lib/*.sh lib/collectors/*.sh
```

## Repository layout

```
bin/triage.sh            Entry point (arguments, authentication, phase control)
lib/common.sh            Shared functions, CloudTrail event reduction, event name lists
lib/auth.sh              Authentication (current credentials / AssumeRole) and refresh
lib/keytrace.sh          Key tracing (target selection, batches, derived keys, federation)
lib/bedrock.sh           Decides whether to run the extra Bedrock lookup
lib/awsip.sh             Matching against AWS's published IP ranges
lib/report.sh            Markdown report generation
lib/collectors/          Collectors (IAM, CloudTrail, resources, cost, GuardDuty, trails, and more)
libexec/task.sh          A single task run in parallel
docs/                    Design overview and required permissions (Japanese)
tests/                   Stub and end-to-end runs
```

## License

[MIT License](LICENSE)

## Disclaimer

This tool is an aid to investigation. It makes no guarantee that its results are accurate or complete. Decisions during incident response are your own responsibility.
