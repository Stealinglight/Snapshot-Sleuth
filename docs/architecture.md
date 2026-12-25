# Architecture Documentation

## System Overview

Snapshot Sleuth is a cloud-native forensics and incident-response platform built on AWS, designed to automate the analysis of EBS snapshots for security investigations.

## Core Components

### 1. Workflow Orchestration

The system uses AWS Step Functions to orchestrate the forensic workflow:

```
Start with a snapshot ID → Validation → Analysis → Summary → Notification
```

Validation, summary and notification are Lambda functions. The analysis is one Fargate task for each
tool. ECS creates the volume of a task from the source snapshot, so
[four volumes for each case](./deployment.md#volumes-of-a-case). Uploads run inside the task, and ECS
deletes the volume when the task ends. The source snapshot is not copied: keep the original until the
case is closed.

### 2. Forensic Tool Pipeline

Four integrated forensic tools run in parallel during analysis:

- **YARA**: Rule-based pattern matching and detection
- **ClamAV**: Malware scanning and virus detection
- **Evidence Miner**: Artifact extraction and classification
- **Log2Timeline**: Timeline generation for incident reconstruction

### 3. Storage Architecture

```
S3 Buckets:
├── Evidence Bucket    # Results of the tools and the summary of each case
├── Signatures Bucket  # YARA rules and ClamAV definitions
├── Artifacts Bucket   # Not used yet
└── Logs Bucket        # CloudTrail and application logs
```

The summary of a case, `cases/<case ID>/summary.json` in the evidence bucket, records what was
analyzed and how to check that it is unchanged:

- `snapshot`: volume, size, start time, encryption and owner account, as EC2 reported them.
  Details that EC2 did not report are left out.
- `execution`: ARN and start time of the Step Functions execution. The `StartExecution` event
  with that ARN in CloudTrail names who started it. The logs bucket keeps CloudTrail files for
  90 days.
- `coverage`: what the tools examined, what they did not, and why zero findings prove nothing. The
  notification says the same.
- `tools[].error`: why a tool counts as failed, for example a volume that could not be attached or
  a time limit. The text can contain names from the evidence disk.
- `tools[].resultsSha256`: SHA-256 of the exact `results.json` that the summary is based on.
- `tools[].image`, `tools[].imageId` and `tools[].signatureVersion`: the container image and the
  signatures that the results come from, if the tool reported them.

The notification contains the SHA-256 of the summary itself. Keep it: it shows whether the
summary was changed later (`shasum -a 256 summary.json`), and the summary then vouches for the
results. The hashes do not cover the tools' raw output.

The hashes do not show who wrote the results. Each tool uses one IAM role for all cases, so a tool
that is exploited by files on the disk of one case can also replace its results in another. If
that happens before the other case is summarized, its summary records the replaced file. The
bucket is versioned and keeps the original as an older version.

#### What the tools examine

| Tool | Examined |
|------|----------|
| YARA | The files, for the patterns of the YARA rules |
| ClamAV | The files up to 100 MB, for the malware that its signatures know. Larger ones make the case partial |
| Evidence Miner | Accounts, sudo, SSH keys and settings, logins, shell histories, cron and `at` jobs, systemd services and generators, udev rules, login message scripts, `rc.local`, init scripts, `/etc/ld.so.preload`, setuid programs in the usual directories, hidden directories in `/tmp`, AWS credentials, and whether `auth.log`, `syslog`, `messages`, `secure`, `wtmp` or `btmp` were emptied or deleted |
| Log2Timeline | The times in system logs, journals, login histories and shell histories, for a few suspicious events |

Not examined:

- Memory, running processes and network traffic
- Other volumes of the host, deleted files and encrypted data
- Whether programs of the system were replaced or changed, unless a pattern or signature knows the file
- Shell start files such as `.bashrc`, timers, containers, PAM, kernel modules and the settings of most
  applications

So a completed case with 0 findings does not mean that the disk is clean. An attacker can use names,
places and commands that the tools do not know, or remove the traces. Evidence Miner lists the cron
jobs, services and startup scripts in `evidence-miner/raw/artifacts.json`, for a review by hand. It
shows up to 100 commands of each file, and `commands_not_listed` counts the others. The commands can
contain passwords.

### 4. Adapter Layer

The pluggable adapter layer provides vendor-neutral integration. The workflow does not use it yet: it
stores its results in the evidence bucket and sends its notifications by email through SNS.

```typescript
AdapterFactory
├── Case Management (GitHub, Jira, Linear, Custom)
├── Ticketing (GitHub, Jira, Zendesk, Custom)
└── Notifications (Slack; Email and Webhook are not implemented yet)
```

### 5. Frontend Application

React application with placeholder pages for a dashboard, a case list and case details.
There is no API yet, so the pages say that no data is available.

## Security Architecture

- KMS encryption for data at rest
- IAM roles with least-privilege access
- VPC isolation for analysis environments
- CloudTrail audit logging
- Security group restrictions

## Monitoring & Observability

- CloudWatch Dashboards for metrics
- Custom alarms for failures
- Structured logging with correlation IDs
- Distributed tracing with X-Ray

## Scalability

- Parallel tool execution
- Auto-scaling Lambda functions
- S3 for unlimited storage
- DynamoDB for case metadata (future)

## Technology Stack

- **Infrastructure**: AWS CDK (TypeScript)
- **Backend**: Lambda (TypeScript, Python)
- **Frontend**: React + Vite + TypeScript
- **Monorepo**: Bun workspaces + Turborepo
- **CI/CD**: GitHub Actions
