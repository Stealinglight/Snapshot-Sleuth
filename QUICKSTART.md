# Quick Start Guide

Get Snapshot Sleuth up and running in minutes.

## Prerequisites

Ensure you have:
- Node.js 18+ installed
- Bun 1.3+ installed (`curl -fsSL https://bun.sh/install | bash`)
- AWS CLI configured with credentials
- AWS CDK CLI installed (`npm install -g aws-cdk`)

## 1. Clone and Install

```bash
git clone https://github.com/Stealinglight/Snapshot-Sleuth.git
cd Snapshot-Sleuth
bun install
```

## 2. Configure

Copy the example environment file into the CDK package and fill in your values:

```bash
cp .env.example packages/cdk/.env
# Edit packages/cdk/.env with your configuration
```

At minimum, set:
- `PROJECT_NAME` - The names of the S3 buckets contain it, and must be unique in all of AWS. The default
  works for only one deployment in the world.
- `ALARM_EMAIL` - Address that receives a message for every case, and the alarm when the workflow
  fails. Without it nobody is told.

If you already have a deployment, `ENVIRONMENT` and `PROJECT_NAME` now name the stack, and other values than
before create a second one. First
[find the settings that match your stack](./docs/deployment.md#updating-an-existing-deployment).

## 3. Build

Build all packages:

```bash
bun run build
```

## 4. Deploy Infrastructure

Bootstrap CDK (first time only):

```bash
cd packages/cdk
bun run cdk bootstrap
```

In `us-east-1`, first [check the Availability Zones](./docs/deployment.md#availability-zones-in-us-east-1).
The tools cannot run in one of them, and the zones of a deployed stack cannot be changed.

Deploy the stack:

```bash
bun run cdk deploy
```

Note the outputs, especially the State Machine ARN.

AWS sends a confirmation link to `ALARM_EMAIL`. Open it, because no notification is delivered before.

The deployment creates empty image repositories and an empty signatures bucket. Without the images no
tool can start. Build them for x86, on which the tasks run, and push them (needs Docker):

```bash
DOCKER_DEFAULT_PLATFORM=linux/amd64 ../../scripts/build-forensics-images.sh --push
```

The script does not read `packages/cdk/.env`. If you changed `PROJECT_NAME`, set it for the script too, and
`AWS_REGION` unless the stack is in `us-east-1`. The CDK commands do not take the region from that file
either, so set `AWS_REGION` in the environment.

Then upload to the signatures bucket (`SignaturesBucketName` in the outputs):
- YARA rules to `signatures/yara/rules/`. Without rules the YARA scan fails, and the case with it.
- The ClamAV databases `main.cvd`, `daily.cvd` and `bytecode.cvd` to `signatures/clamav/`. Without
  them the ClamAV scan fails.

## 5. Test the Workflow

Start a forensic analysis by executing the state machine:

```bash
aws stepfunctions start-execution \
  --state-machine-arn arn:aws:states:us-east-1:ACCOUNT:stateMachine:snapshot-sleuth-development-workflow \
  --input '{
    "snapshotId": "snap-0123456789abcdef0",
    "region": "us-east-1",
    "filesystemType": "xfs"
  }'
```

- `region` must be the region where the stack runs, and the snapshot must be there too.
- `filesystemType` must be the filesystem on the snapshot: `xfs` (the default), `ext4` or `ext3`.
  With the wrong type no tool can start. The filesystem must fill the whole volume: a volume with
  a partition table, as most root volumes have, cannot be analyzed.

The workflow generates the case ID, for example `case-01234567-89ab-cdef-0123-456789abcdef`. It is
in the notification, and in the output of the execution unless the case failed.

Each case creates four EBS volumes as large as the snapshot, one for each tool, and deletes them when the
tools end. See [volumes of a case](./docs/deployment.md#volumes-of-a-case).

## 6. Monitor Progress

View the execution in:
- AWS Step Functions Console
- CloudWatch Dashboard (URL from deployment outputs)

## 7. View Results

- **Email**: `ALARM_EMAIL` receives the status, the number of findings, the address of the summary, and
  what was examined and what was not
- **S3**: `cases/<case ID>/summary.json` in the evidence bucket, next to the results of each tool
- **Frontend**: Not connected to case data yet, so it shows no results
- **GitHub and Slack**: The adapters exist, but the workflow does not use them yet

`completed` means that every tool finished. Even with 0 findings, it does not mean that the disk is
clean: the tools look for known patterns in common places. See
[what the tools examine](./docs/architecture.md#what-the-tools-examine).

## Next Steps

- **Customize workflow**: Modify the Step Functions definition
- **Set up demo**: Try the demo scenarios

## Common Commands

```bash
# Build all packages
bun run build

# Lint code
bun run lint

# Format code
bun run format

# Run frontend locally
cd packages/frontend && bun run dev

# Deploy CDK changes
cd packages/cdk && bun run cdk deploy

# View CDK diff
cd packages/cdk && bun run cdk diff

# Destroy infrastructure
cd packages/cdk && bun run cdk destroy
```

## Troubleshooting

If you encounter issues, see the [Troubleshooting Guide](./docs/troubleshooting.md).

Common fixes:
- Clear caches: `rm -rf node_modules && bun install`
- Rebuild: `bun run clean && bun install && bun run build`
- Check AWS credentials: `aws sts get-caller-identity`

## What's Next?

- Read the [Architecture Documentation](./docs/architecture.md)
- Learn about [Adapter Development](./docs/adapters.md)
- Review [Security Best Practices](./SECURITY.md)
- Check out the [Contributing Guide](./CONTRIBUTING.md)

## Getting Help

- 📖 [Full Documentation](./docs/)
- 🐛 [Report Issues](https://github.com/Stealinglight/Snapshot-Sleuth/issues)
- 💬 [Discussions](https://github.com/Stealinglight/Snapshot-Sleuth/discussions)
