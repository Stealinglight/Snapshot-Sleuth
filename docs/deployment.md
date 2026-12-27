# Deployment Guide

## Prerequisites

Before deploying Snapshot Sleuth, ensure you have:

- AWS Account with appropriate permissions
- AWS CLI configured (`aws configure`)
- Node.js >= 18.0.0
- Bun >= 1.3.0
- AWS CDK CLI (`npm install -g aws-cdk`)

## Initial Setup

1. **Clone the repository**:
```bash
git clone https://github.com/Stealinglight/Snapshot-Sleuth.git
cd Snapshot-Sleuth
```

2. **Install dependencies**:
```bash
bun install
```

3. **Build all packages**:
```bash
bun run build
```

## Configuration

Create a `.env` file in the CDK package:

```bash
cd packages/cdk
cat > .env << EOF
ENVIRONMENT=production
PROJECT_NAME=yourcompany-forensics
ALARM_EMAIL=security@yourcompany.com
EOF
```

`ALARM_EMAIL` receives a message for every case, and an alarm when the workflow fails or a message
could not be sent. Without it nobody is told, and the CDK commands print a warning.

The names of the stack and its resources contain `PROJECT_NAME` and `ENVIRONMENT`, but those of the
image repositories contain only `PROJECT_NAME`. A further
stack in the same account and region therefore needs another `PROJECT_NAME`. The names of buckets must
be unique in all of AWS, so elsewhere the combination of both must be new, and the default values work
for only one deployment in the world. The deployment fails if a name is already taken.

The CDK commands do not read the region from this file. They use `AWS_REGION` of their own environment,
then `AWS_DEFAULT_REGION`, then the region of your AWS profile, then that of the EC2 instance on which
you run them, then `us-east-1`:
`AWS_REGION=eu-west-1 bun run cdk deploy`. If the file names another region, they print a warning.

### Updating an existing deployment

`ENVIRONMENT` and `PROJECT_NAME` name the stack. If they do not match the stack that you have, the deployment
creates a second one beside it, with its own network, buckets and costs, and the first one stays as it is.

Earlier versions ignored this file, so a stack that they deployed without `-c` options is called
`snapshot-sleuth-development`. To update it, set `ENVIRONMENT=development` and
`PROJECT_NAME=snapshot-sleuth`, and use the region where it is. With these names the commands do not warn
about a wrong region. With any other name the CDK commands print a warning, but they do not
check which stacks exist. `aws cloudformation list-stacks` shows them. Without this file, such as in a
fresh checkout, the commands use `snapshot-sleuth-development` and print the warning too.

### Settings for the images

The tasks run images from the repositories of their `PROJECT_NAME`. If you change it, set it also for
the script that builds and pushes the images, which does not read this file
(`PROJECT_NAME=forensics ./scripts/build-forensics-images.sh --push`), and in
`.github/workflows/docker-build.yml` if you use that workflow. The same applies to `AWS_REGION`.

An option of the CDK commands overrides these settings, for example
`-c alarmEmail=security@yourcompany.com`.

### Availability Zones in us-east-1

The stack uses the first two Availability Zones of the account. In `us-east-1`, ECS cannot attach
EBS volumes to Fargate tasks in the zone with the ID `use1-az3`, so tasks placed there cannot start.
Which zone name stands for that ID differs between accounts. Check it before the first deployment:

```bash
aws ec2 describe-availability-zones --region us-east-1 \
  --query 'AvailabilityZones[].[ZoneName,ZoneId]' --output text
```

If `use1-az3` is one of the first two, name two other zones in `packages/cdk/cdk.context.json`,
with your account ID in the key:

```json
{
  "availability-zones:account=123456789012:region=us-east-1": ["us-east-1a", "us-east-1d"]
}
```

`cdk diff` and `cdk deploy` create this file with all zones if it does not exist, and then keep to
it.

The zones of a deployed stack cannot be changed: CloudFormation creates the new subnet before it
deletes the old one, and both would have the same addresses. If a stack already uses `use1-az3`,
deploy a new one with other zones and another `PROJECT_NAME`.

### Volumes of a case

Each case creates four EBS volumes of the type gp3 from the snapshot, one for each tool, because the tools
run at the same time and each in its own task. Each is as large as the snapshot, so a case for a snapshot of
1 TiB uses 4 TiB until its tools end. ECS deletes each volume when its task ends. AWS bills the volumes for
that time, and they count towards the quota for gp3 storage in the region. If the quota is too small for the
cases that run at the same time, tools cannot start and their cases fail.

## CDK Deployment

1. **Bootstrap CDK** (first time only):
```bash
cd packages/cdk
bun run cdk bootstrap
```

2. **Review changes**:
```bash
bun run cdk diff
```

3. **Deploy the stack**:
```bash
bun run cdk deploy
```

4. **Note the outputs**:
```
Outputs:
snapshot-sleuth-production.StateMachineArn = arn:aws:states:...
snapshot-sleuth-production.EvidenceBucketName = snapshot-sleuth-evidence-production
snapshot-sleuth-production.DashboardUrl = https://console.aws.amazon.com/...
```

5. **Confirm the email subscription**: AWS sends a confirmation link to `ALARM_EMAIL`. No
   notification is delivered until somebody opens it.

6. **Build and push the tool images** (needs Docker). The deployment creates empty repositories, and
   without the images no tool can start. The tasks need images for x86, also if your computer has an
   ARM processor:
```bash
DOCKER_DEFAULT_PLATFORM=linux/amd64 ../../scripts/build-forensics-images.sh --push
```

7. **Upload the signatures** to the bucket in the output `SignaturesBucketName`. The YARA and ClamAV
   scans fail without them:
```bash
aws s3 cp --recursive YOUR_YARA_RULES s3://YOUR_SIGNATURES_BUCKET/signatures/yara/rules/
# main.cvd, daily.cvd and bytecode.cvd, for example downloaded with freshclam
aws s3 cp --recursive YOUR_CLAMAV_DATABASES s3://YOUR_SIGNATURES_BUCKET/signatures/clamav/
```

## Images from GitHub Actions

`.github/workflows/docker-build.yml` can build and push the images instead of step 6. It does so for every
push to `main` that changes `packages/lambda-py` or the workflow, and moves the tag `latest`, which the tasks
run. New images are therefore used by the next case, without a deployment of the stack.

The job that pushes waits until lint, the TypeScript and Python tests, the scan of the repository and the
builds of all images have succeeded. The scans only report: vulnerabilities that they find are listed in the
Security tab, but do not stop the push.

> **Without a required reviewer, nobody is asked before the push.** The job uses the GitHub environment
> `production`, but GitHub creates that environment by itself and without any protection. The approval only
> exists once you configure it.

Before you give the repository any AWS credentials:

1. Open **Settings > Environments** and create `production`, or open it if it exists.
2. Select **Required reviewers**, add who may approve, and save. Leave **Prevent self-review** off if there is
   only one reviewer, who could not approve their own changes otherwise.
3. Under **Deployment branches and tags**, allow only `main`.
4. Add `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` as secrets of this environment, not of the repository,
   where every job of every branch could use them.

Then the push waits for approval under **Actions**. Meanwhile later runs wait behind it, and of those GitHub keeps
only the latest. A job that nobody approves fails after 30 days.

## Frontend Deployment

### Option 1: AWS Amplify

1. Connect your GitHub repository to AWS Amplify
2. Configure build settings:
```yaml
version: 1
frontend:
  phases:
    preBuild:
      commands:
        - curl -fsSL https://bun.sh/install | bash
        - bun install
    build:
      commands:
        - cd packages/frontend
        - bun run build
  artifacts:
    baseDirectory: packages/frontend/dist
    files:
      - '**/*'
  cache:
    paths:
      - node_modules/**/*
```

### Option 2: S3 + CloudFront

```bash
cd packages/frontend
bun run build
aws s3 sync dist/ s3://your-frontend-bucket
```

## Post-Deployment

1. **Verify the deployment**:
```bash
aws stepfunctions list-state-machines
```

2. **Test with a sample snapshot**:
```bash
aws stepfunctions start-execution \
  --state-machine-arn YOUR_STATE_MACHINE_ARN \
  --input '{"snapshotId":"snap-0123456789abcdef0","region":"us-east-1","filesystemType":"xfs"}'
```

   `filesystemType` must be the filesystem on the snapshot: `xfs` (the default), `ext4` or `ext3`.
   With the wrong type no tool can start.

3. **Monitor the execution**:
- Check CloudWatch Dashboard
- Review CloudWatch Logs
- Wait for the email to `ALARM_EMAIL`, which names the case and its summary

## Troubleshooting

### Common Issues

1. **Permission Denied**: Ensure your AWS credentials have sufficient permissions
2. **Stack Already Exists**: Delete the existing stack or use a different name
3. **Resource Limits**: Check AWS service quotas

### Logs

- CloudWatch Logs: `/aws/snapshot-sleuth/{environment}`
- CloudTrail: Check S3 logs bucket
- Lambda Logs: Each function has its own log group

## Cleanup

To remove all resources:

```bash
cd packages/cdk
bun run cdk destroy
```

**Note**: S3 buckets with versioning enabled will need manual deletion.
