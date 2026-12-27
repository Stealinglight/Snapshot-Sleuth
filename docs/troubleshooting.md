# Troubleshooting Guide

## Common Issues

### Installation Issues

#### bun install fails

**Error**: `ENOENT: no such file or directory`

**Solution**:
```bash
# Clear caches and reinstall
rm -rf node_modules
rm bun.lock

# Reinstall
bun install
```

#### Build fails with TypeScript errors

**Error**: `Cannot find module '@snapshot-sleuth/shared'`

**Solution**:
```bash
# Build packages in order
cd packages/shared && bun run build
cd ../adapters && bun run build
cd ../cdk && bun run build
```

### Deployment Issues

#### CDK bootstrap fails

**Error**: `Unable to resolve AWS account to use`

**Solution**:
```bash
# Configure AWS credentials
aws configure

# Set explicit account and region
export CDK_DEFAULT_ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
export AWS_REGION=us-east-1

# Bootstrap again
bun run cdk bootstrap
```

#### Stack deployment fails with permission errors

**Error**: `User is not authorized to perform: iam:CreateRole`

**Solution**: Ensure your AWS user/role has sufficient permissions:
- IAM role creation
- S3 bucket creation
- Lambda function deployment
- Step Functions creation
- CloudWatch logging

#### Resource limits exceeded

**Error**: `LimitExceededException: Cannot exceed quota`

**Solution**:
- Check AWS service quotas in the Service Quotas console
- Request quota increases if needed
- Use a different region with available capacity

### Runtime Issues

#### Lambda function timeout

**Error**: `Task timed out after 900.00 seconds`

**Solution**:
1. Increase Lambda timeout in CDK stack:
```typescript
timeout: cdk.Duration.minutes(15)
```

2. Optimize tool execution:
   - Reduce scan scope
   - Use incremental scanning
   - Parallelize where possible

#### Out of memory errors

**Error**: `Runtime exited with error: signal: killed`

**Solution**:
1. Increase Lambda memory:
```typescript
memorySize: 3008 // MB
```

2. For large snapshots, consider:
   - Using EC2 for analysis instead of Lambda
   - Chunking the analysis
   - Streaming results to S3

#### Snapshot not found

**Error**: `Snapshot snap-xxxxx not found`

**Solution**:
1. Check that the snapshot is in the region where the stack runs. The workflow does not
   look in other regions, and refuses an input whose `region` names one. Copy the snapshot
   to the stack's region, or deploy the stack in the snapshot's region.

2. Verify snapshot exists:
```bash
aws ec2 describe-snapshots --snapshot-ids snap-xxxxx
```

3. Check cross-account sharing:
   - Verify snapshot is shared with your account
   - Check KMS key permissions if encrypted

#### All four tools failed

The summary of the case (`cases/<case ID>/summary.json` in the evidence bucket) says in
`tools[].error` why each task failed. `exit code 1` there means that the task started and the tool
itself failed, for example YARA without rules. The summary does not contain the tool's own error
message. It is in the CloudWatch log group `/aws/ecs/<project name>-forensics-<environment>`, in the
log streams that start with the name of the tool:
```bash
aws logs filter-log-events --log-group-name /aws/ecs/snapshot-sleuth-forensics-development \
  --log-stream-name-prefix yara --filter-pattern '{ $.level = "error" }'
```

If no task could start, check:

1. The filesystem type. ECS cannot mount the volume if `filesystemType` in the input does not match
   the snapshot. Without it, `xfs` is assumed; the other types are `ext4` and `ext3`:
```bash
aws stepfunctions start-execution \
  --state-machine-arn YOUR_STATE_MACHINE_ARN \
  --input '{"snapshotId":"snap-0123456789abcdef0","region":"us-east-1","filesystemType":"ext4"}'
```

2. The layout of the volume. The filesystem must fill it: a volume with a partition table, as most
   root volumes have, cannot be mounted.

3. The images. The tasks run the image `latest` of each tool from ECR, which the deployment does not
   build: `DOCKER_DEFAULT_PLATFORM=linux/amd64 ./scripts/build-forensics-images.sh --push`. The script needs the same `PROJECT_NAME` and
   `AWS_REGION` in its environment as the deployment, unless they are `snapshot-sleuth` and
   `us-east-1`.

#### A case is partial

A tool could not analyze everything that it should, or the ClamAV scan failed (its log says why). The
other tools are critical, so the case fails with them. `tools[].status` and `tools[].error` in the
summary of the case say which one, but not what is missing. The tools list the paths and reasons in
the evidence bucket, below `cases/<case ID>/`:

| Tool | File |
|------|------|
| Evidence Miner | `evidence-miner/raw/artifacts.json`, in `not_analyzed` |
| YARA | `yara/raw/not_scanned.json`; rules that could not be used are in `yara/results.json`, in `metadata.rule_files_not_used` |
| ClamAV | `clamav/raw/not_scanned.json`; missing databases are in `clamav/results.json`, in `metadata.databases_missing` |
| Log2Timeline | `log2timeline/results.json`, in `metadata`: `not_analyzed`, `special_files`, `analysis_errors`, and the numbers `unprocessed_files` and `unreadable_events`; `log2timeline/raw/extraction_warnings.json` lists files that Plaso had problems with |

`not_scanned.json` and `extraction_warnings.json` exist only if there is something to list.

Absence of findings says nothing about these paths. Examine them by hand, or analyze a snapshot of the
other volume if a path leads to one.

A log that Evidence Miner lists as empty or missing can be a trace of an attacker. The settings of the
disk say that the system writes it. Look for the reason before you trust the other logs.

#### A case is completed with 0 findings

That does not mean that the disk is clean. The tools look for known patterns in common places. The
summary says in `coverage` what was examined and what was not. If you have a reason to suspect the
host, look at the cron jobs and services in `evidence-miner/raw/artifacts.json` and at the timeline.

### Adapter Issues

The workflow does not use the GitHub and Slack adapters yet, so it creates no issues and sends no
Slack messages. This section is for code that calls the adapters itself.

#### GitHub adapter fails

**Error**: `Bad credentials`

**Solution**:
1. Verify GitHub token:
```bash
curl -H "Authorization: token YOUR_TOKEN" https://api.github.com/user
```

2. Ensure token has required scopes:
   - `repo` - Full control of private repositories
   - `write:org` - Write org and team membership

#### Slack notifications not received

**Error**: Silent failure

**Solution**:
1. Test webhook:
```bash
curl -X POST -H 'Content-type: application/json' \
  --data '{"text":"Test"}' \
  YOUR_WEBHOOK_URL
```

2. Check Slack app permissions:
   - Incoming Webhooks enabled
   - Posted to correct channel

### Monitoring Issues

#### CloudWatch logs not appearing

**Solution**:
1. Check log group exists:
```bash
aws logs describe-log-groups --log-group-name-prefix /aws/snapshot-sleuth
```

2. Verify Lambda execution role has logging permissions:
```json
{
  "Effect": "Allow",
  "Action": [
    "logs:CreateLogGroup",
    "logs:CreateLogStream",
    "logs:PutLogEvents"
  ],
  "Resource": "*"
}
```

#### Dashboard not showing metrics

**Solution**:
1. Wait for metrics to populate (5-10 minutes)
2. Verify Step Functions are executing
3. Check CloudWatch service health

### Frontend Issues

#### Frontend build fails

**Error**: `Module not found: Error: Can't resolve 'react'`

**Solution**:
```bash
cd packages/frontend
rm -rf node_modules
bun install
bun run build
```

#### Frontend shows no cases or findings

There is no backend API yet, so the frontend has no data to show. Read the results of a case
from the evidence bucket, under `cases/<case ID>/`.

### Data Issues

#### Evidence not uploading to S3

**Error**: `Access Denied`

**Solution**:
1. Verify bucket policy allows Lambda to write
2. Check KMS key permissions if using encryption
3. Ensure S3 bucket exists in correct region

#### Findings not appearing in GitHub Issues

The workflow does not create GitHub issues yet. Read the results of a case from the evidence
bucket, under `cases/<case ID>/`.

#### No notification received

1. Check that `ALARM_EMAIL` was set for the deployment. Without it the CDK commands warn that nobody
   receives the notifications.
2. Open the confirmation link that AWS sent to that address. Nothing is delivered before.
3. Look in CloudWatch for an alarm with `NotificationErrorsAlarm` in its name. It means that the
   message of a case could not be sent, although the case itself may have completed. The logs of the
   function `<project>-<environment>-send-notification` say why.

## Getting Help

If you continue to experience issues:

1. **Check the logs**:
   - CloudWatch Logs for Lambda functions
   - CloudTrail for AWS API calls
   - CDK deployment output

2. **Enable debug logging**:
```bash
export DEBUG=true
bun run cdk deploy
```

3. **Open an issue**:
   - Include error messages
   - Provide relevant logs
   - Describe steps to reproduce

4. **Community support**:
   - GitHub Discussions
   - Project documentation
   - AWS Support (for AWS-specific issues)

## Performance Optimization

### Slow forensic scans

1. **Use parallel execution** - Already configured in Step Functions
2. **Optimize scan scope** - Focus on specific paths
3. **Use incremental scanning** - Only scan changed blocks
4. **Consider EC2** - For very large snapshots

### High costs

1. **Enable lifecycle policies** - Move old evidence to Glacier
2. **Delete old snapshots** - Implement retention policies
3. **Optimize Lambda** - Right-size memory and timeout
4. **Use spot instances** - For non-critical analysis

### Cold start issues

1. **Provision concurrency** - For critical Lambda functions
2. **Use Lambda SnapStart** - For Java functions
3. **Warm up functions** - Scheduled CloudWatch Events

## Best Practices

1. **Test in development first** - Don't deploy directly to production
2. **Use version control** - Tag releases appropriately
3. **Monitor costs** - Set up billing alerts
4. **Regular backups** - Of configuration and state
5. **Security scanning** - Run regularly on dependencies
