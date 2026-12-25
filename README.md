# Snapshot Sleuth

> Automated Cloud Forensics and Incident Response Workflow

**📖 [View Project Portfolio & Technical Case Study](https://stealinglight.github.io/Snapshot-Sleuth/)**

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![TypeScript](https://img.shields.io/badge/TypeScript-5.3-blue.svg)
![AWS CDK](https://img.shields.io/badge/AWS%20CDK-2.125-orange.svg)

## Overview

Snapshot Sleuth is a comprehensive cloud forensics and incident-response workflow designed to help security teams investigate EBS snapshot-based evidence quickly and consistently. The system orchestrates analysis, runs multiple forensic tools, and publishes evidence and results into durable storage with clear case tracking and notifications.

> **Most server boot disks cannot be analyzed yet.** The boot disk of a server is usually divided into
> partitions, and the tools can only read a volume that a single XFS, ext4 or ext3 filesystem fills
> completely, such as many data volumes. A case for a partitioned disk fails visibly: no tool starts, and
> the case is reported as failed, never as completed.

## Key Features

### 🔍 Forensic Tool Pipeline
- **YARA** - Rule-based detection and pattern matching
- **ClamAV** - Malware scanning and virus detection
- **EvidenceMiner** - Artifact extraction and classification
- **Log2Timeline** - Timeline generation and analysis

### 🔌 Pluggable Adapter Layer
- **Case Management** - GitHub Issues, Jira, Linear (extensible)
- **Ticketing** - GitHub Issues, Jira, Zendesk (extensible)
- **Notifications** - Slack (extensible; email and webhook are not implemented yet)
- The analysis workflow does not use the adapters yet. It stores its results in S3 and sends its notifications by email through SNS.

### 📊 Monitoring & Observability
- CloudWatch dashboards and metrics
- CloudTrail audit logging
- Real-time status updates
- Custom alarms and alerts

### 🎯 Frontend (placeholder)
- Pages for a dashboard, a case list and case details
- Not connected to any data yet: there is no API, so the pages show no cases or findings

## Architecture

The project is organized as a TypeScript monorepo using Bun workspaces and Turborepo:

```
packages/
├── shared/        # Shared types, utilities, and configuration
├── adapters/      # Pluggable adapter layer for integrations
├── cdk/           # AWS CDK infrastructure code
├── lambda-ts/     # TypeScript Lambda functions
├── lambda-py/     # Forensic tools (container images, in Python)
├── frontend/      # React frontend application
└── demo/          # Demo environment and scenarios
```

## Getting Started

### Prerequisites

- Node.js >= 18.0.0
- Bun >= 1.3.0
- AWS CLI configured
- AWS CDK CLI installed

### Installation

```bash
# Clone the repository
git clone https://github.com/Stealinglight/Snapshot-Sleuth.git
cd Snapshot-Sleuth

# Install dependencies
bun install

# Build all packages
bun run build
```

### Configuration

Set at least `ALARM_EMAIL` before you deploy: it receives a message for every case, and without it
nobody is told. The [Deployment Guide](./docs/deployment.md#configuration) lists the settings.

**If you already have a deployment:** `ENVIRONMENT` and `PROJECT_NAME` now name the stack. Earlier versions
ignored them, so the same settings can now create a second stack beside yours instead of updating it.
First [find the settings that match your stack](./docs/deployment.md#updating-an-existing-deployment).

**Each case creates four EBS volumes**, one for each tool, all as large as the snapshot. They exist, and
cost money, until their tool ends. See [volumes of a case](./docs/deployment.md#volumes-of-a-case).

### Deployment

In `us-east-1`, first [check the Availability Zones](./docs/deployment.md#availability-zones-in-us-east-1).
The tools cannot run in one of them, and the zones of a deployed stack cannot be changed.

```bash
# Deploy CDK stack
cd packages/cdk
bun run cdk deploy
```

Then add the tool images and the signatures, which the [Deployment Guide](./docs/deployment.md#cdk-deployment)
describes. Without them the tools fail.

### Development

```bash
# Start frontend development server
cd packages/frontend
bun run dev

# Watch for changes in shared packages
cd packages/shared
bun run build --watch
```

## Workflow

1. **Snapshot Event** - EBS snapshot is shared or identified for investigation
2. **Validation** - Snapshot is validated and accessible. It must be in the region where the stack runs, and it is not copied: keep the original until the case is closed.
3. **Provisioning** - Isolated analysis environment is created
4. **Analysis** - Forensic tools run in parallel
5. **Evidence Upload** - Results and artifacts uploaded to S3
6. **Notification** - The address in `ALARM_EMAIL` is told the outcome, what was examined and what was not. A completed case with 0 findings does not mean that the disk is clean: see [what the tools examine](./docs/architecture.md#what-the-tools-examine)
7. **Cleanup** - Analysis environment cleaned up

## Documentation

- [Architecture Documentation](./docs/architecture.md)
- [Deployment Guide](./docs/deployment.md)
- [Configuration Options](./docs/configuration.md)
- [Adapter Development](./docs/adapters.md)
- [Troubleshooting](./docs/troubleshooting.md)
- [Security Best Practices](./SECURITY.md)

## Demo

The demo package provides one-command deployment with prebuilt scenarios:

- Malware detection scenario
- Data exfiltration scenario
- Privilege escalation scenario
- Clean baseline scenario

Safety controls include tagging, TTL auto-expiry, and cost estimation/alerts.

## Contributing

Contributions are welcome! Please see our [Contributing Guide](./CONTRIBUTING.md) for details.

## License

This project is licensed under the MIT License - see the [LICENSE](./LICENSE) file for details.

## Security

For security concerns, please see our [Security Policy](./SECURITY.md).

## Support

- 📖 [Documentation](./docs/)
- 🐛 [Issue Tracker](https://github.com/Stealinglight/Snapshot-Sleuth/issues)
- 💬 [Discussions](https://github.com/Stealinglight/Snapshot-Sleuth/discussions) 
