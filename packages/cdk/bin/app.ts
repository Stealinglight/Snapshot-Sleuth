#!/usr/bin/env node
import * as cdk from 'aws-cdk-lib';
import { SnapshotSleuthStack } from '../lib/stacks/snapshot-sleuth-stack';

const app = new cdk.App();

// Settings can also come from the environment, into which Bun loads the settings file that the
// deployment guide describes. An option of the CDK command (`-c environment=...`) wins.
const SETTINGS = { environment: 'ENVIRONMENT', projectName: 'PROJECT_NAME', alarmEmail: 'ALARM_EMAIL' };
for (const [key, variable] of Object.entries(SETTINGS)) {
  const value = process.env[variable];
  if (value && app.node.tryGetContext(key) === undefined) {
    app.node.setContext(key, value);
  }
}

const environment = app.node.tryGetContext('environment') || 'development';
const projectName = app.node.tryGetContext('projectName') || 'snapshot-sleuth';
const region = process.env.CDK_DEFAULT_REGION || 'us-east-1';
const stackName = `${projectName}-${environment}`;

const stack = new SnapshotSleuthStack(app, stackName, {
  env: {
    account: process.env.CDK_DEFAULT_ACCOUNT,
    region,
  },
  description: 'Snapshot Sleuth - Automated Cloud Forensics and Incident Response',
  tags: {
    Project: projectName,
    Environment: environment,
    ManagedBy: 'CDK',
  },
});

// Earlier versions ignored the environment variables. Which stacks exist is not known here, since that
// needs a request to AWS.
const EARLIER_STACK_NAME = 'snapshot-sleuth-development';
const unset = ['environment', 'projectName'].filter((key) => !app.node.tryGetContext(key));
if (stackName !== EARLIER_STACK_NAME || unset.length > 0) {
  const names = unset.map((key) => SETTINGS[key as keyof typeof SETTINGS]).join(' and ');
  cdk.Annotations.of(stack).addWarningV2(
    'snapshot-sleuth:stackName',
    `This deploys the stack "${stackName}" in ${region}${names && `, with ${names} not set`}. Without -c options, ` +
      `earlier versions ignored ENVIRONMENT and PROJECT_NAME and used "${EARLIER_STACK_NAME}". If you have a stack ` +
      'with another name or in another region, stop here: this would create a second stack beside it, or fail if both ' +
      'have the same PROJECT_NAME in the same account and region. To update an existing stack, use the settings that ' +
      `match its name. If that is "${stackName}", you can ignore this.`
  );
}

// The CDK command does not read the settings file, so a region that is only there has no effect
if (process.env.AWS_REGION && process.env.AWS_REGION !== region) {
  cdk.Annotations.of(stack).addWarningV2(
    'snapshot-sleuth:region',
    `AWS_REGION is ${process.env.AWS_REGION}, but this deploys to ${region}. Set AWS_REGION in the environment of the ` +
      'command, not only in packages/cdk/.env.'
  );
}

app.synth();
