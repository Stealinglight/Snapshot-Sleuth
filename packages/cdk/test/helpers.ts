import * as cdk from 'aws-cdk-lib';
import { Template } from 'aws-cdk-lib/assertions';
import { SnapshotSleuthStack } from '../lib/stacks/snapshot-sleuth-stack';

/* eslint-disable @typescript-eslint/no-explicit-any */

export interface SynthesizedApp {
  main: Template;
  vpc: Template;
  fargate: Template;
  /** Step Functions definition with CloudFormation tokens flattened to `<token>` */
  asl: any;
}

let cached: SynthesizedApp | undefined;

/** Synthesize the whole app offline, without bundling Lambda code. */
export function synthesize(): SynthesizedApp {
  if (cached) return cached;

  const app = new cdk.App({ context: { 'aws:cdk:bundling-stacks': [] } });
  const stack = new SnapshotSleuthStack(app, 'Test', {
    env: { account: '111111111111', region: 'us-east-1' },
  });
  const nested = (id: string) => Template.fromStack(stack.node.findChild(id) as cdk.Stack);

  const main = Template.fromStack(stack);
  const [machine] = Object.values(main.findResources('AWS::StepFunctions::StateMachine'));
  const definition = machine.Properties.DefinitionString['Fn::Join'][1]
    .map((part: unknown) => (typeof part === 'string' ? part : '<token>'))
    .join('');

  cached = { main, vpc: nested('VpcStack'), fargate: nested('FargateStack'), asl: JSON.parse(definition) };
  return cached;
}

/** The ECS task state of each forensic tool branch, keyed by container name. */
export function toolTasks(asl: any): Record<string, any> {
  const tasks: Record<string, any> = {};
  for (const branch of asl.States.RunForensicTools.Branches) {
    const state = branch.States[branch.StartAt];
    tasks[state.Parameters.Overrides.ContainerOverrides[0].Name] = state;
  }
  return tasks;
}
