import { expect, test } from 'bun:test';
import { DEFAULT_TOOL_CONFIGS } from '../lib/stacks/fargate-forensics-stack';
import { synthesize, toolTasks } from './helpers';

const { asl, fargate } = synthesize();

test.each(Object.keys(DEFAULT_TOOL_CONFIGS))(
  'every attempt of %s ends in time for the other results to be summarized',
  (tool) => {
    const { TimeoutSeconds, Retry } = toolTasks(asl)[tool];
    expect(TimeoutSeconds).toBe(DEFAULT_TOOL_CONFIGS[tool].maxTimeoutMinutes * 60);

    let longest = TimeoutSeconds;
    for (const { ErrorEquals, MaxAttempts, IntervalSeconds, BackoffRate } of Retry ?? []) {
      // A task that could not be launched took no time
      const lost = ErrorEquals.includes('AmazonECS.Unknown') ? 0 : TimeoutSeconds;
      for (let attempt = 0; attempt < MaxAttempts; attempt++) {
        longest += IntervalSeconds * BackoffRate ** attempt + lost;
      }
    }
    // Leaves 20 minutes for validation, aggregation and notification
    expect(longest).toBeLessThanOrEqual(asl.TimeoutSeconds - 20 * 60);
  }
);

test.each(Object.keys(DEFAULT_TOOL_CONFIGS))('%s is launched again if ECS had no capacity', (tool) => {
  // The name Step Functions documents for a RunTask response that lists failures. It has
  // to come first: States.TaskFailed also matches it.
  const [first] = toolTasks(asl)[tool].Retry;
  expect(first.ErrorEquals).toEqual(['AmazonECS.Unknown']);
  expect(first.MaxAttempts).toBeGreaterThan(0);
});

test.each(Object.keys(DEFAULT_TOOL_CONFIGS))('%s stops scanning before its task is stopped', (tool) => {
  const containers = Object.values(fargate.findResources('AWS::ECS::TaskDefinition')).map(
    (definition) => definition.Properties.ContainerDefinitions[0]
  );
  const { Environment } = containers.find(({ Name }) => Name === tool);
  const limit = Environment.find((e: { Name: string }) => e.Name === 'SCAN_TIME_LIMIT_SECONDS')?.Value;
  // The task's time also covers starting the container and uploading the results
  expect(Number(limit)).toBe(toolTasks(asl)[tool].TimeoutSeconds - 15 * 60);
});
