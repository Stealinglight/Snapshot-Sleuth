import { expect, test } from 'bun:test';
import { synthesize } from './helpers';

const { asl } = synthesize();

test('the aggregator is told what was analyzed and by which execution', () => {
  expect(asl.States.AggregateResults.Parameters.Payload).toMatchObject({
    'snapshot.$': '$.validation.Payload.snapshot',
    execution: { 'arn.$': '$$.Execution.Id', 'startTime.$': '$$.Execution.StartTime' },
  });
});

test('the workflow does not fail when EC2 leaves out a detail of the snapshot', () => {
  // A path to a missing field ends the execution, and no catcher applies to that
  expect(JSON.stringify(asl)).not.toContain('$.validation.Payload.snapshot.');
});
