import { expect, test } from 'bun:test';
import { synthesize } from './helpers';

/* eslint-disable @typescript-eslint/no-explicit-any */

const { main, asl } = synthesize();
const state = asl.States.SendNotification;

test('the notification step sends the fields its handler reads', () => {
  const fields = Object.keys(state.Parameters.Payload).map((k) => k.replace(/\.\$$/, ''));
  // Keep in step with NotificationEvent in lambda-ts
  expect(fields.sort()).toEqual([
    'caseId', 'criticalFindings', 'snapshotId', 'status', 'summarySha256', 'summaryUri', 'totalFindings',
  ]);
});

test('a case that could not be summarized is announced and fails', () => {
  // The function cannot do this itself when it runs out of memory or time
  expect(asl.States.AggregateResults.Catch).toEqual([
    { ErrorEquals: ['States.ALL'], ResultPath: '$.aggregation', Next: 'NotifySummaryFailed' },
  ]);
  const notify = asl.States.NotifySummaryFailed;
  expect(notify.Parameters.Payload).toEqual({
    'caseId.$': '$.case.caseId',
    'snapshotId.$': '$.snapshotId',
    status: 'failed',
    'resultsUri.$': expect.stringMatching(/^States\.Format\('s3:\/\/<token>\/cases\/\{\}\/', \$\.case\.caseId\)$/),
  });
  expect(notify.Next).toBe('WorkflowFailed');
  expect(notify.Catch[0]).toMatchObject({ ErrorEquals: ['States.ALL'], Next: 'WorkflowFailed' });
});

test('the aggregator has the memory to read a tool result with very many findings', () => {
  const fn: any = Object.values(main.findResources('AWS::Lambda::Function')).find((f: any) =>
    f.Properties.FunctionName.endsWith('aggregate-results')
  );
  expect(fn.Properties.MemorySize).toBeGreaterThanOrEqual(2048);
});

test('the notification handler can publish to the monitoring topic', () => {
  const fn: any = Object.values(main.findResources('AWS::Lambda::Function')).find((f: any) =>
    f.Properties.FunctionName.endsWith('send-notification')
  );
  const [topicId] = Object.keys(main.findResources('AWS::SNS::Topic'));
  expect(fn.Properties.Environment.Variables.TOPIC_ARN).toEqual({ Ref: topicId });
  expect(JSON.stringify(main.findResources('AWS::IAM::Policy'))).toContain('sns:Publish');
});

test('a failed notification does not change the outcome of the case', () => {
  expect(state.Next).toBe('CheckAnalysisStatus');
  expect(state.Catch).toEqual([
    { ErrorEquals: ['States.ALL'], ResultPath: '$.notification', Next: 'CheckAnalysisStatus' },
  ]);
});

test('a notification that could not be sent raises an alarm', () => {
  // The workflow goes on without it, so its own alarms stay silent
  const [fn]: any[] = Object.entries(main.findResources('AWS::Lambda::Function')).find(([, f]: any) =>
    f.Properties.FunctionName.endsWith('send-notification')
  )!;
  const [alarm]: any[] = Object.values(main.findResources('AWS::CloudWatch::Alarm')).filter(
    (a: any) => a.Properties.MetricName === 'Errors'
  );
  expect(alarm.Properties).toMatchObject({
    Namespace: 'AWS/Lambda',
    Dimensions: [{ Name: 'FunctionName', Value: { Ref: fn } }],
    Statistic: 'Sum',
    Threshold: 1,
    ComparisonOperator: 'GreaterThanOrEqualToThreshold',
  });
});

test('an input that validation refuses is announced, with the reason, and the workflow fails', () => {
  // Without a result path the error replaces the input, which may not even be an object
  expect(asl.States.ValidateSnapshot.Catch).toEqual([{ ErrorEquals: ['States.ALL'], Next: 'NotifyRefused' }]);
  const notify = asl.States.NotifyRefused;
  // A path to something that is missing would end the workflow without a message. The input may
  // lack any field, and an error may lack its cause.
  expect(notify.Parameters.Payload).toEqual({
    status: 'refused',
    'error.$': '$',
    'input.$': '$$.Execution.Input',
    'executionArn.$': '$$.Execution.Id',
  });
  expect(notify.ResultPath).toBeNull();
  expect(notify.Catch).toEqual([{ ErrorEquals: ['States.ALL'], ResultPath: null, Next: 'SnapshotRefused' }]);
  expect(notify.Next).toBe('SnapshotRefused');
  // Whoever looks at the execution still sees why it failed
  expect(asl.States.SnapshotRefused).toMatchObject({ Type: 'Fail', CausePath: 'States.JsonToString($)' });
});

test('the alarms and the dashboard only watch this workflow', () => {
  const [workflow] = Object.keys(main.findResources('AWS::StepFunctions::StateMachine'));
  const alarms: any[] = Object.values(main.findResources('AWS::CloudWatch::Alarm'));
  // A run that reaches the time limit of the workflow does not count as failed
  expect(alarms.map((a) => a.Properties.MetricName).sort()).toEqual([
    'Errors', 'ExecutionsFailed', 'ExecutionsTimedOut',
  ]);
  const [topic] = Object.keys(main.findResources('AWS::SNS::Topic'));
  for (const { Properties } of alarms) {
    expect(Properties.AlarmActions).toEqual([{ Ref: topic }]);
    if (Properties.MetricName === 'Errors') continue;
    // Without this dimension the metric counts every workflow in the account
    expect(Properties.Dimensions).toEqual([{ Name: 'StateMachineArn', Value: { Ref: workflow } }]);
  }

  const [dashboard]: any[] = Object.values(main.findResources('AWS::CloudWatch::Dashboard'));
  const body = dashboard.Properties.DashboardBody['Fn::Join'][1]
    .map((part: any) => (typeof part === 'string' ? part : `<${part.Ref}>`))
    .join('');
  const metrics = JSON.parse(body).widgets.flatMap((w: any) => w.properties.metrics ?? []);
  expect(metrics).toHaveLength(4);
  for (const metric of metrics) {
    expect(metric.slice(2, 4)).toEqual(['StateMachineArn', `<${workflow}>`]);
  }
});

test('a partial case is not described as a complete one', () => {
  expect(asl.States.CheckAnalysisStatus.Default).toBe('WorkflowComplete');
  expect(asl.States.WorkflowComplete.Comment).toContain('partial');
});
