import { afterEach, beforeEach, expect, spyOn, test } from 'bun:test';
import { SNSClient } from '@aws-sdk/client-sns';
import { handler } from '../src/handlers/send-notification';

/* eslint-disable @typescript-eslint/no-explicit-any */

let send: any;
beforeEach(() => {
  process.env.TOPIC_ARN = 'arn:aws:sns:us-east-1:111111111111:alarms';
  send = spyOn(SNSClient.prototype, 'send').mockImplementation((async () => ({})) as any);
});
afterEach(() => send.mockRestore());

// The payload built by the SendNotification state
const event = {
  caseId: 'case-01234567-89ab-cdef-0123-456789abcdef',
  snapshotId: 'snap-0123456789abcdef0',
  status: 'partial',
  summaryUri: 's3://evidence/cases/case-1/summary.json',
  summarySha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
  totalFindings: 7,
  criticalFindings: 2,
};
const notify = (): any => handler(event as any, {} as any, () => {});

test('publishes the case outcome', async () => {
  await notify();
  const { TopicArn, Subject, Message } = send.mock.calls[0][0].input;
  expect(TopicArn).toBe(process.env.TOPIC_ARN);
  expect(Subject).toContain('PARTIAL');
  expect(Subject.length).toBeLessThan(100); // SNS rejects longer subjects
  for (const value of Object.values(event)) expect(Message).toContain(String(value));
});

test.each([
  ['completed', 'Every tool finished', 'Examined: '],
  ['partial', 'could not be examined completely', 'Examined, as far as the tools succeeded: '],
  ['failed', 'has no complete results', 'Examined, as far as the tools succeeded: '],
])('a %s case without findings is not called clean', async (status, text, examined) => {
  await handler({ ...event, status, totalFindings: 0, criticalFindings: 0 } as any, {} as any, () => {});
  const { Message } = send.mock.calls[0][0].input;
  expect(Message).toContain(text);
  expect(Message).toContain('does not mean that the disk is clean');
  expect(Message).toContain(`\n${examined}`);
  expect(Message).toContain('accounts');
  expect(Message).toMatch(/^Not examined: .*memory.*$/m);
  expect(Message.length).toBeLessThan(2_000);
});

test('does not report zero findings when the results could not be summarized', async () => {
  const { caseId, snapshotId } = event;
  const resultsUri = `s3://evidence/cases/${caseId}/`;
  await handler({ caseId, snapshotId, status: 'failed', resultsUri }, {} as any, () => {});
  const { Subject, Message } = send.mock.calls[0][0].input;
  expect(Subject).toContain('FAILED');
  expect(Message).toContain(resultsUri);
  expect(Message).toContain('could not be summarized');
  expect(Message).not.toMatch(/undefined|Findings/);
});

test('reports a publishing failure to the workflow', async () => {
  send.mockImplementation(async () => {
    throw new Error('denied');
  });
  await expect(notify()).rejects.toThrow('denied');
});

const refusal = {
  status: 'refused',
  // As Step Functions reports an error that a Lambda function throws
  error: { Error: 'Error', Cause: '{"errorType":"Error","errorMessage":"region must be \\"us-east-1\\"","trace":["Error: x"]}' },
  input: { snapshotId: 'snap-0123456789abcdef0' },
  executionArn: 'arn:aws:states:us-east-1:111111111111:execution:workflow:run-1',
};
const refuse = async (details: object = {}) => {
  await handler({ ...refusal, ...details } as any, {} as any, () => {});
  return send.mock.calls[0][0].input;
};

test('says why an input was refused, and which one', async () => {
  const { Subject, Message } = await refuse();
  expect(Subject).toContain('REFUSED');
  expect(Message).toContain('nothing was analyzed');
  expect(Message).toContain('region must be "us-east-1"');
  expect(Message).not.toContain('trace');
  expect(Message).toContain(refusal.input.snapshotId);
  expect(Message).toContain(refusal.executionArn);
});

test.each([
  ['no input', { input: null }],
  ['an error without a cause', { error: { Error: 'States.Timeout' } }],
  ['a cause that is not JSON', { error: { Error: 'Lambda.Unknown', Cause: 'The function did not start' } }],
])('a refusal with %s is announced', async (_, details) => {
  const { Message } = await refuse(details);
  expect(Message).toContain((details as any).error?.Cause ?? (details as any).error?.Error ?? 'null');
  expect(Message).not.toContain('undefined');
});

test('a very long input does not make the message too large to send', async () => {
  const long = 'x'.repeat(200_000);
  const { Message } = await refuse({ input: { snapshotId: long }, error: { Error: 'Error', Cause: long } });
  expect(Message.length).toBeLessThan(5_000);
});
