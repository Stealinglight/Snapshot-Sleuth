import { createHash } from 'node:crypto';
import { afterEach, beforeEach, expect, spyOn, test } from 'bun:test';
import { GetObjectCommand, PutObjectCommand, S3Client } from '@aws-sdk/client-s3';
import { handler } from '../src/handlers/aggregation';

/* eslint-disable @typescript-eslint/no-explicit-any */

const TOOLS = ['yara', 'clamav', 'evidence-miner', 'log2timeline'];

/** In-memory evidence bucket */
let bucket: Record<string, string | Uint8Array>;
let send: any;

beforeEach(() => {
  bucket = {};
  for (const tool of TOOLS) putResult(tool);
  send = spyOn(S3Client.prototype, 'send').mockImplementation((async (command: any) => {
    const { Key, Body } = command.input;
    if (!(command instanceof GetObjectCommand)) {
      bucket[Key] = Body;
      return {};
    }
    if (!(Key in bucket)) throw Object.assign(new Error('missing'), { name: 'NoSuchKey' });
    const bytes = Buffer.from(bucket[Key] as any);
    return { Body: { transformToByteArray: async () => bytes, transformToString: async () => bytes.toString() } };
  }) as any);
});
afterEach(() => send.mockRestore());

/** Results as a tool records them when nothing went wrong */
const resultsOf = (toolName: string, findings: object[]) => ({
  toolName,
  caseId: 'case-1',
  snapshotId: 'snap-1',
  status: 'success',
  durationSeconds: 1,
  statistics: { errorsCount: 0, findingsCount: findings.length },
  findings,
});

function putResult(toolName: string, status = 'success') {
  const findings = [{ id: toolName, type: 'malware', severity: 'critical', title: 'implant' }];
  bucket[`cases/case-1/${toolName}/results.json`] = JSON.stringify({ ...resultsOf(toolName, findings), status });
}

const aggregate = (toolResults: object[], custody: object = {}): any =>
  handler(
    { caseId: 'case-1', snapshotId: 'snap-1', evidenceBucket: 'evidence', toolResults, ...custody } as any,
    {} as any,
    () => {}
  );
const succeeded = () => TOOLS.map((toolName) => ({ toolName, status: 'success' }));
const summary = () => JSON.parse(String(bucket['cases/case-1/summary.json']));
const sha256 = (data: any) => createHash('sha256').update(data).digest('hex');

test('reports the findings of every tool that ran', async () => {
  const result = await aggregate(succeeded());
  expect(result).toMatchObject({ status: 'completed', totalFindings: 4, criticalFindings: 4 });
  expect(summary().tools.map((t: any) => t.toolName).sort()).toEqual([...TOOLS].sort());
});

test('leaves the encryption of the summary to the bucket, which uses the key of the project', async () => {
  await aggregate(succeeded());
  const [upload] = send.mock.calls.map(([c]: any) => c).filter((c: any) => c instanceof PutObjectCommand);
  expect(upload.input.Key).toBe('cases/case-1/summary.json');
  // Naming aws:kms without a key would select the AWS managed key instead
  expect(upload.input).not.toHaveProperty('ServerSideEncryption');
});

test.each([
  ['no tool name', { snapshotId: 'snap-1', taskResult: {} }],
  ['an unknown tool', { toolName: 'toString', status: 'success' }],
])('refuses to summarize a case when a branch reports %s', async (_, entry) => {
  await expect(aggregate([...succeeded().slice(1), entry])).rejects.toThrow('tool');
  expect(bucket).not.toHaveProperty('cases/case-1/summary.json');
});

test.each([
  ['yara', 'failed', 'failed'],
  ['yara', 'partial', 'partial'],
  ['clamav', 'failed', 'partial'],
  ['yara', 'garbled', 'failed'],
])('when %s records "%s" in its results, the case is %s', async (tool, recorded, expected) => {
  putResult(tool, recorded);
  expect((await aggregate(succeeded())).status).toBe(expected);
});

test('a tool whose results are missing counts as failed', async () => {
  delete bucket['cases/case-1/log2timeline/results.json'];
  expect((await aggregate(succeeded())).status).toBe('failed');
  expect(summary()).toMatchObject({ toolsSucceeded: 3, toolsFailed: 1 });
});

test.each([
  ['yara', 'failed'],
  ['clamav', 'partial'],
  ['evidence-miner', 'failed'],
  ['log2timeline', 'failed'],
])('when %s was skipped or is not in the input, the case is %s', async (tool, expected) => {
  const others = succeeded().filter((t) => t.toolName !== tool);
  for (const uploaded of [true, false]) {
    if (!uploaded) delete bucket[`cases/case-1/${tool}/results.json`];
    for (const entries of [[...others, { toolName: tool, status: 'skipped' }], others]) {
      const result = await aggregate(entries);
      // What the tool did upload is still reported
      expect(result).toMatchObject({ status: expected, totalFindings: uploaded ? 4 : 3 });
      expect(summary()).toMatchObject({ toolsExecuted: 4, toolsSucceeded: 3, toolsFailed: 1 });
      const { status, error } = summary().tools.find((t: any) => t.toolName === tool);
      expect(status).toBe('failed');
      expect(error).toContain(entries === others ? 'did not report' : 'skipped');
    }
  }
});

test('a tool that counted errors did not finish cleanly, whatever status it recorded', async () => {
  const key = 'cases/case-1/evidence-miner/results.json';
  bucket[key] = JSON.stringify({ ...JSON.parse(String(bucket[key])), statistics: { errorsCount: 2 } });
  expect((await aggregate(succeeded())).status).toBe('partial');
});

test('a case without any tool result is failed', async () => {
  bucket = {};
  expect((await aggregate([])).status).toBe('failed');
  expect(summary()).toMatchObject({ toolsSucceeded: 0, toolsFailed: 4 });
});

test('a failed task stays failed even if it uploaded results, which are still reported', async () => {
  const entries = [{ toolName: 'yara', status: 'failed' }, ...succeeded().slice(1)];
  expect(await aggregate(entries)).toMatchObject({ status: 'failed', totalFindings: 4 });
  expect(summary().tools.find((t: any) => t.toolName === 'yara').status).toBe('failed');
});

test('counts a flood of findings instead of dropping the tool that reported them', async () => {
  // More than one call can take as arguments, both in Node (Lambda) and in Bun (here)
  const count = 1_000_000;
  const finding = { id: 'x', type: 'malware', severity: 'critical', title: 'implant' };
  bucket['cases/case-1/yara/results.json'] = JSON.stringify(resultsOf('yara', Array(count).fill(finding)));
  expect(await aggregate(succeeded())).toMatchObject({ status: 'completed', totalFindings: count + 3 });
});

test('lists some of the findings of a flood, says how many are left out, and keeps the other tools', async () => {
  const flood = Array.from({ length: 20_000 }, (_, n) => ({
    id: `x${n}`, type: 'malware', severity: 'critical', title: 'implant',
  }));
  bucket['cases/case-1/yara/results.json'] = JSON.stringify(
    resultsOf('yara', [...flood, { id: 'note', type: 'malware', severity: 'low', title: 'note' }])
  );
  await aggregate(succeeded());

  const { findings, tools, severityCounts, totalFindings } = summary();
  expect(totalFindings).toBe(20_004);
  expect(severityCounts).toMatchObject({ critical: 20_003, low: 1 });
  expect(findings.critical.map((f: any) => f.id)).toEqual([
    ...[...flood.slice(0, 25), ...flood.slice(-25)].map((f) => f.id), 'clamav', 'evidence-miner', 'log2timeline',
  ]);
  expect(findings.low).toHaveLength(1);
  expect(tools[0]).toMatchObject({
    findingsCount: 20_001,
    findingsNotListed: 19_950,
    resultsUri: 's3://evidence/cases/case-1/yara/results.json',
  });
  expect(tools[1].findingsNotListed).toBe(0);
});

test('a rule that matches endlessly does not push other findings out of the summary', async () => {
  const finding = (id: string, ruleName: string) => ({ id, type: 'malware', severity: 'high', title: id, ruleName });
  bucket['cases/case-1/log2timeline/results.json'] = JSON.stringify(
    resultsOf('log2timeline', [
      ...Array.from({ length: 5000 }, (_, n) => finding(`decoy${n}`, 'suspicious-bash--i')),
      finding('brute force', 'auth-failure-cluster'),
    ])
  );
  await aggregate(succeeded());
  expect(summary().findings.high.map((f: any) => f.id)).toContain('brute force');
});

/** Store results of a tool with these findings, each given as [id, rule, severity] */
function putFindings(tool: string, findings: [string, string, string][]) {
  bucket[`cases/case-1/${tool}/results.json`] = JSON.stringify(
    resultsOf(
      tool,
      findings.map(([id, ruleName, severity]) => ({ id, type: 'malware', severity, title: id, ruleName }))
    )
  );
}
const matches = (rule: string, count: number, severity = 'critical') =>
  Array.from({ length: count }, (_, n): [string, string, string] => [`${rule}-${n}`, rule, severity]);
const ids = (findings: any[]) => findings.map((f) => f.id);

test('many rules that match decoys do not push another rule out of the summary', async () => {
  const decoys = Array.from({ length: 200 }, (_, n) => matches(`decoy${n}`, 50)).flat();
  putFindings('yara', [...decoys, ['implant', 'real', 'critical']]);
  await aggregate(succeeded());
  const { findings, tools } = summary();
  expect(ids(findings.critical)).toContain('implant');
  expect(tools[0].findingsCount - tools[0].findingsNotListed).toBe(5000);
});

test('lists the newest matches of a rule as well as the oldest', async () => {
  // The timeline tool lists its findings in time order
  putFindings('log2timeline', matches('suspicious-nc--e', 60));
  await aggregate(succeeded());
  const listed = ids(summary().findings.critical).filter((id) => id.startsWith('suspicious'));
  expect(listed).toHaveLength(50);
  expect(listed).toEqual(expect.arrayContaining(['suspicious-nc--e-0', 'suspicious-nc--e-59']));
  expect(listed).toEqual([...listed].sort((a, b) => Number(a.split('-').pop()) - Number(b.split('-').pop())));
});

test('the newest match of a rule is listed even when there is only room for one of each', async () => {
  const rules = Array.from({ length: 5000 }, (_, n) => matches(`rule${n}`, 3)).flat();
  putFindings('yara', rules);
  await aggregate(succeeded());
  expect(ids(summary().findings.critical)).toContain('rule4999-2');
});

test('one noisy rule does not fill the top findings', async () => {
  putFindings('yara', [...matches('noisy', 40), ['implant', 'real', 'critical']]);
  await aggregate(succeeded());
  const top = ids(summary().topFindings);
  expect(top).toHaveLength(10);
  expect(top).toEqual(expect.arrayContaining(['implant', 'clamav', 'evidence-miner', 'log2timeline']));
});

test('one tool with many noisy rules does not fill the top findings', async () => {
  putFindings('yara', Array.from({ length: 40 }, (_, n) => matches(`noisy${n}`, 2)).flat());
  await aggregate(succeeded());
  expect(ids(summary().topFindings)).toEqual(
    expect.arrayContaining(['clamav', 'evidence-miner', 'log2timeline'])
  );
});

test('a rule with the same name in another rule file does not push a finding out of the summary', async () => {
  const finding = (id: string, ruleId: string) => ({
    id, type: 'malware', severity: 'high', title: id, ruleName: 'webshell', ruleId,
  });
  const decoys = (from: number) => Array.from({ length: 500 }, (_, n) => finding(`decoy${from + n}`, 'b/web.yar'));
  bucket['cases/case-1/yara/results.json'] = JSON.stringify(
    resultsOf('yara', [...decoys(0), finding('implant', 'a/web.yar'), ...decoys(500)])
  );
  await aggregate(succeeded());
  expect(ids(summary().findings.high)).toContain('implant');
  expect(ids(summary().topFindings)).toContain('implant');
});

test('a tool whose results cannot be processed counts as failed', async () => {
  bucket['cases/case-1/yara/results.json'] = JSON.stringify({ ...resultsOf('yara', []), findings: undefined });
  expect((await aggregate(succeeded())).status).toBe('failed');
});

test('records the hash of the exact bytes that it read from each tool', async () => {
  // The byte 0xff is not valid UTF-8, so a hash of the decoded text would not match the file
  const key = 'cases/case-1/yara/results.json';
  const [before, after] = JSON.stringify({ ...resultsOf('yara', []), toolVersion: '|' }).split('|');
  bucket[key] = Buffer.concat([Buffer.from(before), Buffer.from([0xff]), Buffer.from(after)]);
  delete bucket['cases/case-1/clamav/results.json'];
  bucket['cases/case-1/log2timeline/results.json'] = '{"status":"succ';
  expect((await aggregate(succeeded())).status).toBe('failed');

  const [yara, clamav, , log2timeline] = summary().tools;
  expect(yara).toMatchObject({ status: 'success', resultsSha256: sha256(bucket[key]) });
  expect(clamav).not.toHaveProperty('resultsSha256');
  // Results that cannot be used are still what the summary is based on
  expect(log2timeline).toMatchObject({
    status: 'failed',
    resultsUri: 's3://evidence/cases/case-1/log2timeline/results.json',
    resultsSha256: sha256('{"status":"succ'),
  });
});

test('records what was analyzed and by which execution', async () => {
  const snapshot = { volumeId: 'vol-1', volumeSize: 8, encrypted: true, ownerId: '222222222222' };
  const execution = { arn: 'arn:aws:states:us-east-1:111111111111:execution:workflow:run', startTime: '2026-01-02T03:04:05Z' };
  await aggregate(succeeded(), { snapshot, execution });
  expect(summary()).toMatchObject({ snapshotId: 'snap-1', snapshot, execution });
});

test('returns the hash of the summary, so that a later change to it can be noticed', async () => {
  const { summarySha256 } = await aggregate(succeeded());
  expect(summarySha256).toBe(sha256(bucket['cases/case-1/summary.json']));
});

test('records which image and signatures produced the results of a tool, if it says so', async () => {
  const image = '111111111111.dkr.ecr.us-east-1.amazonaws.com/snapshot-sleuth/yara:latest';
  const imageId = `sha256:${'0'.repeat(64)}`;
  bucket['cases/case-1/yara/results.json'] = JSON.stringify({
    ...resultsOf('yara', []), signatureVersion: '2026.12.1',
    // The tools write the keys of their metadata in snake_case
    metadata: { image, image_id: imageId, rules: 3 },
  });
  expect((await aggregate(succeeded())).status).toBe('completed');
  const [yara, clamav] = summary().tools;
  expect(yara).toMatchObject({ image, imageId, signatureVersion: '2026.12.1' });
  expect(yara).not.toHaveProperty('rules');
  for (const key of ['image', 'imageId', 'signatureVersion']) expect(clamav).not.toHaveProperty(key);
});

/** What the summary says about a tool whose task failed with an error */
async function reasonFor(error?: object): Promise<string> {
  await aggregate([{ toolName: 'yara', status: 'failed', error }, ...succeeded().slice(1)]);
  return summary().tools.find((t: any) => t.toolName === 'yara').error;
}

test('says why a task failed', async () => {
  expect(await reasonFor({ Error: 'States.Timeout' })).toBe('States.Timeout');
  expect(await reasonFor({ Error: 'ECS.AmazonECSException', Cause: 'Capacity is unavailable' })).toBe(
    'ECS.AmazonECSException: Capacity is unavailable'
  );
  for (const { error } of summary().tools.slice(1)) expect(error).toBeUndefined();
});

test('picks the reason out of the long description of a task that ECS stopped', async () => {
  const task = (details: object) => ({
    Error: 'States.TaskFailed',
    Cause: JSON.stringify({ Attachments: [{ Details: 'x'.repeat(5_000) }], ...details }),
  });
  expect(
    await reasonFor(
      task({
        Containers: [{ Name: 'yara', ExitCode: 1 }],
        StoppedReason: 'Essential container in task exited',
      })
    )
  ).toBe('States.TaskFailed: Essential container in task exited (yara: exit code 1)');
  expect(
    await reasonFor(
      task({
        Containers: [{ Name: 'yara', ExitCode: 137, Reason: 'OutOfMemoryError: container killed' }],
        StoppedReason: 'Essential container in task exited',
      })
    )
  ).toBe('States.TaskFailed: Essential container in task exited (yara: exit code 137, OutOfMemoryError: container killed)');
  // The volume could not be attached, so no container ran
  expect(
    await reasonFor(task({ Containers: [{ Name: 'yara' }], StoppedReason: 'ResourceInitializationError: wrong fs type' }))
  ).toBe('States.TaskFailed: ResourceInitializationError: wrong fs type');
});

test('limits the length of a reason, whose text can come from the evidence disk', async () => {
  const reason = await reasonFor({ Error: 'States.TaskFailed', Cause: 'x'.repeat(30_000) });
  expect(reason).toStartWith('States.TaskFailed: xxx');
  expect(reason.length).toBeLessThan(1_100);
  bucket['cases/case-1/clamav/results.json'] = `{"findings": ${'y'.repeat(30_000)}`;
  await aggregate(succeeded());
  const { error } = summary().tools.find((t: any) => t.toolName === 'clamav');
  expect(error.length).toBeGreaterThan(0);
  expect(error.length).toBeLessThan(1_100);
});

test.each([
  ['whose results are missing', () => delete bucket['cases/case-1/clamav/results.json'], 'missing'],
  ['that reports its own failure', () => putResult('clamav', 'failed'), 'status "failed"'],
  ['with an unknown status', () => putResult('clamav', 'garbled'), 'status "garbled"'],
])('says why a tool %s counts as failed although its task succeeded', async (_, change, expected) => {
  change();
  await aggregate(succeeded());
  expect(summary().tools.find((t: any) => t.toolName === 'clamav')).toMatchObject({
    status: 'failed',
    error: expect.stringContaining(expected),
  });
});

test.each([{ toolName: 'clamav' }, { caseId: 'case-2' }, { snapshotId: 'snap-2' }, { caseId: undefined }])(
  'the results of something else do not stand for a tool: %p',
  async (fields) => {
    bucket['cases/case-1/yara/results.json'] = JSON.stringify({ ...resultsOf('yara', []), ...fields });
    expect((await aggregate(succeeded())).status).toBe('failed');
    expect(summary().tools[0].error).toContain('another tool, case or snapshot');
  }
);

test('a tool is partial if its results lack findings that it counted', async () => {
  putStatistics('success', { errorsCount: 0, findingsCount: 7 });
  expect(await aggregate(succeeded())).toMatchObject({ status: 'partial', totalFindings: 4 });
  expect(summary().tools[0].error).toContain('counted 7 findings, but lists 1');
});

/** Store results of YARA with this status and these statistics */
function putStatistics(status: string, statistics: unknown) {
  const key = 'cases/case-1/yara/results.json';
  bucket[key] = JSON.stringify({ ...JSON.parse(String(bucket[key])), status, statistics });
}

test.each([[undefined], [null], [{}], ['x'], [[]], [{ errorsCount: null }], [{ errorsCount: '' }], [{ errors_count: 3 }]])(
  'a success is not complete if the tool did not record that there were no errors: %p',
  async (statistics) => {
    putStatistics('success', statistics);
    expect((await aggregate(succeeded())).status).toBe('partial');
  }
);

test.each([
  ['success', { errorsCount: 2 }, 'errors: 2'],
  ['partial', { errorsCount: 2 }, 'errors: 2'],
  ['success', {}, 'errors: unknown'],
])('says why a tool is partial: %s, %p', async (status, statistics, reason) => {
  putStatistics(status, statistics);
  await aggregate(succeeded());
  const [yara, clamav] = summary().tools;
  expect(yara.status).toBe('partial');
  expect(yara.error).toContain(`status "${status}"`);
  expect(yara.error).toContain(reason);
  expect(clamav).not.toHaveProperty('error');
});

test('a completed case says what was examined, what was not, and that zero findings are no proof', async () => {
  for (const tool of TOOLS) bucket[`cases/case-1/${tool}/results.json`] = JSON.stringify(resultsOf(tool, []));
  expect((await aggregate(succeeded())).status).toBe('completed');
  const { coverage, totalFindings } = summary();
  expect(totalFindings).toBe(0);
  expect(coverage.note).toContain('does not mean that the disk is clean');
  for (const tool of TOOLS) expect(coverage.examined.filter((text: string) => text.startsWith(`${tool}: `))).toHaveLength(1);
  expect(coverage.notExamined.join()).toContain('memory');
});

test('what a tool should have examined counts as such only if it did', async () => {
  putResult('yara', 'partial');
  putResult('clamav', 'failed');
  await aggregate(succeeded());
  const { examined, notExamined } = summary().coverage;
  expect(examined.find((text: string) => text.startsWith('yara: '))).toContain('only in part');
  expect(examined.join()).not.toContain('clamav');
  expect(notExamined[0]).toStartWith('clamav: ');
});
