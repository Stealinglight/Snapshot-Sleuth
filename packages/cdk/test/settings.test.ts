import { expect, test } from 'bun:test';
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/* eslint-disable @typescript-eslint/no-explicit-any */

/** Synthesize the app as the CDK CLI does, with settings from the environment or from `-c` options */
function synthesizeWith(variables: Record<string, string>, context: Record<string, unknown> = {}) {
  const outdir = mkdtempSync(join(tmpdir(), 'snapshot-sleuth-settings-'));
  try {
    const { exitCode, stderr } = Bun.spawnSync(['bun', 'bin/app.ts'], {
      cwd: join(import.meta.dir, '..'),
      env: {
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        CDK_OUTDIR: outdir,
        CDK_CONTEXT_JSON: JSON.stringify({ 'aws:cdk:bundling-stacks': [], ...context }),
        // Empty, so that Bun does not take them from a developer's own settings file
        AWS_REGION: '',
        ENVIRONMENT: '',
        PROJECT_NAME: '',
        ALARM_EMAIL: '',
        ...variables,
      },
    });
    expect(exitCode, stderr.toString()).toBe(0);

    const read = (file: string) => JSON.parse(readFileSync(join(outdir, file), 'utf8'));
    const [stack] = readdirSync(outdir)
      .filter((file) => file.endsWith('.template.json') && !file.includes('nested'))
      .map((file) => file.replace('.template.json', ''));
    const resources: any[] = Object.values(read(`${stack}.template.json`).Resources);
    // Newer CDK versions store the messages in a file of their own
    const artifact = read('manifest.json').artifacts[stack];
    const messages: any = artifact.additionalMetadataFile
      ? read(artifact.additionalMetadataFile)
      : artifact.metadata;
    return {
      stack,
      recipients: resources
        .filter((r) => r.Type === 'AWS::SNS::Subscription')
        .map((r) => [r.Properties.Protocol, r.Properties.Endpoint]),
      warnings: Object.values<any[]>(messages ?? {})
        .flat()
        .filter((m) => m.type === 'aws:cdk:warning')
        .map((m) => m.data),
    };
  } finally {
    rmSync(outdir, { recursive: true, force: true });
  }
}

const ALARM_EMAIL = 'security@example.com';

test('the settings that the deployment guide lists are used', () => {
  const { stack, recipients, warnings } = synthesizeWith({
    ENVIRONMENT: 'production',
    PROJECT_NAME: 'forensics',
    ALARM_EMAIL,
  });
  expect(stack).toBe('forensics-production');
  expect(recipients).toEqual([['email', ALARM_EMAIL]]);
  expect(warnings.join()).not.toContain('ALARM_EMAIL');
}, 60_000);

test('an option of the CDK command overrides the environment', () => {
  const { stack, recipients } = synthesizeWith(
    { ENVIRONMENT: 'production', ALARM_EMAIL },
    { environment: 'staging', alarmEmail: 'other@example.com' }
  );
  expect(stack).toBe('snapshot-sleuth-staging');
  expect(recipients).toEqual([['email', 'other@example.com']]);
}, 60_000);

test('a stack whose notifications reach nobody comes with a warning', () => {
  const { stack, recipients, warnings } = synthesizeWith({});
  expect(stack).toBe('snapshot-sleuth-development');
  expect(recipients).toEqual([]);
  expect(warnings.filter((w) => w.includes('ALARM_EMAIL'))).toHaveLength(1);
}, 60_000);

test.each([
  [{ ENVIRONMENT: 'production' }, 'snapshot-sleuth-production'],
  [{ PROJECT_NAME: 'forensics' }, 'forensics-development'],
])('settings that name another stack than earlier versions come with a warning: %p', (variables, name) => {
  const { stack, warnings } = synthesizeWith({ ALARM_EMAIL, ...variables });
  expect(stack).toBe(name);
  const [warning, ...others] = warnings.filter((w) => w.includes('second stack'));
  expect(others).toEqual([]);
  expect(warning).toContain(name);
  expect(warning).toContain('snapshot-sleuth-development');
  // They did use the options of the command, and the names of the repositories lack the environment
  expect(warning).toContain('Without -c options');
  expect(warning).toContain('or fail if both have the same PROJECT_NAME in the same account and region');
}, 60_000);

test.each([
  [{}, 'ENVIRONMENT and PROJECT_NAME'],
  [{ ENVIRONMENT: 'development' }, 'PROJECT_NAME'],
])('a name that nobody chose comes with a warning, such as in a fresh checkout: %p', (variables, missing) => {
  const { stack, warnings } = synthesizeWith({ ALARM_EMAIL, CDK_DEFAULT_REGION: 'eu-west-1', ...variables });
  expect(stack).toBe('snapshot-sleuth-development');
  const [warning] = warnings.filter((w) => w.includes('second stack'));
  expect(warning).toContain(`${missing} not set`);
  expect(warning).toContain('eu-west-1');
}, 60_000);

test.each([
  ['eu-west-1', 'us-east-1', 1],
  ['eu-west-1', 'eu-west-1', 0],
  ['', 'us-east-1', 0],
])('a region that the CDK command does not use comes with a warning: %p, %p', (AWS_REGION, CDK_DEFAULT_REGION, count) => {
  // The CDK command reads the region from its own environment, but not from the settings file
  const { warnings } = synthesizeWith({ ALARM_EMAIL, AWS_REGION, CDK_DEFAULT_REGION });
  expect(warnings.filter((w) => w.includes('AWS_REGION'))).toHaveLength(count);
}, 60_000);

test('the stack of earlier versions comes without a warning', () => {
  const { warnings } = synthesizeWith({ ALARM_EMAIL, ENVIRONMENT: 'development', PROJECT_NAME: 'snapshot-sleuth' });
  expect(warnings.join()).not.toContain('second stack');
}, 60_000);
