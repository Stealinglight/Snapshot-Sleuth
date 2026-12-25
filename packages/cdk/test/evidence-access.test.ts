import { expect, test } from 'bun:test';
import { synthesize } from './helpers';

/* eslint-disable @typescript-eslint/no-explicit-any */

const { main, fargate } = synthesize();

/** The statements of the policies attached to a role, given the start of its logical ID */
function statementsOf(template: any, role: string): any[] {
  return Object.values(template.findResources('AWS::IAM::Policy'))
    .filter((p: any) => p.Properties.Roles.some((r: any) => r.Ref.startsWith(role)))
    .flatMap((p: any) => p.Properties.PolicyDocument.Statement);
}

/** The ARN that a statement names, with CloudFormation tokens flattened to `<token>` */
const arn = (resource: any): string =>
  typeof resource === 'string' ? resource : (resource['Fn::Join']?.[1] ?? [resource])
    .map((part: unknown) => (typeof part === 'string' ? part : '<token>'))
    .join('');

const allowed = (statements: any[], service: string) =>
  statements
    .filter((s) => [s.Action].flat().some((a: string) => a.startsWith(`${service}:`)))
    .flatMap((s) => [s.Action].flat().map((action: string) => [action, [s.Resource].flat().map(arn)]));

test('the aggregator can read results and write the summary, but not delete anything', () => {
  const statements = statementsOf(main, 'AggregateResultsFn');
  expect(allowed(statements, 's3')).toEqual([
    ['s3:GetObject', ['<token>/cases/*']],
    ['s3:PutObject', ['<token>/cases/*/summary.json']],
    // Without this, S3 reports missing results as "access denied"
    ['s3:ListBucket', ['<token>']],
  ]);
  expect(allowed(statements, 'kms')).toEqual([
    ['kms:Decrypt', ['<token>']],
    ['kms:GenerateDataKey', ['<token>']],
  ]);
});

test.each(['yara', 'clamav', 'evidence-miner', 'log2timeline'])(
  'an exploited %s task can only write results of that tool, and only send events to the default bus',
  (tool) => {
    const statements = statementsOf(fargate, `${tool.replace('-', '')}TaskRole`);
    const writes = allowed(statements, 's3').filter(([action]) => !/^s3:(Get|List)/.test(action));
    expect(writes).toEqual([['s3:PutObject', [`<token>/cases/*/${tool}/*`]]]);
    expect(allowed(statements, 'events')).toEqual([
      ['events:PutEvents', ['arn:<token>:events:us-east-1:111111111111:event-bus/default']],
    ]);
  }
);

test.each(['yara', 'clamav', 'evidence-miner', 'log2timeline'])(
  'the %s task has no rights that the tool does not use',
  (tool) => {
    const statements = statementsOf(fargate, `${tool.replace('-', '')}TaskRole`);
    // Only these tools download rules or virus definitions
    const signatures = ['yara', 'clamav'].includes(tool) ? ['s3:GetObject', 's3:ListBucket'] : [];
    expect(statements.flatMap((s) => [s.Action].flat()).sort()).toEqual(
      ['events:PutEvents', 'kms:Decrypt', 'kms:GenerateDataKey', 's3:PutObject', ...signatures].sort()
    );
  }
);
