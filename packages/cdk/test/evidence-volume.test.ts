import { expect, test } from 'bun:test';
import { synthesize, toolTasks } from './helpers';

/* eslint-disable @typescript-eslint/no-explicit-any */

const { main, fargate, asl } = synthesize();
const TOOLS = ['yara', 'clamav', 'evidence-miner', 'log2timeline'];

function statements(template: any, type: string): any[] {
  return Object.values(template.findResources(type)).flatMap(
    (p: any) => p.Properties.PolicyDocument.Statement
  );
}

test('task definitions leave the evidence volume to be configured at launch', () => {
  const definitions: any[] = Object.values(fargate.findResources('AWS::ECS::TaskDefinition'));
  expect(definitions).toHaveLength(TOOLS.length);
  for (const definition of definitions) {
    expect(definition.Properties.Volumes).toEqual([{ Name: 'evidence', ConfiguredAtLaunch: true }]);
    expect(definition.Properties.ContainerDefinitions[0].MountPoints).toEqual([
      { SourceVolume: 'evidence', ContainerPath: '/mnt/evidence', ReadOnly: true },
    ]);
  }
});

test.each(TOOLS)('%s gets a volume made from the snapshot under investigation', (tool) => {
  const [volume, ...others] = toolTasks(asl)[tool].Parameters.VolumeConfigurations ?? [];
  expect(others).toHaveLength(0);
  expect(volume.Name).toBe('evidence');
  expect(volume.ManagedEBSVolume).toMatchObject({
    'SnapshotId.$': '$.snapshotId',
    'FilesystemType.$': '$.validation.Payload.filesystemType',
    Encrypted: true,
    KmsKeyId: '<token>',
    RoleArn: '<token>',
    TerminationPolicy: { DeleteOnTermination: true },
  });
});

test('ECS has a role that can create the volumes and use the encryption key', () => {
  const roles = Object.entries(fargate.findResources('AWS::IAM::Role')).filter(([, role]: any) =>
    JSON.stringify(role.Properties.AssumeRolePolicyDocument).includes('"ecs.amazonaws.com"')
  );
  expect(roles).toHaveLength(1);
  expect(JSON.stringify(roles[0])).toContain('AmazonECSInfrastructureRolePolicyForVolumes');

  const grants = statements(fargate, 'AWS::IAM::Policy').filter((s) =>
    [s.Action].flat().includes('kms:CreateGrant')
  );
  expect(grants).toHaveLength(1);
  expect(grants[0].Condition.Bool).toEqual({ 'kms:GrantIsForAWSResource': 'true' });
  expect(grants[0].Resource).not.toBe('*');
});

test('the workflow may pass that role to ECS and nothing else', () => {
  const passes = statements(main, 'AWS::IAM::Policy').filter(
    (s) =>
      [s.Action].flat().includes('iam:PassRole') &&
      s.Condition?.StringEquals?.['iam:PassedToService'] === 'ecs.amazonaws.com'
  );
  expect(passes).toHaveLength(1);
  expect(JSON.stringify(passes[0].Resource)).toContain('InfrastructureRole');
});
