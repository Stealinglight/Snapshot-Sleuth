import { expect, test } from 'bun:test';
import { synthesize } from './helpers';

const { main, asl } = synthesize();

test('the workflow creates no volume of its own that a failure could leave behind', () => {
  const states = Object.keys(asl.States);
  expect(states).not.toContain('CreateEBSVolume');
  expect(states).not.toContain('CleanupVolume');
  expect(JSON.stringify(asl)).not.toContain('$.volume.');
});

test('no Lambda can create or delete EBS volumes', () => {
  const policies = JSON.stringify(main.findResources('AWS::IAM::Policy'));
  expect(policies).not.toContain('ec2:CreateVolume');
  expect(policies).not.toContain('ec2:DeleteVolume');
});
