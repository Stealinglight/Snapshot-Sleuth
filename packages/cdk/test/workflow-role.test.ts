import { expect, test } from 'bun:test';
import { synthesize } from './helpers';

const { main } = synthesize();

test('the workflow cannot change the protection of running tasks', () => {
  expect(JSON.stringify(main.findResources('AWS::IAM::Policy'))).not.toContain('TaskProtection');
});
