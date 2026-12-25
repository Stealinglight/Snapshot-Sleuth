import { expect, test } from 'bun:test';
import * as lambdaTs from '@snapshot-sleuth/lambda-ts/src/handlers';
import { synthesize } from './helpers';

/* eslint-disable @typescript-eslint/no-explicit-any */

const { main } = synthesize();
const functions: any[] = Object.values(main.findResources('AWS::Lambda::Function'));

test.each(functions.map((f): [string, any] => [f.Properties.FunctionName ?? f.Properties.Description, f.Properties]))(
  '%s runs on a Node.js version that Lambda still patches',
  (_, { Runtime }) => {
    // AWS supports Node.js 24 until April 2028
    expect(Number(/^nodejs(\d+)\.x$/.exec(Runtime)?.[1])).toBeGreaterThanOrEqual(24);
  }
);

test('no handler takes a callback, which Node.js 24 on Lambda does not support', () => {
  const handlers = Object.values(lambdaTs);
  expect(handlers).toHaveLength(3);
  for (const handler of handlers) expect(handler.length).toBeLessThan(3);
});
