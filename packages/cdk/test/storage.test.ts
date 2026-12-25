import { expect, test } from 'bun:test';
import { synthesize } from './helpers';

/* eslint-disable @typescript-eslint/no-explicit-any */

const { main } = synthesize();

test('no bucket accepts requests from web pages', () => {
  const buckets: any[] = Object.values(main.findResources('AWS::S3::Bucket'));
  expect(buckets.filter((b) => b.Properties.CorsConfiguration).map((b) => b.Properties.BucketName)).toEqual([]);
});
