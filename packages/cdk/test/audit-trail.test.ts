import { expect, test } from 'bun:test';
import { synthesize } from './helpers';

/* eslint-disable @typescript-eslint/no-explicit-any */

const { main } = synthesize();
const [trail]: any[] = Object.values(main.findResources('AWS::CloudTrail::Trail'));

test.each(['evidence', 'signatures'])('the trail records who read, wrote or deleted %s objects', (purpose) => {
  const [bucketId] = Object.entries(main.findResources('AWS::S3::Bucket')).find(([, b]: any) =>
    b.Properties.BucketName.includes(`-${purpose}-`)
  )!;
  const selector = trail.Properties.EventSelectors.find((s: any) =>
    JSON.stringify(s.DataResources ?? []).includes(`"${bucketId}"`)
  );
  expect(selector?.ReadWriteType).toBe('All');
  expect(selector.DataResources[0].Type).toBe('AWS::S3::Object');
  // An ARN that ends in a slash stands for all objects of the bucket
  expect(selector.DataResources[0].Values).toContainEqual({
    'Fn::Join': ['', [{ 'Fn::GetAtt': [bucketId, 'Arn'] }, '/']],
  });
});

test('management events are recorded once', () => {
  const selectors = trail.Properties.EventSelectors.filter((s: any) => s.IncludeManagementEvents !== false);
  expect(selectors).toHaveLength(1);
});
