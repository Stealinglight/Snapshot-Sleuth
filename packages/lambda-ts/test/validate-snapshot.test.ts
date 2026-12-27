import { afterEach, beforeEach, expect, spyOn, test } from 'bun:test';
import { EC2Client } from '@aws-sdk/client-ec2';
import { handler } from '../src/handlers/validate-snapshot';

/* eslint-disable @typescript-eslint/no-explicit-any */

let send: any;
beforeEach(() => {
  process.env.AWS_REGION = 'us-east-1'; // Lambda sets this to the region it runs in
  send = spyOn(EC2Client.prototype, 'send').mockImplementation((async () => ({
    Snapshots: [{ SnapshotId: 'snap-0123456789abcdef0', VolumeId: 'vol-1', VolumeSize: 8, Encrypted: true }],
  })) as any);
});
afterEach(() => send.mockRestore());

const validate = (extra: object = {}): any =>
  handler({ snapshotId: 'snap-0123456789abcdef0', region: 'us-east-1', ...extra } as any, {} as any, () => {});

test('passes on the filesystem type that ECS needs to mount the volume', async () => {
  expect((await validate({ filesystemType: 'ext4' })).filesystemType).toBe('ext4');
});

test('defaults the filesystem type to xfs, as ECS does', async () => {
  expect((await validate()).filesystemType).toBe('xfs');
});

test('rejects a filesystem ECS cannot mount, before any task starts', async () => {
  expect(validate({ filesystemType: 'ntfs' })).rejects.toThrow('filesystemType');
});

test.each([['us-west-2', '"us-west-2"'], [undefined, 'missing'], [['us-east-1'], '["us-east-1"]']])(
  'refuses region %p, because the workflow only finds snapshots in its own',
  async (region, named) => {
    await expect(validate({ region })).rejects.toThrow(
      `region must be "us-east-1", where this stack runs, but it is ${named}`
    );
    expect(send).not.toHaveBeenCalled();
  }
);

test.each([
  [null], [undefined], [''], ['snap-'], ['vol-0123456789abcdef0'], ['snap-0123456789abcdef'],
  ['snap-0123456789ABCDEF0'], ['snap-0123456789abcdef0\n'], [['snap-0123456789abcdef0']],
])('refuses snapshot ID %p without asking EC2, which would list others', async (snapshotId) => {
  await expect(validate({ snapshotId })).rejects.toThrow('snapshotId must be');
  expect(send).not.toHaveBeenCalled();
});

test('accepts the short form of older snapshot IDs', async () => {
  send.mockImplementation(async () => ({ Snapshots: [{ SnapshotId: 'snap-1234abcd', VolumeId: 'vol-1' }] }));
  expect((await validate({ snapshotId: 'snap-1234abcd' })).snapshotId).toBe('snap-1234abcd');
});

test.each([
  ['no snapshot', []],
  ['another snapshot', [{ SnapshotId: 'snap-fedcba98765432100', VolumeId: 'vol-2' }]],
])('fails if EC2 returns %s', async (_, Snapshots) => {
  send.mockImplementation(async () => ({ Snapshots }));
  await expect(validate()).rejects.toThrow('Snapshot snap-0123456789abcdef0 not found');
});

test('reports the details that identify the snapshot', async () => {
  const details = { VolumeId: 'vol-1', VolumeSize: 8, Encrypted: true, OwnerId: '222222222222' };
  send.mockImplementation(async () => ({
    Snapshots: [{ SnapshotId: 'snap-0123456789abcdef0', StartTime: new Date('2026-01-02T03:04:05Z'), ...details }],
  }));
  expect((await validate()).snapshot).toMatchObject({
    volumeId: 'vol-1',
    volumeSize: 8,
    encrypted: true,
    ownerId: '222222222222',
    startTime: '2026-01-02T03:04:05.000Z',
  });
});

test('does not make up details that EC2 did not give', async () => {
  send.mockImplementation(async () => ({ Snapshots: [{ SnapshotId: 'snap-0123456789abcdef0' }] }));
  expect(JSON.parse(JSON.stringify((await validate()).snapshot))).toEqual({});
});
