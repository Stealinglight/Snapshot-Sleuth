/**
 * Snapshot validation handler
 */
import { Handler } from 'aws-lambda';
import { EC2Client, DescribeSnapshotsCommand } from '@aws-sdk/client-ec2';
import { createLogger } from '@snapshot-sleuth/shared';

const logger = createLogger();
const ec2 = new EC2Client({});

/**
 * Filesystems ECS can mount from a snapshot. A type that does not match the snapshot,
 * or a snapshot of a partitioned disk, stops the forensic tasks from starting.
 */
const FILESYSTEM_TYPES = ['xfs', 'ext4', 'ext3'] as const;
export type FilesystemType = (typeof FILESYSTEM_TYPES)[number];

export interface ValidateSnapshotEvent {
  snapshotId: string;
  /** Must be the region the stack runs in, which is the only one the workflow uses */
  region: string;
  /** Filesystem on the snapshot (default: xfs) */
  filesystemType?: string;
}

export interface ValidateSnapshotResult {
  snapshotId: string;
  region: string;
  validated: boolean;
  filesystemType: FilesystemType;
  snapshot: SnapshotDetails;
}

/** What EC2 says about the snapshot. Details that it does not give are left out. */
export interface SnapshotDetails {
  volumeId?: string;
  /** In GiB */
  volumeSize?: number;
  encrypted?: boolean;
  kmsKeyId?: string;
  description?: string;
  startTime?: string;
  /** Account that owns the snapshot */
  ownerId?: string;
}

function parseFilesystemType(value: string = 'xfs'): FilesystemType {
  const type = FILESYSTEM_TYPES.find((t) => t === value);
  if (!type) {
    throw new Error(`Unsupported filesystemType "${value}": use ${FILESYSTEM_TYPES.join(', ')}`);
  }
  return type;
}

function checkRegion(region: unknown): void {
  const ownRegion = process.env.AWS_REGION; // Set by Lambda
  if (region !== ownRegion) {
    throw new Error(
      `region must be "${ownRegion}", where this stack runs, but it is ${JSON.stringify(region) ?? 'missing'}`
    );
  }
}

/** Without a valid ID, EC2 returns snapshots that nobody asked for */
function checkSnapshotId(id: unknown): void {
  if (typeof id !== 'string' || !/^snap-([0-9a-f]{8}|[0-9a-f]{17})$/.test(id)) {
    throw new Error(
      `snapshotId must be "snap-" and 8 or 17 hexadecimal digits, but it is ${JSON.stringify(id) ?? 'missing'}`
    );
  }
}

export const handler: Handler<ValidateSnapshotEvent, ValidateSnapshotResult> = async (
  event
) => {
  logger.info('Validating snapshot', { snapshotId: event.snapshotId });

  try {
    checkRegion(event.region);
    checkSnapshotId(event.snapshotId);
    const filesystemType = parseFilesystemType(event.filesystemType);

    const command = new DescribeSnapshotsCommand({
      SnapshotIds: [event.snapshotId],
    });

    const response = await ec2.send(command);

    const snapshot = response.Snapshots?.find((s) => s.SnapshotId === event.snapshotId);
    if (!snapshot) {
      throw new Error(`Snapshot ${event.snapshotId} not found`);
    }

    logger.info('Snapshot validated successfully', {
      snapshotId: event.snapshotId,
      volumeId: snapshot.VolumeId,
    });

    return {
      snapshotId: event.snapshotId,
      region: event.region,
      validated: true,
      filesystemType,
      snapshot: {
        volumeId: snapshot.VolumeId,
        volumeSize: snapshot.VolumeSize,
        encrypted: snapshot.Encrypted,
        kmsKeyId: snapshot.KmsKeyId,
        description: snapshot.Description,
        startTime: snapshot.StartTime?.toISOString(),
        ownerId: snapshot.OwnerId,
      },
    };
  } catch (error) {
    logger.error('Failed to validate snapshot', {
      snapshotId: event.snapshotId,
      error: error instanceof Error ? error.message : String(error),
    });
    throw error;
  }
};
