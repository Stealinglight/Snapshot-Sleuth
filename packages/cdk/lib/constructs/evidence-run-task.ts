/**
 * ECS RunTask state that mounts a volume created from the snapshot under investigation
 */
import * as iam from 'aws-cdk-lib/aws-iam';
import * as kms from 'aws-cdk-lib/aws-kms';
import * as stepfunctions from 'aws-cdk-lib/aws-stepfunctions';
import * as tasks from 'aws-cdk-lib/aws-stepfunctions-tasks';
import { Construct } from 'constructs';

export interface EvidenceVolume {
  /** Name of the task definition volume, which must be configured at launch */
  name: string;
  /** State path of the snapshot ID, for example `$.snapshotId` */
  snapshotIdPath: string;
  /** State path of the snapshot's filesystem type; ECS cannot start the task if it is wrong */
  filesystemTypePath: string;
  /** State path of the case ID, used to tag the volume */
  caseIdPath: string;
  /** Role that ECS uses to create, attach and delete the volume */
  infrastructureRole: iam.IRole;
  /** Key that encrypts the volume */
  kmsKey: kms.IKey;
}

export interface EvidenceRunTaskProps extends tasks.EcsRunTaskProps {
  evidenceVolume: EvidenceVolume;
}

/**
 * EcsRunTask has no option for ECS-managed EBS volumes, so this adds them to the rendered state.
 * ECS creates one volume per task from the snapshot and deletes it when the task ends.
 */
export class EvidenceRunTask extends tasks.EcsRunTask {
  private readonly evidenceVolume: EvidenceVolume;

  constructor(scope: Construct, id: string, props: EvidenceRunTaskProps) {
    super(scope, id, props);
    this.evidenceVolume = props.evidenceVolume;
  }

  public toStateJson(topLevelQueryLanguage?: stepfunctions.QueryLanguage): object {
    const state = super.toStateJson(topLevelQueryLanguage) as { Parameters: object };
    const volume = this.evidenceVolume;
    return {
      ...state,
      Parameters: {
        ...state.Parameters,
        VolumeConfigurations: [
          {
            Name: volume.name,
            ManagedEBSVolume: {
              'SnapshotId.$': volume.snapshotIdPath,
              'FilesystemType.$': volume.filesystemTypePath,
              VolumeType: 'gp3',
              Encrypted: true,
              KmsKeyId: volume.kmsKey.keyArn,
              RoleArn: volume.infrastructureRole.roleArn,
              TerminationPolicy: { DeleteOnTermination: true },
              TagSpecifications: [
                {
                  ResourceType: 'volume',
                  Tags: [
                    { Key: 'CaseId', 'Value.$': volume.caseIdPath },
                    { Key: 'SnapshotId', 'Value.$': volume.snapshotIdPath },
                    { Key: 'Purpose', Value: 'ForensicAnalysis' },
                  ],
                },
              ],
            },
          },
        ],
      },
    };
  }

  protected whenBoundToGraph(graph: stepfunctions.StateGraph): void {
    super.whenBoundToGraph(graph);
    graph.registerPolicyStatement(
      new iam.PolicyStatement({
        actions: ['iam:PassRole'],
        resources: [this.evidenceVolume.infrastructureRole.roleArn],
        conditions: { StringEquals: { 'iam:PassedToService': 'ecs.amazonaws.com' } },
      })
    );
  }
}
