/**
 * Main Snapshot Sleuth stack
 *
 * Orchestrates the forensic analysis workflow using Step Functions
 * with Fargate tasks for each forensic tool.
 */
import * as cdk from 'aws-cdk-lib';
import * as stepfunctions from 'aws-cdk-lib/aws-stepfunctions';
import * as tasks from 'aws-cdk-lib/aws-stepfunctions-tasks';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as lambdaNode from 'aws-cdk-lib/aws-lambda-nodejs';
import * as ecs from 'aws-cdk-lib/aws-ecs';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as kms from 'aws-cdk-lib/aws-kms';
import * as cloudtrail from 'aws-cdk-lib/aws-cloudtrail';
import { Construct } from 'constructs';
import { StorageConstruct, MonitoringConstruct, EvidenceRunTask } from '../constructs';
import { FargateForensicsStack, DEFAULT_TOOL_CONFIGS, EVIDENCE_VOLUME } from './fargate-forensics-stack';
import { ForensicsVpcStack } from './forensics-vpc-stack';

/** Limit for the whole workflow */
const WORKFLOW_LIMIT_HOURS = 6;
/** Time for all attempts of one tool; the rest is for the other steps and retry delays */
const TOOL_ATTEMPTS_MINUTES = 330;

export interface SnapshotSleuthStackProps extends cdk.StackProps {
  /**
   * Optional: Existing VPC stack to use
   * If not provided, creates a new one
   */
  vpcStack?: ForensicsVpcStack;

  /**
   * Optional: Existing Fargate stack to use
   * If not provided, creates a new one
   */
  fargateStack?: FargateForensicsStack;
}

export class SnapshotSleuthStack extends cdk.Stack {
  public readonly stateMachine: stepfunctions.StateMachine;
  public readonly storage: StorageConstruct;
  public readonly monitoring: MonitoringConstruct;

  constructor(scope: Construct, id: string, props?: SnapshotSleuthStackProps) {
    super(scope, id, props);

    const environment = this.node.tryGetContext('environment') || 'development';
    const projectName = this.node.tryGetContext('projectName') || 'snapshot-sleuth';

    // Create KMS key for encryption
    const encryptionKey = new kms.Key(this, 'EncryptionKey', {
      description: `${projectName} encryption key`,
      enableKeyRotation: true,
      removalPolicy: cdk.RemovalPolicy.RETAIN,
    });

    // Create storage resources
    this.storage = new StorageConstruct(this, 'Storage', {
      bucketPrefix: projectName,
      environment,
      kmsKey: encryptionKey,
    });

    // Create monitoring resources
    this.monitoring = new MonitoringConstruct(this, 'Monitoring', {
      projectName,
      environment,
      alarmEmail: this.node.tryGetContext('alarmEmail'),
    });

    // Enable CloudTrail
    const auditTrail = new cloudtrail.Trail(this, 'AuditTrail', {
      trailName: `${projectName}-${environment}`,
      bucket: this.storage.logsBucket,
      isMultiRegionTrail: true,
      includeGlobalServiceEvents: true,
      managementEvents: cloudtrail.ReadWriteType.ALL,
      sendToCloudWatchLogs: true,
      cloudWatchLogGroup: this.monitoring.logGroup,
    });

    // Object access is not part of the management events. The signatures count as well,
    // because they decide what the tools detect.
    auditTrail.addS3EventSelector(
      [{ bucket: this.storage.evidenceBucket }, { bucket: this.storage.signaturesBucket }],
      { readWriteType: cloudtrail.ReadWriteType.ALL, includeManagementEvents: false }
    );

    // Create or use VPC stack
    const vpcStack = props?.vpcStack ?? new ForensicsVpcStack(this, 'VpcStack', {
      projectName,
      environment,
    });

    // Create or use Fargate stack
    const fargateStack = props?.fargateStack ?? new FargateForensicsStack(this, 'FargateStack', {
      projectName,
      environment,
      vpc: vpcStack.vpc,
      securityGroup: vpcStack.forensicsSecurityGroup,
      subnets: vpcStack.privateSubnets,
      evidenceBucket: this.storage.evidenceBucket,
      signaturesBucket: this.storage.signaturesBucket,
      kmsKey: encryptionKey,
    });

    // Create Lambda functions
    const lambdaFunctions = this.createLambdaFunctions(projectName, environment, encryptionKey);

    // Create Step Functions state machine
    this.stateMachine = this.createWorkflowStateMachine(
      projectName,
      environment,
      this.storage,
      this.monitoring,
      fargateStack,
      vpcStack,
      encryptionKey,
      lambdaFunctions
    );

    // Add workflow metrics to dashboard
    this.monitoring.addWorkflowMetrics(this.stateMachine.stateMachineArn);
    this.monitoring.addNotificationAlarm(lambdaFunctions.sendNotification);

    // Outputs
    new cdk.CfnOutput(this, 'StateMachineArn', {
      value: this.stateMachine.stateMachineArn,
      description: 'Forensic workflow state machine ARN',
    });

    new cdk.CfnOutput(this, 'EvidenceBucketName', {
      value: this.storage.evidenceBucket.bucketName,
      description: 'Evidence storage bucket name',
    });

    new cdk.CfnOutput(this, 'SignaturesBucketName', {
      value: this.storage.signaturesBucket.bucketName,
      description: 'Signatures storage bucket name',
    });

    new cdk.CfnOutput(this, 'DashboardUrl', {
      value: `https://console.aws.amazon.com/cloudwatch/home?region=${this.region}#dashboards:name=${this.monitoring.dashboard.dashboardName}`,
      description: 'CloudWatch dashboard URL',
    });
  }

  /**
   * Create Lambda functions for workflow steps
   */
  private createLambdaFunctions(
    projectName: string,
    environment: string,
    encryptionKey: kms.IKey
  ): {
    validateSnapshot: lambda.Function;
    aggregateResults: lambda.Function;
    sendNotification: lambda.Function;
  } {
    // Common Lambda configuration
    const commonProps = {
      runtime: lambda.Runtime.NODEJS_24_X,
      timeout: cdk.Duration.minutes(5),
      memorySize: 512,
      environment: {
        NODE_OPTIONS: '--enable-source-maps',
        REGION: this.region,
      },
    };

    // Validate Snapshot Lambda
    const validateSnapshot = new lambdaNode.NodejsFunction(this, 'ValidateSnapshotFn', {
      ...commonProps,
      functionName: `${projectName}-${environment}-validate-snapshot`,
      entry: require.resolve('@snapshot-sleuth/lambda-ts/src/handlers/validate-snapshot'),
      description: 'Validates that a snapshot exists and is accessible',
    });

    validateSnapshot.addToRolePolicy(new iam.PolicyStatement({
      actions: ['ec2:DescribeSnapshots'],
      resources: ['*'],
    }));

    // Aggregate Results Lambda
    const aggregateResults = new lambdaNode.NodejsFunction(this, 'AggregateResultsFn', {
      ...commonProps,
      functionName: `${projectName}-${environment}-aggregate-results`,
      entry: require.resolve('@snapshot-sleuth/lambda-ts/src/handlers/aggregation'),
      description: 'Aggregates forensic tool results into case summary',
      timeout: cdk.Duration.minutes(10),
      memorySize: 2048, // It holds all findings of a tool at once
    });

    // The bucket's own grant methods also allow deleting evidence or changing its retention
    const { evidenceBucket } = this.storage;
    aggregateResults.addToRolePolicy(new iam.PolicyStatement({
      actions: ['s3:GetObject'],
      resources: [evidenceBucket.arnForObjects('cases/*')],
    }));
    aggregateResults.addToRolePolicy(new iam.PolicyStatement({
      actions: ['s3:PutObject'],
      resources: [evidenceBucket.arnForObjects('cases/*/summary.json')],
    }));
    // Without this, S3 reports missing results as "access denied"
    aggregateResults.addToRolePolicy(new iam.PolicyStatement({
      actions: ['s3:ListBucket'],
      resources: [evidenceBucket.bucketArn],
    }));
    encryptionKey.grant(aggregateResults, 'kms:Decrypt', 'kms:GenerateDataKey');

    // Send Notification Lambda
    const sendNotification = new lambdaNode.NodejsFunction(this, 'SendNotificationFn', {
      ...commonProps,
      functionName: `${projectName}-${environment}-send-notification`,
      entry: require.resolve('@snapshot-sleuth/lambda-ts/src/handlers/send-notification'),
      description: 'Sends workflow completion notifications',
      environment: {
        ...commonProps.environment,
        TOPIC_ARN: this.monitoring.alarmTopic.topicArn,
      },
    });

    this.monitoring.alarmTopic.grantPublish(sendNotification);

    return {
      validateSnapshot,
      aggregateResults,
      sendNotification,
    };
  }

  /**
   * Create Step Functions workflow state machine
   */
  private createWorkflowStateMachine(
    projectName: string,
    environment: string,
    storage: StorageConstruct,
    monitoring: MonitoringConstruct,
    fargateStack: FargateForensicsStack,
    vpcStack: ForensicsVpcStack,
    encryptionKey: kms.IKey,
    lambdaFunctions: {
      validateSnapshot: lambda.Function;
      aggregateResults: lambda.Function;
      sendNotification: lambda.Function;
    }
  ): stepfunctions.StateMachine {
    // Step 1: Validate Snapshot
    const validateSnapshot = new tasks.LambdaInvoke(this, 'ValidateSnapshot', {
      lambdaFunction: lambdaFunctions.validateSnapshot,
      resultPath: '$.validation',
      retryOnServiceExceptions: true,
    });

    // Step 2: Generate Case ID
    const generateCaseId = new stepfunctions.Pass(this, 'GenerateCaseId', {
      parameters: {
        'caseId.$': "States.Format('case-{}', States.UUID())",
        'snapshotId.$': '$.snapshotId',
        'region.$': '$.region',
        'timestamp.$': '$$.State.EnteredTime',
      },
      resultPath: '$.case',
    });

    // Step 3: Run Forensic Tools in Parallel
    const runForensicTools = new stepfunctions.Parallel(this, 'RunForensicTools', {
      resultPath: '$.toolResults',
    });

    // Add each tool as a branch with error handling
    const tools = ['yara', 'clamav', 'evidence-miner', 'log2timeline'];
    for (const tool of tools) {
      const toolConfig = DEFAULT_TOOL_CONFIGS[tool];
      const isCritical = toolConfig.critical;

      // Create the Fargate task
      const runTask = new EvidenceRunTask(this, `Run${this.toPascalCase(tool)}`, {
        integrationPattern: stepfunctions.IntegrationPattern.RUN_JOB,
        cluster: fargateStack.cluster,
        taskDefinition: fargateStack.taskDefinitions[tool],
        launchTarget: new tasks.EcsFargateLaunchTarget({
          platformVersion: ecs.FargatePlatformVersion.LATEST,
        }),
        assignPublicIp: false,
        securityGroups: [vpcStack.forensicsSecurityGroup],
        subnets: { subnets: vpcStack.privateSubnets },
        containerOverrides: [{
          containerDefinition: fargateStack.taskDefinitions[tool].defaultContainer!,
          environment: [
            { name: 'CASE_ID', value: stepfunctions.JsonPath.stringAt('$.case.caseId') },
            { name: 'SNAPSHOT_ID', value: stepfunctions.JsonPath.stringAt('$.snapshotId') },
          ],
        }],
        taskTimeout: stepfunctions.Timeout.duration(
          cdk.Duration.minutes(toolConfig.maxTimeoutMinutes)
        ),
        evidenceVolume: {
          name: EVIDENCE_VOLUME,
          snapshotIdPath: '$.snapshotId',
          filesystemTypePath: '$.validation.Payload.filesystemType',
          caseIdPath: '$.case.caseId',
          infrastructureRole: fargateStack.infrastructureRole,
          kmsKey: encryptionKey,
        },
        // The aggregator needs the same shape from successful and failed branches
        resultSelector: { toolName: tool, status: 'success' },
        resultPath: '$.taskResult',
        outputPath: '$.taskResult',
      });

      // Wrap in error handling
      const toolBranch = runTask.addCatch(
        new stepfunctions.Pass(this, `${this.toPascalCase(tool)}Failed`, {
          // The error as a whole, because it may lack its cause
          parameters: { toolName: tool, status: 'failed', 'error.$': '$.error' },
        }),
        {
          errors: ['States.ALL'],
          resultPath: '$.error',
        }
      );

      // A task that ECS could not launch, such as for lack of capacity, took no time
      runTask.addRetry({
        errors: ['AmazonECS.Unknown'],
        maxAttempts: 3,
        backoffRate: 2,
        interval: cdk.Duration.seconds(30),
      });

      // Add retry for transient failures, as often as fits in the time for all attempts.
      // Reaching the workflow's own limit would discard the results of every tool.
      const attemptsThatFit = Math.floor(TOOL_ATTEMPTS_MINUTES / toolConfig.maxTimeoutMinutes);
      runTask.addRetry({
        errors: ['States.TaskFailed'],
        maxAttempts: Math.min(isCritical ? 3 : 1, attemptsThatFit - 1),
        backoffRate: 2,
        interval: cdk.Duration.seconds(30),
      });

      runForensicTools.branch(toolBranch);
    }

    // Step 4: Aggregate Results
    const aggregateResults = new tasks.LambdaInvoke(this, 'AggregateResults', {
      lambdaFunction: lambdaFunctions.aggregateResults,
      payload: stepfunctions.TaskInput.fromObject({
        'caseId.$': '$.case.caseId',
        'snapshotId.$': '$.snapshotId',
        // As a whole, because a path to a detail that EC2 did not give would end the workflow
        'snapshot.$': '$.validation.Payload.snapshot',
        'execution': {
          'arn.$': '$$.Execution.Id',
          'startTime.$': '$$.Execution.StartTime',
        },
        'evidenceBucket': storage.evidenceBucket.bucketName,
        'toolResults.$': '$.toolResults',
      }),
      resultPath: '$.aggregation',
    });

    // Step 5: Send Notification
    const sendNotification = new tasks.LambdaInvoke(this, 'SendNotification', {
      lambdaFunction: lambdaFunctions.sendNotification,
      payload: stepfunctions.TaskInput.fromObject({
        'caseId.$': '$.case.caseId',
        'snapshotId.$': '$.snapshotId',
        'status.$': '$.aggregation.Payload.status',
        'summaryUri.$': '$.aggregation.Payload.summaryUri',
        'summarySha256.$': '$.aggregation.Payload.summarySha256',
        'totalFindings.$': '$.aggregation.Payload.totalFindings',
        'criticalFindings.$': '$.aggregation.Payload.criticalFindings',
      }),
      resultPath: '$.notification',
    });

    // Success state
    const success = new stepfunctions.Succeed(this, 'WorkflowComplete', {
      comment: 'The case has a summary, whose status can be completed or partial',
    });

    // Failure state
    const failure = new stepfunctions.Fail(this, 'WorkflowFailed', {
      cause: 'Forensic analysis failed',
      error: 'ForensicAnalysisFailed',
    });

    // Check aggregation status
    const checkStatus = new stepfunctions.Choice(this, 'CheckAnalysisStatus')
      .when(
        stepfunctions.Condition.stringEquals('$.aggregation.Payload.status', 'failed'),
        failure
      )
      .otherwise(success);

    // The aggregator cannot report its own failure if it runs out of memory or time
    const notifySummaryFailed = new tasks.LambdaInvoke(this, 'NotifySummaryFailed', {
      lambdaFunction: lambdaFunctions.sendNotification,
      payload: stepfunctions.TaskInput.fromObject({
        'caseId.$': '$.case.caseId',
        'snapshotId.$': '$.snapshotId',
        'status': 'failed',
        'resultsUri.$': `States.Format('s3://${storage.evidenceBucket.bucketName}/cases/{}/', $.case.caseId)`,
      }),
      resultPath: '$.notification',
    });
    notifySummaryFailed.addCatch(failure, { resultPath: '$.notification' });
    aggregateResults.addCatch(notifySummaryFailed.next(failure), { resultPath: '$.aggregation' });

    // The results are already stored, so an undelivered notification must not fail the case.
    // It raises an alarm of its own.
    sendNotification.addCatch(checkStatus, { resultPath: '$.notification' });

    // Nothing was analyzed, so there is no case. The state is the error here, and is used as a
    // whole: a path to a detail that is missing would end the workflow without a message.
    const refused = new stepfunctions.Fail(this, 'SnapshotRefused', {
      error: 'SnapshotRefused',
      causePath: 'States.JsonToString($)',
    });
    const notifyRefused = new tasks.LambdaInvoke(this, 'NotifyRefused', {
      lambdaFunction: lambdaFunctions.sendNotification,
      payload: stepfunctions.TaskInput.fromObject({
        'status': 'refused',
        'error.$': '$',
        'input.$': '$$.Execution.Input',
        'executionArn.$': '$$.Execution.Id',
      }),
      resultPath: stepfunctions.JsonPath.DISCARD,
    });
    notifyRefused.addCatch(refused, { resultPath: stepfunctions.JsonPath.DISCARD });
    validateSnapshot.addCatch(notifyRefused.next(refused));

    // Define workflow
    const definition = validateSnapshot
      .next(generateCaseId)
      .next(runForensicTools)
      .next(aggregateResults)
      .next(sendNotification)
      .next(checkStatus);

    // Create state machine
    return new stepfunctions.StateMachine(this, 'ForensicWorkflow', {
      stateMachineName: `${projectName}-${environment}-workflow`,
      definitionBody: stepfunctions.DefinitionBody.fromChainable(definition),
      logs: {
        destination: monitoring.logGroup,
        level: stepfunctions.LogLevel.ALL,
      },
      tracingEnabled: true,
      timeout: cdk.Duration.hours(WORKFLOW_LIMIT_HOURS),
    });
  }

  /**
   * Convert kebab-case to PascalCase
   */
  private toPascalCase(str: string): string {
    return str
      .split('-')
      .map(word => word.charAt(0).toUpperCase() + word.slice(1))
      .join('');
  }
}
