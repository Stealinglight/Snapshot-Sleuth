/**
 * Monitoring construct for CloudWatch dashboards and alarms
 */
import * as cdk from 'aws-cdk-lib';
import * as cloudwatch from 'aws-cdk-lib/aws-cloudwatch';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as sns from 'aws-cdk-lib/aws-sns';
import * as subscriptions from 'aws-cdk-lib/aws-sns-subscriptions';
import * as logs from 'aws-cdk-lib/aws-logs';
import { Construct } from 'constructs';

export interface MonitoringConstructProps {
  projectName: string;
  environment: string;
  alarmEmail?: string;
}

export class MonitoringConstruct extends Construct {
  public readonly dashboard: cloudwatch.Dashboard;
  public readonly alarmTopic: sns.Topic;
  public readonly logGroup: logs.LogGroup;

  constructor(scope: Construct, id: string, props: MonitoringConstructProps) {
    super(scope, id);

    // Create SNS topic for alarms
    this.alarmTopic = new sns.Topic(this, 'AlarmTopic', {
      displayName: `${props.projectName}-${props.environment}-alarms`,
      topicName: `${props.projectName}-${props.environment}-alarms`,
    });

    if (props.alarmEmail) {
      this.alarmTopic.addSubscription(
        new subscriptions.EmailSubscription(props.alarmEmail)
      );
    } else {
      cdk.Annotations.of(this).addWarningV2(
        'snapshot-sleuth:noNotificationRecipient',
        'Nobody receives the case notifications and the failure alarm. Set ALARM_EMAIL or use -c alarmEmail=<address>.'
      );
    }

    // Create CloudWatch dashboard
    this.dashboard = new cloudwatch.Dashboard(this, 'Dashboard', {
      dashboardName: `${props.projectName}-${props.environment}`,
    });

    // Create log group for application logs
    this.logGroup = new logs.LogGroup(this, 'LogGroup', {
      logGroupName: `/aws/${props.projectName}/${props.environment}`,
      retention: logs.RetentionDays.ONE_MONTH,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
    });

    // Add basic widgets
    this.dashboard.addWidgets(
      new cloudwatch.TextWidget({
        markdown: `# ${props.projectName} - ${props.environment}
        
Automated Cloud Forensics and Incident Response Dashboard`,
        width: 24,
        height: 2,
      })
    );
  }

  /**
   * Add workflow metrics to dashboard
   */
  addWorkflowMetrics(stateMachineArn: string): void {
    const namespace = 'AWS/States';
    // Without it the metrics count all workflows in the account
    const dimensionsMap = { StateMachineArn: stateMachineArn };

    this.dashboard.addWidgets(
      new cloudwatch.GraphWidget({
        title: 'Workflow Executions',
        width: 12,
        left: [
          new cloudwatch.Metric({
            namespace,
            metricName: 'ExecutionsStarted',
            dimensionsMap,
            statistic: 'Sum',
            period: cdk.Duration.minutes(5),
          }),
          new cloudwatch.Metric({
            namespace,
            metricName: 'ExecutionsSucceeded',
            dimensionsMap,
            statistic: 'Sum',
            period: cdk.Duration.minutes(5),
          }),
          new cloudwatch.Metric({
            namespace,
            metricName: 'ExecutionsFailed',
            dimensionsMap,
            statistic: 'Sum',
            period: cdk.Duration.minutes(5),
          }),
        ],
      }),
      new cloudwatch.GraphWidget({
        title: 'Execution Duration',
        width: 12,
        left: [
          new cloudwatch.Metric({
            namespace,
            metricName: 'ExecutionTime',
            dimensionsMap,
            statistic: 'Average',
            period: cdk.Duration.minutes(5),
          }),
        ],
      })
    );

    // Step Functions does not count an execution that reaches its time limit as failed
    for (const [id, metricName, alarmDescription] of [
      ['FailedExecutionsAlarm', 'ExecutionsFailed', 'Alert when workflow executions fail'],
      ['TimedOutExecutionsAlarm', 'ExecutionsTimedOut', 'Alert when workflow executions reach their time limit'],
    ]) {
      const alarm = new cloudwatch.Alarm(this, id, {
        metric: new cloudwatch.Metric({
          namespace,
          metricName,
          dimensionsMap,
          statistic: 'Sum',
          period: cdk.Duration.minutes(5),
        }),
        threshold: 1,
        evaluationPeriods: 1,
        alarmDescription,
      });
      this.notify(alarm);
    }
  }

  /**
   * Raise an alarm when a notification could not be sent. The workflow goes on without it.
   */
  addNotificationAlarm(sendNotification: lambda.IFunction): void {
    this.notify(new cloudwatch.Alarm(this, 'NotificationErrorsAlarm', {
      metric: sendNotification.metricErrors({ statistic: 'Sum', period: cdk.Duration.minutes(5) }),
      threshold: 1,
      evaluationPeriods: 1,
      alarmDescription: 'Alert when the notification of a case could not be sent',
    }));
  }

  private notify(alarm: cloudwatch.Alarm): void {
    alarm.addAlarmAction({
      bind: () => ({ alarmActionArn: this.alarmTopic.topicArn }),
    });
  }
}
