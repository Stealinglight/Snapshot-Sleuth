/**
 * Notification handler
 *
 * Publishes the outcome of a case to the SNS topic in TOPIC_ARN.
 */
import { Handler } from 'aws-lambda';
import { SNSClient, PublishCommand } from '@aws-sdk/client-sns';
import { createLogger } from '@snapshot-sleuth/shared';
import { EXAMINED, NOT_EXAMINED, NOT_PROVEN_CLEAN } from './coverage';
import { describeError, shorten, type WorkflowError } from './workflow-error';

const logger = createLogger();
const sns = new SNSClient({});

/**
 * Input event from Step Functions
 */
export type NotificationEvent = SummarizedCase | UnsummarizedCase | RefusedInput;

interface SummarizedCase {
  caseId: string;
  snapshotId: string;
  status: 'completed' | 'partial' | 'failed';
  summaryUri: string;
  summarySha256: string;
  totalFindings: number;
  criticalFindings: number;
}

/** A case whose tool results could not be aggregated */
interface UnsummarizedCase {
  caseId: string;
  snapshotId: string;
  status: 'failed';
  /** Where the results of the individual tools are */
  resultsUri: string;
}

/** An input that did not pass validation, so that there is no case */
interface RefusedInput {
  status: 'refused';
  error: WorkflowError;
  /** The input as it was given, which can be anything */
  input: unknown;
  executionArn: string;
}

/** What the status of a case says about how much was examined */
const COMPLETENESS = {
  completed: 'Every tool finished.',
  partial: 'Some files or settings could not be examined completely. The summary names the tools.',
  failed: 'At least one tool that the case needs has no complete results. The summary names it.',
};

/** The case, or the execution if there is none */
const idOf = (event: NotificationEvent) =>
  event.status === 'refused' ? { execution: event.executionArn } : { caseId: event.caseId };

function describe(event: NotificationEvent): { subject: string; lines: string[] } {
  if (event.status === 'refused') {
    return {
      subject: 'no case was opened',
      lines: [
        'The input did not pass validation, so nothing was analyzed.',
        `Reason: ${describeError(event.error)}`,
        `Input: ${shorten(JSON.stringify(event.input))}`,
        `Execution: ${event.executionArn}`,
      ],
    };
  }

  const details =
    'summaryUri' in event
      ? [
          `Findings: ${event.totalFindings} (${event.criticalFindings} critical)`,
          `Summary: ${event.summaryUri}`,
          `SHA-256 of the summary: ${event.summarySha256}`,
          '',
          `${COMPLETENESS[event.status]} ${NOT_PROVEN_CLEAN}`,
          `Examined${event.status === 'completed' ? '' : ', as far as the tools succeeded'}: ${Object.values(EXAMINED).join('; ')}.`,
          `Not examined: ${NOT_EXAMINED.join('; ')}.`,
        ]
      : ['The results could not be summarized. Check the results of each tool.', `Results: ${event.resultsUri}`];
  return {
    subject: event.caseId,
    lines: [`Case: ${event.caseId}`, `Snapshot: ${event.snapshotId}`, `Status: ${event.status}`, ...details],
  };
}

export const handler: Handler<NotificationEvent, void> = async (event) => {
  logger.info('Sending notification', { ...idOf(event), status: event.status });

  const { subject, lines } = describe(event);

  try {
    await sns.send(new PublishCommand({
      TopicArn: process.env.TOPIC_ARN,
      Subject: `Snapshot Sleuth ${event.status.toUpperCase()}: ${subject}`,
      Message: lines.join('\n'),
    }));
  } catch (error) {
    logger.error('Failed to send notification', {
      ...idOf(event),
      error: error instanceof Error ? error.message : String(error),
    });
    throw error;
  }
};
