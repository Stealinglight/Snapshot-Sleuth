/**
 * Result Aggregation Handler
 *
 * Aggregates forensic tool results from S3 into a unified case summary.
 * Called by Step Functions after all forensic tools complete.
 */
import { createHash } from 'node:crypto';
import { Handler } from 'aws-lambda';
import { S3Client, GetObjectCommand, PutObjectCommand } from '@aws-sdk/client-s3';
import { createLogger } from '@snapshot-sleuth/shared';
import { EXAMINED, NOT_EXAMINED, NOT_PROVEN_CLEAN } from '../coverage';
import type { SnapshotDetails } from '../validate-snapshot';
import { describeError, shorten, type WorkflowError } from '../workflow-error';

const logger = createLogger();
const s3 = new S3Client({});

/** Forensic tools, and whether the case fails without their results */
const TOOL_IS_CRITICAL = new Map([
  ['yara', true],
  ['clamav', false],
  ['evidence-miner', true],
  ['log2timeline', true],
]);

/**
 * How many of a tool's findings the summary lists. Files on the evidence disk decide how
 * many there are, so without a limit they could exhaust the memory. The limits are shared
 * out so that rules that match many decoys do not push out the findings of the others.
 */
const LISTED_PER_RULE = 50;
const LISTED_PER_SEVERITY = 5000;

/**
 * Input event from Step Functions
 */
export interface AggregationEvent {
  caseId: string;
  snapshotId: string;
  snapshot: SnapshotDetails;
  execution: WorkflowExecution;
  evidenceBucket: string;
  toolResults: ToolExecutionResult[];
}

/**
 * The Step Functions execution that analyzed the case. CloudTrail records who started it.
 */
export interface WorkflowExecution {
  arn: string;
  startTime: string;
}

/**
 * Result from individual tool execution
 */
export interface ToolExecutionResult {
  toolName: string;
  status: 'success' | 'partial' | 'failed' | 'skipped';
  resultsUri?: string;
  /** Why the task failed */
  error?: WorkflowError;
  durationSeconds?: number;
}

/**
 * Normalized finding from forensic tools
 */
export interface Finding {
  id: string;
  type: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  description: string;
  filePath?: string;
  timestamp?: string;
  detectedAt: string;
  toolName: string;
  ruleName?: string;
  /** The rule file, if several files can contain a rule with the same name */
  ruleId?: string;
  confidence?: number;
  indicators?: string[];
  mitreTactic?: string;
  mitreTechnique?: string;
  metadata?: Record<string, unknown>;
}

/**
 * Tool result structure from S3
 */
export interface ToolResult {
  toolName: string;
  caseId: string;
  snapshotId: string;
  status: string;
  startedAt: string;
  completedAt: string;
  durationSeconds: number;
  findings: Finding[];
  statistics: {
    filesScanned: number;
    bytesScanned: number;
    findingsCount: number;
    errorsCount: number;
    warningsCount: number;
  };
  severityCounts: Record<string, number>;
  typeCounts: Record<string, number>;
  toolVersion?: string;
  signatureVersion?: string;
  /** Includes the container image that the tool ran from, if ECS told it */
  metadata?: { image?: string; image_id?: string; [key: string]: unknown };
}

/**
 * Aggregated case summary
 */
export interface CaseSummary {
  caseId: string;
  snapshotId: string;
  snapshot: SnapshotDetails;
  execution: WorkflowExecution;
  generatedAt: string;
  status: 'completed' | 'partial' | 'failed';
  coverage: Coverage;

  // Aggregated statistics
  totalFindings: number;
  severityCounts: Record<string, number>;
  typeCounts: Record<string, number>;

  // Tool execution summary
  toolsExecuted: number;
  toolsSucceeded: number;
  toolsFailed: number;
  totalDurationSeconds: number;

  // Per-tool summaries
  tools: ToolSummary[];

  // Top findings (most severe)
  topFindings: Finding[];

  // Findings by severity, up to the LISTED_PER limits. The counts include all.
  findings: {
    critical: Finding[];
    high: Finding[];
    medium: Finding[];
    low: Finding[];
    info: Finding[];
  };
}

/**
 * What was examined and what was not. Without it, zero findings could pass for a clean disk.
 */
export interface Coverage {
  note: string;
  examined: string[];
  notExamined: string[];
}

/**
 * Summary for a single tool
 */
export interface ToolSummary {
  toolName: string;
  status: string;
  /** Why the tool counts as failed or partial. The text can come from the evidence disk. */
  error?: string;
  findingsCount: number;
  /** Findings that are only in the tool's own results */
  findingsNotListed: number;
  severityCounts: Record<string, number>;
  durationSeconds: number;
  toolVersion?: string;
  signatureVersion?: string;
  /** Name of the container image, whose tag can move to another image later */
  image?: string;
  /** Digest that identifies the image */
  imageId?: string;
  resultsUri?: string;
  /** Hash of the results as they were read for this summary */
  resultsSha256?: string;
}

/**
 * What the case summary needs from a tool's results
 */
interface ToolOutcome {
  summary: ToolSummary;
  typeCounts: Record<string, number>;
  listed: Finding[];
}

/** The results file that was read for a tool */
type ResultsSource = Required<Pick<ToolSummary, 'resultsUri' | 'resultsSha256'>>;

/**
 * Output returned to Step Functions
 */
export interface AggregationResult {
  caseId: string;
  snapshotId: string;
  summaryUri: string;
  /** Lets a later change to the summary be noticed, and through it one to the results */
  summarySha256: string;
  status: 'completed' | 'partial' | 'failed';
  totalFindings: number;
  criticalFindings: number;
  highFindings: number;
}

export const handler: Handler<AggregationEvent, AggregationResult> = async (event) => {
  logger.info('Starting result aggregation', {
    caseId: event.caseId,
    toolCount: event.toolResults.length,
  });

  // Results are located by tool name, so a bad name would hide that tool's findings
  for (const { toolName } of event.toolResults) {
    if (!TOOL_IS_CRITICAL.has(toolName)) {
      throw new Error(`Workflow reported an unknown tool: ${toolName}`);
    }
  }

  // A tool that did not run found nothing, which must not look like a clean disk
  const executions: { toolExec: ToolExecutionResult; problem?: string }[] = event.toolResults.map((toolExec) => ({
    toolExec,
    problem: toolExec.status === 'skipped' ? 'The workflow skipped this tool' : undefined,
  }));
  for (const toolName of TOOL_IS_CRITICAL.keys()) {
    if (!event.toolResults.some((toolExec) => toolExec.toolName === toolName)) {
      executions.push({ toolExec: { toolName, status: 'failed' }, problem: 'The workflow did not report this tool' });
    }
  }

  // One tool at a time, so that only its results are in memory
  const outcomes: ToolOutcome[] = [];
  for (const { toolExec, problem } of executions) {
    const key = `cases/${event.caseId}/${toolExec.toolName}/results.json`;
    const uri = `s3://${event.evidenceBucket}/${key}`;

    let source: ResultsSource | undefined;
    try {
      const { text, sha256: resultsSha256 } = await readObject(event.evidenceBucket, key);
      source = { resultsUri: uri, resultsSha256 };
      const result = JSON.parse(text) as ToolResult | null;
      const isExpected =
        result?.toolName === toolExec.toolName &&
        result.caseId === event.caseId &&
        result.snapshotId === event.snapshotId;
      if (!isExpected) throw new Error('They belong to another tool, case or snapshot');
      // What a tool could not analyze is an error, so without a count nothing says that it is done
      const { errorsCount: errors, findingsCount } = result.statistics ?? {};
      const isComplete = errors === 0 && findingsCount === result.findings.length;
      const recorded = result.status === 'success' && !isComplete ? 'partial' : result.status;
      const status = combineStatus(toolExec.status, recorded);
      const reason =
        problem ??
        `The tool recorded the status ${JSON.stringify(result.status)} and this number of errors: ${errors ?? 'unknown'}` +
          (findingsCount === result.findings.length
            ? ''
            : `. It counted ${findingsCount ?? 'an unknown number of'} findings, but lists ${result.findings.length}`);
      outcomes.push(summarizeTool(toolExec, status, result, source, reason));
      logger.info('Fetched tool results', {
        tool: toolExec.toolName,
        findings: result.findings.length,
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      // The summary lacks this tool's findings, so it must not count as a success
      const reason = problem ?? `The results could not be read: ${message}`;
      outcomes.push(summarizeTool(toolExec, 'failed', null, source, reason));
      logger.warn('Failed to fetch tool results', { tool: toolExec.toolName, error: message });
    }
  }

  // Generate case summary
  const summary = generateCaseSummary(event, outcomes);
  const summaryJson = JSON.stringify(summary, null, 2);

  // Upload summary to S3
  const summaryKey = `cases/${event.caseId}/summary.json`;
  await s3.send(new PutObjectCommand({
    Bucket: event.evidenceBucket,
    Key: summaryKey,
    Body: summaryJson,
    ContentType: 'application/json',
  }));

  logger.info('Aggregation complete', {
    caseId: event.caseId,
    totalFindings: summary.totalFindings,
    status: summary.status,
  });

  return {
    caseId: event.caseId,
    snapshotId: event.snapshotId,
    summaryUri: `s3://${event.evidenceBucket}/${summaryKey}`,
    summarySha256: sha256(summaryJson),
    status: summary.status,
    totalFindings: summary.totalFindings,
    criticalFindings: summary.severityCounts.critical || 0,
    highFindings: summary.severityCounts.high || 0,
  };
};

/**
 * Combine the task's status with the one the tool recorded in its results.
 * Anything other than a recorded success or partial result is a failure.
 */
function combineStatus(taskStatus: string, recordedStatus?: string): 'success' | 'partial' | 'failed' {
  const statuses = [taskStatus, recordedStatus];
  if (statuses.every((s) => s === 'success')) return 'success';
  if (statuses.every((s) => s === 'success' || s === 'partial')) return 'partial';
  return 'failed';
}

function sha256(data: string | Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

/**
 * Read a text object from S3 and hash its exact bytes
 */
async function readObject(bucket: string, key: string): Promise<{ text: string; sha256: string }> {
  const response = await s3.send(new GetObjectCommand({
    Bucket: bucket,
    Key: key,
  }));

  const bytes = (await response.Body?.transformToByteArray()) ?? new Uint8Array();
  return { text: new TextDecoder().decode(bytes), sha256: sha256(bytes) };
}

/**
 * Split a list into one list for each value of a key
 */
function groupBy<T>(items: T[], key: (item: T) => unknown): T[][] {
  const groups = new Map<unknown, T[]>();
  for (const item of items) {
    const group = groups.get(key(item));
    if (group) group.push(item);
    else groups.set(key(item), [item]);
  }
  return [...groups.values()];
}

/** Split findings into one list for each rule. Rules in different files can share a name. */
function groupByRule(findings: Finding[]): Finding[][] {
  return groupBy(findings, (f) => f.ruleId).flatMap((ofFile) => groupBy(ofFile, (f) => f.ruleName));
}

/**
 * Merge lists by taking the first item of each, then the second of each, and so on.
 * A limit on the result then cuts the long lists short before it leaves any out.
 */
function takeTurns<T>(lists: T[][]): T[] {
  const longest = lists.reduce((length, list) => Math.max(length, list.length), 0);
  return Array.from({ length: longest }, (_, turn) =>
    lists.filter((list) => turn < list.length).map((list) => list[turn])
  ).flat();
}

/**
 * Take items from both ends of a list in turn, starting with the last. The timeline tool
 * lists its findings in time order, so this picks the newest and the oldest.
 */
function fromTheEnds<T>(items: T[], limit = items.length): T[] {
  return Array.from({ length: Math.min(limit, items.length) }, (_, n) =>
    n % 2 === 0 ? items[items.length - 1 - n / 2] : items[(n - 1) / 2]
  );
}

/**
 * Condense the results of a tool. Throws if they do not have the expected structure.
 * The reason is why it does not count as a success if its task did not fail.
 */
function summarizeTool(
  execution: ToolExecutionResult,
  status: string,
  result: ToolResult | null,
  source?: ResultsSource,
  reason?: string
): ToolOutcome {
  const error = execution.error ? describeError(execution.error) : reason;
  const severityCounts: Record<string, number> = {};
  const typeCounts: Record<string, number> = {};
  const findings = result ? result.findings : [];

  for (const { severity, type } of findings) {
    severityCounts[severity] = (severityCounts[severity] ?? 0) + 1;
    typeCounts[type] = (typeCounts[type] ?? 0) + 1;
  }

  const listed = new Set(
    groupBy(findings, (f) => f.severity).flatMap((ofSeverity) => {
      const rules = groupByRule(ofSeverity);
      return takeTurns(rules.map((ofRule) => fromTheEnds(ofRule, LISTED_PER_RULE))).slice(0, LISTED_PER_SEVERITY);
    })
  );

  return {
    listed: findings.filter((f) => listed.has(f)),
    typeCounts,
    summary: {
      toolName: execution.toolName,
      status,
      error: status !== 'success' && error ? shorten(error) : undefined,
      findingsCount: findings.length,
      findingsNotListed: findings.length - listed.size,
      severityCounts,
      durationSeconds: result?.durationSeconds ?? execution.durationSeconds ?? 0,
      toolVersion: result?.toolVersion,
      signatureVersion: result?.signatureVersion,
      image: result?.metadata?.image,
      imageId: result?.metadata?.image_id,
      ...source,
    },
  };
}

/**
 * Add counts to a running total
 */
function addCounts(total: Record<string, number>, counts: Record<string, number>): void {
  for (const [key, count] of Object.entries(counts)) {
    total[key] = (total[key] ?? 0) + count;
  }
}

/**
 * Pick findings of a severity, as evenly as possible from all tools and all their rules
 */
function pickTop(outcomes: ToolOutcome[], severity: Finding['severity'], limit: number): Finding[] {
  const perTool = outcomes.map(({ listed }) => {
    const rules = groupByRule(listed.filter((f) => f.severity === severity));
    return takeTurns(rules.map((ofRule) => fromTheEnds(ofRule)));
  });
  return takeTurns(perTool).slice(0, limit);
}

/**
 * Describe what the tools examined. A partial result has gaps that only the tool's own results name.
 */
function describeCoverage(tools: ToolSummary[]): Coverage {
  const failed = tools.filter((t) => t.status === 'failed');
  return {
    note: NOT_PROVEN_CLEAN,
    examined: tools
      .filter((t) => t.status !== 'failed')
      .map((t) => `${t.toolName}: ${EXAMINED[t.toolName]}${t.status === 'partial' ? ' (only in part)' : ''}`),
    notExamined: [
      ...failed.map((t) => `${t.toolName}: ${EXAMINED[t.toolName]} (the tool has no complete results)`),
      ...NOT_EXAMINED,
    ],
  };
}

/**
 * Generate aggregated case summary
 */
function generateCaseSummary(event: AggregationEvent, outcomes: ToolOutcome[]): CaseSummary {
  const tools = outcomes.map((outcome) => outcome.summary);

  // Calculate overall status
  let status: 'completed' | 'partial' | 'failed';
  if (tools.some((t) => t.status === 'failed' && TOOL_IS_CRITICAL.get(t.toolName))) {
    status = 'failed';
  } else if (tools.some((t) => t.status === 'failed' || t.status === 'partial')) {
    status = 'partial';
  } else {
    status = 'completed';
  }

  const severityCounts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const typeCounts: Record<string, number> = {};
  for (const outcome of outcomes) {
    addCounts(severityCounts, outcome.summary.severityCounts);
    addCounts(typeCounts, outcome.typeCounts);
  }

  // Sort findings by severity
  const listed = outcomes.flatMap((outcome) => outcome.listed);
  const findings = {
    critical: listed.filter((f) => f.severity === 'critical'),
    high: listed.filter((f) => f.severity === 'high'),
    medium: listed.filter((f) => f.severity === 'medium'),
    low: listed.filter((f) => f.severity === 'low'),
    info: listed.filter((f) => f.severity === 'info'),
  };

  return {
    caseId: event.caseId,
    snapshotId: event.snapshotId,
    snapshot: event.snapshot,
    execution: event.execution,
    generatedAt: new Date().toISOString(),
    status,
    coverage: describeCoverage(tools),
    totalFindings: tools.reduce((sum, t) => sum + t.findingsCount, 0),
    severityCounts,
    typeCounts,
    toolsExecuted: tools.length,
    toolsSucceeded: tools.filter((t) => t.status === 'success').length,
    toolsFailed: tools.filter((t) => t.status === 'failed').length,
    totalDurationSeconds: tools.reduce((sum, t) => sum + t.durationSeconds, 0),
    tools,
    topFindings: [...pickTop(outcomes, 'critical', 10), ...pickTop(outcomes, 'high', 10)].slice(0, 15),
    findings,
  };
}
