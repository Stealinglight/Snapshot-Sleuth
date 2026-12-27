/**
 * GitHub Issues adapter for case management
 */
import { Octokit } from '@octokit/rest';
import {
  Case,
  CaseStatus,
  CaseSummary,
  GitHubConfig,
  generateCaseId,
  formatTimestamp,
} from '@snapshot-sleuth/shared';
import { ICaseManagementAdapter } from '../interfaces';

/** The part of a case stored in the issue body. The issue itself holds the rest. */
type CaseRecord = Omit<Case, 'status' | 'updatedAt'>;

const TEXT_FIELDS = [
  'id',
  'snapshotId',
  'region',
  'accountId',
  'createdAt',
  'createdBy',
  'priority',
] as const;

const isObject = (value: unknown): boolean =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

export class GitHubCaseManagementAdapter implements ICaseManagementAdapter {
  private octokit: Octokit;
  private owner: string;
  private repo: string;

  constructor(config: GitHubConfig) {
    this.octokit = new Octokit({
      auth: config.token,
      baseUrl: config.apiUrl,
    });
    this.owner = config.owner;
    this.repo = config.repo;
  }

  async createCase(caseData: Omit<Case, 'id' | 'createdAt' | 'updatedAt'>): Promise<Case> {
    const caseId = generateCaseId();
    const now = formatTimestamp();

    const { status: _status, ...details } = caseData;
    const body = this.formatCaseBody({ ...details, id: caseId, createdAt: now });
    const labels = ['case', `status:${caseData.status.toLowerCase()}`];

    const { data: issue } = await this.octokit.issues.create({
      owner: this.owner,
      repo: this.repo,
      title: `Case: ${caseId} - Snapshot ${caseData.snapshotId}`,
      body,
      labels,
    });

    const caseObj: Case = {
      id: caseId,
      ...caseData,
      createdAt: now,
      updatedAt: now,
      metadata: {
        ...caseData.metadata,
        githubIssueNumber: issue.number,
        githubIssueUrl: issue.html_url,
      },
    };

    return caseObj;
  }

  async getCase(caseId: string): Promise<Case | null> {
    const issue = await this.findCaseIssue(caseId);
    return issue && this.parseIssueToCase(issue);
  }

  async updateCaseStatus(caseId: string, status: CaseStatus): Promise<Case> {
    const issue = await this.findCaseIssue(caseId);
    if (!issue) {
      throw new Error(`Case ${caseId} not found`);
    }

    const caseObj = this.parseIssueToCase(issue);
    const labels = issue.labels
      .map((l: any) => l.name)
      .filter((name: string) => !name.startsWith('status:'));
    labels.push(`status:${status.toLowerCase()}`);

    const state = status === CaseStatus.CLOSED ? 'closed' : 'open';
    await this.octokit.issues.update({
      owner: this.owner,
      repo: this.repo,
      issue_number: issue.number,
      state: state as any,
      labels,
    });

    return {
      ...caseObj,
      status,
      updatedAt: formatTimestamp(),
    };
  }

  async addCaseMetadata(caseId: string, metadata: Record<string, unknown>): Promise<Case> {
    const issue = await this.findCaseIssue(caseId);
    if (!issue) {
      throw new Error(`Case ${caseId} not found`);
    }

    const record = this.parseCaseBody(issue);
    const body = this.formatCaseBody({
      ...record,
      metadata: { ...record.metadata, ...metadata },
    });
    const caseObj = this.parseIssueToCase({ ...issue, body });

    await this.octokit.issues.update({
      owner: this.owner,
      repo: this.repo,
      issue_number: issue.number,
      body,
    });

    return {
      ...caseObj,
      updatedAt: formatTimestamp(),
    };
  }

  async listCases(filters?: { status?: CaseStatus; limit?: number }): Promise<Case[]> {
    const labels = ['case'];
    if (filters?.status) {
      labels.push(`status:${filters.status.toLowerCase()}`);
    }

    // GitHub returns at most 100 issues at a time, newest first
    const limit = filters?.limit || Infinity;
    const pages = this.octokit.paginate.iterator(this.octokit.issues.listForRepo, {
      owner: this.owner,
      repo: this.repo,
      labels: labels.join(','),
      state: 'all',
      per_page: 100,
    });
    const cases: Case[] = [];
    for await (const { data: issues } of pages) {
      cases.push(...issues.map((issue) => this.parseIssueToCase(issue)));
      if (cases.length >= limit) {
        break;
      }
    }

    return cases.slice(0, limit);
  }

  async getCaseSummary(_caseId: string): Promise<CaseSummary | null> {
    // The issue does not hold any tool results, and zero findings would read as a clean case
    throw new Error('GitHub case summary not yet implemented');
  }

  async closeCase(caseId: string): Promise<Case> {
    return this.updateCaseStatus(caseId, CaseStatus.CLOSED);
  }

  private formatCaseBody(record: CaseRecord): string {
    // Values such as tags can come from a compromised resource. In a code block they cannot add
    // HTML or mention people, and in JSON no line starts with one, so they cannot end the block.
    // Longer escapes would let large tags exceed GitHub's limit for a body.
    return `## Case Details

\`\`\`json
${JSON.stringify(record, null, 2)}
\`\`\`
`;
  }

  /** Read the record back, or fail: guessed values would overwrite the real ones on an update. */
  private parseCaseBody(issue: any): CaseRecord {
    const json = /^## Case Details\s+```json\s+(\{[\s\S]*\})\s+```\s*$/.exec(issue.body ?? '')?.[1];
    let record: any;
    try {
      record = JSON.parse(json ?? '');
    } catch {
      // Handled below, like a record with missing fields
    }

    if (
      !isObject(record) ||
      !TEXT_FIELDS.every((field) => typeof record[field] === 'string') ||
      !isObject(record.tags) ||
      !isObject(record.metadata) ||
      !this.isTitleOfCase(issue.title, record.id)
    ) {
      throw new Error(`The body of issue #${issue.number} is not a valid case record`);
    }
    return record;
  }

  private isTitleOfCase(title: string, caseId: string): boolean {
    return title.startsWith(`Case: ${caseId} - `);
  }

  private async findCaseIssue(caseId: string): Promise<any | null> {
    const query = `repo:${this.owner}/${this.repo} is:issue ${caseId} in:title label:case`;
    const { data } = await this.octokit.search.issuesAndPullRequests({ q: query });
    const match = data.items.find((item) => this.isTitleOfCase(item.title, caseId));
    if (!match) {
      return null;
    }

    // The search index can lag behind, and an update based on old content would undo newer changes
    const { data: issue } = await this.octokit.issues.get({
      owner: this.owner,
      repo: this.repo,
      issue_number: match.number,
    });
    return issue;
  }

  private parseIssueToCase(issue: any): Case {
    const record = this.parseCaseBody(issue);

    const statusLabel = issue.labels.find((l: any) => l.name.startsWith('status:'));
    const status = Object.values(CaseStatus).find(
      (value) => statusLabel?.name === `status:${value.toLowerCase()}`
    );
    if (!status) {
      throw new Error(`The labels of issue #${issue.number} do not contain a valid case status`);
    }

    return {
      ...record,
      status,
      updatedAt: issue.updated_at,
      metadata: {
        ...record.metadata,
        githubIssueNumber: issue.number,
        githubIssueUrl: issue.html_url,
      },
    };
  }
}
