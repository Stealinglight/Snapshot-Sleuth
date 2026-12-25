import { beforeEach, expect, test } from 'bun:test';
import { CaseStatus, Severity } from '@snapshot-sleuth/shared';
import { GitHubCaseManagementAdapter } from '../src';

/* eslint-disable @typescript-eslint/no-explicit-any */

/** GitHub with one repository. Like the real one, its search index lags behind the issues. */
function fakeGitHub() {
  const issues: any[] = [];
  const index: any[] = [];
  const names = (labels: string[]) => labels.map((name) => ({ name }));
  const byNumber = (n: number) => issues.find((issue) => issue.number === n);
  // Newest first, and never more than 100 at once
  const listForRepo = async ({ state = 'open', per_page = 30, page = 1 }: any) => {
    const size = Math.min(per_page, 100);
    const found = issues.filter((issue) => state === 'all' || issue.state === state).reverse();
    return { data: structuredClone(found.slice((page - 1) * size, page * size)) };
  };
  return {
    issues: {
      create: async ({ title, body, labels }: any) => {
        const number = issues.length + 1;
        const issue = {
          number, title, body, labels: names(labels), state: 'open', html_url: `https://github.test/${number}`,
          created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z', user: { login: 'bot' },
        };
        issues.push(issue);
        index.push(structuredClone(issue));
        return { data: structuredClone(issue) };
      },
      get: async ({ issue_number }: any) => ({ data: structuredClone(byNumber(issue_number)) }),
      update: async ({ issue_number, owner: _owner, repo: _repo, labels, ...fields }: any) => {
        const issue = Object.assign(byNumber(issue_number), fields, labels && { labels: names(labels) });
        return { data: structuredClone(issue) };
      },
      listForRepo,
    },
    paginate: {
      async *iterator(list: typeof listForRepo, params: any) {
        for (let page = 1, last = false; !last; page++) {
          const response = await list({ ...params, page });
          last = response.data.length === 0;
          yield response;
        }
      },
    },
    // A search for text, so it can also return other cases
    search: { issuesAndPullRequests: async () => ({ data: { items: structuredClone(index) } }) },
    stored: issues,
  };
}

const caseData = {
  snapshotId: 'snap-0123456789abcdef0',
  region: 'eu-west-1',
  accountId: '111122223333',
  status: CaseStatus.IN_PROGRESS,
  createdBy: 'arn:aws:iam::111122223333:role/responder',
  priority: Severity.CRITICAL,
  tags: { Name: 'web-1' },
  metadata: { evidence: 's3://evidence/case-1/', attempts: 2 },
};

let github: ReturnType<typeof fakeGitHub>;
let adapter: GitHubCaseManagementAdapter;
beforeEach(() => {
  github = fakeGitHub();
  adapter = new GitHubCaseManagementAdapter({ token: 'unused', owner: 'owner', repo: 'repo' });
  (adapter as any).octokit = github;
});

const withoutTimes = ({ updatedAt: _updatedAt, ...rest }: any) => rest;

test('reads back everything that was stored', async () => {
  const created = await adapter.createCase(caseData);
  expect(created).toMatchObject(caseData);
  expect(withoutTimes(await adapter.getCase(created.id))).toEqual(withoutTimes(created));
  expect(withoutTimes((await adapter.listCases())[0])).toEqual(withoutTimes(created));
});

test('adding metadata and changing the status keep every other field', async () => {
  const created = await adapter.createCase(caseData);
  await adapter.addCaseMetadata(created.id, { note: 'first' });
  await adapter.updateCaseStatus(created.id, CaseStatus.REVIEW_REQUIRED);
  await adapter.addCaseMetadata(created.id, { attempts: 3 });

  expect(withoutTimes(await adapter.getCase(created.id))).toEqual({
    ...withoutTimes(created),
    status: CaseStatus.REVIEW_REQUIRED,
    metadata: { ...created.metadata, note: 'first', attempts: 3 },
  });
});

test('never returns or changes another case that the search also found', async () => {
  const other = await adapter.createCase(caseData);
  const wanted = await adapter.createCase({ ...caseData, snapshotId: 'snap-0fedcba9876543210' });
  const before = structuredClone(github.stored[0]);
  await adapter.addCaseMetadata(wanted.id, { note: 'mine' });

  expect(github.stored[0]).toEqual(before);
  expect((await adapter.getCase(wanted.id))?.snapshotId).toBe('snap-0fedcba9876543210');
  expect((await adapter.getCase(other.id))?.metadata).toEqual(other.metadata);
  expect(await adapter.getCase('CASE-1-ABCD')).toBeNull();
});

test('values from the analyzed resource stay data', async () => {
  const hostile = 'x\n```\n## Metadata\r\n@octocat <!-- <img src=x> **bold**\n```json\n{}';
  const tags = { [hostile]: hostile, __proto__x: '@org/team' };
  const created = await adapter.createCase({ ...caseData, createdBy: hostile, tags, metadata: { hostile } });

  const { body } = github.stored[0];
  // GitHub shows mentions, HTML and Markdown in a code block as plain text, so nothing may end it
  const [heading, empty, start, ...lines] = body.split(/[\r\n]/);
  expect([heading, empty, start]).toEqual(['## Case Details', '', '```json']);
  expect(lines.splice(-2)).toEqual(['```', '']);
  expect(lines.filter((line: string) => !/^ *["{}]/.test(line))).toEqual([]);

  const read = await adapter.getCase(created.id);
  expect(read?.tags).toEqual(tags);
  expect(read?.createdBy).toBe(hostile);
  expect(read?.metadata.hostile).toBe(hostile);
});

test.each(['@', '`', '<', '"', '\\'])('stores the largest tags that EC2 allows, full of %s', async (char) => {
  const tags = Object.fromEntries(
    Array.from({ length: 50 }, (_, i) => [`${i}`.padEnd(128, char), char.repeat(256)])
  );
  const created = await adapter.createCase({ ...caseData, tags });
  expect(github.stored[0].body.length).toBeLessThan(65_000); // GitHub refuses more than 65,535
  expect((await adapter.getCase(created.id))?.tags).toEqual(tags);
});

test('refuses to read or overwrite an issue it cannot parse', async () => {
  const created = await adapter.createCase(caseData);
  const [issue] = github.stored;
  const { body, labels } = structuredClone(issue);
  const broken = [
    null,
    'Edited by hand',
    `${body}\nNote from an analyst`,
    body.replace('"region"', '"area"'),
    body.replace('111122223333', '1","x":{'),
    body.replace(created.id, 'CASE-1-ABCD'),
    body.replace(/"tags": \{[^}]*\}/, '"tags": null'),
  ];
  for (const edited of broken) {
    issue.body = edited;
    await expect(adapter.getCase(created.id)).rejects.toThrow('issue #1');
    await expect(adapter.addCaseMetadata(created.id, { note: 'x' })).rejects.toThrow('issue #1');
    await expect(adapter.updateCaseStatus(created.id, CaseStatus.CLOSED)).rejects.toThrow('issue #1');
    expect(issue).toMatchObject({ body: edited, labels, state: 'open' });
  }

  issue.body = body.replace(/\n/g, '\r\n'); // GitHub's own editor does this
  expect((await adapter.getCase(created.id))?.tags).toEqual(caseData.tags);

  issue.labels = [{ name: 'case' }];
  await expect(adapter.getCase(created.id)).rejects.toThrow('issue #1');
});

test('lists closed cases too', async () => {
  const created = await adapter.createCase(caseData);
  await adapter.closeCase(created.id);
  expect((await adapter.listCases({ status: CaseStatus.CLOSED })).map(({ id }) => id)).toEqual([created.id]);
});

test('lists every case, or the newest ones up to the limit', async () => {
  const ids: string[] = [];
  for (let i = 0; i < 250; i++) {
    const { id } = await adapter.createCase(caseData);
    ids.unshift(id);
    if (i > 0) await adapter.closeCase(id);
  }
  const listed = async (limit?: number) => (await adapter.listCases({ limit })).map(({ id }) => id);

  expect(await listed()).toEqual(ids);
  expect(await listed(150)).toEqual(ids.slice(0, 150));
  expect(await listed(1)).toEqual(ids.slice(0, 1));
});

test('does not report a case as having no findings when it does not know them', async () => {
  const created = await adapter.createCase(caseData);
  await expect(adapter.getCaseSummary(created.id)).rejects.toThrow('not yet implemented');
});
