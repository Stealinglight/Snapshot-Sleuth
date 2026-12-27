import { afterAll, expect, test } from 'bun:test';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const root = join(import.meta.dir, '../../..');
const workspace = mkdtempSync(join(tmpdir(), 'snapshot-sleuth-build-'));
cpSync(join(root, 'tsconfig.json'), join(workspace, 'tsconfig.json'));
afterAll(() => rmSync(workspace, { recursive: true, force: true }));

// Runs in copies, so that a mistake cannot delete the real sources
test.each(['shared', 'adapters', 'lambda-ts', 'cdk'])(
  'building %s twice and cleaning it never touches its sources',
  async (name) => {
    const original = join(root, 'packages', name);
    const copy = join(workspace, 'packages', name);
    const { main, types } = await Bun.file(join(original, 'package.json')).json();

    mkdirSync(copy, { recursive: true });
    const sourceDirs = name === 'cdk' ? ['bin', 'lib'] : ['src'];
    for (const entry of [...sourceDirs, 'package.json', 'tsconfig.json']) {
      cpSync(join(original, entry), join(copy, entry), { recursive: true });
    }
    symlinkSync(join(original, 'node_modules'), join(copy, 'node_modules'));

    const run = (script: string) => {
      const result = Bun.spawnSync(['bun', 'run', script], { cwd: copy });
      return { exitCode: result.exitCode, output: result.stdout.toString() };
    };
    const sources = () =>
      sourceDirs.flatMap((dir) =>
        existsSync(join(copy, dir)) ? (readdirSync(join(copy, dir), { recursive: true }) as string[]) : []
      );
    const before = sources();

    for (let build = 1; build <= 2; build++) {
      expect(run('build')).toEqual({ exitCode: 0, output: '' });
    }
    expect(existsSync(join(copy, main))).toBe(true);
    expect(existsSync(join(copy, types))).toBe(true);
    expect(sources()).toEqual(before);

    expect(run('clean').exitCode).toBe(0);
    expect(sources()).toEqual(before);
    expect(existsSync(join(copy, main))).toBe(false);

    // An incremental build must notice that its output is gone
    expect(run('build').exitCode).toBe(0);
    expect(existsSync(join(copy, main))).toBe(true);
  },
  120_000
);
