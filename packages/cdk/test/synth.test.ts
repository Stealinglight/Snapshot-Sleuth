import { expect, test } from 'bun:test';
import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

test('the CDK app synthesizes, including Lambda bundling, without AWS credentials', () => {
  const outdir = mkdtempSync(join(tmpdir(), 'snapshot-sleuth-synth-'));
  try {
    const result = Bun.spawnSync(['bun', 'bin/app.ts'], {
      cwd: join(import.meta.dir, '..'),
      env: { PATH: process.env.PATH, HOME: process.env.HOME, CDK_OUTDIR: outdir },
    });
    expect(result.stderr.toString()).not.toContain('error:');
    expect(result.exitCode).toBe(0);
    expect(readdirSync(outdir)).toContain('snapshot-sleuth-development.template.json');
  } finally {
    rmSync(outdir, { recursive: true, force: true });
  }
}, 60_000);
