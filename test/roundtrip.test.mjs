import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

/**
 * Sign a spend of a fresh vault with this library, then hand it to the upstream script model.  Skipped unless
 * PQSB_UPSTREAM points at PQSB/pqai-btc-everything/implementation-app, because the verdict has to come from their
 * code, and their code is a clone away.
 */
const upstream = process.env.PQSB_UPSTREAM;

test('a spend we sign is accepted by the upstream script model', { skip: !upstream && 'set PQSB_UPSTREAM to the upstream implementation-app' }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'pqsb-roundtrip-'));
  const out = join(dir, 'roundtrip.json');
  try {
    execFileSync(process.execPath, [new URL('../tools/sign-spend.mjs', import.meta.url).pathname, '--level', '64', '--out', out], {
      stdio: 'pipe',
    });
    const verdict = execFileSync('python3', [join(upstream, 'upverify.py'), out], { encoding: 'utf8' });
    assert.match(verdict, /accepted=True/, verdict);
    const report = JSON.parse(readFileSync(out, 'utf8'));
    assert.equal(report.level, 64);
    assert.ok(report.spend.length > 4000);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
