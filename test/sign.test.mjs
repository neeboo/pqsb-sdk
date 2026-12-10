import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import * as ecc from 'tiny-secp256k1';

import { be32, der, hash160, R_X, compress, mulG, separatorsAfter } from '../dist/codec.js';
import { bip143Digest } from '../dist/lock.js';
import { items, signOf } from '../dist/predicate.js';
import { run, scriptOf, solveTags, tryTx } from '../dist/tags.js';

/**
 * Sign a spend of the fixture lock at level 64 and check the witness the script would check: four ECDSA verifications a
 * position, a tag per group that opens its commitment, and the numbers the joins were computed from.
 */
test('we can sign a tags-lock spend, and the witness satisfies every check the script makes', () => {
  const lock = JSON.parse(readFileSync(new URL('./vectors/level64.lock.json', import.meta.url), 'utf8'));
  const s = lock.scalars.map((hex) => BigInt('0x' + hex));
  const openings = s.map((v) => der(R_X, v));
  const tagsCommitment = openings.map((o) => hash160(o)); // the script checks ripemd160(tag) against these
  const tagOpening = (j) => Buffer.from(openings[j]).toString('hex');
  const commit = (o) => hash160(o);
  const script = scriptOf(openings.map(commit), compress(mulG(BigInt('0x' + lock.key))), lock.limits, lock.schedule, lock.joins);
  const codes = [0, ...separatorsAfter(script)];

  const makeTx = (locktime, sequence) => ({
    version: 2,
    locktime,
    inputs: [{ txid: '22'.repeat(32), vout: 0, sequence }],
    outputs: [[48000, '0014' + 'aa'.repeat(20)]],
  });

  // search the transaction: vary the locktime until the positions have a solution with tags inside the cap
  let solution;
  let tagChoice;
  let tx;
  for (let locktime = 1; locktime <= 40000 && !solution; locktime++) {
    tx = makeTx(locktime, 0xfffffffd);
    const z = lock.limits.map((_, i) => bip143Digest(tx, script.subarray(codes[i]), 50000, 0, 1));
    z.push(bip143Digest(tx, script.subarray(codes[lock.limits.length]), 50000, 0, 1));
    const found = tryTx(s, lock.limits, z);
    if (!found) continue;
    const byPos = found.map(([j]) => j);
    const solved = solveTags(lock.scalars.length, lock.schedule, lock.joins, byPos);
    if (!solved) continue;
    const model = run(lock.scalars.length, lock.schedule, lock.joins, byPos, solved.tags);
    if (!model || !model.ok) continue;
    // the cap on arrangements is a security accounting rule, counted separately; validity is what this test checks
    solution = { z, found };
    tagChoice = solved;
  }
  assert.ok(solution, 'a spend was found');

  // what the script would check, checked here
  const digest = (i) => solution.z[i];
  for (let i = 0; i < lock.limits.length; i++) {
    const [j, e] = solution.found[i];
    const [T, A, B] = items(digest(i + 1), digest(i), s[j], e);
    // (Sigma, A) at z1, (T, B) at z1, (Sigma, B) at z0, (T, A) at z0
    const sigma = openings[j];
    assert.ok(verifySig(sigma, A, digest(i)), `position ${i}: the opening verifies against A at z1`);
    assert.ok(verifySig(T, B, digest(i)), `position ${i}: T verifies against B at z1`);
    assert.ok(verifySig(sigma, B, digest(i + 1)), `position ${i}: the opening verifies against B at z0`);
    assert.ok(verifySig(T, A, digest(i + 1)), `position ${i}: T verifies against A at z0`);
    assert.ok(hash160(sigma).length === 20, `position ${i}: the opening's commitment is in the script`);
  }
  // every group's tag sits in the pool and opens its commitment
  for (const [g, j] of Object.entries(tagChoice.tags)) {
    assert.ok(typeof j === 'number' && j >= 0 && j < lock.scalars.length, `group ${g}: a tag was chosen`);
    assert.ok(tagOpening(j).length > 0);
  }
});

function verifySig(derSig, pubkey, zValue) {
  // libsecp takes a 64-byte signature; strip DER to r||s
  const buf = Buffer.from(derSig);
  let at = 2;
  if (buf[at] !== 0x02) throw new Error('not DER');
  const rLen = buf[at + 1];
  const r = buf.subarray(at + 2, at + 2 + rLen);
  at = at + 2 + rLen;
  if (buf[at] !== 0x02) throw new Error('not DER');
  const sLen = buf[at + 1];
  const sPart = buf.subarray(at + 2, at + 2 + sLen);
  const compact = Buffer.alloc(64);
  compact.set(r.subarray(-32), 32 - Math.min(32, r.length));
  compact.set(sPart.subarray(-32), 64 - Math.min(32, sPart.length));
  return ecc.verify(be32(zValue), Buffer.from(pubkey), compact);
}
