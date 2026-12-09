import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import * as bitcoin from 'bitcoinjs-lib';

import { der, hash160, R_X, compress, mulG, separatorsAfter } from '../dist/codec.js';
import { bip143Digest } from '../dist/lock.js';
import { items, signOf } from '../dist/predicate.js';
import { scriptOf } from '../dist/tags.js';

const load = (level) => {
  const lock = JSON.parse(readFileSync(new URL(`./vectors/level${level}.lock.json`, import.meta.url), 'utf8'));
  const spend = readFileSync(new URL(`./vectors/level${level}.spend.hex`, import.meta.url), 'utf8').trim();
  return { lock, spend };
};

const scalarsOf = (lock) => lock.scalars.map((hex) => BigInt('0x' + hex));

const scriptOfLock = (lock) => {
  const coms = scalarsOf(lock).map((s) => hash160(der(R_X, s)));
  return scriptOf(coms, compress(mulG(BigInt('0x' + lock.key))), lock.limits, lock.schedule, lock.joins);
};

for (const level of [64, 80]) {
  test(`level ${level}: the upstream spend really is a witness of this lock`, () => {
    const { lock, spend } = load(level);
    const script = scriptOfLock(lock);
    const tx = bitcoin.Transaction.fromHex(spend);

    // the vault input is the one whose witness ends with this script
    const same = (a, b) => Buffer.from(a).toString('hex') === b.toString('hex');
    const at = tx.ins.findIndex((input) => same(input.witness.at(-1), script));
    assert.ok(at >= 0, 'a witness carries the witness script');

    const witness = tx.ins[at].witness.map((item) => Buffer.from(item));
    const amount = tx.outs.reduce((sum, out) => sum + Number(out.value), 0) + 2000; // fixture spend: 50,000 in, 2,000 fee
    const codes = [0, ...separatorsAfter(script)];
    assert.equal(codes.length, lock.limits.length + 1);

    const asTx = {
      version: tx.version,
      locktime: tx.locktime,
      inputs: tx.ins.map((input) => ({
        txid: Buffer.from(input.hash).reverse().toString('hex'),
        vout: input.index,
        sequence: input.sequence,
      })),
      outputs: tx.outs.map((out) => [Number(out.value), Buffer.from(out.script).toString('hex')]),
    };

    const digest = (i) => bip143Digest(asTx, script.subarray(codes[i]), amount, at, 1);
    const z = lock.limits.map((_, i) => digest(i));
    z.push(digest(lock.limits.length));

    const heap = new Set(witness.map((item) => item.toString('hex')));
    let found = 0;
    for (let i = 0; i < lock.limits.length; i++) {
      // z0 is the digest after the position, z1 the one before it
      const z0 = z[i + 1];
      const z1 = z[i];
      let hit = null;
      for (let j = 0; j < lock.scalars.length && !hit; j++) {
        const e = signOf(z0, z1, scalarsOf(lock)[j], lock.limits[i]);
        if (e) hit = { j, e };
      }
      assert.ok(hit, `position ${i} has an opening that passes at ${lock.limits[i]} bytes`);
      const [T, A, B] = items(z0, z1, scalarsOf(lock)[hit.j], hit.e);
      const opening = der(R_X, scalarsOf(lock)[hit.j]);
      for (const [what, item] of [['T', T], ['A', A], ['opening', opening], ['B', B]]) {
        assert.ok(heap.has(item.toString('hex')), `position ${i}: the witness carries its ${what}`);
      }
      found += 1;
    }
    assert.equal(found, lock.limits.length);
  });
}
