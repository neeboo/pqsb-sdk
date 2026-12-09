import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import * as bitcoin from 'bitcoinjs-lib';

import { der, hash160, R_X, compress, mulG, separatorsAfter } from '../dist/codec.js';
import { bip143Digest } from '../dist/lock.js';
import { scriptOf, tryTx } from '../dist/tags.js';

for (const level of [64]) {
  test(`level ${level}: our search finds the openings of the upstream spend from scratch`, () => {
    const lock = JSON.parse(readFileSync(new URL(`./vectors/level${level}.lock.json`, import.meta.url), 'utf8'));
    const spend = readFileSync(new URL(`./vectors/level${level}.spend.hex`, import.meta.url), 'utf8').trim();
    const scalar = lock.scalars.map((hex) => BigInt('0x' + hex));
    const script = scriptOf(
      scalar.map((s) => hash160(der(R_X, s))),
      compress(mulG(BigInt('0x' + lock.key))),
      lock.limits,
      lock.schedule,
      lock.joins,
    );

    const tx = bitcoin.Transaction.fromHex(spend);
    const same = (a, b) => Buffer.from(a).toString('hex') === b.toString('hex');
    const at = tx.ins.findIndex((input) => same(input.witness.at(-1), script));
    const amount = tx.outs.reduce((sum, out) => sum + Number(out.value), 0) + 2000;
    const codes = [0, ...separatorsAfter(script)];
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
    const z = lock.limits.map((_, i) => bip143Digest(asTx, script.subarray(codes[i]), amount, at, 1));
    z.push(bip143Digest(asTx, script.subarray(codes[lock.limits.length]), amount, at, 1));

    const solution = tryTx(scalar, lock.limits, z);
    assert.ok(solution, 'every position has an opening that passes');
    assert.equal(solution.length, lock.limits.length);
    assert.equal(new Set(solution.map(([j]) => j)).size, lock.limits.length, 'the entries are distinct');

    // and the witness the upstream spend carries names exactly these entries
    const witness = tx.ins[at].witness.map((item) => Buffer.from(item).toString('hex'));
    for (const [j] of solution) {
      assert.ok(witness.includes(der(R_X, scalar[j]).toString('hex')), `entry ${j} is in the witness`);
    }
  });
}
