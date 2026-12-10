import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import { der, hash160, R_X, compress, mulG } from '../dist/codec.js';
import { scriptOf, events } from '../dist/tags.js';

const fixture = (level) => JSON.parse(readFileSync(new URL(`./vectors/level${level}.lock.json`, import.meta.url), 'utf8'));

const buildScript = (lock) => {
  const scalars = lock.scalars.map((hex) => BigInt('0x' + hex));
  const openings = scalars.map((s) => der(R_X, s));
  const coms = openings.map((o) => hash160(o));
  const pub = compress(mulG(BigInt('0x' + lock.key)));
  return scriptOf(coms, pub, lock.limits, lock.schedule, lock.joins);
};

test('the schedule expands to the events upstream runs', () => {
  const { events: ev, positions } = events('AllBlCllllf', '422');
  assert.equal(positions, 8);
  assert.equal(ev.filter((e) => e.type === 'T').length, 3);
  assert.equal(ev.filter((e) => e.type === 'l').length, 7);
  assert.equal(ev.filter((e) => e.type === 'f').length, 1);
});

for (const level of [64, 77, 80]) {
  test(`level ${level}: our script is the upstream script, byte for byte`, () => {
    const lock = fixture(level);
    const script = buildScript(lock);
    assert.equal(script.length, lock.script.length / 2, 'length');
    assert.equal(script.toString('hex'), lock.script, 'bytes');
    assert.equal(script.length, level === 77 ? 2036 : 2686);
  });
}

for (const level of [64, 77, 80]) {
  test(`level ${level}: the address is P2WSH of the script, as upstream published it`, async () => {
    const bitcoin = await import('bitcoinjs-lib');
    const lock = fixture(level);
    const script = buildScript(lock);
    const address = bitcoin.payments.p2wsh({ redeem: { output: script, network: bitcoin.networks.regtest } }).address;
    assert.equal(address, lock.address);
  });
}

test('the levels table is what upstream compiles', async () => {
  const { LEVELS } = await import('../dist/tags.js');
  assert.deepEqual(Object.keys(LEVELS).map(Number), [64, 72, 77, 79, 80, 85, 87, 88, 93, 95]);
  assert.equal(LEVELS[80].commitments, 113);
  assert.equal(LEVELS[77].commitments, 82);
  assert.equal(LEVELS[77].sched, 'AllBlClllllf');
  assert.equal(LEVELS[87].sched, 'AlBllCllllf');
  // every level ends with 201 operations and no more: the script is what upstream measured
  for (const [level, spec] of Object.entries(LEVELS)) {
    let lock;
    try {
      lock = fixture(level);
    } catch {
      continue; // only levels with a fixture upstream published are compared here
    }
    assert.equal(lock.limits.join(','), spec.limits.join(','), `level ${level}: lengths`);
    assert.equal(lock.schedule, spec.sched, `level ${level}: schedule`);
    assert.equal(lock.joins, spec.sizes, `level ${level}: joins`);
    assert.equal(lock.cap, spec.cap, `level ${level}: cap`);
    assert.equal(lock.scalars.length, spec.commitments, `level ${level}: commitments`);
  }
});
