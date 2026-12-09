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

for (const level of [64, 80]) {
  test(`level ${level}: our script is the upstream script, byte for byte`, () => {
    const lock = fixture(level);
    const script = buildScript(lock);
    assert.equal(script.length, lock.script.length / 2, 'length');
    assert.equal(script.toString('hex'), lock.script, 'bytes');
    assert.equal(script.length, 2686);
  });
}

for (const level of [64, 80]) {
  test(`level ${level}: the address is P2WSH of the script, as upstream published it`, async () => {
    const bitcoin = await import('bitcoinjs-lib');
    const lock = fixture(level);
    const script = buildScript(lock);
    const address = bitcoin.payments.p2wsh({ redeem: { output: script, network: bitcoin.networks.regtest } }).address;
    assert.equal(address, lock.address);
  });
}
