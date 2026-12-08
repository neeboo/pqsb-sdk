import assert from 'node:assert/strict';
import test from 'node:test';

import * as bitcoin from 'bitcoinjs-lib';

import { checkVault, createVault, prepareSpend, vaultAddress, vaultFromJSON, vaultToJSON } from '../dist/index.js';

test('a vault round-trips through JSON and keeps its address', () => {
  const vault = createVault(64);
  const address = vaultAddress(checkVault(vault).script, bitcoin.networks.regtest);
  assert.match(address, /^bcrt1q/);
  const again = vaultFromJSON(vaultToJSON(vault));
  assert.equal(vaultAddress(checkVault(again).script, bitcoin.networks.regtest), address);
});

test('spending a 64-bit vault finds a witness and the script hashes to its address', async () => {
  const vault = createVault(64);
  const lock = checkVault(vault);
  const address = vaultAddress(lock.script, bitcoin.networks.regtest);
  const tx = {
    version: 2,
    locktime: 0,
    inputs: [{ txid: '11'.repeat(32), vout: 0, sequence: 0xfffffffd }],
    outputs: [[546, Buffer.from(bitcoin.address.toOutputScript(address, bitcoin.networks.regtest)).toString('hex')]],
  };
  const spend = await prepareSpend(vault, tx, 546, undefined, { local: true, count: 1 << 21 });
  assert.ok(spend.locktime > 0);
  assert.equal(spend.witness.at(-1).equals(lock.script), true);
  const sha256 = (await import('node:crypto')).createHash('sha256').update(spend.witness.at(-1)).digest('hex');
  assert.equal('0020' + sha256, Buffer.from(bitcoin.address.toOutputScript(address, bitcoin.networks.regtest)).toString('hex'));
});
