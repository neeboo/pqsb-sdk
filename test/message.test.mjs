import assert from 'node:assert/strict';
import test from 'node:test';

import { checkVault, createVault, signMessage, verifyMessage } from '../dist/index.js';

test('a message signed by a vault key verifies', () => {
  const lock = checkVault(createVault(64));
  const signed = signMessage('pqsb-list:deadbeef:20000:abc', lock.key);
  assert.equal(signed.signature.length, 128);
  assert.equal(verifyMessage(signed.message, signed.signature, signed.pubkey), true);
});

test('a different message does not verify', () => {
  const lock = checkVault(createVault(64));
  const signed = signMessage('pqsb-list:deadbeef:20000:abc', lock.key);
  assert.equal(verifyMessage('pqsb-list:deadbeef:99999:abc', signed.signature, signed.pubkey), false);
});

test('another vault key does not verify it', () => {
  const one = createVault(64);
  const other = createVault(64);
  const signed = signMessage('hello', one.key);
  assert.equal(verifyMessage('hello', signed.signature, other.pubkey), false);
});

test('a DER signature is accepted as well as the compact one', () => {
  const lock = checkVault(createVault(64));
  const signed = signMessage('der', lock.key);
  // 30 44 02 20 r 02 20 s
  const compact = Uint8Array.from(Buffer.from(signed.signature, 'hex'));
  const der = Buffer.concat([
    Buffer.from([0x30, 0x44, 0x02, 0x20]), Buffer.from(compact.slice(0, 32)),
    Buffer.from([0x02, 0x20]), Buffer.from(compact.slice(32)),
  ]).toString('hex');
  assert.equal(verifyMessage('der', der, signed.pubkey), true);
});
