import assert from 'node:assert/strict';
import test from 'node:test';

import { ownerTriesBits, kept } from '../dist/figures.js';

// the figures upstream prints in `qsb2 count` (signer: 2^… a spend)
const WANT = { 64: 11.46, 72: 19.46, 77: 24.9, 79: 26.99, 80: 27.46, 85: 32.9, 87: 34.99, 88: 35.46, 93: 40.9, 95: 42.99 };

test('every level costs what upstream says it costs', () => {
  for (const [level, want] of Object.entries(WANT)) {
    const got = ownerTriesBits(Number(level));
    assert.ok(Math.abs(got - want) < 0.02, `level ${level}: ${got.toFixed(2)} against upstream's ${want}`);
  }
});

test('the part kept at a cap is the part inside it', () => {
  // upstream: 113 commitments at cap 1 keeps 19,644 of 60,000 draws
  assert.ok(Math.abs(kept('AllBlCllllf', '422', 113, 1) - 19644 / 60000) < 1e-12);
  assert.ok(Math.abs(kept('AllBlCllllf', '422', 113, 2) - (19644 + 7504) / 60000) < 1e-12);
  // and the nine-position layout keeps about a fifth at cap 4
  assert.ok(Math.abs(kept('AllBlClllllf', '424', 82, 4) - (293 + 427 + 420 + 361) / 8000) < 1e-12);
});
