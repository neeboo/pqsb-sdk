/**
 * Sign a spend of a fresh vault with this library and write what an independent verifier needs: the lock, the raw
 * transaction, and the value of the output it spends.  The point is to be checked by upstream's script model.
 *
 *   node tools/sign-spend.mjs --level 64 --out /tmp/roundtrip.json
 */
import { randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';

import * as bitcoin from 'bitcoinjs-lib';
import * as ecc from 'tiny-secp256k1';

import { der, derInt, hash160, N, R_X, separatorsAfter, sha256 } from '../dist/codec.js';
import { bip143Digest } from '../dist/lock.js';
import { bounds, items } from '../dist/predicate.js';
import { arrangements, encodeNum, LEVELS, run, scriptOf, solveTags, tryTx } from '../dist/tags.js';

const argv = process.argv.slice(2);
const arg = (name, fallback) => {
  const at = argv.indexOf(`--${name}`);
  return at >= 0 ? argv[at + 1] : fallback;
};
const level = Number(arg('level', 64));
const out = arg('out', '/tmp/roundtrip.json');
const spec = LEVELS[level];
if (!spec) throw new Error(`no level ${level}`);

const rand = (bytes) => BigInt('0x' + randomBytes(bytes).toString('hex'));
// the cells upstream uses: each secret in a cell of its own, so the 2N windows around +-s are pairwise apart
const Ltop = bounds(Math.max(...spec.limits))[1];
const lo = Ltop + 1n;
const hi = (N - 1n) / 2n - Ltop;
const width = (hi - lo + 1n) / BigInt(spec.commitments);
const spread = width - 2n * Ltop - 1n;
if (spread < 1n << 200n) throw new Error('the cells are too narrow for this count');
const cells = [...Array(spec.commitments).keys()];
for (let i = cells.length - 1; i > 0; i--) {
  const j = Number(rand(4) % BigInt(i + 1));
  [cells[i], cells[j]] = [cells[j], cells[i]];
}
const scalars = cells.map((c) => lo + BigInt(c) * width + rand(32) % spread);
const key = 1n + rand(32) % (N - 1n);
const key32 = Buffer.from(key.toString(16).padStart(64, '0'), 'hex');
const openings = scalars.map((s) => der(R_X, s));
// the tag the script checks is SHA-256 of the opening: RIPEMD160 of it is the commitment
const tags32 = openings.map((o) => sha256(o));
const script = scriptOf(openings.map((o) => hash160(o)), ecc.pointFromScalar(key32, true), spec.limits, spec.sched, spec.sizes);
const codes = [0, ...separatorsAfter(script)];

const amount = 50000;
const spendTx = (locktime) => ({
  version: 2,
  locktime,
  inputs: [{ txid: '33'.repeat(32), vout: 0, sequence: 0xfffffffd }],
  outputs: [[amount - 3000, '0014' + 'bb'.repeat(20)]],
});

let solution = null;
let tagsChosen = null;
let tx = null;
for (let locktime = 1; locktime <= 400000 && !solution; locktime++) {
  const candidate = spendTx(locktime);
  const z = spec.limits.map((_, i) => bip143Digest(candidate, script.subarray(codes[i]), amount, 0, 1));
  z.push(bip143Digest(candidate, script.subarray(codes[spec.limits.length]), amount, 0, 1));
  const found = tryTx(scalars, spec.limits, z);
  if (!found) continue;
  const byPos = found.map(([j]) => j);
  const solved = solveTags(spec.commitments, spec.sched, spec.sizes, byPos);
  if (!solved) continue;
  const model = run(spec.commitments, spec.sched, spec.sizes, byPos, solved.tags);
  if (!model || !model.ok) continue;
  if (arrangements(spec.commitments, spec.sched, spec.sizes, byPos, Object.values(solved.tags), spec.cap) > spec.cap) continue;
  solution = { z, found };
  tagsChosen = solved;
  tx = candidate;
}
if (!solution) throw new Error('no spend found');

const derFromCompact = (sig64) => {
  const hex = Buffer.from(sig64).toString('hex');
  const r = derInt(BigInt('0x' + hex.slice(0, 64)));
  const s = derInt(BigInt('0x' + hex.slice(64)));
  const body = Buffer.concat([Buffer.from([0x02, r.length]), r, Buffer.from([0x02, s.length]), s]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body, Buffer.from([1])]);
};

const groups = solution.found.map(([j, e], i) => {
  const [T, A, B] = items(solution.z[i + 1], solution.z[i], scalars[j], e);
  return [T, A, openings[j], B, encodeNum(tagsChosen.w[i])];
});
const closing = derFromCompact(
  ecc.sign(Buffer.from(solution.z[solution.z.length - 1].toString(16).padStart(64, '0'), 'hex'), key32),
);
const witness = [
  closing,
  ...Object.keys(tagsChosen.tags)
    .map(Number)
    .sort((a, b) => a - b)
    .map((g) => tags32[tagsChosen.tags[g]]),
  ...groups.slice().reverse().flat(),
  script,
];

const built = new bitcoin.Transaction();
built.version = tx.version;
built.locktime = tx.locktime;
built.addInput(Buffer.from(tx.inputs[0].txid, 'hex').reverse(), 0, tx.inputs[0].sequence, Buffer.alloc(0));
built.setWitness(0, witness);
for (const [value, spk] of tx.outputs) built.addOutput(Buffer.from(spk, 'hex'), BigInt(value));

writeFileSync(
  out,
  JSON.stringify(
    {
      level,
      amount,
      lock: {
        limits: spec.limits,
        schedule: spec.sched,
        joins: spec.sizes,
        cap: spec.cap,
        scalars: scalars.map((s) => s.toString(16).padStart(64, '0')),
        key: key.toString(16).padStart(64, '0'),
        script: script.toString('hex'),
      },
      spend: built.toHex(),
    },
    null,
    1,
  ),
);
console.log(`level ${level}: signed a spend of our own — ${built.toHex().length / 2} bytes, ${witness.length} witness items → ${out}`);
