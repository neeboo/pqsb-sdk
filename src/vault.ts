/**
 * Making a vault: fresh secrets in their cells, the script, the address, and the checks a lock must pass.
 * Ported from qsb2/p2wsh_pins.py (LEVELS, Lock.generate, check_setup).
 */
import * as bitcoin from 'bitcoinjs-lib';
import { N } from './codec.js';
import { bounds } from './predicate.js';
import { Lock, VaultJSON } from './lock.js';

/** level: (lengths of T by position, commitments, pinned positions), as docs/pins.md lists them. */
export const LEVELS: Record<number, { limits: number[]; n: number; pins: number }> = {
  64: { limits: [58, 59, 59, 59, 59, 59, 59, 59, 59], n: 79, pins: 4 },
  72: { limits: [57, 59, 59, 59, 59, 59, 59, 59, 59], n: 79, pins: 4 },
  80: { limits: [56, 59, 59, 59, 59, 59, 59, 59, 59], n: 79, pins: 4 },
  87: { limits: [55, 59, 59, 59, 59, 59, 59, 59], n: 88, pins: 6 },
  88: { limits: [55, 59, 59, 59, 59, 59, 59, 59, 59], n: 79, pins: 4 },
  95: { limits: [55, 58, 59, 59, 59, 59, 59, 59], n: 88, pins: 6 },
};

/** A uniform integer in [0, n), from the platform's CSPRNG, by rejection over the smallest byte range. */
export function randBelow(n: bigint): bigint {
  if (n <= BigInt(0)) throw new Error('randBelow needs n > 0');
  const bits = n.toString(2).length;
  const bytes = Math.ceil(bits / 8);
  const excess = bytes * 8 - bits;
  for (;;) {
    const buf = new Uint8Array(bytes);
    crypto.getRandomValues(buf);
    if (excess) buf[0] &= 0xff >> excess;
    let v = BigInt(0);
    for (const b of buf) v = (v << BigInt(8)) | BigInt(b);
    if (v < n) return v;
  }
}

function shuffle<T>(a: T[]): T[] {
  for (let i = a.length - 1; i > 0; i--) {
    const j = Number(randBelow(BigInt(i + 1)));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

/** A vault at `level`, with the secrets a spend will need. */
/** `sighash` 1 for a holding vault, 0x83 for one that will be listed (SINGLE|ANYONECANPAY). */
export function createVault(level: number, sighash = 1): VaultJSON {
  const spec = LEVELS[level];
  if (!spec) throw new Error(`no level ${level}`);
  const { limits, n, pins } = spec;
  const L = bounds(Math.max(...limits))[1];
  const lo = L + BigInt(1);
  const hi = (N - BigInt(1)) / BigInt(2) - L;
  const width = (hi - lo + BigInt(1)) / BigInt(n);
  const spread = width - BigInt(2) * L - BigInt(1);
  if (spread < BigInt(1) << BigInt(200)) throw new Error('the cells are too narrow for this level');
  const cells = shuffle(Array.from({ length: n }, (_, i) => i));
  const scalars = cells.map((c) => lo + BigInt(c) * width + randBelow(spread));
  const key = BigInt(1) + randBelow(N - BigInt(1));
  const vault: VaultJSON = {
    level,
    limits,
    pins,
    scalars: scalars.map((s) => s.toString(16).padStart(64, '0')),
    key: key.toString(16).padStart(64, '0'),
    ...(sighash === 1 ? {} : { sighash }),
  };
  checkVault(vault);
  return vault;
}

/** The checks a vault must pass: the script it implies, its 201 operations, distinct commitments, apart windows. */
export function checkVault(v: VaultJSON): Lock {
  const lock = new Lock(v);
  if (lock.n !== v.scalars.length || lock.h !== v.limits.length) throw new Error('bad shape');
  if (lock.codes.length !== lock.h + 1) throw new Error('a position without a separator');
  if (new Set(lock.coms.map((c) => c.toString('hex'))).size !== lock.n) throw new Error('two commitments are the same');
  const L = bounds(Math.max(...v.limits))[1];
  const signed = lock.s.flatMap((x) => [x, N - x]).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const gaps = signed.slice(1).map((x, i) => x - signed[i]).concat(signed[0] + N - signed[signed.length - 1]);
  if (gaps.some((g) => g <= BigInt(2) * L)) throw new Error('two acceptance windows overlap');
  return lock;
}

/** The P2WSH address of a lock's script. */
export function vaultAddress(script: Buffer, network: bitcoin.Network): string {
  const p = bitcoin.payments.p2wsh({ redeem: { output: script, network }, network });
  if (!p.address) throw new Error('no address');
  return p.address;
}

/** A vault as its JSON text, for a backup file. */
export function vaultToJSON(v: VaultJSON): string {
  return JSON.stringify(v, null, 1);
}

/** A vault from the text of a backup file, checked before it is stored. */
export function vaultFromJSON(text: string): VaultJSON {
  const v = JSON.parse(text) as VaultJSON;
  if (!Array.isArray(v.scalars) || typeof v.key !== 'string' || !Array.isArray(v.limits) || typeof v.pins !== 'number') {
    throw new Error('not a vault file');
  }
  checkVault(v);
  return v;
}
