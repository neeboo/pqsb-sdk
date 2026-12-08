/**
 * The blinded job: the repo's own mode-4 layout (qsb2/solver.py writes it, solver/search.cu reads it), with two
 * changes only.
 *
 *  - p_s0 is zero.  With pflags bit 0 set the kernel reads p_targ and p_tid only; p_s0 is for the other modes.
 *  - The target table holds four shifted targets per scalar: s - a, s + b, -s - b, -s + a, all with the scalar's id.
 *    Two annuli of the same width as the real window, straddling s, cover the true windows around +s; the pair around
 *    -s covers them around -s.  The kernel then accepts exactly what the unblinded job accepts, give or take the pad,
 *    and the server can localise s only to the pad's width.
 *
 * Ported from blind/job_blind.py; the layout is the contract with the CUDA kernel.
 */
import { N, be32 } from './codec.js';
import { Lock, Tx, bip143Preimage } from './lock.js';
import { digestBlock, limbs } from './sha256.js';

const MAGIC = Buffer.from('QSBJOB3\0', 'binary');
const GATE_DIG = 8;

const u32 = (n: number): Buffer => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n >>> 0);
  return b;
};

const u64 = (n: number): Buffer => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n));
  return b;
};

export interface JobOptions {
  start?: number;
  count?: number;
  padBits?: number;
  index?: number; // the input the vault spends, 0 by default
  rng?: (n: number) => number; // an integer in [0, n)
}

export const LOCKTIME_START = 500_000_000;
export const LOCKTIME_COUNT = 1 << 29;

function defaultRng(n: number): number {
  const buf = new Uint32Array(1);
  const limit = Math.floor(0x100000000 / n) * n;
  do {
    crypto.getRandomValues(buf);
  } while (buf[0] >= limit);
  return buf[0] % n;
}

/** The job bytes for one sequence number, over `count` locktimes from `start`. */
export function blindedJob(lock: Lock, tx: Tx, amount: number, opts: JobOptions = {}): Buffer {
  const start = opts.start ?? LOCKTIME_START;
  const count = opts.count ?? LOCKTIME_COUNT;
  const padBits = opts.padBits ?? 160;
  const index = opts.index ?? 0;
  const rng = opts.rng ?? defaultRng;
  const n2 = 2 * lock.n;
  if (n2 > 192) throw new Error(`a blinded pool of 2N openings needs N <= 96, this lock has ${lock.n}`);

  const out: Buffer[] = [];
  out.push(MAGIC, u32(4), u32(1), u32(0), u32(1), Buffer.alloc(200));
  out.push(u32(lock.h), u32(start), u64(count));
  out.push(u32(n2), u32(1 | 4 | 8)); // shared digests, k^-1 = 2
  out.push(Buffer.alloc(32 * n2), Buffer.alloc(32)); // p_s0, p_kinv: never read with pflags bit 0
  const pad = padBits > 0 ? BigInt(1) << BigInt(padBits) : BigInt(0);
  const shift = (): bigint => (pad ? BigInt(rng(Number(pad < BigInt("0xffffffff") ? pad : BigInt("0xffffffff")))) : BigInt(0));
  const targets: [bigint, number][] = [];
  lock.s.forEach((s, j) => {
    const a = shift();
    const b = shift();
    targets.push([(s - a + N) % N, j], [(s + b) % N, j], [(-s - b + BigInt(2) * N) % N, j], [(-s + a + BigInt(2) * N) % N, j]);
  });
  targets.sort((x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : x[1] - y[1]));
  out.push(u32(targets.length));
  for (const [v, j] of targets) out.push(limbs(v), u32(j));

  const order = Array.from({ length: lock.h }, (_, i) => i).sort((a, b) => lock.limits[a] - lock.limits[b]);
  out.push(u32(lock.h + 1));
  for (const i of order) {
    const b = lock.limits[i] - 28;
    const L = (BigInt(1) << BigInt(8 * b - 1)) - BigInt(1);
    const a = BigInt(1) << BigInt(8 * b - 9);
    out.push(limbs(L), limbs(a - BigInt(1)), u32(i), u32(i + 1));
  }
  for (const at of lock.codes) out.push(digestBlock(bip143Preimage(tx, lock.script.subarray(at), amount, index)));
  return Buffer.concat(out);
}

/** Parse the solver's stdout: the locktimes it reports. */
export function parseHits(stdout: string): { hits: number[]; searched?: number; seconds?: number } {
  const hits: number[] = [];
  let searched: number | undefined;
  let seconds: number | undefined;
  for (const line of stdout.split('\n')) {
    const w = line.trim().split(/\s+/);
    if (w[0] === 'HIT') {
      const b = w.find((x) => x.startsWith('b='));
      if (b) hits.push(Number(b.slice(2)));
    } else if (w[0] === 'DONE') {
      const d = new Map(w.slice(1).map((x) => x.split('=') as [string, string]));
      if (d.has('searched')) searched = Number(d.get('searched'));
      if (d.has('seconds')) seconds = Number(d.get('seconds'));
    }
  }
  return { hits, searched, seconds };
}
