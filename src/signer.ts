/**
 * Preparing a PQSB spend: the signer's part of a transaction whose shape is already fixed.
 *
 * The search varies the input's sequence number and the transaction's locktime only, so everything else -- inputs,
 * outputs, amounts -- must be final before this runs.  The witness is bound to the transaction; changing any other
 * byte afterwards invalidates it.
 */
import { Lock, Tx, VaultJSON } from './lock.js';
import { blindedJob } from './job.js';
import { Provider, solve } from './provider.js';
import { signOf } from './predicate.js';
import { picks } from './lock.js';
import { localSearch } from './local.js';

const factorial = (n: number): number => (n <= 1 ? 1 : n * factorial(n - 1));

/**
 * The orders of the h openings the script accepts when only this spend's k tags can be shown: how many ways a forger
 * could lay the same openings out.  Ported from p2wsh_pins.arrangements.
 */
export function arrangements(n: number, h: number, k: number, gates: number[], tags: number[]): number {
  const gateSet = gates.slice();
  const tagSet = new Set(tags);
  const memo = new Map<string, number>();
  const go = (used: number[], shown: number[]): number => {
    const key = used.join(',') + '|' + shown.join(',');
    const hit = memo.get(key);
    if (hit !== undefined) return hit;
    const i = used.length;
    let total = 0;
    if (i === k) {
      total = factorial(h - k);
    } else {
      const gone = new Set([...used, ...shown]);
      for (const g of gateSet) {
        if (used.includes(g)) continue;
        let at = g + 1;
        let skip = i;
        while (at < n && (gone.has(at) || skip)) {
          if (!gone.has(at)) skip -= 1;
          at += 1;
        }
        if (at < n && tagSet.has(at) && !shown.includes(at)) total += go([...used, g], [...shown, at]);
      }
    }
    memo.set(key, total);
    return total;
  };
  return go([], []);
}

export interface SpendOptions {
  index?: number; // the vault's input, 0 by default
  local?: boolean; // search here rather than at the provider
  parallel?: (req: any) => Promise<number[] | null>; // the worker pool, when the caller has one
  gpu?: (c: any) => Promise<number[] | null>; // the WebGPU engine, when the caller has one
  sequences?: number; // sequence numbers to try
  padBits?: number;
  start?: number;
  count?: number;
  chunk?: number; // locktimes per request: progress between them
  log?: (s: string) => void;
  onProgress?: (p: { sequence: number; chunk: number; chunks: number; tries: number; seconds: number }) => void;
}

export interface Spend {
  kernel?: 'wasm' | 'ts' | 'gpu';
  locktime: number;
  sequence: number;
  sol: [number, number][];
  witness: Buffer[];
  tries: number;
  seconds: number;
}

/** One entry per position, all distinct, or null: the signer's test of a transaction. */
export function exactSolution(lock: Lock, tx: Tx, amount: number, index = 0): [number, number][] | null {
  const dig = lock.digests(tx, amount, index);
  const cand: [number, number][][] = [];
  for (let i = 0; i < lock.h; i++) {
    const c: [number, number][] = [];
    for (let j = 0; j < lock.n; j++) {
      const e = signOf(dig[i + 1], dig[i], lock.s[j], lock.limits[i]);
      if (e) c.push([j, e]);
    }
    if (!c.length) return null;
    cand.push(c);
  }
  const cutoff = factorial(lock.h - lock.k); // the most arrangements a spend may leave a forger
  const out: [number, number][] = [];
  const go = (i: number): boolean => {
    if (i === lock.h) {
      const got = picks(lock.n, lock.k, out.map(([j]) => j));
      return !!got && arrangements(lock.n, lock.h, lock.k, out.map(([j]) => j), got[1]) <= cutoff;
    }
    for (const [j, e] of cand[i]) {
      if (out.some(([x]) => x === j)) continue;
      out.push([j, e]);
      if (go(i + 1)) return true;
      out.pop();
    }
    return false;
  };
  return go(0) ? out : null;
}

/** The same, on this machine's CPU: no provider, no network. */
async function localSpend(
  lock: Lock,
  tx: Tx,
  amount: number,
  index: number,
  sequences: number,
  opts: SpendOptions,
  log: (s: string) => void,
): Promise<Spend> {
  let tries = 0;
  for (let seq = 1; seq <= sequences; seq++) {
    tx.inputs[index].sequence = 0x80000000 + seq;
    const res = await localSearch(lock, tx, amount, {
      index,
      start: opts.start ?? 500_000_000,
      count: opts.count ?? 1 << 29,
      parallel: opts.parallel,
      gpu: opts.gpu,
      onProgress: (p) => opts.onProgress?.({ sequence: seq, chunk: p.chunk, chunks: p.chunks, tries: tries + p.tries, seconds: 0 }),
    });
    tries += res?.tries ?? opts.count ?? 1 << 29;
    if (!res) continue;
    log(`local: locktime ${res.locktime} after ${res.tries.toLocaleString()} tries (${res.kernel})`);
    // the solution is bound to this locktime: set it before rebuilding the witness, or the script sees another message
    tx.locktime = res.locktime;
    const sol = exactSolution(lock, tx, amount, index);
    if (!sol) continue;
    return { kernel: res.kernel, locktime: res.locktime, sequence: tx.inputs[index].sequence, sol, witness: lock.witness(tx, amount, sol, index), tries, seconds: 0 };
  }
  throw new Error(`no solution in ${sequences} sequence numbers, searched locally`);
}

/** Search for a (locktime, sequence) this vault can spend this transaction with, and build the witness. */
export async function prepareSpend(
  vault: VaultJSON,
  tx: Tx,
  amount: number,
  provider: Provider | undefined,
  opts: SpendOptions = {},
): Promise<Spend> {
  const lock = new Lock(vault);
  const index = opts.index ?? 0;
  const log = opts.log ?? (() => undefined);
  const sequences = opts.sequences ?? 64;
  if (opts.local || !provider) {
    return localSpend(lock, tx, amount, index, sequences, opts, log);
  }
  const start = opts.start ?? 500_000_000;
  const count = opts.count ?? 1 << 29;
  const chunk = Math.min(opts.chunk ?? 1 << 26, count);
  const chunks = Math.ceil(count / chunk);
  let tries = 0;
  let seconds = 0;
  for (let seq = 1; seq <= sequences; seq++) {
    tx.inputs[index].sequence = 0x80000000 + seq;
    for (let c = 0; c < chunks; c++) {
      const job = blindedJob(lock, tx, amount, {
        index,
        start: start + c * chunk,
        count: chunk,
        padBits: opts.padBits ?? 160,
      });
      const res = await solve(provider, job, { maxHits: 8 });
      tries += res.searched ?? 0;
      seconds += res.seconds;
      opts.onProgress?.({ sequence: seq, chunk: c + 1, chunks, tries, seconds });
      log(`sequence ${seq}, chunk ${c + 1}/${chunks}: ${res.hits.length} hit(s) in ${res.seconds.toFixed(2)} s`);
      for (const lt of res.hits) {
        tx.locktime = lt;
        const sol = exactSolution(lock, tx, amount, index);
        if (!sol) continue;
        return { locktime: lt, sequence: tx.inputs[index].sequence, sol, witness: lock.witness(tx, amount, sol, index), tries, seconds };
      }
    }
  }
  throw new Error(`no solution in ${sequences} sequence numbers (${tries.toLocaleString()} tries)`);
}
