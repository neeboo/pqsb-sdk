/**
 * The case a WebGPU dispatch needs: the two gates' preimages and padded tails, and the windows the signed scalars
 * accept, bucketed by the top eight bits of d.  Mirrors test/pqsb/gpu-case.ts, which builds the same thing for tests.
 */
import { Lock, Tx, bip143Preimage } from './lock.js';
import { bounds } from './predicate.js';
import { N } from './codec.js';

export interface GpuBucket {
  lo: string;
  hi: string;
}

export interface GpuCase {
  start: number;
  count: number;
  perThread: number;
  pre0: string;
  pre1: string;
  cutWords0: number;
  cutWords1: number;
  lockOff0: number;
  lockOff1: number;
  tail0: string;
  tail1: string;
  blocks0: number;
  blocks1: number;
  bucketCount: number;
  maxPer: number;
  buckets: GpuBucket[][];
}


const le = (v: bigint, bytes = 32): string => {
  const b = new Uint8Array(bytes);
  let x = v;
  for (let i = 0; i < bytes; i++) {
    b[i] = Number(x & BigInt(0xff));
    x >>= BigInt(8);
  }
  return Buffer.from(b).toString('hex');
};

function paddedTail(pre: Buffer): { tail: string; lockOff: number; blocks: number; cutWords: number } {
  const cut = Math.floor((pre.length - 8) / 64) * 64;
  const tailLen = pre.length - cut;
  const blocks = Math.ceil((tailLen + 9) / 64);
  const buf = new Uint8Array(blocks * 64);
  buf.set(pre.subarray(cut));
  buf[tailLen] = 0x80;
  const bits = BigInt(pre.length) * BigInt(8);
  for (let i = 0; i < 8; i++) buf[blocks * 64 - 8 + i] = Number((bits >> BigInt(8 * (7 - i))) & BigInt(0xff));
  return { tail: Buffer.from(buf).toString('hex'), lockOff: pre.length - 8 - cut, blocks, cutWords: cut / 4 };
}

export function buildCase(lock: Lock, tx: Tx, amount: number, index: number, start: number, count: number, perThread = 16): GpuCase {
  const gate = lock.limits.reduce((b, d, i) => (d < lock.limits[b] ? i : b), 0);
  const pre0 = bip143Preimage(tx, lock.script.subarray(lock.codes[gate]), amount, index);
  const pre1 = bip143Preimage(tx, lock.script.subarray(lock.codes[gate + 1]), amount, index);
  const t0 = paddedTail(pre0);
  const t1 = paddedTail(pre1);
  const [a, L] = bounds(lock.limits[gate]);

  const keys: bigint[] = [];
  lock.s.forEach((s) => {
    keys.push(s);
    keys.push(N - s);
  });
  keys.sort((x, y) => (x < y ? -1 : x > y ? 1 : 0));
  const BUCKETS = 256;
  const lists: { lo: bigint; hi: bigint }[][] = Array.from({ length: BUCKETS }, () => []);
  const addInterval = (lo: bigint, hi: bigint) => {
    const put = (l: bigint, h: bigint) => {
      let cur = l;
      for (;;) {
        const b = Number(cur >> BigInt(248));
        const edge = (BigInt(b) + BigInt(1)) << BigInt(248);
        const top = edge - BigInt(1);
        const hh = h < top ? h : top;
        lists[b].push({ lo: cur, hi: hh });
        if (hh >= h) break;
        cur = hh + BigInt(1);
      }
    };
    if (lo <= hi) put(lo, hi);
    else {
      put(lo, N - BigInt(1));
      put(BigInt(0), hi);
    }
  };
  for (const v of keys) {
    addInterval(((a - v) % N + N) % N, ((L - v) % N + N) % N);
    addInterval(((N - L - v) % N + N) % N, ((N - a - v) % N + N) % N);
  }
  const maxPer = Math.max(...lists.map((l) => l.length));

  return {
    start,
    count,
    perThread,
    pre0: pre0.toString('hex'),
    pre1: pre1.toString('hex'),
    cutWords0: t0.cutWords,
    cutWords1: t1.cutWords,
    lockOff0: t0.lockOff,
    lockOff1: t1.lockOff,
    tail0: t0.tail,
    tail1: t1.tail,
    blocks0: t0.blocks,
    blocks1: t1.blocks,
    bucketCount: BUCKETS,
    maxPer,
    buckets: lists.map((l) => l.map((i) => ({ lo: le(i.lo), hi: le(i.hi) }))),
  };
}

