/**
 * The local searcher: the same test the provider's kernel makes, on the CPU of the machine that holds the secrets.
 *
 * The Rust kernel (pqsb-wasm, embedded below) keeps the SHA-256 state of each gate's preimage up to the block that
 * carries the locktime, so one try is two compressions and a 256-bit comparison.  When WebAssembly is not available
 * the same search runs in TypeScript: slower, but the wallet still works.
 */
import { N, mod } from './codec.js';
import { Lock, Tx, bip143Preimage } from './lock.js';
import { bounds } from './predicate.js';
import { compress, midstate } from './sha256.js';
import { buildCase, GpuCase } from './gpu-case.js';
import { exactSolution } from './signer.js';

const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

const le32 = (v: bigint): Uint8Array => {
  const b = new Uint8Array(32);
  let x = v;
  for (let i = 0; i < 32; i++) {
    b[i] = Number(x & BigInt(0xff));
    x >>= BigInt(8);
  }
  return b;
};

/** The signed scalars: +s with e = 1 and -s with e = -1, ascending, the way the kernel searches them. */
function signedKeys(lock: Lock): bigint[] {
  const keys: bigint[] = [];
  lock.s.forEach((s) => {
    keys.push(s);
    if (s !== N - s) keys.push(N - s);
  });
  return keys.sort((x, y) => (x < y ? -1 : x > y ? 1 : 0));
}

interface Tail {
  mid: number[];
  tail: Uint8Array;
  lockOff: number;
  totalLen: number;
  blocks: number;
}

function tailOf(pre: Buffer): Tail {
  const cut = Math.floor((pre.length - 8) / 64) * 64;
  const tailLen = pre.length - cut;
  return {
    mid: midstate(pre.subarray(0, cut)),
    tail: Uint8Array.from(pre.subarray(cut)),
    lockOff: pre.length - 8 - cut,
    totalLen: pre.length,
    blocks: Math.ceil((tailLen + 9) / 64),
  };
}

/** The TypeScript path: sha256d of the preimage with this locktime, from the tail's state. */
function digestAt(t: Tail, locktime: number, buf: Uint8Array): bigint {
  const len = t.blocks * 64;
  buf.fill(0, 0, len);
  buf.set(t.tail, 0);
  buf[t.lockOff] = locktime & 0xff;
  buf[t.lockOff + 1] = (locktime >>> 8) & 0xff;
  buf[t.lockOff + 2] = (locktime >>> 16) & 0xff;
  buf[t.lockOff + 3] = (locktime >>> 24) & 0xff;
  buf[t.tail.length] = 0x80;
  const bits = BigInt(t.totalLen) * BigInt(8);
  for (let i = 0; i < 8; i++) buf[len - 8 + i] = Number((bits >> BigInt(8 * (7 - i))) & BigInt(0xff));
  let s = t.mid.slice();
  for (let b = 0; b < t.blocks; b++) {
    const c = compress(s, Buffer.from(buf.subarray(b * 64, (b + 1) * 64)));
    s = s.map((x, i) => (x + c[i]) >>> 0);
  }
  const inner = Buffer.alloc(32);
  s.forEach((x, i) => inner.writeUInt32BE(x >>> 0, 4 * i));
  const outer = Buffer.alloc(64);
  inner.copy(outer);
  outer[32] = 0x80;
  outer.writeBigUInt64BE(BigInt(256), 56);
  const d = compress(IV.slice(), outer).map((x, i) => (x + IV[i]) >>> 0); // the state has to be added back
  const out = Buffer.alloc(32);
  d.forEach((x, i) => out.writeUInt32BE(x >>> 0, 4 * i));
  return BigInt('0x' + out.toString('hex'));
}

export interface LocalSearchOptions {
  index?: number;
  start?: number;
  count?: number;
  chunk?: number;
  /** The WebGPU engine: a slice's hits, or null where there is no GPU. */
  gpu?: (c: GpuCase) => Promise<number[] | null>;
  /** The search of one slice in a worker; without it, one engine on this thread. */
  parallel?: (req: {
    pre0: string;
    pre1: string;
    keys: string[];
    a: string;
    l: string;
    start: number;
    count: number;
    cap: number;
  }) => Promise<number[] | null>;
  onProgress?: (p: { tries: number; chunk: number; chunks: number }) => void;
}

export interface LocalResult {
  locktime: number;
  tries: number;
  kernel: 'wasm' | 'ts' | 'gpu';
}

export async function localSearch(
  lock: Lock,
  tx: Tx,
  amount: number,
  opts: LocalSearchOptions = {},
): Promise<LocalResult | null> {
  const index = opts.index ?? 0;
  const start = opts.start ?? 500_000_000;
  const count = opts.count ?? 1 << 29;
  const chunk = opts.chunk ?? (opts.gpu ? 1 << 20 : 1 << 16);

  const gate = lock.limits.reduce((best, d, i) => (d < lock.limits[best] ? i : best), 0);
  const pre0 = bip143Preimage(tx, lock.script.subarray(lock.codes[gate]), amount, index, lock.sighash);
  const pre1 = bip143Preimage(tx, lock.script.subarray(lock.codes[gate + 1]), amount, index, lock.sighash);
  const [a, L] = bounds(lock.limits[gate]);
  const keys = signedKeys(lock);
  const chunks = Math.ceil(count / chunk);

  // the SDK ships the TypeScript searcher; a caller with a faster kernel passes it as opts.gpu
  const wasm: any = null;
  let tries = 0;
  for (let c = 0; c < chunks; c++) {
    const from = start + c * chunk;
    const n = Math.min(chunk, start + count - from);
    let hits: number[] | null = null;
    let usedGpu = false;
    if (opts.gpu) {
      hits = await opts.gpu(buildCase(lock, tx, amount, index, from, n, 16));
      usedGpu = hits !== null;
    }
    if (!hits && opts.parallel && wasm) {
      hits = await opts.parallel({
          pre0: pre0.toString('hex'),
          pre1: pre1.toString('hex'),
          keys: keys.map((k) => k.toString(16).padStart(64, '0')),
          a: a.toString(16),
          l: L.toString(16),
        start: from,
        count: n,
        cap: 4096,
      });
    }
    if (!hits) {
      hits = wasm ? wasm.search(pre0, pre1, keys.map(le32), a, L, from, n, 4096) : tsChunk(lock, tx, amount, index, gate, a, L, keys, from, n);
      usedGpu = false;
    }
    tries += n;
    for (const lt of hits) {
      tx.locktime = lt;
      if (exactSolution(lock, tx, amount, index)) {
        const kernel = usedGpu ? 'gpu' : wasm ? 'wasm' : 'ts';
        console.info(`[pqsb] local search: kernel=${kernel} tries=${tries.toLocaleString()} locktime=${lt}`);
        return { locktime: lt, tries, kernel };
      }
    }
    opts.onProgress?.({ tries, chunk: c + 1, chunks });
    await new Promise((r) => setTimeout(r, 0));
  }
  return null;
}

/** The TypeScript fallback: the same filter, one locktime at a time. */
function tsChunk(
  lock: Lock,
  tx: Tx,
  amount: number,
  index: number,
  gate: number,
  a: bigint,
  L: bigint,
  keys: bigint[],
  start: number,
  count: number,
): number[] {
  const t0 = tailOf(bip143Preimage(tx, lock.script.subarray(lock.codes[gate]), amount, index));
  const t1 = tailOf(bip143Preimage(tx, lock.script.subarray(lock.codes[gate + 1]), amount, index));
  const buf = new Uint8Array(128);
  const hits: number[] = [];
  for (let lt = start; lt < start + count; lt++) {
    const z0 = digestAt(t0, lt, buf);
    const z1 = digestAt(t1, lt, buf);
    const d = mod((z0 - z1) * BigInt(2));
    const target = mod(-d);
    let lo = 0;
    let hi = keys.length - 1;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (keys[mid] < target) lo = mid + 1;
      else hi = mid;
    }
    for (let off = -2; off <= 2; off++) {
      const k = (((lo + off) % keys.length) + keys.length) % keys.length;
      const t = mod(d + keys[k]);
      const u = t < N - t ? t : N - t;
      if (a <= u && u <= L) {
        hits.push(lt);
        break;
      }
    }
  }
  return hits;
}
