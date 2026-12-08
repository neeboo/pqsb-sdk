/**
 * A PQSB lock: its openings, commitments, tags and script, and the witness of a spend.
 * Ported from qsb2/p2wsh.py and qsb2/p2wsh_pins.py; the vectors in test/pqsb/fixtures are the reference.
 */
import { sha256 } from '@noble/hashes/sha2.js';
import * as ecc from 'tiny-secp256k1';
import { N, R_X, be32, compress, der, hash160, mulG, separatorsAfter, sha256d, encodeNum } from './codec.js';
import { items } from './predicate.js';
import { scriptOf } from './script.js';

export interface TxInput {
  txid: string;
  vout: number;
  sequence: number;
}

export interface Tx {
  version: number;
  locktime: number;
  inputs: TxInput[];
  outputs: [number, string][]; // value in sats, scriptPubKey hex
}

export interface VaultJSON {
  level: number;
  scalars: string[];
  key: string;
  limits: number[];
  pins: number;
}

const varint = (n: number): Buffer =>
  n < 0xfd ? Buffer.from([n]) : n <= 0xffff ? Buffer.from([0xfd, n & 0xff, n >> 8]) : Buffer.from([0xfe, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff]);

const u32 = (n: number): Buffer => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n >>> 0);
  return b;
};

const ZERO32 = Buffer.alloc(32);
const sha256dBuffer = (b: Buffer): Buffer => sha256d(b);

const u64 = (n: number): Buffer => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n));
  return b;
};

/**
 * The BIP 143 preimage of input `index`.
 *
 * With ANYONECANPAY the other inputs are left out (both hashes become zero), so someone else can add inputs to the
 * transaction; with SINGLE only the output at the input's own index is committed, so the rest of the outputs stay
 * free. A listing signs `SINGLE | ANYONECANPAY` (0x83): it commits to this vault and to the seller's payout, and the
 * buyer fills in everything else.
 */
export function bip143Preimage(tx: Tx, scriptCode: Buffer, amount: number, index = 0, sighash = 1): Buffer {
  const anyoneCanPay = (sighash & 0x80) !== 0;
  const base = sighash & 0x1f;
  const spendAll = (field: Buffer) => (anyoneCanPay ? ZERO32 : sha256dBuffer(field));

  const prevouts = Buffer.concat(tx.inputs.map((i) => Buffer.concat([Buffer.from(i.txid, 'hex').reverse(), u32(i.vout)])));
  const sequences = Buffer.concat(tx.inputs.map((i) => u32(i.sequence)));

  let outputsHash: Buffer;
  if (base === 3) {
    // SINGLE: the output at this input's index, or zeros when there is none
    const out = tx.outputs[index];
    outputsHash = out ? sha256dBuffer(Buffer.concat([u64(out[0]), varint(out[1].length / 2), Buffer.from(out[1], 'hex')])) : ZERO32;
  } else if (base === 2) {
    // NONE: no output is committed
    outputsHash = ZERO32;
  } else {
    const outputs = Buffer.concat(tx.outputs.map(([v, spk]) => Buffer.concat([u64(v), varint(spk.length / 2), Buffer.from(spk, 'hex')])));
    outputsHash = sha256dBuffer(outputs);
  }

  return Buffer.concat([
    u32(tx.version),
    spendAll(prevouts),
    spendAll(sequences),
    Buffer.from(tx.inputs[index].txid, 'hex').reverse(),
    u32(tx.inputs[index].vout),
    varint(scriptCode.length),
    scriptCode,
    u64(amount),
    u32(tx.inputs[index].sequence),
    outputsHash,
    u32(tx.locktime),
    u32(sighash),
  ]);
}

/** The BIP 143 digest of input `index`. */
export function bip143Digest(tx: Tx, scriptCode: Buffer, amount: number, index = 0, sighash = 1): bigint {
  return BigInt('0x' + sha256d(bip143Preimage(tx, scriptCode, amount, index, sighash)).toString('hex'));
}

/** (index of each position, the pins' entries): how the script takes `entries` off the pool. */
export function picks(n: number, k: number, entries: number[]): [number[], number[]] | null {
  const pool = Array.from({ length: n }, (_, i) => i);
  const idx: number[] = [];
  const tags: number[] = [];
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    const d = pool.indexOf(e);
    if (d < 0) return null;
    pool.splice(d, 1);
    idx.push(d);
    if (i < k) {
      if (d + i >= pool.length || entries.slice(i + 1).includes(pool[d + i])) return null;
      tags.push(pool.splice(d + i, 1)[0]);
    }
  }
  return [idx, tags];
}

export class Lock {
  readonly s: bigint[];
  readonly key: bigint;
  readonly limits: number[];
  readonly k: number;
  readonly n: number;
  readonly h: number;
  readonly openings: Buffer[];
  readonly coms: Buffer[];
  readonly tags: Buffer[];
  readonly pub: Buffer;
  readonly script: Buffer;
  readonly codes: number[];

  /** The signature hash every opening of this lock commits to; its own vaults use 1, listable ones 0x83. */
  readonly sighash: number;

  constructor(v: VaultJSON) {
    this.sighash = (v as VaultJSON & { sighash?: number }).sighash ?? 1;
    this.s = v.scalars.map((x) => BigInt('0x' + x));
    this.key = BigInt('0x' + v.key);
    this.limits = v.limits;
    this.k = v.pins;
    this.n = this.s.length;
    this.h = this.limits.length;
    // der() already ends with the hash-type byte; the mode goes there, not after it
    this.openings = this.s.map((s) => der(R_X, s, this.sighash));
    this.coms = this.openings.map(hash160);
    this.tags = this.openings.map((o) => Buffer.from(sha256(o)));
    const p = ecc.pointFromScalar(be32(this.key));
    if (!p) throw new Error('bad key');
    this.pub = compress(Buffer.from(p));
    this.script = scriptOf(this.coms, this.pub, this.limits, this.k);
    this.codes = [0, ...separatorsAfter(this.script)];
  }

  digests(tx: Tx, amount: number, index = 0, sighash = this.sighash): bigint[] {
    return this.codes.map((at) => bip143Digest(tx, this.script.subarray(at), amount, index, sighash));
  }

  /** The ordinary signature at the end of the witness: ECDSA over the last digest, low-S, strict DER. */
  lastSignature(dig: bigint, sighash = this.sighash): Buffer {
    const sig = Buffer.from(ecc.sign(be32(dig), be32(this.key)));
    let r = BigInt('0x' + sig.subarray(0, 32).toString('hex'));
    let s = BigInt('0x' + sig.subarray(32).toString('hex'));
    if (s > N / BigInt(2)) s = N - s;
    return der(r, s, sighash);
  }

  /** The witness of a spend, bottom first: the last signature, then per position (tag) T A opening B index. */
  witness(tx: Tx, amount: number, sol: [number, number][], index = 0, sighash = this.sighash): Buffer[] {
    const dig = this.digests(tx, amount, index, sighash);
    const got = picks(this.n, this.k, sol.map(([j]) => j));
    if (!got) throw new Error('the pins of this solution cannot be met');
    const [idx, tags] = got;
    const groups: Buffer[][] = [];
    for (let i = 0; i < sol.length; i++) {
      const [j, e] = sol[i];
      const it = items(dig[i + 1], dig[i], this.s[j], e, sighash);
      if (!it) throw new Error(`position ${i}: the keys would be a point at infinity`);
      const g: Buffer[] = i < this.k ? [this.tags[tags[i]]] : [];
      g.push(it[0], it[1], this.openings[j], it[2], encodeNum(idx[i]));
      groups.push(g);
    }
    const flat: Buffer[] = [];
    for (let i = groups.length - 1; i >= 0; i--) flat.push(...groups[i]);
    return [this.lastSignature(dig[this.h], sighash), ...flat, this.script];
  }
}
