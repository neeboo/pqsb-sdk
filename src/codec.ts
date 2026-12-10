/**
 * The byte-level pieces of PQSB: secp256k1 constants, strict DER, script pushes and the two hashes.
 * Ported from pqai-btc-everything/implementation-app/qsb2/{ecc,script}.py; keep the two in step.
 */
import { sha256 as hash256 } from '@noble/hashes/sha2.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import * as ecc from 'tiny-secp256k1';

export const P = BigInt("0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
export const N = BigInt("0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
export const K = (N + BigInt(1)) / BigInt(2); // k: the nonce every opening shares
export const KINV = BigInt(2); // 1 / k mod n
export const R_X = BigInt("0x3b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63"); // x of kG, 21 bytes
export const RINV = modInv(R_X, N);

export function mod(a: bigint, m: bigint = N): bigint {
  const r = a % m;
  return r < BigInt(0) ? r + m : r;
}

export function modInv(a: bigint, m: bigint = N): bigint {
  let [old_r, r] = [mod(a, m), m];
  let [old_s, s] = [BigInt(1), BigInt(0)];
  while (r !== BigInt(0)) {
    const q = old_r / r;
    [old_r, r] = [r, old_r - q * r];
    [old_s, s] = [s, old_s - q * s];
  }
  if (old_r !== BigInt(1)) throw new Error('not invertible');
  return mod(old_s, m);
}

/** A 32-byte big-endian scalar. */
export function be32(v: bigint): Buffer {
  const b = Buffer.alloc(32);
  let x = mod(v);
  for (let i = 31; i >= 0; i--) {
    b[i] = Number(x & BigInt("0xff"));
    x >>= BigInt(8);
  }
  return b;
}

/** A positive number as DER INTEGER contents: minimal, with a leading zero when the top bit is set. */
export function derInt(v: bigint): Buffer {
  if (v < BigInt(0)) throw new Error('negative der');
  if (v === BigInt(0)) return Buffer.from([0]);
  const bytes: number[] = [];
  let x = v;
  while (x) {
    bytes.unshift(Number(x & BigInt("0xff")));
    x >>= BigInt(8);
  }
  const b = Buffer.from(bytes);
  return b[0] & 0x80 ? Buffer.concat([Buffer.from([0]), b]) : b;
}

/** A signature in strict DER, with its hash-type byte (SIGHASH_ALL). */
export function der(r: bigint, s: bigint, hashtype = 1): Buffer {
  const a = derInt(r);
  const b = derInt(s);
  const body = Buffer.concat([Buffer.from([0x02, a.length]), a, Buffer.from([0x02, b.length]), b]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body, Buffer.from([hashtype])]);
}

export const sha256 = (b: Buffer): Buffer => Buffer.from(hash256(b));

export const sha256d = (b: Buffer): Buffer => Buffer.from(hash256(hash256(b)));
export const hash160 = (b: Buffer): Buffer => Buffer.from(ripemd160(hash256(b)));

export function compress(point: Buffer): Buffer {
  if (point.length !== 33) throw new Error('not a compressed point');
  return point;
}

/** aG, compressed. */
export function mulG(a: bigint): Buffer {
  const p = ecc.pointFromScalar(be32(a));
  if (!p) throw new Error('point at infinity');
  return compress(Buffer.from(p));
}

export function push(data: Buffer): Buffer {
  const n = data.length;
  if (n === 0) return Buffer.from([0x00]);
  if (n <= 75) return Buffer.concat([Buffer.from([n]), data]);
  if (n <= 255) return Buffer.concat([Buffer.from([0x4c, n]), data]);
  if (n <= 520) return Buffer.concat([Buffer.from([0x4d, n & 0xff, n >> 8]), data]);
  throw new Error('a push of more than 520 bytes');
}

/** A script number in its shortest form (the integer, without its push). */
export function encodeNum(v: number): Buffer {
  if (v === 0) return Buffer.alloc(0);
  const out: number[] = [];
  let a = Math.abs(v);
  while (a) {
    out.push(a & 0xff);
    a >>= 8;
  }
  if (out[out.length - 1] & 0x80) out.push(v < 0 ? 0x80 : 0x00);
  else if (v < 0) out[out.length - 1] |= 0x80;
  return Buffer.from(out);
}

/** The shortest push of a number: OP_0, OP_1..OP_16, or bytes. */
export function num(v: number): Buffer {
  if (v === 0) return Buffer.from([0x00]);
  if (v >= 1 && v <= 16) return Buffer.from([0x50 + v]);
  return push(encodeNum(v));
}

export const OP = {
  DROP: 0x75, '2DROP': 0x6d, OVER: 0x78, PICK: 0x79, ROLL: 0x7a,
  SIZE: 0x82, EQUALVERIFY: 0x88, ADD: 0x93, HASH160: 0xa9, RIPEMD160: 0xa6,
  CODESEPARATOR: 0xab, CHECKSIG: 0xac, CHECKSIGVERIFY: 0xad, '1': 0x51,
} as const;

/** The byte offsets just after each OP_CODESEPARATOR, as qsb2/script.py computes them. */
export function separatorsAfter(script: Buffer): number[] {
  const out: number[] = [];
  let i = 0;
  while (i < script.length) {
    const o = script[i];
    let len = 1;
    if (o <= 0x4b) len = 1 + o;
    else if (o === 0x4c) len = 2 + script[i + 1];
    else if (o === 0x4d) len = 3 + (script[i + 1] | (script[i + 2] << 8));
    if (o === OP.CODESEPARATOR) out.push(i + 1);
    i += len;
  }
  return out;
}

/** Counted operations as Bitcoin Core counts them for the 201 limit. */
export function countOps(script: Buffer): number {
  let n = 0;
  let i = 0;
  while (i < script.length) {
    const o = script[i];
    let len = 1;
    if (o > 0x60) n += 1;
    if (o <= 0x4b) len = 1 + o;
    else if (o === 0x4c) len = 2 + script[i + 1];
    else if (o === 0x4d) len = 3 + (script[i + 1] | (script[i + 2] << 8));
    i += len;
  }
  return n;
}
