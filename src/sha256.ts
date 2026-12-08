/**
 * The SHA-256 pieces the job format needs: a midstate over whole blocks, and a compression cut after `rounds`.
 * Ported from qsb2/solver.py (`sha256_midstate`, `_compress`, `_digest_block`); the format is the solver's mode 4.
 */
const K = Uint32Array.from([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const rotr = (x: number, n: number): number => ((x >>> n) | (x << (32 - n))) >>> 0;

/** The working variables after `rounds` rounds of one block from the state s (the last block may be a suffix). */
export function compress(s: readonly number[], block: Buffer, rounds = 64): number[] {
  const w = new Uint32Array(Math.max(64, rounds));
  for (let i = 0; i < rounds; i++) {
    const o = 4 * i;
    w[i] = block.length >= o + 4 ? block.readUInt32BE(o) : 0;
  }
  for (let i = 16; i < rounds; i++) {
    const x = w[i - 15];
    const y = w[i - 2];
    w[i] =
      (w[i - 16] + ((rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3)) >>> 0) + w[i - 7] +
        ((rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10)) >>> 0)) >>> 0;
  }
  let [a, b, c, d, e, f, g, h] = s;
  for (let i = 0; i < rounds; i++) {
    const t1 = (h + ((rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0) + ((g ^ (e & (f ^ g))) >>> 0) + K[i] + w[i]) >>> 0;
    const t2 = (((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0) + (((a & b) | (c & (a | b))) >>> 0)) >>> 0;
    h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
  }
  return [a, b, c, d, e, f, g, h];
}

const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

/** The SHA-256 state after `data`, whose length is a multiple of 64. */
export function midstate(data: Buffer): number[] {
  let s = IV.slice();
  for (let off = 0; off < data.length; off += 64) {
    const c = compress(s, data.subarray(off, off + 64));
    s = s.map((x, i) => (x + c[i]) >>> 0);
  }
  return s;
}

const limbs = (v: bigint): Buffer => {
  const b = Buffer.alloc(32);
  b.writeBigUInt64LE(v & BigInt("0xffffffffffffffff"), 0);
  b.writeBigUInt64LE((v >> BigInt(64)) & BigInt("0xffffffffffffffff"), 8);
  b.writeBigUInt64LE((v >> BigInt(128)) & BigInt("0xffffffffffffffff"), 16);
  b.writeBigUInt64LE((v >> BigInt(192)) & BigInt("0xffffffffffffffff"), 24);
  return b;
};

const pack = (s: number[]): Buffer => {
  const b = Buffer.alloc(32);
  s.forEach((x, i) => b.writeUInt32LE(x >>> 0, 4 * i));
  return b;
};

/** One digest as the job carries it: the state in front of the block with the locktime, and the rounds before it. */
export function digestBlock(pre: Buffer): Buffer {
  const cut = Math.floor((pre.length - 8) / 64) * 64;
  const mid = midstate(pre.subarray(0, cut));
  const at = pre.length - 8 - cut;
  const head = Buffer.alloc(16);
  head.writeBigUInt64LE(BigInt(pre.length), 0);
  head.writeUInt32LE(pre.length - cut, 8);
  head.writeUInt32LE(at, 12); // the byte offset of the locktime in the suffix
  return Buffer.concat([pack(mid), head, pack(compress(mid, pre.subarray(cut), at >>> 2)), pre.subarray(cut)]);
}

export { limbs };
