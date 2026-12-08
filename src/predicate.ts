/**
 * The distance predicate, ported from qsb2/predicate.py.
 *
 * An opening (r, s) passes a position whose two digests are z1 = D_i and z0 = D_{i+1} when
 * t = (z0 - z1) / k + e s is short: u = min(t, n - t) has exactly D bytes, i.e. a <= u <= L.
 */
import { K, KINV, N, R_X, RINV, der, mod, mulG } from './codec.js';

/** (a, L): u is in [a, L] for T = (r, u) to have exactly D bytes. */
export function bounds(D: number): [bigint, bigint] {
  const b = D - 28;
  if (b < 2) throw new Error('D below 30');
  return [BigInt(1) << BigInt(8 * b - 9), (BigInt(1) << BigInt(8 * b - 1)) - BigInt(1)];
}

/** The sign e in {1, -1} for which the opening (r, s) gives T of exactly D bytes, or 0. */
export function signOf(z0: bigint, z1: bigint, s: bigint, D: number): number {
  const [a, L] = bounds(D);
  const d = mod((z0 - z1) * KINV);
  for (const e of [BigInt(1), -BigInt(1)]) {
    const t = mod(d + e * s);
    const u = t < N - t ? t : N - t;
    if (a <= u && u <= L) return e === BigInt(1) ? 1 : -1;
  }
  return 0;
}

/** (T, A, B) for an opening that passes with sign e: T in strict DER with `hashtype`, the keys compressed. */
export function items(z0: bigint, z1: bigint, s: bigint, e: number, hashtype = 1): [Buffer, Buffer, Buffer] | null {
  const es = BigInt(e) * s;
  const t = mod((z0 - z1) * KINV + es);
  const c = mod(es * K);
  const a = mod((c - z1) * RINV);
  const b = mod((-c - z0) * RINV);
  if (a === BigInt(0) || b === BigInt(0)) return null;
  const u = t < N - t ? t : N - t;
  return [der(R_X, u, hashtype), mulG(a), mulG(b)];
}
