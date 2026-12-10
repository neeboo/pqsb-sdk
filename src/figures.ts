/**
 * What a spend costs, in the terms upstream prints: the signer's expected tries and the forger's bound per try.
 *
 * Ported from qsb2/p2wsh_tags.py (`kept`, `owner_tries`, `forgery_bound`) and qsb2/predicate.py (`p_exact`, `p_upto`,
 * `ff`).  The point is to be able to say "our layout is the one whose figures these are", not merely that our script has
 * the right bytes: a port that mixes up a window or a cap still compiles a script, it just signs for a different bound.
 */
import { bounds } from './predicate.js';
import { N } from './codec.js';
import { LEVELS } from './tags.js';

/** The draws upstream counted: (schedule, joins, commitments) → arrangements left 0, 1, 2, … */
export const DRAWS: Record<string, number[]> = {
  'AllBlCllllf/422/113': [29290, 19644, 7504, 2277, 797, 282, 101, 105],
  'AlBllCllllf/224/113': [28816, 19032, 8149, 2410, 975, 323, 172, 123],
  'AllBlClllllf/424/82': [5406, 293, 427, 420, 361, 288, 215, 590],
};

/** The part of the signer's solutions that keep tags and land inside the cap. */
export function kept(sched: string, sizes: string, commitments: number, cap: number): number {
  const hist = DRAWS[`${sched}/${sizes}/${commitments}`];
  if (!hist) throw new Error(`no draws for ${sched}/${sizes}/${commitments}`);
  const all = hist.reduce((sum, each) => sum + each, 0);
  const inside = hist.slice(1, cap + 1).reduce((sum, each) => sum + each, 0);
  return inside / all;
}

/** The falling factorial (n)_k. */
export const ff = (n: number, k: number): number => {
  let out = 1;
  for (let i = 0; i < k; i++) out *= n - i;
  return out;
};

/** The chance a uniform d lets one opening pass at exactly `D` bytes. */
export function pExact(D: number): number {
  const [a, L] = bounds(D);
  const n = Number(L - a + 1n);
  return (4 * n) / Number(N);
}

/** The chance a forger gets under `D` bytes with one pick, its distance term. */
export function pUpto(D: number): number {
  const [, L] = bounds(D);
  return (4 * Number(L)) / Number(N);
}

/** The signer's expected tries for a level: every position picks an entry no other has, and the result keeps tags. */
export function ownerTries(level: number): number {
  const spec = LEVELS[level];
  if (!spec) throw new Error(`no level ${level}`);
  const h = spec.limits.length;
  const product = spec.limits.reduce((out, D) => out * pExact(D), 1);
  return 1 / (ff(spec.commitments, h) * product * kept(spec.sched, spec.sizes, spec.commitments, spec.cap));
}

/** log2 of the signer's expected tries: the figure upstream prints beside each level. */
export const ownerTriesBits = (level: number): number => Math.log2(ownerTries(level));
