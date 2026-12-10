/**
 * The lock with tags over groups: what upstream makes now.
 *
 * Eight positions in three groups.  A group's witness numbers are joined into one number (`2` = |w0 - w1|, `3` =
 * w0 + w1 - w2, `4` = w0 - w1 + w2), and that number picks a further commitment out of the pool, which must be opened
 * by its tag — SHA-256 of the opening, tested through RIPEMD160.  A forger who saw a spend may reorder the openings, but
 * moving one inside a group changes the joined number, which points at a different commitment, whose tag they do not
 * have.  That is what replaced pins.
 *
 * Ported from qsb2/p2wsh_tags.py (script_of, events) and qsb2/script.py (push, num).  The test in `test/tags.test.mjs`
 * compiles the same lock as upstream and compares the script byte for byte.
 */
import { der, hash160, R_X } from './codec.js';
import { signOf } from './predicate.js';

const OP_0 = 0x00;
const OP_PUSHDATA1 = 0x4c;
const OP_PUSHDATA2 = 0x4d;
const OP_1 = 0x51;
const OP_2DROP = 0x6d;
const OP_DROP = 0x75;
const OP_OVER = 0x78;
const OP_PICK = 0x79;
const OP_ROLL = 0x7a;
const OP_SIZE = 0x82;
const OP_EQUALVERIFY = 0x88;
const OP_ABS = 0x90;
const OP_ADD = 0x93;
const OP_SUB = 0x94;
const OP_HASH160 = 0xa9;
const OP_RIPEMD160 = 0xa6;
const OP_CODESEPARATOR = 0xab;
const OP_CHECKSIG = 0xac;
const OP_CHECKSIGVERIFY = 0xad;
const OP_2DUP = 0x6e;
const OP_3DUP = 0x6f;

/**
 * The layouts upstream makes, from `python3 -m qsb2 count`: lengths of T by position, commitments, schedule, joins,
 * cap on the arrangements a spend may leave a forger.  A level is named by the whole bits of its bound.
 */
export const LEVELS: Record<number, { limits: number[]; commitments: number; sched: string; sizes: string; cap: number }> = {
  64: { limits: [58, 59, 59, 59, 59, 59, 59, 59], commitments: 113, sched: 'AllBlCllllf', sizes: '422', cap: 1 },
  72: { limits: [57, 59, 59, 59, 59, 59, 59, 59], commitments: 113, sched: 'AllBlCllllf', sizes: '422', cap: 1 },
  77: { limits: [57, 59, 59, 59, 59, 59, 59, 59, 59], commitments: 82, sched: 'AllBlClllllf', sizes: '424', cap: 4 },
  79: { limits: [56, 59, 59, 59, 59, 59, 59, 59], commitments: 113, sched: 'AlBllCllllf', sizes: '224', cap: 2 },
  80: { limits: [56, 59, 59, 59, 59, 59, 59, 59], commitments: 113, sched: 'AllBlCllllf', sizes: '422', cap: 1 },
  85: { limits: [56, 59, 59, 59, 59, 59, 59, 59, 59], commitments: 82, sched: 'AllBlClllllf', sizes: '424', cap: 4 },
  87: { limits: [55, 59, 59, 59, 59, 59, 59, 59], commitments: 113, sched: 'AlBllCllllf', sizes: '224', cap: 2 },
  88: { limits: [55, 59, 59, 59, 59, 59, 59, 59], commitments: 113, sched: 'AllBlCllllf', sizes: '422', cap: 1 },
  93: { limits: [55, 59, 59, 59, 59, 59, 59, 59, 59], commitments: 82, sched: 'AllBlClllllf', sizes: '424', cap: 4 },
  95: { limits: [54, 59, 59, 59, 59, 59, 59, 59], commitments: 113, sched: 'AlBllCllllf', sizes: '224', cap: 2 },
};

export const GROUPS = 'ABCD';
export const JOINS: Record<string, number[]> = {
  '2': [OP_2DUP, OP_SUB, OP_ABS],
  '3': [OP_3DUP, OP_SUB, OP_ADD],
  '4': [OP_3DUP, OP_SUB, OP_SUB],
};

const push = (data: Uint8Array): Buffer => {
  const n = data.length;
  if (n === 0) return Buffer.from([OP_0]);
  if (n <= 75) return Buffer.concat([Buffer.from([n]), Buffer.from(data)]);
  if (n <= 255) return Buffer.concat([Buffer.from([OP_PUSHDATA1, n]), Buffer.from(data)]);
  if (n <= 520) {
    const length = Buffer.alloc(2);
    length.writeUInt16LE(n, 0);
    return Buffer.concat([Buffer.from([OP_PUSHDATA2]), length, Buffer.from(data)]);
  }
  throw new Error('a push of more than 520 bytes');
};

export const encodeNum = (v: number): Buffer => {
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
};

const num = (v: number): Buffer => {
  if (v === 0) return Buffer.from([OP_0]);
  if (v >= 1 && v <= 16) return Buffer.from([OP_1 + v - 1]);
  return push(encodeNum(v));
};

export type Event =
  | { type: 'T'; group: number; copies: number; position: null }
  | { type: 'l'; group: number; copy: number; copies: number; position: number }
  | { type: 'f'; group: null; copy: null; copies: number; position: number };

/**
 * The schedule as the order the script runs it: a tag check when a group opens, a lookup each time one of its copies is
 * used.  `sizes` gives each group's join digit; the digit also says how many copies the group has.
 */
export function events(sched: string, sizes: string): { events: Event[]; copies: Record<number, number[]>; positions: number } {
  const m = [...sizes].map((c) => (c === '2' ? 2 : 3));
  const st: [number, number][] = [];
  const list: Event[] = [];
  const copies: Record<number, Record<number, number>> = {};
  let pos = 0;
  for (const c of sched) {
    if (GROUPS.includes(c)) {
      const g = GROUPS.indexOf(c);
      for (let j = 0; j < m[g]; j++) st.push([g, j]);
      list.push({ type: 'T', group: g, copies: st.length, position: null });
    } else if (c === 'l') {
      const top = st.pop();
      if (!top) throw new Error('a lookup of the schedule has no group');
      const [g, j] = top;
      list.push({ type: 'l', group: g, copy: j, copies: st.length, position: pos });
      (copies[g] ??= {})[j] = pos;
      pos += 1;
    } else if (c === 'f') {
      list.push({ type: 'f', group: null, copy: null, copies: st.length, position: pos });
      pos += 1;
    } else {
      throw new Error(`a schedule holds A to D, l and f: not ${JSON.stringify(c)}`);
    }
  }
  if (st.length) throw new Error('a group of the schedule has lookups left');
  const byGroup: Record<number, number[]> = {};
  for (const g of Object.keys(copies).map(Number)) byGroup[g] = byGroup[g] ?? [];
  for (const g of Object.keys(copies).map(Number)) {
    byGroup[g] = Object.keys(copies[g]).map(Number).sort((a, b) => a - b).map((j) => copies[g][j]);
  }
  return { events: list, copies: byGroup, positions: pos };
}

/** The script, for a pool of commitments, the co-signing key, the window lengths, a schedule and its joins. */
export function scriptOf(
  coms: Uint8Array[],
  pub: Uint8Array,
  limits: number[],
  sched: string,
  sizes: string,
): Buffer {
  const n = coms.length;
  const h = limits.length;
  const { events: ev, copies: cp, positions: hh } = events(sched, sizes);
  if (hh !== h) throw new Error(`the schedule has ${hh} positions, and there are ${h} lengths`);

  type Label = [string, number];
  const below: Label[] = Object.keys(cp)
    .map(Number)
    .sort((a, b) => a - b)
    .map((g) => ['tag', g] as Label);
  for (let i = h - 1; i >= 0; i--) {
    below.push(['T', i], ['A', i], ['H', i], ['B', i], ['idx', i]);
  }
  let pool = n;
  let top = 0;
  const has = (a: Label, b: Label) => a[0] === b[0] && a[1] === b[1];
  const indexOf = (label: Label) => below.findIndex((each) => has(each, label));
  const depth = (label: Label) => top + pool + below.length - 1 - indexOf(label);

  const parts: Buffer[] = [];
  for (let j = n; j >= 1; j--) parts.push(push(coms[j - 1]));
  for (const event of ev) {
    if (event.type === 'T') {
      for (const q of cp[event.group]) {
        parts.push(num(depth(['idx', q])), Buffer.from([OP_ROLL]));
        below.splice(indexOf(['idx', q]), 1);
        top += 1;
      }
      parts.push(Buffer.from(JOINS[sizes[event.group]]));
      top += 1;
      parts.push(Buffer.from([OP_ROLL]));
      pool -= 1;
      parts.push(num(depth(['tag', event.group])), Buffer.from([OP_ROLL, OP_RIPEMD160, OP_EQUALVERIFY]));
      below.splice(indexOf(['tag', event.group]), 1);
      top -= 1;
    } else {
      if (event.type === 'f') {
        parts.push(num(depth(['idx', event.position])), Buffer.from([OP_ROLL]));
        below.splice(indexOf(['idx', event.position]), 1);
        top += 1;
      }
      parts.push(Buffer.from([OP_ROLL]));
      pool -= 1;
      parts.push(num(depth(['H', event.position])), Buffer.from([OP_PICK, OP_HASH160, OP_EQUALVERIFY]));
      top -= 1;
    }
  }
  if (top !== 0) throw new Error(`the script would end with ${top} items above the pool`);
  for (let i = 0; i < Math.floor(pool / 2); i++) parts.push(Buffer.from([OP_2DROP]));
  if (pool % 2) parts.push(Buffer.from([OP_DROP]));
  for (let i = 0; i < h; i++) {
    parts.push(Buffer.from([OP_OVER]), num(3), Buffer.from([OP_PICK, OP_CHECKSIGVERIFY]));
    parts.push(num(3), Buffer.from([OP_PICK, OP_SIZE]), num(limits[i]), Buffer.from([OP_EQUALVERIFY, OP_OVER, OP_CHECKSIGVERIFY]));
    parts.push(Buffer.from([OP_CODESEPARATOR, OP_CHECKSIGVERIFY, OP_CHECKSIGVERIFY]));
  }
  parts.push(push(pub), Buffer.from([OP_CHECKSIG]));
  return Buffer.concat(parts);
}

/** A commitment from an opening: what the script checks a position against. */
export const commitment = (opening: Uint8Array): Buffer => hash160(Buffer.from(opening));

/** [(entry index, sign)] of the openings that pass one position at exactly `limit` bytes. */
export function matches(s: bigint[], z0: bigint, z1: bigint, limit: number): [number, number][] {
  const a = signOfAll(s, z0, z1, limit);
  return a;
}

function signOfAll(s: bigint[], z0: bigint, z1: bigint, limit: number): [number, number][] {
  const out: [number, number][] = [];
  for (let j = 0; j < s.length; j++) {
    for (const e of [1, -1]) {
      // eslint-disable-next-line @typescript-eslint/no-use-before-define
      if (signOf(z0, z1, s[j], limit) === e) {
        out.push([j, e]);
        break;
      }
    }
  }
  return out;
}

/**
 * The signer's test of one transaction: for each position an entry that passes, all distinct.  Positions are taken in
 * order of their window (the strictest first), and a dead end backtracks — the same shape as upstream's try_tx.
 */
export function tryTx(s: bigint[], limits: number[], z: bigint[]): [number, number][] | null {
  const order = [...limits.keys()].sort((a, b) => limits[a] - limits[b]);
  const cand: [number, number][][] = new Array(limits.length);
  const used = new Set<number>();
  const out: (readonly [number, number])[] = new Array(limits.length);

  const go = (at: number): boolean => {
    if (at === order.length) return true;
    const i = order[at];
    if (!cand[i]) {
      // z[i + 1] is the digest after the position, z[i] the one before it
      const found = signOfAll(s, z[i + 1], z[i], limits[i]);
      if (!found.length) return false;
      cand[i] = found;
    }
    for (const [j, e] of cand[i]) {
      if (used.has(j)) continue;
      used.add(j);
      out[i] = [j, e];
      if (go(at + 1)) return true;
      used.delete(j);
    }
    return false;
  };
  return go(0) ? (out as [number, number][]) : null;
}

/** The picks, modelled: witness numbers by position, and whether every join points at its group's tag. */
export function run(
  n: number,
  sched: string,
  sizes: string,
  byPos: number[],
  tags: Record<number, number>,
): { w: number[]; ok: boolean } | null {
  const { events: ev, copies: cp, positions: h } = events(sched, sizes);
  const pool = [...Array(n).keys()];
  const w: number[] = new Array(h).fill(-1);
  const trank: Record<number, [number, number]> = {};
  let ok = true;
  for (const event of ev) {
    if (event.type === 'T') {
      const g = event.group;
      if (!pool.includes(tags[g])) return null;
      trank[g] = [pool.indexOf(tags[g]), event.copies];
      pool.splice(pool.indexOf(tags[g]), 1);
    } else {
      const p = event.position;
      if (!pool.includes(byPos[p])) return null;
      w[p] = pool.indexOf(byPos[p]) + event.copies;
      pool.splice(pool.indexOf(byPos[p]), 1);
      if (event.type === 'l' && p === cp[event.group][0]) {
        const [r, ab] = trank[event.group];
        ok = ok && joinOf(sizes[event.group], cp[event.group].map((q) => w[q])) - ab === r;
      }
    }
  }
  return { w, ok };
}

const joinOf = (kind: string, w: number[]): number =>
  kind === '2' ? Math.abs(w[0] - w[1]) : kind === '3' ? w[0] + w[1] - w[2] : w[0] - w[1] + w[2];

/** Where each group's tag check sits, and whether a group is closed before any other tag check comes. */
function prepare(sched: string, sizes: string) {
  const { events: ev, copies: cp, positions: h } = events(sched, sizes);
  const groups = Object.keys(cp).map(Number);
  const last: Record<number, number> = {};
  const firstTag: Record<number, number> = {};
  const inner: Record<number, boolean> = {};
  for (const g of groups) {
    last[g] = Math.max(...ev.map((e, i) => ((e.type === 'l' || e.type === 'f') && e.group === g ? i : -1)));
    firstTag[g] = ev.findIndex((e) => e.type === 'T' && e.group === g);
    inner[g] = !ev.some((e, i) => e.type === 'T' && i > firstTag[g] && i <= last[g]);
  }
  return { ev, cp, h, last, firstTag, inner };
}

/** The signer's tags: for each group the entry its joined number points at, which must not be one of the openings. */
export function solveTags(n: number, sched: string, sizes: string, byPos: number[]): { tags: Record<number, number>; w: number[] } | null {
  const { ev, cp, h, last, inner } = prepare(sched, sizes);
  const opens = new Set(byPos);

  const go = (
    i: number,
    pool: number[],
    trank: Record<number, [number, number]>,
    w: number[],
    tags: Record<number, number>,
  ): { tags: Record<number, number>; w: number[] } | null => {
    if (i === ev.length) return { tags, w };
    const event = ev[i];
    if (event.type === 'T') {
      const g = event.group;
      let cands: number[];
      if (inner[g]) {
        // a group closed before the next tag check: the numbers of the lookups that follow move if the tag is taken
        // from between them, so try each pattern of which ones moved
        const pp = [...pool];
        const r0: Record<number, number> = {};
        const oo: Record<number, number> = {};
        const ab: Record<number, number> = {};
        for (let k = i + 1; k <= last[g]; k++) {
          const e2 = ev[k];
          const o = byPos[e2.position as number];
          if (!pp.includes(o)) return null;
          if (e2.type === 'l') {
            r0[e2.copy as number] = pp.indexOf(o);
            oo[e2.copy as number] = o;
            ab[e2.copy as number] = e2.copies;
          }
          pp.splice(pp.indexOf(o), 1);
        }
        const m = cp[g].length;
        cands = [];
        for (let mask = 0; mask < 1 << m; mask++) {
          const joined = joinOf(sizes[g], [...Array(m).keys()].map((q) => r0[q] - ((mask >> q) & 1) + ab[q]));
          const R = joined - event.copies;
          if (R >= 0 && R < pool.length) {
            const t = pool[R];
            if (!opens.has(t) && [...Array(m).keys()].every((q) => t < oo[q] === Boolean((mask >> q) & 1))) cands.push(t);
          }
        }
      } else {
        cands = pool.filter((t) => !opens.has(t));
      }
      for (const t of cands) {
        const p2 = [...pool];
        const r = p2.indexOf(t);
        p2.splice(r, 1);
        const got = go(i + 1, p2, { ...trank, [g]: [r, event.copies] }, w, { ...tags, [g]: t });
        if (got) return got;
      }
      return null;
    }
    const o = byPos[event.position as number];
    if (!pool.includes(o)) return null;
    const w2 = [...w];
    w2[event.position as number] = pool.indexOf(o) + event.copies;
    const p2 = [...pool];
    p2.splice(p2.indexOf(o), 1);
    if (event.type === 'l' && i === last[event.group as number]) {
      const [r, ab] = trank[event.group as number];
      if (joinOf(sizes[event.group], cp[event.group].map((q) => w2[q])) - ab !== r) return null;
    }
    return go(i + 1, p2, trank, w2, tags);
  };
  return go(0, [...Array(n).keys()], {}, new Array(h).fill(-1), {});
}

/** How many (order of the openings, aim of the tags) the script would accept, counted up to cap + 1. */
export function arrangements(n: number, sched: string, sizes: string, opens: number[], tags: number[], cap = 12): number {
  const { ev, cp, h, last } = prepare(sched, sizes);
  let found = 0;
  const go = (
    i: number,
    pool: number[],
    usedOpen: Set<number>,
    usedTag: Set<number>,
    trank: Record<number, [number, number]>,
    w: number[],
  ): void => {
    if (found > cap) return;
    if (i === ev.length) {
      found += 1;
      return;
    }
    const event = ev[i];
    if (event.type === 'T') {
      for (const t of tags) {
        if (usedTag.has(t) || !pool.includes(t)) continue;
        const p2 = [...pool];
        const r = p2.indexOf(t);
        p2.splice(r, 1);
        go(i + 1, p2, usedOpen, new Set([...usedTag, t]), { ...trank, [event.group]: [r, event.copies] }, w);
      }
      return;
    }
    for (const o of opens) {
      if (usedOpen.has(o) || !pool.includes(o)) continue;
      const w2 = [...w];
      w2[event.position as number] = pool.indexOf(o) + event.copies;
      if (event.type === 'l' && i === last[event.group as number]) {
        const [r, ab] = trank[event.group as number];
        if (joinOf(sizes[event.group], cp[event.group].map((q) => w2[q])) - ab !== r) continue;
      }
      const p2 = [...pool];
      p2.splice(p2.indexOf(o), 1);
      go(i + 1, p2, new Set([...usedOpen, o]), usedTag, trank, w2);
    }
  };
  go(0, [...Array(n).keys()], new Set(), new Set(), {}, new Array(h).fill(-1));
  return found;
}

/** The openings a vault commits to: SHA-256 of each is a tag, and hash160 of each is a commitment in the script. */
export const openingsOf = (scalars: bigint[], hashtype = 1): Buffer[] => scalars.map((s) => der(R_X, s, hashtype));
