/**
 * The runestone a mint needs: `Mint, block, Mint, tx` for the rune, and — when the minted amount is spread over
 * several outputs — a `Body` followed by four integers per edict (delta block, delta tx, amount, output index).
 * Every tag repeats before each of its values, the way ord encodes them.
 */
const ZERO = BigInt(0);
const SEVEN = BigInt(7);
const MASK = BigInt(0x7f);

const OP_RETURN = 0x6a;
const OP_PUSHNUM_13 = 0x5d;
const TAG_MINT = 20;
const TAG_BODY = 0;

export function leb128(value: bigint | number): Buffer {
  let v = BigInt(value);
  if (v < ZERO) throw new Error('leb128 needs a non-negative value');
  const out: number[] = [];
  do {
    let byte = Number(v & MASK);
    v >>= SEVEN;
    if (v > ZERO) byte |= 0x80;
    out.push(byte);
  } while (v > ZERO);
  return Buffer.from(out);
}

export function pushData(data: Buffer): Buffer {
  if (data.length < 0x4c) return Buffer.concat([Buffer.from([data.length]), data]);
  if (data.length <= 0xff) return Buffer.concat([Buffer.from([0x4c, data.length]), data]);
  throw new Error('the runestone payload is too long for one push');
}

/**
 * `pieces` outputs receive the minted amount, evenly, from `firstIndex` on; the remainder goes to the first one.
 * With one piece there are no edicts at all: the pointer (first non-OP_RETURN output) takes the whole amount.
 */
export function mintRunestone(block: number, tx: number, pieces = 1, total = 0, firstIndex = 1): Buffer {
  const parts: Buffer[] = [leb128(TAG_MINT), leb128(block), leb128(TAG_MINT), leb128(tx)];

  if (pieces > 1) {
    const per = Math.floor(total / pieces);
    const rest = total - per * pieces;
    parts.push(leb128(TAG_BODY));
    let previousBlock = 0;
    let previousTx = 0;
    for (let i = 0; i < pieces; i++) {
      const amount = i === 0 ? per + rest : per;
      parts.push(leb128(block - previousBlock), leb128(tx - previousTx), leb128(amount), leb128(firstIndex + i));
      previousBlock = block;
      previousTx = tx;
    }
  }

  return Buffer.concat([Buffer.from([OP_RETURN, OP_PUSHNUM_13]), pushData(Buffer.concat(parts))]);
}

/**
 * A transfer: `Pointer` (tag 22) names the output that takes the runes, so they can be moved into a vault of
 * their own without an edict.
 */
export function transferRunestone(outputIndex: number): Buffer {
  const payload = Buffer.concat([leb128(22), leb128(outputIndex)]);
  return Buffer.concat([Buffer.from([OP_RETURN, OP_PUSHNUM_13]), pushData(payload)]);
}

/** A bare runestone with a `Body` edict list, for moving part of a balance to named outputs. */
export function edictRunestone(rune: { block: number; tx: number }, edicts: { amount: number; output: number }[]): Buffer {
  const parts: Buffer[] = [leb128(TAG_BODY)];
  let previousBlock = 0;
  let previousTx = 0;
  for (const edict of edicts) {
    parts.push(leb128(rune.block - previousBlock), leb128(rune.tx - previousTx), leb128(edict.amount), leb128(edict.output));
    previousBlock = rune.block;
    previousTx = rune.tx;
  }
  return Buffer.concat([Buffer.from([OP_RETURN, OP_PUSHNUM_13]), pushData(Buffer.concat(parts))]);
}

/** The serialized witness of one input, for a PSBT's finalScriptWitness. */
export function witnessStack(items: Buffer[]): Buffer {
  const parts: Buffer[] = [];
  let count = items.length;
  // compact size (only the small sizes a witness uses)
  if (count < 0xfd) parts.push(Buffer.from([count]));
  else parts.push(Buffer.from([0xfd, count & 0xff, (count >> 8) & 0xff]));
  for (const item of items) {
    const length = item.length;
    if (length < 0xfd) parts.push(Buffer.from([length]));
    else parts.push(Buffer.from([0xfd, length & 0xff, (length >> 8) & 0xff]));
    parts.push(item);
  }
  return Buffer.concat(parts);
}

/** A rune name as the u128 ord stores, plus the spacer mask of its dots. */
export function runeOf(name: string): { rune: bigint; spacers: number } {
  const letters = name.toUpperCase().replace(/[^A-Z]/g, '');
  if (letters.length < 1 || letters.length > 28) throw new Error('a rune name is 1 to 28 letters');
  let rune = BigInt(0);
  let spacers = 0;
  let at = 0;
  for (const raw of name.toUpperCase()) {
    if (raw === '\u2022' || raw === '.' || raw === '-') {
      if (at > 0) spacers |= 1 << (at - 1);
      continue;
    }
    if (raw < 'A' || raw > 'Z') throw new Error('a rune name uses the letters A to Z and dots');
    rune = rune * BigInt(26) + BigInt(raw.charCodeAt(0) - 64);
    at += 1;
  }
  return { rune, spacers };
}

/**
 * The etching runestone.  Flags carry which parts are present (bit 0 etching, bit 1 terms), and every tag
 * repeats before its value, the way ord encodes them.
 */
export function etchRunestone(etching: {
  name: string;
  level: number;
  divisibility?: number;
  premine?: number;
  cap?: number;
  amount?: number;
  symbol?: number;
  /** Graded minting: every `perStep` mints the level a mint must reach rises by `step` bits. */
  step?: number;
  perStep?: number;
}): Buffer {
  const { rune, spacers } = runeOf(etching.name);
  const terms = etching.cap !== undefined || etching.amount !== undefined;
  let flags = 1;
  if (terms) flags |= 2;

  const pair = (tag: number, value: bigint | number): Buffer => Buffer.concat([leb128(tag), leb128(value)]);
  const parts: Buffer[] = [pair(2, flags)];
  parts.push(pair(4, rune));
  parts.push(pair(24, etching.level));
  // tags 26 and 28: a step in bits, and how many mints one step lasts; absent, every mint asks the same level
  if (etching.step) parts.push(pair(26, etching.step));
  if (etching.perStep) parts.push(pair(28, etching.perStep));
  if (etching.divisibility) parts.push(pair(1, etching.divisibility));
  if (spacers) parts.push(pair(3, spacers));
  if (etching.symbol) parts.push(pair(5, etching.symbol));
  if (etching.premine) parts.push(pair(6, etching.premine));
  if (terms) {
    if (etching.amount !== undefined) parts.push(pair(10, etching.amount));
    if (etching.cap !== undefined) parts.push(pair(8, etching.cap));
  }
  return Buffer.concat([Buffer.from([OP_RETURN, OP_PUSHNUM_13]), pushData(Buffer.concat(parts))]);
}
