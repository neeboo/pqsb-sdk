/**
 * The P2WSH lock's script, ported from qsb2/p2wsh_pins.py (`script_of`).
 *
 * Commitments bottom first (C_n .. C_1), then for each position a pick and a pin, then the drops, then the gates:
 * for each position four ECDSA checks that stand in for the length test, then the ordinary signature.
 * Every script of a level has 201 operations, the consensus limit.
 */
import { OP, num, push } from './codec.js';

export function scriptOf(coms: Buffer[], pub: Buffer, limits: number[], k: number): Buffer {
  const n = coms.length;
  const h = limits.length;
  const below: string[] = [];
  for (let i = h - 1; i >= 0; i--) {
    if (i < k) below.push(`tag${i}`);
    below.push(`T${i}`, `A${i}`, `H${i}`, `B${i}`, `idx${i}`);
  }
  let pool = n;
  let top = 0; // items above the pool: 0 or 1
  const depth = (label: string) => top + pool + below.length - 1 - below.indexOf(label);
  const drop = (label: string) => below.splice(below.indexOf(label), 1);

  const s: Buffer[] = [];
  for (let j = n; j >= 1; j--) s.push(push(coms[j - 1])); // C_n first, C_1 on top
  for (let i = 0; i < h; i++) {
    if (i < k) {
      s.push(num(depth(`idx${i}`)), Buffer.from([OP.PICK]));
    } else {
      s.push(num(depth(`idx${i}`)), Buffer.from([OP.ROLL]));
      drop(`idx${i}`);
    }
    s.push(Buffer.from([OP.ROLL]));
    pool -= 1;
    top = 1;
    s.push(num(depth(`H${i}`)), Buffer.from([OP.PICK, OP.HASH160, OP.EQUALVERIFY]));
    top = 0;
    if (i < k) {
      s.push(num(depth(`idx${i}`)), Buffer.from([OP.ROLL]));
      drop(`idx${i}`);
      if (i) s.push(num(i), Buffer.from([OP.ADD]));
      s.push(Buffer.from([OP.ROLL]));
      pool -= 1;
      top = 1;
      s.push(num(depth(`tag${i}`)), Buffer.from([OP.ROLL, OP.RIPEMD160, OP.EQUALVERIFY]));
      drop(`tag${i}`);
      top = 0;
    }
  }
  s.push(Buffer.alloc(Math.floor(pool / 2), OP['2DROP']), Buffer.alloc(pool % 2, OP.DROP));
  for (let i = 0; i < h; i++) {
    s.push(Buffer.from([OP.OVER]), num(3), Buffer.from([OP.PICK, OP.CHECKSIGVERIFY]));
    s.push(num(3), Buffer.from([OP.PICK, OP.SIZE]), num(limits[i]));
    s.push(Buffer.from([OP.EQUALVERIFY, OP.OVER, OP.CHECKSIGVERIFY]));
    s.push(Buffer.from([OP.CODESEPARATOR, OP.CHECKSIGVERIFY, OP.CHECKSIGVERIFY]));
  }
  s.push(push(pub), Buffer.from([OP.CHECKSIG]));
  return Buffer.concat(s);
}
