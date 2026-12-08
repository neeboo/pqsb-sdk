/**
 * A transaction with its witnesses, in the serialization Bitcoin broadcasts: marker and flag, then per input a
 * witness stack (empty for the inputs this wallet did not sign here).
 */
import { Tx } from './lock.js';

const varint = (n: number): Buffer =>
  n < 0xfd
    ? Buffer.from([n])
    : n <= 0xffff
      ? Buffer.from([0xfd, n & 0xff, n >> 8])
      : n <= 0xffffffff
        ? Buffer.from([0xfe, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff])
        : Buffer.from([0xff, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff]);

const u32 = (n: number): Buffer => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n >>> 0);
  return b;
};

const u64 = (n: number): Buffer => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n));
  return b;
};

/** The raw transaction, with `witness` set on input `index` and the others empty. */
export function serializeTx(tx: Tx, witness: Buffer[], index = 0): string {
  const parts: Buffer[] = [u32(tx.version), Buffer.from([0x00, 0x01]), varint(tx.inputs.length)];
  for (const i of tx.inputs) parts.push(Buffer.from(i.txid, 'hex').reverse(), u32(i.vout), varint(0), u32(i.sequence));
  parts.push(varint(tx.outputs.length));
  for (const [v, spk] of tx.outputs) parts.push(u64(v), varint(spk.length / 2), Buffer.from(spk, 'hex'));
  // the witness stacks come after every output, one per input
  tx.inputs.forEach((_, k) => {
    if (k !== index) {
      parts.push(varint(0));
      return;
    }
    parts.push(varint(witness.length));
    for (const item of witness) parts.push(varint(item.length), item);
  });
  parts.push(u32(tx.locktime));
  return Buffer.concat(parts).toString('hex');
}
