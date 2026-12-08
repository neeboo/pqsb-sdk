/**
 * Proving a vault is yours, without spending it.
 *
 * A message signature is the cheap half of the protocol: the market asks for one before it accepts a listing, and the
 * wallet answers with a signature by the vault's own key.  It reveals no openings, so it does not burn the vault; it
 * only shows that whoever is talking holds the key behind the lock.
 *
 * The message is hashed twice, as Bitcoin signs, and the signature is compact (r ‖ s, 64 bytes).  Verification also
 * accepts DER, because a signature that proves the same thing should not be rejected for its encoding.
 */
import * as ecc from 'tiny-secp256k1';

import { be32, sha256d } from './codec.js';

export interface SignedMessage {
  message: string;
  /** compact: 64 bytes, hex */
  signature: string;
  pubkey: string;
}

export type KeyLike = bigint | Uint8Array | string;

const scalarOf = (key: KeyLike): Uint8Array => {
  if (typeof key === 'string') {
    const hex = key.replace(/^0x/, '');
    if (hex.length !== 64) throw new Error('a key is 64 hex characters');
    return Uint8Array.from(Buffer.from(hex, 'hex'));
  }
  if (key instanceof Uint8Array) {
    if (key.length === 32) return key;
    throw new Error('a key is 32 bytes');
  }
  return be32(key);
};

const bytesOf = (value: string | Uint8Array): Uint8Array =>
  typeof value === 'string' ? Uint8Array.from(Buffer.from(value.replace(/^0x/, ''), 'hex')) : value;

/** The digest both sides sign: sha256d of the message bytes, nothing else. */
export const messageDigest = (message: string): Uint8Array => sha256d(Buffer.from(message, 'utf8'));

/** Sign a message with a vault's private key: a scalar, its 32 bytes, or the hex the vault JSON carries. */
export const signMessage = (message: string, key: KeyLike): SignedMessage => {
  const scalar = scalarOf(key);
  const signature = ecc.sign(messageDigest(message), scalar);
  return {
    message,
    signature: Buffer.from(signature).toString('hex'),
    pubkey: Buffer.from(ecc.pointFromScalar(scalar, true)!).toString('hex'),
  };
};

/**
 * Verify a message against a public key.  Accepts the compact signature this library produces and the DER form other
 * Bitcoin tooling produces; a 65-byte compressed key is accepted as readily as a 64-byte one.
 */
export const verifyMessage = (
  message: string,
  signature: string | Uint8Array,
  pubkey: string | Uint8Array,
): boolean => {
  try {
    const witness = bytesOf(signature);
    const key = bytesOf(pubkey);
    const digest = messageDigest(message);
    if (witness.length === 64) {
      return ecc.verify(digest, key, witness);
    }
    // DER: 30 <len> 02 <rlen> r 02 <slen> s, with s optionally carrying a trailing sighash byte
    let at = 0;
    if (witness[at++] !== 0x30) return false;
    at += 1;
    if (witness[at++] !== 0x02) return false;
    const rLength = witness[at++];
    const r = witness.slice(at, at + rLength);
    at += rLength;
    if (witness[at++] !== 0x02) return false;
    const sLength = witness[at++];
    const s = witness.slice(at, at + sLength);
    const compact = new Uint8Array(64);
    compact.set(r.slice(-32), 32 - Math.min(32, r.length));
    compact.set(s.slice(-32), 64 - Math.min(32, s.length));
    return ecc.verify(digest, key, compact);
  } catch {
    return false;
  }
};
