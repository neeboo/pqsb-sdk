# pqsb-sdk

[![npm](https://img.shields.io/npm/v/pqsb-sdk)](https://www.npmjs.com/package/pqsb-sdk)

Quantum-safe Bitcoin vaults, as a library: **create a vault, sign its spend, prove ownership by message** — no wallet
required.

A PQSB vault is a one-shot P2WSH lock with no elliptic-curve signature anywhere in it. Spending one is not a signing
operation but a **search**: the spender looks for values that satisfy the lock, and the level decides how many tries
that takes. This package gives you the three things a wallet or a market needs.

```sh
npm install pqsb-sdk        # 0.1.0, published 2026-12-08
```

## Create a vault

```ts
import * as bitcoin from 'bitcoinjs-lib';
import { checkVault, createVault, vaultAddress, vaultToJSON } from 'pqsb-sdk';

const vault = createVault(64);                       // 64 bits ≈ 2^15.8 tries to spend
const lock = checkVault(vault);
const address = vaultAddress(lock.script, bitcoin.networks.bitcoin);

vaultToJSON(vault);                                  // what the wallet stores (key included)
```

`createVault(level, sighash)` also takes a sighash: `1` for `SIGHASH_ALL` (a plain spend), `0x83` for
`SINGLE|ANYONECANPAY` (a spend that someone else can finish, which is how a listed vault gets sold).

## Sign a transaction

The transaction must be final except for its **locktime** and the vault input's **sequence**: the search varies those
two, and the witness is bound to everything else.

```ts
import { prepareSpend, serializeTx } from 'pqsb-sdk';

const tx = {
  version: 2,
  locktime: 0,
  inputs: [{ txid, vout, sequence: 0xfffffffd }],
  outputs: [[546, '0020…']],
};

const spend = await prepareSpend(vault, tx, 546, undefined, { local: true });
serializeTx(tx, spend.witness);        // broadcast this
```

`prepareSpend` returns `{ witness, locktime, sequence, tries, kernel }`. Add your own accelerator through
`opts.gpu` (any function that returns candidate locktimes), and report progress with `opts.onProgress`.

Levels 64 and 72 finish in a browser in under a second with the TypeScript searcher here; 80 takes minutes, and 87+
needs a GPU or a compute provider.

## Prove a vault is yours

A message signature costs nothing and reveals no openings, so it does not burn the vault. This is what a market asks
for before accepting a listing.

```ts
import { checkVault, createVault, signMessage, verifyMessage } from 'pqsb-sdk';

const lock = checkVault(createVault(64));
const signed = signMessage('pqsb-list:<outpoint>:<price>:<nonce>', lock.key);

verifyMessage(signed.message, signed.signature, signed.pubkey);   // true
verifyMessage('a different message', signed.signature, signed.pubkey);   // false
```

Signatures are compact (`r ‖ s`, 64 bytes, hex). Verification also accepts DER, and accepts the 64-byte hex scalar form
the vault JSON carries instead of a `bigint`.

## QRunes (quantum-safe runes)

For runes work: `etchRunestone`, `mintRunestone`, `transferRunestone` build the `OP_RETURN` payload, including the PQSB
tags (level, step, per-step).

```ts
import { etchRunestone } from 'pqsb-sdk';

etchRunestone({ name: 'PQSB•DEMO', level: 64, cap: 10, amount: 500 }).toString('hex');
```

## What this is not

- It does not talk to a node. Building and broadcasting transactions is the caller's business.
- It ships the TypeScript searcher only: no wasm blob, no WebGPU. Pass a kernel in `opts.gpu` for speed.
- It is a fork of ord's rune rules only where PQSB's tags are concerned; see the protocol spec.

## Tests

```sh
npm test        # builds, then runs the message and vault suites
npm audit
```

## Licence

MIT
