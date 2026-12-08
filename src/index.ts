/**
 * PQSB: quantum-safe Bitcoin, in a library.
 *
 * A vault is a one-shot P2WSH lock whose spend is found by search rather than by a signature.  This package builds
 * vaults, signs their spends, and proves ownership of one by message — the three things a wallet needs, with no
 * dependence on any particular wallet.
 */
export { createVault, checkVault, vaultAddress, vaultToJSON, vaultFromJSON, LEVELS } from './vault.js';
export type { VaultJSON } from './lock.js';
export { Lock, picks, type Tx } from './lock.js';
export { prepareSpend, type SpendOptions, type Spend } from './signer.js';
export { signMessage, verifyMessage, messageDigest, type SignedMessage } from './message.js';
export { etchRunestone, mintRunestone, transferRunestone } from './runestone.js';
export { sha256d, hash160, be32, N, K } from './codec.js';
export { serializeTx } from './serialize.js';
