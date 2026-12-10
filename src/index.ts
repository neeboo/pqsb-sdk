/**
 * PQSB: quantum-safe Bitcoin, in a library.
 *
 * A vault is a one-shot P2WSH lock whose spend is found by search rather than by a signature.  This package builds
 * vaults, signs their spends, and proves ownership of one by message — the three things a wallet needs, with no
 * dependence on any particular wallet.
 *
 * The modules are re-exported whole, so a wallet can take the protocol core from here and keep only what is its own:
 * storage, the offscreen accelerator, and the screens.
 */
export * from './codec.js';
export * from './script.js';
export * from './lock.js';
export * from './predicate.js';
export * from './serialize.js';
export * from './runestone.js';
export * from './vault.js';
export { events, scriptOf as tagsScriptOf, commitment, matches, tryTx, openingsOf, GROUPS, JOINS, type Event } from './tags.js';
export * from './signer.js';
export * from './message.js';
