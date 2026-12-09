# Porting the upstream lock

Upstream moved from the lock with **pins** (9 positions, 79 commitments, 1,985 B) to the lock with **tags over groups**
(8 positions in 3 groups, 113 commitments, 2,686 B, schedule `AllBlCllllf`, joins `422`, cap 1).  This library still
implements the pins lock, because it was ported from it.

The new lock is ~20x cheaper to spend at the same forgery bound:

| level | pins lock (here) | tags lock (upstream) |
|---|---|---|
| 64 | 2^15.79 | 2^11.46 |
| 80 | 2^31.79 | 2^27.46 |
| 88 | 2^39.79 | 2^35.46 |

## Checklist

Each step is finished only when it matches the fixtures in `test/vectors/`, which come from the upstream implementation.

- [ ] **1. Script** — build the witness script for a lock, byte for byte identical to `script` in
      `test/vectors/level64.lock.json` (2,686 B, 201 ops).  This is the hard one: groups, joins, tags, lookups, and the
      order the schedule runs them in.
- [ ] **2. Address** — `sha256(script)` under a P2WSH address, equal to the upstream address for the same lock.
- [ ] **3. Predicate** — the opening check the script makes, ported from `qsb2/predicate.py`, validated against the
      upstream witness in `test/vectors/level64.spend.hex`.
- [ ] **4. Search** — the signer's loop over locktime and sequence, understanding the group joins; must find the same
      class of witness, and the tries over many runs must match upstream's `2^11.46` (64) and `2^27.46` (80).
- [ ] **5. Levels** — the tables for 64, 72, 79, 80, 85, 87, 88, 93, 95 from `qsb2 count`, including the 9-position
      82-commitment layouts (`AllBlClllllf`, joins `424`, cap 4).
- [ ] **6. Conformance test** — a test that spends a fixture vault with our own search and asserts the resulting
      witness is accepted by the upstream rule (`verify_solved_tx` from `segwit_compiler.py` is the reference).

## What must then be brought along

| where | change |
|---|---|
| `pqsb-sdk` | the port itself; `test/vectors` is the gate |
| wallet | `src/background/service/pqsb/{vault,lock,script,predicate,signer,local}.ts` replaced by the port |
| indexer | `crates/indexer/src/pqsb.rs`: `canonical_level` must read the new layout (the old one is not kept) |
| demo | `demo/*.cjs` spend through the new lock |
| docs | `docs/runes-fork-spec.md` mentions levels — the level numbers stay, the vault layout they imply changes |

## Deliberately not done

Upstream's own audit status: research code, no outside audit.  Neither lock should hold real funds until that changes.
