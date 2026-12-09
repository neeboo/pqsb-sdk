# Reference vectors from the upstream paper

These are produced by the upstream implementation, not by this library, so that a port can be checked against the
authority rather than against itself.

```sh
git clone https://github.com/EspressoSystems/PQSB
cd PQSB/pqai-btc-everything/implementation-app
python3 -m qsb2 p2wsh new   LOCK.json --level 80 --network regtest
python3 -m qsb2 p2wsh spend LOCK.json --outpoint <32 bytes hex>:0 --amount 50000 \
        --to <an address on that network> --fee 2000 --solver solver/search_metal
```

| file | what it is |
|---|---|
| `level64.lock.json` | a whole vault: 113 commitments, schedule `AllBlCllllf`, joins `422`, cap 1, `script` (2,686 B), `key` |
| `level64.spend.hex` | the signed spend that the upstream solver found for that vault, 4,484 B, vsize 1,192 |
| `level80.lock.json` | the same at level 80 (a two-byte narrower window at position 0) |
| `level80.spend.hex` | the spend for it, 4,482 B, vsize 1,191 |

## What a port has to match

| | value |
|---|---|
| script bytes | 2,686 (level 64 and 80 alike) |
| operations | 201 |
| commitments | 113 |
| positions | 8, in 3 groups, schedule `AllBlCllllf` |
| limits | `[58, 59, 59, 59, 59, 59, 59, 59]` at 64, `[56, …]` at 80 |
| signer work | 2^11.46 at 64, 2^27.46 at 80 tries a spend (upstream `qsb2 count`) |
| forger work | 2^-64.00 / 2^-80.00 a try |

The lock this replaces — 9 positions, 79 commitments, pins — is the one this library implements today; upstream no
longer makes it but still spends those vaults.
