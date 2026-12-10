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
| `level64.lock.json` | a whole vault: 113 commitments, schedule `AllBlCllllf`, joins `422`, cap 1, `script` (2,686 B), `key`, `address` |
| `level64.spend.hex` | the signed spend that the upstream solver found for that vault |
| `level77.lock.json` | the other layout: 82 commitments, 9 positions, `AllBlClllllf`, joins `424`, cap 4, `script` (2,036 B) |
| `level77.spend.hex` | its spend, vsize 1,077 |
| `level80.lock.json` | 113 commitments with a two-byte narrower window at position 0 |
| `level80.spend.hex` | its spend, vsize 1,191 |

## What a port has to match

| | value |
|---|---|
| script bytes | 2,686 (8 positions, 113 commitments), 2,036 (9 positions, 82 commitments) |
| operations | 201 either way |
| signer work | 2^11.46 at 64, 2^27.46 at 80, 2^24.90 at 77 (upstream `qsb2 count`) |
| forger work | 2^-64.00 / 2^-80.00 a try |

The lock this replaces — 9 positions, 79 commitments, pins — is the one this library implemented first; upstream no
longer makes it but still spends those vaults.
