# Winter Solstice: reference code

Winter Solstice is a one-time, hash-based signature scheme for Bitcoin, built only on SHA-256.
It is a constant-sum Winternitz signature. The signer grinds a nonce until the digest's digits sum
to a fixed target, which removes the checksum chains. The verifier rebuilds the public key from the
signature and checks it against a 20-byte address.

This repository holds two implementations that produce byte-identical signatures:

```
python/              Python reference: the specification in executable form, plus benchmarks
winter-solstice-rs/  Rust: a no_std library, ESP32-S3 benchmark firmware, and a host script
```

The Python code is the reference. If the two disagree, Python is right until shown otherwise.

> **Status: research code.** It exists to check the specification and to measure performance.
> It is not wallet software: keys are not handled with production care, deterministic secrets
> come from a simple derivation rather than a proper KDF, and nothing has been audited.

---

## The scheme in one page

**Parameters**

| Symbol | Meaning |
|---|---|
| L = 2^w | chain length; w is the bit width of each digest digit |
| N | number of chains, and of digits in the digest |
| G | truncation length ("girth") of every chain value and of the salt, in bits |
| ADDR | address length, 160 bits |
| T | target digit sum, N(L−1)/2 by default |

**Hash functions** (all SHA-256, truncated; integers are big-endian)

```
chain step   F(k, j, S, v) = Trunc_G( SHA256( <k>_4 || <j>_4 || S || v ) )
digest       D = Trunc_{wN}( SHA256( S || M || HPK || <nonce>_4 ) )   -> N digits d_j in [0, L-1]
address      HPK = Trunc_160( SHA256( y_0 || y_1 || ... || y_{N-1} ) )
```

**Algorithms**
- **Keygen:** pick secrets x_j and a salt S. Chain j starts at F(0, j, S, x_j) and runs up to
  position L−1. Its top value y_j is the chain's public key. The address is the hash of all the y_j.
- **Sign:** try nonces until the digest's digits sum exactly to T (about 2.5·L·√(N/12) tries on
  average). Reveal the chain value at position d_j on each chain.
  Signature = `S || nonce || s_0 || ... || s_{N-1}`.
- **Verify:** recompute D and check that its digits sum to T. Walk each chain from d_j up to L−1,
  hash the tops and compare the result with the address. The work is always exactly
  V = N(L−1) − T chain steps, whatever the signature.

The sum must equal T exactly. A forger can always hash a chain further up, so if larger sums were
accepted, digits could be raised without inverting anything.

**One key, one signature.** Signing two different messages with the same key reveals values low
enough on the chains to allow forgery. Each address must sign exactly once.

**Parameter sets**

| Set | w | N | G | Signature | Verify (compressions) | Expected nonce tries | Status |
|---|---|---|---|---|---|---|---|
| **A** | 16 | 8 | 128 | **148 B** | 262,144 | 136,714 | main set, ~128-bit security |
| B | 12 | 6 | 72 | 67 B | 12,287 | 7,447 | **dropped**: 72-bit security is too weak in flight |

Set B remains in the code for comparison only. A cheaper-to-verify 128-bit set (w = 10, N = 13,
228 B) is under discussion; see the notes at the end.

---

## Python (`python/`)

Needs Python 3.9 or newer and nothing outside the standard library.

| File | Purpose |
|---|---|
| `wots.py` | Parameters, primitives (`chain_step`, `digest`, `compute_hpk`) and serialization. The module docstring states the exact construction. |
| `sign.py` | Generates a random one-time key and signs a message; writes JSON. |
| `verify.py` | Verifies a signature JSON against a message and address. |
| `test_wots.py` | Round-trip and tamper tests. |
| `bench.py` | Benchmarks every set in `paramsets.json`; writes `results/results.json` and LaTeX tables to `../paper/generated/`. |
| `paramsets.json` | The parameter sets that `bench.py` runs. |

```bash
cd python
```

```bash
python3 test_wots.py
```

```bash
python3 sign.py "hello" -o sig.json
```

```bash
python3 verify.py sig.json "hello"
```

```bash
python3 bench.py --runs 30
```

**Choosing parameters.** `wots.py` defaults to set A. To run another set without editing code, pass
JSON in `WOTS_PARAMS`:

```bash
WOTS_PARAMS='{"LOG2_L":12,"N":6,"G":72}' python3 test_wots.py
```

`bench.py` does this for you: it runs each set from `paramsets.json` in its own subprocess, because
the parameters are module globals. To try a new set, add a line to `paramsets.json`.

Python is about 10× slower than the Rust code on a desktop (under a second for a set A key, signature and verification). Use it for correctness, not timing.

---

## Rust (`winter-solstice-rs/`)

```
core/       the `winter-solstice` crate: no_std, no allocation
firmware/   ESP32-S3 benchmark firmware (T-Display-S3 or SuperMini)
host/       ws_bench.py, which drives the board over USB; ref/ holds a copy of the Python reference
```

`winter-solstice-rs/README.md` has full build, flash and protocol details. A summary follows.

### `core/`: the library

- `src/lib.rs`: `Params` (with `SET_A` and `SET_B`), `keygen`, `sign`, `grind`, `verify`,
  `serialize`/`deserialize`, and `derive_secret` for reproducible test keys. Hashing goes through a
  small `Sha256` trait, so the same code runs on software or hardware SHA. `Counting<H>` counts hash
  calls.
- `src/regsha.rs`: a driver for a SHA-256 peripheral written against a register trait. It pads in
  RAM, writes 64-byte blocks, reads back only the words it needs, and can cache the state after a
  repeated first block (midstate).
- Feature `soft` enables `SoftSha256`, which uses the `sha2` crate, for desktop use.
- The limits are fixed at compile time: `MAX_N = 8`, `MAX_BYTES = 32`, `MAX_MSG = 512`.

Run the tests on your computer with stable Rust:

```bash
cd winter-solstice-rs/core
```

```bash
cargo test --release
```

The tests check:
- `tests/vectors.rs`: byte-for-byte agreement with the Python reference (`tests/vectors.jsonl`),
  tampered signatures, and exact hash counts.
- `tests/regsha_model.rs`: the register driver against a software model of the ESP32-S3 SHA
  peripheral, for every message length from 0 to 299 bytes, every truncation, and midstate reuse.

`examples/sim_device.rs` speaks the firmware's USB protocol over stdin/stdout, so the host script
can be tested without a board.

### `firmware/`: ESP32-S3 benchmark

Needs the Xtensa Rust toolchain (`espup`) and `espflash`; see the Rust README. Build and flash
from `winter-solstice-rs/firmware/`.

LilyGO T-Display-S3 (the default):

```bash
cargo run --release
```

ESP32-S3 SuperMini:

```bash
cargo run --release --no-default-features --features supermini
```

All hashing uses the chip's SHA-256 accelerator through direct register access.

### `host/`: drive the board

```bash
cd winter-solstice-rs/host
```

```bash
pip install pyserial
```

```bash
python3 ws_bench.py vectors
```

```bash
python3 ws_bench.py bench --runs 100 -o results.jsonl
```

Other commands are `info`, `hashbench` and `raw`. `vectors` checks that the board's signatures
match the Python reference byte for byte, with midstate on and off. `bench` times keygen, signing
(split into nonce grind and chain values) and verification, then re-verifies every device signature
in Python.

---

## Measured performance

| | Set A (148 B) | Set B (67 B) |
|---|---|---|
| ESP32-S3, 240 MHz, hardware SHA: verify | 1.34 s | 61 ms |
| ESP32-S3: keygen | 2.68 s | 122 ms |
| ESP32-S3: sign, mean (median) | 2.36 s (2.07 s) | 109 ms (104 ms) |
| x86 Xeon 2.3 GHz with SHA-NI: verify | 14.2 ms | 0.76 ms |
| Schnorr verify on the same x86 | 28 µs | 28 µs |

Verification time is constant: every signature costs exactly V chain steps.
Signing time varies with the number of nonce tries, which is roughly geometric.

---

## Conventions and pitfalls

- Integers inside hashes (k, j, nonce) are 4-byte big-endian. Digest digits are read big-endian,
  w bits at a time, from the top of the SHA-256 output.
- Positions count from 0. Chain j starts at position 0 with F(0, j, S, x_j) and ends at L−1.
- The salt is G bits long and is mixed into every chain step. It is part of the signature, and it
  stays hidden until the coins are spent.
- Count verification cost in SHA-256 compressions, not hash calls. The digest and the address hash
  can each span several 64-byte blocks.
- Any change to the construction means regenerating `core/tests/vectors.jsonl` from Python. Then run
  `cargo test` and `ws_bench.py vectors` on a board.

## Open notes

- **Verification cost.** Set A needs about 1,770 compressions per signature byte. Kudinov and Nick
  (ePrint 2025/2203) treat about 2.6 as Schnorr-equivalent. A worst-case block of set A signatures
  would take minutes of CPU. Cheaper 128-bit sets: 13 × 2^10 (228 B, about 3,800 compressions with
  a raised target sum, near today's worst-case block time) and 19 × 2^7 (324 B, within the 2.6 limit).
- Raising T lowers the verifier's work V and raises the signer's expected tries. The probability per
  try is ν_{N,L}(V) / L^N, where ν counts the N-tuples in [0, L−1] that sum to V.
- Supporting N > 8 needs `MAX_N` raised in `core/src/lib.rs`.
