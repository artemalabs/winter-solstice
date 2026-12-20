# Winter Solstice: reference code

- **White paper:** [Winter Solstice: A Compact Constant-Sum Winternitz One-Time Signature for Quantum-Secure Blockchains](https://artemalabs.com/wintersolstice/winter-solstice-white-paper.pdf)
- **Overview for a general audience:** [artemalabs.com/wintersolstice](https://artemalabs.com/wintersolstice)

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
| T | target digit sum; by default the mean, ⌈N(L−1)/2⌉ |
| ν | nonce length, 3 bytes |

**Hash functions** (all SHA-256, truncated; integers are big-endian, `<x>_n` is x in n bytes)

```
chain step   F(k, j, S, v) = Trunc_G( SHA256( <k>_4 || <j>_4 || S || v ) )
digest       D = Trunc_{wN}( SHA256( S || M || HPK || <nonce>_3 ) )   -> N digits d_j in [0, L-1]
address      HPK = Trunc_160( SHA256( y_0 || y_1 || ... || y_{N-1} ) )
```

**Algorithms**
- **Keygen:** pick secrets x_j and a salt S. Chain j starts at F(0, j, S, x_j) and runs up to
  position L−1. Its top value y_j is the chain's public key. The address is the hash of all the y_j.
- **Sign:** try nonces until the digest's digits sum exactly to T (2,600 to 2,700 tries on average
  at the mean target for the sets below). Reveal the chain value at position d_j on each chain.
  Signature = `S || nonce || s_0 || ... || s_{N-1}`.
- **Verify:** recompute D and check that its digits sum to T. Walk each chain from d_j up to L−1,
  hash the tops and compare the result with the address. The work is always exactly
  V = N(L−1) − T chain steps, whatever the signature.

The sum must equal T exactly. A forger can always hash a chain further up, so if larger sums were
accepted, digits could be raised without inverting anything.

**One key, one signature.** Signing two different messages with the same key reveals values low
enough on the chains to allow forgery. Each address must sign exactly once.

**Parameter sets**

Both sets give about 128-bit security. Each comes with two targets: T at the mean, where signing
needs the fewest nonce tries, and T raised (A+ and B+) so that a full block of signatures verifies
on a Raspberry Pi 4 no slower than a worst-case block of Schnorr signatures.

| Set | w | N | G | Signature | Target T | Verify (compressions) | Expected nonce tries |
|---|---|---|---|---|---|---|---|
| **A**  | 10 | 12 | 120 | **198 B** | 6,138 (mean) | 6,143 | 2,599 |
| **A+** | 10 | 12 | 120 | **198 B** | 8,952 | 3,329 | 120,130 |
| B  | 10 | 13 | 128 | 227 B | 6,650 (mean) | 6,655 | 2,703 |
| B+ | 10 | 13 | 128 | 227 B | 9,711 | 3,594 | 181,864 |

Signature size is G/8 + ν + N·G/8 bytes. Verification costs N(L−1) − T chain steps plus 5 or 6
compressions for the digest and the address.

---

## Python (`python/`)

Needs Python 3.9 or newer and nothing outside the standard library.

| File | Purpose |
|---|---|
| `wots.py` | Parameters, primitives (`chain_step`, `digest`, `compute_hpk`) and serialization. The module docstring states the exact construction. |
| `sign.py` | Generates a random one-time key and signs a message; writes JSON. |
| `verify.py` | Verifies a signature JSON against a message and address. |
| `test_wots.py` | Round-trip and tamper tests. |
| `bench.py` | Benchmarks every set in `paramsets.json`; writes `results/results.json`, and LaTeX tables to `paper/generated/` at the top of the repository (created when needed, not tracked). |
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
JSON in `WOTS_PARAMS` (this example is set B+):

```bash
WOTS_PARAMS='{"LOG2_L":10,"N":13,"G":128,"T":9711}' python3 test_wots.py
```

`bench.py` does this for you: it runs each set from `paramsets.json` in its own subprocess, because
the parameters are module globals. To try a new set, add a line to `paramsets.json`.
The full run takes about 10 minutes, nearly all of it nonce tries for A+ and B+; pass a lower
`--grind-samples` (default 1000) for a quicker one.

Python is about 10× slower than the Rust code on a desktop (under a second for a set A key, signature and verification). Use it for correctness, not timing.

---

## Rust (`winter-solstice-rs/`)

```
core/       the `winter-solstice` crate: no_std, no allocation
firmware/   ESP32-S3 benchmark firmware (T-Display-S3 or SuperMini)
host/       ws_bench.py, which drives the board over USB; ref/refcheck.py checks it against python/
```

`winter-solstice-rs/README.md` has full build, flash and protocol details. A summary follows.

### `core/`: the library

- `src/lib.rs`: `Params` (with `SET_A`, `SET_A_FAST`, `SET_B` and `SET_B_FAST`), `keygen`, `sign`, `grind`, `verify`,
  `serialize`/`deserialize`, and `derive_secret` for reproducible test keys. Hashing goes through a
  small `Sha256` trait, so the same code runs on software or hardware SHA. `Counting<H>` counts hash
  calls.
- `src/regsha.rs`: a driver for a SHA-256 peripheral written against a register trait. It pads in
  RAM, writes 64-byte blocks, reads back only the words it needs, and can cache the state after a
  repeated first block (midstate).
- Feature `soft` enables `SoftSha256`, which uses the `sha2` crate, for desktop use.
- The limits are fixed at compile time: `MAX_N = 16`, `MAX_BYTES = 32`, `MAX_MSG = 512`.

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
  peripheral, for every message length from 0 to 299 bytes, six truncated output lengths from 1 to
  31 bytes, and midstate reuse.

`examples/server_bench.rs` times keygen, signing and verification of all four sets on your computer, on
one core:

```bash
cargo run --release --features soft --example server_bench
```

`examples/sim_device.rs` speaks the firmware's USB protocol over stdin/stdout, so the host script
can be tested without a board; the Rust README shows how to connect the two.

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

| | A | A+ | B | B+ |
|---|---|---|---|---|
| ESP32-S3, 240 MHz, hardware SHA: verify | 33.7 ms | 18.3 ms | 35.0 ms | 18.9 ms |
| ESP32-S3: keygen | 65.8 ms | 65.8 ms | 68.1 ms | 68.1 ms |
| ESP32-S3: sign, mean (median) | 53 ms (48 ms) | 1.11 s (0.83 s) | 57 ms (51 ms) | 1.65 s (1.14 s) |
| x86 Xeon 2.3 GHz with SHA-NI: verify, one core | 0.28 ms | 0.15 ms | 0.31 ms | 0.17 ms |
| Raspberry Pi 4, four cores: full block of signatures | 8.5 s | 4.6 s | 8.5 s | 4.6 s |

ESP32-S3 figures are from 100 runs per set on a SuperMini; every run is in
`winter-solstice-rs/host/results_esp32s3.jsonl`. Xeon verification times are the measured
chain-step time (46.2 ns, Table 7 of the paper, run 1) times the compressions per signature. For
comparison, on the Raspberry Pi 4 a worst-case block of 80,000 Schnorr checks takes 4.6 s, and on
the Xeon one Schnorr verification takes about 28 µs (Table 7, run 1).

Verification time is constant: every signature costs exactly V chain steps.
Signing time varies with the number of nonce tries, which is roughly geometric.

---

## Conventions and pitfalls

- Integers inside hashes are big-endian: k and j take 4 bytes, the nonce 3. Digest digits are read big-endian,
  w bits at a time, from the top of the SHA-256 output.
- Positions count from 0. Chain j starts at position 0 with F(0, j, S, x_j) and ends at L−1.
- The salt is G bits long and is mixed into every chain step. It is part of the signature, and it
  stays hidden until the coins are spent.
- Count verification cost in SHA-256 compressions, not hash calls. The digest and the address hash
  can each span several 64-byte blocks.
- Any change to the construction means regenerating `core/tests/vectors.jsonl` from Python, with
  `host/ref/refcheck.py vectors`. Then run `cargo test` and `ws_bench.py vectors` on a board.

## Notes

- **Choosing T.** Raising T lowers the verifier's work N(L−1) − T and raises the signer's expected
  tries. The probability per try is ν_{N,L}(T) / L^N, where ν counts the N-tuples in [0, L−1] that
  sum to T. Security does not depend on T: a forger must still lower at least one digit, which means
  inverting a chain step.
- **Nonce length.** A 3-byte nonce gives 2^24 tries. Even at the raised targets the chance that no
  nonce works is below 10^-40; a 2-byte nonce would fail for most messages at A+ and B+.
- **Verification budget.** The raised targets come from the Raspberry Pi 4 bound
  C_max = 0.02·ρ·(166 + |σ|) compressions, where ρ is the number of SHA-256 compressions that take
  as long as one Schnorr verification on that board. ρ is 460 on one core; the bounds of 3,329
  (A+) and 3,594 (B+) use ρ ≈ 457, from the throughput on all four cores. See Section 5 and
  Appendix A of the
  [paper](https://artemalabs.com/wintersolstice/winter-solstice-white-paper.pdf).
- Supporting N > 16 needs `MAX_N` raised in `core/src/lib.rs`.
