# Winter Solstice on the ESP32-S3

Rust benchmark firmware for the Winter Solstice signature scheme on ESP32-S3 boards,
driven over the board's USB-C port from a Python script. It builds for two boards:

- **LilyGO T-Display-S3** (the default), which shows progress on its screen;
- **ESP32-S3 SuperMini**, which has no screen.

Both run the same chip at 240 MHz, so their results are directly comparable.
It times key generation, signing and verification for the two candidate parameter sets, each with
two targets T: at the mean, where signing needs the fewest nonce tries, and raised so that
verification fits the Raspberry Pi 4 bound.

| Set | Signature | w, N, G | Target T | Verification compressions | Expected nonce tries |
|---|---|---|---|---|---|
| A  | 198 bytes | 10, 12, 120 bits | 6,138 (mean) | 6,143 | 2,599 |
| A+ | 198 bytes | 10, 12, 120 bits | 8,952 | 3,329 | 120,130 |
| B  | 227 bytes | 10, 13, 128 bits | 6,650 (mean) | 6,655 | 2,703 |
| B+ | 227 bytes | 10, 13, 128 bits | 9,711 | 3,594 | 181,864 |

Verification computes N(L-1) - T chain steps, so raising T cuts the verifier's work and the signer
pays with more nonce tries.

All hashing runs on the ESP32-S3's SHA-256 accelerator, driven directly through its registers
(`core/src/regsha.rs`) rather than through the general esp-hal driver. The driver:

- pads each message in RAM and writes whole 64-byte blocks to the accelerator;
- reads back only the result words it needs: 4 for a 120- or 128-bit chain value, 5 for the address;
- reuses the first block of the nonce digest. Its first 64 bytes (salt, a 32-byte message and most of
  the address) don't change from one try to the next. The driver hashes
  them once and restores that state, so each try costs one block instead of two. `--no-midstate` turns
  this off for comparison.

```
core/       winter-solstice crate: the scheme and the register driver, no_std, no allocation;
            tests against the Python reference and a software model of the SHA peripheral
firmware/   ws-bench firmware for the T-Display-S3 and SuperMini (esp-hal 1.2.3)
host/       ws_bench.py, which drives the board; ref/refcheck.py checks it against the Python
            reference in ../python/
```

## 1. Install the tools (once)

You need Rust from https://rustup.rs and Python 3, then run:

```bash
cargo install espup espflash
```

```bash
espup install --targets esp32s3
```

```bash
pip install pyserial
```

`espup` installs the Xtensa build of Rust (toolchain name `esp`), which the ESP32-S3 needs. It also writes
`~/export-esp.sh`. On Linux and macOS, load that file in each new terminal before building:

```bash
. ~/export-esp.sh
```

The firmware uses esp-hal 1.2.3, which works with `esp` toolchains based on Rust 1.95 or newer.
`Cargo.toml` sets `rust-version = "1.95"` and `resolver = "3"`, so Cargo picks dependency versions
that your toolchain supports.

## 2. Build and flash

Plug the board in with a USB-C data cable, then from `firmware/`, for the **T-Display-S3**:

```bash
cargo run --release
```

For the **ESP32-S3 SuperMini**:

```bash
cargo run --release --no-default-features --features supermini
```

This builds the firmware and flashes it with `espflash`. The T-Display-S3's screen shows "Waiting for
USB...". The SuperMini build leaves out the display code and doesn't touch GPIO48, which drives the
SuperMini's RGB LED. `python3 ws_bench.py info` reports which board build is running.

When you switch boards, the build directory is shared, so Cargo just rebuilds what changed.

If the board isn't detected, hold **BOOT**, press and release **RST** (on the SuperMini the buttons are
marked **B** and **R**), then release **BOOT** and run the command again.

## 3. Benchmark

From `host/`:

```bash
python3 ws_bench.py info
```

```bash
python3 ws_bench.py vectors
```

```bash
python3 ws_bench.py hashbench
```

```bash
python3 ws_bench.py bench --runs 20 -o results.jsonl
```

```bash
python3 ws_bench.py bench --runs 20 --no-midstate -o results_nomid.jsonl
```

- `vectors` has the board sign fixed test cases with first-block reuse on and off. It checks that the
  key and signature match the Python reference byte for byte, and that the board accepts the Python
  signature.
- `hashbench` measures the cost of one SHA-256 call on the accelerator, through the register driver
  and through the esp-hal driver. Inputs are the size of a set-A chain step (38 bytes), a
  set-B chain step (40 bytes), a full block (55 bytes) and the two-block nonce digests (70 and
  71 bytes).
- `bench` runs sets A, A+, B and B+ in turn (choose with `--sets`, e.g. `--sets A B`). Every signature the board makes is checked again
  by the Python reference verifier, and a summary of mean, median and 95th-percentile times is printed.
  Keys come from the chip's random-number generator; pass `--seed HEX` for reproducible keys. `-o` saves
  every run, with its key, message and signature, as JSON lines.

The script finds the board by its Espressif USB ID. Use `--port` to name the port yourself, for
example `--port /dev/ttyACM0` on Linux or `--port COM5` on Windows.

## Protocol

The firmware takes one text command per line and answers with one JSON object per line:

```
info
hashbench <count>
midstate <on|off>
bench  <set> <runs> [seedhex]       set: A, A+, B or B+
sign   <set> <seedhex> <msghex|->
verify <set> <hpkhex> <msghex|-> <sighex>
```

`-` means an empty message. You can type these into any serial terminal, or run
`python3 ws_bench.py raw "bench B 1"`.

## What is measured

- **Key generation:** walks all N chains to the end, N·L hashes. That is 12,288 for set A and 13,312 for
  set B, plus one hash for the address.
- **Signing:** has two parts, timed separately.
  - The *nonce grind* hashes the message until the digest digits sum to the target T. At the mean
    target that takes about 2,599 tries for set A and 2,703 for set B on average; at the raised
    targets of A+ and B+, about 120,130 and 181,864. The number of tries is geometric, so the tail
    is long. The digest input is built once per signature and each try rewrites only the 3 nonce
    bytes; each try is one accelerator block when the first block is reused, two otherwise.
  - The *chain values* step recomputes each revealed value from the secret. The Python demo stores every
    chain value (180 KiB for set A); the device can't, so it recomputes them, which costs T + N
    hashes.
- **Verification:** finishes each chain from the revealed value and hashes the ends to the address.

Times come from the esp-hal microsecond clock, at 240 MHz. Screen updates happen outside the timed
sections.

## Notes

- **Test-only keys:** seeded keys use `x[j] = SHA256("WS-x" || seed || j)` and
  `SALT = SHA256("WS-salt" || seed)`, truncated. This is for test vectors and reproducible runs, not a
  wallet key-derivation scheme.
- **Randomness:** the ESP32-S3's random-number generator gives true randomness only while the radio or
  ADC entropy source is on. The firmware doesn't start the radio, so random keys are fine for
  benchmarking but not for real use.
- **Message size:** messages are limited to 512 bytes. The benchmark signs 32-byte random messages,
  the size of a transaction hash.
- **Test vectors:** the test vectors in `core/tests/vectors.jsonl` come from `host/ref/refcheck.py`.
  `cargo test --release` in `core/` checks the Rust code against them on your computer.
- **Simulator:** `cargo run --release --example sim_device` in `core/` speaks the same protocol on
  stdin/stdout, using the register driver on a software model of the SHA peripheral. To test the host
  script without a board, connect the simulator to a virtual serial port with `socat` (tested on Linux).
  From `core/`:

  ```bash
  socat PTY,link=/tmp/ws-sim,raw,echo=0 EXEC:"cargo run --release --example sim_device"
  ```

  Then, in another terminal, from `host/`:

  ```bash
  python3 ws_bench.py --port /tmp/ws-sim vectors
  ```
- **Peripheral model:** `core/tests/regsha_model.rs` checks the register driver against the `sha2`
  crate for every message length from 0 to 299 bytes, at full length and six truncated lengths. It
  checks first-block reuse, and that the whole scheme run through the driver reproduces the Python test
  vectors. The model assumes the byte order esp-hal uses on the ESP32-S3; `ws_bench.py vectors`
  confirms it on the real chip.
