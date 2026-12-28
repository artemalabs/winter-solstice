# Winter Solstice

Winter Solstice is a cryptographic hash function-based one-time signature scheme for Bitcoin, built only on SHA-256. It is described in [this paper](https://artemalabs.com/wintersolstice/winter-solstice-white-paper.pdf) by Markus Jakobsson, Chanathip Namprempre and Keir Finlow-Bates, and there is a [non-technical overview](https://artemalabs.com/wintersolstice) on our website as well.

The paper presents two parameter sets, which trade signature size against the security margin. Set A truncates every chain value to 120 bits and results in 198-byte signatures. Set B uses 128-bit chain values, and produces 227-byte signatures. Both rely on the same argument: a forger can only attack a signature between the spend being broadcast and its confirmation and sufficient subsequent block discoveries. Set B adds a further margin of safety for anyone who wants more than set A provides.

Each set also has a variant with a higher target sum (A+ and B+), keeping the signature the same size but approximately halving the verifier's work at the cost of slower signing; see [Parameter sets](#parameter-sets) for details on this trade-off.

## Sizes

| | Set A | Set B |
|---|---|---|
| Signature | **198 bytes**† | **227 bytes**† |
| Public key hash, stored in the output | 20 bytes\* | 20 bytes\* |
| Public key sent when spending | none, it is recomputed from the signature | none |
| Secret key | 227 bytes | 244 bytes |
| Signatures per key | one | one |

† A signature is the salt (15 bytes in set A, 16 in set B), a 3-byte nonce, and one 15- or 16-byte hash value for each of 12 or 13 chains.

\* A 32-byte public key hash is just as easy to use. The signature stays the same size and verification costs remain the same, but each associated output is 12 bytes larger. Finding a preimage of a 20-byte hash takes about 2^160 hash evaluations classically, or about 2^80 sequential Grover iterations on an ideal quantum computer, which is enough when one person controls the private key. Outputs that commit to values chosen by several parties, such as a multisig, should use 32 bytes, because a collision in a 20-byte hash takes only about 2^80 evaluations classically.

Note: A and A+ can share keys and addresses, as can B and B+. Any practical implementation must therefore either use only one target set (e.g. A+ and B+), chosen by how much verifier work is acceptable, or the target set must be tied to the address by including a set identifier in the address generation hash. Otherwise anyone who sees an A or B signature can cheaply forge an A+ or B+ signature on a different message.

## Architectural overview

The scheme starts from established work:

- **Winternitz one-time signatures:** the signer reveals one value from each of several hash chains, and the verifier hashes each value forward to the end of its chain to check for public key correspondence.
- **A constant-sum encoding in place of the checksum (Vaudenay, 1992):** only digests whose digits add up to a fixed target are accepted. Forging a different message with the same sum would mean going backwards on at least one chain, so the checksum chains are no longer needed.
- **Nonce grinding to reach that sum (Hülsing et al., 2022):** the signer tries nonces until the digest has the right sum.

To this we add:

- **A salt for each key**, mixed into every chain hash, so an attacker cannot precompute chain values to attack many keys at once.
- **A chain hash that includes the element's position and the salt.** Every step of every chain uses a different function, which also prevents precomputation.
- **Security sized to the time a key is exposed.** A coin's public key is revealed only when the coin is spent, so a forger has a limited time until the transaction is buried under enough blocks. Before that, only a 160-bit hash of the public key is visible. The parameters are chosen separately for these two differing threat scenarios.
- **Truncation of every chain value to 120 or 128 bits.** Truncation is what makes the signatures small, and the short exposure window is why it is secure enough.
- **A bound on verification cost derived from Bitcoin's current worst case.** We assume that a full block of signatures must verify on a Raspberry Pi 4 in comparable time to a worst-case block of 80,000 Schnorr signatures. Raising the target sum lowers the verifier's work until it meets that bound, which results in sets A+ and B+.
- **A proposal for charging the verification opcode in consensus.** Each check is charged its cost in Schnorr verifications against Tapscript's per-input validation budget, and the budget also counts the input's non-witness bytes, so that no block, however its signatures are arranged, can demand much more verification time than a worst-case block today.

The verifier recomputes the public key from the signature and compares its hash with the address, so the public key doesn't take up space on the chain. Sections 2 and 3 of the paper give the construction and the security argument, and Section 5 covers verification cost and the opcode.

## Security

The security analysis of our scheme is an adaptation of the analysis by Hülsing, adapted for the use of hash chains with parameterized girth, the salt for every hash application on the chains, and the use of a fixed valued checksum without any additional checksum chains. The hash function, namely SHA-256, is modeled as a random oracle.

Security can be broken down into security at rest and security during a transfer. At rest, an attacker sees only the address (i.e., not the public key) and must find a preimage of a 160-bit truncated hash (namely the address). Doing so requires about 2^160 work, or 2^160/U against any of U addresses at once.

During a transfer, an attacker may observe a message-signature pair and (1) find a second message whose wN-bit digest equals the signed one (wN = 120 for set A and 130 for set B); (2) invert a G-bit chain step (G = 120 or 128) and then find a message whose digest is consistent with the inverted chain (this attack route requires more than a single inversion); or (3) find an input value whose hash (when applied to the value along with the position and other inputs) collides with a value on one of the chains before reaching the public key component on the said chain. These three routes correspond to a second preimage attack, a preimage attack, and a second preimage attack requiring about 2^wN, 2^G, and 2^G hash queries, respectively.

The salt, unknown until signing, prevents an attacker who chooses the message from pre-computing digest collisions. The time estimates we give are lower bounds on the attacker's time. The lower bound corresponds to an amount of work of 2^G/(2N·L^2) hash function computations, which includes the loss of the security reduction, at 2^70 hashes per second. (See Section 3.3 of Hülsing for the concrete bounds.)

The parameters we have chosen give millennia of security at rest, and accept a lower but ample security level of more than a year against attacks during a transfer. A transfer lasts from minutes to, at worst, days. Since domain separation (through the inclusion of position and chain index in hash applications) is not employed in the WOTS scheme of Hülsing on which our bounds are based, our attack time estimates are extremely conservative.

Hülsing, A.: [W-OTS+ – shorter signatures for hash-based signature schemes](https://eprint.iacr.org/2017/965). In: Progress in Cryptology – AFRICACRYPT 2013. LNCS, vol. 7918, pp. 173–188. Springer (2013).

## About this code

This is research code, written to show developers how the scheme in the paper can be implemented. A few short Python functions alongside a paper are usually easier to follow than the paper alone. It is specifically not a secure drop-in library: it has not been audited, does not handle keys safely, and it should not be used to protect real money.

The repository has both a Python reference implementation for readability, and a Rust library for performance analysis, which under testing produced byte-identical signatures. ESP32-S3 firmware is also provided, as used for the hardware timings in the paper.

## How it relates to Bitcoin

**Is this P2WPKH?** No. The public key hash is 20 bytes, the same size as in P2WPKH ([BIP 141](https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki)), but it is computed completely differently. P2WPKH uses RIPEMD-160(SHA-256(key)) of an elliptic curve key. Winter Solstice uses the first 20 bytes of the SHA-256 of its chain ends. Existing P2WPKH outputs cannot be spent with a Winter Solstice signature.

**Can Bitcoin verify these signatures today?** No. That requires a soft fork that adds a signature-checking opcode. The paper proposes how such an opcode should be charged for its verification work, and a BIP is under construction. The code here signs and verifies plain bytes, and contains no transaction, script or address handling. In a transaction, the message would be the 32-byte signature hash.

**What happens if a key signs twice?** Signing two different messages with one key can let someone else forge a signature, which rules out address reuse. The paper explains why. It also means that an unconfirmed transaction cannot be replaced by fee (RBF, [BIP 125](https://github.com/bitcoin/bips/blob/master/bip-0125.mediawiki)) by simply signing a new version with the same key. An extension called Ratchet Chains allows safe fee replacement without increasing the signature size, which stays at 198 bytes for set A and 227 bytes for set B. It is not implemented in this repository and will be published separately. Raising the fee with a child transaction (CPFP) already works, because the child is signed with a different key and uses a different salt.

### Compared with other schemes

| Scheme | Specified in | Signature | Input weight | Post-quantum | Signatures per key |
|---|---|---|---|---|---|
| ECDSA, P2WPKH | BIP 141, 143 | about 72 bytes | 272 WU (68 vB) | no | many |
| Schnorr, Taproot key path | BIP 340, 341 | 64 bytes | 230 WU (57.5 vB) | no | many |
| **Winter Solstice A** | no BIP yet | **198 bytes** | 364 WU (91 vB) | yes | one‡ |
| **Winter Solstice B** | no BIP yet | **227 bytes** | 393 WU (98.25 vB) | yes | one‡ |
| SHRINCS | [BIP 363](https://github.com/SHRINCS/bips/blob/shrincs-bip/bip-0363.md) (draft) | 548 to 4,615 bytes, or 5,777 in stateless fallback | from 765 WU (191.25 vB) | yes | many |

‡ Each key signs one message, which matches how Bitcoin outputs are normally spent. Replace-by-fee needs the Ratchet Chains extension, which keeps the signature the same size but is not yet published or implemented here. SHRINCS outputs commit to a set of one-time keys and include a stateless fallback, at a significantly larger size.

Input weight is for one input with one signature: 164 weight units of non-witness data plus the witness. The Winter Solstice rows assume a dedicated output type whose witness holds only the signature. SHRINCS sizes are from version 0.2.0 of BIP 363. The SHRINCS figure is our calculation for its smallest signature, and assumes that the output holds a hash of the 48-byte public key, so the key is sent in the witness. BIP 363 does not specify this.

[BIP 360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) (P2MR, currently a draft) proposes an output type without Taproot's key path, and leaves post-quantum signatures to later proposals. A Winter Solstice opcode could be used inside a P2MR script. The input would then be larger than shown above, because the witness must also carry the script and its Merkle path, but the signature would stay the same size.

## Trying it

The Python code needs version 3.9 or later and no other packages.

```bash
cd python
python3 sign.py "hello" -o sig.json     # makes a new key and signs with it
python3 verify.py sig.json "hello"      # VALID
python3 verify.py sig.json "goodbye"    # INVALID
python3 test_wots.py
```

To read the code, start with `wots.py`, which defines the hash inputs, encodings and parameters. `sign.py` and `verify.py` are short and follow Algorithm 1 in the paper.

The Rust library is in `winter-solstice-rs/core`. It is `no_std` and does not request memory from a heap at runtime. Its tests compare it with vector signatures generated by the Python code, and the example times all four parameter sets on your machine:

```bash
cd winter-solstice-rs/core
cargo test --release
cargo run --release --features soft --example server_bench
```

To run the benchmarks on an ESP32-S3 board, see [the Rust README](winter-solstice-rs/README.md).

## Parameter sets

| Set | Signature | Chains | Hash truncated to | Target sum | SHA-256 compressions to verify | Average nonces tried to sign |
|---|---|---|---|---|---|---|
| A  | 198 bytes | 12 | 120 bits | 6,138 | 6,143 | 2,599 |
| A+ | 198 bytes | 12 | 120 bits | 8,952 | 3,329 | 120,130 |
| B  | 227 bytes | 13 | 128 bits | 6,650 | 6,655 | 2,703 |
| B+ | 227 bytes | 13 | 128 bits | 9,711 | 3,594 | 181,864 |

Every chain has 1,024 elements. The signer tries nonces until the digits of the message digest add up to the target sum. A higher target means more work for the signer and less for the verifier. A+ and B+ use targets high enough that a Raspberry Pi 4 can verify a full block of signatures as quickly as a worst-case block of Schnorr signatures, that is in about five seconds. Section 5 of the paper explains how we chose them, and Appendix A has all the timings.

The Python scripts use set A unless you override it:

```bash
WOTS_PARAMS='{"LOG2_L":10,"N":13,"G":128,"T":9711}' python3 test_wots.py    # B+
```

`python3 bench.py` measures every set listed in `python/paramsets.json`. It takes about ten minutes, mostly on A+ and B+. Use `--grind-samples 100` for a quicker, less statistically accurate run.

## Changing the scheme

If the two implementations disagree, treat the Python as correct. After changing the construction, regenerate each line of `winter-solstice-rs/core/tests/vectors.jsonl` from the Python code, using the set, seed and message already on that line:

```bash
python3 winter-solstice-rs/host/ref/refcheck.py vectors --set A --seed <hex> --msg <hex>
```

Then rerun `cargo test --release`, and `ws_bench.py vectors` if you have a board. The Rust library allows at most 16 chains and 512-byte messages; both limits are constants in `core/src/lib.rs`.
