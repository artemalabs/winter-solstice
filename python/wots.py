"""Shared parameters, primitives and serialization for the WOTS demo.

Everything is 0-indexed: chains j = 0..N-1, chain positions k = 0..L-1,
digest elements c[j] in [0, L-1].

Chain j:   pos[0]   = Trunc(G, H(0, j, SALT, x[j]))
           pos[k]   = Trunc(G, H(k, j, SALT, pos[k-1]))      k = 1..L-1
           y[j]     = pos[L-1]
Signature component s[j] = pos[c[j]].  The secret x[j] is never revealed.
"""
import hashlib
import json
import os

# ---------------------------------------------------------------- parameters
LOG2_L = 10              # W: bit width of each digest element c[j]
N = 12                   # number of chains
G = 120                  # bits: girth, the truncation of each chain element; also SALT length
ADDR = 160               # bits: HPK
SKL = 128                # bits: each private key element x[j]
INDEX_BYTES = 4          # encoding width of k and j inside H
NONCE_BYTES = 3          # encoding width of the nonce (nu)
T = None                 # required digit sum; None = the mean, rounded up: ceil(N(L-1)/2)

# Optional override for benchmarking, e.g.  WOTS_PARAMS='{"LOG2_L":10,"N":12,"G":120,"T":8952}'
for _k, _v in json.loads(os.environ.get("WOTS_PARAMS", "{}")).items():
    if _k not in ("LOG2_L", "N", "G", "ADDR", "SKL", "INDEX_BYTES", "NONCE_BYTES", "T"):
        raise ValueError(f"unknown parameter in WOTS_PARAMS: {_k}")
    globals()[_k] = int(_v)

L = 1 << LOG2_L          # chain length
MAX_SUM = N * (L - 1)
# Required sum of c[0..N-1]. The verifier computes MAX_SUM - CHK_TARGET chain steps,
# so a target above the mean cuts verification work at the cost of more nonce tries.
CHK_TARGET = (MAX_SUM + 1) // 2 if T is None else T

# ------------------------------------------------------------ derived values
G_BYTES = G // 8
ADDR_BYTES = ADDR // 8
SKL_BYTES = SKL // 8
C_BITS = LOG2_L * N
C_BYTES = (C_BITS + 7) // 8
MAX_NONCE = (1 << (8 * NONCE_BYTES)) - 1
SIG_BYTES = G_BYTES + NONCE_BYTES + N * G_BYTES

assert G % 8 == 0 and ADDR % 8 == 0 and SKL % 8 == 0
assert C_BITS <= 256, "W*N must fit in one SHA-256 output"
assert ADDR <= 256 and G <= 256
assert (MAX_SUM + 1) // 2 <= CHK_TARGET <= MAX_SUM, "target must lie between the mean and N(L-1)"


def params():
    return {"LOG2_L": LOG2_L, "N": N, "G": G, "ADDR": ADDR, "SKL": SKL,
            "INDEX_BYTES": INDEX_BYTES, "NONCE_BYTES": NONCE_BYTES,
            "CHK_TARGET": CHK_TARGET}


# ---------------------------------------------------------------- primitives
def H(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


def i2b(v: int, n: int) -> bytes:
    return v.to_bytes(n, "big")


def chain_step(k: int, j: int, salt: bytes, prev: bytes) -> bytes:
    """Trunc(G, H(k, j, SALT, prev))"""
    return H(i2b(k, INDEX_BYTES), i2b(j, INDEX_BYTES), salt, prev)[0:G_BYTES]


def digest(salt: bytes, msg: bytes, hpk: bytes, nonce: int) -> list:
    """C = Trunc(W*N, H(SALT, Msg, HPK, nonce)), parsed as N W-bit big-endian ints.
    SALT, HPK and nonce are fixed length, so the variable-length Msg is unambiguous."""
    C = H(salt, msg, hpk, i2b(nonce, NONCE_BYTES))[0:C_BYTES]
    v = int.from_bytes(C, "big") >> (8 * C_BYTES - C_BITS)
    return [(v >> (LOG2_L * (N - 1 - j))) & (L - 1) for j in range(N)]


def compute_hpk(ys: list) -> bytes:
    """HPK = Trunc(ADDR, H(y[0] || ... || y[N-1]))"""
    return H(*ys)[0:ADDR_BYTES]


# ------------------------------------------------------------- serialization
# Binary signature layout:  SALT (G/8) || nonce (NONCE_BYTES, big-endian) || s[0] .. s[N-1] (G/8 each)
def serialize_sig(salt: bytes, nonce: int, s: list) -> bytes:
    assert len(salt) == G_BYTES and len(s) == N and all(len(x) == G_BYTES for x in s)
    return salt + i2b(nonce, NONCE_BYTES) + b"".join(s)


def deserialize_sig(b: bytes):
    if len(b) != SIG_BYTES:
        raise ValueError(f"signature must be {SIG_BYTES} bytes, got {len(b)}")
    salt = b[0:G_BYTES]
    nonce = int.from_bytes(b[G_BYTES:G_BYTES + NONCE_BYTES], "big")
    off = G_BYTES + NONCE_BYTES
    s = [b[off + i * G_BYTES: off + (i + 1) * G_BYTES] for i in range(N)]
    return salt, nonce, s


def read_message(args) -> bytes:
    if args.file is not None:
        with open(args.file, "rb") as f:
            return f.read()
    if args.message is None:
        raise SystemExit("give a message string or --file PATH")
    return args.message.encode("utf-8")
