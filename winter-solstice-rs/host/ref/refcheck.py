#!/usr/bin/env python3
"""Reference checks with the Python implementation (wots.py / verify.py in the repository's python/).

  refcheck.py vectors --set A|A+|B|B+ --seed HEX --msg HEX     deterministic key + signature
  refcheck.py verify  --set A|A+|B|B+  < lines                 verify JSON lines {"hpk","msg","sig"}

The parameter set has to be chosen before wots.py is imported, so it is passed
on the command line and put into WOTS_PARAMS here.
"""
import argparse, json, os, sys

# Must match the sets in winter_solstice (core/src/lib.rs).
SETS = {"A":  {"LOG2_L": 10, "N": 12, "G": 120},
        "A+": {"LOG2_L": 10, "N": 12, "G": 120, "T": 8952},
        "B":  {"LOG2_L": 10, "N": 13, "G": 128},
        "B+": {"LOG2_L": 10, "N": 13, "G": 128, "T": 9711}}

ap = argparse.ArgumentParser()
ap.add_argument("mode", choices=["vectors", "verify"])
ap.add_argument("--set", required=True, choices=SETS)
ap.add_argument("--seed", default="")
ap.add_argument("--msg", default="")
args = ap.parse_args()
os.environ["WOTS_PARAMS"] = json.dumps(SETS[args.set])
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "python"))
import wots                      # noqa: E402
from verify import verify        # noqa: E402


def derive(seed: bytes):
    """Same derivation as winter_solstice::derive_secret."""
    x = [wots.H(b"WS-x", seed, wots.i2b(j, 4))[:wots.SKL_BYTES] for j in range(wots.N)]
    salt = wots.H(b"WS-salt", seed)[:wots.G_BYTES]
    return x, salt


def sign_det(seed: bytes, msg: bytes):
    x, salt = derive(seed)
    ys, cols = [], []
    for j in range(wots.N):
        h = wots.chain_step(0, j, salt, x[j]); col = [h]
        for k in range(1, wots.L):
            h = wots.chain_step(k, j, salt, h); col.append(h)
        cols.append(col); ys.append(h)
    hpk = wots.compute_hpk(ys)
    nonce = 0
    while True:
        c = wots.digest(salt, msg, hpk, nonce)
        if sum(c) == wots.CHK_TARGET:
            break
        nonce += 1
    sig = wots.serialize_sig(salt, nonce, [cols[j][c[j]] for j in range(wots.N)])
    return hpk, sig, nonce


if args.mode == "vectors":
    seed, msg = bytes.fromhex(args.seed), bytes.fromhex(args.msg)
    hpk, sig, nonce = sign_det(seed, msg)
    assert verify(hpk, msg, sig)
    print(json.dumps({"set": args.set, "seed": args.seed, "msg": args.msg,
                      "hpk": hpk.hex(), "sig": sig.hex(), "nonce": nonce}))
else:
    bad = 0
    for line in sys.stdin:
        if not line.strip():
            continue
        d = json.loads(line)
        ok = verify(bytes.fromhex(d["hpk"]), bytes.fromhex(d["msg"]), bytes.fromhex(d["sig"]))
        print(json.dumps({"ok": ok, "hpk": d["hpk"]}))
        bad += not ok
    sys.exit(1 if bad else 0)
