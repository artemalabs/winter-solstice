#!/usr/bin/env python3
"""Reference checks with the Python implementation (wots.py, sign.py, verify.py in the repository's python/).

  refcheck.py vectors --set A|A+|B|B+ --seed HEX --msg HEX     deterministic key + signature
  refcheck.py verify  --set A|A+|B|B+  < lines                 verify JSON lines {"hpk","msg","sig"}

The parameter set has to be chosen before wots.py is imported, so it is passed
on the command line and put into WOTS_PARAMS here.
"""
import argparse, json, os, sys

PYTHON = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "python")
# The sets bench.py measures. They must match the sets in winter_solstice (core/src/lib.rs).
with open(os.path.join(PYTHON, "paramsets.json")) as f:
    SETS = {s.pop("name"): s for s in json.load(f)}

ap = argparse.ArgumentParser()
ap.add_argument("mode", choices=["vectors", "verify"])
ap.add_argument("--set", required=True, choices=SETS)
ap.add_argument("--seed", default="")
ap.add_argument("--msg", default="")
args = ap.parse_args()
os.environ["WOTS_PARAMS"] = json.dumps(SETS[args.set])
sys.path.insert(0, PYTHON)
import wots                      # noqa: E402
from sign import keygen, sign    # noqa: E402
from verify import verify        # noqa: E402


def derive(seed: bytes):
    """Same derivation as winter_solstice::derive_secret."""
    x = [wots.H(b"WS-x", seed, wots.i2b(j, 4))[:wots.SKL_BYTES] for j in range(wots.N)]
    salt = wots.H(b"WS-salt", seed)[:wots.G_BYTES]
    return x, salt


def sign_det(seed: bytes, msg: bytes):
    """Key pair and signature from sign.py, with the secret derived from the seed."""
    salt, _, hpk, table = keygen(*derive(seed))
    salt, nonce, s = sign(salt, table, hpk, msg)
    return hpk, wots.serialize_sig(salt, nonce, s), nonce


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
