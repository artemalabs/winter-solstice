#!/usr/bin/env python3
"""Verify a WOTS signature produced by sign.py (demo).

Usage:  verify.py sig.json "message" [--hpk HEX]
        verify.py sig.json --file msg.bin [--hpk HEX]
Exit status 0 = valid, 1 = invalid.
"""
import argparse, json, sys
from wots import (CHK_TARGET, L, N, chain_step, compute_hpk, deserialize_sig, digest,
                  params, read_message, serialize_sig)


def verify(hpk: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        salt, nonce, s = deserialize_sig(sig)
    except ValueError:
        return False
    c = digest(salt, msg, hpk, nonce)
    if sum(c) != CHK_TARGET:
        return False
    ys = []
    for j in range(N):
        h = s[j]                          # position c[j] on chain j
        for k in range(c[j] + 1, L):      # continue with the signer's step indices
            h = chain_step(k, j, salt, h)
        ys.append(h)                      # position L-1
    return compute_hpk(ys) == hpk


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sigfile")
    ap.add_argument("message", nargs="?")
    ap.add_argument("--file")
    ap.add_argument("--hpk", help="public key hex (default: the one in the JSON)")
    args = ap.parse_args()
    msg = read_message(args)

    with open(args.sigfile) as f:
        d = json.load(f)
    if d.get("params") != params():
        print("INVALID (parameter mismatch)")
        sys.exit(1)
    hpk = bytes.fromhex(args.hpk or d["hpk"])
    js = d["signature"]
    sig = serialize_sig(bytes.fromhex(js["salt"]), js["nonce"], [bytes.fromhex(v) for v in js["s"]])
    if sig.hex() != d.get("signature_bin", sig.hex()):
        print("INVALID (JSON fields and signature_bin disagree)")
        sys.exit(1)

    ok = verify(hpk, msg, sig)
    print("VALID" if ok else "INVALID")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
