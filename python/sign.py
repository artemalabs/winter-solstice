#!/usr/bin/env python3
"""Generate a one-time WOTS key pair and sign a message (demo).

Usage:  sign.py "message" [-o sig.json]
        sign.py --file msg.bin [-o sig.json]
"""
import argparse, json, secrets, sys, time
from wots import (CHK_TARGET, G_BYTES, L, MAX_NONCE, N, NONCE_BYTES, SKL_BYTES,
                  chain_step, compute_hpk, digest, params, read_message, serialize_sig)


def keygen(x=None, salt=None):
    """A random key pair, or the one that follows from a given secret (x, salt)."""
    if x is None:
        x = [secrets.token_bytes(SKL_BYTES) for _ in range(N)]
    if salt is None:
        salt = secrets.token_bytes(G_BYTES)      # stands in for PRNG(wallet seed)
    # table[j][k] = position k on chain j   (spec's HashTable[k,j])
    table = []
    for j in range(N):
        h = chain_step(0, j, salt, x[j])
        col = [h]
        for k in range(1, L):
            h = chain_step(k, j, salt, h)
            col.append(h)
        table.append(col)
    hpk = compute_hpk([table[j][L - 1] for j in range(N)])
    return salt, x, hpk, table


def sign(salt, table, hpk, msg):
    nonce = 0
    while True:
        c = digest(salt, msg, hpk, nonce)
        if sum(c) == CHK_TARGET:
            break
        if nonce == MAX_NONCE:
            raise RuntimeError(f"nonce space exhausted ({NONCE_BYTES} bytes)")
        nonce += 1
    s = [table[j][c[j]] for j in range(N)]
    return salt, nonce, s


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("message", nargs="?")
    ap.add_argument("--file")
    ap.add_argument("-o", "--out", help="output JSON file (default stdout)")
    args = ap.parse_args()
    msg = read_message(args)

    t0 = time.perf_counter()
    salt, x, hpk, table = keygen()
    t1 = time.perf_counter()
    salt, nonce, s = sign(salt, table, hpk, msg)
    t2 = time.perf_counter()

    sig = serialize_sig(salt, nonce, s)
    out = {
        "params": params(),
        "hpk": hpk.hex(),
        "signature": {"salt": salt.hex(), "nonce": nonce, "s": [v.hex() for v in s]},
        "signature_bin": sig.hex(),
        "sig_bytes": len(sig),
        "stats": {"nonce_tries": nonce + 1, "keygen_s": round(t1 - t0, 4),
                  "sign_s": round(t2 - t1, 4)},
    }
    text = json.dumps(out, indent=2)
    if args.out:
        with open(args.out, "w") as f:
            f.write(text + "\n")
    else:
        print(text)
    print(f"HPK {hpk.hex()}  sig {len(sig)} bytes  nonce tries {nonce + 1}  "
          f"keygen {t1 - t0:.3f}s  sign {t2 - t1:.3f}s", file=sys.stderr)


if __name__ == "__main__":
    main()
