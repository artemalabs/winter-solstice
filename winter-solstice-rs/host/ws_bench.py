#!/usr/bin/env python3
"""Drive the Winter Solstice benchmark firmware on a LilyGO T-Display-S3.

  ws_bench.py info
  ws_bench.py hashbench [--count 20000]   ns per SHA-256: register driver vs esp-hal driver
  ws_bench.py bench [--sets A A+ B B+] [--runs 20] [--seed HEX] [--no-midstate] [-o results.jsonl]
  ws_bench.py vectors                     device signatures vs the Python reference, byte for byte
  ws_bench.py raw "bench B 1"             send one command, print the replies

All hashing on the board uses the ESP32-S3 SHA-256 accelerator through its registers.

`bench` checks every device signature with the Python reference verifier
(python/verify.py in this repository) and prints a summary. Needs: pip install pyserial
"""
import argparse, json, os, statistics, subprocess, sys, time

try:
    import serial
    from serial.tools import list_ports
except ImportError:
    sys.exit("needs pyserial:  pip install pyserial")

HERE = os.path.dirname(os.path.abspath(__file__))
REFCHECK = os.path.join(HERE, "ref", "refcheck.py")
ESPRESSIF_VID = 0x303A


def find_port():
    ports = [p for p in list_ports.comports() if p.vid == ESPRESSIF_VID]
    if not ports:
        sys.exit("no ESP32-S3 found on USB; plug in the board or pass --port")
    return ports[0].device


class Board:
    def __init__(self, port, timeout):
        # Open without asserting DTR/RTS, which can reset the ESP32-S3.
        self.s = serial.Serial()
        self.s.port, self.s.baudrate, self.s.timeout = port or find_port(), 115200, timeout
        self.s.dtr = self.s.rts = False
        self.s.open()
        # If the board did reset, let it finish booting: wait until it has been quiet for 0.5 s.
        self.s.timeout = 0.5
        end = time.time() + 5
        while self.s.read(4096) and time.time() < end:
            pass
        self.s.timeout = timeout
        self.s.reset_input_buffer()

    def cmd(self, line, until=None):
        """Send one command. Yields JSON replies until one has type `until` (or the first, if None)."""
        self.s.write((line + "\n").encode())
        self.s.flush()
        while True:
            raw = self.s.readline()
            if not raw:
                raise TimeoutError(f"no reply to {line!r}")
            text = raw.decode(errors="replace").strip()
            if not text.startswith("{"):
                # Boot or panic messages. A reply can arrive glued to the end of one.
                i = text.find('{"type"')
                print(f"[board] {text[:i] if i > 0 else text}", file=sys.stderr)
                if i <= 0:
                    continue
                text = text[i:]
            d = json.loads(text)
            if d.get("type") == "error":
                raise RuntimeError(f"{line!r}: {d['msg']}")
            yield d
            if until is None or d.get("type") == until:
                return


def ref_verify(set_name, rows):
    """Verify (hpk, msg, sig) rows with the Python reference. Returns a list of bools."""
    inp = "".join(json.dumps({"hpk": r["hpk"], "msg": r["msg"], "sig": r["sig"]}) + "\n" for r in rows)
    out = subprocess.run([sys.executable, REFCHECK, "verify", "--set", set_name],
                         input=inp, capture_output=True, text=True)
    return [json.loads(l)["ok"] for l in out.stdout.splitlines() if l.strip()]


def stats(xs):
    xs = sorted(xs)
    p95 = xs[min(len(xs) - 1, int(round(0.95 * (len(xs) - 1))))]
    return statistics.mean(xs), statistics.median(xs), p95


def ms(us):
    return f"{us / 1000:9.1f}"


def cmd_bench(b, a):
    rows = []
    next(b.cmd("midstate " + ("off" if a.no_midstate else "on")))
    for s in a.sets:
        line = f"bench {s} {a.runs}" + (f" {a.seed}" if a.seed else "")
        print(f"> {line}", file=sys.stderr)
        for d in b.cmd(line, until="done"):
            if d["type"] == "run":
                rows.append(d)
                print(f"  {s} run {d['run'] + 1}/{a.runs}: keygen {d['keygen_us'] / 1e3:.0f} ms, "
                      f"sign {d['sign_us'] / 1e3:.0f} ms ({d['tries']} tries), "
                      f"verify {d['verify_us'] / 1e3:.1f} ms, device says {'valid' if d['valid'] else 'INVALID'}",
                      file=sys.stderr)
    if a.out:
        with open(a.out, "w") as f:
            for r in rows:
                f.write(json.dumps(r) + "\n")

    # independent check of every signature with the Python reference
    bad = 0
    for s in a.sets:
        sub = [r for r in rows if r["set"] == s]
        oks = ref_verify(s, sub)
        for r, ok in zip(sub, oks):
            r["ref_valid"] = ok
            bad += (not ok) or (not r["valid"])
        if len(oks) != len(sub):
            bad += 1
    print()
    print(f"{'set':<4}{'sig':>5}  {'hash':<8}{'runs':>5}  {'':>14}{'mean ms':>9}{'median':>9}{'p95':>9}")
    for s in a.sets:
        for h in sorted({r["hash"] for r in rows}):
            sub = [r for r in rows if r["set"] == s and r["hash"] == h]
            if not sub:
                continue
            for i, (label, key) in enumerate([("keygen", "keygen_us"), ("sign", "sign_us"),
                                               ("  nonce grind", "grind_us"), ("  chain values", "chains_us"),
                                               ("verify", "verify_us")]):
                m, med, p95 = stats([r[key] for r in sub])
                head = f"{s:<4}{sub[0]['sig_bytes']:>5}  {h:<8}{len(sub):>5}  " if i == 0 else " " * 26
                print(f"{head}{label:<14}{ms(m)}{ms(med)}{ms(p95)}")
            t = [r["tries"] for r in sub]
            print(" " * 26 + f"{'nonce tries':<14}{statistics.mean(t):9.0f}{statistics.median(t):9.0f}"
                  f"   verify hashes {sub[0]['verify_hashes']}")
    print()
    print(f"Python reference verified {sum(r.get('ref_valid', False) for r in rows)}/{len(rows)} device signatures"
          + ("" if not bad else f"  ** {bad} PROBLEM(S) **"))
    return 1 if bad else 0


def cmd_vectors(b, a):
    cases = [("A", "00", "48656c6c6f"), ("A+", "00", "48656c6c6f"),
             ("B", "00", "48656c6c6f"), ("B+", "00", "48656c6c6f"),
             ("A", "0102030405060708", ""), ("B+", "ff", "546865207175696e6b20627265776e20666f78")]
    bad = 0
    for s, seed, msg in cases:
        ref = json.loads(subprocess.run([sys.executable, REFCHECK, "vectors", "--set", s, "--seed", seed, "--msg", msg],
                                        capture_output=True, text=True, check=True).stdout)
        for mid in ("on", "off"):
            next(b.cmd(f"midstate {mid}"))
            d = next(b.cmd(f"sign {s} {seed} {msg or '-'}"))
            same = d["hpk"] == ref["hpk"] and d["sig"] == ref["sig"]
            v = next(b.cmd(f"verify {s} {ref['hpk']} {msg or '-'} {ref['sig']}"))
            ok = same and d["valid"] and v["valid"]
            bad += not ok
            print(f"set {s:<2} midstate {mid:<3} seed {seed:<16} msg {msg or '(empty)':<40} "
                  f"{'MATCH' if same else 'DIFFERENT'}  device verifies Python sig: {v['valid']}")
    next(b.cmd("midstate on"))
    print("all vectors match" if not bad else f"** {bad} mismatches **")
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", help="serial port (default: first Espressif USB device)")
    ap.add_argument("--timeout", type=float, default=600, help="seconds to wait for a reply")
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("info")
    p = sp.add_parser("hashbench"); p.add_argument("--count", type=int, default=20000)
    p = sp.add_parser("bench")
    p.add_argument("--sets", nargs="+", default=["A", "A+", "B", "B+"], choices=["A", "A+", "B", "B+"])
    p.add_argument("--no-midstate", action="store_true",
                   help="hash both blocks of every nonce digest (default: reuse the fixed first block)")
    p.add_argument("--runs", type=int, default=10)
    p.add_argument("--seed", help="hex seed for reproducible keys (default: hardware RNG)")
    p.add_argument("-o", "--out", help="write every run as JSON lines")
    sp.add_parser("vectors")
    p = sp.add_parser("raw"); p.add_argument("line")
    a = ap.parse_args()

    b = Board(a.port, a.timeout)
    if a.cmd == "info":
        print(json.dumps(next(b.cmd("info")), indent=2))
    elif a.cmd == "hashbench":
        print(f"{'input':>6} {'registers':>10} {'esp-hal':>10}   ns per SHA-256 call on the accelerator, {a.count} calls each")
        for d in b.cmd(f"hashbench {a.count}", until="done"):
            if d["type"] == "hashbench":
                print(f"{d['input_bytes']:>5}B {d['reg_ns']:>10} {d['hal_ns']:>10}")
    elif a.cmd == "bench":
        sys.exit(cmd_bench(b, a))
    elif a.cmd == "vectors":
        sys.exit(cmd_vectors(b, a))
    elif a.cmd == "raw":
        b.s.write((a.line + "\n").encode())
        b.s.flush()
        print(b.s.readline().decode(errors="replace").rstrip())   # waits up to --timeout
        b.s.timeout = 3                                          # then stop after 3 s of silence
        while True:
            raw = b.s.readline()
            if not raw:
                break
            print(raw.decode(errors="replace").rstrip())


if __name__ == "__main__":
    main()
