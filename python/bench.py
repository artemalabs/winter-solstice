#!/usr/bin/env python3
"""Benchmark every parameter set in paramsets.json and write
results/results.json plus LaTeX tables in ../paper/generated/.

Usage:  python3 bench.py [--runs 30] [--grind-samples 1000] [--sets A,B]
        python3 bench.py --tables-only     (re-render tables from saved results)
To add a parameter set, append it to paramsets.json and re-run.
Each set runs in its own subprocess because the parameters are module globals.
"""
import argparse, json, math, os, platform, statistics, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
PAPER_GEN = os.path.join(HERE, "..", "paper", "generated")
PARAM_KEYS = ("LOG2_L", "N", "G", "ADDR", "SKL", "INDEX_BYTES", "NONCE_BYTES", "T")


# ------------------------------------------------------------------ analysis
def exact_grind_probability(N, L, T):
    """Pr[sum of N uniform values in [0, L-1] equals T], by inclusion-exclusion."""
    count = sum((-1) ** i * math.comb(N, i) * math.comb(T - i * L + N - 1, N - 1)
                for i in range(N + 1) if T - i * L >= 0)
    return count / L ** N


def analysis(p):
    W, N, G, ADDR = p["LOG2_L"], p["N"], p["G"], p["ADDR"]
    L = 1 << W
    T = p.get("T", (N * (L - 1) + 1) // 2)      # default: the mean, rounded up, as in wots.py
    pr = exact_grind_probability(N, L, T)
    lg_inv_p = -math.log2(pr)
    nb = p["NONCE_BYTES"]
    return {
        "L": L, "CHK_TARGET": T,
        "grind_p": pr, "grind_expected_tries": 1 / pr, "log2_grind": lg_inv_p,
        "log2_valid_digests": W * N - lg_inv_p,
        "log10_p_nonce_exhausted": (2 ** (8 * nb)) * math.log1p(-pr) / math.log(10),
        "log10_p_nonce_exhausted_2byte": (2 ** 16) * math.log1p(-pr) / math.log(10),
        "sig_bytes": G // 8 + nb + N * G // 8,
        "pk_bytes": ADDR // 8,
        "sk_bytes": G // 8 + N * p["SKL"] // 8,
        "table_bytes": N * L * G // 8,
        "hash_keygen": N * L + 1,
        "hash_verify_chain": N * (L - 1) - T,
        "hash_verify_total": N * (L - 1) - T + 2,
        "sec_forge": min(W * N, G),
        "sec_keyonly": ADDR,
        "sec_signer_collision": (W * N + lg_inv_p) / 2,
        "sec_hpk_collision": ADDR / 2,
    }


def native_sha256_ns():
    """ns per SHA-256 of a 40-byte input (one chain step) via `openssl speed`, or None."""
    try:
        out = subprocess.run(["openssl", "speed", "-seconds", "2", "-bytes", "40", "sha256"],
                             capture_output=True, text=True, timeout=60).stdout
        kbps = float(out.strip().splitlines()[-1].split()[-1].rstrip("k"))
        return 40 / (kbps * 1000) * 1e9
    except Exception:
        return None


# 128-bit candidates for the size / verification trade-off table (analytic only)
TRADEOFF = [(4, 32), (8, 16), (12, 11), (16, 8)]   # (w, N) with w*N >= 128, G = 128


# ------------------------------------------------------------------- worker
def worker(runs, grind_samples):
    import wots
    from sign import keygen, sign
    from verify import verify

    kg, sg, vf, tries = [], [], [], []
    for r in range(runs):
        msg = os.urandom(32)
        t0 = time.perf_counter(); salt, x, hpk, table = keygen()
        t1 = time.perf_counter(); salt, nonce, s = sign(salt, table, hpk, msg)
        t2 = time.perf_counter(); sig = wots.serialize_sig(salt, nonce, s)
        ok = verify(hpk, msg, sig)
        t3 = time.perf_counter()
        assert ok, "benchmark signature failed to verify"
        kg.append(t1 - t0); sg.append(t2 - t1); vf.append(t3 - t2); tries.append(nonce + 1)

    # nonce grinding only (independent random SALT/HPK/message per sample)
    g = []
    for _ in range(grind_samples):
        salt, hpk, msg = os.urandom(wots.G_BYTES), os.urandom(wots.ADDR_BYTES), os.urandom(32)
        n = 0
        while sum(wots.digest(salt, msg, hpk, n)) != wots.CHK_TARGET:
            n += 1
        g.append(n + 1)

    # single-hash cost for reference
    salt, prev = os.urandom(wots.G_BYTES), os.urandom(wots.G_BYTES)
    n_h = 200000
    t0 = time.perf_counter()
    for k in range(n_h):
        prev = wots.chain_step(k, 0, salt, prev)
    hash_us = (time.perf_counter() - t0) / n_h * 1e6

    def stats(v):
        v = sorted(v)
        return {"mean": statistics.mean(v), "median": statistics.median(v),
                "p95": v[int(0.95 * (len(v) - 1))], "max": v[-1], "n": len(v)}

    json.dump({
        "params": wots.params(),
        "keygen_s": stats(kg), "sign_s": stats(sg), "verify_s": stats(vf),
        "sign_tries": stats(tries + g),
        "frac_within_2byte": sum(t <= 2 ** 16 for t in tries + g) / len(tries + g),
        "chain_step_us": hash_us,
    }, sys.stdout)


# --------------------------------------------------------------- LaTeX out
def fmt_int(n):
    return f"{n:,}".replace(",", "\\,")


def fmt_bytes(b):
    if b >= 1 << 20: return f"{b / (1 << 20):.1f}\\,MiB"
    if b >= 1 << 10: return f"{b / (1 << 10):.0f}\\,KiB"
    return f"{b}\\,B"


def fmt_log10(l):
    """format a probability given as log10"""
    if l > -3: return f"{10 ** l:.3g}"
    e = math.floor(l); m = 10 ** (l - e)
    if e < -99: return f"$10^{{{fmt_int(round(l))}}}$".replace("{-", "{-")
    return f"${m:.1f}\\times10^{{{e}}}$"


def fmt_ms(s): return f"{s * 1000:.1f}"


def fmt_sci(x):
    if x == 0: return "0"
    e = math.floor(math.log10(x)); m = x / 10 ** e
    return f"${m:.1f}\\times10^{{{e}}}$" if not (-2 <= e <= 3) else f"{x:.3g}"


def tex_name(r):
    """Set name for use in a LaTeX macro name, which may hold only letters."""
    return r["name"].replace("+", "plus")


def write_tables(results, env):
    os.makedirs(PAPER_GEN, exist_ok=True)
    rows = lambda f: "\n".join(f(r) for r in results)

    with open(os.path.join(PAPER_GEN, "params.tex"), "w") as f:
        f.write("% generated by bench.py -- do not edit\n"
                "\\begin{tabular}{@{}lrrrrrrrr@{}}\n\\toprule\n"
                "Set & $w$ & $L$ & $N$ & $G$ & $|\\mathsf{HPK}|$ & $|\\sigma|$ & $|\\mathsf{sk}|$ & table \\\\\n\\midrule\n"
                + rows(lambda r: f"{r['name']} & {r['p']['LOG2_L']} & {fmt_int(r['a']['L'])} & {r['p']['N']} & {r['p']['G']} & "
                       f"{r['a']['pk_bytes']}\\,B & {r['a']['sig_bytes']}\\,B & {r['a']['sk_bytes']}\\,B & {fmt_bytes(r['a']['table_bytes'])} \\\\")
                + "\n\\bottomrule\n\\end{tabular}\n")

    with open(os.path.join(PAPER_GEN, "grind.tex"), "w") as f:
        f.write("% generated by bench.py -- do not edit\n"
                "\\begin{tabular}{@{}lrrrrrrr@{}}\n\\toprule\n"
                " & & \\multicolumn{2}{c}{predicted} & \\multicolumn{4}{c}{measured} \\\\\n"
                "\\cmidrule(lr){3-4}\\cmidrule(l){5-8}\n"
                "Set & $T$ & $\\log_2 1/p$ & $\\mathbb{E}[\\text{tries}]$ & mean & median & 95\\% & samples \\\\\n\\midrule\n"
                + rows(lambda r: f"{r['name']} & {fmt_int(r['a']['CHK_TARGET'])} & {r['a']['log2_grind']:.2f} & "
                       f"{fmt_int(round(r['a']['grind_expected_tries']))} & {fmt_int(round(r['m']['sign_tries']['mean']))} & "
                       f"{fmt_int(round(r['m']['sign_tries']['median']))} & {fmt_int(r['m']['sign_tries']['p95'])} & "
                       f"{fmt_int(r['m']['sign_tries']['n'])} \\\\")
                + "\n\\bottomrule\n\\end{tabular}\n")

    with open(os.path.join(PAPER_GEN, "nonce.tex"), "w") as f:
        f.write("% generated by bench.py -- do not edit\n"
                "\\begin{tabular}{@{}lrrr@{}}\n\\toprule\n"
                "Set & 2-byte nonce & measured (2-byte) & set's $\\nu$-byte nonce \\\\\n\\midrule\n"
                + rows(lambda r: f"{r['name']} & {fmt_log10(r['a']['log10_p_nonce_exhausted_2byte'])} & "
                       f"{fmt_int(round((1 - r['m']['frac_within_2byte']) * r['m']['sign_tries']['n']))} of {fmt_int(r['m']['sign_tries']['n'])} & "
                       f"{fmt_log10(r['a']['log10_p_nonce_exhausted'])} \\\\")
                + "\n\\bottomrule\n\\end{tabular}\n")

    with open(os.path.join(PAPER_GEN, "perf.tex"), "w") as f:
        f.write("% generated by bench.py -- do not edit\n"
                "\\begin{tabular}{@{}lrrrrrr@{}}\n\\toprule\n"
                " & \\multicolumn{2}{c}{hash calls} & \\multicolumn{3}{c}{median time (ms)} & \\\\\n"
                "\\cmidrule(lr){2-3}\\cmidrule(lr){4-6}\n"
                "Set & KeyGen & Verify & KeyGen & Sign & Verify & runs \\\\\n\\midrule\n"
                + rows(lambda r: f"{r['name']} & {fmt_int(r['a']['hash_keygen'])} & {fmt_int(r['a']['hash_verify_total'])} & "
                       f"{fmt_ms(r['m']['keygen_s']['median'])} & {fmt_ms(r['m']['sign_s']['median'])} & "
                       f"{fmt_ms(r['m']['verify_s']['median'])} & {r['m']['keygen_s']['n']} \\\\")
                + "\n\\bottomrule\n\\end{tabular}\n")

    with open(os.path.join(PAPER_GEN, "security.tex"), "w") as f:
        f.write("% generated by bench.py -- do not edit\n"
                "\\begin{tabular}{@{}lrrrr@{}}\n\\toprule\n"
                "Set & forgery & key-only & signer collision & $\\mathsf{HPK}$ collision \\\\\n\\midrule\n"
                + rows(lambda r: f"{r['name']} & {r['a']['sec_forge']} & {r['a']['sec_keyonly']} & "
                       f"{r['a']['sec_signer_collision']:.1f} & {r['a']['sec_hpk_collision']:.0f} \\\\")
                + "\n\\bottomrule\n\\end{tabular}\n")

    ns = env.get("native_sha256_ns")
    with open(os.path.join(PAPER_GEN, "tradeoff.tex"), "w") as f:
        f.write("% generated by bench.py -- do not edit\n"
                "\\begin{tabular}{@{}rrrrrrr@{}}\n\\toprule\n"
                "$w$ & $N$ & $wN$ & $|\\sigma|$ & $\\mathbb{E}[\\text{tries}]$ & verify hashes & est.\\ verify (ms) \\\\\n\\midrule\n")
        for w, n in TRADEOFF:
            a = analysis({"LOG2_L": w, "N": n, "G": 128, "ADDR": 160, "SKL": 128, "NONCE_BYTES": 3})
            est = f"{a['hash_verify_total'] * ns / 1e6:.2f}" if ns else "--"
            f.write(f"{w} & {n} & {w * n} & {a['sig_bytes']}\\,B & {fmt_int(round(a['grind_expected_tries']))} & "
                    f"{fmt_int(a['hash_verify_total'])} & {est} \\\\\n")
        f.write("\\bottomrule\n\\end{tabular}\n")

    with open(os.path.join(PAPER_GEN, "env.tex"), "w") as f:
        f.write("% generated by bench.py -- do not edit\n"
                f"\\newcommand{{\\benchcpu}}{{{env['cpu']}}}\n"
                f"\\newcommand{{\\benchpython}}{{{env['python']}}}\n"
                f"\\newcommand{{\\benchopenssl}}{{{env['openssl']}}}\n"
                f"\\newcommand{{\\benchdate}}{{{env['date']}}}\n"
                f"\\newcommand{{\\sharns}}{{{env['native_sha256_ns']:.0f}}}\n"
                + "".join(f"\\newcommand{{\\verifyms{tex_name(r)}}}{{{r['a']['hash_verify_total'] * env['native_sha256_ns'] / 1e6:.1f}}}\n" for r in results)
                + "".join(f"\\newcommand{{\\hashus{tex_name(r)}}}{{{r['m']['chain_step_us']:.2f}}}\n" for r in results))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--runs", type=int, default=30)
    ap.add_argument("--grind-samples", type=int, default=1000)
    ap.add_argument("--sets", help="comma-separated subset of set names")
    ap.add_argument("--tables-only", action="store_true",
                    help="regenerate LaTeX tables from results/results.json without re-measuring")
    args = ap.parse_args()
    if args.worker:
        return worker(args.runs, args.grind_samples)
    if args.tables_only:
        with open(os.path.join(HERE, "results", "results.json")) as f:
            saved = json.load(f)
        for r in saved["results"]:
            r["a"] = analysis(r["p"])          # recompute derived figures
        if saved["env"].get("native_sha256_ns") is None:
            saved["env"]["native_sha256_ns"] = native_sha256_ns()
            with open(os.path.join(HERE, "results", "results.json"), "w") as f:
                json.dump(saved, f, indent=2)
        write_tables(saved["results"], saved["env"])
        print("rewrote paper/generated/*.tex from saved results", file=sys.stderr)
        return

    with open(os.path.join(HERE, "paramsets.json")) as f:
        sets = json.load(f)
    if args.sets:
        sets = [s for s in sets if s["name"] in args.sets.split(",")]

    import hashlib, ssl
    cpu = next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")),
               platform.processor()) if os.path.exists("/proc/cpuinfo") else platform.processor()
    env = {"cpu": cpu.replace("(R)", "").replace("(TM)", ""), "python": platform.python_version(),
           "openssl": ssl.OPENSSL_VERSION, "date": time.strftime("%Y-%m-%d"),
           "native_sha256_ns": native_sha256_ns()}

    results = []
    for s in sets:
        p = {k: s[k] for k in PARAM_KEYS if k in s}
        p.setdefault("ADDR", 160); p.setdefault("SKL", 128); p.setdefault("NONCE_BYTES", 3)
        print(f"set {s['name']}: {p}", file=sys.stderr)
        t0 = time.time()
        out = subprocess.run([sys.executable, os.path.abspath(__file__), "--worker",
                              "--runs", str(args.runs), "--grind-samples", str(args.grind_samples)],
                             env={**os.environ, "WOTS_PARAMS": json.dumps(p)}, cwd=HERE,
                             capture_output=True, text=True, check=True)
        m, a = json.loads(out.stdout), analysis(p)
        want = {k: v for k, v in p.items() if k != "T"} | {"CHK_TARGET": a["CHK_TARGET"]}
        got = {k: m["params"][k] for k in want}
        if got != want:
            sys.exit(f"set {s['name']}: the worker measured {got}, not {want}")
        print(f"  done in {time.time() - t0:.0f}s", file=sys.stderr)
        results.append({"name": s["name"], "p": p, "a": a, "m": m})

    os.makedirs(os.path.join(HERE, "results"), exist_ok=True)
    with open(os.path.join(HERE, "results", "results.json"), "w") as f:
        json.dump({"env": env, "runs": args.runs, "grind_samples": args.grind_samples,
                   "results": results}, f, indent=2)
    write_tables(results, env)
    print("wrote results/results.json and paper/generated/*.tex", file=sys.stderr)


if __name__ == "__main__":
    main()
