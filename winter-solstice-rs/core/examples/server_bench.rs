//! End-to-end key generation, signing and verification of the four sets on the host, one core,
//! with the `sha2` crate (SHA-NI where the CPU has it). Every signature is verified.
//! Usage: cargo run --release --features soft --example server_bench [-- <runs per set>]
use std::time::Instant;
use winter_solstice::*;

fn pct(v: &mut [f64], q: f64) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[((v.len() - 1) as f64 * q).round() as usize]
}

fn main() {
    let runs: u32 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(200);
    println!("nonce bytes {NONCE_BYTES}, {runs} runs per set, 32-byte messages, one core");
    println!(
        "{:<3} {:>5} {:>6} {:>6} {:>9} {:>9} {:>10} {:>10} {:>10} {:>9} {:>9}",
        "set", "sig", "T", "C_ver", "keygen", "verify", "sign mean", "sign med", "sign p95", "tries", "1/p"
    );
    for p in ALL_SETS {
        let mut h = SoftSha256;
        let (mut kg, mut ver, mut sg, mut tries) = (vec![], vec![], vec![], vec![]);
        for r in 0..runs {
            let seed = [p.name.as_bytes(), &r.to_be_bytes()].concat();
            let mut msg = [0u8; 32];
            msg[..4].copy_from_slice(&r.to_be_bytes());
            msg[4] = p.name.len() as u8;
            let sec = derive_secret(&p, &mut h, &seed);
            let t = Instant::now();
            let pk = keygen(&p, &mut h, &sec).unwrap();
            kg.push(t.elapsed().as_secs_f64());
            let hpk = &pk.hpk[..p.addr_bytes];
            let t = Instant::now();
            let s = sign(&p, &mut h, &sec, hpk, &msg).unwrap();
            sg.push(t.elapsed().as_secs_f64());
            tries.push(s.tries as f64);
            let mut out = [0u8; MAX_SIG_BYTES];
            let len = serialize(&p, &s.sig, &mut out);
            assert_eq!(len, p.sig_bytes());
            let t = Instant::now();
            let ok = verify(&p, &mut h, hpk, &msg, &out[..len]);
            ver.push(t.elapsed().as_secs_f64());
            assert!(ok, "set {} run {r} did not verify", p.name);
        }
        let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
        let c_ver = p.verify_steps() + 2 + ((p.n * p.g_bytes + 9).div_ceil(64)) as u32;
        let inv_p = expected_tries(&p);
        println!(
            "{:<3} {:>4}B {:>6} {:>6} {:>7.2}ms {:>7.3}ms {:>8.2}ms {:>8.2}ms {:>8.2}ms {:>9.0} {:>9.0}",
            p.name,
            p.sig_bytes(),
            p.target(),
            c_ver,
            mean(&kg) * 1e3,
            mean(&ver) * 1e3,
            mean(&sg) * 1e3,
            pct(&mut sg.clone(), 0.5) * 1e3,
            pct(&mut sg.clone(), 0.95) * 1e3,
            mean(&tries),
            inv_p
        );
    }
}

/// 1/p: L^N divided by the number of digit vectors in [0, L-1]^N with sum T.
fn expected_tries(p: &Params) -> f64 {
    let (l, n, t) = (p.l() as usize, p.n, p.target() as usize);
    let mut ways = vec![0f64; t + 1];
    ways[0] = 1.0;
    for _ in 0..n {
        let mut next = vec![0f64; t + 1];
        let mut window = 0f64;
        for s in 0..=t {
            window += ways[s];
            if s >= l {
                window -= ways[s - l];
            }
            next[s] = window;
        }
        ways = next;
    }
    (l as f64).powi(n as i32) / ways[t]
}
