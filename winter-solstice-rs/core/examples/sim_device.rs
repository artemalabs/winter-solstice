//! Speaks the firmware's line protocol on stdin/stdout, on the host. Hashing goes
//! through the same register driver as the firmware (`regsha`), backed by a
//! software model of the ESP32-S3 SHA peripheral. For testing host/ws_bench.py
//! without a board.
use std::io::{BufRead, Write};
use std::time::Instant;
use winter_solstice::regsha::RegSha256;
use winter_solstice::*;

#[path = "../tests/sha_model/mod.rs"]
mod sha_model;
use sha_model::Model;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn unhex(s: &str) -> Option<Vec<u8>> {
    if s == "-" {
        return Some(vec![]);
    }
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}
fn set(s: Option<&str>) -> Option<Params> {
    s.and_then(set_by_name)
}

fn main() {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    let mut rng_state: u64 = 0x9e3779b97f4a7c15;
    let mut rnd = |b: &mut [u8]| {
        for x in b {
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 7;
            rng_state ^= rng_state << 17;
            *x = rng_state as u8;
        }
    };
    let mut h = Counting::new(RegSha256::new(Model::default()));
    for line in stdin.lock().lines() {
        let line = line.unwrap();
        let mut a = line.split_whitespace();
        let reply = match a.next() {
            Some("info") => format!(
                r#"{{"type":"info","board":"simulator","chip":"host","cpu_mhz":0,"hash":"register driver on a software model","midstate":{},"firmware":"sim","sets":[{}]}}"#,
                h.inner.midstate,
                ALL_SETS
                    .iter()
                    .map(|p| format!(
                        r#"{{"name":"{}","sig_bytes":{},"target":{},"verify_steps":{}}}"#,
                        p.name,
                        p.sig_bytes(),
                        p.target(),
                        p.verify_steps()
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            Some("midstate") => {
                h.inner.midstate = a.next() == Some("on");
                format!(r#"{{"type":"midstate","midstate":{}}}"#, h.inner.midstate)
            }
            Some("hashbench") => {
                for len in [38, 40, 55, 70, 71] {
                    writeln!(
                        out,
                        r#"{{"type":"hashbench","input_bytes":{len},"count":1,"reg_ns":1,"hal_ns":1}}"#
                    )
                    .unwrap();
                }
                r#"{"type":"done"}"#.to_string()
            }
            Some("bench") => {
                let p = set(a.next()).unwrap();
                let runs: u32 = a.next().unwrap().parse().unwrap();
                let seed = a.next().and_then(unhex);
                for run in 0..runs {
                    let sec = match &seed {
                        Some(s) => {
                            let mut s = s.clone();
                            s.extend(run.to_be_bytes());
                            derive_secret(&p, &mut h, &s)
                        }
                        None => random_secret(&p, &mut rnd),
                    };
                    let mut msg = [0u8; 32];
                    rnd(&mut msg);
                    h.count = 0;
                    let t = Instant::now();
                    let pk = keygen(&p, &mut h, &sec).unwrap();
                    let kg = t.elapsed().as_micros();
                    let kh = h.count;
                    let hpk = &pk.hpk[..p.addr_bytes];
                    h.count = 0;
                    let saved = h.inner.blocks_saved;
                    let t = Instant::now();
                    let sg = sign(&p, &mut h, &sec, hpk, &msg).unwrap();
                    let su = t.elapsed().as_micros();
                    let sh = h.count;
                    let bs = h.inner.blocks_saved - saved;
                    let mut sb = [0u8; MAX_SIG_BYTES];
                    let n = serialize(&p, &sg.sig, &mut sb);
                    h.count = 0;
                    let t = Instant::now();
                    let ok = verify(&p, &mut h, hpk, &msg, &sb[..n]);
                    let vu = t.elapsed().as_micros();
                    writeln!(
                        out,
                        r#"{{"type":"run","set":"{}","sig_bytes":{},"target":{},"hash":"{}","run":{},"keygen_us":{},"sign_us":{},"grind_us":{},"chains_us":0,"verify_us":{},"keygen_hashes":{},"sign_hashes":{},"verify_hashes":{},"blocks_saved":{},"tries":{},"valid":{},"hpk":"{}","msg":"{}","sig":"{}"}}"#,
                        p.name, p.sig_bytes(), p.target(), if h.inner.midstate { "reg+mid" } else { "reg" }, run,
                        kg, su, su, vu,
                        kh, sh, h.count, bs, sg.tries, ok,
                        hex(hpk), hex(&msg), hex(&sb[..n])
                    )
                    .unwrap();
                }
                format!(r#"{{"type":"done","runs":{runs}}}"#)
            }
            Some("sign") => {
                let p = set(a.next()).unwrap();
                let seed = unhex(a.next().unwrap()).unwrap();
                let msg = unhex(a.next().unwrap_or("-")).unwrap();
                let sec = derive_secret(&p, &mut h, &seed);
                let pk = keygen(&p, &mut h, &sec).unwrap();
                let hpk = &pk.hpk[..p.addr_bytes];
                let sg = sign(&p, &mut h, &sec, hpk, &msg).unwrap();
                let mut sb = [0u8; MAX_SIG_BYTES];
                let n = serialize(&p, &sg.sig, &mut sb);
                let ok = verify(&p, &mut h, hpk, &msg, &sb[..n]);
                format!(
                    r#"{{"type":"sign","set":"{}","nonce":{},"hpk":"{}","sig":"{}","valid":{}}}"#,
                    p.name,
                    sg.sig.nonce,
                    hex(hpk),
                    hex(&sb[..n]),
                    ok
                )
            }
            Some("verify") => {
                let p = set(a.next()).unwrap();
                let (hpk, msg, sig) = (
                    unhex(a.next().unwrap()).unwrap(),
                    unhex(a.next().unwrap()).unwrap(),
                    unhex(a.next().unwrap()).unwrap(),
                );
                let ok = verify(&p, &mut h, &hpk, &msg, &sig);
                format!(r#"{{"type":"verify","set":"{}","valid":{},"verify_us":0}}"#, p.name, ok)
            }
            _ => r#"{"type":"error","msg":"unknown command"}"#.to_string(),
        };
        writeln!(out, "{reply}").unwrap();
        out.flush().unwrap();
    }
}
