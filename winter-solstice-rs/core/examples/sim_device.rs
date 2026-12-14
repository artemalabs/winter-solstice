//! Speaks the firmware's line protocol on stdin/stdout, on the host. Hashing goes
//! through the same register driver as the firmware (`regsha`), backed by a
//! software model of the ESP32-S3 SHA peripheral. For testing host/ws_bench.py
//! without a board.
use std::io::{BufRead, Write};
use std::time::Instant;
use winter_solstice::regsha::{RegSha256, ShaRegs};
use winter_solstice::*;

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
const IV: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

fn compress(st: &mut [u32; 8], m: &[u32; 16]) {
    let mut w = [0u32; 64];
    w[..16].copy_from_slice(m);
    for t in 16..64 {
        let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
        let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16].wrapping_add(s0).wrapping_add(w[t - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *st;
    for t in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[t]).wrapping_add(w[t]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g; g = f; f = e; e = d.wrapping_add(t1); d = c; c = b; b = a; a = t1.wrapping_add(t2);
    }
    for (s, v) in st.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

/// Model: M and H registers hold little-endian views of big-endian SHA words,
/// which is what esp-hal's byte<->word conversion on the S3 implies.
#[derive(Default)]
struct Model {
    m: [u32; 16],
    h: [u32; 8],
    busy_polls: u32,
}

impl Model {
    fn run(&mut self, mut st: [u32; 8]) {
        let m: [u32; 16] = core::array::from_fn(|i| self.m[i].swap_bytes());
        compress(&mut st, &m);
        self.h = core::array::from_fn(|i| st[i].swap_bytes());
        self.busy_polls = 3;
    }
}

impl ShaRegs for Model {
    fn write_m(&mut self, i: usize, w: u32) { assert_eq!(self.busy_polls, 0, "write while busy"); self.m[i] = w; }
    fn write_h(&mut self, i: usize, w: u32) { assert_eq!(self.busy_polls, 0); self.h[i] = w; }
    fn read_h(&mut self, i: usize) -> u32 { assert_eq!(self.busy_polls, 0, "read while busy"); self.h[i] }
    fn start(&mut self) { self.run(IV) }
    fn cont(&mut self) { let st = core::array::from_fn(|i| self.h[i].swap_bytes()); self.run(st) }
    fn busy(&mut self) -> bool { if self.busy_polls > 0 { self.busy_polls -= 1; true } else { false } }
}


fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn unhex(s: &str) -> Option<Vec<u8>> {
    if s == "-" { return Some(vec![]); }
    if s.len() % 2 != 0 { return None; }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}
fn set(s: Option<&str>) -> Option<Params> { s.and_then(set_by_name) }

fn main() {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    let mut rng_state: u64 = 0x9e3779b97f4a7c15;
    let mut rnd = |b: &mut [u8]| for x in b { rng_state ^= rng_state << 13; rng_state ^= rng_state >> 7; rng_state ^= rng_state << 17; *x = rng_state as u8; };
    let mut h = Counting::new(RegSha256::new(Model::default()));
    for line in stdin.lock().lines() {
        let line = line.unwrap();
        let mut a = line.split_whitespace();
        let reply = match a.next() {
            Some("info") => format!(r#"{{"type":"info","board":"simulator","chip":"host","cpu_mhz":0,"hash":"register driver on a software model","midstate":{},"firmware":"sim","sets":[{}]}}"#, h.inner.midstate, ALL_SETS.iter().map(|p| format!(r#"{{"name":"{}","sig_bytes":{},"target":{}}}"#, p.name, p.sig_bytes(), p.target())).collect::<Vec<_>>().join(",")),
            Some("midstate") => { h.inner.midstate = a.next() == Some("on"); format!(r#"{{"type":"midstate","midstate":{}}}"#, h.inner.midstate) }
            Some("hashbench") => {
                for len in [26, 40, 55, 65, 72] { writeln!(out, r#"{{"type":"hashbench","input_bytes":{len},"count":1,"reg_ns":1,"hal_ns":1}}"#).unwrap(); }
                r#"{"type":"done"}"#.to_string()
            }
            Some("bench") => {
                let p = set(a.next()).unwrap();
                let runs: u32 = a.next().unwrap().parse().unwrap();
                let seed = a.next().and_then(unhex);
                for run in 0..runs {
                    let sec = match &seed {
                        Some(s) => { let mut s = s.clone(); s.extend(run.to_be_bytes()); derive_secret(&p, &mut h, &s) }
                        None => random_secret(&p, &mut rnd),
                    };
                    let mut msg = [0u8; 32]; rnd(&mut msg);
                    h.count = 0; let t = Instant::now();
                    let pk = keygen(&p, &mut h, &sec).unwrap(); let kg = t.elapsed().as_micros(); let kh = h.count;
                    let hpk = &pk.hpk[..p.addr_bytes];
                    h.count = 0; let saved = h.inner.blocks_saved; let t = Instant::now();
                    let sg = sign(&p, &mut h, &sec, hpk, &msg).unwrap(); let su = t.elapsed().as_micros(); let sh = h.count;
                    let bs = h.inner.blocks_saved - saved;
                    let mut sb = [0u8; MAX_SIG_BYTES]; let n = serialize(&p, &sg.sig, &mut sb);
                    h.count = 0; let t = Instant::now();
                    let ok = verify(&p, &mut h, hpk, &msg, &sb[..n]); let vu = t.elapsed().as_micros();
                    writeln!(out, r#"{{"type":"run","set":"{}","sig_bytes":{},"hash":"{}","run":{},"keygen_us":{},"sign_us":{},"grind_us":{},"chains_us":0,"verify_us":{},"keygen_hashes":{},"sign_hashes":{},"verify_hashes":{},"blocks_saved":{},"tries":{},"valid":{},"hpk":"{}","msg":"{}","sig":"{}"}}"#,
                        p.name, p.sig_bytes(), if h.inner.midstate { "reg+mid" } else { "reg" }, run, kg, su, su, vu, kh, sh, h.count, bs, sg.tries, ok, hex(hpk), hex(&msg), hex(&sb[..n])).unwrap();
                }
                format!(r#"{{"type":"done","runs":{runs}}}"#)
            }
            Some("sign") => {
                let p = set(a.next()).unwrap();
                let seed = unhex(a.next().unwrap()).unwrap(); let msg = unhex(a.next().unwrap_or("-")).unwrap();
                let sec = derive_secret(&p, &mut h, &seed);
                let pk = keygen(&p, &mut h, &sec).unwrap(); let hpk = &pk.hpk[..p.addr_bytes];
                let sg = sign(&p, &mut h, &sec, hpk, &msg).unwrap();
                let mut sb = [0u8; MAX_SIG_BYTES]; let n = serialize(&p, &sg.sig, &mut sb);
                let ok = verify(&p, &mut h, hpk, &msg, &sb[..n]);
                format!(r#"{{"type":"sign","set":"{}","nonce":{},"hpk":"{}","sig":"{}","valid":{}}}"#, p.name, sg.sig.nonce, hex(hpk), hex(&sb[..n]), ok)
            }
            Some("verify") => {
                let p = set(a.next()).unwrap();
                let (hpk, msg, sig) = (unhex(a.next().unwrap()).unwrap(), unhex(a.next().unwrap()).unwrap(), unhex(a.next().unwrap()).unwrap());
                let ok = verify(&p, &mut h, &hpk, &msg, &sig);
                format!(r#"{{"type":"verify","set":"{}","valid":{},"verify_us":0}}"#, p.name, ok)
            }
            _ => r#"{"type":"error","msg":"unknown command"}"#.to_string(),
        };
        writeln!(out, "{reply}").unwrap();
        out.flush().unwrap();
    }
}
