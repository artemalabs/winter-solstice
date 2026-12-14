//! The register driver against a software model of the ESP32-S3 SHA peripheral.
use sha2::Digest;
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

#[test]
fn matches_sha2_all_lengths_and_truncations() {
    let mut r = RegSha256::new(Model::default());
    let data: Vec<u8> = (0..300u32).map(|i| (i * 7 + 3) as u8).collect();
    for len in 0..300 {
        let want: [u8; 32] = sha2::Sha256::digest(&data[..len]).into();
        assert_eq!(Sha256::hash(&mut r, &data[..len]), want, "len {len}");
        for t in [1, 3, 9, 16, 20, 31] {
            let mut out = vec![0u8; t];
            r.hash_trunc(&data[..len], &mut out);
            assert_eq!(out, want[..t], "len {len} trunc {t}");
        }
    }
}

#[test]
fn midstate_reuse_is_correct() {
    let mut r = RegSha256::new(Model::default());
    let mut msg = [0u8; 72];
    for (i, b) in msg.iter_mut().enumerate() { *b = i as u8; }
    for n in 0..2000u32 {
        msg[68..72].copy_from_slice(&n.to_be_bytes());     // only the second block changes
        if n % 500 == 0 { msg[3] ^= 1; }                    // sometimes the first block too
        let want: [u8; 32] = sha2::Sha256::digest(msg).into();
        assert_eq!(Sha256::hash(&mut r, &msg), want);
    }
    assert!(r.blocks_saved > 1900, "cache should hit: {}", r.blocks_saved);
}

#[test]
fn scheme_with_register_driver_matches_python_vectors() {
    let text = include_str!("vectors.jsonl");
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let p = set_by_name(v["set"].as_str().unwrap()).unwrap();
        let hex = |s: &str| (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect::<Vec<u8>>();
        let mut h = RegSha256::new(Model::default());
        let sec = derive_secret(&p, &mut h, &hex(v["seed"].as_str().unwrap()));
        let pk = keygen(&p, &mut h, &sec).unwrap();
        let hpk = &pk.hpk[..p.addr_bytes];
        assert_eq!(hpk, &hex(v["hpk"].as_str().unwrap())[..]);
        let msg = hex(v["msg"].as_str().unwrap());
        let sg = sign(&p, &mut h, &sec, hpk, &msg).unwrap();
        let mut out = [0u8; MAX_SIG_BYTES];
        let n = serialize(&p, &sg.sig, &mut out);
        assert_eq!(&out[..n], &hex(v["sig"].as_str().unwrap())[..]);
        assert!(verify(&p, &mut h, hpk, &msg, &out[..n]));
    }
}
