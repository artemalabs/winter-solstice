//! Byte-for-byte agreement with the Python reference (host/ref/refcheck.py).
use winter_solstice::*;

struct Soft;
impl Sha256 for Soft {
    fn hash(&mut self, d: &[u8]) -> [u8; 32] {
        use sha2::Digest;
        sha2::Sha256::digest(d).into()
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn set(name: &str) -> Params {
    set_by_name(name).unwrap()
}

#[test]
fn sizes() {
    assert_eq!(SET_A.sig_bytes(), 198);
    assert_eq!(SET_B.sig_bytes(), 227);
    assert_eq!((SET_A.target(), SET_A_FAST.target()), (6138, 8952));
    assert_eq!((SET_B.target(), SET_B_FAST.target()), (6650, 9711));
    for p in ALL_SETS {
        assert!(p.check(), "{}", p.name);
    }
}

#[test]
fn python_vectors() {
    let text = include_str!("vectors.jsonl");
    let mut n = 0;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let p = set(v["set"].as_str().unwrap());
        let seed = hex(v["seed"].as_str().unwrap());
        let msg = hex(v["msg"].as_str().unwrap());
        let mut h = Counting::new(Soft);
        let sec = derive_secret(&p, &mut h, &seed);
        let pk = keygen(&p, &mut h, &sec).unwrap();
        assert_eq!(
            &pk.hpk[..p.addr_bytes],
            &hex(v["hpk"].as_str().unwrap())[..],
            "hpk {line}"
        );
        let signed = sign(&p, &mut h, &sec, &pk.hpk[..p.addr_bytes], &msg).unwrap();
        let mut out = [0u8; MAX_SIG_BYTES];
        let len = serialize(&p, &signed.sig, &mut out);
        assert_eq!(&out[..len], &hex(v["sig"].as_str().unwrap())[..], "sig {line}");
        assert_eq!(signed.sig.nonce as u64, v["nonce"].as_u64().unwrap());
        assert!(verify(&p, &mut h, &pk.hpk[..p.addr_bytes], &msg, &out[..len]));
        n += 1;
    }
    assert_eq!(n, 6);
}

#[test]
fn rejects_tampering() {
    for p in ALL_SETS {
        let mut h = Soft;
        let sec = derive_secret(&p, &mut h, b"tamper");
        let pk = keygen(&p, &mut h, &sec).unwrap();
        let hpk = &pk.hpk[..p.addr_bytes];
        let signed = sign(&p, &mut h, &sec, hpk, b"pay 1 BTC").unwrap();
        let mut sig = [0u8; MAX_SIG_BYTES];
        let len = serialize(&p, &signed.sig, &mut sig);
        let sig = &sig[..len];
        assert!(verify(&p, &mut h, hpk, b"pay 1 BTC", sig));
        assert!(!verify(&p, &mut h, hpk, b"pay 2 BTC", sig));
        assert!(!verify(&p, &mut h, hpk, b"pay 1 BTC", &sig[..len - 1]));
        // one byte each in the salt, the nonce, s[0] and s[N-1]
        for i in [0, p.g_bytes, p.g_bytes + NONCE_BYTES, len - 1] {
            let mut bad = sig.to_vec();
            bad[i] ^= 1;
            assert!(!verify(&p, &mut h, hpk, b"pay 1 BTC", &bad), "flip byte {i}");
        }
        let mut other = pk.hpk;
        other[0] ^= 1;
        assert!(!verify(&p, &mut h, &other[..p.addr_bytes], b"pay 1 BTC", sig));
    }
}

#[test]
fn hash_counts() {
    // keygen: N*L chain steps + 1 HPK hash. verify: 1 digest + N(L-1) - T chain steps + 1 HPK hash.
    for p in ALL_SETS {
        let mut h = Counting::new(Soft);
        let sec = derive_secret(&p, &mut h, b"count");
        h.count = 0;
        let pk = keygen(&p, &mut h, &sec).unwrap();
        assert_eq!(h.count, p.n as u64 * p.l() as u64 + 1);
        let hpk = &pk.hpk[..p.addr_bytes];
        let signed = sign(&p, &mut h, &sec, hpk, b"m").unwrap();
        let mut sig = [0u8; MAX_SIG_BYTES];
        let len = serialize(&p, &signed.sig, &mut sig);
        h.count = 0;
        assert!(verify(&p, &mut h, hpk, b"m", &sig[..len]));
        // digest + sum over chains of (L-1-c_j) + HPK
        assert_eq!(h.count, 1 + (p.n as u64 * (p.l() as u64 - 1) - p.target() as u64) + 1);
    }
}
