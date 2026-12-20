//! The register driver against a software model of the ESP32-S3 SHA peripheral.
use sha2::Digest;
use winter_solstice::regsha::RegSha256;
use winter_solstice::*;

mod sha_model;
use sha_model::Model;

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
    for (i, b) in msg.iter_mut().enumerate() {
        *b = i as u8;
    }
    for n in 0..2000u32 {
        // only the second block changes
        msg[68..72].copy_from_slice(&n.to_be_bytes());
        // sometimes the first block too
        if n % 500 == 0 {
            msg[3] ^= 1;
        }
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
        let hex = |s: &str| {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect::<Vec<u8>>()
        };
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
