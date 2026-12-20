//! Winter Solstice: a constant-sum Winternitz one-time signature.
//!
//! `no_std`, no allocation. Byte-for-byte compatible with the Python
//! reference implementation in the repository's `python/` (`wots.py`, `sign.py`, `verify.py`).
//!
//! Everything is 0-indexed: chains `j = 0..N-1`, chain positions `k = 0..L-1`.
//!
//! ```text
//! chain j:  pos[0] = Trunc_G(SHA256(<0>_4 || <j>_4 || SALT || x[j]))
//!           pos[k] = Trunc_G(SHA256(<k>_4 || <j>_4 || SALT || pos[k-1]))
//!           y[j]   = pos[L-1]
//! HPK     = Trunc_ADDR(SHA256(y[0] || ... || y[N-1]))
//! digest  = Trunc_{wN}(SHA256(SALT || Msg || HPK || <nonce>_3)), parsed as N w-bit digits
//! sign:     grind nonce until the digits sum to the target T, reveal s[j] = pos[c[j]]
//! wire:     SALT || <nonce>_3 || s[0] || ... || s[N-1]
//! ```
//!
//! T is a parameter: at the mean, ceil(N(L-1)/2), signing is fastest; a larger T
//! cuts the verifier's N(L-1) - T chain steps at the cost of more nonce tries.
//!
//! Unlike the Python demo, which stores every chain value (180 KiB for set A),
//! the signer here recomputes the revealed chain values from the secret, so
//! it needs only a few hundred bytes of RAM.
#![no_std]
#![forbid(unsafe_code)]

pub mod regsha;

/// Largest supported number of chains.
pub const MAX_N: usize = 16;
/// Largest supported girth / secret / address, in bytes.
pub const MAX_BYTES: usize = 32;
/// Largest signature for the supported limits.
pub const MAX_SIG_BYTES: usize = MAX_BYTES + NONCE_BYTES + MAX_N * MAX_BYTES;
/// Largest message the signer and verifier accept (the hash input is built in one stack buffer).
pub const MAX_MSG: usize = 512;

const INDEX_BYTES: usize = 4;
/// Nonce width on the wire and in the digest input (nu = 3 bytes).
pub const NONCE_BYTES: usize = 3;
/// Largest nonce that fits in NONCE_BYTES.
pub const MAX_NONCE: u32 = (1u32 << (8 * NONCE_BYTES)) - 1;

/// A parameter set. All sizes in bytes except `log2_l` (bits per digit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Short name used in reports.
    pub name: &'static str,
    /// w: bits per digest digit; chain length L = 2^w.
    pub log2_l: u32,
    /// N: number of chains.
    pub n: usize,
    /// G/8: girth, the truncated size of every chain value and of the salt.
    pub g_bytes: usize,
    /// ADDR/8: size of HPK, the address.
    pub addr_bytes: usize,
    /// SKL/8: size of each secret chain start x[j].
    pub skl_bytes: usize,
    /// T: required digit sum, with ceil(N(L-1)/2) <= T <= N(L-1).
    pub target: u32,
}

/// The mean digit sum, rounded up: ceil(N(L-1)/2). This target needs the fewest nonce tries.
pub const fn mean_target(log2_l: u32, n: usize) -> u32 {
    ((n as u32) * ((1u32 << log2_l) - 1)).div_ceil(2)
}

/// Set A, 198-byte signatures: w = 10, N = 12, G = 120, target at the mean (T = 6138).
pub const SET_A: Params = Params {
    name: "A",
    log2_l: 10,
    n: 12,
    g_bytes: 15,
    addr_bytes: 20,
    skl_bytes: 16,
    target: mean_target(10, 12),
};
/// Set A with T = 8952: 3329 compressions per verification, the Raspberry Pi 4 bound.
pub const SET_A_FAST: Params = Params {
    name: "A+",
    target: 8952,
    ..SET_A
};
/// Set B, 227-byte signatures: w = 10, N = 13, G = 128, target at the mean (T = 6650).
pub const SET_B: Params = Params {
    name: "B",
    log2_l: 10,
    n: 13,
    g_bytes: 16,
    addr_bytes: 20,
    skl_bytes: 16,
    target: mean_target(10, 13),
};
/// Set B with T = 9711: 3594 compressions per verification, the Raspberry Pi 4 bound.
pub const SET_B_FAST: Params = Params {
    name: "B+",
    target: 9711,
    ..SET_B
};

/// Every built-in parameter set.
pub const ALL_SETS: [Params; 4] = [SET_A, SET_A_FAST, SET_B, SET_B_FAST];

/// Looks up a built-in parameter set by name (case-insensitive).
pub fn set_by_name(name: &str) -> Option<Params> {
    ALL_SETS.iter().copied().find(|p| p.name.eq_ignore_ascii_case(name))
}

impl Params {
    /// Chain length L.
    pub const fn l(&self) -> u32 {
        1 << self.log2_l
    }
    /// Required digit sum T.
    pub const fn target(&self) -> u32 {
        self.target
    }
    /// Largest digit sum N(L-1).
    pub const fn max_sum(&self) -> u32 {
        (self.n as u32) * (self.l() - 1)
    }
    /// Chain steps in every verification, N(L-1) - T.
    pub const fn verify_steps(&self) -> u32 {
        self.max_sum() - self.target
    }
    /// Serialized signature length.
    pub const fn sig_bytes(&self) -> usize {
        self.g_bytes + NONCE_BYTES + self.n * self.g_bytes
    }
    /// Digest bits w·N.
    pub const fn c_bits(&self) -> u32 {
        self.log2_l * self.n as u32
    }
    /// Digest bytes, rounded up.
    pub const fn c_bytes(&self) -> usize {
        ((self.c_bits() + 7) / 8) as usize
    }

    /// Checks the limits this implementation supports.
    pub fn check(&self) -> bool {
        self.n >= 1
            && self.n <= MAX_N
            && self.g_bytes >= 1
            && self.g_bytes <= MAX_BYTES
            && self.addr_bytes >= 1
            && self.addr_bytes <= MAX_BYTES
            && self.skl_bytes >= 1
            && self.skl_bytes <= MAX_BYTES
            && self.log2_l >= 1
            && self.log2_l <= 20
            && self.c_bits() <= 256
            && self.target >= self.max_sum().div_ceil(2)
            && self.target <= self.max_sum()
    }
}

/// A SHA-256 implementation. `hash` must return SHA-256 of `data`.
pub trait Sha256 {
    fn hash(&mut self, data: &[u8]) -> [u8; 32];

    /// Writes the first `out.len()` bytes (at most 32) of SHA-256 of `data`.
    /// Hardware back ends override this to read back only the words they need.
    #[inline]
    fn hash_trunc(&mut self, data: &[u8], out: &mut [u8]) {
        let d = self.hash(data);
        out.copy_from_slice(&d[..out.len()]);
    }
}

/// Software SHA-256 from the `sha2` crate.
#[cfg(feature = "soft")]
#[derive(Default, Clone, Copy)]
pub struct SoftSha256;

#[cfg(feature = "soft")]
impl Sha256 for SoftSha256 {
    #[inline]
    fn hash(&mut self, data: &[u8]) -> [u8; 32] {
        use sha2::Digest;
        sha2::Sha256::digest(data).into()
    }
}

/// Wraps a hasher and counts the calls, for benchmarks.
pub struct Counting<H> {
    pub inner: H,
    pub count: u64,
}

impl<H> Counting<H> {
    pub fn new(inner: H) -> Self {
        Self { inner, count: 0 }
    }
}

impl<H: Sha256> Sha256 for Counting<H> {
    #[inline]
    fn hash(&mut self, data: &[u8]) -> [u8; 32] {
        self.count += 1;
        self.inner.hash(data)
    }
    #[inline]
    fn hash_trunc(&mut self, data: &[u8], out: &mut [u8]) {
        self.count += 1;
        self.inner.hash_trunc(data, out)
    }
}

/// A chain value or salt: up to 32 bytes, of which `Params::g_bytes` are used.
pub type Block = [u8; MAX_BYTES];

/// The signer's one-time secret.
#[derive(Clone)]
pub struct Secret {
    pub x: [Block; MAX_N],
    pub salt: Block,
}

/// The public key: the chain ends and the address they hash to.
#[derive(Clone)]
pub struct PublicKey {
    pub y: [Block; MAX_N],
    pub hpk: Block,
}

/// A parsed signature.
#[derive(Clone)]
pub struct Signature {
    pub salt: Block,
    pub nonce: u32,
    pub s: [Block; MAX_N],
}

/// Result of signing.
pub struct Signed {
    pub sig: Signature,
    /// Number of digests tried, `nonce + 1`.
    pub tries: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The parameters are outside the supported limits.
    BadParams,
    /// No nonce up to MAX_NONCE (2^24 - 1) gives the target digit sum (probability negligible).
    NonceExhausted,
}

/// Deterministic secret for test vectors and reproducible benchmarks:
/// `x[j] = Trunc_SKL(SHA256("WS-x" || seed || <j>_4))`,
/// `SALT = Trunc_G(SHA256("WS-salt" || seed))`.
/// `seed` may be at most 64 bytes. A real wallet would use a proper KDF.
pub fn derive_secret<H: Sha256>(p: &Params, h: &mut H, seed: &[u8]) -> Secret {
    assert!(seed.len() <= 64);
    let mut buf = [0u8; 7 + 64 + 4];
    let mut sec = Secret {
        x: [[0; MAX_BYTES]; MAX_N],
        salt: [0; MAX_BYTES],
    };
    for j in 0..p.n {
        buf[..4].copy_from_slice(b"WS-x");
        buf[4..4 + seed.len()].copy_from_slice(seed);
        buf[4 + seed.len()..8 + seed.len()].copy_from_slice(&(j as u32).to_be_bytes());
        let d = h.hash(&buf[..8 + seed.len()]);
        sec.x[j][..p.skl_bytes].copy_from_slice(&d[..p.skl_bytes]);
    }
    buf[..7].copy_from_slice(b"WS-salt");
    buf[7..7 + seed.len()].copy_from_slice(seed);
    let d = h.hash(&buf[..7 + seed.len()]);
    sec.salt[..p.g_bytes].copy_from_slice(&d[..p.g_bytes]);
    sec
}

/// Fills a secret from a random source (e.g. a hardware RNG).
pub fn random_secret(p: &Params, fill: &mut impl FnMut(&mut [u8])) -> Secret {
    let mut sec = Secret {
        x: [[0; MAX_BYTES]; MAX_N],
        salt: [0; MAX_BYTES],
    };
    for j in 0..p.n {
        fill(&mut sec.x[j][..p.skl_bytes]);
    }
    fill(&mut sec.salt[..p.g_bytes]);
    sec
}

/// One chain step: `Trunc_G(SHA256(<k>_4 || <j>_4 || SALT || prev))`.
#[inline]
fn step<H: Sha256>(p: &Params, h: &mut H, k: u32, j: u32, salt: &[u8], prev: &[u8], out: &mut Block) {
    let mut buf = [0u8; 2 * INDEX_BYTES + 2 * MAX_BYTES];
    buf[0..4].copy_from_slice(&k.to_be_bytes());
    buf[4..8].copy_from_slice(&j.to_be_bytes());
    let mut o = 8;
    buf[o..o + salt.len()].copy_from_slice(salt);
    o += salt.len();
    buf[o..o + prev.len()].copy_from_slice(prev);
    o += prev.len();
    h.hash_trunc(&buf[..o], &mut out[..p.g_bytes]);
}

/// Chain value at position `k` on chain `j`, computed from the secret (k + 1 hashes).
pub fn chain_value<H: Sha256>(p: &Params, h: &mut H, sec: &Secret, j: usize, k: u32) -> Block {
    let g = p.g_bytes;
    let salt = &sec.salt[..g];
    let mut v = [0u8; MAX_BYTES];
    step(p, h, 0, j as u32, salt, &sec.x[j][..p.skl_bytes], &mut v);
    for i in 1..=k {
        let prev = v;
        step(p, h, i, j as u32, salt, &prev[..g], &mut v);
    }
    v
}

/// Continues chain `j` from value `v` at position `from` to position L-1.
fn finish_chain<H: Sha256>(p: &Params, h: &mut H, salt: &[u8], j: usize, from: u32, v: &Block) -> Block {
    let g = p.g_bytes;
    let mut cur = *v;
    for k in from + 1..p.l() {
        let prev = cur;
        step(p, h, k, j as u32, salt, &prev[..g], &mut cur);
    }
    cur
}

fn compute_hpk<H: Sha256>(p: &Params, h: &mut H, y: &[Block; MAX_N]) -> Block {
    let g = p.g_bytes;
    let mut buf = [0u8; MAX_N * MAX_BYTES];
    for j in 0..p.n {
        buf[j * g..(j + 1) * g].copy_from_slice(&y[j][..g]);
    }
    let mut hpk = [0u8; MAX_BYTES];
    h.hash_trunc(&buf[..p.n * g], &mut hpk[..p.addr_bytes]);
    hpk
}

/// Key generation: walks every chain to its end (N·L hashes) and hashes the ends.
pub fn keygen<H: Sha256>(p: &Params, h: &mut H, sec: &Secret) -> Result<PublicKey, Error> {
    if !p.check() {
        return Err(Error::BadParams);
    }
    let mut y = [[0u8; MAX_BYTES]; MAX_N];
    for j in 0..p.n {
        y[j] = chain_value(p, h, sec, j, p.l() - 1);
    }
    let hpk = compute_hpk(p, h, &y);
    Ok(PublicKey { y, hpk })
}

/// The digest digits for a nonce. Returns the digits and their sum.
pub fn digest<H: Sha256>(
    p: &Params,
    h: &mut H,
    salt: &[u8],
    msg: &[u8],
    hpk: &[u8],
    nonce: u32,
    c: &mut [u32; MAX_N],
) -> u32 {
    // SALT || Msg || HPK || nonce, hashed in one call as the reference does.
    let mut buf = [0u8; DIGEST_BUF];
    let len = digest_input(&mut buf, salt, msg, hpk);
    put_nonce(&mut buf[..len], nonce);
    digest_of_input(p, h, &buf[..len], c)
}

/// Size of the digest-input buffer, rounded up to whole 32-bit words.
const DIGEST_BUF: usize = (MAX_BYTES + MAX_MSG + MAX_BYTES + NONCE_BYTES).next_multiple_of(4);

/// Writes `SALT || Msg || HPK` into `buf` and returns the full input length, nonce included.
fn digest_input(buf: &mut [u8; DIGEST_BUF], salt: &[u8], msg: &[u8], hpk: &[u8]) -> usize {
    let mut o = 0;
    for part in [salt, msg, hpk] {
        buf[o..o + part.len()].copy_from_slice(part);
        o += part.len();
    }
    o + NONCE_BYTES
}

/// Writes the nonce, big-endian, into the last NONCE_BYTES bytes of the input.
#[inline(always)]
fn put_nonce(input: &mut [u8], nonce: u32) {
    let n = input.len();
    input[n - NONCE_BYTES..].copy_from_slice(&nonce.to_be_bytes()[4 - NONCE_BYTES..]);
}

/// Hashes a complete digest input. The first wN bits of the digest, read as N big-endian
/// w-bit digits, go into `c`; returns their sum.
fn digest_of_input<H: Sha256>(p: &Params, h: &mut H, input: &[u8], c: &mut [u32; MAX_N]) -> u32 {
    let cb = p.c_bytes();
    let mut d = [0u8; 32];
    h.hash_trunc(input, &mut d[..cb]);
    // Bytes go into a bit buffer a byte at a time; each digit is taken from its top (w <= 20 bits).
    let w = p.log2_l;
    let mask = (1u64 << w) - 1;
    let (mut acc, mut have, mut next) = (0u64, 0u32, 0usize);
    let mut sum = 0;
    for j in 0..p.n {
        while have < w {
            acc = (acc << 8) | d[next] as u64;
            next += 1;
            have += 8;
        }
        have -= w;
        c[j] = ((acc >> have) & mask) as u32;
        sum += c[j];
    }
    sum
}

/// Signs `msg` (at most [`MAX_MSG`] bytes). Grinds the nonce, then recomputes
/// the revealed chain values from the secret (sum of digits + N hashes).
pub fn sign<H: Sha256>(p: &Params, h: &mut H, sec: &Secret, hpk: &[u8], msg: &[u8]) -> Result<Signed, Error> {
    if !p.check() || msg.len() > MAX_MSG {
        return Err(Error::BadParams);
    }
    let (nonce, c) = grind(p, h, &sec.salt[..p.g_bytes], hpk, msg)?;
    let mut s = [[0u8; MAX_BYTES]; MAX_N];
    for j in 0..p.n {
        s[j] = chain_value(p, h, sec, j, c[j]);
    }
    Ok(Signed {
        sig: Signature {
            salt: sec.salt,
            nonce,
            s,
        },
        tries: nonce as u64 + 1,
    })
}

/// Finds the smallest nonce whose digest digits sum to the target. The digest input is built
/// once; each try rewrites only the nonce bytes at its end.
pub fn grind<H: Sha256>(
    p: &Params,
    h: &mut H,
    salt: &[u8],
    hpk: &[u8],
    msg: &[u8],
) -> Result<(u32, [u32; MAX_N]), Error> {
    let target = p.target();
    let mut c = [0u32; MAX_N];
    let mut buf = [0u8; DIGEST_BUF];
    let len = digest_input(&mut buf, salt, msg, &hpk[..p.addr_bytes]);
    let input = &mut buf[..len];
    let mut nonce: u32 = 0;
    loop {
        put_nonce(input, nonce);
        if digest_of_input(p, h, input, &mut c) == target {
            return Ok((nonce, c));
        }
        if nonce == MAX_NONCE {
            return Err(Error::NonceExhausted);
        }
        nonce += 1;
    }
}

/// Serializes to `SALT || <nonce>_3 || s[0] || ... || s[N-1]`. Returns the length.
pub fn serialize(p: &Params, sig: &Signature, out: &mut [u8]) -> usize {
    let g = p.g_bytes;
    out[..g].copy_from_slice(&sig.salt[..g]);
    out[g..g + NONCE_BYTES].copy_from_slice(&sig.nonce.to_be_bytes()[4 - NONCE_BYTES..]);
    let mut o = g + NONCE_BYTES;
    for j in 0..p.n {
        out[o..o + g].copy_from_slice(&sig.s[j][..g]);
        o += g;
    }
    o
}

/// Parses a serialized signature. Returns `None` if the length is wrong.
pub fn deserialize(p: &Params, b: &[u8]) -> Option<Signature> {
    if b.len() != p.sig_bytes() {
        return None;
    }
    let g = p.g_bytes;
    let mut sig = Signature {
        salt: [0; MAX_BYTES],
        nonce: 0,
        s: [[0; MAX_BYTES]; MAX_N],
    };
    sig.salt[..g].copy_from_slice(&b[..g]);
    let mut nb = [0u8; 4];
    nb[4 - NONCE_BYTES..].copy_from_slice(&b[g..g + NONCE_BYTES]);
    sig.nonce = u32::from_be_bytes(nb);
    let mut o = g + NONCE_BYTES;
    for j in 0..p.n {
        sig.s[j][..g].copy_from_slice(&b[o..o + g]);
        o += g;
    }
    Some(sig)
}

/// Verifies a serialized signature against an address.
pub fn verify<H: Sha256>(p: &Params, h: &mut H, hpk: &[u8], msg: &[u8], sig_bytes: &[u8]) -> bool {
    if !p.check() || msg.len() > MAX_MSG || hpk.len() != p.addr_bytes {
        return false;
    }
    let Some(sig) = deserialize(p, sig_bytes) else {
        return false;
    };
    let salt = &sig.salt[..p.g_bytes];
    let mut c = [0u32; MAX_N];
    if digest(p, h, salt, msg, hpk, sig.nonce, &mut c) != p.target() {
        return false;
    }
    let mut y = [[0u8; MAX_BYTES]; MAX_N];
    for j in 0..p.n {
        y[j] = finish_chain(p, h, salt, j, c[j], &sig.s[j]);
    }
    let got = compute_hpk(p, h, &y);
    // Not constant time; verification handles public data only.
    got[..p.addr_bytes] == hpk[..]
}
