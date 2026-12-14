//! Winter Solstice benchmark firmware for ESP32-S3 boards.
//!
//! Board, chosen by Cargo feature:
//! - `t-display-s3` (default): LilyGO T-Display-S3, status shown on its screen.
//! - `supermini`: ESP32-S3 SuperMini, no screen (`--no-default-features --features supermini`).
//!
//! All hashing runs on the ESP32-S3 SHA-256 accelerator, driven directly
//! through its registers (`winter_solstice::regsha`). Talks over the board's
//! USB-C port (the ESP32-S3's built-in USB Serial/JTAG), one text command per
//! line in, one JSON object per line out:
//!
//! ```text
//! info
//! hashbench <count>                      ns per SHA-256: register driver vs esp-hal driver
//! midstate <on|off>                      reuse the nonce digest's fixed first block (default on)
//! bench  <set> <runs> [seedhex]          keygen + sign + verify, random or seeded keys
//! sign   <set> <seedhex> <msghex|->      deterministic key and signature (test vectors)
//! verify <set> <hpkhex> <msghex|-> <sighex>
//! ```
//!
//! `-` is an empty message. Sets: A (198-byte signatures) and B (227-byte signatures)
//! with the target T at the mean, and A+ and B+ with T raised to the Raspberry Pi 4 bound.
#![no_std]
#![no_main]

use core::fmt::Write as _;

#[cfg(feature = "t-display-s3")]
use embedded_graphics::{
    mono_font::{ascii::FONT_10X20, MonoTextStyle},
    pixelcolor::Rgb565,
    prelude::*,
    text::Text,
};
use esp_backtrace as _;
use esp_hal::{
    clock::CpuClock,
    main,
    peripherals::SHA,
    rng::Rng,
    sha::{Sha, Sha256 as HalSha256},
    time::Instant,
    usb::usb_serial_jtag::UsbSerialJtag,
    Blocking,
};
#[cfg(feature = "t-display-s3")]
use esp_hal::{
    delay::Delay,
    gpio::{Level, Output, OutputConfig, OutputPin},
};
#[cfg(feature = "t-display-s3")]
use mipidsi::{
    interface::{Generic8BitBus, ParallelInterface},
    models::ST7789,
    options::{ColorInversion, Orientation, Rotation},
    Builder,
};

#[cfg(all(feature = "t-display-s3", feature = "supermini"))]
compile_error!("choose one board: build the SuperMini with --no-default-features --features supermini");
#[cfg(not(any(feature = "t-display-s3", feature = "supermini")))]
compile_error!("choose a board feature: t-display-s3 (default) or supermini");

#[cfg(feature = "t-display-s3")]
const BOARD: &str = "LilyGO T-Display-S3";
#[cfg(feature = "supermini")]
const BOARD: &str = "ESP32-S3 SuperMini";

/// Shows status lines on the screen, if the board has one.
#[cfg(feature = "t-display-s3")]
macro_rules! screen {
    ($lcd:expr, $lines:expr) => {
        if let Some(d) = $lcd.as_mut() {
            show(d, $lines);
        }
    };
}
#[cfg(not(feature = "t-display-s3"))]
macro_rules! screen {
    ($lcd:expr, $lines:expr) => {{
        let _ = &$lcd;
        let _ = $lines;
    }};
}
use winter_solstice as ws;
use ws::regsha::{RegSha256, ShaRegs};
use ws::{Counting, Params, Sha256, ALL_SETS, MAX_N, MAX_SIG_BYTES};

esp_bootloader_esp_idf::esp_app_desc!();

// ------------------------------------------------------------------ hashing

/// Direct access to the SHA accelerator's registers.
///
/// Owns the esp-hal `Sha` driver only to keep the peripheral's clock on (and to
/// run the esp-hal driver for comparison in `hashbench`).
struct EspShaRegs<'d> {
    hal: Sha<'d>,
}

const SHA256_MODE: u8 = 2; // SHA_MODE_REG value for SHA-256 (TRM; esp-metadata)

impl EspShaRegs<'_> {
    fn set_mode(&self) {
        SHA::regs().mode().write(|w| unsafe { w.mode().bits(SHA256_MODE) });
    }
}

impl ShaRegs for EspShaRegs<'_> {
    #[inline(always)]
    fn write_m(&mut self, i: usize, w: u32) {
        SHA::regs().m_mem(i).write(|r| unsafe { r.bits(w) });
    }
    #[inline(always)]
    fn write_h(&mut self, i: usize, w: u32) {
        SHA::regs().h_mem(i).write(|r| unsafe { r.bits(w) });
    }
    #[inline(always)]
    fn read_h(&mut self, i: usize) -> u32 {
        SHA::regs().h_mem(i).read().bits()
    }
    #[inline(always)]
    fn start(&mut self) {
        SHA::regs().start().write(|w| w.start().set_bit());
    }
    #[inline(always)]
    fn cont(&mut self) {
        SHA::regs().continue_().write(|w| w.continue_().set_bit());
    }
    #[inline(always)]
    fn busy(&mut self) -> bool {
        SHA::regs().busy().read().state().bit_is_set()
    }
}

type Hasher<'d> = Counting<RegSha256<EspShaRegs<'d>>>;

/// SHA-256 through the general esp-hal driver, for the `hashbench` comparison.
fn hal_hash(sha: &mut Sha<'_>, data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut d = sha.start::<HalSha256>();
    let mut rest = data;
    while !rest.is_empty() {
        rest = nb::block!(d.update(rest)).unwrap();
    }
    nb::block!(d.finish(&mut out)).unwrap();
    out
}

// ------------------------------------------------------------------ output

/// Fixed-size text buffer for formatting without an allocator.
struct Buf<const N: usize> {
    b: [u8; N],
    len: usize,
}

impl<const N: usize> Buf<N> {
    fn new() -> Self {
        Self { b: [0; N], len: 0 }
    }
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.b[..self.len]).unwrap_or("")
    }
    fn hex(&mut self, bytes: &[u8]) {
        for x in bytes {
            let _ = write!(self, "{:02x}", x);
        }
    }
}

impl<const N: usize> core::fmt::Write for Buf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(N - self.len);
        self.b[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        if n < s.len() {
            Err(core::fmt::Error)
        } else {
            Ok(())
        }
    }
}

type Line = Buf<1536>;

fn send(usb: &mut UsbSerialJtag<'_, Blocking>, line: &Line) {
    // `write` sends in 64-byte packets and waits for the host to take each one.
    let _ = usb.write(&line.b[..line.len]);
    let _ = usb.write(b"\n");
}

fn error(usb: &mut UsbSerialJtag<'_, Blocking>, msg: &str) {
    let mut l = Line::new();
    let _ = write!(l, "{{\"type\":\"error\",\"msg\":\"{}\"}}", msg);
    send(usb, &l);
}

// ------------------------------------------------------------------ parsing

fn parse_hex<'a>(s: &str, out: &'a mut [u8]) -> Option<&'a [u8]> {
    let s = s.as_bytes();
    if !s.len().is_multiple_of(2) || s.len() / 2 > out.len() {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    for i in 0..s.len() / 2 {
        out[i] = nib(s[2 * i])? << 4 | nib(s[2 * i + 1])?;
    }
    Some(&out[..s.len() / 2])
}

/// `-` stands for an empty message.
fn parse_msg<'a>(s: Option<&str>, buf: &'a mut [u8]) -> Option<&'a [u8]> {
    match s {
        Some("-") | None => Some(&buf[..0]),
        Some(h) => parse_hex(h, buf),
    }
}

fn parse_set(s: Option<&str>) -> Option<Params> {
    s.and_then(ws::set_by_name)
}

// ------------------------------------------------------------------ benchmark

struct RunResult {
    keygen_us: u64,
    grind_us: u64,
    chains_us: u64,
    verify_us: u64,
    keygen_hashes: u64,
    sign_hashes: u64,
    verify_hashes: u64,
    blocks_saved: u64,
    tries: u64,
    valid: bool,
    hpk: [u8; 32],
    sig: [u8; MAX_SIG_BYTES],
}

/// One full key generation, signature and verification, timed in phases.
fn run_once(p: &Params, h: &mut Hasher<'_>, sec: &ws::Secret, msg: &[u8]) -> RunResult {
    h.count = 0;
    let t = Instant::now();
    let pk = ws::keygen(p, h, sec).unwrap();
    let keygen_us = t.elapsed().as_micros();
    let keygen_hashes = h.count;
    let hpk = &pk.hpk[..p.addr_bytes];

    // sign = grind the nonce, then recompute the revealed chain values
    h.count = 0;
    let saved0 = h.inner.blocks_saved;
    let t = Instant::now();
    let (nonce, c) = ws::grind(p, h, &sec.salt[..p.g_bytes], hpk, msg).unwrap();
    let grind_us = t.elapsed().as_micros();
    let blocks_saved = h.inner.blocks_saved - saved0;
    let t = Instant::now();
    let mut s = [[0u8; ws::MAX_BYTES]; MAX_N];
    for j in 0..p.n {
        s[j] = ws::chain_value(p, h, sec, j, c[j]);
    }
    let chains_us = t.elapsed().as_micros();
    let sign_hashes = h.count;

    let sig = ws::Signature {
        salt: sec.salt,
        nonce,
        s,
    };
    let mut bytes = [0u8; MAX_SIG_BYTES];
    let len = ws::serialize(p, &sig, &mut bytes);

    h.count = 0;
    let t = Instant::now();
    let valid = ws::verify(p, h, hpk, msg, &bytes[..len]);
    let verify_us = t.elapsed().as_micros();

    RunResult {
        keygen_us,
        grind_us,
        chains_us,
        verify_us,
        keygen_hashes,
        sign_hashes,
        verify_hashes: h.count,
        blocks_saved,
        tries: nonce as u64 + 1,
        valid,
        hpk: pk.hpk,
        sig: bytes,
    }
}

fn report(usb: &mut UsbSerialJtag<'_, Blocking>, p: &Params, midstate: bool, run: u32, msg: &[u8], r: &RunResult) {
    let mut l = Line::new();
    let _ = write!(
        l,
        "{{\"type\":\"run\",\"set\":\"{}\",\"sig_bytes\":{},\"target\":{},\"hash\":\"{}\",\"run\":{},\
         \"keygen_us\":{},\"sign_us\":{},\"grind_us\":{},\"chains_us\":{},\"verify_us\":{},\
         \"keygen_hashes\":{},\"sign_hashes\":{},\"verify_hashes\":{},\"blocks_saved\":{},\"tries\":{},\"valid\":{},\"hpk\":\"",
        p.name, p.sig_bytes(), p.target(), if midstate { "reg+mid" } else { "reg" }, run,
        r.keygen_us, r.grind_us + r.chains_us, r.grind_us, r.chains_us, r.verify_us,
        r.keygen_hashes, r.sign_hashes, r.verify_hashes, r.blocks_saved, r.tries, r.valid
    );
    l.hex(&r.hpk[..p.addr_bytes]);
    let _ = write!(l, "\",\"msg\":\"");
    l.hex(msg);
    let _ = write!(l, "\",\"sig\":\"");
    l.hex(&r.sig[..p.sig_bytes()]);
    let _ = write!(l, "\"}}");
    send(usb, &l);
}

/// ns per call of `f` for a given input length.
fn time_hashes(mut f: impl FnMut(&[u8]) -> [u8; 32], len: usize, count: u32) -> u64 {
    let mut buf = [0u8; 128];
    let t = Instant::now();
    for i in 0..count {
        buf[0..4].copy_from_slice(&i.to_be_bytes());
        let d = f(&buf[..len]);
        buf[8] ^= d[0]; // keep the work observable
    }
    t.elapsed().as_micros() * 1000 / count.max(1) as u64
}

// ------------------------------------------------------------------ display

#[cfg(feature = "t-display-s3")]
fn show<D: DrawTarget<Color = Rgb565>>(d: &mut D, lines: &[&str]) {
    let _ = d.clear(Rgb565::new(1, 2, 6)); // midnight
    let title = MonoTextStyle::new(&FONT_10X20, Rgb565::new(31, 35, 13)); // low-sun coral
    let body = MonoTextStyle::new(&FONT_10X20, Rgb565::new(28, 58, 31)); // snow
    let _ = Text::new("Winter Solstice", Point::new(10, 24), title).draw(d);
    for (i, s) in lines.iter().enumerate() {
        let _ = Text::new(s, Point::new(10, 56 + 26 * i as i32), body).draw(d);
    }
}

// ------------------------------------------------------------------ main

#[cfg(feature = "t-display-s3")]
fn out<'d>(pin: impl OutputPin + 'd, level: Level) -> Output<'d> {
    Output::new(pin, level, OutputConfig::default())
}

#[main]
fn main() -> ! {
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));

    #[cfg(feature = "t-display-s3")]
    let mut delay = Delay::new();

    #[cfg(feature = "t-display-s3")]
    let (_lcd_power, _backlight, _cs, _rd, mut lcd) = {
        // T-Display-S3: GPIO15 powers the LCD (and lets it run from battery), GPIO38 is the backlight.
        let _lcd_power = out(peripherals.GPIO15, Level::High);
        let _backlight = out(peripherals.GPIO38, Level::High);
        let _cs = out(peripherals.GPIO6, Level::Low);
        let _rd = out(peripherals.GPIO9, Level::High);
        let dc = out(peripherals.GPIO7, Level::Low);
        let wr = out(peripherals.GPIO8, Level::High);
        let rst = out(peripherals.GPIO5, Level::High);
        let bus = Generic8BitBus::new((
            out(peripherals.GPIO39, Level::Low),
            out(peripherals.GPIO40, Level::Low),
            out(peripherals.GPIO41, Level::Low),
            out(peripherals.GPIO42, Level::Low),
            out(peripherals.GPIO45, Level::Low),
            out(peripherals.GPIO46, Level::Low),
            out(peripherals.GPIO47, Level::Low),
            out(peripherals.GPIO48, Level::Low),
        ));
        let di = ParallelInterface::new(bus, dc, wr);
        let lcd = Builder::new(ST7789, di)
            .display_size(170, 320)
            .display_offset(35, 0)
            .invert_colors(ColorInversion::Inverted)
            .orientation(Orientation::new().rotate(Rotation::Deg90))
            .reset_pin(rst)
            .init(&mut delay)
            .ok();
        (_lcd_power, _backlight, _cs, _rd, lcd)
    };
    // The SuperMini has no screen; its GPIO48 RGB LED is left alone.
    #[cfg(not(feature = "t-display-s3"))]
    let lcd = ();
    screen!(
        lcd,
        &[
            "Benchmark firmware",
            "SHA-256 accelerator",
            "Waiting for USB...",
            "198 B (A)  227 B (B)"
        ]
    );

    let mut usb = UsbSerialJtag::new(peripherals.USB_DEVICE);
    let regs = EspShaRegs {
        hal: Sha::new(peripherals.SHA),
    };
    regs.set_mode();
    let mut h: Hasher<'_> = Counting::new(RegSha256::new(regs));
    let rng = Rng::new();

    let mut line = [0u8; 2048];
    let mut len = 0usize;
    let mut overflow = false;
    loop {
        let Ok(c) = usb.read_byte() else { continue };
        if c == b'\r' {
            continue;
        }
        if c != b'\n' {
            if len < line.len() {
                line[len] = c;
                len += 1;
            } else {
                overflow = true;
            }
            continue;
        }
        let cmd_len = core::mem::replace(&mut len, 0);
        if core::mem::replace(&mut overflow, false) {
            error(&mut usb, "line too long");
            continue;
        }
        let Ok(cmd) = core::str::from_utf8(&line[..cmd_len]) else {
            error(&mut usb, "not utf-8");
            continue;
        };
        let mut a = cmd.split_ascii_whitespace();
        match a.next() {
            None => {}
            Some("info") => {
                let mut l = Line::new();
                let _ = write!(
                    l,
                    "{{\"type\":\"info\",\"board\":\"{}\",\"chip\":\"esp32s3\",\"cpu_mhz\":240,\
                     \"hash\":\"SHA-256 accelerator, direct register access\",\"midstate\":{},\
                     \"firmware\":\"{}\",\"sets\":[",
                    BOARD,
                    h.inner.midstate,
                    env!("CARGO_PKG_VERSION"),
                );
                for (i, p) in ALL_SETS.iter().enumerate() {
                    let _ = write!(
                        l,
                        "{}{{\"name\":\"{}\",\"sig_bytes\":{},\"target\":{},\"verify_steps\":{}}}",
                        if i > 0 { "," } else { "" },
                        p.name,
                        p.sig_bytes(),
                        p.target(),
                        p.verify_steps()
                    );
                }
                let _ = write!(l, "]}}");
                send(&mut usb, &l);
            }
            Some("midstate") => {
                match a.next() {
                    Some("on") => h.inner.midstate = true,
                    Some("off") => h.inner.midstate = false,
                    _ => {
                        error(&mut usb, "usage: midstate <on|off>");
                        continue;
                    }
                }
                let mut l = Line::new();
                let _ = write!(l, "{{\"type\":\"midstate\",\"midstate\":{}}}", h.inner.midstate);
                send(&mut usb, &l);
            }
            Some("hashbench") => {
                let count: u32 = a
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(10_000)
                    .clamp(1, 10_000_000);
                screen!(lcd, &["SHA-256 benchmark", "running..."]);
                // 38 B = set-A chain step, 40 B = set-B chain step, 55 B = largest one-block input,
                // 70/71 B = set-A/set-B nonce digest for a 32-byte message (two blocks)
                for len in [38usize, 40, 55, 70, 71] {
                    let reg_ns = time_hashes(|d| h.inner.hash(d), len, count);
                    let hal_ns = time_hashes(|d| hal_hash(&mut h.inner.regs.hal, d), len, count);
                    h.inner.regs.set_mode(); // the esp-hal driver also sets SHA-256, but be explicit
                    let mut l = Line::new();
                    let _ = write!(
                        l,
                        "{{\"type\":\"hashbench\",\"input_bytes\":{},\"count\":{},\"reg_ns\":{},\"hal_ns\":{}}}",
                        len, count, reg_ns, hal_ns
                    );
                    send(&mut usb, &l);
                }
                let mut l = Line::new();
                let _ = write!(l, "{{\"type\":\"done\"}}");
                send(&mut usb, &l);
                screen!(lcd, &["SHA-256 benchmark", "done"]);
            }
            Some("bench") => {
                let Some(p) = parse_set(a.next()) else {
                    error(&mut usb, "usage: bench <A|A+|B|B+> <runs> [seedhex]");
                    continue;
                };
                let runs: u32 = a.next().and_then(|s| s.parse().ok()).unwrap_or(1).clamp(1, 10_000);
                let mut seed_buf = [0u8; 60];
                let seed = match a.next() {
                    Some(s) => match parse_hex(s, &mut seed_buf) {
                        Some(sd) => Some(sd.len()),
                        None => {
                            error(&mut usb, "bad seed hex (max 60 bytes)");
                            continue;
                        }
                    },
                    None => None,
                };
                let mut status = Buf::<40>::new();
                for run in 0..runs {
                    status.len = 0;
                    let _ = write!(status, "{} B: run {}/{}", p.sig_bytes(), run + 1, runs);
                    screen!(lcd, &["Benchmarking", status.as_str()]);
                    // key: seeded (seed || run) for reproducible runs, otherwise from the RNG
                    let sec = match seed {
                        Some(n) => {
                            let mut s = [0u8; 64];
                            s[..n].copy_from_slice(&seed_buf[..n]);
                            s[n..n + 4].copy_from_slice(&run.to_be_bytes());
                            ws::derive_secret(&p, &mut h, &s[..n + 4])
                        }
                        None => ws::random_secret(&p, &mut |b| rng.read(b)),
                    };
                    let mut msg = [0u8; 32];
                    rng.read(&mut msg);
                    let r = run_once(&p, &mut h, &sec, &msg);
                    report(&mut usb, &p, h.inner.midstate, run, &msg, &r);
                }
                let mut l = Line::new();
                let _ = write!(l, "{{\"type\":\"done\",\"runs\":{}}}", runs);
                send(&mut usb, &l);
                screen!(lcd, &["Benchmark done", status.as_str()]);
            }
            Some("sign") => {
                let Some(p) = parse_set(a.next()) else {
                    error(&mut usb, "usage: sign <A|A+|B|B+> <seedhex> <msghex|->");
                    continue;
                };
                let (mut sb, mut mb) = ([0u8; 64], [0u8; ws::MAX_MSG]);
                let (Some(seed), Some(msg)) = (
                    a.next().and_then(|s| parse_hex(s, &mut sb)),
                    parse_msg(a.next(), &mut mb),
                ) else {
                    error(&mut usb, "bad hex (seed max 64 bytes, message max 512 bytes)");
                    continue;
                };
                let sec = ws::derive_secret(&p, &mut h, seed);
                let r = run_once(&p, &mut h, &sec, msg);
                let mut l = Line::new();
                let _ = write!(
                    l,
                    "{{\"type\":\"sign\",\"set\":\"{}\",\"nonce\":{},\"hpk\":\"",
                    p.name,
                    r.tries - 1
                );
                l.hex(&r.hpk[..p.addr_bytes]);
                let _ = write!(l, "\",\"sig\":\"");
                l.hex(&r.sig[..p.sig_bytes()]);
                let _ = write!(l, "\",\"valid\":{}}}", r.valid);
                send(&mut usb, &l);
            }
            Some("verify") => {
                let Some(p) = parse_set(a.next()) else {
                    error(&mut usb, "usage: verify <A|A+|B|B+> <hpkhex> <msghex|-> <sighex>");
                    continue;
                };
                let (mut hb, mut mb, mut sb) = ([0u8; 32], [0u8; ws::MAX_MSG], [0u8; MAX_SIG_BYTES]);
                let (Some(hpk), Some(msg), Some(sig)) = (
                    a.next().and_then(|s| parse_hex(s, &mut hb)),
                    parse_msg(a.next(), &mut mb),
                    a.next().and_then(|s| parse_hex(s, &mut sb)),
                ) else {
                    error(&mut usb, "bad hex (use - for an empty message)");
                    continue;
                };
                let t = Instant::now();
                let ok = ws::verify(&p, &mut h, hpk, msg, sig);
                let us = t.elapsed().as_micros();
                let mut l = Line::new();
                let _ = write!(
                    l,
                    "{{\"type\":\"verify\",\"set\":\"{}\",\"valid\":{},\"verify_us\":{}}}",
                    p.name, ok, us
                );
                send(&mut usb, &l);
            }
            Some(_) => error(
                &mut usb,
                "unknown command (info, hashbench, midstate, bench, sign, verify)",
            ),
        }
    }
}
