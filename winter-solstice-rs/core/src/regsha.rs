//! SHA-256 driven directly through an accelerator's registers.
//!
//! The ESP32-S2/S3/C-series SHA peripheral holds one 64-byte message block in
//! 16 word registers (`M_MEM`) and the hash state in 8 word registers
//! (`H_MEM`). A block is processed with START (fresh state) or CONTINUE
//! (state from `H_MEM`). Bytes map to words little-endian, as in esp-hal.
//!
//! This driver pads the message in RAM, writes whole blocks, reads back only
//! the words the caller needs, and remembers the state after the first block
//! of multi-block messages: if the next message starts with the same 64
//! bytes, it restores that state instead of hashing the block again. In
//! Winter Solstice that block is the fixed part of the nonce digest
//! (salt, message, address), so each nonce try costs one block, not two.

/// Register access for a SHA-256 accelerator, already set to SHA-256 mode.
pub trait ShaRegs {
    fn write_m(&mut self, i: usize, w: u32);
    fn write_h(&mut self, i: usize, w: u32);
    fn read_h(&mut self, i: usize) -> u32;
    /// Process `M_MEM` starting from the SHA-256 initial state.
    fn start(&mut self);
    /// Process `M_MEM` starting from the state in `H_MEM`.
    fn cont(&mut self);
    fn busy(&mut self) -> bool;
}

pub struct RegSha256<R: ShaRegs> {
    pub regs: R,
    /// Reuse the state after a repeated first block.
    pub midstate: bool,
    cached_block: [u8; 64],
    cached_state: [u32; 8],
    cache_valid: bool,
    /// Blocks skipped thanks to the cache (for reports).
    pub blocks_saved: u64,
    pub blocks_hashed: u64,
}

impl<R: ShaRegs> RegSha256<R> {
    pub fn new(regs: R) -> Self {
        Self {
            regs,
            midstate: true,
            cached_block: [0; 64],
            cached_state: [0; 8],
            cache_valid: false,
            blocks_saved: 0,
            blocks_hashed: 0,
        }
    }

    #[inline(always)]
    fn wait(&mut self) {
        while self.regs.busy() {}
    }

    #[inline(always)]
    fn write_block(&mut self, b: &[u8; 64]) {
        for i in 0..16 {
            self.regs.write_m(
                i,
                u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]),
            );
        }
    }

    /// Block `k` of the padded message.
    #[inline(always)]
    fn block(data: &[u8], k: usize, nblocks: usize, out: &mut [u8; 64]) {
        let start = 64 * k;
        let len = data.len();
        *out = [0; 64];
        if start < len {
            let n = (len - start).min(64);
            out[..n].copy_from_slice(&data[start..start + n]);
        }
        if (start..start + 64).contains(&len) {
            out[len - start] = 0x80;
        }
        if k == nblocks - 1 {
            out[56..].copy_from_slice(&((len as u64) * 8).to_be_bytes());
        }
    }

    pub fn digest_into(&mut self, data: &[u8], out: &mut [u8]) {
        let nblocks = (data.len() + 9).div_ceil(64);
        let mut blk = [0u8; 64];
        let mut first = 0;
        // Only a first block made entirely of message bytes can be reused.
        let reusable = self.midstate && data.len() >= 64;
        if reusable && self.cache_valid && data[..64] == self.cached_block {
            for i in 0..8 {
                self.regs.write_h(i, self.cached_state[i]);
            }
            first = 1;
            self.blocks_saved += 1;
        }
        for k in first..nblocks {
            Self::block(data, k, nblocks, &mut blk);
            self.write_block(&blk);
            if k == 0 {
                self.regs.start()
            } else {
                self.regs.cont()
            }
            self.wait();
            self.blocks_hashed += 1;
            if k == 0 && reusable {
                for i in 0..8 {
                    self.cached_state[i] = self.regs.read_h(i);
                }
                self.cached_block = blk;
                self.cache_valid = true;
            }
        }
        let words = out.len().div_ceil(4);
        for i in 0..words {
            let w = self.regs.read_h(i).to_le_bytes();
            let n = (out.len() - 4 * i).min(4);
            out[4 * i..4 * i + n].copy_from_slice(&w[..n]);
        }
    }
}

impl<R: ShaRegs> crate::Sha256 for RegSha256<R> {
    #[inline]
    fn hash(&mut self, data: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.digest_into(data, &mut out);
        out
    }
    #[inline]
    fn hash_trunc(&mut self, data: &[u8], out: &mut [u8]) {
        self.digest_into(data, out)
    }
}
