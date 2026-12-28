use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::patch::crc32_update;
use crate::{ByteSource, CoreError};

const STATS_CHUNK_BYTES: usize = 256 * 1024;

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA256_INIT: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Streaming pure-Rust FIPS 180-4 SHA-256 hasher (`#![forbid(unsafe_code)]`).
#[derive(Debug, Clone)]
pub struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Creates a new SHA-256 hasher state.
    pub fn new() -> Self {
        Self {
            state: SHA256_INIT,
            block: [0u8; 64],
            block_len: 0,
            total_len: 0,
        }
    }

    /// Feeds `data` into the SHA-256 digest.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_len = self.total_len.saturating_add(data.len() as u64);

        if self.block_len > 0 {
            let take = (64 - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 64 {
                let blk = self.block;
                compress_block(&mut self.state, &blk);
                self.block_len = 0;
            }
        }

        while data.len() >= 64 {
            let (chunk, rest) = data.split_at(64);
            let mut blk = [0u8; 64];
            blk.copy_from_slice(chunk);
            compress_block(&mut self.state, &blk);
            data = rest;
        }

        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    /// Finalizes padding and returns the 32-byte SHA-256 digest.
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = (self.total_len as u128).wrapping_mul(8) as u64;
        self.block[self.block_len] = 0x80;
        self.block_len += 1;

        if self.block_len > 56 {
            self.block[self.block_len..].fill(0);
            let blk = self.block;
            compress_block(&mut self.state, &blk);
            self.block_len = 0;
        }

        self.block[self.block_len..56].fill(0);
        self.block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.block;
        compress_block(&mut self.state, &blk);

        let mut out = [0u8; 32];
        for (i, &word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, slot) in w[..16].iter_mut().enumerate() {
        let off = i * 4;
        *slot = u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Computes SHA-256 over an in-memory byte slice.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Formats any byte slice as lowercase hexadecimal characters.
pub fn format_hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Formats a 32-byte SHA-256 digest as 64 lowercase hex characters.
pub fn format_sha256_hex(digest: &[u8; 32]) -> String {
    format_hex_lower(digest)
}

const MD5_INIT: [u32; 4] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476];

const MD5_SHIFT: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

/// Streaming pure-Rust RFC 1321 MD5 hasher (`#![forbid(unsafe_code)]`).
#[derive(Debug, Clone)]
pub struct Md5 {
    state: [u32; 4],
    block: [u8; 64],
    block_len: usize,
    total_len: u64,
}

impl Default for Md5 {
    fn default() -> Self {
        Self::new()
    }
}

impl Md5 {
    /// Creates a new MD5 hasher state.
    pub fn new() -> Self {
        Self {
            state: MD5_INIT,
            block: [0u8; 64],
            block_len: 0,
            total_len: 0,
        }
    }

    /// Feeds `data` into the MD5 digest.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_len = self.total_len.saturating_add(data.len() as u64);

        if self.block_len > 0 {
            let take = (64 - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 64 {
                let blk = self.block;
                md5_compress(&mut self.state, &blk);
                self.block_len = 0;
            }
        }

        while data.len() >= 64 {
            let (chunk, rest) = data.split_at(64);
            let mut blk = [0u8; 64];
            blk.copy_from_slice(chunk);
            md5_compress(&mut self.state, &blk);
            data = rest;
        }

        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    /// Finalizes padding and returns the 16-byte MD5 digest.
    pub fn finalize(mut self) -> [u8; 16] {
        let bit_len = (self.total_len as u128).wrapping_mul(8) as u64;
        self.block[self.block_len] = 0x80;
        self.block_len += 1;

        if self.block_len > 56 {
            self.block[self.block_len..].fill(0);
            let blk = self.block;
            md5_compress(&mut self.state, &blk);
            self.block_len = 0;
        }

        self.block[self.block_len..56].fill(0);
        self.block[56..64].copy_from_slice(&bit_len.to_le_bytes());
        let blk = self.block;
        md5_compress(&mut self.state, &blk);

        let mut out = [0u8; 16];
        for (i, &word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

fn md5_compress(state: &mut [u32; 4], block: &[u8; 64]) {
    let mut m = [0u32; 16];
    for (i, slot) in m.iter_mut().enumerate() {
        let off = i * 4;
        *slot = u32::from_le_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
    }

    let [mut a, mut b, mut c, mut d] = *state;
    for i in 0..64 {
        let (f, g) = match i {
            0..=15 => ((b & c) | ((!b) & d), i),
            16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
            32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
            _ => (c ^ (b | (!d)), (7 * i) % 16),
        };
        let sum = a.wrapping_add(f).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
        a = d;
        d = c;
        c = b;
        b = b.wrapping_add(sum.rotate_left(MD5_SHIFT[i]));
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
}

/// Computes MD5 over an in-memory byte slice.
pub fn md5_bytes(data: &[u8]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(data);
    h.finalize()
}

const SHA1_INIT: [u32; 5] = [
    0x6745_2301,
    0xEFCD_AB89,
    0x98BA_DCFE,
    0x1032_5476,
    0xC3D2_E1F0,
];

/// Streaming pure-Rust FIPS 180-4 SHA-1 hasher (`#![forbid(unsafe_code)]`).
#[derive(Debug, Clone)]
pub struct Sha1 {
    state: [u32; 5],
    block: [u8; 64],
    block_len: usize,
    total_len: u64,
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha1 {
    /// Creates a new SHA-1 hasher state.
    pub fn new() -> Self {
        Self {
            state: SHA1_INIT,
            block: [0u8; 64],
            block_len: 0,
            total_len: 0,
        }
    }

    /// Feeds `data` into the SHA-1 digest.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_len = self.total_len.saturating_add(data.len() as u64);

        if self.block_len > 0 {
            let take = (64 - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 64 {
                let blk = self.block;
                sha1_compress(&mut self.state, &blk);
                self.block_len = 0;
            }
        }

        while data.len() >= 64 {
            let (chunk, rest) = data.split_at(64);
            let mut blk = [0u8; 64];
            blk.copy_from_slice(chunk);
            sha1_compress(&mut self.state, &blk);
            data = rest;
        }

        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    /// Finalizes padding and returns the 20-byte SHA-1 digest.
    pub fn finalize(mut self) -> [u8; 20] {
        let bit_len = (self.total_len as u128).wrapping_mul(8) as u64;
        self.block[self.block_len] = 0x80;
        self.block_len += 1;

        if self.block_len > 56 {
            self.block[self.block_len..].fill(0);
            let blk = self.block;
            sha1_compress(&mut self.state, &blk);
            self.block_len = 0;
        }

        self.block[self.block_len..56].fill(0);
        self.block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.block;
        sha1_compress(&mut self.state, &blk);

        let mut out = [0u8; 20];
        for (i, &word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn sha1_compress(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    for (i, slot) in w[..16].iter_mut().enumerate() {
        let off = i * 4;
        *slot = u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }

    let [mut a, mut b, mut c, mut d, mut e] = *state;
    for (i, &word) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
            20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
            _ => (b ^ c ^ d, 0xCA62_C1D6u32),
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(word);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}

/// Computes SHA-1 over an in-memory byte slice.
pub fn sha1_bytes(data: &[u8]) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(data);
    h.finalize()
}

const SHA512_INIT: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const SHA512_K: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

/// Streaming pure-Rust FIPS 180-4 SHA-512 hasher (`#![forbid(unsafe_code)]`).
#[derive(Debug, Clone)]
pub struct Sha512 {
    state: [u64; 8],
    block: [u8; 128],
    block_len: usize,
    total_len: u128,
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512 {
    /// Creates a new SHA-512 hasher state.
    pub fn new() -> Self {
        Self {
            state: SHA512_INIT,
            block: [0u8; 128],
            block_len: 0,
            total_len: 0,
        }
    }

    /// Feeds `data` into the SHA-512 digest.
    pub fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_len = self.total_len.saturating_add(data.len() as u128);

        if self.block_len > 0 {
            let take = (128 - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 128 {
                let blk = self.block;
                sha512_compress(&mut self.state, &blk);
                self.block_len = 0;
            }
        }

        while data.len() >= 128 {
            let (chunk, rest) = data.split_at(128);
            let mut blk = [0u8; 128];
            blk.copy_from_slice(chunk);
            sha512_compress(&mut self.state, &blk);
            data = rest;
        }

        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    /// Finalizes padding and returns the 64-byte SHA-512 digest.
    pub fn finalize(mut self) -> [u8; 64] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.block[self.block_len] = 0x80;
        self.block_len += 1;

        if self.block_len > 112 {
            self.block[self.block_len..].fill(0);
            let blk = self.block;
            sha512_compress(&mut self.state, &blk);
            self.block_len = 0;
        }

        self.block[self.block_len..112].fill(0);
        self.block[112..128].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.block;
        sha512_compress(&mut self.state, &blk);

        let mut out = [0u8; 64];
        for (i, &word) in self.state.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn sha512_compress(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    for (i, slot) in w[..16].iter_mut().enumerate() {
        let off = i * 8;
        *slot = u64::from_be_bytes([
            block[off],
            block[off + 1],
            block[off + 2],
            block[off + 3],
            block[off + 4],
            block[off + 5],
            block[off + 6],
            block[off + 7],
        ]);
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA512_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Computes SHA-512 over an in-memory byte slice.
pub fn sha512_bytes(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize()
}

/// Streaming pure-Rust RFC 1950 Adler-32 checksum.
#[derive(Debug, Clone, Copy)]
pub struct Adler32 {
    a: u32,
    b: u32,
}

impl Default for Adler32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Adler32 {
    const MOD_ADLER: u32 = 65_521;

    /// Creates a new Adler-32 checksum state (`a = 1, b = 0`).
    pub fn new() -> Self {
        Self { a: 1, b: 0 }
    }

    /// Feeds `data` into the Adler-32 checksum.
    pub fn update(&mut self, data: &[u8]) {
        for chunk in data.chunks(5552) {
            for &byte in chunk {
                self.a += u32::from(byte);
                self.b += self.a;
            }
            self.a %= Self::MOD_ADLER;
            self.b %= Self::MOD_ADLER;
        }
    }

    /// Returns the finalized 32-bit Adler-32 checksum.
    pub fn finalize(self) -> u32 {
        (self.b << 16) | self.a
    }
}

/// Computes Adler-32 over an in-memory byte slice.
pub fn adler32_bytes(data: &[u8]) -> u32 {
    let mut h = Adler32::new();
    h.update(data);
    h.finalize()
}

/// Rocksoft-style parameterized CRC definition supporting bit widths `1..=64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrcParams {
    /// CRC width in bits (`1..=64`).
    pub width: u8,
    /// Unreflected generator polynomial (truncated without the implicit `x^width` term).
    pub poly: u64,
    /// Initial register value.
    pub init: u64,
    /// Whether each input byte is reflected LSB-first.
    pub refin: bool,
    /// Whether the final register value is reflected before `xorout`.
    pub refout: bool,
    /// Value XORed onto the final CRC result.
    pub xorout: u64,
}

impl CrcParams {
    /// CRC-16/CCITT-FALSE (`poly=0x1021`, `init=0xFFFF`).
    pub const CRC16_CCITT_FALSE: Self = Self {
        width: 16,
        poly: 0x1021,
        init: 0xFFFF,
        refin: false,
        refout: false,
        xorout: 0x0000,
    };
    /// CRC-16/ARC / IBM (`poly=0x8005`, `init=0`, reflected).
    pub const CRC16_IBM: Self = Self {
        width: 16,
        poly: 0x8005,
        init: 0x0000,
        refin: true,
        refout: true,
        xorout: 0x0000,
    };
    /// IEEE 802.3 CRC-32 (`poly=0x04C11DB7`, `init=0xFFFFFFFF`, reflected).
    pub const CRC32_IEEE: Self = Self {
        width: 32,
        poly: 0x04C1_1DB7,
        init: 0xFFFF_FFFF,
        refin: true,
        refout: true,
        xorout: 0xFFFF_FFFF,
    };
    /// Castagnoli CRC-32C (`poly=0x1EDC6F41`, `init=0xFFFFFFFF`, reflected).
    pub const CRC32C: Self = Self {
        width: 32,
        poly: 0x1EDC_6F41,
        init: 0xFFFF_FFFF,
        refin: true,
        refout: true,
        xorout: 0xFFFF_FFFF,
    };
    /// CRC-64/ECMA-182 (`poly=0x42F0E1EBA9EA3693`, `init=0`).
    pub const CRC64_ECMA: Self = Self {
        width: 64,
        poly: 0x42F0_E1EB_A9EA_3693,
        init: 0,
        refin: false,
        refout: false,
        xorout: 0,
    };
    /// CRC-64/XZ (`poly=0x42F0E1EBA9EA3693`, `init=0xFFFFFFFFFFFFFFFF`, reflected).
    pub const CRC64_XZ: Self = Self {
        width: 64,
        poly: 0x42F0_E1EB_A9EA_3693,
        init: 0xFFFF_FFFF_FFFF_FFFF,
        refin: true,
        refout: true,
        xorout: 0xFFFF_FFFF_FFFF_FFFF,
    };

    /// Bitmask covering the active `width` bits.
    pub fn mask(self) -> u64 {
        if self.width >= 64 {
            u64::MAX
        } else if self.width == 0 {
            0
        } else {
            (1u64 << self.width) - 1
        }
    }
}

fn reflect_bits(val: u64, width: u8) -> u64 {
    if width == 0 {
        return 0;
    }
    val.reverse_bits() >> (64 - u32::from(width))
}

/// Streaming table-driven (widths `8..=64`) and bitwise (widths `1..=7`) custom CRC calculator.
#[derive(Debug, Clone)]
pub struct CustomCrc {
    params: CrcParams,
    mask: u64,
    reg: u64,
    table: [u64; 256],
}

impl CustomCrc {
    /// Builds lookup tables and initializes state for `params`.
    pub fn new(params: CrcParams) -> Result<Self, CoreError> {
        if !(1..=64).contains(&params.width) {
            return Err(CoreError::TransformError(format!(
                "CRC width {} must be 1..=64",
                params.width
            )));
        }
        let mask = params.mask();
        let mut table = [0u64; 256];

        if params.width >= 8 {
            if params.refin {
                let poly_ref = reflect_bits(params.poly & mask, params.width);
                for (i, slot) in table.iter_mut().enumerate() {
                    let mut c = i as u64;
                    for _ in 0..8 {
                        if (c & 1) != 0 {
                            c = (c >> 1) ^ poly_ref;
                        } else {
                            c >>= 1;
                        }
                    }
                    *slot = c;
                }
            } else {
                let shift = 64 - u32::from(params.width);
                let poly_ms = (params.poly & mask) << shift;
                for (i, slot) in table.iter_mut().enumerate() {
                    let mut c = (i as u64) << 56;
                    for _ in 0..8 {
                        if (c & (1u64 << 63)) != 0 {
                            c = (c << 1) ^ poly_ms;
                        } else {
                            c <<= 1;
                        }
                    }
                    *slot = c;
                }
            }
        }

        let reg = if params.refin {
            reflect_bits(params.init & mask, params.width)
        } else if params.width >= 8 {
            (params.init & mask) << (64 - u32::from(params.width))
        } else {
            params.init & mask
        };

        Ok(Self {
            params,
            mask,
            reg,
            table,
        })
    }

    /// Feeds `data` into the CRC calculator.
    pub fn update(&mut self, data: &[u8]) {
        if self.params.width < 8 {
            if self.params.refin {
                let poly_ref = reflect_bits(self.params.poly & self.mask, self.params.width);
                for &b in data {
                    for bit in 0..8 {
                        let in_bit = u64::from((b >> bit) & 1);
                        let lsb = (self.reg ^ in_bit) & 1;
                        self.reg >>= 1;
                        if lsb != 0 {
                            self.reg ^= poly_ref;
                        }
                    }
                }
            } else {
                let top = 1u64 << (self.params.width - 1);
                let poly = self.params.poly & self.mask;
                for &b in data {
                    for bit in 0..8 {
                        let in_bit = u64::from((b >> (7 - bit)) & 1);
                        let msb = if (self.reg & top) != 0 { 1 } else { 0 };
                        self.reg = (self.reg << 1) & self.mask;
                        if (msb ^ in_bit) != 0 {
                            self.reg ^= poly;
                        }
                    }
                }
            }
            return;
        }

        if self.params.refin {
            for &b in data {
                let idx = ((self.reg as u8) ^ b) as usize;
                self.reg = (self.reg >> 8) ^ self.table[idx];
            }
        } else {
            for &b in data {
                let idx = (((self.reg >> 56) as u8) ^ b) as usize;
                self.reg = (self.reg << 8) ^ self.table[idx];
            }
        }
    }

    /// Returns the finalized masked CRC value.
    pub fn finalize(self) -> u64 {
        let mut out = if self.params.refin {
            self.reg & self.mask
        } else if self.params.width >= 8 {
            (self.reg >> (64 - u32::from(self.params.width))) & self.mask
        } else {
            self.reg & self.mask
        };
        if self.params.refout != self.params.refin {
            out = reflect_bits(out, self.params.width);
        }
        (out ^ self.params.xorout) & self.mask
    }
}

/// Streams `[start, start + len)` from `source` to compute a custom CRC.
pub fn compute_custom_crc(
    source: &dyn ByteSource,
    start: u64,
    len: u64,
    params: CrcParams,
    cancel: &AtomicBool,
) -> Result<u64, CoreError> {
    let mut crc = CustomCrc::new(params)?;
    let total = source.len();
    let clamped_start = start.min(total);
    let clamped_end = clamped_start.saturating_add(len).min(total);
    let actual_len = clamped_end.saturating_sub(clamped_start);
    let buf_len = (actual_len.min(STATS_CHUNK_BYTES as u64) as usize).max(1);
    let mut buf = vec![0u8; buf_len];
    let mut pos = clamped_start;

    while pos < clamped_end {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let want = (clamped_end - pos).min(STATS_CHUNK_BYTES as u64) as usize;
        let n = source.read_chunk(pos, &mut buf[..want])?;
        if n == 0 {
            break;
        }
        crc.update(&buf[..n]);
        pos += n as u64;
    }
    Ok(crc.finalize())
}

const BLAKE3_BLOCK_LEN: usize = 64;
const BLAKE3_CHUNK_LEN: usize = 1024;
const BLAKE3_CHUNK_START: u32 = 1 << 0;
const BLAKE3_CHUNK_END: u32 = 1 << 1;
const BLAKE3_PARENT: u32 = 1 << 2;
const BLAKE3_ROOT: u32 = 1 << 3;
const BLAKE3_IV: [u32; 8] = SHA256_INIT;
const BLAKE3_MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

#[inline]
#[allow(clippy::too_many_arguments)]
fn blake3_g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn blake3_round(state: &mut [u32; 16], m: &[u32; 16]) {
    blake3_g(state, 0, 4, 8, 12, m[0], m[1]);
    blake3_g(state, 1, 5, 9, 13, m[2], m[3]);
    blake3_g(state, 2, 6, 10, 14, m[4], m[5]);
    blake3_g(state, 3, 7, 11, 15, m[6], m[7]);
    blake3_g(state, 0, 5, 10, 15, m[8], m[9]);
    blake3_g(state, 1, 6, 11, 12, m[10], m[11]);
    blake3_g(state, 2, 7, 8, 13, m[12], m[13]);
    blake3_g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn blake3_words_from_le_bytes(block: &[u8; 64]) -> [u32; 16] {
    let mut words = [0u32; 16];
    for (i, w) in words.iter_mut().enumerate() {
        let off = i * 4;
        *w = u32::from_le_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
    }
    words
}

fn blake3_compress(
    chaining_value: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        chaining_value[0],
        chaining_value[1],
        chaining_value[2],
        chaining_value[3],
        chaining_value[4],
        chaining_value[5],
        chaining_value[6],
        chaining_value[7],
        BLAKE3_IV[0],
        BLAKE3_IV[1],
        BLAKE3_IV[2],
        BLAKE3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut m = *block_words;
    for r in 0..7 {
        blake3_round(&mut state, &m);
        if r < 6 {
            let mut permuted = [0u32; 16];
            for (dst, &src_idx) in permuted.iter_mut().zip(BLAKE3_MSG_PERMUTATION.iter()) {
                *dst = m[src_idx];
            }
            m = permuted;
        }
    }
    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= chaining_value[i];
    }
    state
}

fn blake3_first_8_words(out: [u32; 16]) -> [u32; 8] {
    [
        out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7],
    ]
}

#[derive(Debug, Clone)]
struct Blake3Output {
    input_chaining_value: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Blake3Output {
    fn chaining_value(&self) -> [u32; 8] {
        blake3_first_8_words(blake3_compress(
            &self.input_chaining_value,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        ))
    }

    fn root_hash(&self) -> [u8; 32] {
        let out_words = blake3_first_8_words(blake3_compress(
            &self.input_chaining_value,
            &self.block_words,
            0,
            self.block_len,
            self.flags | BLAKE3_ROOT,
        ));
        let mut out = [0u8; 32];
        for (i, w) in out_words.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

#[derive(Debug, Clone)]
struct Blake3ChunkState {
    chaining_value: [u32; 8],
    chunk_counter: u64,
    block: [u8; BLAKE3_BLOCK_LEN],
    block_len: u8,
    blocks_compressed: u8,
    flags: u32,
}

impl Blake3ChunkState {
    fn new(key_words: [u32; 8], chunk_counter: u64, flags: u32) -> Self {
        Self {
            chaining_value: key_words,
            chunk_counter,
            block: [0u8; BLAKE3_BLOCK_LEN],
            block_len: 0,
            blocks_compressed: 0,
            flags,
        }
    }

    fn len(&self) -> usize {
        BLAKE3_BLOCK_LEN * (self.blocks_compressed as usize) + (self.block_len as usize)
    }

    fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 {
            BLAKE3_CHUNK_START
        } else {
            0
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if (self.block_len as usize) == BLAKE3_BLOCK_LEN {
                let block_words = blake3_words_from_le_bytes(&self.block);
                self.chaining_value = blake3_first_8_words(blake3_compress(
                    &self.chaining_value,
                    &block_words,
                    self.chunk_counter,
                    BLAKE3_BLOCK_LEN as u32,
                    self.flags | self.start_flag(),
                ));
                self.blocks_compressed += 1;
                self.block = [0u8; BLAKE3_BLOCK_LEN];
                self.block_len = 0;
            }
            let want = (BLAKE3_BLOCK_LEN - self.block_len as usize).min(input.len());
            self.block[self.block_len as usize..self.block_len as usize + want]
                .copy_from_slice(&input[..want]);
            self.block_len += want as u8;
            input = &input[want..];
        }
    }

    fn output(&self) -> Blake3Output {
        let block_words = blake3_words_from_le_bytes(&self.block);
        Blake3Output {
            input_chaining_value: self.chaining_value,
            block_words,
            counter: self.chunk_counter,
            block_len: self.block_len as u32,
            flags: self.flags | self.start_flag() | BLAKE3_CHUNK_END,
        }
    }
}

fn blake3_parent_output(
    left_cv: [u32; 8],
    right_cv: [u32; 8],
    key_words: [u32; 8],
    flags: u32,
) -> Blake3Output {
    let mut block_words = [0u32; 16];
    block_words[..8].copy_from_slice(&left_cv);
    block_words[8..].copy_from_slice(&right_cv);
    Blake3Output {
        input_chaining_value: key_words,
        block_words,
        counter: 0,
        block_len: BLAKE3_BLOCK_LEN as u32,
        flags: flags | BLAKE3_PARENT,
    }
}

/// Streaming pure-Rust BLAKE3 hasher (`#![forbid(unsafe_code)]`).
#[derive(Debug, Clone)]
pub struct Blake3 {
    chunk_state: Blake3ChunkState,
    key_words: [u32; 8],
    cv_stack: [[u32; 8]; 54],
    cv_stack_len: u8,
    flags: u32,
}

impl Default for Blake3 {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake3 {
    /// Creates a new BLAKE3 hasher state.
    pub fn new() -> Self {
        Self {
            chunk_state: Blake3ChunkState::new(BLAKE3_IV, 0, 0),
            key_words: BLAKE3_IV,
            cv_stack: [[0u32; 8]; 54],
            cv_stack_len: 0,
            flags: 0,
        }
    }

    fn push_stack(&mut self, cv: [u32; 8]) {
        self.cv_stack[self.cv_stack_len as usize] = cv;
        self.cv_stack_len += 1;
    }

    fn pop_stack(&mut self) -> [u32; 8] {
        self.cv_stack_len -= 1;
        self.cv_stack[self.cv_stack_len as usize]
    }

    fn add_chunk_chaining_value(&mut self, mut new_cv: [u32; 8], mut total_chunks: u64) {
        while (total_chunks & 1) == 0 {
            let left = self.pop_stack();
            new_cv =
                blake3_parent_output(left, new_cv, self.key_words, self.flags).chaining_value();
            total_chunks >>= 1;
        }
        self.push_stack(new_cv);
    }

    /// Feeds bytes into the BLAKE3 hasher.
    pub fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.chunk_state.len() == BLAKE3_CHUNK_LEN {
                let chunk_cv = self.chunk_state.output().chaining_value();
                let total_chunks = self.chunk_state.chunk_counter + 1;
                self.add_chunk_chaining_value(chunk_cv, total_chunks);
                self.chunk_state = Blake3ChunkState::new(self.key_words, total_chunks, self.flags);
            }
            let want = (BLAKE3_CHUNK_LEN - self.chunk_state.len()).min(input.len());
            self.chunk_state.update(&input[..want]);
            input = &input[want..];
        }
    }

    /// Finalizes and returns the 32-byte BLAKE3 digest.
    pub fn finalize(&self) -> [u8; 32] {
        let mut output = self.chunk_state.output();
        let mut parent_nodes_remaining = self.cv_stack_len as usize;
        while parent_nodes_remaining > 0 {
            parent_nodes_remaining -= 1;
            output = blake3_parent_output(
                self.cv_stack[parent_nodes_remaining],
                output.chaining_value(),
                self.key_words,
                self.flags,
            );
        }
        output.root_hash()
    }
}

/// Computes the 32-byte BLAKE3 digest of an in-memory byte slice.
pub fn blake3_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Blake3::new();
    h.update(data);
    h.finalize()
}

/// Checksums and summary distribution metrics for a byte span.
#[derive(Debug, Clone, PartialEq)]
pub struct ByteStats {
    /// Total bytes summarized.
    pub len: u64,
    /// IEEE 802.3 CRC32 digest.
    pub crc32: u32,
    /// Castagnoli CRC32C digest.
    pub crc32c: u32,
    /// CRC-16/CCITT-FALSE digest.
    pub crc16_ccitt: u16,
    /// CRC-64/XZ digest.
    pub crc64_xz: u64,
    /// RFC 1950 Adler-32 checksum.
    pub adler32: u32,
    /// MD5 digest.
    pub md5: [u8; 16],
    /// SHA-1 digest.
    pub sha1: [u8; 20],
    /// SHA-256 digest.
    pub sha256: [u8; 32],
    /// SHA-512 digest.
    pub sha512: [u8; 64],
    /// BLAKE3 digest.
    pub blake3: [u8; 32],
    /// 256-bin byte frequency histogram across the range.
    pub byte_counts: [u64; 256],
    /// Minimum byte value in range (`None` if empty).
    pub min_byte: Option<u8>,
    /// Maximum byte value in range (`None` if empty).
    pub max_byte: Option<u8>,
    /// Arithmetic mean of byte values (`0.0..=255.0`).
    pub mean: f64,
    /// Shannon entropy in bits per byte (`0.0..=8.0`).
    pub entropy: f64,
    /// Count of `0x00` bytes.
    pub zero_count: u64,
    /// Count of printable ASCII bytes (`0x20..=0x7E`).
    pub printable_ascii_count: u64,
}

impl ByteStats {
    /// Formats [`ByteStats::md5`] as 32 lowercase hexadecimal characters.
    pub fn md5_hex(&self) -> String {
        format_hex_lower(&self.md5)
    }

    /// Formats [`ByteStats::sha1`] as 40 lowercase hexadecimal characters.
    pub fn sha1_hex(&self) -> String {
        format_hex_lower(&self.sha1)
    }

    /// Formats [`ByteStats::sha256`] as 64 lowercase hexadecimal characters.
    pub fn sha256_hex(&self) -> String {
        format_sha256_hex(&self.sha256)
    }

    /// Formats [`ByteStats::sha512`] as 128 lowercase hexadecimal characters.
    pub fn sha512_hex(&self) -> String {
        format_hex_lower(&self.sha512)
    }

    /// Formats [`ByteStats::blake3`] as 64 lowercase hexadecimal characters.
    pub fn blake3_hex(&self) -> String {
        format_hex_lower(&self.blake3)
    }
}

/// Streams `[start, start + len)` from `source` in 256 KiB chunks to compute
/// CRC checksums, Adler-32, MD5/SHA-1/SHA-256/SHA-512/BLAKE3, 256-bin histogram,
/// min/max/mean, zero/printable counts, and Shannon entropy.
pub fn compute_selection_stats(
    source: &dyn ByteSource,
    start: u64,
    len: u64,
    cancel: &AtomicBool,
) -> Result<ByteStats, CoreError> {
    let total = source.len();
    let clamped_start = start.min(total);
    let clamped_end = clamped_start.saturating_add(len).min(total);
    let actual_len = clamped_end.saturating_sub(clamped_start);

    let mut md5 = Md5::new();
    let mut sha1 = Sha1::new();
    let mut sha256 = Sha256::new();
    let mut sha512 = Sha512::new();
    let mut blake3 = Blake3::new();
    let mut adler = Adler32::new();
    let mut crc = 0u32;
    let mut crc32c = CustomCrc::new(CrcParams::CRC32C)?;
    let mut crc16 = CustomCrc::new(CrcParams::CRC16_CCITT_FALSE)?;
    let mut crc64 = CustomCrc::new(CrcParams::CRC64_XZ)?;
    let mut counts = [0u64; 256];
    let mut min_b: Option<u8> = None;
    let mut max_b: Option<u8> = None;
    let mut sum: u128 = 0;
    let mut zeros = 0u64;
    let mut printable = 0u64;

    let mut pos = clamped_start;
    let buf_len = (actual_len.min(STATS_CHUNK_BYTES as u64) as usize).max(1);
    let mut buf = vec![0u8; buf_len];
    let mut read_total = 0u64;

    while pos < clamped_end {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let want = (clamped_end - pos).min(STATS_CHUNK_BYTES as u64) as usize;
        let n = source.read_chunk(pos, &mut buf[..want])?;
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        md5.update(slice);
        sha1.update(slice);
        sha256.update(slice);
        sha512.update(slice);
        blake3.update(slice);
        adler.update(slice);
        crc = crc32_update(crc, slice);
        crc32c.update(slice);
        crc16.update(slice);
        crc64.update(slice);

        for &b in slice {
            counts[b as usize] += 1;
            min_b = Some(min_b.map_or(b, |m| m.min(b)));
            max_b = Some(max_b.map_or(b, |m| m.max(b)));
            sum += b as u128;
            if b == 0 {
                zeros += 1;
            } else if (0x20..=0x7E).contains(&b) {
                printable += 1;
            }
        }

        pos += n as u64;
        read_total += n as u64;
    }

    let mean = if read_total == 0 {
        0.0
    } else {
        (sum as f64) / (read_total as f64)
    };

    let mut entropy = 0.0f64;
    if read_total > 0 {
        let total_f = read_total as f64;
        for &c in &counts {
            if c > 0 {
                let p = (c as f64) / total_f;
                entropy -= p * p.log2();
            }
        }
        if entropy < 0.0 {
            entropy = 0.0;
        }
    }

    Ok(ByteStats {
        len: read_total,
        crc32: crc,
        crc32c: crc32c.finalize() as u32,
        crc16_ccitt: crc16.finalize() as u16,
        crc64_xz: crc64.finalize(),
        adler32: adler.finalize(),
        md5: md5.finalize(),
        sha1: sha1.finalize(),
        sha256: sha256.finalize(),
        sha512: sha512.finalize(),
        blake3: blake3.finalize(),
        byte_counts: counts,
        min_byte: min_b,
        max_byte: max_b,
        mean,
        entropy,
        zero_count: zeros,
        printable_ascii_count: printable,
    })
}

/// Sampled byte summary for a single vertical minimap bucket.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MinimapBucket {
    /// Shannon entropy in bits per byte (`0.0..=8.0`).
    pub entropy: f32,
    /// Fraction of `0x00` bytes in the sampled window (`0.0..=1.0`).
    pub zero_ratio: f32,
    /// Fraction of printable ASCII bytes (`0x20..=0x7E`) in the sampled window (`0.0..=1.0`).
    pub ascii_ratio: f32,
}

/// Samples up to `buckets` evenly spaced slices from `source` (bounded to `sample_bytes_per_bucket`
/// per slice) to build a lightweight CPU minimap profile even on multi-gigabyte files.
pub fn compute_minimap_profile(
    source: &dyn ByteSource,
    buckets: usize,
    sample_bytes_per_bucket: usize,
    cancel: &AtomicBool,
) -> Result<Vec<MinimapBucket>, CoreError> {
    let total_len = source.len();
    if total_len == 0 {
        return Ok(Vec::new());
    }
    let num_buckets = buckets.clamp(1, 512);
    let sample_cap = sample_bytes_per_bucket.clamp(64, 16_384);
    let mut out = Vec::with_capacity(num_buckets);
    let mut buf = vec![0u8; sample_cap];

    for idx in 0..num_buckets {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let bucket_start = ((idx as u128 * u128::from(total_len)) / (num_buckets as u128)) as u64;
        let bucket_end =
            (((idx + 1) as u128 * u128::from(total_len)) / (num_buckets as u128)) as u64;
        let span = bucket_end.saturating_sub(bucket_start).max(1);
        let want = span.min(sample_cap as u64) as usize;
        let n = source.read_at(bucket_start, &mut buf[..want])?;
        if n == 0 {
            out.push(MinimapBucket {
                entropy: 0.0,
                zero_ratio: 0.0,
                ascii_ratio: 0.0,
            });
            continue;
        }

        let mut counts = [0u32; 256];
        let mut zeros = 0u32;
        let mut ascii = 0u32;
        for &b in &buf[..n] {
            counts[b as usize] += 1;
            if b == 0 {
                zeros += 1;
            } else if (0x20..=0x7E).contains(&b) {
                ascii += 1;
            }
        }
        let n_f = n as f64;
        let mut entropy = 0.0f64;
        for &c in &counts {
            if c > 0 {
                let p = f64::from(c) / n_f;
                entropy -= p * p.log2();
            }
        }
        out.push(MinimapBucket {
            entropy: (entropy as f32).clamp(0.0, 8.0),
            zero_ratio: (zeros as f32) / (n as f32),
            ascii_ratio: (ascii as f32) / (n as f32),
        });
    }

    Ok(out)
}
