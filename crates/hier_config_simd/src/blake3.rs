//! Pure-Rust `#![forbid(unsafe_code)]` `BLAKE3` cryptographic hash implementation
//! with `fearless_simd` 8-way multi-chunk compression and bit-exact scalar fallback.
//!
//! Implements the official `BLAKE3` specification (standard and keyed modes) with
//! zero external cryptographic dependencies.

use fearless_simd::prelude::*;
use fearless_simd::{Level, Simd, dispatch, u32x8};

use crate::simd_level;

/// Length in bytes of a standard `BLAKE3` digest.
pub const OUT_LEN: usize = 32;

/// Length in bytes of a `BLAKE3` keyed-hash key.
pub const KEY_LEN: usize = 32;

const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;
const SIMD_BATCH_CHUNKS: usize = 8;
const SIMD_BATCH_BYTES: usize = SIMD_BATCH_CHUNKS * CHUNK_LEN;
const MAX_CV_STACK: usize = 54;

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;
const KEYED_HASH: u32 = 1 << 4;

const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

/// Precomputed message word indices for all 7 `BLAKE3` rounds.
const MSG_SCHEDULE: [[usize; 16]; 7] = {
    let mut schedule = [[0usize; 16]; 7];
    let mut i = 0;
    while i < 16 {
        schedule[0][i] = i;
        i += 1;
    }
    let mut round = 1;
    while round < 7 {
        let mut j = 0;
        while j < 16 {
            schedule[round][j] = schedule[round - 1][MSG_PERMUTATION[j]];
            j += 1;
        }
        round += 1;
    }
    schedule
};

#[allow(clippy::cast_possible_truncation)]
#[inline]
const fn split_u64(value: u64) -> (u32, u32) {
    (value as u32, (value >> 32) as u32)
}

#[inline]
const fn words_from_le_bytes_32(bytes: &[u8; 32]) -> [u32; 8] {
    let mut out = [0u32; 8];
    let mut i = 0;
    while i < 8 {
        let b = i * 4;
        out[i] = u32::from_le_bytes([bytes[b], bytes[b + 1], bytes[b + 2], bytes[b + 3]]);
        i += 1;
    }
    out
}

#[inline]
const fn words_from_le_bytes_64(bytes: &[u8; 64]) -> [u32; 16] {
    let mut out = [0u32; 16];
    let mut i = 0;
    while i < 16 {
        let b = i * 4;
        out[i] = u32::from_le_bytes([bytes[b], bytes[b + 1], bytes[b + 2], bytes[b + 3]]);
        i += 1;
    }
    out
}

#[inline]
const fn words_to_le_bytes_32(words: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 8 {
        let le = words[i].to_le_bytes();
        let b = i * 4;
        out[b] = le[0];
        out[b + 1] = le[1];
        out[b + 2] = le[2];
        out[b + 3] = le[3];
        i += 1;
    }
    out
}

#[inline]
const fn first_8_words(state: [u32; 16]) -> [u32; 8] {
    [
        state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7],
    ]
}

#[inline]
const fn g_scalar(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

#[inline]
const fn round_scalar(state: &mut [u32; 16], m: &[u32; 16], sched: &[usize; 16]) {
    g_scalar(state, 0, 4, 8, 12, m[sched[0]], m[sched[1]]);
    g_scalar(state, 1, 5, 9, 13, m[sched[2]], m[sched[3]]);
    g_scalar(state, 2, 6, 10, 14, m[sched[4]], m[sched[5]]);
    g_scalar(state, 3, 7, 11, 15, m[sched[6]], m[sched[7]]);
    g_scalar(state, 0, 5, 10, 15, m[sched[8]], m[sched[9]]);
    g_scalar(state, 1, 6, 11, 12, m[sched[10]], m[sched[11]]);
    g_scalar(state, 2, 7, 8, 13, m[sched[12]], m[sched[13]]);
    g_scalar(state, 3, 4, 9, 14, m[sched[14]], m[sched[15]]);
}

#[inline]
const fn compress_scalar(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let (counter_lo, counter_hi) = split_u64(counter);
    let mut state = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], IV[0], IV[1], IV[2], IV[3],
        counter_lo, counter_hi, block_len, flags,
    ];
    let mut r = 0;
    while r < 7 {
        round_scalar(&mut state, block_words, &MSG_SCHEDULE[r]);
        r += 1;
    }
    let mut i = 0;
    while i < 8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
        i += 1;
    }
    state
}

#[inline]
fn rotr_u32x8<S: Simd>(x: u32x8<S>, shift: u32) -> u32x8<S> {
    (x >> shift) | (x << (32 - shift))
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn g_simd<S: Simd>(
    state: &mut [u32x8<S>; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    mx: u32x8<S>,
    my: u32x8<S>,
) {
    state[a] = state[a] + state[b] + mx;
    state[d] = rotr_u32x8(state[d] ^ state[a], 16);
    state[c] += state[d];
    state[b] = rotr_u32x8(state[b] ^ state[c], 12);
    state[a] = state[a] + state[b] + my;
    state[d] = rotr_u32x8(state[d] ^ state[a], 8);
    state[c] += state[d];
    state[b] = rotr_u32x8(state[b] ^ state[c], 7);
}

#[inline]
fn round_simd<S: Simd>(state: &mut [u32x8<S>; 16], m: &[u32x8<S>; 16], sched: &[usize; 16]) {
    g_simd(state, 0, 4, 8, 12, m[sched[0]], m[sched[1]]);
    g_simd(state, 1, 5, 9, 13, m[sched[2]], m[sched[3]]);
    g_simd(state, 2, 6, 10, 14, m[sched[4]], m[sched[5]]);
    g_simd(state, 3, 7, 11, 15, m[sched[6]], m[sched[7]]);
    g_simd(state, 0, 5, 10, 15, m[sched[8]], m[sched[9]]);
    g_simd(state, 1, 6, 11, 12, m[sched[10]], m[sched[11]]);
    g_simd(state, 2, 7, 8, 13, m[sched[12]], m[sched[13]]);
    g_simd(state, 3, 4, 9, 14, m[sched[14]], m[sched[15]]);
}

#[inline]
fn load_block_words_8way<S: Simd>(
    simd: S,
    input: &[u8; SIMD_BATCH_BYTES],
    block_idx: usize,
) -> [u32x8<S>; 16] {
    let block_offset = block_idx * BLOCK_LEN;
    std::array::from_fn(|word_idx| {
        let word_offset = block_offset + word_idx * 4;
        let lanes: [u32; 8] = std::array::from_fn(|lane| {
            let base = lane * CHUNK_LEN + word_offset;
            u32::from_le_bytes([
                input[base],
                input[base + 1],
                input[base + 2],
                input[base + 3],
            ])
        });
        u32x8::simd_from(simd, lanes)
    })
}

/// Compresses 8 consecutive full 1024-byte `BLAKE3` chunks in parallel using
/// 8-wide `u32x8` SIMD lanes.
#[inline]
fn compress_8_chunks_kernel<S: Simd>(
    simd: S,
    input: &[u8; SIMD_BATCH_BYTES],
    key_words: &[u32; 8],
    start_counter: u64,
    flags: u32,
) -> [[u32; 8]; SIMD_BATCH_CHUNKS] {
    let mut cv: [u32x8<S>; 8] = std::array::from_fn(|i| u32x8::splat(simd, key_words[i]));
    let counters_lo = u32x8::simd_from(
        simd,
        std::array::from_fn(|lane| split_u64(start_counter + lane as u64).0),
    );
    let counters_hi = u32x8::simd_from(
        simd,
        std::array::from_fn(|lane| split_u64(start_counter + lane as u64).1),
    );
    let iv0 = u32x8::splat(simd, IV[0]);
    let iv1 = u32x8::splat(simd, IV[1]);
    let iv2 = u32x8::splat(simd, IV[2]);
    let iv3 = u32x8::splat(simd, IV[3]);
    #[allow(clippy::cast_possible_truncation)]
    let block_len_v = u32x8::splat(simd, BLOCK_LEN as u32);

    for block_idx in 0..16 {
        let m = load_block_words_8way(simd, input, block_idx);
        let mut block_flags = flags;
        if block_idx == 0 {
            block_flags |= CHUNK_START;
        }
        if block_idx == 15 {
            block_flags |= CHUNK_END;
        }
        let mut state = [
            cv[0],
            cv[1],
            cv[2],
            cv[3],
            cv[4],
            cv[5],
            cv[6],
            cv[7],
            iv0,
            iv1,
            iv2,
            iv3,
            counters_lo,
            counters_hi,
            block_len_v,
            u32x8::splat(simd, block_flags),
        ];
        for sched in &MSG_SCHEDULE {
            round_simd(&mut state, &m, sched);
        }
        for i in 0..8 {
            cv[i] = state[i] ^ state[i + 8];
        }
    }

    let mut out = [[0u32; 8]; SIMD_BATCH_CHUNKS];
    for (word_idx, vec) in cv.iter().enumerate() {
        let lanes: [u32; 8] = **vec;
        for (lane_idx, &word) in lanes.iter().enumerate() {
            out[lane_idx][word_idx] = word;
        }
    }
    out
}

#[inline]
fn compress_8_chunks_with_level(
    level: Level,
    input: &[u8; SIMD_BATCH_BYTES],
    key_words: &[u32; 8],
    start_counter: u64,
    flags: u32,
) -> [[u32; 8]; SIMD_BATCH_CHUNKS] {
    dispatch!(level, simd => compress_8_chunks_kernel(simd, input, key_words, start_counter, flags))
}

#[derive(Clone, Copy, Debug)]
struct Output {
    input_cv: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Output {
    #[inline]
    const fn chaining_value(&self) -> [u32; 8] {
        first_8_words(compress_scalar(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        ))
    }

    #[inline]
    const fn root_output_bytes(&self) -> [u8; OUT_LEN] {
        let words = first_8_words(compress_scalar(
            &self.input_cv,
            &self.block_words,
            0,
            self.block_len,
            self.flags | ROOT,
        ));
        words_to_le_bytes_32(&words)
    }
}

#[inline]
const fn parent_output(
    left_cv: &[u32; 8],
    right_cv: &[u32; 8],
    key_words: &[u32; 8],
    flags: u32,
) -> Output {
    let mut block_words = [0u32; 16];
    let mut i = 0;
    while i < 8 {
        block_words[i] = left_cv[i];
        block_words[i + 8] = right_cv[i];
        i += 1;
    }
    #[allow(clippy::cast_possible_truncation)]
    let block_len = BLOCK_LEN as u32;
    Output {
        input_cv: *key_words,
        block_words,
        counter: 0,
        block_len,
        flags: flags | PARENT,
    }
}

#[inline]
const fn parent_cv(
    left_cv: &[u32; 8],
    right_cv: &[u32; 8],
    key_words: &[u32; 8],
    flags: u32,
) -> [u32; 8] {
    parent_output(left_cv, right_cv, key_words, flags).chaining_value()
}

#[derive(Clone, Debug)]
#[allow(missing_copy_implementations)]
struct ChunkState {
    cv: [u32; 8],
    chunk_counter: u64,
    block: [u8; BLOCK_LEN],
    block_len: u8,
    blocks_compressed: u8,
    flags: u32,
}

impl ChunkState {
    #[inline]
    const fn new(key_words: [u32; 8], chunk_counter: u64, flags: u32) -> Self {
        Self {
            cv: key_words,
            chunk_counter,
            block: [0u8; BLOCK_LEN],
            block_len: 0,
            blocks_compressed: 0,
            flags,
        }
    }

    #[inline]
    const fn len(&self) -> usize {
        BLOCK_LEN * (self.blocks_compressed as usize) + (self.block_len as usize)
    }

    #[inline]
    const fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 {
            CHUNK_START
        } else {
            0
        }
    }

    #[inline]
    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if usize::from(self.block_len) == BLOCK_LEN {
                let block_words = words_from_le_bytes_64(&self.block);
                #[allow(clippy::cast_possible_truncation)]
                let blen = BLOCK_LEN as u32;
                self.cv = first_8_words(compress_scalar(
                    &self.cv,
                    &block_words,
                    self.chunk_counter,
                    blen,
                    self.flags | self.start_flag(),
                ));
                self.blocks_compressed += 1;
                self.block = [0u8; BLOCK_LEN];
                self.block_len = 0;
            }
            let want = BLOCK_LEN - usize::from(self.block_len);
            let take = want.min(input.len());
            let start = usize::from(self.block_len);
            self.block[start..start + take].copy_from_slice(&input[..take]);
            #[allow(clippy::cast_possible_truncation)]
            {
                self.block_len += take as u8;
            }
            input = &input[take..];
        }
    }

    #[inline]
    const fn output(&self) -> Output {
        Output {
            input_cv: self.cv,
            block_words: words_from_le_bytes_64(&self.block),
            counter: self.chunk_counter,
            block_len: self.block_len as u32,
            flags: self.flags | self.start_flag() | CHUNK_END,
        }
    }
}

/// Streaming `BLAKE3` hasher supporting standard and keyed hashing.
#[derive(Clone, Debug)]
#[allow(missing_copy_implementations)]
pub struct Blake3Hasher {
    chunk_state: ChunkState,
    key_words: [u32; 8],
    cv_stack: [[u32; 8]; MAX_CV_STACK],
    cv_stack_len: usize,
    flags: u32,
    level: Level,
}

impl Default for Blake3Hasher {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Blake3Hasher {
    #[inline]
    const fn new_internal(key_words: [u32; 8], flags: u32, level: Level) -> Self {
        Self {
            chunk_state: ChunkState::new(key_words, 0, flags),
            key_words,
            cv_stack: [[0u32; 8]; MAX_CV_STACK],
            cv_stack_len: 0,
            flags,
            level,
        }
    }

    /// Creates a new unkeyed `BLAKE3` hasher using the runtime-detected SIMD level.
    #[inline]
    pub fn new() -> Self {
        Self::new_with_level(simd_level())
    }

    /// Creates a new unkeyed `BLAKE3` hasher with an explicit SIMD [`Level`].
    #[inline]
    pub const fn new_with_level(level: Level) -> Self {
        Self::new_internal(IV, 0, level)
    }

    /// Creates a new keyed `BLAKE3` hasher using the runtime-detected SIMD level.
    #[inline]
    pub fn new_keyed(key: &[u8; KEY_LEN]) -> Self {
        Self::new_keyed_with_level(simd_level(), key)
    }

    /// Creates a new keyed `BLAKE3` hasher with an explicit SIMD [`Level`].
    #[inline]
    pub const fn new_keyed_with_level(level: Level, key: &[u8; KEY_LEN]) -> Self {
        Self::new_internal(words_from_le_bytes_32(key), KEYED_HASH, level)
    }

    #[inline]
    const fn push_stack(&mut self, cv: [u32; 8]) {
        self.cv_stack[self.cv_stack_len] = cv;
        self.cv_stack_len += 1;
    }

    #[inline]
    const fn pop_stack(&mut self) -> [u32; 8] {
        self.cv_stack_len -= 1;
        self.cv_stack[self.cv_stack_len]
    }

    #[inline]
    const fn add_chunk_chaining_value(&mut self, mut new_cv: [u32; 8], mut total_chunks: u64) {
        while total_chunks & 1 == 0 {
            let left = self.pop_stack();
            new_cv = parent_cv(&left, &new_cv, &self.key_words, self.flags);
            total_chunks >>= 1;
        }
        self.push_stack(new_cv);
    }

    /// Feeds `input` bytes into the hasher.
    pub fn update(&mut self, mut input: &[u8]) -> &mut Self {
        while !input.is_empty() {
            if self.chunk_state.len() == CHUNK_LEN {
                let chunk_cv = self.chunk_state.output().chaining_value();
                let total_chunks = self.chunk_state.chunk_counter + 1;
                self.add_chunk_chaining_value(chunk_cv, total_chunks);
                self.chunk_state = ChunkState::new(self.key_words, total_chunks, self.flags);
            }

            if self.chunk_state.len() == 0 && input.len() > SIMD_BATCH_BYTES {
                let (batch, rest) = input.split_at(SIMD_BATCH_BYTES);
                if let Ok(batch_arr) = <&[u8; SIMD_BATCH_BYTES]>::try_from(batch) {
                    let start_counter = self.chunk_state.chunk_counter;
                    let cvs = compress_8_chunks_with_level(
                        self.level,
                        batch_arr,
                        &self.key_words,
                        start_counter,
                        self.flags,
                    );
                    for (idx, cv) in cvs.into_iter().enumerate() {
                        self.add_chunk_chaining_value(cv, start_counter + idx as u64 + 1);
                    }
                    self.chunk_state = ChunkState::new(
                        self.key_words,
                        start_counter + SIMD_BATCH_CHUNKS as u64,
                        self.flags,
                    );
                    input = rest;
                    continue;
                }
            }

            let want = CHUNK_LEN - self.chunk_state.len();
            let take = want.min(input.len());
            self.chunk_state.update(&input[..take]);
            input = &input[take..];
        }
        self
    }

    /// Resets the hasher to its initial state (preserving key and SIMD level).
    #[inline]
    pub const fn reset(&mut self) {
        self.chunk_state = ChunkState::new(self.key_words, 0, self.flags);
        self.cv_stack_len = 0;
    }

    /// Finalizes the hash and returns the 32-byte digest without mutating state.
    #[inline]
    pub const fn finalize(&self) -> [u8; OUT_LEN] {
        let mut output = self.chunk_state.output();
        let mut parent_nodes_remaining = self.cv_stack_len;
        while parent_nodes_remaining > 0 {
            parent_nodes_remaining -= 1;
            output = parent_output(
                &self.cv_stack[parent_nodes_remaining],
                &output.chaining_value(),
                &self.key_words,
                self.flags,
            );
        }
        output.root_output_bytes()
    }
}

/// Computes the 32-byte `BLAKE3` digest of `input` using the runtime-detected SIMD level.
#[inline]
pub fn blake3_hash(input: &[u8]) -> [u8; OUT_LEN] {
    blake3_hash_with_level(simd_level(), input)
}

/// Computes the 32-byte `BLAKE3` digest of `input` at an explicit SIMD [`Level`].
#[inline]
pub fn blake3_hash_with_level(level: Level, input: &[u8]) -> [u8; OUT_LEN] {
    let mut hasher = Blake3Hasher::new_with_level(level);
    hasher.update(input);
    hasher.finalize()
}

/// Computes the 32-byte keyed `BLAKE3` digest of `input` using the runtime-detected SIMD level.
#[inline]
pub fn blake3_keyed_hash(key: &[u8; KEY_LEN], input: &[u8]) -> [u8; OUT_LEN] {
    blake3_keyed_hash_with_level(simd_level(), key, input)
}

/// Computes the 32-byte keyed `BLAKE3` digest of `input` at an explicit SIMD [`Level`].
#[inline]
pub fn blake3_keyed_hash_with_level(
    level: Level,
    key: &[u8; KEY_LEN],
    input: &[u8],
) -> [u8; OUT_LEN] {
    let mut hasher = Blake3Hasher::new_keyed_with_level(level, key);
    hasher.update(input);
    hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    const OFFICIAL_KEY: &[u8; 32] = b"whats the Elvish word for friend";

    /// Official test vectors from `BLAKE3-team/BLAKE3` `test_vectors/test_vectors.json`.
    /// Each entry is `(input_len, expected_hash_hex, expected_keyed_hash_hex)`.
    const OFFICIAL_VECTORS: &[(usize, &str, &str)] = &[
        (
            0,
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26",
        ),
        (
            1,
            "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
            "6d7878dfff2f485635d39013278ae14f1454b8c0a3a2d34bc1ab38228a80c95b",
        ),
        (
            2,
            "7b7015bb92cf0b318037702a6cdd81dee41224f734684c2c122cd6359cb1ee63",
            "5392ddae0e0a69d5f40160462cbd9bd889375082ff224ac9c758802b7a6fd20a",
        ),
        (
            3,
            "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f",
            "39e67b76b5a007d4921969779fe666da67b5213b096084ab674742f0d5ec62b9",
        ),
        (
            4,
            "f30f5ab28fe047904037f77b6da4fea1e27241c5d132638d8bedce9d40494f32",
            "7671dde590c95d5ac9616651ff5aa0a27bee5913a348e053b8aa9108917fe070",
        ),
        (
            5,
            "b40b44dfd97e7a84a996a91af8b85188c66c126940ba7aad2e7ae6b385402aa2",
            "73ac69eecf286894d8102018a6fc729f4b1f4247d3703f69bdc6a5fe3e0c8461",
        ),
        (
            6,
            "06c4e8ffb6872fad96f9aaca5eee1553eb62aed0ad7198cef42e87f6a616c844",
            "82d3199d0013035682cc7f2a399d4c212544376a839aa863a0f4c91220ca7a6d",
        ),
        (
            7,
            "3f8770f387faad08faa9d8414e9f449ac68e6ff0417f673f602a646a891419fe",
            "af0a7ec382aedc0cfd626e49e7628bc7a353a4cb108855541a5651bf64fbb28a",
        ),
        (
            8,
            "2351207d04fc16ade43ccab08600939c7c1fa70a5c0aaca76063d04c3228eaeb",
            "be2f5495c61cba1bb348a34948c004045e3bd4dae8f0fe82bf44d0da245a0600",
        ),
        (
            63,
            "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b",
            "bb1eb5d4afa793c1ebdd9fb08def6c36d10096986ae0cfe148cd101170ce37ae",
        ),
        (
            64,
            "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
            "ba8ced36f327700d213f120b1a207a3b8c04330528586f414d09f2f7d9ccb7e6",
        ),
        (
            65,
            "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
            "c0a4edefa2d2accb9277c371ac12fcdbb52988a86edc54f0716e1591b4326e72",
        ),
        (
            127,
            "d81293fda863f008c09e92fc382a81f5a0b4a1251cba1634016a0f86a6bd640d",
            "c64200ae7dfaf35577ac5a9521c47863fb71514a3bcad18819218b818de85818",
        ),
        (
            128,
            "f17e570564b26578c33bb7f44643f539624b05df1a76c81f30acd548c44b45ef",
            "b04fe15577457267ff3b6f3c947d93be581e7e3a4b018679125eaf86f6a628ec",
        ),
        (
            129,
            "683aaae9f3c5ba37eaaf072aed0f9e30bac0865137bae68b1fde4ca2aebdcb12",
            "d4a64dae6cdccbac1e5287f54f17c5f985105457c1a2ec1878ebd4b57e20d38f",
        ),
        (
            1023,
            "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11",
            "c951ecdf03288d0fcc96ee3413563d8a6d3589547f2c2fb36d9786470f1b9d6e",
        ),
        (
            1024,
            "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
            "75c46f6f3d9eb4f55ecaaee480db732e6c2105546f1e675003687c31719c7ba4",
        ),
        (
            1025,
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
            "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69",
        ),
        (
            2048,
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
            "879cf1fa2ea0e79126cb1063617a05b6ad9d0b696d0d757cf053439f60a99dd1",
        ),
        (
            2049,
            "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
            "9f29700902f7c86e514ddc4df1e3049f258b2472b6dd5267f61bf13983b78dd5",
        ),
        (
            3072,
            "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2",
            "044a0e7b172a312dc02a4c9a818c036ffa2776368d7f528268d2e6b5df191770",
        ),
        (
            3073,
            "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3",
            "68dede9bef00ba89e43f31a6825f4cf433389fedae75c04ee9f0cf16a427c95a",
        ),
        (
            4096,
            "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969",
            "befc660aea2f1718884cd8deb9902811d332f4fc4a38cf7c7300d597a081bfc0",
        ),
        (
            4097,
            "9b4052b38f1c5fc8b1f9ff7ac7b27cd242487b3d890d15c96a1c25b8aa0fb995",
            "00df940cd36bb9fa7cbbc3556744e0dbc8191401afe70520ba292ee3ca80abbc",
        ),
        (
            5120,
            "9cadc15fed8b5d854562b26a9536d9707cadeda9b143978f319ab34230535833",
            "2c493e48e9b9bf31e0553a22b23503c0a3388f035cece68eb438d22fa1943e20",
        ),
        (
            5121,
            "628bd2cb2004694adaab7bbd778a25df25c47b9d4155a55f8fbd79f2fe154cff",
            "6ccf1c34753e7a044db80798ecd0782a8f76f33563accaddbfbb2e0ea4b2d024",
        ),
        (
            6144,
            "3e2e5b74e048f3add6d21faab3f83aa44d3b2278afb83b80b3c35164ebeca205",
            "3d6b6d21281d0ade5b2b016ae4034c5dec10ca7e475f90f76eac7138e9bc8f1d",
        ),
        (
            6145,
            "f1323a8631446cc50536a9f705ee5cb619424d46887f3c376c695b70e0f0507f",
            "9ac301e9e39e45e3250a7e3b3df701aa0fb6889fbd80eeecf28dbc6300fbc539",
        ),
        (
            7168,
            "61da957ec2499a95d6b8023e2b0e604ec7f6b50e80a9678b89d2628e99ada77a",
            "b42835e40e9d4a7f42ad8cc04f85a963a76e18198377ed84adddeaecacc6f3fc",
        ),
        (
            7169,
            "a003fc7a51754a9b3c7fae0367ab3d782dccf28855a03d435f8cfe74605e7817",
            "ed9b1a922c046fdb3d423ae34e143b05ca1bf28b710432857bf738bcedbfa511",
        ),
        (
            8192,
            "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63",
            "dc9637c8845a770b4cbf76b8daec0eebf7dc2eac11498517f08d44c8fc00d58a",
        ),
        (
            8193,
            "bab6c09cb8ce8cf459261398d2e7aef35700bf488116ceb94a36d0f5f1b7bc3b",
            "954a2a75420c8d6547e3ba5b98d963e6fa6491addc8c023189cc519821b4a1f5",
        ),
        (
            16_384,
            "f875d6646de28985646f34ee13be9a576fd515f76b5b0a26bb324735041ddde4",
            "9e9fc4eb7cf081ea7c47d1807790ed211bfec56aa25bb7037784c13c4b707b0d",
        ),
        (
            31_744,
            "62b6960e1a44bcc1eb1a611a8d6235b6b4b78f32e7abc4fb4c6cdcce94895c47",
            "efa53b389ab67c593dba624d898d0f7353ab99e4ac9d42302ee64cbf9939a419",
        ),
        (
            102_400,
            "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085",
            "1c35d1a5811083fd7119f5d5d1ba027b4d01c0c6c49fb6ff2cf75393ea5db4a7",
        ),
    ];

    fn make_official_input(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect()
    }

    fn decode_hex_32(hex: &str) -> [u8; 32] {
        assert_eq!(hex.len(), 64);
        let bytes = hex.as_bytes();
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            let hi = hex_nibble(bytes[2 * i]);
            let lo = hex_nibble(bytes[2 * i + 1]);
            *slot = (hi << 4) | lo;
        }
        out
    }

    fn hex_nibble(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            other => panic!("invalid hex byte: {other}"),
        }
    }

    struct SplitMix64(u64);

    impl SplitMix64 {
        const fn new(seed: u64) -> Self {
            Self(seed)
        }

        const fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn fill_bytes(&mut self, buf: &mut [u8]) {
            for chunk in buf.chunks_mut(8) {
                let word = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&word[..chunk.len()]);
            }
        }
    }

    #[test]
    fn official_blake3_vectors_hash_and_keyed_hash() {
        for &(len, expected_hex, expected_keyed_hex) in OFFICIAL_VECTORS {
            let input = make_official_input(len);
            let expected = decode_hex_32(expected_hex);
            let expected_keyed = decode_hex_32(expected_keyed_hex);

            assert_eq!(
                blake3_hash(&input),
                expected,
                "runtime SIMD blake3_hash mismatch at len={len}"
            );
            assert_eq!(
                blake3_hash_with_level(Level::fallback(), &input),
                expected,
                "fallback blake3_hash mismatch at len={len}"
            );
            assert_eq!(
                blake3_keyed_hash(OFFICIAL_KEY, &input),
                expected_keyed,
                "runtime SIMD blake3_keyed_hash mismatch at len={len}"
            );
            assert_eq!(
                blake3_keyed_hash_with_level(Level::fallback(), OFFICIAL_KEY, &input),
                expected_keyed,
                "fallback blake3_keyed_hash mismatch at len={len}"
            );
        }
    }

    #[test]
    fn incremental_streaming_matches_single_shot_including_102401_bytes() {
        let lengths = [
            0, 1, 63, 64, 65, 1023, 1024, 1025, 8192, 8193, 16_384, 102_401,
        ];
        let step_sizes = [1, 7, 64, 255, 1024, 4097, 9000];

        for &len in &lengths {
            let input = make_official_input(len);
            let oneshot = blake3_hash(&input);
            let oneshot_fb = blake3_hash_with_level(Level::fallback(), &input);
            assert_eq!(oneshot, oneshot_fb, "SIMD/fallback mismatch at len={len}");

            let oneshot_keyed = blake3_keyed_hash(OFFICIAL_KEY, &input);
            let oneshot_keyed_fb =
                blake3_keyed_hash_with_level(Level::fallback(), OFFICIAL_KEY, &input);
            assert_eq!(
                oneshot_keyed, oneshot_keyed_fb,
                "keyed SIMD/fallback mismatch at len={len}"
            );

            for &step in &step_sizes {
                let mut h = Blake3Hasher::default();
                for slice in input.chunks(step) {
                    h.update(slice);
                }
                assert_eq!(
                    h.finalize(),
                    oneshot,
                    "streaming mismatch at len={len}, step={step}"
                );
                // finalize is non-destructive
                assert_eq!(h.finalize(), oneshot);

                let mut kh = Blake3Hasher::new_keyed(OFFICIAL_KEY);
                for slice in input.chunks(step) {
                    kh.update(slice);
                }
                assert_eq!(
                    kh.finalize(),
                    oneshot_keyed,
                    "keyed streaming mismatch at len={len}, step={step}"
                );
            }
        }
    }

    #[test]
    fn splitmix64_seeded_property_streaming_and_reset_equivalence() {
        let mut rng = SplitMix64::new(0xB1A3_E300_5EED_CAFE);
        let mut reused = Blake3Hasher::new();
        let mut reused_keyed = Blake3Hasher::new_keyed(OFFICIAL_KEY);

        for case in 0..48 {
            let len = match case % 6 {
                0 => usize::try_from(rng.next_u64() % 256).unwrap_or(0),
                1 => 1024 + usize::try_from(rng.next_u64() % 128).unwrap_or(0),
                2 => 8192 + usize::try_from(rng.next_u64() % 2048).unwrap_or(0),
                3 => 16_384 + usize::try_from(rng.next_u64() % 4096).unwrap_or(0),
                4 => 24_576 + usize::try_from(rng.next_u64() % 8192).unwrap_or(0),
                _ => usize::try_from(rng.next_u64() % 35_000).unwrap_or(0),
            };
            let mut data = vec![0u8; len];
            rng.fill_bytes(&mut data);

            let mut key = [0u8; 32];
            rng.fill_bytes(&mut key);

            let expected = blake3_hash_with_level(Level::fallback(), &data);
            assert_eq!(blake3_hash(&data), expected, "case={case} len={len}");

            let expected_keyed = blake3_keyed_hash_with_level(Level::fallback(), &key, &data);
            assert_eq!(
                blake3_keyed_hash(&key, &data),
                expected_keyed,
                "keyed case={case} len={len}"
            );

            // Random non-uniform streaming splits
            reused.reset();
            let mut offset = 0usize;
            while offset < data.len() {
                let take = 1 + usize::try_from(rng.next_u64() % 9001).unwrap_or(1);
                let end = (offset + take).min(data.len());
                reused.update(&data[offset..end]);
                offset = end;
            }
            assert_eq!(reused.finalize(), expected, "random split case={case}");

            reused_keyed.reset();
            reused_keyed.update(&data);
            assert_eq!(
                reused_keyed.finalize(),
                blake3_keyed_hash(OFFICIAL_KEY, &data),
                "reset keyed case={case}"
            );
        }
    }
}
