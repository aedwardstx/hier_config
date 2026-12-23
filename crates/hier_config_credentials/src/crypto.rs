//! Pluggable cryptographic backend (`SecretCryptoProvider`) and pure-Rust
//! [`LocalKeyedProvider`] implementing:
//! - **Keyed HMAC-SHA256 (RFC 2104)** with version-bound subkey derivation for
//!   equality-preserving `$HC_HMAC$v<N>:<hex>` tokenization.
//! - **Authenticated Encryption (RFC 8439 `ChaCha20` + HMAC-SHA256 Encrypt-then-MAC)**
//!   with HKDF-style independent `enc_key` / `mac_key` subkeys, 12-byte CSPRNG
//!   nonces (`getrandom`), domain-separated AAD binding `(version, nonce, ciphertext)`,
//!   and constant-time MAC verification for `$HC_ENC$v<N>:<nonce>:<ct+tag>`.
//! - **Multi-version [`Keyring`] rotation**: seals with `current_version`,
//!   decrypts any registered historical or current version, and zeroizes key
//!   material on drop (`#![forbid(unsafe_code)]`).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{Ordering, compiler_fence};

use sha2::{Digest, Sha256};

use super::tokens::{format_enc_token, format_hmac_token, parse_enc_token};

const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const HMAC_TOKEN_BYTES: usize = 16;

/// Errors returned by credential cryptographic operations.
///
/// Never contains raw secret values or key material in `Debug` or `Display`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// Requested key version is not present in the configured keyring.
    UnknownKeyVersion(u32),
    /// Provided key material or version identifier is invalid.
    InvalidKeyMaterial(&'static str),
    /// Encrypted token is syntactically malformed or truncated.
    InvalidCiphertext,
    /// AEAD authentication tag verification failed (tampering or wrong key).
    AuthenticationFailed,
    /// OS CSPRNG failed to generate a random nonce.
    RandomGenerationFailed,
    /// Operation requires a configured crypto provider / keyring, which is absent.
    ProviderUnavailable(&'static str),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownKeyVersion(v) => write!(f, "unknown credential key version v{v}"),
            Self::InvalidKeyMaterial(reason) => write!(f, "invalid key material: {reason}"),
            Self::InvalidCiphertext => f.write_str("malformed encrypted credential token"),
            Self::AuthenticationFailed => {
                f.write_str("credential authentication failed: ciphertext tampered or wrong key")
            }
            Self::RandomGenerationFailed => f.write_str("failed to generate CSPRNG nonce"),
            Self::ProviderUnavailable(reason) => {
                write!(f, "credential crypto provider unavailable: {reason}")
            }
        }
    }
}

impl std::error::Error for CryptoError {}

/// 256-bit symmetric key material that redacts itself in `Debug` and overwrites
/// its buffer with zeros on `Drop`.
#[derive(Clone)]
pub struct KeyMaterial([u8; 32]);

impl KeyMaterial {
    /// Constructs [`KeyMaterial`] from a 32-byte key array.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parses [`KeyMaterial`] from a 64-character hexadecimal string.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKeyMaterial`] if the string is not 64 valid hex digits.
    pub fn from_hex(hex: &str) -> Result<Self, CryptoError> {
        let trimmed = hex.trim();
        if trimmed.len() != 64 || !trimmed.is_ascii() {
            return Err(CryptoError::InvalidKeyMaterial(
                "expected 64 hexadecimal characters (32 bytes)",
            ));
        }
        let mut bytes = [0u8; 32];
        for (i, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let hi = decode_hex_nibble(chunk[0])
                .ok_or(CryptoError::InvalidKeyMaterial("invalid hex character"))?;
            let lo = decode_hex_nibble(chunk[1])
                .ok_or(CryptoError::InvalidKeyMaterial("invalid hex character"))?;
            bytes[i] = (hi << 4) | lo;
        }
        Ok(Self(bytes))
    }

    /// Derives a 32-byte key from a passphrase and domain salt using SHA-256.
    pub fn derive_from_passphrase(passphrase: &[u8], salt: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"hier_config:key_derive:v1:");
        hasher.update(salt);
        hasher.update(b":");
        hasher.update(passphrase);
        let digest = hasher.finalize();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&digest);
        Self(bytes)
    }

    const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyMaterial(<REDACTED>)")
    }
}

impl Drop for KeyMaterial {
    fn drop(&mut self) {
        self.0.fill(0);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Versioned keyring supporting non-disruptive key rotation.
///
/// New HMACs and ciphertexts are always sealed with `current_version`, while
/// decryption accepts any version registered in the keyring.
#[derive(Clone)]
pub struct Keyring {
    current_version: u32,
    keys: BTreeMap<u32, KeyMaterial>,
}

impl Keyring {
    /// Creates a new [`Keyring`] with an initial active key version (`>= 1`).
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKeyMaterial`] if `current_version == 0`.
    pub fn new(current_version: u32, key: KeyMaterial) -> Result<Self, CryptoError> {
        if current_version == 0 {
            return Err(CryptoError::InvalidKeyMaterial("key version must be >= 1"));
        }
        let mut keys = BTreeMap::new();
        keys.insert(current_version, key);
        Ok(Self {
            current_version,
            keys,
        })
    }

    /// Registers an additional (e.g. historical) key version for decryption
    /// during rotation without changing `current_version`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKeyMaterial`] if `version == 0`.
    pub fn with_key(mut self, version: u32, key: KeyMaterial) -> Result<Self, CryptoError> {
        if version == 0 {
            return Err(CryptoError::InvalidKeyMaterial("key version must be >= 1"));
        }
        self.keys.insert(version, key);
        Ok(self)
    }

    /// Rotates the active sealing key to `new_version`, retaining all previous
    /// versions so previously encrypted `$HC_ENC$` tokens remain decryptable.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKeyMaterial`] if `new_version <= current_version`.
    pub fn rotate(&mut self, new_version: u32, new_key: KeyMaterial) -> Result<(), CryptoError> {
        if new_version <= self.current_version {
            return Err(CryptoError::InvalidKeyMaterial(
                "rotated key version must be strictly greater than current version",
            ));
        }
        self.keys.insert(new_version, new_key);
        self.current_version = new_version;
        Ok(())
    }

    /// Active key version used for sealing new HMACs and ciphertexts.
    pub const fn current_version(&self) -> u32 {
        self.current_version
    }

    /// Sorted list of all key versions available in this keyring.
    pub fn versions(&self) -> Vec<u32> {
        self.keys.keys().copied().collect()
    }

    fn get(&self, version: u32) -> Result<&KeyMaterial, CryptoError> {
        self.keys
            .get(&version)
            .ok_or(CryptoError::UnknownKeyVersion(version))
    }
}

impl fmt::Debug for Keyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keyring")
            .field("current_version", &self.current_version)
            .field("versions", &self.versions())
            .finish_non_exhaustive()
    }
}

/// Pluggable batched cryptographic provider for credential tokenization and
/// authenticated encryption (local keyring, KMS, or Vault Transit).
pub trait SecretCryptoProvider: Send + Sync + fmt::Debug {
    /// Active key version stamped onto newly emitted tokens.
    fn current_key_version(&self) -> u32;

    /// Computes keyed, equality-preserving `$HC_HMAC$v<N>:<hex>` tokens for a
    /// batch of canonical secret byte slices.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError`] if the key or backend is unavailable.
    fn hmac_batch(&self, canonical_secrets: &[&[u8]]) -> Result<Vec<String>, CryptoError>;

    /// Encrypts a batch of raw secret byte slices into reversible
    /// `$HC_ENC$v<N>:<b64url_nonce>:<b64url_ct_tag>` tokens.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError`] if RNG or key access fails.
    fn encrypt_batch(&self, plaintexts: &[&[u8]]) -> Result<Vec<String>, CryptoError>;

    /// Decrypts and authenticates a batch of `$HC_ENC$v<N>:...` tokens.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::AuthenticationFailed`] on tamper or key mismatch,
    /// [`CryptoError::UnknownKeyVersion`] if the token's key version is missing,
    /// or [`CryptoError::InvalidCiphertext`] if malformed.
    fn decrypt_batch(&self, tokens: &[&str]) -> Result<Vec<Vec<u8>>, CryptoError>;
}

/// Pure-Rust local keyed provider backed by a versioned [`Keyring`].
#[derive(Debug, Clone)]
pub struct LocalKeyedProvider {
    keyring: Keyring,
}

impl LocalKeyedProvider {
    /// Creates a new [`LocalKeyedProvider`] from a versioned [`Keyring`].
    pub const fn new(keyring: Keyring) -> Self {
        Self { keyring }
    }

    /// Creates a single-version (`v1`) [`LocalKeyedProvider`] from a 32-byte key.
    ///
    /// # Panics
    ///
    /// Never panics (`v1 >= 1` is always valid).
    pub fn from_single_key(key: KeyMaterial) -> Self {
        let keyring = Keyring::new(1, key).expect("key version 1 is always valid");
        Self { keyring }
    }

    /// Returns a reference to the underlying [`Keyring`].
    pub const fn keyring(&self) -> &Keyring {
        &self.keyring
    }
}

impl SecretCryptoProvider for LocalKeyedProvider {
    fn current_key_version(&self) -> u32 {
        self.keyring.current_version()
    }

    fn hmac_batch(&self, canonical_secrets: &[&[u8]]) -> Result<Vec<String>, CryptoError> {
        let version = self.keyring.current_version();
        let master = self.keyring.get(version)?;
        let subkey = derive_subkey(master.as_bytes(), b"hier_config:hmac:v1", version);

        let mut out = Vec::with_capacity(canonical_secrets.len());
        for secret in canonical_secrets {
            let mac = hmac_sha256(&subkey, secret);
            out.push(format_hmac_token(version, &mac[..HMAC_TOKEN_BYTES]));
        }
        Ok(out)
    }

    fn encrypt_batch(&self, plaintexts: &[&[u8]]) -> Result<Vec<String>, CryptoError> {
        let version = self.keyring.current_version();
        let master = self.keyring.get(version)?;
        let enc_key = derive_subkey(master.as_bytes(), b"hier_config:aead-enc:v1", version);
        let mac_key = derive_subkey(master.as_bytes(), b"hier_config:aead-mac:v1", version);

        let mut out = Vec::with_capacity(plaintexts.len());
        for plaintext in plaintexts {
            let mut nonce = [0u8; NONCE_LEN];
            getrandom::fill(&mut nonce).map_err(|_| CryptoError::RandomGenerationFailed)?;

            let mut ciphertext = plaintext.to_vec();
            chacha20_xor(&enc_key, &nonce, 1, &mut ciphertext);

            let tag = compute_aead_tag(&mac_key, version, &nonce, &ciphertext);
            let mut ct_and_tag = Vec::with_capacity(ciphertext.len() + TAG_LEN);
            ct_and_tag.extend_from_slice(&ciphertext);
            ct_and_tag.extend_from_slice(&tag);

            let nonce_b64 = b64url_encode(&nonce);
            let ct_tag_b64 = b64url_encode(&ct_and_tag);
            out.push(format_enc_token(version, &nonce_b64, &ct_tag_b64));
        }
        Ok(out)
    }

    fn decrypt_batch(&self, tokens: &[&str]) -> Result<Vec<Vec<u8>>, CryptoError> {
        let mut out = Vec::with_capacity(tokens.len());
        for token in tokens {
            let parsed = parse_enc_token(token).ok_or(CryptoError::InvalidCiphertext)?;
            let master = self.keyring.get(parsed.key_version)?;
            let enc_key = derive_subkey(
                master.as_bytes(),
                b"hier_config:aead-enc:v1",
                parsed.key_version,
            );
            let mac_key = derive_subkey(
                master.as_bytes(),
                b"hier_config:aead-mac:v1",
                parsed.key_version,
            );

            let nonce_bytes =
                b64url_decode(&parsed.nonce_b64).ok_or(CryptoError::InvalidCiphertext)?;
            if nonce_bytes.len() != NONCE_LEN {
                return Err(CryptoError::InvalidCiphertext);
            }
            let mut nonce = [0u8; NONCE_LEN];
            nonce.copy_from_slice(&nonce_bytes);

            let ct_and_tag =
                b64url_decode(&parsed.ciphertext_tag_b64).ok_or(CryptoError::InvalidCiphertext)?;
            if ct_and_tag.len() < TAG_LEN {
                return Err(CryptoError::InvalidCiphertext);
            }
            let split = ct_and_tag.len() - TAG_LEN;
            let (ciphertext, provided_tag) = ct_and_tag.split_at(split);

            let expected_tag = compute_aead_tag(&mac_key, parsed.key_version, &nonce, ciphertext);
            if !constant_time_eq(&expected_tag, provided_tag) {
                return Err(CryptoError::AuthenticationFailed);
            }

            let mut plaintext = ciphertext.to_vec();
            chacha20_xor(&enc_key, &nonce, 1, &mut plaintext);
            out.push(plaintext);
        }
        Ok(out)
    }
}

fn derive_subkey(master: &[u8; 32], domain: &[u8], version: u32) -> [u8; 32] {
    let mut info = Vec::with_capacity(domain.len() + 5);
    info.extend_from_slice(domain);
    info.push(b':');
    info.extend_from_slice(&version.to_be_bytes());
    hmac_sha256(master, &info)
}

fn compute_aead_tag(
    mac_key: &[u8; 32],
    version: u32,
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
) -> [u8; TAG_LEN] {
    let mut msg = Vec::with_capacity(24 + 4 + NONCE_LEN + ciphertext.len());
    msg.extend_from_slice(b"hier_config:aead-aad:v1:");
    msg.extend_from_slice(&version.to_be_bytes());
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(ciphertext);
    let full = hmac_sha256(mac_key, &msg);
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&full[..TAG_LEN]);
    tag
}

/// Lowercase hex encoding of `bytes`.
fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

/// Lowercase hex SHA-256 digest of `data` (evidence-bundle content addressing).
pub fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&Sha256::digest(data))
}

/// Detached lowercase-hex HMAC-SHA256 tag over `data` keyed by `key`, with
/// domain separation by `context` (for example `b"segmentation-evidence:v1"`).
pub fn hmac_sha256_hex(key: &KeyMaterial, context: &[u8], data: &[u8]) -> String {
    let mut msg = Vec::with_capacity(context.len() + 1 + data.len());
    msg.extend_from_slice(context);
    msg.push(0);
    msg.extend_from_slice(data);
    hex_lower(&hmac_sha256(&key.0, &msg))
}

/// Verifies a detached [`hmac_sha256_hex`] tag in constant time.
pub fn verify_hmac_sha256_hex(key: &KeyMaterial, context: &[u8], data: &[u8], tag: &str) -> bool {
    let expected = hmac_sha256_hex(key, context, data);
    constant_time_eq(
        expected.as_bytes(),
        tag.trim().to_ascii_lowercase().as_bytes(),
    )
}

/// Standard RFC 2104 HMAC-SHA256.
pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let outer_hash = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_hash);
    out
}

/// Constant-time byte-slice equality check (prevents MAC timing side-channels).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Pure-Rust RFC 8439 `ChaCha20` stream cipher XOR.
fn chacha20_xor(key: &[u8; 32], nonce: &[u8; NONCE_LEN], initial_counter: u32, data: &mut [u8]) {
    let mut counter = initial_counter;
    for chunk in data.chunks_mut(64) {
        let keystream = chacha20_block(key, counter, nonce);
        for (dst, &ks) in chunk.iter_mut().zip(keystream.iter()) {
            *dst ^= ks;
        }
        counter = counter.wrapping_add(1);
    }
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; NONCE_LEN]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;

    for i in 0..8 {
        state[4 + i] =
            u32::from_le_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    }
    state[12] = counter;
    state[13] = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    state[14] = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
    state[15] = u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);

    let mut working = state;
    for _ in 0..10 {
        // Column rounds
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal rounds
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(state[i]).to_le_bytes();
        out[4 * i..4 * i + 4].copy_from_slice(&word);
    }
    out
}

const fn quarter_round(
    state: &mut [u32; 16],
    idx_a: usize,
    idx_b: usize,
    idx_c: usize,
    idx_d: usize,
) {
    state[idx_a] = state[idx_a].wrapping_add(state[idx_b]);
    state[idx_d] ^= state[idx_a];
    state[idx_d] = state[idx_d].rotate_left(16);

    state[idx_c] = state[idx_c].wrapping_add(state[idx_d]);
    state[idx_b] ^= state[idx_c];
    state[idx_b] = state[idx_b].rotate_left(12);

    state[idx_a] = state[idx_a].wrapping_add(state[idx_b]);
    state[idx_d] ^= state[idx_a];
    state[idx_d] = state[idx_d].rotate_left(8);

    state[idx_c] = state[idx_c].wrapping_add(state[idx_d]);
    state[idx_b] ^= state[idx_c];
    state[idx_b] = state[idx_b].rotate_left(7);
}

const B64URL_ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64URL_ALPHA[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHA[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64URL_ALPHA[((triple >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(B64URL_ALPHA[(triple & 0x3f) as usize] as char);
        }
    }
    out
}

fn b64url_decode(input: &str) -> Option<Vec<u8>> {
    if input.len() % 4 == 1 {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    for chunk in bytes.chunks(4) {
        let v0 = u32::from(b64url_val(chunk[0])?);
        let v1 = u32::from(b64url_val(chunk[1])?);
        let v2 = if chunk.len() > 2 {
            u32::from(b64url_val(chunk[2])?)
        } else {
            0
        };
        let v3 = if chunk.len() > 3 {
            u32::from(b64url_val(chunk[3])?)
        } else {
            0
        };
        let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((triple >> 16) & 0xff) as u8);
        if chunk.len() > 2 {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if chunk.len() > 3 {
            out.push((triple & 0xff) as u8);
        }
    }
    Some(out)
}

const fn b64url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
