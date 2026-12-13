//! Deterministic Ed25519 signing/verification and BLAKE3 hashing.
//!
//! Deliberately uses zero `rand`/`getrandom` so contracts and delegates never
//! pull unsupported host RNG imports into WASM.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::canonical::{Hash32, PubKey, Sig64};

/// Supported signature algorithm tag for v1.0 (`Ed25519` strict RFC 8032).
pub const SIG_ALGO_ED25519: u8 = 0;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CryptoError {
    UnsupportedSigAlgo(u8),
    InvalidPublicKey,
    InvalidSignature,
}

/// Compute a 32-byte BLAKE3 digest.
pub fn blake3_hash(bytes: &[u8]) -> Hash32 {
    Hash32(*blake3::hash(bytes).as_bytes())
}

/// Derive a Freenet key `BLAKE3(BLAKE3(wasm) || params)`.
pub fn derive_freenet_key(wasm_bytes: &[u8], params_bytes: &[u8]) -> Hash32 {
    let code_hash = blake3_hash(wasm_bytes);
    let mut hasher = blake3::Hasher::new();
    hasher.update(code_hash.as_bytes());
    hasher.update(params_bytes);
    Hash32(*hasher.finalize().as_bytes())
}

/// Derive the Ed25519 public key from a 32-byte secret seed.
pub fn public_key_from_seed(seed: &[u8; 32]) -> PubKey {
    let sk = SigningKey::from_bytes(seed);
    PubKey(sk.verifying_key().to_bytes())
}

/// Deterministically sign `message` using a 32-byte Ed25519 seed.
pub fn sign_ed25519(seed: &[u8; 32], message: &[u8]) -> (PubKey, Sig64) {
    let sk = SigningKey::from_bytes(seed);
    let pk = PubKey(sk.verifying_key().to_bytes());
    let sig = sk.sign(message);
    (pk, Sig64(sig.to_bytes()))
}

/// Verify a signature strictly (rejects non-canonical / malleable signatures).
pub fn verify_signature(
    sig_algo: u8,
    pk: &PubKey,
    message: &[u8],
    sig: &Sig64,
) -> Result<(), CryptoError> {
    if sig_algo != SIG_ALGO_ED25519 {
        return Err(CryptoError::UnsupportedSigAlgo(sig_algo));
    }
    let vk = VerifyingKey::from_bytes(pk.as_bytes()).map_err(|_| CryptoError::InvalidPublicKey)?;
    let signature = Signature::from_bytes(sig.as_bytes());
    vk.verify_strict(message, &signature)
        .map_err(|_| CryptoError::InvalidSignature)
}
