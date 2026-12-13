//! Hybrid Post-Quantum EXIF encryption (`ML-KEM-768 + X25519 + XChaCha20-Poly1305`).
//!
//! Compiled only when the `pq-crypto` feature is enabled (used by `user-delegate`
//! and client/tools — never linked into public contracts).
//!
//! Deliberately zero `rand` / `getrandom` usage: all randomness (`master_seed`
//! and `ephemeral_entropy`) is supplied by the caller from a CSPRNG and
//! domain-separated via BLAKE3.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ml_kem::{
    array::Array, Decapsulate, DecapsulationKey768, EncapsulationKey768, KeyExport, Seed, B32,
};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use crate::canonical::{CanonicalWriter, Hash32};
use crate::media::{
    PqExifEnvelope, PqPublicKeyBundle, MAX_PQ_EXIF_ENVELOPE_BYTES, MLKEM768_CT_LEN,
    MLKEM768_EK_LEN, PQ_SCHEME_MLKEM768_X25519_XCHACHA20,
};

const KDF_CONTEXT: &str = "geolattice:pq-exif-hybrid:mlkem768-x25519-xchacha20poly1305:v1";

fn derive_subkeys(master_seed: &[u8; 32]) -> ([u8; 32], Seed) {
    let x25519_sk = blake3::derive_key("geolattice:pq-subkey:x25519:v1", master_seed);
    let d = blake3::derive_key("geolattice:pq-subkey:mlkem768-d:v1", master_seed);
    let z = blake3::derive_key("geolattice:pq-subkey:mlkem768-z:v1", master_seed);
    let mut mlkem_seed_bytes = [0u8; 64];
    mlkem_seed_bytes[..32].copy_from_slice(&d);
    mlkem_seed_bytes[32..].copy_from_slice(&z);
    (x25519_sk, Seed::from(mlkem_seed_bytes))
}

fn combine_hybrid_aead_key(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    x25519_eph_pk: &[u8; 32],
    x25519_recip_pk: &[u8; 32],
    mlkem_ct: &[u8],
    recipient_bundle_hash: &Hash32,
) -> [u8; 32] {
    let mut w = CanonicalWriter::with_domain(b"geolattice:pq-hybrid-ikm:v1");
    w.write_fixed(ss_mlkem);
    w.write_fixed(ss_x25519);
    w.write_fixed(x25519_eph_pk);
    w.write_fixed(x25519_recip_pk);
    w.write_bytes(mlkem_ct);
    w.write_fixed(recipient_bundle_hash.as_bytes());
    blake3::derive_key(KDF_CONTEXT, &w.into_bytes())
}

fn build_aad(blob_hash: &Hash32, recipient_bundle_hash: &Hash32, x25519_eph_pk: &[u8; 32]) -> Vec<u8> {
    let mut w = CanonicalWriter::with_domain(b"geolattice:pq-exif-aad:v1");
    w.write_u8(PQ_SCHEME_MLKEM768_X25519_XCHACHA20);
    w.write_fixed(blob_hash.as_bytes());
    w.write_fixed(recipient_bundle_hash.as_bytes());
    w.write_fixed(x25519_eph_pk);
    w.into_bytes()
}

/// Deterministically derive the recipient's `PqPublicKeyBundle` (`X25519` + `ML-KEM-768`)
/// from a 32-byte master seed.
pub fn pq_derive_public_bundle(master_seed: &[u8; 32]) -> PqPublicKeyBundle {
    let (x_sk_bytes, ml_seed) = derive_subkeys(master_seed);
    let x_sk = X25519StaticSecret::from(x_sk_bytes);
    let x_pk = X25519PublicKey::from(&x_sk);

    let dk = DecapsulationKey768::from_seed(ml_seed);
    let ek_bytes = dk.encapsulation_key().to_bytes();

    PqPublicKeyBundle {
        scheme: PQ_SCHEME_MLKEM768_X25519_XCHACHA20,
        x25519_pk: *x_pk.as_bytes(),
        mlkem768_ek: ek_bytes.as_slice().to_vec(),
    }
}

/// Seal `plaintext_exif` to `recipient` using `ML-KEM-768 + X25519 + XChaCha20-Poly1305`.
///
/// `ephemeral_entropy` MUST be 32 fresh bytes from a CSPRNG per encryption.
pub fn pq_seal_exif(
    recipient: &PqPublicKeyBundle,
    blob_hash: Hash32,
    plaintext_exif: &[u8],
    ephemeral_entropy: &[u8; 32],
) -> Result<PqExifEnvelope, &'static str> {
    if !recipient.is_valid_shape() {
        return Err("invalid recipient PqPublicKeyBundle");
    }
    if plaintext_exif.len() + 16 > MAX_PQ_EXIF_ENVELOPE_BYTES {
        return Err("plaintext EXIF exceeds 32 KiB limit");
    }

    let ek_arr: [u8; MLKEM768_EK_LEN] = recipient
        .mlkem768_ek
        .as_slice()
        .try_into()
        .map_err(|_| "invalid ML-KEM-768 ek length")?;
    let ek = EncapsulationKey768::new(&Array::from(ek_arr))
        .map_err(|_| "invalid ML-KEM-768 encapsulation key")?;

    // Domain-separate ephemeral randomness into independent ML-KEM coin, X25519 scalar, and XChaCha nonce.
    let mut eph_ikm = Vec::with_capacity(64);
    eph_ikm.extend_from_slice(ephemeral_entropy);
    eph_ikm.extend_from_slice(blob_hash.as_bytes());

    let mlkem_m = blake3::derive_key("geolattice:pq-eph:mlkem-m:v1", &eph_ikm);
    let x25519_eph_sk_bytes = blake3::derive_key("geolattice:pq-eph:x25519-sk:v1", &eph_ikm);
    let nonce_full = blake3::derive_key("geolattice:pq-eph:xchacha-nonce:v1", &eph_ikm);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_full[..24]);

    let (ml_ct, ss_mlkem) = ek.encapsulate_deterministic(&B32::from(mlkem_m));
    let ss_mlkem_bytes: [u8; 32] = ss_mlkem.as_slice().try_into().expect("32 bytes");

    let x_eph_sk = X25519StaticSecret::from(x25519_eph_sk_bytes);
    let x_eph_pk = X25519PublicKey::from(&x_eph_sk);
    let x_recip_pk = X25519PublicKey::from(recipient.x25519_pk);
    let ss_x25519 = x_eph_sk.diffie_hellman(&x_recip_pk);

    let bundle_hash = recipient.bundle_hash();
    let aead_key = combine_hybrid_aead_key(
        &ss_mlkem_bytes,
        ss_x25519.as_bytes(),
        x_eph_pk.as_bytes(),
        &recipient.x25519_pk,
        ml_ct.as_slice(),
        &bundle_hash,
    );

    let aad = build_aad(&blob_hash, &bundle_hash, x_eph_pk.as_bytes());
    let cipher = XChaCha20Poly1305::new((&aead_key).into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext_exif,
                aad: &aad,
            },
        )
        .map_err(|_| "XChaCha20-Poly1305 encryption failed")?;

    Ok(PqExifEnvelope {
        scheme: PQ_SCHEME_MLKEM768_X25519_XCHACHA20,
        blob_hash,
        recipient_bundle_hash: bundle_hash,
        x25519_ephemeral_pk: *x_eph_pk.as_bytes(),
        mlkem768_ct: ml_ct.as_slice().to_vec(),
        nonce,
        ciphertext,
    })
}

/// Open a `PqExifEnvelope` using the recipient's 32-byte master seed.
pub fn pq_open_exif(
    master_seed: &[u8; 32],
    envelope: &PqExifEnvelope,
) -> Result<Vec<u8>, &'static str> {
    if !envelope.is_valid_shape() {
        return Err("invalid PqExifEnvelope shape");
    }
    let bundle = pq_derive_public_bundle(master_seed);
    let bundle_hash = bundle.bundle_hash();
    if envelope.recipient_bundle_hash != bundle_hash {
        return Err("envelope recipient_bundle_hash does not match this key");
    }

    let (x_sk_bytes, ml_seed) = derive_subkeys(master_seed);
    let x_sk = X25519StaticSecret::from(x_sk_bytes);
    let dk = DecapsulationKey768::from_seed(ml_seed);

    let ct_arr: [u8; MLKEM768_CT_LEN] = envelope
        .mlkem768_ct
        .as_slice()
        .try_into()
        .map_err(|_| "invalid ML-KEM-768 ciphertext length")?;
    let ss_mlkem = dk.decapsulate(&Array::from(ct_arr));
    let ss_mlkem_bytes: [u8; 32] = ss_mlkem.as_slice().try_into().expect("32 bytes");

    let x_eph_pk = X25519PublicKey::from(envelope.x25519_ephemeral_pk);
    let ss_x25519 = x_sk.diffie_hellman(&x_eph_pk);

    let aead_key = combine_hybrid_aead_key(
        &ss_mlkem_bytes,
        ss_x25519.as_bytes(),
        &envelope.x25519_ephemeral_pk,
        &bundle.x25519_pk,
        &envelope.mlkem768_ct,
        &bundle_hash,
    );

    let aad = build_aad(
        &envelope.blob_hash,
        &bundle_hash,
        &envelope.x25519_ephemeral_pk,
    );
    let cipher = XChaCha20Poly1305::new((&aead_key).into());
    cipher
        .decrypt(
            XNonce::from_slice(&envelope.nonce),
            Payload {
                msg: &envelope.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| "AEAD authentication failed (tampered ciphertext or wrong key)")
}
