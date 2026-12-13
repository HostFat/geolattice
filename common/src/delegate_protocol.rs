//! Typed CBOR wire protocol between GeoLattice clients/UI and
//! `delegates/user-delegate`.
//!
//! Phase 1 covers Ed25519 key custody, canonical payload signing, and
//! `freenet-migrate` secret export. Phase 6 adds hybrid PQ EXIF encryption.

use serde::{Deserialize, Serialize};

use crate::canonical::{Hash32, PubKey, Sig64};
use crate::media::{PqExifEnvelope, PqPublicKeyBundle};

/// Root prefix scoping ALL GeoLattice secrets (`ed25519` + `pq-exif`) for forward export.
pub const DELEGATE_ROOT_SECRET_PREFIX: &[u8] = b"geolattice:";

/// Prefix scoping Ed25519 signing keys inside the delegate secret store (preserved from v0.1).
pub const DELEGATE_SECRET_PREFIX: &[u8] = b"geolattice:ed25519:v1:";

/// Prefix scoping hybrid PQ EXIF encryption master seeds inside the delegate secret store (v0.2).
pub const DELEGATE_PQ_SECRET_PREFIX: &[u8] = b"geolattice:pq-exif:v1:";

/// Prefix scoping durable per-app workspace state stored inside the delegate (survives Freenet sandbox reloads).
pub const DELEGATE_APP_STATE_PREFIX: &[u8] = b"geolattice:app:v1:";

/// Maximum serialized app state payload per slot (128 KiB).
pub const MAX_APP_STATE_BYTES: usize = 128 * 1024;

/// Maximum number of Ed25519 identities held by one user delegate (keeps
/// hosted-node secret footprint small and well below `HOST_ENUMERATION_CAP`).
pub const MAX_DELEGATE_KEYS: usize = 32;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KeyInfo {
    pub alias: String,
    pub public_key: PubKey,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DelegateCommand {
    /// Store a newly derived Ed25519 key from client-supplied entropy (32 B).
    /// Fails if `alias` already exists (never silently clobbers a key!).
    CreateKey {
        alias: String,
        #[serde(with = "fixed_32")]
        seed_entropy: [u8; 32],
    },
    /// Import an explicit 32-byte Ed25519 seed (used by migration/backup).
    ImportKey {
        alias: String,
        #[serde(with = "fixed_32")]
        secret_seed: [u8; 32],
        overwrite: bool,
    },
    /// Query public key for an alias.
    GetPublicKey { alias: String },
    /// List all stored aliases and their public keys.
    ListKeys,
    /// Sign `payload` with the Ed25519 key stored under `alias`.
    /// `payload` MUST already start with a valid `geolattice:` canonical domain tag.
    SignPayload {
        alias: String,
        #[serde(with = "byte_vec")]
        payload: Vec<u8>,
    },
    /// Export all GeoLattice-scoped secrets for forward migration to a
    /// successor delegate via `freenet_migrate::handle_export_request`.
    ExportSecrets { source_generation: u32 },
    /// Create a hybrid PQ EXIF encryption keypair (`ML-KEM-768 + X25519`) under `alias`.
    CreatePqKey {
        alias: String,
        #[serde(with = "fixed_32")]
        seed_entropy: [u8; 32],
    },
    /// Retrieve the public `PqPublicKeyBundle` for `alias`.
    GetPqPublicKey { alias: String },
    /// Encrypt full EXIF bytes to `recipient_bundle` using `ML-KEM-768 + X25519 + XChaCha20-Poly1305`.
    SealExif {
        recipient_bundle: PqPublicKeyBundle,
        blob_hash: Hash32,
        #[serde(with = "byte_vec")]
        plaintext_exif: Vec<u8>,
        #[serde(with = "fixed_32")]
        ephemeral_entropy: [u8; 32],
    },
    /// Decrypt a `PqExifEnvelope` using the PQ key stored under `alias`.
    OpenExif {
        alias: String,
        envelope: PqExifEnvelope,
    },
    /// Persist opaque app workspace bytes (e.g. published contract IDs & layer index) in durable delegate storage.
    PutAppState {
        slot: String,
        #[serde(with = "byte_vec")]
        data: Vec<u8>,
    },
    /// Retrieve persisted app workspace bytes from durable delegate storage.
    GetAppState { slot: String },
    /// Explicit user-requested backup export of an Ed25519 seed (guarded by `OriginPolicy::SameWebApp`).
    ExportKeySeed { alias: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DelegateReply {
    PublicKey(PubKey),
    MaybePublicKey(Option<PubKey>),
    Keys(Vec<KeyInfo>),
    Signature { public_key: PubKey, signature: Sig64 },
    PqPublicKey(PqPublicKeyBundle),
    MaybePqPublicKey(Option<PqPublicKeyBundle>),
    PqExifSealed(PqExifEnvelope),
    PqExifOpened(#[serde(with = "byte_vec")] Vec<u8>),
    AppStateStored { slot: String, bytes: u32 },
    AppState {
        slot: String,
        #[serde(with = "opt_byte_vec")]
        data: Option<Vec<u8>>,
    },
    ExportedKeySeed {
        alias: String,
        #[serde(with = "fixed_32")]
        secret_seed: [u8; 32],
    },
    Error(String),
}

mod fixed_32 {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = [u8; 32];
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "32 bytes")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
            }
        }
        d.deserialize_byte_buf(V)
    }
}

mod byte_vec {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "byte string")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(v.to_vec())
            }
            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                Ok(v)
            }
        }
        d.deserialize_byte_buf(V)
    }
}

mod opt_byte_vec {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            None => s.serialize_none(),
            Some(b) => s.serialize_some(&SliceSer(b)),
        }
    }

    struct SliceSer<'a>(&'a [u8]);
    impl serde::Serialize for SliceSer<'_> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_bytes(self.0)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        struct OptV;
        impl<'de> serde::de::Visitor<'de> for OptV {
            type Value = Option<Vec<u8>>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "optional bytes")
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_some<De: Deserializer<'de>>(self, de: De) -> Result<Self::Value, De::Error> {
                struct BytesV;
                impl<'de> serde::de::Visitor<'de> for BytesV {
                    type Value = Vec<u8>;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        write!(f, "bytes")
                    }
                    fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                        Ok(v.to_vec())
                    }
                    fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                        Ok(v)
                    }
                }
                de.deserialize_byte_buf(BytesV).map(Some)
            }
        }
        d.deserialize_option(OptV)
    }
}
