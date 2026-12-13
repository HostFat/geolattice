//! Media pipeline types, EXIF sanitization, content-addressed chunk limits,
//! `TilePointSummary` (for `TileIndexContract`), `AudioTranscriptRecord`,
//! `MediaManifestRecord`, and hybrid PQ EXIF wire structures.

use serde::{Deserialize, Serialize};

use crate::canonical::{CanonicalWriter, Hash32, LangCode, PubKey, Sig64};
use crate::crypto::verify_signature;
use crate::pow::{verify_pow, PowProof};
use crate::types::{Coord, H3Cell, MediaKind, MediaRef, PointHeader, SanitizedExif};

/// Maximum byte size of a single `DataChunk` or `ModelChunk` (`512 KiB`).
pub const MAX_MEDIA_CHUNK_BYTES: usize = 524_288;
/// Maximum byte size of a mandatory video `CoverFrame` (`64 KiB`).
pub const MAX_COVER_FRAME_BYTES: usize = 65_536;
/// Maximum byte size of a preserved C2PA manifest sidecar (`256 KiB`).
pub const MAX_C2PA_SIDECAR_BYTES: usize = 262_144;
/// Maximum byte size of a serialized `PqExifEnvelope` (`32 KiB`).
pub const MAX_PQ_EXIF_ENVELOPE_BYTES: usize = 32_768;
/// Maximum total size of a single media asset (`32 MiB` = 64 chunks × 512 KiB).
pub const MAX_MEDIA_TOTAL_BYTES: u32 = 33_554_432;
/// Maximum chunk count in a single `MediaManifestRecord`.
pub const MAX_MEDIA_CHUNKS: usize = 64;
/// Maximum video duration in milliseconds (`60 s`, spec: `30–60 s` on `is_event == true`).
pub const MAX_VIDEO_DURATION_MS: u32 = 60_000;
/// Maximum UTF-8 byte length of an on-device/manual audio transcript.
pub const MAX_AUDIO_TRANSCRIPT_BYTES: usize = 16_384;

/// Hybrid PQ EXIF encryption scheme id: `ML-KEM-768 + X25519 + XChaCha20-Poly1305`.
pub const PQ_SCHEME_MLKEM768_X25519_XCHACHA20: u8 = 1;
/// Exact FIPS 203 ML-KEM-768 encapsulation key length in bytes.
pub const MLKEM768_EK_LEN: usize = 1_184;
/// Exact FIPS 203 ML-KEM-768 ciphertext length in bytes.
pub const MLKEM768_CT_LEN: usize = 1_088;

/// Public hybrid PQ key bundle (`X25519` + `ML-KEM-768`) advertised by a recipient.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PqPublicKeyBundle {
    pub scheme: u8,
    #[serde(with = "fixed_32")]
    pub x25519_pk: [u8; 32],
    #[serde(with = "byte_vec")]
    pub mlkem768_ek: Vec<u8>,
}

impl PqPublicKeyBundle {
    pub fn is_valid_shape(&self) -> bool {
        self.scheme == PQ_SCHEME_MLKEM768_X25519_XCHACHA20
            && self.mlkem768_ek.len() == MLKEM768_EK_LEN
    }

    pub fn bundle_hash(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:pq-pub-bundle:v1");
        w.write_u8(self.scheme);
        w.write_fixed(&self.x25519_pk);
        w.write_bytes(&self.mlkem768_ek);
        w.hash_blake3()
    }
}

/// Opt-in encrypted full-EXIF sidecar envelope (`ML-KEM-768 + X25519 + XChaCha20-Poly1305`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PqExifEnvelope {
    pub scheme: u8,
    pub blob_hash: Hash32,
    pub recipient_bundle_hash: Hash32,
    #[serde(with = "fixed_32")]
    pub x25519_ephemeral_pk: [u8; 32],
    #[serde(with = "byte_vec")]
    pub mlkem768_ct: Vec<u8>,
    #[serde(with = "fixed_24")]
    pub nonce: [u8; 24],
    #[serde(with = "byte_vec")]
    pub ciphertext: Vec<u8>,
}

impl PqExifEnvelope {
    pub fn is_valid_shape(&self) -> bool {
        self.scheme == PQ_SCHEME_MLKEM768_X25519_XCHACHA20
            && self.mlkem768_ct.len() == MLKEM768_CT_LEN
            && self.ciphertext.len() >= 16 // Poly1305 auth tag
            && self.ciphertext.len() <= MAX_PQ_EXIF_ENVELOPE_BYTES
    }

    pub fn write_canonical(&self, w: &mut CanonicalWriter) {
        w.write_u8(self.scheme);
        w.write_fixed(self.blob_hash.as_bytes());
        w.write_fixed(self.recipient_bundle_hash.as_bytes());
        w.write_fixed(&self.x25519_ephemeral_pk);
        w.write_bytes(&self.mlkem768_ct);
        w.write_fixed(&self.nonce);
        w.write_bytes(&self.ciphertext);
    }

    pub fn envelope_hash(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:pq-exif-envelope:v1");
        self.write_canonical(&mut w);
        w.hash_blake3()
    }
}

/// Full unredacted EXIF payload (ONLY ever stored encrypted inside `PqExifEnvelope`
/// on explicit user opt-in; never published in cleartext).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FullExifMetadata {
    pub capture_ts_utc: Option<u64>,
    pub exact_coord: Option<Coord>,
    pub orientation: u8,
    pub camera_make: Option<String>,
    pub camera_model: Option<String>,
    pub software: Option<String>,
}

/// Deterministic public EXIF sanitizer: strips exact timestamp, exact GPS, and
/// device identifiers, emitting strictly the 3 allowed `SanitizedExif` fields.
pub fn sanitize_exif(full: &FullExifMetadata, coarse_cell: Option<H3Cell>) -> SanitizedExif {
    let capture_day_utc = full.capture_ts_utc.map(|ts| (ts / 86_400) as u32);
    let orientation = if (1..=8).contains(&full.orientation) {
        full.orientation
    } else {
        1
    };
    SanitizedExif {
        capture_day_utc,
        orientation,
        coarse_cell,
    }
}

/// Enforce GeoLattice media policy for a `MediaRef` attached to a point:
/// - `Video` allowed ONLY on `is_event == true`
/// - `Video` requires mandatory `cover_hash` (`CoverFrame <= 64 KB`)
/// - `Video` requires `duration_ms` in `1..=60_000` (max 60 s)
/// - `size_bytes` in `1..=32 MiB`
pub fn validate_media_ref_policy(m: &MediaRef, is_event: bool) -> Result<(), &'static str> {
    if m.size_bytes == 0 || m.size_bytes > MAX_MEDIA_TOTAL_BYTES {
        return Err("media size_bytes out of 1..=32MiB bounds");
    }
    if m.kind == MediaKind::Video {
        if !is_event {
            return Err("Video media is only allowed on is_event == true points");
        }
        if m.cover_hash.is_none() {
            return Err("Video media requires a mandatory cover_hash (CoverFrame <= 64 KB)");
        }
        match m.duration_ms {
            Some(d) if d > 0 && d <= MAX_VIDEO_DURATION_MS => {}
            _ => return Err("Video duration_ms must be within 1..=60000 ms"),
        }
    }
    Ok(())
}

/// Content-addressed chunk classification for `MediaChunkContract`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum MediaChunkKind {
    DataChunk = 0,
    CoverFrame = 1,
    C2paSidecar = 2,
    ModelChunk = 3,
}

impl MediaChunkKind {
    pub const fn max_bytes(self) -> usize {
        match self {
            Self::DataChunk => MAX_MEDIA_CHUNK_BYTES,
            Self::CoverFrame => MAX_COVER_FRAME_BYTES,
            Self::C2paSidecar => MAX_C2PA_SIDECAR_BYTES,
            Self::ModelChunk => MAX_MEDIA_CHUNK_BYTES,
        }
    }
}

/// Compute canonical `blob_hash` committing to the exact ordered list of chunk hashes.
pub fn compute_manifest_blob_hash(chunk_hashes: &[Hash32]) -> Hash32 {
    let mut w = CanonicalWriter::with_domain(b"geolattice:media-blob-root:v1");
    w.write_u32(chunk_hashes.len() as u32);
    for h in chunk_hashes {
        w.write_fixed(h.as_bytes());
    }
    w.hash_blake3()
}

/// Content-addressed media manifest stored in `MediaManifestContract`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MediaManifestRecord {
    pub blob_hash: Hash32,
    pub original_hash: Hash32,
    pub kind: MediaKind,
    pub mime_id: u16,
    pub total_size_bytes: u32,
    pub chunk_hashes: Vec<Hash32>,
    pub chunk_sizes: Vec<u32>,
    pub cover_hash: Option<Hash32>,
    pub exif_public: Option<SanitizedExif>,
    pub exif_encrypted: Option<PqExifEnvelope>,
    pub c2pa_sidecar_hash: Option<Hash32>,
    pub duration_ms: Option<u32>,
    pub uploader_pk: PubKey,
    pub pow: PowProof,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl MediaManifestRecord {
    pub fn pow_challenge(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:media-manifest-pow:v1");
        w.write_fixed(self.blob_hash.as_bytes());
        w.write_fixed(self.original_hash.as_bytes());
        w.write_u8(self.kind as u8);
        w.write_u16(self.mime_id);
        w.write_u32(self.total_size_bytes);
        w.write_u32(self.chunk_hashes.len() as u32);
        for (h, &sz) in self.chunk_hashes.iter().zip(self.chunk_sizes.iter()) {
            w.write_fixed(h.as_bytes());
            w.write_u32(sz);
        }
        w.write_opt_fixed(self.cover_hash.as_ref().map(|h| h.as_bytes()));
        match &self.exif_public {
            None => w.write_u8(0),
            Some(ex) => {
                w.write_u8(1);
                ex.write_canonical(&mut w);
            }
        }
        w.write_opt_fixed(
            self.exif_encrypted
                .as_ref()
                .map(|e| e.envelope_hash().0)
                .as_ref(),
        );
        w.write_opt_fixed(self.c2pa_sidecar_hash.as_ref().map(|h| h.as_bytes()));
        w.write_opt_u32(self.duration_ms);
        w.write_fixed(self.uploader_pk.as_bytes());
        w.hash_blake3()
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:media-manifest:v1");
        w.write_fixed(self.pow_challenge().as_bytes());
        self.pow.write_canonical(&mut w);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn manifest_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:media-manifest-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.sig.as_bytes());
        w.hash_blake3()
    }

    pub fn verify_self(&self, expected_blob_hash: &Hash32, min_pow_q8: u16) -> Result<(), &'static str> {
        if &self.blob_hash != expected_blob_hash {
            return Err("manifest blob_hash mismatch");
        }
        if self.chunk_hashes.is_empty()
            || self.chunk_hashes.len() > MAX_MEDIA_CHUNKS
            || self.chunk_hashes.len() != self.chunk_sizes.len()
        {
            return Err("manifest chunk list out of 1..=64 bounds or length mismatch");
        }
        let mut sum: u64 = 0;
        for &sz in &self.chunk_sizes {
            if sz == 0 || (sz as usize) > MAX_MEDIA_CHUNK_BYTES {
                return Err("manifest chunk size out of 1..=512KiB bounds");
            }
            sum += sz as u64;
        }
        if sum != self.total_size_bytes as u64 || self.total_size_bytes > MAX_MEDIA_TOTAL_BYTES {
            return Err("manifest total_size_bytes mismatch or exceeds 32MiB");
        }
        if compute_manifest_blob_hash(&self.chunk_hashes) != self.blob_hash {
            return Err("manifest blob_hash does not match chunk_hashes root");
        }
        if self.kind == MediaKind::Video {
            if self.cover_hash.is_none() {
                return Err("Video manifest requires cover_hash");
            }
            match self.duration_ms {
                Some(d) if d > 0 && d <= MAX_VIDEO_DURATION_MS => {}
                _ => return Err("Video manifest duration_ms out of 1..=60000 ms"),
            }
        }
        if let Some(env) = &self.exif_encrypted {
            if !env.is_valid_shape() || env.blob_hash != self.blob_hash {
                return Err("invalid or mismatched PqExifEnvelope");
            }
        }
        if !verify_pow(&self.pow_challenge(), &self.pow, min_pow_q8) {
            return Err("insufficient media manifest PoW");
        }
        verify_signature(
            self.sig_algo,
            &self.uploader_pk,
            &self.signing_bytes(),
            &self.sig,
        )
        .map_err(|_| "invalid media manifest signature")
    }
}

/// On-device (lazy `ModelChunk`) or manual audio transcript attached to a `PointContract`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum TranscriptSource {
    Manual = 0,
    OnDeviceModel = 1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AudioTranscriptRecord {
    pub layer_id: Hash32,
    pub point_id: Hash32,
    pub audio_blob_hash: Hash32,
    pub lang: LangCode,
    pub source: TranscriptSource,
    pub model_manifest_hash: Option<Hash32>,
    pub text: String,
    pub declared_day: u32,
    pub author_pk: PubKey,
    pub pow: PowProof,
    pub sig_algo: u8,
    pub sig: Sig64,
}

impl AudioTranscriptRecord {
    pub fn pow_challenge(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:audio-transcript-pow:v1");
        w.write_fixed(self.layer_id.as_bytes());
        w.write_fixed(self.point_id.as_bytes());
        w.write_fixed(self.audio_blob_hash.as_bytes());
        w.write_fixed(self.lang.as_bytes());
        w.write_u8(self.source as u8);
        w.write_opt_fixed(self.model_manifest_hash.as_ref().map(|h| h.as_bytes()));
        w.write_str(&self.text);
        w.write_u32(self.declared_day);
        w.write_fixed(self.author_pk.as_bytes());
        w.hash_blake3()
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:audio-transcript:v1");
        w.write_fixed(self.pow_challenge().as_bytes());
        self.pow.write_canonical(&mut w);
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn transcript_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:audio-transcript-id:v1");
        w.write_bytes(&self.signing_bytes());
        w.write_fixed(self.sig.as_bytes());
        w.hash_blake3()
    }

    pub fn verify_self(
        &self,
        expected_layer_id: &Hash32,
        expected_point_id: &Hash32,
        min_pow_q8: u16,
    ) -> Result<(), &'static str> {
        if &self.layer_id != expected_layer_id || &self.point_id != expected_point_id {
            return Err("transcript layer/point mismatch");
        }
        if self.text.is_empty() || self.text.len() > MAX_AUDIO_TRANSCRIPT_BYTES {
            return Err("transcript text empty or exceeds 16 KiB");
        }
        if self.source == TranscriptSource::OnDeviceModel && self.model_manifest_hash.is_none() {
            return Err("OnDeviceModel transcript requires model_manifest_hash");
        }
        if !verify_pow(&self.pow_challenge(), &self.pow, min_pow_q8) {
            return Err("insufficient transcript PoW");
        }
        verify_signature(
            self.sig_algo,
            &self.author_pk,
            &self.signing_bytes(),
            &self.sig,
        )
        .map_err(|_| "invalid transcript signature")
    }
}

/// Compact index entry stored in `TileIndexContract` for `Heavy` layers so map
/// view never downloads full point bodies or video frames.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TilePointSummary {
    pub header: PointHeader,
    pub centroid: Coord,
    pub geom_bit: u8,
    pub media_count: u8,
    pub has_video: bool,
    pub cover_hash: Option<Hash32>,
    pub sig_algo: u8,
    pub index_sig: Sig64,
}

impl TilePointSummary {
    pub fn point_id(&self) -> Hash32 {
        self.header.header_hash()
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = CanonicalWriter::with_domain(b"geolattice:tile-summary:v1");
        w.write_fixed(self.header.header_hash().as_bytes());
        self.centroid.write_canonical(&mut w);
        w.write_u8(self.geom_bit);
        w.write_u8(self.media_count);
        w.write_bool(self.has_video);
        w.write_opt_fixed(self.cover_hash.as_ref().map(|h| h.as_bytes()));
        w.write_u8(self.sig_algo);
        w.into_bytes()
    }

    pub fn verify_self(
        &self,
        expected_layer_id: &Hash32,
        min_point_pow_q8: u16,
    ) -> Result<(), &'static str> {
        if &self.header.layer_id != expected_layer_id {
            return Err("tile summary layer_id mismatch");
        }
        if !self.centroid.is_valid() {
            return Err("invalid centroid coordinate");
        }
        if !matches!(self.geom_bit, 1 | 2 | 4) {
            return Err("invalid geom_bit");
        }
        if self.has_video && self.cover_hash.is_none() {
            return Err("video tile summary requires cover_hash");
        }
        self.header.verify_offline(min_point_pow_q8)?;
        verify_signature(
            self.sig_algo,
            &self.header.author_pk,
            &self.signing_bytes(),
            &self.index_sig,
        )
        .map_err(|_| "invalid tile summary signature")
    }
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

mod fixed_24 {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 24], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 24], D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = [u8; 24];
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "24 bytes")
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
