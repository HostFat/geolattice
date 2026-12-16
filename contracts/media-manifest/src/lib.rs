//! `MediaManifestContract` — Content-addressed media manifest (`blob_hash`).
//!
//! Stores the ordered chunk hashes (`1..=64` chunks, each `<= 512 KiB`, total
//! `<= 32 MiB`), `SanitizedExif` (3 public fields), optional hybrid PQ
//! `PqExifEnvelope` (`ML-KEM-768 + X25519 + XChaCha20-Poly1305`), optional
//! C2PA sidecar hash, and mandatory `cover_hash` + `duration_ms <= 60 s` for Video.

use freenet_stdlib::prelude::*;
use geolattice_common::canonical::{cbor_decode_strict, cbor_encode_canonical, Hash32};
use geolattice_common::media::MediaManifestRecord;
use geolattice_common::summary::BucketSummary;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MediaManifestParams {
    pub expected_blob_hash: Hash32,
    pub min_pow_q8: u16,
}

impl MediaManifestParams {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        cbor_decode_strict(bytes).map_err(|_| ContractError::InvalidState)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct MediaManifestState {
    pub manifest: Option<MediaManifestRecord>,
}

fn cbor_hash(m: &MediaManifestRecord) -> Hash32 {
    Hash32(*blake3::hash(&cbor_encode_canonical(m).unwrap_or_default()).as_bytes())
}

fn manifest_better(candidate: &MediaManifestRecord, existing: &MediaManifestRecord) -> bool {
    let cid = candidate.manifest_id();
    let eid = existing.manifest_id();
    if cid != eid {
        return cid < eid;
    }
    cbor_hash(candidate) < cbor_hash(existing)
}

impl MediaManifestState {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn validate(&self, params: &MediaManifestParams) -> bool {
        match &self.manifest {
            None => true,
            Some(m) => m
                .verify_self(&params.expected_blob_hash, params.min_pow_q8)
                .is_ok(),
        }
    }

    pub fn merge_in_place(&mut self, other: Self) {
        if let Some(incoming) = other.manifest {
            match &self.manifest {
                None => self.manifest = Some(incoming),
                Some(existing) if manifest_better(&incoming, existing) => {
                    self.manifest = Some(incoming);
                }
                _ => {}
            }
        }
    }

    pub fn summary(&self) -> BucketSummary {
        match &self.manifest {
            None => BucketSummary::from_sorted_digests(std::iter::empty::<(&Hash32, &[u8])>()),
            Some(m) => {
                let d = cbor_hash(m);
                BucketSummary::from_sorted_digests([(&m.blob_hash, d.as_bytes().as_slice())])
            }
        }
    }
}

pub struct MediaManifestContract;

#[contract]
impl ContractInterface for MediaManifestContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let params = MediaManifestParams::from_bytes(parameters.as_ref())?;
        let decoded: MediaManifestState = match cbor_decode_strict(state.as_ref()) {
            Ok(s) => s,
            Err(_) => return Ok(ValidateResult::Invalid),
        };
        if decoded.validate(&params) {
            Ok(ValidateResult::Valid)
        } else {
            Ok(ValidateResult::Invalid)
        }
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        let params = MediaManifestParams::from_bytes(parameters.as_ref())?;
        let mut current: MediaManifestState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        if !current.validate(&params) {
            return Err(ContractError::InvalidState);
        }

        for item in data {
            let chunks: [&[u8]; 2] = match &item {
                UpdateData::State(s) => [s.as_ref(), &[]],
                UpdateData::Delta(d) => [d.as_ref(), &[]],
                UpdateData::StateAndDelta { state, delta } => [state.as_ref(), delta.as_ref()],
                _ => continue,
            };
            for raw in chunks {
                if raw.is_empty() {
                    continue;
                }
                let incoming: MediaManifestState =
                    cbor_decode_strict(raw).map_err(|_| ContractError::InvalidUpdate)?;
                if !incoming.validate(&params) {
                    return Err(ContractError::InvalidUpdate);
                }
                current.merge_in_place(incoming);
            }
        }

        let encoded =
            cbor_encode_canonical(&current).map_err(|_| ContractError::InvalidUpdate)?;
        Ok(UpdateModification::valid(State::from(encoded)))
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        let _ = MediaManifestParams::from_bytes(parameters.as_ref())?;
        let decoded: MediaManifestState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        Ok(StateSummary::from(decoded.summary().to_bytes().to_vec()))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let _ = MediaManifestParams::from_bytes(parameters.as_ref())?;
        let decoded: MediaManifestState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        let remote = BucketSummary::from_bytes(summary.as_ref())
            .ok_or(ContractError::InvalidState)?;
        if decoded.summary().diff_mask(&remote) == 0 || decoded.manifest.is_none() {
            Ok(StateDelta::from(Vec::new()))
        } else {
            let bytes =
                cbor_encode_canonical(&decoded).map_err(|_| ContractError::InvalidState)?;
            Ok(StateDelta::from(bytes))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use geolattice_common::canonical::Sig64;
    use geolattice_common::crypto::{public_key_from_seed, sign_ed25519, SIG_ALGO_ED25519};
    use geolattice_common::media::compute_manifest_blob_hash;
    use geolattice_common::pow::{solve_pow, PowProof};
    use geolattice_common::types::{MediaKind, SanitizedExif};

    fn make_manifest(seed: &[u8; 32], chunks: Vec<Hash32>, sizes: Vec<u32>) -> MediaManifestRecord {
        let blob_hash = compute_manifest_blob_hash(&chunks);
        let total_size_bytes = sizes.iter().sum();
        let mut m = MediaManifestRecord {
            blob_hash,
            original_hash: Hash32([0x99; 32]),
            kind: MediaKind::Video,
            mime_id: 20,
            total_size_bytes,
            chunk_hashes: chunks,
            chunk_sizes: sizes,
            cover_hash: Some(Hash32([0xcc; 32])),
            exif_public: Some(SanitizedExif {
                capture_day_utc: Some(20_800),
                orientation: 1,
                coarse_cell: Some(0x861e804fffffff),
            }),
            exif_encrypted: None,
            c2pa_sidecar_hash: Some(Hash32([0xee; 32])),
            duration_ms: Some(45_000),
            uploader_pk: public_key_from_seed(seed),
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        m.pow = solve_pow(&m.pow_challenge(), 4 * 256, 0, 50_000).unwrap();
        m.sig = sign_ed25519(seed, &m.signing_bytes()).1;
        m
    }

    #[test]
    fn manifest_tiebreak_commutativity_and_zero_delta() {
        let chunks = vec![Hash32([0x01; 32]), Hash32([0x02; 32])];
        let sizes = vec![524_288, 120_000];
        let m1 = make_manifest(&[0x11; 32], chunks.clone(), sizes.clone());
        let m2 = make_manifest(&[0x22; 32], chunks, sizes);
        let params = MediaManifestParams {
            expected_blob_hash: m1.blob_hash,
            min_pow_q8: 4 * 256,
        };

        let s1 = MediaManifestState { manifest: Some(m1) };
        let s2 = MediaManifestState { manifest: Some(m2) };
        assert!(s1.validate(&params));
        assert!(s2.validate(&params));

        let mut ab = s1.clone();
        ab.merge_in_place(s2.clone());
        let mut ba = s2.clone();
        ba.merge_in_place(s1.clone());
        assert_eq!(ab, ba);

        let p_bytes = Parameters::from(cbor_encode_canonical(&params).unwrap());
        let st_bytes = State::from(cbor_encode_canonical(&ab).unwrap());
        let sum = MediaManifestContract::summarize_state(p_bytes.clone(), st_bytes.clone()).unwrap();
        assert_eq!(sum.as_ref().len(), 128);
        let delta = MediaManifestContract::get_state_delta(p_bytes, st_bytes, sum).unwrap();
        assert!(delta.as_ref().is_empty());
    }
}
