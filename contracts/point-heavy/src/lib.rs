//! `PointHeavyContract` — Per-point contract (`PointContract(point_id)`) for
//! `Heavy` GeoLattice layers.
//!
//! Holds:
//! - Content-pinned `PointImmutable` (`header_hash == params.point_id`) with
//!   enforced media policy (Video only when `params.is_event == true`,
//!   mandatory `cover_hash`, duration `<= 60 s`, size `<= 32 MiB`).
//! - Append-only `PointRevision` set (original author or `CoModCert`), capped
//!   associatively at `max_revisions`.
//! - Append-only `AudioTranscriptRecord` set (manual or on-device `ModelChunk`),
//!   pinned to `Audio` `MediaRef` blobs present on the point, capped at `max_transcripts`.
//! - Pure offline `validate_state`, 128 B `BucketSummary`, 0 B self-delta.

use std::collections::{BTreeMap, BTreeSet};

use freenet_stdlib::prelude::*;
use geolattice_common::canonical::{cbor_decode_strict, cbor_encode_canonical, Hash32, PubKey};
use geolattice_common::media::{validate_media_ref_policy, AudioTranscriptRecord};
use geolattice_common::summary::BucketSummary;
use geolattice_common::types::{MediaKind, PointImmutable, PointRevision};
use serde::{Deserialize, Serialize};

pub const MAX_HEAVY_POINT_BYTES: usize = 65_536;
pub const MAX_HEAVY_REVISION_BYTES: usize = 8_192;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PointHeavyParams {
    pub layer_id: Hash32,
    pub point_id: Hash32,
    pub layer_owner_pk: PubKey,
    pub is_event: bool,
    pub min_point_pow_q8: u16,
    pub min_transcript_pow_q8: u16,
    pub max_revisions: u32,
    pub max_transcripts: u32,
}

impl PointHeavyParams {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        let p: Self = cbor_decode_strict(bytes).map_err(|_| ContractError::InvalidState)?;
        if p.max_revisions == 0 || p.max_transcripts == 0 {
            return Err(ContractError::InvalidState);
        }
        Ok(p)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PointHeavyState {
    pub point: Option<PointImmutable>,
    pub revisions: BTreeMap<Hash32, PointRevision>,
    pub transcripts: BTreeMap<Hash32, AudioTranscriptRecord>,
}

fn keep_first_n<K: Ord + Clone, V>(map: &mut BTreeMap<K, V>, max_len: usize) {
    while map.len() > max_len {
        if let Some(last_key) = map.keys().next_back().cloned() {
            map.remove(&last_key);
        }
    }
}

impl PointHeavyState {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn validate(&self, params: &PointHeavyParams) -> bool {
        if self.revisions.len() > params.max_revisions as usize
            || self.transcripts.len() > params.max_transcripts as usize
        {
            return false;
        }
        let Some(pt) = &self.point else {
            return self.revisions.is_empty() && self.transcripts.is_empty();
        };
        if pt.header.layer_id != params.layer_id || pt.header.header_hash() != params.point_id {
            return false;
        }
        let Ok(pt_bytes) = cbor_encode_canonical(pt) else {
            return false;
        };
        if pt_bytes.len() > MAX_HEAVY_POINT_BYTES {
            return false;
        }
        if pt.verify_complete(params.min_point_pow_q8).is_err() {
            return false;
        }
        let mut audio_blobs = BTreeSet::new();
        for m in &pt.body.media {
            if validate_media_ref_policy(m, params.is_event).is_err() {
                return false;
            }
            if m.kind == MediaKind::Audio {
                audio_blobs.insert(m.blob_hash);
            }
        }

        let mut owner_set = BTreeSet::new();
        owner_set.insert(params.layer_owner_pk);

        for (rev_id, rev) in &self.revisions {
            if &rev.revision_id() != rev_id || rev.target_point_id != params.point_id {
                return false;
            }
            let Ok(rb) = cbor_encode_canonical(rev) else {
                return false;
            };
            if rb.len() > MAX_HEAVY_REVISION_BYTES {
                return false;
            }
            if rev
                .verify_against(&pt.header, &owner_set, params.min_point_pow_q8)
                .is_err()
            {
                return false;
            }
        }

        for (tid, tr) in &self.transcripts {
            if &tr.transcript_id() != tid {
                return false;
            }
            if !audio_blobs.contains(&tr.audio_blob_hash) {
                return false;
            }
            if tr
                .verify_self(&params.layer_id, &params.point_id, params.min_transcript_pow_q8)
                .is_err()
            {
                return false;
            }
        }
        true
    }

    pub fn merge_in_place(&mut self, other: Self, params: &PointHeavyParams) {
        if self.point.is_none() {
            self.point = other.point;
        }
        if self.point.is_some() {
            for (rid, rev) in other.revisions {
                self.revisions.entry(rid).or_insert(rev);
            }
            keep_first_n(&mut self.revisions, params.max_revisions as usize);

            for (tid, tr) in other.transcripts {
                self.transcripts.entry(tid).or_insert(tr);
            }
            keep_first_n(&mut self.transcripts, params.max_transcripts as usize);
        }
    }

    pub fn summary(&self) -> BucketSummary {
        let mut items: Vec<(Hash32, [u8; 32])> =
            Vec::with_capacity(1 + self.revisions.len() + self.transcripts.len());
        if let Some(pt) = &self.point {
            let pid = pt.header.header_hash();
            let mut h = blake3::Hasher::new();
            h.update(b"p");
            h.update(&cbor_encode_canonical(pt).unwrap_or_default());
            items.push((pid, *h.finalize().as_bytes()));
        }
        for (rid, rev) in &self.revisions {
            let mut h = blake3::Hasher::new();
            h.update(b"r");
            h.update(&cbor_encode_canonical(rev).unwrap_or_default());
            items.push((*rid, *h.finalize().as_bytes()));
        }
        for (tid, tr) in &self.transcripts {
            let mut h = blake3::Hasher::new();
            h.update(b"t");
            h.update(&cbor_encode_canonical(tr).unwrap_or_default());
            items.push((*tid, *h.finalize().as_bytes()));
        }
        items.sort_unstable();
        BucketSummary::from_sorted_digests(items.iter().map(|(k, d)| (k, d.as_slice())))
    }

    pub fn delta_for_mask(&self, mask: u16) -> Option<Self> {
        if mask == 0 {
            return None;
        }
        let Some(pt) = &self.point else {
            return None;
        };
        let mut delta = Self::empty();
        let mut any = false;
        let pid = pt.header.header_hash();
        if (mask & (1u16 << BucketSummary::bucket_of(&pid))) != 0 {
            any = true;
        }
        for (rid, rev) in &self.revisions {
            if (mask & (1u16 << BucketSummary::bucket_of(rid))) != 0 {
                delta.revisions.insert(*rid, rev.clone());
                any = true;
            }
        }
        for (tid, tr) in &self.transcripts {
            if (mask & (1u16 << BucketSummary::bucket_of(tid))) != 0 {
                delta.transcripts.insert(*tid, tr.clone());
                any = true;
            }
        }
        if any {
            // Always carry `point` so every non-empty delta is itself a valid standalone state.
            delta.point = Some(pt.clone());
            Some(delta)
        } else {
            None
        }
    }
}

pub struct PointHeavyContract;

#[contract]
impl ContractInterface for PointHeavyContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let params = PointHeavyParams::from_bytes(parameters.as_ref())?;
        let decoded: PointHeavyState = match cbor_decode_strict(state.as_ref()) {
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
        let params = PointHeavyParams::from_bytes(parameters.as_ref())?;
        let mut current: PointHeavyState =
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
                let incoming: PointHeavyState =
                    cbor_decode_strict(raw).map_err(|_| ContractError::InvalidUpdate)?;
                if !incoming.validate(&params) {
                    return Err(ContractError::InvalidUpdate);
                }
                current.merge_in_place(incoming, &params);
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
        let _ = PointHeavyParams::from_bytes(parameters.as_ref())?;
        let decoded: PointHeavyState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        Ok(StateSummary::from(decoded.summary().to_bytes().to_vec()))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let _ = PointHeavyParams::from_bytes(parameters.as_ref())?;
        let decoded: PointHeavyState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        let remote = BucketSummary::from_bytes(summary.as_ref())
            .ok_or(ContractError::InvalidState)?;
        let mask = decoded.summary().diff_mask(&remote);
        match decoded.delta_for_mask(mask) {
            None => Ok(StateDelta::from(Vec::new())),
            Some(delta) => {
                let bytes =
                    cbor_encode_canonical(&delta).map_err(|_| ContractError::InvalidState)?;
                Ok(StateDelta::from(bytes))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use geolattice_common::canonical::{LangCode, Sig64};
    use geolattice_common::crypto::{public_key_from_seed, sign_ed25519, SIG_ALGO_ED25519};
    use geolattice_common::media::TranscriptSource;
    use geolattice_common::pow::{solve_pow, PowProof};
    use geolattice_common::types::{
        Coord, Geometry, MediaRef, PointBody, PointHeader, ProvenanceTier, SanitizedExif,
    };

    const OWNER: [u8; 32] = [0x11; 32];
    const AUTHOR: [u8; 32] = [0x22; 32];

    fn make_event_point(layer_id: Hash32, audio_hash: Hash32) -> PointImmutable {
        let geom = Geometry::Point(Coord {
            lat_e7: 419_027_835,
            lon_e7: 124_963_655,
        });
        let body = PointBody {
            secondary_tags: vec!["event".into()],
            body_text: "Heavy event observation with video cover and audio note".into(),
            media: vec![
                MediaRef {
                    blob_hash: Hash32([0xaa; 32]),
                    original_hash: Hash32([0xab; 32]),
                    mime_id: 20,
                    size_bytes: 4_500_000,
                    kind: MediaKind::Video,
                    cover_hash: Some(Hash32([0xcc; 32])),
                    exif_public: Some(SanitizedExif {
                        capture_day_utc: Some(20_800),
                        orientation: 1,
                        coarse_cell: Some(0x861e804fffffff),
                    }),
                    exif_encrypted_hash: Some(Hash32([0xdd; 32])),
                    c2pa_sidecar_hash: Some(Hash32([0xee; 32])),
                    perceptual_hash: None,
                    duration_ms: Some(45_000),
                    claimed_first_appearance: true,
                },
                MediaRef {
                    blob_hash: audio_hash,
                    original_hash: audio_hash,
                    mime_id: 10,
                    size_bytes: 320_000,
                    kind: MediaKind::Audio,
                    cover_hash: None,
                    exif_public: None,
                    exif_encrypted_hash: None,
                    c2pa_sidecar_hash: None,
                    perceptual_hash: None,
                    duration_ms: Some(22_000),
                    claimed_first_appearance: true,
                },
            ],
            entity_refs: Vec::new(),
        };
        let mut h = PointHeader {
            layer_id,
            author_pk: public_key_from_seed(&AUTHOR),
            created_ts: 1_800_000_000,
            dag_parents: Vec::new(),
            vocab_id: Hash32([0x10; 32]),
            vocab_code: 1,
            provenance: ProvenanceTier::DirectObservation,
            initial_state_code: 0,
            geom_hash: geom.canonical_hash(),
            body_hash: body.canonical_hash(),
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            author_sig: Sig64::ZERO,
        };
        h.pow = solve_pow(&h.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
        h.author_sig = sign_ed25519(&AUTHOR, &h.signing_bytes()).1;
        PointImmutable {
            header: h,
            geom,
            body,
        }
    }

    #[test]
    fn heavy_point_enforces_event_video_policy_transcripts_and_zero_delta() {
        let lid = Hash32([0x01; 32]);
        let audio_hash = Hash32([0xbb; 32]);
        let pt = make_event_point(lid, audio_hash);
        let pid = pt.header.header_hash();

        let params_event = PointHeavyParams {
            layer_id: lid,
            point_id: pid,
            layer_owner_pk: public_key_from_seed(&OWNER),
            is_event: true,
            min_point_pow_q8: 6 * 256,
            min_transcript_pow_q8: 4 * 256,
            max_revisions: 16,
            max_transcripts: 8,
        };
        let mut params_non_event = params_event.clone();
        params_non_event.is_event = false;

        let mut tr = AudioTranscriptRecord {
            layer_id: lid,
            point_id: pid,
            audio_blob_hash: audio_hash,
            lang: LangCode(*b"it"),
            source: TranscriptSource::OnDeviceModel,
            model_manifest_hash: Some(Hash32([0x99; 32])),
            text: "Osservazione vocale trascritta localmente".into(),
            declared_day: 20_800,
            author_pk: public_key_from_seed(&AUTHOR),
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        tr.pow = solve_pow(&tr.pow_challenge(), 4 * 256, 0, 50_000).unwrap();
        tr.sig = sign_ed25519(&AUTHOR, &tr.signing_bytes()).1;

        let mut st = PointHeavyState::empty();
        st.point = Some(pt);
        st.transcripts.insert(tr.transcript_id(), tr);
        assert!(st.validate(&params_event));
        assert!(!st.validate(&params_non_event));

        let p_bytes = Parameters::from(cbor_encode_canonical(&params_event).unwrap());
        let st_bytes = State::from(cbor_encode_canonical(&st).unwrap());
        let sum = PointHeavyContract::summarize_state(p_bytes.clone(), st_bytes.clone()).unwrap();
        assert_eq!(sum.as_ref().len(), 128);
        let delta = PointHeavyContract::get_state_delta(p_bytes, st_bytes, sum).unwrap();
        assert!(delta.as_ref().is_empty());
    }
}
