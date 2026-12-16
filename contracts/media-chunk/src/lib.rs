//! `MediaChunkContract` (v0.2 — Zero Global Creator Power, Per-Layer Physical Retirement).
//!
//! Content-addressed chunk store for `DataChunk` (`<= 512 KiB`), `CoverFrame` (`<= 64 KiB`),
//! `C2paSidecar` (`<= 256 KiB`), and `ModelChunk` (`<= 512 KiB`).
//!
//! v0.2 upgrade (inspired by Fora `fora-media-v2-contract`):
//! - Optional `(layer_id, layer_owner_pk, safety_mod_quorum)` binding in immutable `MediaChunkParams`.
//! - Layer Owner OR `>= quorum` delegated Safety Mods (even appointed *after* upload) can
//!   submit a signed `MediaRetirement` tombstone that **physically erases** the media bytes.
//! - Exact CRDT join-semilattice: `Retired` dominates `Live` and `Empty` (ties broken by
//!   smallest `retirement_id()`). Zero global platform creator key.

use freenet_stdlib::prelude::*;
use geolattice_common::canonical::{cbor_decode_strict, cbor_encode_canonical, Hash32, PubKey};
use geolattice_common::fora_gov::{MediaRetirement, MAX_SAFETY_MOD_QUORUM};
use geolattice_common::media::MediaChunkKind;
use geolattice_common::summary::BucketSummary;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LayerRetirementBinding {
    pub layer_id: Hash32,
    pub layer_owner_pk: PubKey,
    pub safety_mod_quorum: u8,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MediaChunkParams {
    pub expected_hash: Hash32,
    pub kind: MediaChunkKind,
    /// Optional per-layer physical retirement authority (Owner or delegated Safety Mods).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retirement_authority: Option<LayerRetirementBinding>,
}

impl MediaChunkParams {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        let p: Self = cbor_decode_strict(bytes).map_err(|_| ContractError::InvalidState)?;
        if let Some(auth) = &p.retirement_authority {
            if auth.safety_mod_quorum == 0 || auth.safety_mod_quorum > MAX_SAFETY_MOD_QUORUM {
                return Err(ContractError::InvalidState);
            }
        }
        Ok(p)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct MediaChunkState {
    #[serde(with = "opt_byte_vec")]
    pub data: Option<Vec<u8>>,
    /// If present, the chunk is permanently retired (`data` MUST be `None`, bytes physically wiped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired: Option<MediaRetirement>,
}

impl MediaChunkState {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn validate(&self, params: &MediaChunkParams) -> bool {
        if let Some(ret) = &self.retired {
            if self.data.is_some() {
                return false;
            }
            let Some(auth) = &params.retirement_authority else {
                return false;
            };
            return ret
                .verify_offline(
                    &auth.layer_id,
                    &params.expected_hash,
                    &auth.layer_owner_pk,
                    auth.safety_mod_quorum,
                )
                .is_ok();
        }
        match &self.data {
            None => true,
            Some(bytes) => {
                if bytes.is_empty() || bytes.len() > params.kind.max_bytes() {
                    return false;
                }
                Hash32(*blake3::hash(bytes).as_bytes()) == params.expected_hash
            }
        }
    }

    pub fn merge_in_place(&mut self, other: Self) {
        match (&self.retired, other.retired) {
            (Some(cur), Some(inc)) => {
                if inc.retirement_id() < cur.retirement_id() {
                    self.retired = Some(inc);
                }
                self.data = None;
            }
            (Some(_), None) => {
                self.data = None;
            }
            (None, Some(inc)) => {
                self.retired = Some(inc);
                self.data = None;
            }
            (None, None) => {
                if self.data.is_none() {
                    self.data = other.data;
                }
            }
        }
    }

    pub fn summary(&self, expected_hash: &Hash32) -> BucketSummary {
        if let Some(ret) = &self.retired {
            let rid = ret.retirement_id();
            let mut key = *expected_hash.as_bytes();
            key[0] ^= 0xff;
            return BucketSummary::from_sorted_digests([(
                &Hash32(key),
                rid.as_bytes().as_slice(),
            )]);
        }
        match &self.data {
            None => BucketSummary::from_sorted_digests(std::iter::empty::<(&Hash32, &[u8])>()),
            Some(_) => BucketSummary::from_sorted_digests([(
                expected_hash,
                expected_hash.as_bytes().as_slice(),
            )]),
        }
    }
}

pub struct MediaChunkContract;

#[contract]
impl ContractInterface for MediaChunkContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let params = MediaChunkParams::from_bytes(parameters.as_ref())?;
        let decoded: MediaChunkState = match cbor_decode_strict(state.as_ref()) {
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
        let params = MediaChunkParams::from_bytes(parameters.as_ref())?;
        let mut current: MediaChunkState =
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
                let incoming: MediaChunkState =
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
        let params = MediaChunkParams::from_bytes(parameters.as_ref())?;
        let decoded: MediaChunkState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        Ok(StateSummary::from(
            decoded.summary(&params.expected_hash).to_bytes().to_vec(),
        ))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let params = MediaChunkParams::from_bytes(parameters.as_ref())?;
        let decoded: MediaChunkState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        let remote = BucketSummary::from_bytes(summary.as_ref())
            .ok_or(ContractError::InvalidState)?;
        if decoded.summary(&params.expected_hash).diff_mask(&remote) == 0
            || (decoded.data.is_none() && decoded.retired.is_none())
        {
            Ok(StateDelta::from(Vec::new()))
        } else {
            let bytes =
                cbor_encode_canonical(&decoded).map_err(|_| ContractError::InvalidState)?;
            Ok(StateDelta::from(bytes))
        }
    }
}

mod opt_byte_vec {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            None => s.serialize_none(),
            Some(b) => s.serialize_some(&ByteSlice(b)),
        }
    }

    struct ByteSlice<'a>(&'a [u8]);
    impl serde::Serialize for ByteSlice<'_> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_bytes(self.0)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        struct OptVisitor;
        impl<'de> serde::de::Visitor<'de> for OptVisitor {
            type Value = Option<Vec<u8>>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "optional byte string")
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_some<De: Deserializer<'de>>(
                self,
                deserializer: De,
            ) -> Result<Self::Value, De::Error> {
                struct BytesVisitor;
                impl<'de> serde::de::Visitor<'de> for BytesVisitor {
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
                deserializer.deserialize_byte_buf(BytesVisitor).map(Some)
            }
        }
        d.deserialize_option(OptVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use geolattice_common::crypto::public_key_from_seed;
    use geolattice_common::fora_gov::SafetyModDelegation;
    use geolattice_common::media::MAX_COVER_FRAME_BYTES;

    #[test]
    fn safety_mod_physical_retirement_wipes_bytes_and_dominates_live() {
        let owner_seed = [0x11; 32];
        let owner_pk = public_key_from_seed(&owner_seed);
        let mod_seed = [0x22; 32];
        let mod_pk = public_key_from_seed(&mod_seed);
        let layer_id = Hash32([0x55; 32]);

        let cover_ok = vec![0xab; MAX_COVER_FRAME_BYTES];
        let cover_hash = Hash32(*blake3::hash(&cover_ok).as_bytes());
        let params = MediaChunkParams {
            expected_hash: cover_hash,
            kind: MediaChunkKind::CoverFrame,
            retirement_authority: Some(LayerRetirementBinding {
                layer_id,
                layer_owner_pk: owner_pk,
                safety_mod_quorum: 1,
            }),
        };

        let live = MediaChunkState {
            data: Some(cover_ok),
            retired: None,
        };
        assert!(live.validate(&params));

        // Safety Mod appointed AFTER upload can still physically retire!
        let del = SafetyModDelegation::sign(layer_id, owner_pk, mod_pk, 1, &owner_seed);
        let ret = MediaRetirement::sign_as_safety_mods(
            layer_id,
            cover_hash,
            "illegal upload".into(),
            vec![del],
            &[(mod_pk, mod_seed)],
        );
        let retired_state = MediaChunkState {
            data: None,
            retired: Some(ret),
        };
        assert!(retired_state.validate(&params));

        // Commutative merge: Retired dominates Live and physically wipes `data`.
        let mut a = live.clone();
        a.merge_in_place(retired_state.clone());
        let mut b = retired_state.clone();
        b.merge_in_place(live);
        assert_eq!(a, b);
        assert!(a.data.is_none());
        assert!(a.retired.is_some());
    }
}
