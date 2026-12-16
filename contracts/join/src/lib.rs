//! `JoinContract` — Cross-layer thematic/regional curated or open-with-PoW index
//! + `fork_notices` registry for Hard Fork discovery & `Q_notice` fallback.
//!
//! Pure offline `validate_state`, exact join-semilattice merge under saturation,
//! 128 B `BucketSummary`, and 0 B self-delta.

use std::collections::BTreeMap;

use freenet_stdlib::prelude::*;
use geolattice_common::canonical::{
    cbor_decode_strict, cbor_encode_canonical, CanonicalWriter, Hash32, PubKey,
};
use geolattice_common::summary::BucketSummary;
use geolattice_common::types::{ForkNoticeRecord, JoinMemberEntry, JoinMode};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct JoinParams {
    pub curator_pk: PubKey,
    pub title_hash: Hash32,
    pub mode: JoinMode,
    pub min_proposal_pow_q8: u16,
    pub min_genesis_pow_q8: u16,
    pub q_notice_min: u32,
    pub max_members: u32,
    pub max_fork_notices: u32,
}

impl JoinParams {
    pub fn join_id(&self) -> Hash32 {
        let mut w = CanonicalWriter::with_domain(b"geolattice:join-id:v1");
        w.write_fixed(self.curator_pk.as_bytes());
        w.write_fixed(self.title_hash.as_bytes());
        w.write_u8(self.mode as u8);
        w.hash_blake3()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        let p: Self = cbor_decode_strict(bytes).map_err(|_| ContractError::InvalidState)?;
        if p.max_members == 0 || p.max_fork_notices == 0 || p.q_notice_min == 0 {
            return Err(ContractError::InvalidState);
        }
        Ok(p)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct JoinState {
    pub members: BTreeMap<Hash32, JoinMemberEntry>,
    pub fork_notices: BTreeMap<(Hash32, Hash32), ForkNoticeRecord>,
}

fn keep_first_n<K: Ord + Clone, V>(map: &mut BTreeMap<K, V>, max_len: usize) {
    while map.len() > max_len {
        if let Some(last_key) = map.keys().next_back().cloned() {
            map.remove(&last_key);
        }
    }
}

fn cbor_hash<T: Serialize>(v: &T) -> Hash32 {
    let bytes = cbor_encode_canonical(v).unwrap_or_default();
    Hash32(*blake3::hash(&bytes).as_bytes())
}

fn member_better(
    candidate: &JoinMemberEntry,
    existing: &JoinMemberEntry,
    curator_pk: &PubKey,
) -> bool {
    if candidate.seq != existing.seq {
        return candidate.seq > existing.seq;
    }
    let c_cur = u8::from(&candidate.signer_pk == curator_pk);
    let e_cur = u8::from(&existing.signer_pk == curator_pk);
    if c_cur != e_cur {
        return c_cur > e_cur;
    }
    let c_id = candidate.entry_id();
    let e_id = existing.entry_id();
    if c_id != e_id {
        return c_id < e_id;
    }
    cbor_hash(candidate) < cbor_hash(existing)
}

fn notice_better(candidate: &ForkNoticeRecord, existing: &ForkNoticeRecord) -> bool {
    let c_q = u8::from(candidate.quorum_fallback.is_some());
    let e_q = u8::from(existing.quorum_fallback.is_some());
    if c_q != e_q {
        return c_q > e_q;
    }
    if candidate.declared_day != existing.declared_day {
        return candidate.declared_day > existing.declared_day;
    }
    let c_id = candidate.notice_id();
    let e_id = existing.notice_id();
    if c_id != e_id {
        return c_id < e_id;
    }
    cbor_hash(candidate) < cbor_hash(existing)
}

impl JoinState {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn validate(&self, params: &JoinParams) -> bool {
        if self.members.len() > params.max_members as usize
            || self.fork_notices.len() > params.max_fork_notices as usize
        {
            return false;
        }
        let jid = params.join_id();
        for (layer_id, entry) in &self.members {
            if &entry.layer_id != layer_id {
                return false;
            }
            if entry
                .verify_self(
                    &jid,
                    &params.curator_pk,
                    params.mode,
                    params.min_proposal_pow_q8,
                    params.min_genesis_pow_q8,
                )
                .is_err()
            {
                return false;
            }
        }
        for ((parent_id, fork_id), notice) in &self.fork_notices {
            if &notice.parent_layer_id != parent_id || &notice.fork_layer_id != fork_id {
                return false;
            }
            if notice
                .verify_self(
                    &jid,
                    params.min_proposal_pow_q8,
                    params.min_genesis_pow_q8,
                    params.q_notice_min,
                )
                .is_err()
            {
                return false;
            }
        }
        true
    }

    pub fn merge_in_place(&mut self, other: Self, params: &JoinParams) {
        for (lid, entry) in other.members {
            match self.members.get(&lid) {
                Some(existing) if !member_better(&entry, existing, &params.curator_pk) => {}
                _ => {
                    self.members.insert(lid, entry);
                }
            }
        }
        keep_first_n(&mut self.members, params.max_members as usize);

        for (key, notice) in other.fork_notices {
            match self.fork_notices.get(&key) {
                Some(existing) if !notice_better(&notice, existing) => {}
                _ => {
                    self.fork_notices.insert(key, notice);
                }
            }
        }
        keep_first_n(&mut self.fork_notices, params.max_fork_notices as usize);
    }

    pub fn summary(&self) -> BucketSummary {
        let mut items: Vec<(Hash32, [u8; 32])> =
            Vec::with_capacity(self.members.len() + self.fork_notices.len());
        for (lid, entry) in &self.members {
            let mut h = blake3::Hasher::new();
            h.update(b"m");
            h.update(&cbor_encode_canonical(entry).unwrap_or_default());
            items.push((*lid, *h.finalize().as_bytes()));
        }
        for ((parent_id, fork_id), notice) in &self.fork_notices {
            let mut h = blake3::Hasher::new();
            h.update(b"f");
            h.update(fork_id.as_bytes());
            h.update(&cbor_encode_canonical(notice).unwrap_or_default());
            items.push((*parent_id, *h.finalize().as_bytes()));
        }
        items.sort_unstable();
        BucketSummary::from_sorted_digests(items.iter().map(|(k, d)| (k, d.as_slice())))
    }

    pub fn delta_for_mask(&self, mask: u16) -> Option<Self> {
        if mask == 0 {
            return None;
        }
        let mut delta = Self::empty();
        for (lid, entry) in &self.members {
            if (mask & (1u16 << BucketSummary::bucket_of(lid))) != 0 {
                delta.members.insert(*lid, entry.clone());
            }
        }
        for ((parent_id, fork_id), notice) in &self.fork_notices {
            if (mask & (1u16 << BucketSummary::bucket_of(parent_id))) != 0 {
                delta
                    .fork_notices
                    .insert((*parent_id, *fork_id), notice.clone());
            }
        }
        if delta.members.is_empty() && delta.fork_notices.is_empty() {
            None
        } else {
            Some(delta)
        }
    }
}

pub struct JoinContract;

#[contract]
impl ContractInterface for JoinContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let params = JoinParams::from_bytes(parameters.as_ref())?;
        let decoded: JoinState = match cbor_decode_strict(state.as_ref()) {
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
        let params = JoinParams::from_bytes(parameters.as_ref())?;
        let mut current: JoinState =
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
                let incoming: JoinState =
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
        let _ = JoinParams::from_bytes(parameters.as_ref())?;
        let decoded: JoinState =
            cbor_decode_strict(state.as_ref()).map_err(|_| ContractError::InvalidState)?;
        Ok(StateSummary::from(decoded.summary().to_bytes().to_vec()))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        let _ = JoinParams::from_bytes(parameters.as_ref())?;
        let decoded: JoinState =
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
    use std::collections::BTreeSet;

    use geolattice_common::canonical::Sig64;
    use geolattice_common::crypto::{public_key_from_seed, sign_ed25519, SIG_ALGO_ED25519};
    use geolattice_common::pow::{solve_pow, LdiTier, PowProof};
    use geolattice_common::types::{
        ForkQuorumSnapshot, JoinMemberStatus, LayerGenesis, PointHeader, ProvenanceTier,
        WeightClass, WeightedAck,
    };

    const CURATOR: [u8; 32] = [0x11; 32];
    const OWNER_A: [u8; 32] = [0x22; 32];
    const FORKER: [u8; 32] = [0x33; 32];

    fn make_genesis(seed: &[u8; 32], parent: Option<Hash32>, vocab_byte: u8) -> LayerGenesis {
        let mut g = LayerGenesis {
            version: 1,
            creator_pk: public_key_from_seed(seed),
            zone_cells: BTreeSet::from([0x821e87fffffffff]),
            area_km2_e2: 10_000,
            ldi_tier: LdiTier::Res2,
            weight_class: WeightClass::Light,
            vocab_id: Hash32([vocab_byte; 32]),
            point_pow_floor_q8: 6 * 256,
            co_mod_activation_points: 50,
            abandonment_grace_days: 30,
            parent_layer_id: parent,
            parent_snapshot_tips: if parent.is_some() {
                vec![Hash32([0x99; 32])]
            } else {
                Vec::new()
            },
            inherited_filter_ref: None,
            creation_pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            creator_sig: Sig64::ZERO,
        };
        g.creation_pow = solve_pow(&g.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
        g.creator_sig = sign_ed25519(seed, &g.signing_bytes()).1;
        g
    }

    fn make_header(layer_id: Hash32, seed: &[u8; 32], ts: u64) -> PointHeader {
        let mut h = PointHeader {
            layer_id,
            author_pk: public_key_from_seed(seed),
            created_ts: ts,
            dag_parents: Vec::new(),
            vocab_id: Hash32([0xaa; 32]),
            vocab_code: 1,
            provenance: ProvenanceTier::DirectObservation,
            initial_state_code: 0,
            geom_hash: Hash32([0x10; 32]),
            body_hash: Hash32([0x20; 32]),
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            author_sig: Sig64::ZERO,
        };
        h.pow = solve_pow(&h.pow_challenge(), 6 * 256, 0, 50_000).unwrap();
        h.author_sig = sign_ed25519(seed, &h.signing_bytes()).1;
        h
    }

    #[test]
    fn open_join_curator_override_and_fork_notice_quorum_upgrade() {
        let params = JoinParams {
            curator_pk: public_key_from_seed(&CURATOR),
            title_hash: Hash32([0x55; 32]),
            mode: JoinMode::OpenWithPow,
            min_proposal_pow_q8: 4 * 256,
            min_genesis_pow_q8: 6 * 256,
            q_notice_min: 4,
            max_members: 16,
            max_fork_notices: 16,
        };
        let jid = params.join_id();
        let parent_g = make_genesis(&OWNER_A, None, 0x01);
        let parent_id = parent_g.layer_id();
        let fork_g = make_genesis(&FORKER, Some(parent_id), 0x02);
        let fork_id = fork_g.layer_id();

        // Owner A proposes their layer in OpenWithPow join at seq=1.
        let mut m_owner = JoinMemberEntry {
            join_id: jid,
            layer_id: parent_id,
            seq: 1,
            status: JoinMemberStatus::Active,
            role_code: 0,
            declared_day: 20_800,
            signer_pk: parent_g.creator_pk,
            layer_genesis: Some(parent_g.clone()),
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        m_owner.pow = solve_pow(&m_owner.pow_challenge(), 4 * 256, 0, 50_000).unwrap();
        m_owner.sig = sign_ed25519(&OWNER_A, &m_owner.signing_bytes()).1;

        // Curator removes it at equal seq=1 -> curator wins!
        let mut m_cur = JoinMemberEntry {
            join_id: jid,
            layer_id: parent_id,
            seq: 1,
            status: JoinMemberStatus::Removed,
            role_code: 0,
            declared_day: 20_800,
            signer_pk: params.curator_pk,
            layer_genesis: None,
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        m_cur.sig = sign_ed25519(&CURATOR, &m_cur.signing_bytes()).1;

        // Fork notice without quorum vs with quorum fallback.
        let mut n_plain = ForkNoticeRecord {
            join_id: jid,
            parent_layer_id: parent_id,
            fork_layer_id: fork_id,
            fork_genesis: fork_g.clone(),
            fork_genesis_ts: 1_800_100_000,
            quorum_fallback: None,
            declared_day: 20_801,
            signer_pk: fork_g.creator_pk,
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        n_plain.pow = solve_pow(&n_plain.pow_challenge(), 4 * 256, 0, 50_000).unwrap();
        n_plain.sig = sign_ed25519(&FORKER, &n_plain.signing_bytes()).1;

        let mut fq = ForkQuorumSnapshot {
            parent_layer_id: parent_id,
            fork_layer_id: fork_id,
            last_canary_seq: 1,
            last_canary_ts: 1_800_000_000,
            min_point_pow_q8: 6 * 256,
            acks: BTreeMap::new(),
        };
        let cid = fq.claim_id();
        let headers: Vec<PointHeader> = (0..7u64)
            .map(|i| make_header(parent_id, &OWNER_A, 1_799_000_000 + i * 50_000))
            .collect();
        let mut ack = WeightedAck {
            claim_id: cid,
            layer_id: parent_id,
            observed_canary_seq: 1,
            acker_pk: public_key_from_seed(&OWNER_A),
            evidence_headers: headers,
            declared_day: 20_840,
            pow: PowProof::default(),
            sig_algo: SIG_ALGO_ED25519,
            sig: Sig64::ZERO,
        };
        ack.sig = sign_ed25519(&OWNER_A, &ack.signing_bytes()).1;
        fq.acks.insert(ack.acker_pk, ack);

        let mut n_quorum = n_plain.clone();
        n_quorum.quorum_fallback = Some(fq);
        n_quorum.pow = solve_pow(&n_quorum.pow_challenge(), 4 * 256, 0, 50_000).unwrap();
        n_quorum.sig = sign_ed25519(&FORKER, &n_quorum.signing_bytes()).1;

        let mut sa = JoinState::empty();
        sa.members.insert(parent_id, m_owner);
        sa.fork_notices.insert((parent_id, fork_id), n_plain);
        assert!(sa.validate(&params));

        let mut sb = JoinState::empty();
        sb.members.insert(parent_id, m_cur);
        sb.fork_notices.insert((parent_id, fork_id), n_quorum);
        assert!(sb.validate(&params));

        let mut ab = sa.clone();
        ab.merge_in_place(sb.clone(), &params);
        let mut ba = sb.clone();
        ba.merge_in_place(sa.clone(), &params);
        assert_eq!(ab, ba);
        assert_eq!(ab.members[&parent_id].status, JoinMemberStatus::Removed);
        assert!(ab.fork_notices[&(parent_id, fork_id)]
            .quorum_fallback
            .is_some());

        let p_bytes = Parameters::from(cbor_encode_canonical(&params).unwrap());
        let st_bytes = State::from(cbor_encode_canonical(&ab).unwrap());
        let sum = JoinContract::summarize_state(p_bytes.clone(), st_bytes.clone()).unwrap();
        assert_eq!(sum.as_ref().len(), 128);
        let delta = JoinContract::get_state_delta(p_bytes, st_bytes, sum).unwrap();
        assert!(delta.as_ref().is_empty());
    }
}
