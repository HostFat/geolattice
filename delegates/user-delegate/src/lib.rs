//! GeoLattice User Delegate (v0.2 — Phase 6).
//!
//! Responsibilities:
//! - Local custody of Ed25519 signing seeds (`geolattice:ed25519:v1:*`).
//! - Local custody of hybrid Post-Quantum EXIF encryption master seeds
//!   (`geolattice:pq-exif:v1:*`) implementing `ML-KEM-768 + X25519 + XChaCha20-Poly1305`.
//! - Canonical signing of `geolattice:`-domain payloads without exposing raw seeds.
//! - Forward-only secret export via `freenet_migrate::handle_export_request`
//!   under `DELEGATE_ROOT_SECRET_PREFIX` (`b"geolattice:"`) so BOTH Ed25519
//!   (including carried-forward v0.1 secrets) and PQ keys survive future re-keys.
//! - Strict fail-closed origin authorization against the WebContainer
//!   `ContractInstanceId` passed in delegate `Parameters`.
//!
//! Deliberately pulls zero `rand` / `getrandom` imports.

#[cfg(target_family = "wasm")]
use std::collections::BTreeSet;

use freenet_migrate::{
    handle_export_request, ExportRequest, ExportScope, OriginPolicy, SecretStore,
};
use freenet_stdlib::prelude::*;
use geolattice_common::canonical::{cbor_decode_strict, cbor_encode_canonical};
use geolattice_common::crypto::{public_key_from_seed, sign_ed25519};
use geolattice_common::delegate_protocol::{
    DelegateCommand, DelegateReply, KeyInfo, DELEGATE_APP_STATE_PREFIX, DELEGATE_PQ_SECRET_PREFIX,
    DELEGATE_ROOT_SECRET_PREFIX, DELEGATE_SECRET_PREFIX, MAX_APP_STATE_BYTES, MAX_DELEGATE_KEYS,
};
use geolattice_common::pq_exif::{pq_derive_public_bundle, pq_open_exif, pq_seal_exif};

const MAX_ALIAS_LEN: usize = 64;
const KEY_INDEX_SECRET: &[u8] = b"geolattice:key-index:v1";

/// `SecretStore` adapter over `DelegateCtx` that stores a tiny CBOR key index
/// under `KEY_INDEX_SECRET` via `get_secret`/`set_secret` instead of calling
/// `DelegateCtx::list_secrets`. This avoids importing `__frnt__delegate__list_secrets*`
/// so ONE delegate WASM binary instantiates cleanly on both Freenet 0.2.16 and 0.3+.
#[cfg(target_family = "wasm")]
struct IndexedDelegateCtx<'a>(&'a mut DelegateCtx);

#[cfg(target_family = "wasm")]
impl IndexedDelegateCtx<'_> {
    fn read_index(&self) -> BTreeSet<Vec<u8>> {
        self.0
            .get_secret(KEY_INDEX_SECRET)
            .and_then(|raw| cbor_decode_strict::<BTreeSet<Vec<u8>>>(&raw).ok())
            .unwrap_or_default()
    }
}

#[cfg(target_family = "wasm")]
impl SecretStore for IndexedDelegateCtx<'_> {
    fn list_secrets(&self, prefix: &[u8]) -> Vec<Vec<u8>> {
        self.read_index()
            .into_iter()
            .filter(|k| k.starts_with(prefix))
            .collect()
    }

    fn get_secret(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.0.get_secret(key)
    }

    fn has_secret(&self, key: &[u8]) -> bool {
        self.0.has_secret(key)
    }

    fn set_secret(&mut self, key: &[u8], value: &[u8]) -> bool {
        if !self.0.set_secret(key, value) {
            return false;
        }
        if key != KEY_INDEX_SECRET {
            let mut idx = self.read_index();
            if idx.insert(key.to_vec()) {
                if let Ok(encoded) = cbor_encode_canonical(&idx) {
                    let _ = self.0.set_secret(KEY_INDEX_SECRET, &encoded);
                }
            }
        }
        true
    }
}

fn parse_authorized_webapp(parameters: &[u8]) -> Result<ContractInstanceId, DelegateError> {
    let arr: [u8; 32] = parameters
        .try_into()
        .map_err(|_| DelegateError::Other("delegate params must be 32-byte WebApp id".into()))?;
    Ok(ContractInstanceId::new(arr))
}

fn secret_key_with_prefix(prefix: &[u8], alias: &str) -> Result<Vec<u8>, String> {
    if alias.is_empty() || alias.len() > MAX_ALIAS_LEN {
        return Err("alias must be 1..=64 ASCII chars".into());
    }
    if !alias
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err("alias contains invalid characters".into());
    }
    let mut k = Vec::with_capacity(prefix.len() + alias.len());
    k.extend_from_slice(prefix);
    k.extend_from_slice(alias.as_bytes());
    Ok(k)
}

fn secret_key_for_alias(alias: &str) -> Result<Vec<u8>, String> {
    secret_key_with_prefix(DELEGATE_SECRET_PREFIX, alias)
}

fn pq_secret_key_for_alias(alias: &str) -> Result<Vec<u8>, String> {
    secret_key_with_prefix(DELEGATE_PQ_SECRET_PREFIX, alias)
}

fn has_geolattice_domain_prefix(payload: &[u8]) -> bool {
    if payload.len() < 4 + b"geolattice:".len() {
        return false;
    }
    let tag_len = u32::from_le_bytes(payload[0..4].try_into().expect("4 bytes")) as usize;
    let Some(tag_end) = tag_len.checked_add(4) else {
        return false;
    };
    if tag_len < b"geolattice:".len() || payload.len() < tag_end {
        return false;
    }
    payload[4..4 + b"geolattice:".len()] == *b"geolattice:"
}

fn reply_msg(reply: &DelegateReply) -> Result<Vec<OutboundDelegateMsg>, DelegateError> {
    let bytes = cbor_encode_canonical(reply).map_err(DelegateError::Other)?;
    Ok(vec![OutboundDelegateMsg::ApplicationMessage(
        ApplicationMessage::new(bytes).processed(true),
    )])
}

/// Core delegate message handler generic over `SecretStore` so every path
/// (including `handle_export_request`, hybrid PQ EXIF seal/open, and fail-closed
/// origin checks) is testable natively off-WASM.
pub fn handle_app_message<S: SecretStore + ?Sized>(
    store: &mut S,
    authorized_app: ContractInstanceId,
    origin: Option<&MessageOrigin>,
    payload: &[u8],
) -> Result<Vec<OutboundDelegateMsg>, DelegateError> {
    let policy = OriginPolicy::SameWebApp(authorized_app);
    if policy.authorize(origin).is_err() {
        return Err(DelegateError::Other("unauthorized delegate origin".into()));
    }

    let cmd: DelegateCommand = match cbor_decode_strict(payload) {
        Ok(c) => c,
        Err(e) => return reply_msg(&DelegateReply::Error(format!("invalid command: {e}"))),
    };

    match cmd {
        DelegateCommand::CreateKey {
            alias,
            seed_entropy,
        } => {
            let key = match secret_key_for_alias(&alias) {
                Ok(k) => k,
                Err(e) => return reply_msg(&DelegateReply::Error(e)),
            };
            if store.has_secret(&key) {
                return reply_msg(&DelegateReply::Error("alias already exists".into()));
            }
            let existing = store.list_secrets(DELEGATE_SECRET_PREFIX);
            if existing.len() >= MAX_DELEGATE_KEYS {
                return reply_msg(&DelegateReply::Error("delegate key limit reached".into()));
            }
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"geolattice:keygen:v1");
            hasher.update(alias.as_bytes());
            hasher.update(&seed_entropy);
            let seed: [u8; 32] = *hasher.finalize().as_bytes();
            if !store.set_secret(&key, &seed) {
                return reply_msg(&DelegateReply::Error("failed to store secret".into()));
            }
            reply_msg(&DelegateReply::PublicKey(public_key_from_seed(&seed)))
        }

        DelegateCommand::ImportKey {
            alias,
            secret_seed,
            overwrite,
        } => {
            let key = match secret_key_for_alias(&alias) {
                Ok(k) => k,
                Err(e) => return reply_msg(&DelegateReply::Error(e)),
            };
            let already = store.has_secret(&key);
            if already && !overwrite {
                return reply_msg(&DelegateReply::Error(
                    "alias already exists (overwrite=false)".into(),
                ));
            }
            if !already && store.list_secrets(DELEGATE_SECRET_PREFIX).len() >= MAX_DELEGATE_KEYS {
                return reply_msg(&DelegateReply::Error("delegate key limit reached".into()));
            }
            if !store.set_secret(&key, &secret_seed) {
                return reply_msg(&DelegateReply::Error("failed to store secret".into()));
            }
            reply_msg(&DelegateReply::PublicKey(public_key_from_seed(&secret_seed)))
        }

        DelegateCommand::GetPublicKey { alias } => {
            let key = match secret_key_for_alias(&alias) {
                Ok(k) => k,
                Err(e) => return reply_msg(&DelegateReply::Error(e)),
            };
            let pk = match store.get_secret(&key) {
                Some(raw) if raw.len() == 32 => {
                    let seed: [u8; 32] = raw.try_into().expect("32 bytes");
                    Some(public_key_from_seed(&seed))
                }
                _ => None,
            };
            reply_msg(&DelegateReply::MaybePublicKey(pk))
        }

        DelegateCommand::ListKeys => {
            let mut keys = Vec::new();
            let mut raw_keys = store.list_secrets(DELEGATE_SECRET_PREFIX);
            raw_keys.sort();
            for raw_k in raw_keys {
                if let Some(alias_bytes) = raw_k.strip_prefix(DELEGATE_SECRET_PREFIX) {
                    if let Ok(alias) = std::str::from_utf8(alias_bytes) {
                        if let Some(val) = store.get_secret(&raw_k) {
                            if let Ok(seed) = <[u8; 32]>::try_from(val.as_slice()) {
                                keys.push(KeyInfo {
                                    alias: alias.to_string(),
                                    public_key: public_key_from_seed(&seed),
                                });
                            }
                        }
                    }
                }
            }
            reply_msg(&DelegateReply::Keys(keys))
        }

        DelegateCommand::SignPayload { alias, payload } => {
            if !has_geolattice_domain_prefix(&payload) {
                return reply_msg(&DelegateReply::Error(
                    "refusing to sign payload without geolattice: domain tag".into(),
                ));
            }
            let key = match secret_key_for_alias(&alias) {
                Ok(k) => k,
                Err(e) => return reply_msg(&DelegateReply::Error(e)),
            };
            let raw = match store.get_secret(&key) {
                Some(v) if v.len() == 32 => v,
                _ => return reply_msg(&DelegateReply::Error("unknown key alias".into())),
            };
            let seed: [u8; 32] = raw.try_into().expect("32 bytes");
            let (public_key, signature) = sign_ed25519(&seed, &payload);
            reply_msg(&DelegateReply::Signature {
                public_key,
                signature,
            })
        }

        DelegateCommand::ExportSecrets { source_generation } => {
            let scope = ExportScope::Prefix(DELEGATE_ROOT_SECRET_PREFIX.to_vec());
            let req = ExportRequest { source_generation };
            handle_export_request(store, origin, &policy, &scope, &req)
                .map_err(|e| DelegateError::Other(format!("export failed: {e}")))
        }

        DelegateCommand::CreatePqKey {
            alias,
            seed_entropy,
        } => {
            let key = match pq_secret_key_for_alias(&alias) {
                Ok(k) => k,
                Err(e) => return reply_msg(&DelegateReply::Error(e)),
            };
            if store.has_secret(&key) {
                return reply_msg(&DelegateReply::Error("pq alias already exists".into()));
            }
            if store.list_secrets(DELEGATE_PQ_SECRET_PREFIX).len() >= MAX_DELEGATE_KEYS {
                return reply_msg(&DelegateReply::Error("delegate pq key limit reached".into()));
            }
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"geolattice:pq-keygen:v1");
            hasher.update(alias.as_bytes());
            hasher.update(&seed_entropy);
            let master_seed: [u8; 32] = *hasher.finalize().as_bytes();
            if !store.set_secret(&key, &master_seed) {
                return reply_msg(&DelegateReply::Error("failed to store pq secret".into()));
            }
            reply_msg(&DelegateReply::PqPublicKey(pq_derive_public_bundle(
                &master_seed,
            )))
        }

        DelegateCommand::GetPqPublicKey { alias } => {
            let key = match pq_secret_key_for_alias(&alias) {
                Ok(k) => k,
                Err(e) => return reply_msg(&DelegateReply::Error(e)),
            };
            let bundle = match store.get_secret(&key) {
                Some(raw) if raw.len() == 32 => {
                    let seed: [u8; 32] = raw.try_into().expect("32 bytes");
                    Some(pq_derive_public_bundle(&seed))
                }
                _ => None,
            };
            reply_msg(&DelegateReply::MaybePqPublicKey(bundle))
        }

        DelegateCommand::SealExif {
            recipient_bundle,
            blob_hash,
            plaintext_exif,
            ephemeral_entropy,
        } => match pq_seal_exif(
            &recipient_bundle,
            blob_hash,
            &plaintext_exif,
            &ephemeral_entropy,
        ) {
            Ok(env) => reply_msg(&DelegateReply::PqExifSealed(env)),
            Err(e) => reply_msg(&DelegateReply::Error(e.into())),
        },

        DelegateCommand::OpenExif { alias, envelope } => {
            let key = match pq_secret_key_for_alias(&alias) {
                Ok(k) => k,
                Err(e) => return reply_msg(&DelegateReply::Error(e)),
            };
            let raw = match store.get_secret(&key) {
                Some(v) if v.len() == 32 => v,
                _ => return reply_msg(&DelegateReply::Error("unknown pq key alias".into())),
            };
            let seed: [u8; 32] = raw.try_into().expect("32 bytes");
            match pq_open_exif(&seed, &envelope) {
                Ok(pt) => reply_msg(&DelegateReply::PqExifOpened(pt)),
                Err(e) => reply_msg(&DelegateReply::Error(e.into())),
            }
        }

        DelegateCommand::PutAppState { slot, data } => {
            if data.len() > MAX_APP_STATE_BYTES {
                return reply_msg(&DelegateReply::Error("app state exceeds 128 KiB limit".into()));
            }
            let key = match secret_key_with_prefix(DELEGATE_APP_STATE_PREFIX, &slot) {
                Ok(k) => k,
                Err(e) => return reply_msg(&DelegateReply::Error(e)),
            };
            let bytes = data.len() as u32;
            if !store.set_secret(&key, &data) {
                return reply_msg(&DelegateReply::Error("failed to persist app state".into()));
            }
            reply_msg(&DelegateReply::AppStateStored { slot, bytes })
        }

        DelegateCommand::GetAppState { slot } => {
            let key = match secret_key_with_prefix(DELEGATE_APP_STATE_PREFIX, &slot) {
                Ok(k) => k,
                Err(e) => return reply_msg(&DelegateReply::Error(e)),
            };
            let data = store.get_secret(&key);
            reply_msg(&DelegateReply::AppState { slot, data })
        }

        DelegateCommand::ExportKeySeed { alias } => {
            let key = match secret_key_for_alias(&alias) {
                Ok(k) => k,
                Err(e) => return reply_msg(&DelegateReply::Error(e)),
            };
            let raw = match store.get_secret(&key) {
                Some(v) if v.len() == 32 => v,
                _ => return reply_msg(&DelegateReply::Error("unknown key alias".into())),
            };
            let secret_seed: [u8; 32] = raw.try_into().expect("32 bytes");
            reply_msg(&DelegateReply::ExportedKeySeed { alias, secret_seed })
        }
    }
}

pub struct GeoLatticeUserDelegate;

#[delegate]
impl DelegateInterface for GeoLatticeUserDelegate {
    fn process(
        ctx: &mut DelegateCtx,
        parameters: Parameters<'static>,
        origin: Option<MessageOrigin>,
        message: InboundDelegateMsg,
    ) -> Result<Vec<OutboundDelegateMsg>, DelegateError> {
        let authorized_app = parse_authorized_webapp(parameters.as_ref())?;
        match message {
            InboundDelegateMsg::ApplicationMessage(app_msg) => {
                #[cfg(target_family = "wasm")]
                {
                    let mut indexed = IndexedDelegateCtx(ctx);
                    handle_app_message(&mut indexed, authorized_app, origin.as_ref(), &app_msg.payload)
                }
                #[cfg(not(target_family = "wasm"))]
                {
                    let _ = (ctx, authorized_app, origin, app_msg);
                    Err(DelegateError::Other(
                        "DelegateCtx host FFI is wasm-only; use handle_app_message in native tests"
                            .into(),
                    ))
                }
            }
            _ => Ok(Vec::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use freenet_migrate::{import_secrets_once, ExportedSecrets, ImportOutcome};
    use geolattice_common::canonical::{CanonicalWriter, Hash32};
    use geolattice_common::crypto::{verify_signature, SIG_ALGO_ED25519};
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct MemStore {
        data: BTreeMap<Vec<u8>, Vec<u8>>,
    }

    impl SecretStore for MemStore {
        fn list_secrets(&self, prefix: &[u8]) -> Vec<Vec<u8>> {
            self.data
                .keys()
                .filter(|k| k.starts_with(prefix))
                .cloned()
                .collect()
        }
        fn get_secret(&self, key: &[u8]) -> Option<Vec<u8>> {
            self.data.get(key).cloned()
        }
        fn has_secret(&self, key: &[u8]) -> bool {
            self.data.contains_key(key)
        }
        fn set_secret(&mut self, key: &[u8], value: &[u8]) -> bool {
            self.data.insert(key.to_vec(), value.to_vec());
            true
        }
    }

    fn send_cmd(
        store: &mut MemStore,
        app_id: ContractInstanceId,
        origin: Option<&MessageOrigin>,
        cmd: &DelegateCommand,
    ) -> Result<Vec<u8>, DelegateError> {
        let bytes = cbor_encode_canonical(cmd).unwrap();
        let msgs = handle_app_message(store, app_id, origin, &bytes)?;
        match msgs.into_iter().next().unwrap() {
            OutboundDelegateMsg::ApplicationMessage(m) => Ok(m.payload),
            _ => panic!("expected ApplicationMessage"),
        }
    }

    #[test]
    fn fail_closed_on_missing_or_wrong_origin() {
        let mut store = MemStore::default();
        let app_id = ContractInstanceId::new([0xaa; 32]);
        let wrong_origin = MessageOrigin::WebApp(ContractInstanceId::new([0xbb; 32]));

        let cmd = DelegateCommand::ListKeys;
        assert!(send_cmd(&mut store, app_id, None, &cmd).is_err());
        assert!(send_cmd(&mut store, app_id, Some(&wrong_origin), &cmd).is_err());
    }

    #[test]
    fn create_sign_pq_exif_and_migrate_v1_to_v2_to_v3_without_clobber() {
        let mut v1_store = MemStore::default();
        let app_id = ContractInstanceId::new([0xaa; 32]);
        let origin = MessageOrigin::WebApp(app_id);

        // 1. Create Ed25519 key + simulate v0.1 export (only `ed25519:v1:*` exists).
        let reply_bytes = send_cmd(
            &mut v1_store,
            app_id,
            Some(&origin),
            &DelegateCommand::CreateKey {
                alias: "primary".into(),
                seed_entropy: [0x99; 32],
            },
        )
        .unwrap();
        let pk = match cbor_decode_strict::<DelegateReply>(&reply_bytes).unwrap() {
            DelegateReply::PublicKey(pk) => pk,
            other => panic!("unexpected reply: {other:?}"),
        };

        // Sign canonical payload in v1.
        let mut w = CanonicalWriter::with_domain(b"geolattice:point-header:v1");
        w.write_u64(42);
        let msg = w.into_bytes();
        let sig_v1_bytes = send_cmd(
            &mut v1_store,
            app_id,
            Some(&origin),
            &DelegateCommand::SignPayload {
                alias: "primary".into(),
                payload: msg.clone(),
            },
        )
        .unwrap();
        let sig_v1 = match cbor_decode_strict::<DelegateReply>(&sig_v1_bytes).unwrap() {
            DelegateReply::Signature {
                public_key,
                signature,
            } => {
                assert_eq!(public_key, pk);
                verify_signature(SIG_ALGO_ED25519, &public_key, &msg, &signature).unwrap();
                signature
            }
            other => panic!("unexpected reply: {other:?}"),
        };

        // Export v1 -> import into v2.
        v1_store.set_secret(b"other-app:secret", b"must-not-export");
        let export_v1 = send_cmd(
            &mut v1_store,
            app_id,
            Some(&origin),
            &DelegateCommand::ExportSecrets {
                source_generation: 1,
            },
        )
        .unwrap();
        let exported_v1 = ExportedSecrets::from_bytes(&export_v1).unwrap();
        assert_eq!(exported_v1.secrets.len(), 1);

        let mut v2_store = MemStore::default();
        assert_eq!(
            import_secrets_once(&mut v2_store, &exported_v1, 2).unwrap(),
            ImportOutcome::Imported {
                generation: 1,
                imported: 1,
                skipped: 0,
            }
        );

        // 2. Create hybrid PQ key in v2, seal & open full EXIF bytes.
        let pq_reply = send_cmd(
            &mut v2_store,
            app_id,
            Some(&origin),
            &DelegateCommand::CreatePqKey {
                alias: "exif-vault".into(),
                seed_entropy: [0x55; 32],
            },
        )
        .unwrap();
        let bundle = match cbor_decode_strict::<DelegateReply>(&pq_reply).unwrap() {
            DelegateReply::PqPublicKey(b) => b,
            other => panic!("unexpected pq reply: {other:?}"),
        };
        assert!(bundle.is_valid_shape());

        let blob_hash = Hash32([0xde; 32]);
        let secret_exif = b"GPS=41.9027835,12.4963655;Camera=Fairphone5".to_vec();
        let sealed_reply = send_cmd(
            &mut v2_store,
            app_id,
            Some(&origin),
            &DelegateCommand::SealExif {
                recipient_bundle: bundle.clone(),
                blob_hash,
                plaintext_exif: secret_exif.clone(),
                ephemeral_entropy: [0x77; 32],
            },
        )
        .unwrap();
        let env = match cbor_decode_strict::<DelegateReply>(&sealed_reply).unwrap() {
            DelegateReply::PqExifSealed(e) => e,
            other => panic!("unexpected seal reply: {other:?}"),
        };

        let opened_reply = send_cmd(
            &mut v2_store,
            app_id,
            Some(&origin),
            &DelegateCommand::OpenExif {
                alias: "exif-vault".into(),
                envelope: env.clone(),
            },
        )
        .unwrap();
        assert_eq!(
            cbor_decode_strict::<DelegateReply>(&opened_reply).unwrap(),
            DelegateReply::PqExifOpened(secret_exif.clone())
        );

        // 3. Export v2 -> import into v3: BOTH Ed25519 and PQ keys must migrate!
        let export_v2 = send_cmd(
            &mut v2_store,
            app_id,
            Some(&origin),
            &DelegateCommand::ExportSecrets {
                source_generation: 2,
            },
        )
        .unwrap();
        let exported_v2 = ExportedSecrets::from_bytes(&export_v2).unwrap();
        assert_eq!(exported_v2.secrets.len(), 2);

        let mut v3_store = MemStore::default();
        assert_eq!(
            import_secrets_once(&mut v3_store, &exported_v2, 3).unwrap(),
            ImportOutcome::Imported {
                generation: 2,
                imported: 2,
                skipped: 0,
            }
        );

        // Verify both Ed25519 signing AND PQ EXIF decryption work identically on v3!
        let sig_v3_bytes = send_cmd(
            &mut v3_store,
            app_id,
            Some(&origin),
            &DelegateCommand::SignPayload {
                alias: "primary".into(),
                payload: msg,
            },
        )
        .unwrap();
        match cbor_decode_strict::<DelegateReply>(&sig_v3_bytes).unwrap() {
            DelegateReply::Signature {
                public_key,
                signature,
            } => {
                assert_eq!(public_key, pk);
                assert_eq!(signature, sig_v1);
            }
            other => panic!("unexpected reply: {other:?}"),
        }

        let open_v3_bytes = send_cmd(
            &mut v3_store,
            app_id,
            Some(&origin),
            &DelegateCommand::OpenExif {
                alias: "exif-vault".into(),
                envelope: env,
            },
        )
        .unwrap();
        assert_eq!(
            cbor_decode_strict::<DelegateReply>(&open_v3_bytes).unwrap(),
            DelegateReply::PqExifOpened(secret_exif)
        );
    }
}
