# GeoLattice — Specifica Tecnica v1.0 (Completata — Fasi 0–9 verificate)

Sistema distribuito di annotazione geospaziale su Freenet (`freenet-stdlib = 0.12.3`, `freenet-migrate = 0.8.0`).
Gli invarianti e le costanti normative v1.0 sono stati calibrati e congelati sui contratti reali in [`docs/PHASE4-RECALIBRATION.md`](PHASE4-RECALIBRATION.md), con modello delle minacce in [`docs/THREAT-MODEL.md`](THREAT-MODEL.md) e hash riproducibili v0.1 in [`migrations/registry.toml`](../migrations/registry.toml).

---

## 1. Principi strutturali Freenet
- **Stato canonico deterministico:** solo `BTreeMap` / `BTreeSet`; nessun `HashMap` / `HashSet`; nessun `f32` / `f64` nello stato o nei payload firmati (`Coord = (i32, i32)` in `1e-7` gradi).
- **Layout firme manuale canonico:** `domain_tag || anchor_id || len_u32_le || field...`, mai legato a `ContractInstanceId` (che ruota sui re-key WASM). Campo `sig_algo: u8` (`0 = Ed25519`) su ogni record firmato.
- **Nessun clock in `validate_state`:** validazione pura e immutabile nel tempo. Letture `related` solo verso contratti immutabili o fatti *once-true-always-true*.
- **Isolamento lockfile & riproducibilità:** ogni contratto/delegate ha un proprio `[workspace]` e `Cargo.lock` committato, costruito tramite `scripts/build-contracts.ps1` con `--locked` e remap di `CARGO_HOME`, `RUSTUP_HOME`, e repo root.
- **Zero CDN / offline-first:** base cartografica reale **Natural Earth 50m** (Public Domain / CC0, 239 stati/territori, 373 laghi, 254 fiumi, 650 città, `224 KB` binari in `world-ne50m.glmap`) vendored nel `WebContainer`, con layout mobile-first responsive e pinch-to-zoom; precisione stradale dalle geometrie dei layer (e futuri Basemap Pack regionali opzionali su Freenet).

---

## 2. Modello dei contratti (v1.0)
1. **`VocabContract`** (immutabile per versione, indipendente per layer):
   - `VocabSnapshot` include `ancestors: Vec<Hash32>` (`≤ 8`) come **hint di fetch non autoritativo** per raggruppare la catena in un singolo `ValidateResult::RequestRelated`.
   - `validate_state` verifica crittograficamente ogni collegamento `v_i.parent_vocab_id == BLAKE3(v_{i-1})` fino a `LayerGenesis.vocab_id`.
   - **Limite dichiarato:** max 8 upgrade sequenziali per genesi; al 9° è richiesto un Hard Fork che promuove l'ultimo vocabolario a nuova radice.
2. **Zero Global Creator Power — Sicurezza Media per-Layer (`MediaChunk v0.2` + `Layer v0.2` + `ModOverlay v0.2` + `PowSignal v0.1`):**
   - **Nessuna chiave admin globale né denylist globale del creatore** (`MaintainerRegistry` / `DenyShard` ritirati dall'architettura attiva; gli hash storici restano solo in `migrations/registry.toml`).
   - **Ritiro fisico media delegato per-layer (`MediaChunkContract v0.2`):** ogni layer può delegare `SafetyModDelegation` (`1-of-N` o `k-of-N`, valido anche se delegato *dopo* l'upload); Owner o quorum Safety Mod possono emettere un `MediaRetirement` che **cancella fisicamente i byte** dal contratto (`Retired` domina `Live` nel CRDT).
   - **Presidio Epochs & Raid Mode (`LayerContract v0.2`):** auto-quarantena visiva (`quarantine_after_media`), freeze automatico degli upload (`freeze_after_media`) finché Owner/Safety Mod non avanza `presidio_epoch`, più `RaidPowEpoch` con `grandfathered_prefixes` per alzare il PoW sotto raid senza invalidare i punti pre-esistenti.
   - **Community Soft Moderation Overlays (`ModFilterContract v0.2`):** chiunque (singolo o team fino a 15 co-mod) può pubblicare overlay opzionali sottoscrivibili dall'utente con `Hide`, `PermanentIllegalMedia` opt-in, **redazione parziale** (`RedactionRule` -> `[redacted]`) e **note di contesto** (`ModNote`).
   - **Segnale PoW comunitario `Deboost / Defend` (`PowSignalContract v0.1`):** shard per epoche fisse da **72 ore** senza clock nel contratto, soglia `BASE_CONTEST_FLOOR_UNITS = 6` e valutazione limbo su 2 epoche (`Normal` / `Contested` / `Deboosted`).
3. **`LayerContract`:**
   - **v1 è BLAKE3-only per scelta** (`PowProof { algo: u8, nonce: u64 }` con `algo = 0 = BLAKE3`); Argon2 richiederebbe un re-key con doppia accettazione permanente e non è previsto.
   - Soglie PoW espresse in **`target_q8: u16`** (virgola fissa intera: `256 = 1 bit`, zero float): creazione layer = `max(curva_q8(area), floor_q8(tier))`.
   - `SignedOwnerCanary` con `freshness_anchors` (anti pre-firma).
   - `CoModCert` e revoche co-mod; `SuccessionSnapshot` con `evidence_headers` (`4..=16` `PointHeader` distinti, `≥ 2` giorni, `created_ts ≤ last_canary.declared_ts`, verificati offline senza `related`; lato client: peso `0` per header fantasma/nascosti/contestati, sconto qualità `0,5` senza controfirme vs `2,0` controfirmati).
   - `Q_*_min` normativo in `validate_state`, `α_* · W_active(L)` **advisory** lato client con stato UI esplicito **"Successione contestata"** (mai scelta silenziosa).
4. **Dati punti (`Light` vs `Heavy`):**
   - `Light`: `SpatialBucketContract(layer_id, h3_cell, epoch, floor)` (punti inline + revisioni; `PointHeader` con `body_hash`).
   - `Heavy`: `PointContract(point_id)` + `TileIndexContract(layer_id, h3_cell, epoch, floor)` + `MediaManifest`/`MediaChunk` (`≤ 512 KB`) + `CoverFrame` (`≤ 64 KB`).
   - `PointRevision` autorizzata da autore originale o `CoModCert` (con filtro revoche lato client).
5. **`ShardManifestContract` (Compattazione + Split H3):**
   - Compattazione identificata da `(shard_key, Compact, supersedes_root)` senza numero epoca arbitrario.
   - **Headroom:** compattazione ammessa con `initial_bytes ≤ 1,5 MB` (300 KB di headroom per guarigione CRDT fino al tetto di `1,8 MB`).
   - **Saturazione deterministica:** oltre `1,8 MB`, target esplicito nel `ShardManifest` (`overflow_epoch` o figlio H3 di `SplitParams` con **6 o 7 figli** per gestire i pentagoni H3, max profondità 8).
   - **Banda dichiarata:** `1×` in regime normale (dopo `K_verify = 3` `CompactionAttestation`), `2×` in saturazione (`E_new + overflow_epoch`), `1 + |S|` durante la finestra pre-attestazione (mantiene vivi i subscriber su `S` contro cost-pressure eviction).
   - **Reputazione compattatore (prossimità locale, `M = 10` manifest):** `rate(c) = confirmed_omissions(c) / max(1, |entries(E_new)|)`; sfiducia locale se media pesata `> 1%` e omissioni confermate su `≥ 2` compattazioni distinte.
6. **`ModFilterContract` (ex `HideList`) & `SignalContract`:**
   - `ModFilterContract`: log append-only di `ModFilterEvent` (User-Chosen Mod Filters + Time Machine + `permanent_media_denylist` sempre attiva).
   - `SignalContract`: unifica `Countersign`, `Dispute`, `Report`, `VoteUp`, `VoteDown`, `AbandonAck`, `ForkMigrationAck`.
7. **`LDI` (4 tier: `Global`, r0, r1, r2 + `Refine` r3) & `JoinContract`:**
   - Annuncio alla risoluzione più grossolana con `≤ 16` celle; `seq` monotonico LWW; `status` (`Active` | `Delisted` | `Superseded`); `counter_claims` in mappa separata con `target_seq`; `Superseded` con doppia autorità (owner oppure `ForkQuorumSnapshot` senza veto).
   - **LDI Multi-Bucket (`Active` / `Evergreen` / `New`) + `VitalityPing` (`LdiAnnounceContract v0.2`):** i layer geografici "finiti ma validi" restano scopribili nel secchio **`Evergreen`** (senza decadimento da inattività di scrittura) tramite conferme PoW leggere (`LayerVote`, `PointStillValid`, e `FavoritePing` opt-in con `author_tag` rotante anonimo) + auto-pin dei Preferiti ed export snapshot `.geolattice.json`.
   - **Strada A (attiva in v1, 100% ownerless):** pavimento statico `floor_q8(tier)` (crescente verso `Global`, tarato per equità sui telefoni da 90 € — non è un muro anti-GPU; la difesa anti-squat è `S = 0` + `Refine`-gating + `PowSignal Deboost` + eviction) + **penalità di arrivo nell'ordinamento di Stadio 1** lato client (non normativa, può divergere temporaneamente tra client con osservazioni diverse).
   - **Strada B (via di fuga documentata, non attiva in v1):** attivabile solo se si osserva squatting reale; **rollover sempre permissionless**, e solo l'iniezione di un nuovo `floor_q8` nei params immutabili di un'epoca nuova richiede quorum `MaintainerRegistry` entro una banda `[min_q8, max_q8]` congelata nel WASM/parametri radice dell'LDI.
   - **Promozione `fork_notices`:** condizionata a `dag_parents` popolato (`≥ 1`), `x ∉ ancestors(fork.parent_snapshot_tips)` (`cap ≤ 32` tip; degradazione dichiarata a `Q_notice` sopra 32 shard attivi) e `x.created_ts > fork.genesis_ts`. Fallback su `Q_notice` sempre come **dirottamento, mai blocco**.
8. **Formula di rango unica (Stadio 1 + Stadio 2):**
   - `S = [min(P, kC) · log2(1 + C) / log2(2 + A_eff)] · 2^(-λ · Δd) · L`
   - **Curva continua asimmetrica per `Δd`:**
     - `ts ≤ now + 3600`: `Δd = clamp(floor(max(0, now − ts) / 86400), 0, 365)`
     - `ts > now + 3600`: `Δd = min(365, 4 · ceil((ts − now − 3600) / 86400))`
     - `ts > now + 86400` escluso da `S_post_fork`.
   - *Nota Threat Model:* `min(P, kC)` difende dal volume per singolo autore, non dal tempo.
9. **Pipeline Media & EXIF:**
   - `SanitizedExif` pubblico a 3 campi (`capture_day_utc`, `orientation`, `coarse_cell`); EXIF completo opt-in cifrato PQ ibrido (`ML-KEM-768 + X25519 + XChaCha20-Poly1305`) tramite `user-delegate`; manifest C2PA preservato in sidecar; audio trascritto on-device (modello lazy via `ModelChunk` + fallback manuale); video 720p `30–60 s` solo su punti `is_event == true`, cover obbligatoria, mai in vista mappa.

---

## 3. Piano di esecuzione (Fasi 0–9)
- **Fase 0:** Fondamenta, script build WASM riproducibile, contratto `noop-smoke`, gate `fdev verify-merge` reale, registro `freenet-migrate`.
- **Fase 1:** `common` + `user-delegate` (chiavi Ed25519, firma, `handle_export_request`) + vettori golden wire-format.
- **Fase 2:** `vocab-contract`, `maintainer-registry-contract`, `deny-shard-contract` + vettori golden `validate_state` + `fdev verify-merge`.
- **Fase 3:** Calibrazione provvisoria su corpus sintetico con **tabella unica `target_q8` (BLAKE3-only)** (`k`, `λ`, `τ_promo`, `S_min_floor`, `Q_*_min`, `α_*`, `K_verify`, soglia fallback `dag_parents`, curva area/tier).
- **Fase 4:** Nucleo `Light` (`layer`, `spatial-bucket`, `shard-manifest`, `mod-filter`, `signal`), **ri-calibrazione & congelamento costanti sui contratti veri**, **Threat Model**, e **primo test reale di migrazione `v0.1 → v0.2` con `freenet-migrate`**.
- **Fase 5:** `LDI` + `join` + load test sull'hotspot `Global` (verifica soglia sharding `mod 8`).
- **Fase 6:** Pipeline media + PQ `user-delegate` + contratti `Heavy` (`point-heavy`, `tile-index`, `media-manifest`, `media-chunk`).
- **Fase 7:** UI Parte 1 (TypeScript + Vite + WASM `common`, base cartografica offline, GPS opt-in, aggregazione zoom, Time Machine).
- **Fase 8:** UI Parte 2 (`ModFilter`, Soft/Hard Fork + cattura `parent_snapshot_tips`, `OwnerCanary`, Report PoW, E2E in browser reale contro nodo Freenet reale + `Delegate`).
- **Fase 9:** Upgrade live end-to-end `v1.0 → v1.1` (incluso `Delegate` + migrazione interrotta) + cerimonia genesi denylist + gate pre-pubblicazione.
