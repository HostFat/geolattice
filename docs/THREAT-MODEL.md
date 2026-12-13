# GeoLattice v1.0 — Threat Model

Questo documento formalizza il modello avversariale, le assunzioni di fiducia, le mitigazioni implementate nei contratti e nel client, le condizioni di validità e i **rischi residui dichiarati** di GeoLattice v1.0. Non rivendica "zero vulnerabilità residue": ogni meccanismo specifica esplicitamente dove protegge e dove degrada.

---

## 1. Assunzioni strutturali e perimetro Freenet

1. **`validate_state` puro e senza clock:** nessuna funzione di validazione legge l'orologio locale o effettua letture `related` verso contratti mutabili. Ogni verifica contrattuale è immutabile nel tempo e dipende solo da `Parameters`, dallo stato/delta e (opzionalmente, per `VocabContract`) da contratti immutabili content-addressed.
2. **Semireticolo CRDT (Merge Laws):** tutti gli stati mutabili sono ordinati deterministicamente (`BTreeMap`/`BTreeSet`, zero `HashMap`/`HashSet`, zero `f32`/`f64`) e verificati tramite `fdev verify-merge` (commutatività, associatività, idempotenza, agreement delle transizioni, self-delta `0 B`).
3. **Stabilità degli identificatori su re-key WASM:** nessun payload firmato incorpora `ContractInstanceId` (che cambia a ogni ricompilazione WASM); le firme sono ancorate a `layer_id`, `vocab_id`, `registry_id`, `point_id` e domain tag manuali canonici (`geolattice:*`).
4. **Identità permissionless:** non esiste alcuna autorità di identità, nessun mint centrale e nessuna "ghost key". Il costo d'ingresso è esclusivamente il PoW BLAKE3 (`target_q8`) più le difese sociali/client (`ModFilter`, controfirme, ranking `S`, quorum).

---

## 2. Profili avversariali

| Avversario | Risorse stimate | Obiettivi principali |
|---|---|---|
| **A1 — Spammer opportunista** | 1–5 chiavi, script CPU | Inondare un layer o scalare la scoperta locale |
| **A2 — Attaccante GPU / Squatter LDI** | GPU affittata (~4 GH/s BLAKE3) | Occupare slot LDI (`Global`, `r0`, `r1`, `r2`), creare migliaia di layer vuoti |
| **A3 — Attaccante Sybil con budget PoW** | 20–100 chiavi, giorni di preparazione | Scalare `S` o catturare la successione / `Superseded` di un layer |
| **A4 — Owner ostile / compromesso** | Chiave privata del creatore | Censurare un layer, sabotare il fork della comunità, pre-firmare canary |
| **A5 — Compattatore malevolo** | 1 o più chiavi con PoW | Omettere selettivamente punti durante la compattazione |
| **A6 — Maintainer denylist compromesso** | 1 chiave operativa (non cold) | Inserire falsi positivi `Hard` per oscurare media legittimi |
| **A7 — Falsificatore GPS / Metadati** | Browser modificato / GPS spoofed | Dichiarare coordinate false o de-anonimizzare contributori via EXIF |

---

## 3. Matrice vettori d'attacco, mitigazioni e rischi residui

### 3.1 Spam, Squatting LDI e limiti di BLAKE3-only (A1, A2)
- **Scelta v1.0:** `v1` è **BLAKE3-only** (`algo = 0`, soglie intere `target_q8` con `256 = 1 bit`). Argon2id è stato escluso perché insostenibile nella verifica multi-punto su smartphone di fascia bassa (RAM/batteria/OOM) e perché introdurlo dopo richiederebbe un re-key con doppia accettazione permanente.
- **Mitigazioni attive (Strada A, 100% ownerless):**
  - Pavimento statico `max(curva_q8(area), tier_floor_q8(tier))` tarato per equità su telefoni Android da 90 € (`18.17 bit ≈ 1.5 s` quartiere fino a `23.00 bit ≈ 41.9 s` Global a `200 kH/s`; verifica `< 5 µs`).
  - Layer vuoti hanno `S = 0` e vengono scartati in Stadio 2 + soggetti a `Refine`-gating ed eviction per pressione di costo Freenet.
  - **Penalità di arrivo nell'ordinamento di Stadio 1** lato client (soft cap `8 layer/ora`, decadimento quadratico oltre soglia).
  - `CounterClaim` in mappa separata con `target_seq` e PoW più alto (`18 bit`) contro false dichiarazioni `RankClaim`.
- **Rischi residui dichiarati:**
  - `tier_floors_q8` **non è un muro anti-GPU**: una RTX 4090 (`4 GH/s`) può generare ~`477` layer `Global/s` o ~`13.500` layer `Res2/s`. I contratti passano `validate_state` e consumano banda/cache sui nodi finché non agiscono eviction e filtri di scoperta.
  - La penalità di arrivo di Stadio 1 è **non normativa** e può divergere temporaneamente tra client che osservano tassi di arrivo diversi.
  - **Via di fuga documentata (non attiva in v1):** Strada B (rollover sempre permissionless + iniezione di un nuovo `floor_q8` nei parametri immutabili di un'epoca nuova con firma quorum `MaintainerRegistry` entro una banda `[min_q8, max_q8]` congelata nel WASM).

### 3.2 Manipolazione del Ranking `S` e Timestamp Futuri (A1, A3)
- **Formula:** `S = [min(P, kC) · log2(1 + C) / log2(2 + A_eff)] · 2^(-λ · Δd) · L` con `k = 8.0`, `λ = 1/90` (emivita 90 giorni).
- **Mitigazioni:**
  - `min(P, kC)` limita il contributo di un singolo autore: uno spammer con `1.000` punti e `1` chiave è battuto di `~99×` da una comunità cittadina e di `~25×` da un quartiere.
  - `A_eff` e località `L` impediscono a layer globali con pochi punti in viewport di sovrastare layer cittadini locali (`~267×` di separazione).
  - Curva continua asimmetrica per `Δd`: finestra di grazia `+1 h` (`Δd = 0`), penalità continua `4×` per timestamp futuri (`+2 h → Δd = 4 d`, anno `2099 → Δd = 365 d`, `-94%`), esclusione netta (`ts > now + 86400`) da `S_post_fork`.
- **Rischi residui dichiarati:**
  - `min(P, kC)` difende dal **volume per autore**, **non** dalla manipolazione del tempo né da un attaccante Sybil che distribuisce punti su `20–50` chiavi pagando `80–100` PoW. Contro burst Sybil multi-chiave intervengono `ModFilter`, `Dispute` e segnali di controfirma lato client.

### 3.3 Cattura della Governance, Successione e Sabotaggio di Fork (A3, A4)
- **Mitigazioni:**
  - `SignedOwnerCanary` con `freshness_anchors` mitiga la pre-firma anticipata di canary futuri.
  - `SuccessionSnapshot` verifica offline `WeightedAck` con `4..=16` `PointHeader` distinti dell'acker, `≥ 2` giorni solari distinti, `created_ts ≤ last_canary.declared_ts`, profondità max `3`.
  - Soglie normative in `validate_state`: `Q_notice_min = 28` (`≥ 3` acker), `Q_succession_min = 32` (`≥ 3` acker), `Q_fork_min = 40` (`≥ 4` acker). Una coppia collusa (`2 × 16` punti = peso `26`) è matematicamente incapace di superare qualsiasi quorum.
  - Soglie **advisory** lato client `α_* · W_active(L)` (`0.15 / 0.30 / 0.33`) con azzeramento di header fantasma/nascosti/contestati e fattore qualità `0.5` (non controfirmati) vs `2.0` (controfirmati). Se `Q_min` passa ma `α · W_active` fallisce (es. `35` Sybil × `4` punti non controfirmati = `140` PoW), la UI mostra lo stato esplicito **"Successione contestata"** (mai scelta silenziosa).
  - Promozione `fork_notices`: `S_own(fork)` conta solo punti nativi del fork e richiede `S_own >= max(S_min_floor = 25.0, τ_promo * S_post_fork(parent))`. Un parent ostile che inonda punti con `dag_parents` vuoto (`> 30%`) o che supera `32` shard attivi provoca il **dirottamento esplicito** al quorum `Q_notice`, mai il blocco.
  - `Superseded` in LDI accetta sia l'owner sia `ForkQuorumSnapshot` (nessun veto dell'owner ostile).
- **Rischi residui dichiarati:**
  - Un attaccante che infiltra un layer con `≥ 4` chiavi che contribuiscono legittimamente per settimane e ottengono controfirme genuine può partecipare ai quorum come qualsiasi altro contributore; la difesa finale contro una cattura comunitaria ostile resta l'**1-click Soft Fork / Hard Fork** con `ModFilter` scelto dall'utente.
  - Le revoche di `CoModCert` non vengono lette da `SpatialBucketContract.validate_state` (per mantenere la validazione pura e offline) ma filtrate lato client usando `LayerContract`: un co-mod revocato può ancora far accettare byte nel bucket finché non ruota `owner_set_snapshot` nella nuova epoca, ma le sue revisioni sono nascoste ai client aggiornati.

### 3.4 Censura in Compattazione e Saturazione Bucket (A5, A1)
- **Mitigazioni:**
  - Compattazione ammessa solo con `initial_bytes ≤ 1.5 MB`, lasciando `300 KB` di headroom fino al tetto di `1.8 MB` per guarire scritture CRDT tardive via `union_merge` (elimina il vettore di griefing degli `OmissionProof`).
  - `K_verify = 3` attestazioni indipendenti (`attester_pk != compactor_pk`) prima di abbandonare gli epoch vecchi `S` (banda `1 + |S|` in finestra pre-attestazione per evitare eviction prematura di `S`, poi `1×` in regime normale e `2×` in saturazione).
  - Saturazione deterministica: `keep_first_N` per `point_id` (`BLAKE3(signing_bytes || sig)`) garantisce semireticolo esatto e impedisce a un attaccante di scalzare punti esistenti scegliendo `created_ts = 0` (per manipolare `point_id` dovrebbe eseguire grinding PoW ripetuto), mentre i nuovi punti spillano deterministicamente su `overflow_epoch` o su H3 split (`6`/`7` figli per pentagoni/esagoni, profondità max `8`).
  - Reputazione compattatore per **prossimità locale** (`M = 10` manifest): sfiducia solo se `confirmed_omissions / max(1, |entries(E_new)|) > 1%` su `≥ 2` compattazioni distinte (evita falsi positivi da singolo bug o ritardi di rete).
- **Rischi residui dichiarati:**
  - Su shard con pochissimi subscriber (`< 5`), raggiungere `K_verify = 3` può richiedere più tempo, mantenendo lo shard in regime `1 + |S|` più a lungo.
  - Sfiducia locale significa che client in regioni diverse osservano reputazioni locali diverse dello stesso compattatore.

### 3.5 Zero Global Creator Power — Sicurezza Media per-Layer & Overlays (A6)
- **Mitigazioni:**
  - **Nessuna chiave admin globale né denylist globale del creatore:** il creatore della piattaforma ha zero potere crittografico sui layer o sui media di altri utenti (eliminando il singolo punto di compromissione o coercizione).
  - **Ritiro fisico delegato (`MediaChunkContract v0.2`):** Owner del layer o quorum `SafetyModDelegation` possono ritirare fisicamente i byte di un chunk media (tombstone CRDT `Retired` che domina `Live`).
  - **Presidio Epochs (`LayerContract v0.2`):** auto-quarantena visiva e freeze automatico dei nuovi upload su layer non presidiati finché Owner/Safety Mod non avanza `presidio_epoch`; `RaidPowEpoch` alza il PoW sotto raid preservando i punti esistenti.
  - **Community Mod Overlays (`ModFilterContract v0.2`) & 72h `PowSignalContract`:** chiunque può pubblicare overlay opzionali (redazioni parziali `[redacted]`, `ModNote`, blocklist media) e segnalazioni PoW `Deboost/Defend` sull'LDI per oscurare layer malevoli creati da un attaccante.
- **Rischi residui dichiarati:**
  - Se un attaccante crea un proprio layer e carica media illegali rinnovando il proprio `presidio_epoch`, la protezione contro quel layer si affida al `Deboost` comunitario sull'LDI (`PowSignalContract`) e agli overlay opzionali scelti dall'utente.
  - I rilasci immutabili con burn-key e i mirror 1-click eliminano anche la dipendenza dalla chiave del WebContainer ufficiale.

### 3.6 Privacy, GPS, Media/EXIF e Delegate (A7)
- **Mitigazioni:**
  - GPS browser 100% opt-in con opzione di arrotondamento coordinate prima della pubblicazione; nessuna verifica crittografica del GPS (le coordinate restano auto-dichiarate).
  - Solo 3 campi `SanitizedExif` in chiaro (`capture_day_utc`, `orientation`, `coarse_cell`); EXIF completo solo opt-in cifrato PQ ibrido (`ML-KEM-768 + X25519 + XChaCha20-Poly1305`) nel `user-delegate` (Fase 6).
  - `permanent_media_denylist` nei `ModFilterContract` mai sfrattata dal cap eventi e applicata anche indietro nel tempo nella Time Machine.
  - `user-delegate`: `OriginPolicy::SameWebApp` fail-closed, prefisso canonico obbligatorio `geolattice:` su `SignPayload`, cap 32 chiavi senza sovrascrittura silenziosa, export `freenet-migrate` confinato a `DELEGATE_SECRET_PREFIX`.
- **Rischi residui dichiarati:**
  - Coordinate GPS possono essere falsificate lato client; l'affidabilità di un punto deriva da `ProvenanceTier`, media/C2PA e controfirme di altri contributori, non dal sensore GPS.
  - Max `8` upgrade sequenziali di `VocabContract` per genesi (al 9° è richiesto un Hard Fork che promuove l'ultimo vocabolario a nuova radice).
