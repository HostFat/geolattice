# GeoLattice v1.0 — Release Runbook, Cerimonia Genesi Denylist & Backup Chiavi

Checklist operativa pre-pubblicazione e post-pubblicazione per il rilascio di GeoLattice v1.0 su Freenet (`freenet-stdlib = 0.12.3`, `freenet-migrate = 0.8.0`).

---

## 1. Cerimonia Genesi Denylist (`MaintainerRegistryContract` + 256 `DenyShard`) — Chiave Unica

1. **Generazione chiave unica (Ed25519, nessun multisig):**
   - Generare la coppia di chiavi unica `MAINT_KEY` (Ed25519, 32 byte di entropia hardware/OS CSPRNG).
   - Eseguire il backup cifrato della chiave privata su almeno 2 supporti offline separati (poiché non c'è quorum cold multisig, la perdita della chiave impedisce nuove rotazioni sullo stesso contratto).
   - Trascrivere e verificare la **chiave pubblica** (`32 B` hex) per costruire `MaintainerEpoch { epoch_seq: 0, prev_epoch_hash: None, members: {pk_maint}, approvals: {} }`.
2. **Pubblicazione genesi & trasparenza:**
   - Pubblicare `MaintainerRegistryContract` (`v0.2`) con `genesis_epoch` nei `Parameters` immutabili.
   - Pubblicare gli hash dei contratti (`MaintainerRegistry` + radice `genesis_epoch`) nella finestra *About & Source* della UI e nel file di release, dichiarando esplicitamente che la denylist utilizza una **singola chiave operatore unica** (nessun multisig) e che la rotazione/passaggio di consegne verso una nuova chiave avviene tramite transizione d'epoca firmata dalla chiave attiva **senza re-key**.
3. **Verifica inserimento, revoca e rotazione:**
   - Testare in staging (`scripts/verify-phase9.ps1`) l'inserimento di una `DenyEntry` (`Hard`) con 1 firma, la revoca immediata con la stessa chiave attiva e la rotazione a una nuova chiave (`epoch_seq = 1`) con verifica dell'anti-downgrade d'epoca.

---

## 2. Backup Chiavi Firma WebContainer & Disciplina `freenet-migrate`

1. **Chiavi firma WebContainer (aggiornamento UI senza cambiare URL Freenet):**
   - La coppia di chiavi di firma del WebContainer (usata da `web-container-tool`) controlla gli aggiornamenti della UI su `http://<gateway>/v1/contract/web/<webapp_id>`.
   - **Regola di backup obbligatoria prima della pubblicazione:**
     1. Esportare la chiave di firma WebContainer in un archivio cifrato (`age` / passphrase ad alta entropia) in **almeno 2 supporti offline fisicamente separati**.
     2. Verificare la decifratura su un supporto pulito e confrontare la chiave pubblica risultante con il `webapp_id` di produzione **prima** del primo `PUT` pubblico.
     3. Non committare mai chiavi private, `.wrangler/`, o `secrets/` nel repository Git.
2. **Disciplina `migrations/registry.toml` (obbligatoria prima di ogni re-key futuro):**
   - Registrare sempre il `code_hash` BLAKE3 uscente in [`migrations/registry.toml`](../migrations/registry.toml) **prima** di ricompilare e rilasciare la generazione successiva.
   - Non rimuovere mai una generazione passata che può contenere stato utente vivo.
   - Eseguire sempre il test di **migrazione interrotta** (`ProbeDriver` + `import_secrets_once` ripetuti due volte) verificando idempotenza byte-identica e `ImportOutcome::AlreadyMigrated`.

---

## 3. Gate Pre-Pubblicazione & Smoke Test Post-Pubblicazione

### Pre-pubblicazione (tutti automatizzati in repo)
- [x] **Contratti isolati (14 contratti + `user-delegate v0.3.0`):** doppia build pulita `Build A == Build B`, 0 leak di percorsi macchina, `fdev verify-merge --params --transition` con 0 violazioni e 0 inconclusive su tutti i 14 contratti.
- [x] **Costanti v1.0 congelate & Threat Model:** [`docs/PHASE4-RECALIBRATION.md`](PHASE4-RECALIBRATION.md), [`docs/THREAT-MODEL.md`](THREAT-MODEL.md), [`docs/PHASE5-LDI-HOTSPOT.md`](PHASE5-LDI-HOTSPOT.md).
- [x] **UI offline Zero-CDN:** `npm run build` (`tsc --noEmit && vite build`), `npm test`, audit `ZERO_CDN_OK` (0 URL esterni in `ui/dist/`), contatti/sorgente e nota trasparenza denylist visibili nella modale *Info & Sorgente*.
- [x] **Upgrade live `v1.0 → v1.1` + Delegate + Migrazione interrotta + Cerimonia Denylist:** verificati su nodo `freenet network` isolato tramite [`scripts/verify-phase9.ps1`](../scripts/verify-phase9.ps1).

### Smoke test post-pubblicazione (da eseguire subito dopo il deploy pubblico)
1. Aprire `http://<gateway>/v1/contract/web/<webapp_id>/` in una finestra browser pulita (cache vuota, DevTools Network aperto):
   - Verificare **0 richieste verso domini esterni** (solo gateway Freenet locale).
   - Verificare badge **`WASM: geolattice-common OK`** e caricamento della base vettoriale offline z0–z7.
2. Verificare la finestra **Info & Sorgente** (versione, licenza, contatto manutentore configurato, hash `MaintainerRegistry`).
3. Creare un punto di test in un layer di staging, verificare propagazione `PUT/UPDATE/GET`, Time Machine e ripristino chiavi dal `user-delegate` dopo ricaricamento della scheda.
