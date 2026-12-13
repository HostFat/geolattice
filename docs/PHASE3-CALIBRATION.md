# GeoLattice — Rapporto di Calibrazione Fase 3 (Costanti Provvisorie)

> **STATO: COSTANTI PROVVISORIE.** Tutti i valori calibrati in questo documento provengono dal simulatore deterministico su corpus sintetico (`tools/calibrate`) e **non sono ancora congelati**. Saranno ri-calibrati sulle dimensioni reali e sui costi effettivi dei contratti compilati alla fine della **Fase 4** prima del congelamento definitivo v1.0.

---

## 1. Riepilogo costanti provvisorie (`common`)

| Parametro | Valore provvisorio | Dove vive | Natura |
|---|---:|---|---|
| `k_mass_cap` (`k`) | `8.0` | `common::ranking::RankingConstants` | Client-side |
| `lambda_decay` (`λ`) | `1/90` (emivita **90 giorni** in base 2) | `common::ranking::RankingConstants` | Client-side |
| `future_grace_secs` / `future_slope_mult` / `max_delta_days` | `3600 s` / `4×` / `365 d` | `common::ranking::RankingConstants` | Client-side |
| `post_fork_future_cutoff_secs` | `86400 s` (`24 h`) | `common::ranking::RankingConstants` | Client-side |
| `tau_promo` / `s_min_floor` | `0.50` / `25.0` | `common::ranking::GovernanceThresholds` | Client-side |
| `dag_parents_empty_fallback_ratio` | `0.30` (`30%`, dirottamento a `Q_notice`) | `common::ranking::GovernanceThresholds` | Client-side |
| `Q_notice_min` / `Q_succession_min` / `Q_fork_min` | `28` / `32` / `40` | `common::ranking::GovernanceThresholds` | **Normativo** (`validate_state`) |
| `α_notice` / `α_succession` / `α_fork` | `0.15` / `0.30` / `0.33` | `common::ranking::GovernanceThresholds` | **Advisory** client (stato UI *"Successione contestata"*) |
| `K_verify` | `3` attestazioni indipendenti | `common::ranking::GovernanceThresholds` | Client-side / compattazione |
| `stage1_arrival_window_secs` / `stage1_arrival_soft_cap` | `3600 s` / `8` layer/ora | `common::ranking::GovernanceThresholds` | Non normativo (ordinamento Stadio 1) |
| `PowCurveConfig` (`b_min_q8`, `slope_q8`) | `4608` (`18.0 b`), `44` (`~0.172 b/raddoppio`) | `common::pow::PowCurveConfig` | **Normativo** (BLAKE3-only) |
| `tier_floors_q8` (`[Global, Res0, Res1, Res2]`) | `[5888, 5504, 5120, 4608]` (`[23.0, 21.5, 20.0, 18.0]` bit) | `common::pow::PowCurveConfig` | **Normativo** (pavimento equità mobile) |
| `PowFloorsConfig` (`signal`, `deny`, `point`, `report`, `ratchet_max`) | `[15.0, 16.0, 17.0, 18.0, 21.0]` bit | `common::pow::PowFloorsConfig` | **Normativo** |

---

## 2. Anomalie intercettate dalla simulazione

1. **Bug nella bozza iniziale di `slope_q8` (`90` → `44`):** con `slope_q8 = 90` (`0.35` bit/raddoppio), un layer `Global` (`510M km²`) saliva a **`28.16 bit`** (`~1.496 s` = **25 minuti** su uno smartphone Android da 90 € a `200 kH/s` in WASM single-thread). Riducendo `slope_q8` a `44` (`~0.172` bit/raddoppio) e allineando `tier_floors_q8 = [23.0, 21.5, 20.0, 18.0]` bit, la curva rimane monotona, differenzia per area *all'interno* di ogni tier (`Res2`: `18.17–19.13 b`; `Res1`: `20.00–21.12 b`; `Res0`: `21.50–21.98 b`; `Global`: `23.00 b`), e mantiene la creazione di un layer `Global` entro **`41.9 s`** attesi su hardware da 90 € (`24.0 s` a `350 kH/s`), riprendibile su sospensione.
2. **Correzione dell'emivita documentata per `λ = 1/90`:** con decadimento in base 2 (`2^(-Δd / 90)`), l'emivita esatta è **90 giorni** (50% a 90g, 25% a 180g, ~6% a 365g), non ~62,4 giorni (che valeva in base `e`). La sensibilità mostra che 90 giorni bilancia bene mappe civiche stagionali/trimestrali e declassamento dei layer abbandonati.
3. **Alzamento di `α_succession` (`0.25 → 0.30`) e `α_fork` (`0.30 → 0.33`):** su un micro-layer di quartiere da 8 contributori (`W_active ≈ 64.8`), un attacco Sybil di `35` chiavi × `4` punti non controfirmati (`140` punti PoW, `client_W = 17.5`) superava marginalmente `0.25 × 64.8 = 16.2`. Con `α_succession = 0.30` (`19.44 > 17.5`), l'attacco viene marcato **"Successione contestata"** su **tutte** le taglie di layer (`8`, `25`, `100`, `1.000` contributori), mentre le coalizioni oneste passano regolarmente.

---

## 3. Risultati delle 5 suite di simulazione

### Suite 1 — Formula di rango unica `S` e penalità di arrivo Stadio 1
- **Spammer solitario (`1.000` punti, 1 autore, `1 km²`):** `S = 5.05`, battuto di **`99.4×`** da una comunità cittadina (`500` punti, `180` autori, `100 km²`, `S = 501.92`) e di **`25.1×`** da una comunità di quartiere (`60` punti, `18` autori, `2 km²`, `S = 126.46`).
- **Layer globale in viewport cittadina (`10.000` punti, `5` nella viewport, `510M km²`):** `S = 1.88`, battuto di **`267×`** dal layer cittadino locale (`S = 501.92`).
- **Attacco timestamp futuro:** clock skew onesto `+45 min` → `Δd = 0` (nessuna penalità); `+2 h` → `Δd = 4 d` (nessuna scogliera improvvisa); anno `2099` → `Δd = 365 d` (`S` crolla del 94%, mai `Δd = 0`).
- **Limite onesto confermato (da riportare nel Threat Model Fase 4):** `S` da solo non distingue `20` chiavi Sybil che pagano `80` PoW (`sybil_burst_20x4`, `S = 221.70`) da `20` contributori umani senza segnali sociali; la difesa contro Sybil con budget PoW resta l'accoppiata `ModFilter` + `Dispute` + peso di controfirma + penalità di arrivo Stadio 1.
- **Penalità di arrivo Stadio 1 (non normativa, soft cap = `8` layer/ora):** `≤ 8/h` → moltiplicatore `1.00`; `16/h` → `0.25`; `64/h` → `0.0156`; `200/h` → `0.0016`. Può divergere temporaneamente tra client con osservazioni diverse e non blocca mai `validate_state`.

### Suite 2 — Promozione `fork_notices` e fallback `Q_notice`
Con `τ_promo = 0.50`, `S_min_floor = 25.0`, `dag_parents_empty_fallback_ratio = 0.30`:
- Fork vuoto (`S_own = 0`) o micro-spam (`2×4` punti, `S_own = 6.34`) su parent morto → **`NotPromoted`** (bloccati da `S_min_floor = 25.0`).
- Fork di quartiere reale (`8×4` punti, `S_own = 50.33`) su parent fermo (`S_post_fork = 0.93`) → **`PromotedByScore`**.
- Fork di minoranza (`15×4` punti, `S_own = 35.69`) contro parent sano (`S_post_fork = 220.51`) → **`NotPromoted`**.
- Parent ostile che inietta punti futuri `+30 d` → esclusi da `S_post_fork` (`ts > now + 86400`), il fork promuove regolarmente.
- Parent ostile con `45%` punti a `dag_parents` vuoto (`> 30%`) oppure parent grande con `40 > 32` shard attivi → **`DivertedToQNotice`** (dirottamento esplicito al quorum `Q_notice`, mai blocco permanente).

### Suite 3 — Quorum di Governance (`Q_*_min` normativo vs `α_* · W_active` advisory)
Poiché ogni `WeightedAck` produce al massimo `16 − 3 = 13` punti di peso normativo:
- `Q_notice_min = 28`, `Q_succession_min = 32`, `Q_fork_min = 40` garantiscono strutturalmente `≥ 3` acker distinti per notice/successione (`2 × 13 = 26 < 28`) e `≥ 4` acker distinti per `Superseded` senza owner (`3 × 13 = 39 < 40`).
- **Coppia collusa (`2 × 16` punti controfirmati a vicenda):** `norm_W = 26` → **`RejectedNormative`** su tutti i quorum.
- **`20` Sybil × `1` punto:** `norm_W = 0` → **`RejectedNormative`**.
- **`35` Sybil × `4` punti non controfirmati (`140` PoW):** supera `Q_succession_min = 32`, ma il fattore qualità `0.5` riduce `client_W` a `17.5` → **`ContestedAdvisoryFailed`** (*"Successione contestata"*) su tutte le taglie da `8` a `1.000` contributori.
- **Coalizioni oneste:** passano su `tiny_nbhd_8` (al 50%: 2 veterani + 2 casuali), `small_comm_25`, `medium_city_100` e `large_region_1000` (al ~35% attivo). Nota: su `tiny_nbhd_8` la soglia `Q_fork_min = 40` richiede ≥ 4 veterani/50%+ per sovrascrivere il parent in LDI senza owner, scelta volutamente prudente.

### Suite 4 — Curva unica BLAKE3 `target_q8` e benchmark reale
Benchmark reale single-thread nativo su macchina host (`geolattice-calibrate --release`, `500.000` chiamate a `pow_digest`): **`12.60 – 14.27 MH/s`**.

| Zona / Operazione | Tier | Bit | `target_q8` | Android 90 € `200 kH/s` (atteso / p95) | Android 90 € `350 kH/s` | Desktop WASM `3 MH/s` | RTX 4090 `4 GH/s` (trasparenza) |
|---|---|---:|---:|---:|---:|---:|---:|
| Signal (`Countersign`/`Dispute`/`Vote`) | — | 15.00 | 3840 | 0.16 s / 0.49 s | 0.09 s | 0.01 s | — |
| `DenyEntry` / `DenyRevocation` | — | 16.00 | 4096 | 0.33 s / 0.98 s | 0.19 s | 0.02 s | — |
| `PointImmutable` default | — | 17.00 | 4352 | 0.66 s / 1.96 s | 0.37 s | 0.04 s | — |
| `Report` / LDI `CounterClaim` | — | 18.00 | 4608 | 1.31 s / 3.93 s | 0.75 s | 0.09 s | — |
| Layer Quartiere (`1 km²`) | `Res2` | 18.17 | 4652 | 1.5 s / 4.4 s | 0.8 s | 0.10 s | ~13.545 /s |
| Layer Città (`100 km²`) | `Res2` | 19.13 | 4897 | 2.9 s / 8.6 s | 1.6 s | 0.19 s | ~6.977 /s |
| Layer Metro (`2.500 km²`) | `Res1` | 20.00 | 5120 | 5.2 s / 15.7 s | 3.0 s | 0.35 s | ~3.815 /s |
| Layer Nazione (`300.000 km²`) | `Res1` | 21.12 | 5406 | 11.4 s / 34.1 s | 6.5 s | 0.76 s | ~1.759 /s |
| Layer Continente (`10M km²`) | `Res0` | 21.98 | 5628 | 20.7 s / 62.2 s | 11.9 s | 1.38 s | ~964 /s |
| Layer Globale (`510M km²`) | `Global` | 23.00 | 5888 | 41.9 s / 125.7 s | 24.0 s | 2.80 s | ~477 /s |
| Tetto ratchet `PointImmutable` sotto attacco | — | 21.00 | 5376 | 10.49 s / 31.42 s | 5.99 s | 0.70 s | — |

> **Dichiarazione esplicita:** come dimostra la colonna `RTX 4090`, `tier_floors_q8` **non** è un muro anti-GPU: è un pavimento di equità per non escludere i telefoni da 90 € (e tenere ogni verifica PoW sotto `5 µs` anche per 30+ punti per viewport). La difesa anti-squat resta `S = 0` + `Refine`-gating + penalità di arrivo Stadio 1 + eviction.

### Suite 5 — Compattazione `K_verify = 3`, banda e sfiducia locale
- `K_verify = 3` è il punto di ginocchio netto: probabilità che tutti e `K` gli attestatori siano collusi scende a **`0.10%`** (`f = 10%`) / **`1.56%`** (`f = 25%`), mantenendo liveness **`98.87%`** con 8 subscriber (`83.69%` con 5 subscriber al 70% di uptime). Con `K = 4` o `5`, la liveness su shard piccoli (5 subscriber) crolla a `52.8%` / `16.8%`, bloccando lo shard in regime `1 + |S|`.
- Moltiplicatori di banda confermati: **`1×`** normale (dopo `K_verify = 3`, con headroom `1.5 → 1.8 MB` per guarigione CRDT), **`2×`** saturo (`E_new + overflow_epoch`), **`1 + |S|`** pre-attestazione.
- Sfiducia compattatore per prossimità locale (`M = 10` manifest, `> 1%` **e** `≥ 2` compattazioni distinte): `0` falsi positivi su scritture tardive guarite o singolo bug isolato (`3%` su 1 sola compattazione); sfiducia attivata su omissioni croniche (`1.5%` su 3 compattazioni) e censura selettiva (`5%` su 2 compattazioni).
