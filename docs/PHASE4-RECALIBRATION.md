# GeoLattice — Ri-calibrazione Fase 4 & Congelamento Costanti v1.0

> **STATO: CONGELATO PER v1.0.** Tutte le costanti precedentemente marcate *provvisorie* in Fase 3 sono state verificate sulle dimensioni WASM e CBOR reali dei contratti compilati e sui test `fdev verify-merge`, e vengono congelate qui come riferimento v1.0.

---

## 1. Misure reali dei contratti compilati (WASM riproducibile + `fdev verify-merge`)

Ogni binario è stato compilato due volte da zero in directory target pulite via `scripts/build-contracts.ps1` (`--locked`, path remap canonico, 0 leak di percorsi macchina) e verificato con `fdev 0.3.297 verify-merge --params --transition`:

| Componente | Fase | WASM (bytes) | BLAKE3 riproducibile (v0.1) | `fdev verify-merge` |
|---|---|---:|---|---|
| `vocab` | 2 | 216,411 | `1d9a2215ba9a5c386043b6a87596b2942a186b799e86a352cce80b1a58f10cc3` | 6/6 held, 0 viol, 0 inc |
| `maintainer-registry` | 2 | 238,603 | `5e8f757f970c70b4b26224b28fb35b447b8b1de38c1f1dee91884e4db3b81e95` | 90/90 held, 0 viol, 0 inc |
| `deny-shard` | 2 | 310,954 | `fb7bc8b55193f0d22e5aa3772ff8ff9748b9da7a8c9b8255ec592d653660305d` | 123/123 held, 0 viol, 0 inc |
| `user-delegate` | 1 | 282,170 | `c6e4771b65175729137c9b4bb72237828128d9a8c823b3afceec16f77f1c4426` | unit + v1→v2 export/import OK |
| `layer` | 4 | 396,815 | `0a8465dba67a511e2c5ff3f8296bdd2c26b7f585f7e9636713e5a1fbd8edb8fd` | 91/91 held, 0 viol, 0 inc |
| `spatial-bucket` | 4 | 357,170 | `7bbdd3fe5ecc83c0ae8cad98ab0498fbfd05eec31da457d03defb01c4331afc8` | 89/89 held, 0 viol, 0 inc |
| `shard-manifest` | 4 | 315,501 | `64f42a09b0891bd1cf093c55e185edd0b2247a0ea9333b7e4619add1ec9eb9eb` | 90/90 held, 0 viol, 0 inc |
| `mod-filter` | 4 | 238,768 | `f88af0caf49ba7fda5b6263e242938131132f92a80953609da99c10101e61b65` | 60/60 held, 0 viol, 0 inc |
| `signal` | 4 | 230,859 | `c14f6a033bc4c581d2d4aa154be0d7dcd26d771ff80cd4d4d9c17d76a4960c4f` | 90/90 held, 0 viol, 0 inc |

---

## 2. Misure reali CBOR e verifica dei budget di stato

Misurate da `geolattice-verify-gate gen-phase4-corpora` sui record firmati canonici reali:

| Record / Stato reale | Byte CBOR misurati | Cap configurato | Capacità effettiva / note |
|---|---:|---:|---|
| `PointImmutable` (testo + 2 tag + `MediaRef` + `SanitizedExif`) | **892 B** | `4,096 B` max/punto | `360` punti tipici ≈ `321 KB` (peggior caso `1.44 MB`) |
| `PointImmutable` (solo testo + 2 tag) | **552 B** | `4,096 B` max/punto | `360` punti testuali ≈ `199 KB` |
| `PointRevision` (con `CoModCert` incorporato) | **605 B** | `2,048 B` max/rev | `180` revisioni tipiche ≈ `109 KB` (peggior caso `360 KB`) |
| `SpatialBucketState` (`360` pt + `180` rev) | **~379 KB** tipico | **`1.80 MB`** hard cap | Garantito `≤ 1.80 MB` anche saturando ogni record; headroom compattazione `1.50 → 1.80 MB` ampio |
| `LayerState` (canary + cert + ratchet + succession 7 header) | **4,338 B** | `32` succession max | Anche 32 successioni concorrenti restano `< 700 KB` |
| `ShardManifestState` (comp + att + overflow + split 6 figli) | **1,260 B** | `256` comp / `1024` att | Ampiamente sotto `512 KB` |
| `ModFilterEvent` | **287 B** | `4,096` eventi + `4,096` perm | `4,096` eventi ≈ `1.18 MB` (sotto `1.80 MB`) |
| `SignalRecord` | **295 B** | `4,096` segnali | `4,096` segnali ≈ `1.21 MB` (sotto `1.80 MB`) |

---

## 3. Costanti v1.0 congelate

Le costanti provvisorie della Fase 3 (`docs/PHASE3-CALIBRATION.md`) risultano pienamente coerenti con i budget CBOR e WASM misurati e vengono **congelate per v1.0** senza ulteriori modifiche al wire-format:

- **PoW BLAKE3-only (`target_q8`, `256 = 1 bit`):**
  - `b_min_q8 = 4608` (`18.00 bit`), `slope_q8 = 44` (`~0.172 bit/raddoppio`)
  - `tier_floors_q8 = [5888, 5504, 5120, 4608]` (`[23.0, 21.5, 20.0, 18.0]` bit per `[Global, Res0, Res1, Res2]`)
  - Operazioni: `signal = 15.0 b`, `deny = 16.0 b`, `point_default = 17.0 b`, `report/counter_claim = 18.0 b`, `point_ratchet_ceiling = 21.0 b`.
- **Ranking `S` e governance:**
  - `k = 8.0`, `λ = 1/90` (emivita esatta 90 giorni), grace `+1 h`, penalità futura `4×` fino a `365 d`, cutoff `S_post_fork = +24 h`.
  - `τ_promo = 0.50`, `S_min_floor = 25.0`, `dag_parents_empty_fallback_ratio = 0.30`, `MAX_FORK_SNAPSHOT_TIPS = 32`.
  - Normativi: `Q_notice_min = 28`, `Q_succession_min = 32`, `Q_fork_min = 40`.
  - Advisory client: `α_notice = 0.15`, `α_succession = 0.30`, `α_fork = 0.33`; qualità header `0.5` non controfirmati vs `2.0` controfirmati.
  - Compattazione: `initial_bytes ≤ 1.50 MB`, cap `1.80 MB`, `K_verify = 3`, `M = 10` manifest (`> 1%` su `≥ 2` compattazioni per sfiducia locale), split H3 `6`/`7` figli max profondità `8`.
  - Ordinamento Stadio 1 (non normativo): `stage1_arrival_window_secs = 3600`, `stage1_arrival_soft_cap = 8`.
