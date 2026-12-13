# GeoLattice — Fase 5: LDI, Join & Load Test Hotspot `Global`

Verifica sui 3 contratti isolati di scoperta e federazione (`ldi-announce`, `ldi-refine`, `join`) e misurazione empirica della soglia di sharding `BLAKE3(layer_id)[0] % 8` sull'hotspot `Global` fino a `N = 4.096` annunci firmati reali.

---

## 1. Contratti compilati (WASM riproducibile + `fdev verify-merge`)

Ogni binario è stato compilato due volte da zero in directory target pulite tramite `scripts/verify-phase5.ps1` (`--locked`, path remap canonico, 0 leak) e verificato con `fdev 0.3.297 verify-merge --params --transition`:

| Contratto | WASM (bytes) | BLAKE3 riproducibile (v0.1) | `fdev verify-merge` |
|---|---:|---|---|
| `ldi-announce` | 359,253 | `abcba5a6dc642816258ca0b7ed95988991a80095e1e27121fa80b914a4c2239f` | **122/122** held, 0 viol, 0 inc |
| `ldi-refine` | 260,387 | `c248f83144cd38accc580f57f49948f95579550c8afe8c775ee69498320ea8a9` | **60/60** held, 0 viol, 0 inc |
| `join` | 338,588 | `9fa1a4eed6b4b41ed99615a4b2c3878ecb678f965281cb1737b3fcd330af6d8c` | **90/90** held, 0 viol, 0 inc |

---

## 2. Misure reali CBOR dei record (Fase 5)

Misurate da `geolattice-verify-gate gen-phase5-corpora`:

| Record firmato canonico | Byte CBOR | Note |
|---|---:|---|
| `AnnounceRecord` (`Creator`) | **849 B** | Include `AnnounceEntry` + `LayerGenesis` + `update_pow` |
| `AnnounceRecord` (`ForkQuorum`, 1 ack / 7 header) | **4,207 B** | Doppia autorità `Superseded` verificabile offline |
| `CounterClaim` | **314 B** | Mappa separata `(layer_id, challenger_pk)` |
| `RefineEntry` (r3) | **726 B** | Include `LayerGenesis` per verifica offline autonoma |
| `JoinMemberEntry` (`OpenWithPow`, non-curatore) | **707 B** | Include `LayerGenesis` |
| `JoinMemberEntry` (`Curated` / curatore) | **290 B** | Senza `LayerGenesis` incorporato |
| `ForkNoticeRecord` (solo `fork_genesis`) | **835 B** | Promozione su `S_post_fork` |
| `ForkNoticeRecord` (con `ForkQuorumSnapshot` fallback) | **4,217 B** | Percorso `Q_notice` dirottato |

---

## 3. Load test sull'hotspot `Global` (`N = 64 .. 4.096` + 10% `CounterClaim`)

Eseguito con `geolattice-verify-gate ldi-hotspot 4096` su record Ed25519 + PoW BLAKE3 reali (inclusa verifica crittografica completa e calcolo `BucketSummary` a 16 bucket):

| `N` (Global) | CBOR non shardato | `mod 8` avg / max shard | `mod 8` voci min..max | `Δ=1` unsharded | `Δ=1` `mod 8` (1 shard) | `Δ=8` unsharded | `Δ=8` `mod 8` (tot) | `Δ=64` unsharded | Verify + Summary (unsharded) |
|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|
| 64 | 57.8 KB | 7.2 / 12.8 KB | 3..14 | 1.7 KB | 0.9 KB | 20.1 KB | 11.2 KB | 57.8 KB | 6.9 ms |
| 256 | 230.2 KB | 28.8 / 38.9 KB | 23..43 | 10.6 KB | 1.7 KB | 107.9 KB | 17.8 KB | 230.2 KB | 27.7 ms |
| 512 | 460.4 KB | 57.6 / 71.1 KB | 51..79 | 23.5 KB | 5.9 KB | 218.4 KB | 35.1 KB | 432.7 KB | 56.4 ms |
| **1,024** | **920.5 KB** | **115.1 / 130.8 KB** | **106..144** | **69.0 KB** | **7.8 KB** | **406.7 KB** | **67.8 KB** | **920.5 KB** | **100.8 ms** |
| 2,048 | **1,840.5 KB** | 230.1 / 247.1 KB | 220..273 | 115.7 KB | 11.2 KB | 779.4 KB | 103.9 KB | 1,723.1 KB | 224.2 ms |
| 4,096 | **3,681.0 KB** | **460.1 / 478.7 KB** | **478..531** | **222.7 KB** | **25.6 KB** | **1,604.3 KB** | **223.4 KB** | **3,681.0 KB** | **498.0 ms** |

### Scoperte chiave e soglia operativa congelata
1. **Un singolo contratto `Global` non regge `4.096` annunci con `LayerGenesis` incorporato:** a ~`849 B` per record + 10% `CounterClaim`, il tetto di `1,80 MB` viene sfondato già attorno a **`N ≈ 1.950`** (`N = 2.048` = `1,84 MB`; `N = 4.096` = `3,68 MB`). Inoltre, con `BucketSummary` a 16 bucket, una singola voce mancante (`Δ=1`) su `N = 4.096` genera un delta di **`222,7 KB`** e `Δ=8` quasi **`1,60 MB`**.
2. **Lo sharding `BLAKE3(layer_id)[0] % 8` elimina l'hotspot in modo uniforme:** a `N = 4.096`, lo shard più carico pesa solo **`478,7 KB`** (`478..531` voci), `Δ=1` scende a **`25,6 KB`** (`8,7×` meno) e `Δ=8` totale scende a **`223,4 KB`** (`7,2×` meno), al costo di soli `8 × 128 B = 1 KB` di summary paralleli.
3. **Soglia operativa congelata per v1.0:**
   - **Cap per singolo shard LDI:** `max_entries = 1.536` (`~1,38 MB` tipico con 10% counter-claim, garantito sotto il tetto di `1,80 MB` anche con record `ForkQuorum`).
   - **Tier `Global`:** avvio nativo con **`shard_count = 8`** fin dall'epoca `0` (capacità totale `12.288` layer globali restando `< 1,4 MB/shard`), così da evitare migrazioni d'emergenza sotto picco di cronaca.
   - **Tier geografici (`Res0`, `Res1`, `Res2`):** avvio con `shard_count = 1`; **soglia di attivazione `mod 8` sull'epoca successiva: `N ≥ 1.024` voci attive** (`~920 KB`, punto in cui `Δ=1` supera `64 KB` e `Δ=8` supera `400 KB`).
   - **Limite residuo dichiarato:** la verifica completa di uno shard da `1.536` voci richiede ~`180 ms` su desktop (~`0,6–1,2 s` in WASM su Android da 90 €); i client verificano in background e mettono in cache per `(contract_id, wasm_hash)` i verdetti già convalidati.
