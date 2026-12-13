# GeoLattice — Public Freenet Release Checklist (`-ImmutableRelease`)

This checklist governs cutting an irreversible, zero-creator-power **burn-key** WebContainer release on Freenet.

## 1. Automated Pre-Flight Gates (all must pass)

```powershell
# 1. Verify all 9 bundled contract BLAKE3 hashes against migrations/registry.toml
node scripts/sync-contract-hashes.mjs

# 2. Typecheck, production UI build, and unit + scalability stress tests (2,010 pts / 30 shards / 365-pt overflow / EXIF strip)
npm run build --prefix ui
npm test --prefix ui

# 3. Deploy pre-release build to rolling dev container and verify ALL 3 live Freenet E2E suites:
pwsh -NoProfile -File scripts/deploy-freenet.ps1 -SkipUiBuild
node ui/tests/e2e-live-freenet.mjs      # 2-identity (pk_A vs pk_B), EXIF strip, ModFilter, Raid, Presidio, SignalContract, Retirement
node ui/tests/e2e-stress-freenet.mjs    # 4.4MB smartphone photo resize+strip, 6-pt burst, 10-shard viewport filter + pan-sync
node ui/tests/e2e-mobile-audit.mjs      # 390x844 smartphone layout, zero overlap/overflow, Local Hidden Layers persistence

# 4. Dry-run immutable pack check (runs tests + Zero-CDN + tar.xz without publishing or burning any key)
pwsh -NoProfile -File scripts/deploy-freenet.ps1 -ImmutableRelease -DryRun -SkipUiBuild
```

## 2. Manual Real-World Verification (Recommended Before Burn-Key)
- **Real smartphone test (Android / iOS):** Open the dev container URL through a reachable Freenet gateway on a phone, upload a real 4–10 MB camera photo, verify `EXIF <date>` is extracted and `bytes <= 480 KiB, exif=none` on Freenet, and test `☰ Panel`, `+ New`, `Hide Demos`, and touch pan/zoom.
- **Two-node P2P propagation test:** Publish a layer + point + photo on Node A, then open the same container on a separate Freenet Node B and click `Discover LDI` to verify real multi-hop P2P discovery and `UpdateNotification` propagation.

## 3. Cutting the Final Immutable Burn-Key Release

> **IMPORTANT:** `-ImmutableRelease` generates a fresh ephemeral Ed25519 signing key in `%TEMP%`, signs the WebContainer, publishes it to Freenet, records the resulting permanent `ContractInstanceId` in `%APPDATA%\geolattice\immutable-releases.log`, and **permanently destroys the signing key**. Nobody — including the creator — can ever alter or take down the published WebContainer afterward.

```powershell
pwsh -NoProfile -File scripts/deploy-freenet.ps1 -ImmutableRelease
```

### User Migration Notice (Moving from Dev Container to Immutable Container)
Because Freenet isolates `user-delegate` storage per WebContainer `ContractInstanceId` (`OriginPolicy::SameWebApp`), existing testers migrating from the dev container to the immutable release should:
1. In the old container: click **Export Seed** (save 64-hex Ed25519 seed offline) and **Export Workspace** (saves published layer pointers & local Hidden Layers list).
2. In the new immutable container (`https://freenet.org/open/#<IMMUTABLE_ID>/`): click **Import** (paste 64-hex seed) and **Import Workspace** (select the `.json` file).
