#!/usr/bin/env node
/**
 * Single Source of Truth for contract & delegate BLAKE3 hashes.
 * Reads `migrations/registry.toml`, selects the highest `generation` for every
 * `.wasm` bundled in `ui/public/contracts/`, verifies every bundled file is
 * registered, and emits `ui/src/freenet/contractHashes.generated.ts`.
 */
import fs from "node:fs";
import path from "node:path";

const repoRoot = path.resolve(import.meta.dirname, "..");
const registryPath = path.join(repoRoot, "migrations", "registry.toml");
const contractsDir = path.join(repoRoot, "ui", "public", "contracts");
const outPath = path.join(repoRoot, "ui", "src", "freenet", "contractHashes.generated.ts");

const toml = fs.readFileSync(registryPath, "utf8");
const latest = new Map();

for (const block of toml.split("[[entry]]").slice(1)) {
  const comp = block.match(/component\s*=\s*"([^"]+)"/)?.[1];
  const gen = Number(block.match(/generation\s*=\s*(\d+)/)?.[1] ?? "0");
  const hash = block.match(/code_hash\s*=\s*"([0-9a-f]{64})"/i)?.[1]?.toLowerCase();
  if (!comp || !hash) continue;
  const prev = latest.get(comp);
  if (!prev || gen > prev.gen) {
    latest.set(comp, { gen, hash });
  }
}

const bundled = fs
  .readdirSync(contractsDir)
  .filter((f) => f.endsWith(".wasm"))
  .map((f) => f.replace(/\.wasm$/, ""))
  .sort();

const entries = {};
for (const name of bundled) {
  const rec = latest.get(name);
  if (!rec) {
    throw new Error(`Bundled contract ${name}.wasm is missing from migrations/registry.toml!`);
  }
  entries[name] = rec.hash;
}

const content = `// AUTO-GENERATED from migrations/registry.toml by scripts/sync-contract-hashes.mjs
// DO NOT EDIT MANUALLY — run \`node scripts/sync-contract-hashes.mjs\` after updating contracts.

export const EXPECTED_CONTRACT_HASHES: Record<string, string> = ${JSON.stringify(entries, null, 2)};
`;

fs.writeFileSync(outPath, content, "utf8");
console.log(
  `Synced ${bundled.length} bundled contract hashes from migrations/registry.toml -> ${path.relative(repoRoot, outPath)}`
);
for (const [k, v] of Object.entries(entries)) {
  console.log(`  ${k}: ${v.slice(0, 16)}…`);
}
