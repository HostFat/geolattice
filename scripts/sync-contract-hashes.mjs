#!/usr/bin/env node
/**
 * Single Source of Truth for contract & delegate BLAKE3 hashes — WITH build-time on-disk verification!
 * Reads `migrations/registry.toml`, selects the highest `generation` for every `.wasm`
 * bundled in `ui/public/contracts/`, computes the ACTUAL BLAKE3 hash of each `.wasm` file
 * on disk (via `ui/public/geolattice_common.wasm`), fails immediately on any mismatch,
 * and emits `ui/src/freenet/contractHashes.generated.ts`.
 */
import fs from "node:fs";
import path from "node:path";

const repoRoot = path.resolve(import.meta.dirname, "..");
const registryPath = path.join(repoRoot, "migrations", "registry.toml");
const contractsDir = path.join(repoRoot, "ui", "public", "contracts");
const commonWasmPath = path.join(repoRoot, "ui", "public", "geolattice_common.wasm");
const outPath = path.join(repoRoot, "ui", "src", "freenet", "contractHashes.generated.ts");

async function loadBlake3Helper() {
  const wasmBytes = fs.readFileSync(commonWasmPath);
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const exp = instance.exports;
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  return (bytes) => {
    let hex = "";
    for (let i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, "0");
    const reqBytes = enc.encode(JSON.stringify({ op: "blake3_hex", data_hex: hex }));
    const ptr = exp.gl_alloc(reqBytes.length);
    new Uint8Array(exp.memory.buffer, ptr, reqBytes.length).set(reqBytes);
    const packed = BigInt(exp.gl_rpc(ptr, reqBytes.length));
    exp.gl_dealloc(ptr, reqBytes.length);
    const outPtr = Number(packed >> 32n);
    const outLen = Number(packed & 0xffffffffn);
    const resp = JSON.parse(dec.decode(new Uint8Array(exp.memory.buffer, outPtr, outLen)));
    exp.gl_dealloc(outPtr, outLen);
    if (resp.status !== "ok") throw new Error(resp.message || "blake3_hex failed");
    return resp.result.hash_hex;
  };
}

const blake3Of = await loadBlake3Helper();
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
  const actualHash = blake3Of(fs.readFileSync(path.join(contractsDir, `${name}.wasm`)));
  if (actualHash !== rec.hash) {
    throw new Error(
      `Build-time BLAKE3 mismatch for ${name}.wasm! on-disk=${actualHash}, registry(gen ${rec.gen})=${rec.hash}`
    );
  }
  entries[name] = rec.hash;
}

const content = `// AUTO-GENERATED & BUILD-TIME VERIFIED from migrations/registry.toml by scripts/sync-contract-hashes.mjs
// DO NOT EDIT MANUALLY — run \`node scripts/sync-contract-hashes.mjs\` after updating contracts.

export const EXPECTED_CONTRACT_HASHES: Record<string, string> = ${JSON.stringify(entries, null, 2)};
`;

fs.writeFileSync(outPath, content, "utf8");
console.log(
  `Verified & synced ${bundled.length} bundled contract BLAKE3 hashes -> ${path.relative(repoRoot, outPath)}`
);
for (const [k, v] of Object.entries(entries)) {
  console.log(`  ✓ ${k}: ${v.slice(0, 16)}…`);
}
