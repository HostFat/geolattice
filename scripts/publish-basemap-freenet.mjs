#!/usr/bin/env node
/**
 * Idempotent Freenet publisher for GeoLattice Tier B HD Basemap tiles (54 tiles)
 * and Global Search Index chunks (4 chunks).
 *
 * Uses immutable `MediaChunkContract` (`retirement_authority: None`, verified via BLAKE3)
 * over the local Freenet node WebSocket (`encodingProtocol=native`), using Rust WASM
 * wire encoding (`ui/public/geolattice_common.wasm`).
 *
 * Usage:
 *   node scripts/publish-basemap-freenet.mjs [--port 7509] [--force] [--only-region 51.5,-0.1]
 */

import fs from "node:fs";
import path from "node:path";

const repoRoot = path.resolve(import.meta.dirname, "..");
const outDirB = path.join(repoRoot, ".verify-tmp", "basemap-b");
const manifestPath = path.join(outDirB, "manifest.json");
const wasmPath = path.join(repoRoot, "ui", "public", "geolattice_common.wasm");
const mediaChunkWasmPath = path.join(repoRoot, "ui", "public", "contracts", "media-chunk.wasm");

const args = process.argv.slice(2);
let port = 7509;
let forcePut = false;
let onlyCoord = null; // optional [lat, lon] to publish only covering tiles + search chunks (for fast isolated E2E)

for (let i = 0; i < args.length; i++) {
  if (args[i] === "--port" && args[i + 1]) port = Number(args[++i]);
  else if (args[i] === "--force") forcePut = true;
  else if (args[i] === "--only-region" && args[i + 1]) {
    const [lat, lon] = args[++i].split(",").map(Number);
    if (Number.isFinite(lat) && Number.isFinite(lon)) onlyCoord = [lat, lon];
  }
}

if (!fs.existsSync(manifestPath)) {
  throw new Error(`Missing ${manifestPath}. Run 'node scripts/pack-basemap-glm2.mjs' first.`);
}
const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
const mediaChunkWasmHex = fs.readFileSync(mediaChunkWasmPath).toString("hex");

// Load Rust WASM RPC helper
const wasmBytes = fs.readFileSync(wasmPath);
const { instance } = await WebAssembly.instantiate(wasmBytes, {});
const exports = instance.exports;
const enc = new TextEncoder();
const dec = new TextDecoder();

function rpc(req) {
  const payload = enc.encode(JSON.stringify(req));
  const ptr = exports.gl_alloc(payload.length);
  new Uint8Array(exports.memory.buffer, ptr, payload.length).set(payload);
  const packed = exports.gl_rpc(ptr, payload.length);
  exports.gl_dealloc(ptr, payload.length);
  const resPtr = Number(packed >> 32n);
  const resLen = Number(packed & 0xffffffffn);
  const outBytes = new Uint8Array(exports.memory.buffer, resPtr, resLen).slice();
  exports.gl_dealloc(resPtr, resLen);
  const parsed = JSON.parse(dec.decode(outBytes));
  if (parsed.status === "err") throw new Error(parsed.message || "WASM RPC failed");
  return parsed.result;
}

const wsUrl = `ws://127.0.0.1:${port}/v1/contract/command?encodingProtocol=native`;
console.log(`[publish-basemap] Connecting to ${wsUrl} ...`);

const ws = new WebSocket(wsUrl);
ws.binaryType = "arraybuffer";

await new Promise((resolve, reject) => {
  const timer = setTimeout(() => reject(new Error(`WS connect timeout to ${wsUrl}`)), 10_000);
  ws.addEventListener("open", () => {
    clearTimeout(timer);
    resolve();
  });
  ws.addEventListener("error", () => {
    clearTimeout(timer);
    reject(new Error(`WS connect failed to ${wsUrl}`));
  });
});

let pendingResolve = null;
let pendingReject = null;
let pendingFilter = null;

ws.addEventListener("message", (ev) => {
  const buf = Buffer.from(ev.data);
  try {
    const decoded = rpc({ op: "freenet_decode_host_response", frame_hex: buf.toString("hex") });
    if (pendingResolve && pendingFilter) {
      if (decoded.kind === "error") {
        const rej = pendingReject;
        pendingResolve = pendingReject = pendingFilter = null;
        rej(new Error(decoded.message || "Freenet host error"));
      } else if (pendingFilter(decoded)) {
        const res = pendingResolve;
        pendingResolve = pendingReject = pendingFilter = null;
        res(decoded);
      }
    }
  } catch (err) {
    if (pendingReject) {
      const rej = pendingReject;
      pendingResolve = pendingReject = pendingFilter = null;
      rej(err);
    }
  }
});

function sendAndWait(frameHex, filter, timeoutMs = 20_000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pendingResolve = pendingReject = pendingFilter = null;
      reject(new Error(`Freenet RPC timeout (${timeoutMs} ms)`));
    }, timeoutMs);
    pendingFilter = filter;
    pendingResolve = (val) => {
      clearTimeout(timer);
      resolve(val);
    };
    pendingReject = (err) => {
      clearTimeout(timer);
      reject(err);
    };
    ws.send(Buffer.from(frameHex, "hex"));
  });
}

async function isAlreadyCached(contractId) {
  try {
    const req = rpc({ op: "freenet_encode_get_contract", contract_id: contractId, subscribe: false });
    const resp = await sendAndWait(
      req.frame_hex,
      (m) => m.kind === "get_response" && m.contract_id === contractId,
      4_000
    );
    return Boolean(resp.state_hex && resp.state_hex.length > 0);
  } catch {
    return false;
  }
}

async function publishImmutableChunk(label, filePath, expectedHash, expectedCid) {
  const data = fs.readFileSync(filePath);
  if (!forcePut && (await isAlreadyCached(expectedCid))) {
    return { status: "cached", bytes: data.length };
  }
  const built = rpc({
    op: "build_media_chunk_contract",
    data_hex: data.toString("hex"),
    layer_id_hex: "",
    layer_owner_pk_hex: "",
  });
  if (built.blob_hash_hex !== expectedHash) {
    throw new Error(`BLAKE3 mismatch on ${label}: file=${built.blob_hash_hex} != manifest=${expectedHash}`);
  }
  const putReq = rpc({
    op: "freenet_encode_put_contract",
    wasm_hex: mediaChunkWasmHex,
    params_hex: built.params_hex,
    state_hex: built.state_hex,
    subscribe: false,
  });
  if (putReq.contract_id !== expectedCid) {
    throw new Error(`ContractId mismatch on ${label}: got ${putReq.contract_id}, expected ${expectedCid}`);
  }
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      await sendAndWait(
        putReq.frame_hex,
        (m) => m.kind === "put_response" && m.contract_id === expectedCid,
        60_000
      );
      return { status: "put", bytes: data.length };
    } catch (err) {
      if (attempt === 3) throw err;
      console.log(`[publish-basemap]   retry ${attempt}/2 for ${label} after: ${err.message}`);
      await new Promise((r) => setTimeout(r, 1500));
    }
  }
  return { status: "put", bytes: data.length };
}

const items = [];
for (const t of manifest.tiles) {
  if (onlyCoord) {
    const [lat, lon] = onlyCoord;
    if (lat < t.minLat - 1 || lat > t.maxLat + 1 || lon < t.minLon - 1 || lon > t.maxLon + 1) continue;
  }
  items.push({
    label: `tile:${t.id}`,
    file: path.join(outDirB, t.file),
    blake3Hex: t.blake3Hex,
    contractId: t.contractId,
  });
}
for (const s of manifest.searchChunks) {
  items.push({
    label: `search:${s.id}`,
    file: path.join(outDirB, s.file),
    blake3Hex: s.blake3Hex,
    contractId: s.contractId,
  });
}

let putCount = 0;
let cachedCount = 0;
let totalBytes = 0;
const t0 = Date.now();

for (let i = 0; i < items.length; i++) {
  const it = items[i];
  const res = await publishImmutableChunk(it.label, it.file, it.blake3Hex, it.contractId);
  totalBytes += res.bytes;
  if (res.status === "put") putCount++;
  else cachedCount++;
  const pct = (((i + 1) / items.length) * 100).toFixed(0).padStart(3, " ");
  console.log(
    `[publish-basemap] [${pct}%] ${it.label.padEnd(16)} ${res.status.toUpperCase().padEnd(6)} ${(res.bytes / 1024)
      .toFixed(1)
      .padStart(6)} KB  (${it.contractId.slice(0, 14)}…)`
  );
}

ws.close();
const elapsed = ((Date.now() - t0) / 1000).toFixed(1);
console.log(
  `[publish-basemap] COMPLETE in ${elapsed}s: ${putCount} PUT, ${cachedCount} already cached (${(
    totalBytes /
    1024 /
    1024
  ).toFixed(2)} MB across ${items.length} immutable contracts).`
);
