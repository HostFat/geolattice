/**
 * Pure synchronous BIP39 24-word mnemonic codec (256-bit entropy <-> 24 English words).
 *
 * - 100% Zero-CDN & zero external dependencies.
 * - Uses a self-contained FIPS 180-4 SHA-256 implementation so checksum computation works
 *   synchronously even inside Freenet's opaque `origin: "null"` sandboxed iframe where
 *   `crypto.subtle` may be restricted.
 * - Bijective with GeoLattice's 32-byte (64-hex) Ed25519 identity seed stored in `user-delegate`.
 */

import { BIP39_ENGLISH_WORDS } from "./bip39Wordlist";

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

/** Pure synchronous SHA-256 (FIPS 180-4) over arbitrary bytes. */
export function sha256(msg: Uint8Array): Uint8Array {
  const bitLenHi = Math.floor(msg.length / 0x20000000);
  const bitLenLo = (msg.length << 3) >>> 0;
  const padLen = ((msg.length + 9 + 63) & ~63) >>> 0;
  const buf = new Uint8Array(padLen);
  buf.set(msg);
  buf[msg.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(padLen - 8, bitLenHi, false);
  dv.setUint32(padLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = dv.getUint32(off + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, h0, false);
  odv.setUint32(4, h1, false);
  odv.setUint32(8, h2, false);
  odv.setUint32(12, h3, false);
  odv.setUint32(16, h4, false);
  odv.setUint32(20, h5, false);
  odv.setUint32(24, h6, false);
  odv.setUint32(28, h7, false);
  return out;
}

let wordToIndexMap: Map<string, number> | null = null;
function getWordIndexMap(): Map<string, number> {
  if (!wordToIndexMap) {
    wordToIndexMap = new Map<string, number>();
    for (let i = 0; i < BIP39_ENGLISH_WORDS.length; i++) {
      wordToIndexMap.set(BIP39_ENGLISH_WORDS[i], i);
    }
  }
  return wordToIndexMap;
}

/** Encode a 32-byte (64-hex) Ed25519 seed into its exact standard BIP39 24-word English mnemonic. */
export function entropyHexToMnemonic24(seedHex: string): string {
  const clean = seedHex.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error("Expected a 64-character hex seed (32 bytes / 256 bits).");
  }
  const entropy = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    entropy[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  const checksumByte = sha256(entropy)[0]; // 8 checksum bits for 256-bit entropy
  const combined = new Uint8Array(33);
  combined.set(entropy, 0);
  combined[32] = checksumByte;

  const words: string[] = new Array(24);
  for (let i = 0; i < 24; i++) {
    const bitStart = i * 11;
    let idx = 0;
    for (let b = 0; b < 11; b++) {
      const bitPos = bitStart + b;
      const byteVal = combined[bitPos >>> 3];
      const bit = (byteVal >>> (7 - (bitPos & 7))) & 1;
      idx = (idx << 1) | bit;
    }
    words[i] = BIP39_ENGLISH_WORDS[idx];
  }
  return words.join(" ");
}

/** Decode and checksum-verify a 24-word BIP39 English mnemonic back into its exact 64-hex seed. */
export function mnemonic24ToEntropyHex(phrase: string): string {
  const words = phrase
    .normalize("NFKD")
    .trim()
    .toLowerCase()
    .split(/[\s,;\r\n]+/)
    .filter((w) => w.length > 0)
    // Strip optional leading numbers like "1." or "24)" when pasting numbered backups
    .map((w) => w.replace(/^\d+[.):-]$/, ""))
    .filter((w) => w.length > 0);

  if (words.length !== 24) {
    throw new Error(`Expected exactly 24 BIP39 words (got ${words.length}).`);
  }

  const indexMap = getWordIndexMap();
  const combined = new Uint8Array(33);
  let bitPos = 0;
  for (let i = 0; i < 24; i++) {
    const idx = indexMap.get(words[i]);
    if (idx === undefined) {
      throw new Error(`Unknown BIP39 word #${i + 1}: "${words[i]}". Check spelling.`);
    }
    for (let b = 10; b >= 0; b--) {
      if ((idx >>> b) & 1) {
        combined[bitPos >>> 3] |= 1 << (7 - (bitPos & 7));
      }
      bitPos++;
    }
  }

  const entropy = combined.subarray(0, 32);
  const checksumByte = combined[32];
  const expectedChecksum = sha256(entropy)[0];
  if (checksumByte !== expectedChecksum) {
    throw new Error("Invalid BIP39 checksum — one or more words are mistyped or out of order.");
  }

  let hex = "";
  for (let i = 0; i < 32; i++) {
    hex += entropy[i].toString(16).padStart(2, "0");
  }
  return hex;
}

/**
 * Parse a user-supplied seed backup: accepts either a 24-word BIP39 English phrase
 * (including numbered lists like "1. abandon 2. ability ...") OR a legacy 64-hex seed.
 */
export function parseSeedInputToHex(raw: string): {
  seedHex: string;
  format: "bip39-24" | "hex-64";
} {
  const trimmed = raw.trim();
  if (/^[0-9a-f]{64}$/i.test(trimmed)) {
    return { seedHex: trimmed.toLowerCase(), format: "hex-64" };
  }
  // Remove inline numbering prefixes like "1.word" -> "word" as well
  const cleaned = trimmed.replace(/(^|\s)\d+[.):-]\s*/g, "$1");
  return { seedHex: mnemonic24ToEntropyHex(cleaned), format: "bip39-24" };
}
