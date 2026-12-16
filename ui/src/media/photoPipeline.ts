/**
 * Privacy-first Smartphone Photo Pipeline for GeoLattice:
 * 1. Extracts ONLY `DateTimeOriginal` (UTC calendar day) in Rust/WASM BEFORE stripping.
 * 2. Resizes & re-encodes large smartphone photos (e.g. 3–12 MB) via Canvas to fit <= 480 KiB
 *    (`MediaChunkContract` hard limit is 512 KiB).
 * 3. Strips ALL sensitive EXIF / GPS / XMP / IPTC / COM / PNG metadata segments (defense-in-depth:
 *    both via Canvas re-encoding AND pure byte-level JPEG/PNG metadata stripping).
 * 4. Fail-closed verification: asserts `extractExifCaptureDay(sanitized)` returns `"none"` so
 *    exact photographer GPS coordinates NEVER leave the browser!
 */

import { bytesToHex } from "../freenet/freenetWs";
import { GeoLatticeWasm } from "../wasm/bridge";

export const TARGET_MAX_CHUNK_BYTES = 480 * 1024; // 480 KiB headroom below 512 KiB contract cap
export const MAX_IMAGE_DIMENSION = 1600;

export interface SanitizedPhotoResult {
  bytes: Uint8Array;
  mimeType: string;
  originalSizeBytes: number;
  captureDayUtc: number;
  captureDateSource: "exif_datetime_original" | "upload_day_utc";
  rawExifDateTime?: string;
  strippedExifBytes: boolean;
  wasResized: boolean;
}

export interface PqExifMetadataPayload {
  schema: "geolattice.pq_exif.v1";
  captureDayUtc: number;
  captureDateSource: "exif_datetime_original" | "upload_day_utc";
  rawExifDateTime: string | null;
  orientation: number;
  mimeType: string;
  originalSizeBytes: number;
  sanitizedSizeBytes: number;
  fileName: string | null;
  coarseLat: number;
  coarseLon: number;
  sealedAtTs: number;
}

/**
 * Build the structured private EXIF metadata JSON to seal inside an opt-in
 * `PqExifEnvelope` (`ML-KEM-768 + X25519 + XChaCha20-Poly1305`).
 * Public `MediaChunkContract` bytes remain 100% EXIF/GPS-stripped (`exif=none`).
 */
export function buildPqExifMetadataJson(input: {
  sanitized: SanitizedPhotoResult;
  fileName?: string;
  coarseLat: number;
  coarseLon: number;
  orientation?: number;
  sealedAtTs: number;
}): string {
  const payload: PqExifMetadataPayload = {
    schema: "geolattice.pq_exif.v1",
    captureDayUtc: input.sanitized.captureDayUtc,
    captureDateSource: input.sanitized.captureDateSource,
    rawExifDateTime: input.sanitized.rawExifDateTime ?? null,
    orientation: input.orientation ?? 1,
    mimeType: input.sanitized.mimeType,
    originalSizeBytes: input.sanitized.originalSizeBytes,
    sanitizedSizeBytes: input.sanitized.bytes.length,
    fileName: input.fileName ? input.fileName.slice(0, 120) : null,
    coarseLat: Number(input.coarseLat.toFixed(4)),
    coarseLon: Number(input.coarseLon.toFixed(4)),
    sealedAtTs: input.sealedAtTs,
  };
  return JSON.stringify(payload);
}

/**
 * Pure byte-level JPEG metadata stripper: removes ALL APP1..APP15 (EXIF/GPS/XMP/IPTC)
 * and COM (0xFFFE) segments, preserving SOI, DQT, DHT, SOF, DRI, SOS image scan & EOI.
 */
export function stripJpegMetadataSegments(input: Uint8Array): Uint8Array {
  if (input.length < 4 || input[0] !== 0xff || input[1] !== 0xd8) {
    return input;
  }
  const chunks: Uint8Array[] = [input.subarray(0, 2)]; // SOI
  let pos = 2;
  while (pos + 2 <= input.length) {
    if (input[pos] !== 0xff) {
      chunks.push(input.subarray(pos));
      break;
    }
    const marker = input[pos + 1];
    if (marker === 0xd9) {
      chunks.push(input.subarray(pos, pos + 2)); // EOI (also drops any trailing junk)
      break;
    }
    if (marker === 0xda) {
      // Start of Scan: copy entropy-coded scan up to EOI (0xFFD9)
      let eoi = input.length;
      for (let i = pos + 2; i + 1 < input.length; i++) {
        if (input[i] === 0xff && input[i + 1] === 0xd9) {
          eoi = i + 2;
          break;
        }
      }
      chunks.push(input.subarray(pos, eoi));
      break;
    }
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      chunks.push(input.subarray(pos, pos + 2));
      pos += 2;
      continue;
    }
    if (pos + 4 > input.length) break;
    const segLen = (input[pos + 2] << 8) | input[pos + 3];
    if (segLen < 2 || pos + 2 + segLen > input.length) {
      chunks.push(input.subarray(pos));
      break;
    }
    // Strip APP1..APP15 (0xE1..0xEF: EXIF, GPS, XMP, ICC, etc.) and COM (0xFE); keep APP0 (JFIF)
    const isSensitiveMeta = (marker >= 0xe1 && marker <= 0xef) || marker === 0xfe;
    if (!isSensitiveMeta) {
      chunks.push(input.subarray(pos, pos + 2 + segLen));
    }
    pos += 2 + segLen;
  }
  const total = chunks.reduce((acc, c) => acc + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

/**
 * Pure byte-level PNG ancillary metadata stripper: drops `eXIf`, `tEXt`, `iTXt`, `zTXt`, `tIME`.
 */
export function stripPngMetadataChunks(input: Uint8Array): Uint8Array {
  const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  if (input.length < 8 || !sig.every((b, i) => input[i] === b)) {
    return input;
  }
  const dropTypes = new Set(["eXIf", "tEXt", "iTXt", "zTXt", "tIME"]);
  const chunks: Uint8Array[] = [input.subarray(0, 8)];
  let pos = 8;
  while (pos + 12 <= input.length) {
    const len =
      ((input[pos] << 24) | (input[pos + 1] << 16) | (input[pos + 2] << 8) | input[pos + 3]) >>> 0;
    const type = String.fromCharCode(
      input[pos + 4],
      input[pos + 5],
      input[pos + 6],
      input[pos + 7]
    );
    const totalChunkLen = 12 + len;
    if (pos + totalChunkLen > input.length) break;
    if (!dropTypes.has(type)) {
      chunks.push(input.subarray(pos, pos + totalChunkLen));
    }
    pos += totalChunkLen;
    if (type === "IEND") break;
  }
  const total = chunks.reduce((acc, c) => acc + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

async function resizeAndReencodeViaCanvas(
  rawBytes: Uint8Array,
  mimeType: string,
  maxBytes: number
): Promise<{ bytes: Uint8Array; mimeType: string; resized: boolean } | null> {
  if (typeof document === "undefined" || typeof createImageBitmap === "undefined") {
    return null;
  }
  try {
    const copy = new Uint8Array(rawBytes.length);
    copy.set(rawBytes);
    const bitmap = await createImageBitmap(new Blob([copy], { type: mimeType || "image/jpeg" }));
    try {
      let scale = Math.min(1, MAX_IMAGE_DIMENSION / Math.max(bitmap.width, bitmap.height, 1));
      const qualities = [0.85, 0.72, 0.58, 0.45, 0.34];
      for (let attempt = 0; attempt < 4; attempt++) {
        const w = Math.max(1, Math.round(bitmap.width * scale));
        const h = Math.max(1, Math.round(bitmap.height * scale));
        const canvas = document.createElement("canvas");
        canvas.width = w;
        canvas.height = h;
        const ctx = canvas.getContext("2d");
        if (!ctx) return null;
        ctx.drawImage(bitmap, 0, 0, w, h);

        for (const q of qualities) {
          const blob = await new Promise<Blob | null>((resolve) =>
            canvas.toBlob(resolve, "image/jpeg", q)
          );
          if (blob && blob.size > 0 && blob.size <= maxBytes) {
            const arr = new Uint8Array(await blob.arrayBuffer());
            return {
              bytes: stripJpegMetadataSegments(arr),
              mimeType: "image/jpeg",
              resized: w !== bitmap.width || h !== bitmap.height || arr.length < rawBytes.length,
            };
          }
        }
        scale *= 0.65;
      }
      return null;
    } finally {
      bitmap.close();
    }
  } catch {
    return null;
  }
}

/**
 * Full privacy-preserving photo preparation:
 * - Extracts `DateTimeOriginal` via WASM BEFORE stripping.
 * - Strips ALL sensitive EXIF/GPS/XMP metadata (defense-in-depth).
 * - Automatically compresses/resizes large smartphone photos to fit `<= 480 KiB`.
 * - Verifies fail-closed that zero EXIF metadata survives in the output bytes.
 */
export async function sanitizeAndPreparePhoto(
  rawBytes: Uint8Array,
  originalMimeType: string,
  nowTs: number,
  wasm: GeoLatticeWasm,
  precomputedRawHex?: string
): Promise<SanitizedPhotoResult> {
  if (rawBytes.length === 0) {
    throw new Error("Attached media file is empty.");
  }
  const mimeIn = originalMimeType || "image/jpeg";

  // 1. Extract DateTimeOriginal BEFORE stripping any metadata (reuse precomputed hex if caller already inspected C2PA)
  const exif = wasm.extractExifCaptureDay(precomputedRawHex ?? bytesToHex(rawBytes));
  const captureDayUtc =
    exif.source === "exif_datetime_original" && exif.capture_day_utc !== null
      ? exif.capture_day_utc
      : Math.floor(nowTs / 86_400);
  const captureDateSource: "exif_datetime_original" | "upload_day_utc" =
    exif.source === "exif_datetime_original" ? "exif_datetime_original" : "upload_day_utc";

  // 2. Always strip raw metadata segments first; if oversized (>480 KiB) or large image, re-encode via Canvas!
  let outBytes: Uint8Array;
  let outMime = mimeIn;
  let wasResized = false;

  const isJpeg = rawBytes[0] === 0xff && rawBytes[1] === 0xd8;
  const isPng =
    rawBytes.length >= 8 &&
    rawBytes[0] === 0x89 &&
    rawBytes[1] === 0x50 &&
    rawBytes[2] === 0x4e &&
    rawBytes[3] === 0x47;

  if (rawBytes.length > TARGET_MAX_CHUNK_BYTES) {
    const resized = await resizeAndReencodeViaCanvas(rawBytes, mimeIn, TARGET_MAX_CHUNK_BYTES);
    if (!resized) {
      throw new Error(
        `Photo (${(rawBytes.length / 1024).toFixed(0)} KiB) could not be compressed below 480 KiB.`
      );
    }
    outBytes = resized.bytes;
    outMime = resized.mimeType;
    wasResized = resized.resized;
  } else if (isJpeg) {
    outBytes = stripJpegMetadataSegments(rawBytes);
    outMime = "image/jpeg";
  } else if (isPng) {
    outBytes = stripPngMetadataChunks(rawBytes);
    outMime = "image/png";
  } else {
    const reencoded = await resizeAndReencodeViaCanvas(rawBytes, mimeIn, TARGET_MAX_CHUNK_BYTES);
    if (!reencoded) {
      throw new Error(`Unsupported image format (${mimeIn}) for EXIF-safe upload.`);
    }
    outBytes = reencoded.bytes;
    outMime = reencoded.mimeType;
    wasResized = reencoded.resized;
  }

  if (outBytes.length === 0 || outBytes.length > 524_288) {
    throw new Error(`Sanitized photo (${outBytes.length} B) exceeds 512 KiB MediaChunk limit.`);
  }

  // 3. Fail-closed privacy assertion: ZERO EXIF metadata may remain in uploaded bytes!
  const postCheck = wasm.extractExifCaptureDay(bytesToHex(outBytes));
  if (postCheck.source !== "none") {
    throw new Error("Privacy check failed: EXIF metadata still detected after stripping.");
  }

  return {
    bytes: outBytes,
    mimeType: outMime,
    originalSizeBytes: rawBytes.length,
    captureDayUtc,
    captureDateSource,
    rawExifDateTime: exif.raw_exif_datetime ?? undefined,
    strippedExifBytes: outBytes.length < rawBytes.length || exif.source !== "none",
    wasResized,
  };
}
