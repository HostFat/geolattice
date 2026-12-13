/**
 * Global Denylist fail-soft evaluator (`DenyShard(blob_hash[0])`, SPEC-v1.0 §2.2).
 *
 * Security invariants:
 * - `hard` entry: ALWAYS blocks GET / download unconditionally.
 * - `soft` entry: NEVER auto-fetches; displays warning + explicit click-to-download.
 * - `shard_unreachable` (fail-soft): NEVER auto-fetches when the relevant
 *   DenyShard cannot be reached; requires explicit user click after warning.
 */

import { CivicMediaAttachment } from "../types/model";

export type DenylistDecision =
  | { action: "allow_auto"; shardId: number; message: string }
  | { action: "block_hard"; shardId: number; message: string }
  | { action: "click_to_download_soft"; shardId: number; message: string }
  | { action: "click_to_download_fail_soft"; shardId: number; message: string };

export function shardIdForBlobHash(blobHashHex: string): number {
  const firstByte = parseInt(blobHashHex.slice(0, 2), 16);
  return Number.isNaN(firstByte) ? 0 : firstByte & 0xff;
}

export function evaluateDenylistPolicy(
  media: CivicMediaAttachment,
  shardUnreachable: boolean
): DenylistDecision {
  const shardId = shardIdForBlobHash(media.blobHash);

  if (media.denylistSeverity === "hard") {
    return {
      action: "block_hard",
      shardId,
      message: `Blocked (DenyShard 0x${shardId.toString(16).padStart(2, "0")} — Hard): GET disabled.`,
    };
  }
  if (shardUnreachable) {
    return {
      action: "click_to_download_fail_soft",
      shardId,
      message: `Fail-soft: DenyShard 0x${shardId.toString(16).padStart(2, "0")} unreachable — no auto-fetch, explicit click required to download.`,
    };
  }
  if (media.denylistSeverity === "soft") {
    return {
      action: "click_to_download_soft",
      shardId,
      message: `Soft Denylist Warning (shard 0x${shardId.toString(16).padStart(2, "0")}): explicit click required to download.`,
    };
  }
  return {
    action: "allow_auto",
    shardId,
    message: `DenyShard 0x${shardId.toString(16).padStart(2, "0")} check clean.`,
  };
}
