export type ProvenanceTier = 0 | 1 | 2 | 3 | 4;

export const PROVENANCE_LABELS: Record<ProvenanceTier, string> = {
  0: "Unverified Claim",
  1: "Secondary Source",
  2: "Direct Observation",
  3: "Documentary Record",
  4: "Hardware Attested",
};

export const PROVENANCE_COLORS: Record<ProvenanceTier, string> = {
  0: "#94a3b8",
  1: "#60a5fa",
  2: "#34d399",
  3: "#fbbf24",
  4: "#a78bfa",
};

export const VOCAB_LABELS: Record<number, string> = {
  1: "Civic Observation",
  2: "Cycleway / Route",
  3: "Accessibility / Ramp",
  4: "Hazard / Closure",
  5: "Documentary Evidence",
  6: "Water / Shelter / Aid",
};

export interface Coord {
  lat: number;
  lon: number;
}

export type PointGeometry =
  | { kind: "Point"; coord: Coord }
  | { kind: "LineString"; vertices: Coord[]; directed: boolean }
  | { kind: "Polygon"; outer: Coord[] };

export type GeometryRpcInput =
  | { kind: "Point"; coord: { lat_e7: number; lon_e7: number } }
  | { kind: "LineString"; vertices: Array<{ lat_e7: number; lon_e7: number }>; directed: boolean }
  | { kind: "Polygon"; outer: Array<{ lat_e7: number; lon_e7: number }> };

export function pointGeometryToRpc(g: PointGeometry): GeometryRpcInput {
  if (g.kind === "Point") {
    return {
      kind: "Point",
      coord: { lat_e7: Math.round(g.coord.lat * 1e7), lon_e7: Math.round(g.coord.lon * 1e7) },
    };
  }
  if (g.kind === "LineString") {
    return {
      kind: "LineString",
      directed: g.directed,
      vertices: g.vertices.map((v) => ({
        lat_e7: Math.round(v.lat * 1e7),
        lon_e7: Math.round(v.lon * 1e7),
      })),
    };
  }
  return {
    kind: "Polygon",
    outer: g.outer.map((v) => ({
      lat_e7: Math.round(v.lat * 1e7),
      lon_e7: Math.round(v.lon * 1e7),
    })),
  };
}

export interface CivicMediaAttachment {
  blobHash: string;
  kind: "Image" | "Audio" | "Video" | "Document";
  sizeBytes: number;
  mimeType?: string;
  captureDayUtc?: number;
  captureDateSource?: "exif_datetime_original" | "upload_day_utc";
  rawExifDateTime?: string;
  freenetChunkContractId?: string;
  freenetChunkKeyHex?: string;
  /** True when stored across 1..=64 chunks via `MediaManifestContract` (up to 24 MiB = 64 × 384 KiB). */
  isMultiChunkManifest?: boolean;
  freenetManifestContractId?: string;
  chunkCount?: number;
  coverHash?: string;
  hasPqExif?: boolean;
  pqExifEnvelopeHash?: string;
  pqExifEnvelopeHex?: string;
  hasC2pa?: boolean;
  c2paSidecarHash?: string;
  c2paSummary?: string;
  durationMs?: number;
  denylistSeverity?: "soft" | "hard";
}

export interface CivicPoint {
  pointId: string;
  layerId: string;
  authorPk: string;
  authorLabel: string;
  createdTs: number;
  vocabCode: number;
  categoryLabel: string;
  provenance: ProvenanceTier;
  isEvent: boolean;
  geometry: PointGeometry;
  bodyText: string;
  tags: string[];
  dagParents: string[];
  countersigns: number;
  disputes: number;
  stillValidCount?: number;
  media: CivicMediaAttachment[];
  /** Live SpatialBucket ContractInstanceId that owns this point (for authoritative node pruning). */
  freenetBucketContractId?: string;
  /** Canonical PointHeader CBOR hex (from live SpatialBucket decode, used for WeightedAck succession proofs). */
  headerCborHex?: string;
  /** Heavy layer per-point `PointHeavyContract` binding (lazy-loaded on tap from `TileIndexContract`). */
  freenetPointHeavyContractId?: string;
  freenetPointHeavyKeyHex?: string;
  heavyBodyLoaded?: boolean;
  revisions?: Array<{
    revisionId: string;
    revisionSeq: number;
    authorPk: string;
    createdTs: number;
    bodyText?: string;
    tags?: string[];
  }>;
  transcripts?: Array<{
    transcriptId: string;
    audioBlobHash: string;
    lang: string;
    source: "Manual" | "OnDeviceModel";
    text: string;
    declaredDay: number;
    authorPk: string;
  }>;
}

export type ModAction = "Hide" | "Unhide" | "PermanentIllegalMedia";

export interface ModFilterEventItem {
  rev: number;
  declaredTs: number;
  authorityPk: string;
  targetPointId: string;
  targetMediaHash?: string;
  action: ModAction;
  reason: string;
}

export interface ForkNoticeItem {
  noticeId: string;
  parentLayerId: string;
  forkLayerId: string;
  signerPk: string;
  forkGenesisTs: number;
  declaredDay: number;
  parentSnapshotTips: string[];
  hasQuorumFallback: boolean;
  tier: number;
  areaKm2: number;
  centerLat: number;
  centerLon: number;
  forkGenesisCborHex: string;
  forkLayerContractId?: string;
  forkLayerContractKeyHex?: string;
}

export interface SuccessionProposalItem {
  claimId: string;
  candidatePk: string;
  depth: number;
  ackCount: number;
  ackPks: string[];
  maxDeclaredDay?: number;
  source: "signal" | "layer";
  totalWeight?: number;
  prevOwnerPk?: string;
  snapshotCborHex?: string;
}

export type LayerTopic = "Civic" | "Environment" | "Transit" | "History" | "Emergency" | "Other";

export const LAYER_TOPICS: readonly LayerTopic[] = [
  "Civic",
  "Environment",
  "Transit",
  "History",
  "Emergency",
  "Other",
];

/** Infer a sensible topic category from a layer's explicit `topic` or its title/description keywords. */
export function inferLayerTopic(layer: Pick<CivicLayer, "topic" | "name" | "description">): LayerTopic {
  if (layer.topic && (LAYER_TOPICS as readonly string[]).includes(layer.topic)) {
    return layer.topic;
  }
  const classify = (text: string): LayerTopic | null => {
    const hay = text.toLowerCase();
    if (/\b(shelter|shelters|emergency|crisis|flood|wildfire|rescue|defib|medical|hospital|first aid)\b/.test(hay)) return "Emergency";
    if (/\b(air quality|pollution|climate|environment|forest|parks?|eco|wildlife|watershed|recycling)\b/.test(hay)) return "Environment";
    if (/\b(historic|historical|landmarks?|monuments?|heritage|museums?|archives?|ancient)\b/.test(hay)) return "History";
    if (/\b(bike|cycle|cycleways?|transit|metro|rail|railways?|bus|ferry|step-free|transport|commut)\b/.test(hay)) return "Transit";
    if (/\b(civic|fountains?|accessib|municipal|public|audit|budget|delibera|urban)\b/.test(hay)) return "Civic";
    return null;
  };
  return classify(layer.name) ?? classify(layer.description) ?? "Other";
}

export type ContentRating = "General" | "Spicy" | "NSFW";

export interface PowSignalEpochEntry {
  epoch72h: number;
  deboostUnits: number;
  defendUnits: number;
  /** Optional Bitcoin-anchored subset of units (`freenet-bitcoin` oracle, Step 2). */
  btcAnchoredDeboostUnits?: number;
  btcAnchoredDefendUnits?: number;
}

export interface ExplorerGovernancePrefs {
  showDeboosted: boolean;
  creatorCapEnabled: boolean;
  creatorCapMax: number;
  showNsfw: boolean;
  autoFavoritePing: boolean;
  btcAnchoredOnly: boolean;
}

export interface CivicLayer {
  layerId: string;
  name: string;
  description: string;
  topic?: LayerTopic;
  weightClass: "Light" | "Heavy";
  ldiTier: 0 | 1 | 2 | 3; // 0=Global, 1=Res0, 2=Res1, 3=Res2
  areaKm2: number;
  pointPowFloorQ8: number;
  ownerPk: string;
  /** Immutable genesis creator public key (preserved across succession so pre-succession shards/media stay derivable). */
  genesisOwnerPk?: string;
  /** Serialized CBOR `SuccessionSnapshot` if this layer has undergone finalized succession (used for `AnnounceAuthority::Successor`). */
  successionSnapshotCborHex?: string;
  ownerCanaryTs: number;
  ownerCanaryCadenceDays: number;
  parentLayerId?: string;
  parentSnapshotTips: string[];
  recentArrivals: number;
  center?: Coord;
  defaultZoom?: number;
  points: CivicPoint[];
  modEvents: ModFilterEventItem[];
  favorite?: boolean;
  /** Unique local key for 1-Click Soft Fork overlays (shares `parent.layerId` without colliding in deduplication). */
  softForkOverlayId?: string;
  vitality?: {
    layerVotes: number;
    pointConfirmations: number;
    favoritePings: number;
    lastPingTs: number;
  };
  presidio?: {
    epoch: number;
    mediaInEpoch: number;
    quarantineAfter: number;
    freezeAfter: number;
    safetyModQuorum: number;
  };
  raidPowEpoch?: number;
  retiredMediaHashes?: string[];
  /** Live delegated Safety Mods synced from `LayerContract v0.2` (`SafetyModDelegation`). */
  safetyMods?: Array<{
    delegationId: string;
    ownerPk: string;
    modPk: string;
    delegatedSeq: number;
    revoked: boolean;
    delegationCborHex: string;
  }>;
  overlayRedactions?: Array<{ pointId: string; phrases: string[] }>;
  overlayNotes?: Array<{ pointId: string; note: string; actor: string }>;
  /** 3-tier content rating (Fora pattern): NSFW layers are hidden & zero-fetch by default until locally enabled. */
  contentRating?: ContentRating;
  /** True when genesis creation PoW >= 22 bits (eligible for LDI protected anti-Sybil slots). */
  ldiProtectedSlot?: boolean;
  powSignal?: {
    deboostUnits: number;
    defendUnits: number;
    prevDeboostUnits: number;
    prevDefendUnits: number;
    /** 4-epoch sliding window `[E, E-1, E-2, E-3]` (newest first, 72h UTC epochs). */
    epochSeries?: PowSignalEpochEntry[];
  };
  /** Live Freenet on-network contract bindings (persisted in user-delegate). */
  freenetLayerContractId?: string;
  freenetLayerKeyHex?: string;
  /** Optional bundled Tier C City Street Pack Freenet Manifest Contract ID for 1-click Layer+Streets sharing. */
  recommendedTierCPackCid?: string;
  recommendedTierCPackName?: string;
  /** Primary / most recent bucket ContractInstanceId (kept for quick UI display). */
  freenetBucketContractId?: string;
  freenetBucketKeyHex?: string;
  /** Per-cell + per-epoch sharded SpatialBucketContract map: key = `${cell}:${epoch}`. */
  freenetBuckets?: Record<
    string,
    { contractId: string; keyHex: string; cell: string; epoch: number; floorQ8?: number; ownerPk?: string }
  >;
  /** Per-cell + per-epoch sharded TileIndexContract map for Heavy layers: key = `${cell}:${epoch}`. */
  freenetTileIndices?: Record<
    string,
    { contractId: string; keyHex: string; cell: string; epoch: number; floorQ8?: number; ownerPk?: string }
  >;
  /** Observed authoritative point count per shard key `${cell}:${epoch}` (triggers auto-overflow at >= 320 pts). */
  freenetBucketPointCounts?: Record<string, number>;
  /** Original genesis point PoW floor (for Raid Mode on-chain verification against LayerParams). */
  genesisPointPowFloorQ8?: number;
  freenetH3Cell?: string;
  ownerCanarySeq?: number;
  freenetModFilterContractId?: string;
  freenetModFilterKeyHex?: string;
  /** Public SignalContract binding (`Report` / `Countersign` / `Dispute`). */
  freenetSignalContractId?: string;
  freenetSignalKeyHex?: string;
  /** Real Freenet ContractInstanceId of parent layer (set ONLY when forking an already-published layer). */
  parentFreenetContractId?: string;
  /** Live MediaChunkContract bindings keyed by `blobHash` (optional cache; also deterministically derivable!). */
  freenetMediaContracts?: Record<string, { contractId: string; keyHex: string; mimeType: string }>;
  /** Public ShardManifestContract v0.2 binding (multi-user bucket discovery). */
  freenetShardManifestContractId?: string;
  freenetShardManifestKeyHex?: string;
  /** Public LdiAnnounceContract binding + serialized genesis/record for VitalityPing & discovery. */
  freenetLdiContractId?: string;
  freenetLdiKeyHex?: string;
  freenetLdiRecordCborHex?: string;
  freenetGenesisCborHex?: string;
  discoveredFromLdi?: boolean;
  /** Deterministic JoinContract binding & discovered live ForkNotices targeting this layer. */
  freenetJoinContractId?: string;
  freenetJoinKeyHex?: string;
  forkNotices?: ForkNoticeItem[];
  /** Live Succession proposals synced from SignalContract (AbandonAck) + finalized LayerContract v0.2 snapshots. */
  successions?: SuccessionProposalItem[];
  /** Collected WeightedAck CBOR bundles keyed by `${claimId}:${ackerPk}` for Phase 2 SuccessionSnapshot finalization. */
  weightedAckBundles?: Record<string, { claimId: string; ackerPk: string; weight: number; ackCborHex: string }>;
  /** Compact local/delegate cache of sealed PQ EXIF envelopes keyed by envelope_hash_hex. */
  pqExifEnvelopes?: Record<string, string>;
}

export function toCoordE7(c: Coord): { lat_e7: number; lon_e7: number } {
  return {
    lat_e7: Math.round(c.lat * 1e7),
    lon_e7: Math.round(c.lon * 1e7),
  };
}

export function geometryCentroid(g: PointGeometry): Coord {
  if (g.kind === "Point") return g.coord;
  const pts = g.kind === "LineString" ? g.vertices : g.outer;
  if (pts.length === 0) return { lat: 0, lon: 0 };
  let lat = 0;
  let lon = 0;
  for (const p of pts) {
    lat += p.lat;
    lon += p.lon;
  }
  return { lat: lat / pts.length, lon: lon / pts.length };
}
