/**
 * Contextual `(i)` Help Popovers — Zero-CDN, desktop & mobile tap-friendly.
 *
 * Every topic states clearly:
 * 1. What the feature does
 * 2. Whether it writes on Freenet P2P or stays local-only
 * 3. A practical usage tip
 */

export interface HelpTopic {
  title: string;
  scope: "Freenet P2P" | "Local Only" | "Freenet + Local";
  body: string;
  tip?: string;
}

export const HELP_TOPICS: Record<string, HelpTopic> = {
  "ldi-discovery": {
    title: "Layer Discovery (LDI)",
    scope: "Freenet P2P",
    body: "Queries public ownerless LdiAnnounceContracts around the active layer, current map center, and Global tier. Use 'Discover Here' after panning to a new city or region.",
    tip: "Layers stay visible through Evergreen PoW vitality votes even without frequent edits. Use 'Hide' to declutter your local list without affecting other users.",
  },
  "feature-composer": {
    title: "Add Feature (Point / Line / Polygon)",
    scope: "Freenet P2P",
    body: "Draws a signed Point, directed or undirected LineString (2–256 vertices), or closed Polygon (3–256 vertices). Published into geographic 5.5 km SpatialBucket shards with BLAKE3 PoW.",
    tip: "In Line or Polygon mode, tap directly on the map to drop vertices, or type coordinates and press '+ Vertex'. Use Undo/Clear before signing.",
  },
  "provenance-dag": {
    title: "Category, Provenance, Tags & DAG Parent",
    scope: "Freenet P2P",
    body: "Provenance (0–4) rates source reliability from Unverified Claim to Hardware Attested. Checking 'DAG parent' cryptographically links your new feature as a reply/update to the selected point.",
    tip: "Photos are automatically stripped of EXIF/GPS before upload (exif=none on Freenet). Enable PQ EXIF only if you want an encrypted private metadata envelope.",
  },
  "gps-privacy": {
    title: "Opt-in GPS Privacy",
    scope: "Local Only",
    body: "Disabled by default — GeoLattice never requests your location until you tap ⌖ and confirm. On Freenet v0.2.178+, the shell asks for per-app consent ('Allow while this tab is open' / 'Always allow' / 'Deny', manageable anytime at /permission/apps). Coordinates are rounded locally before centering the map or filling any form.",
    tip: "Use 'Neighborhood (~1.1 km)' or 'Block (~110 m)' when reporting sensitive locations; toggle 'Live follow' only when walking/moving.",
  },
  "inspector": {
    title: "Feature Inspector & Signals",
    scope: "Freenet P2P",
    body: "Tap any point, line, or polygon on the map to inspect its geometry, tags, DAG links, and live MediaChunk attachments. Countersign and Dispute publish signed 12-bit PoW signals to SignalContract.",
    tip: "If a layer owner or delegated Safety Mod physically retires media, its bytes are permanently erased from MediaChunkContract.",
  },
  "mod-filter": {
    title: "ModFilter & Community Overlays",
    scope: "Freenet P2P",
    body: "ModFilter events (Hide/Unhide/PermanentIllegalMedia) are signed by the Layer Owner and replayed chronologically in Time Machine. Community Redact/Note overlays let moderators add context without deleting original points.",
    tip: "Viewers can always toggle 'ModFilter' off in the Time Machine bar to audit raw unfiltered history.",
  },
  "presidio-raid": {
    title: "Presidio Epochs, Raid Mode & Safety Mods",
    scope: "Freenet P2P",
    body: "Presidio automatically quarantines/freezes unmonitored media bursts until the Owner advances the epoch. Raid Mode raises the point PoW floor (+2 bits) for new epochs without invalidating older points. Safety Mods can physically retire illegal media.",
    tip: "Delegate trusted co-maintainers by pasting their 64-hex Ed25519 public key (visible under Governance & Node).",
  },
  "pow-report": {
    title: "PoW Report (SignalContract)",
    scope: "Freenet P2P",
    body: "Submits a signed 14-bit BLAKE3 PoW report targeting a specific point_id to the layer's public SignalContract. Higher PoW discourages automated false-flagging.",
    tip: "Select a point on the map first to auto-fill its exact point_id.",
  },
  "fork": {
    title: "1-Click Soft / Hard Fork",
    scope: "Freenet + Local",
    body: "Soft Fork creates an alternative local ModFilter view over the same layer. Hard Fork creates an independent layer capturing up to 32 parent_snapshot_tips and automatically posts a signed ForkNotice to the parent's JoinContract when published.",
    tip: "Use Hard Fork whenever you disagree with a layer owner's moderation policy — no permission needed.",
  },
  "canary-succession": {
    title: "OwnerCanary & Live Succession",
    scope: "Freenet P2P",
    body: "Owners refresh their OwnerCanary periodically to prove liveness. If a layer is abandoned, contributors signal intent via AbandonAck (SignalContract), sign WeightedAcks backed by >= 4 of their PointHeaders across >= 2 days, and finalize a SuccessionSnapshot on LayerContract once weight >= 32.",
    tip: "Use 'Sign WeightedAck' to generate your contributor proof bundle and 'Import Ack' to combine co-signers before clicking 'Finalize Succession'.",
  },
  "freenet-sync": {
    title: "Freenet P2P Sync, Identity Seed & Backup",
    scope: "Freenet + Local",
    body: "Your Ed25519 private key and subscribed workspace live durably inside user-delegate v0.4 (not browser localStorage). Export both your 64-hex Seed and Workspace JSON before migrating devices. Ephemeral LDI layers stay in RAM until you star/subscribe them.",
    tip: "Paste any ContractInstanceId into GET to inspect or subscribe to a Layer, SpatialBucket, TileIndex, PointHeavy, MediaManifest, or MediaChunk directly. Use 'Copy My PQ Bundle' to share your ML-KEM-768 + X25519 recipient key.",
  },
  "time-machine": {
    title: "Time Machine",
    scope: "Local Only",
    body: "Scrubs the map back in time to inspect historical snapshots and replay ModFilter moderation events chronologically. Uncheck 'ModFilter' to compare filtered vs raw points.",
    tip: "On live Freenet layers, Time Machine anchors to real UTC time (today).",
  },
  "new-layer-weight": {
    title: "Weight Class (Light vs Heavy)",
    scope: "Freenet P2P",
    body: "Light layers pack compact points (<= 4 KiB CBOR) in 5.5 km SpatialBucket shards with single-chunk media (<= 512 KiB). Heavy layers use lightweight TileIndex map pins (~300 B) and lazy-load per-point PointHeavyContracts (<= 64 KiB + append-only PointRevisions & AudioTranscripts) with multi-chunk MediaManifestContract assets up to 24 MiB (64 × 384 KiB chunks, including 60s event video).",
    tip: "Use Light + Res2 for fast civic points; choose Heavy for detailed reports, multi-megabyte PDFs/audio, event videos, or points that need follow-up revisions.",
  },
  "layer-explorer": {
    title: "Layer Explorer & Explicit Favorites",
    scope: "Freenet + Local",
    body: "Browsing the Network LDI directory stays in RAM so the 128 KiB user-delegate slot never fills up. Favorites ★ are strictly explicit — a layer only becomes a favorite when you click its star (never automatically).",
    tip: "Use 'In Area' + 'Search this area' on the map to discover layers geographically, and use the 'Mine' filter chip to view layers you own.",
  },
  "share-links": {
    title: "Share Links & Offline QR",
    scope: "Freenet P2P",
    body: "Generates a self-contained deep link carrying the layer's LDI coordinates, layerId, optional pointId, camera view, and optional Time Machine timestamp. Anyone opening it resolves the layer directly from Freenet with zero central servers.",
    tip: "Use the Freenet Universal Link (single #) for Telegram/WhatsApp/Signal, or scan the 100% offline QR code directly from another phone.",
  },
};

export function helpIconHtml(topicId: string): string {
  const topic = HELP_TOPICS[topicId];
  const label = topic ? `Info: ${topic.title}` : "More info";
  return `<button type="button" class="help-btn" data-help-topic="${topicId}" aria-label="${label}" title="${label}">i</button>`;
}

export function bindHelpPopovers(root: ParentNode): void {
  let activePopover: HTMLElement | null = null;
  let activeBtn: HTMLButtonElement | null = null;

  const closePopover = (): void => {
    if (activePopover) {
      activePopover.remove();
      activePopover = null;
    }
    if (activeBtn) {
      activeBtn.classList.remove("active");
      activeBtn = null;
    }
  };

  root.querySelectorAll<HTMLButtonElement>("button.help-btn[data-help-topic]").forEach((btn) => {
    btn.addEventListener("click", (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      const topicId = btn.dataset.helpTopic ?? "";
      const topic = HELP_TOPICS[topicId];
      if (!topic) return;

      if (activeBtn === btn) {
        closePopover();
        return;
      }
      closePopover();

      const pop = document.createElement("div");
      pop.className = "help-popover";
      pop.setAttribute("role", "dialog");
      pop.dataset.helpPopover = topicId;
      const scopeClass =
        topic.scope === "Freenet P2P" ? "ok" : topic.scope === "Local Only" ? "warn" : "";
      pop.innerHTML = `
        <div class="help-popover-head">
          <strong>${topic.title}</strong>
          <span class="pill ${scopeClass}" style="font-size:10px;padding:1px 6px;">${topic.scope}</span>
          <button type="button" class="help-popover-close" aria-label="Close">✕</button>
        </div>
        <p>${topic.body}</p>
        ${topic.tip ? `<div class="help-popover-tip"><strong>Tip:</strong> ${topic.tip}</div>` : ""}
      `;
      pop.addEventListener("click", (e) => e.stopPropagation());
      pop.querySelector(".help-popover-close")?.addEventListener("click", closePopover);

      // Anchor inside the closest .card or .timemachine so it never overflows offscreen on mobile
      const host = btn.closest(".card, .modal-card, .timemachine") ?? btn.parentElement ?? document.body;
      if (host.classList.contains("timemachine")) {
        pop.classList.add("help-popover-floating");
        document.body.appendChild(pop);
      } else {
        const titleRow = btn.closest(".section-title-row, .row, summary");
        if (titleRow && titleRow.parentElement) {
          const parentDetails =
            titleRow.tagName === "SUMMARY" ? (titleRow.closest("details") as HTMLDetailsElement | null) : null;
          if (parentDetails && !parentDetails.open) {
            parentDetails.insertAdjacentElement("afterend", pop);
          } else {
            titleRow.insertAdjacentElement("afterend", pop);
          }
        } else {
          host.prepend(pop);
        }
      }

      btn.classList.add("active");
      activePopover = pop;
      activeBtn = btn;
    });
  });

  document.addEventListener("click", closePopover);
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") closePopover();
  });
}
