/**
 * Offline Social Map Card PNG Exporter (1200x675, 16:9, 100% Zero-CDN).
 *
 * Composites the live MapCanvas snapshot with layer/point title, coordinates,
 * UTC timestamp, censorship-resistant Freenet badge, and an offline QR code
 * so users can share maps cleanly on Telegram, X, Signal, Nostr, or print flyers.
 */

import { generateQrMatrix } from "./qrCode";

export interface MapCardExportOptions {
  sourceCanvas: HTMLCanvasElement;
  title: string;
  subtitle: string;
  shareUrl: string;
  packBadge?: string | null;
  utcIsoDate?: string;
}

function drawRoundedRect(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number
): void {
  const rad = Math.min(r, w / 2, h / 2);
  ctx.beginPath();
  ctx.moveTo(x + rad, y);
  ctx.arcTo(x + w, y, x + w, y + h, rad);
  ctx.arcTo(x + w, y + h, x, y + h, rad);
  ctx.arcTo(x, y + h, x, y, rad);
  ctx.arcTo(x, y, x + w, y, rad);
  ctx.closePath();
}

function truncateText(ctx: CanvasRenderingContext2D, text: string, maxWidth: number): string {
  if (ctx.measureText(text).width <= maxWidth) return text;
  let lo = 0;
  let hi = text.length;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (ctx.measureText(text.slice(0, mid) + "…").width <= maxWidth) lo = mid;
    else hi = mid - 1;
  }
  return text.slice(0, Math.max(1, lo)) + "…";
}

/** Render a crisp 1200x675 PNG map card with embedded offline QR code. */
export async function renderMapShareCardPng(opts: MapCardExportOptions): Promise<{
  blob: Blob;
  width: number;
  height: number;
}> {
  const W = 1200;
  const H = 675;
  const out = document.createElement("canvas");
  out.width = W;
  out.height = H;
  const ctx = out.getContext("2d");
  if (!ctx) throw new Error("2D canvas unavailable for Map Card export");

  // 1. Background + center-cropped live map snapshot
  ctx.fillStyle = "#081224";
  ctx.fillRect(0, 0, W, H);
  const src = opts.sourceCanvas;
  if (src.width > 0 && src.height > 0) {
    const srcAspect = src.width / src.height;
    const dstAspect = W / H;
    let sx = 0;
    let sy = 0;
    let sw = src.width;
    let sh = src.height;
    if (srcAspect > dstAspect) {
      sw = src.height * dstAspect;
      sx = (src.width - sw) / 2;
    } else {
      sh = src.width / dstAspect;
      sy = (src.height - sh) / 2;
    }
    ctx.drawImage(src, sx, sy, sw, sh, 0, 0, W, H);
  }

  // 2. Subtle top + bottom readability gradients
  const topGrad = ctx.createLinearGradient(0, 0, 0, 110);
  topGrad.addColorStop(0, "rgba(7, 15, 30, 0.86)");
  topGrad.addColorStop(1, "rgba(7, 15, 30, 0)");
  ctx.fillStyle = topGrad;
  ctx.fillRect(0, 0, W, 110);

  const botGrad = ctx.createLinearGradient(0, H - 230, 0, H);
  botGrad.addColorStop(0, "rgba(7, 15, 30, 0)");
  botGrad.addColorStop(0.42, "rgba(7, 15, 30, 0.86)");
  botGrad.addColorStop(1, "rgba(7, 15, 30, 0.96)");
  ctx.fillStyle = botGrad;
  ctx.fillRect(0, H - 230, W, 230);

  // 3. Top-left brand pill + UTC date pill
  drawRoundedRect(ctx, 28, 24, 344, 42, 21);
  ctx.fillStyle = "rgba(15, 28, 52, 0.9)";
  ctx.fill();
  ctx.strokeStyle = "rgba(56, 189, 248, 0.65)";
  ctx.lineWidth = 1.5;
  ctx.stroke();

  ctx.fillStyle = "#38bdf8";
  ctx.font = "700 18px system-ui, -apple-system, Segoe UI, sans-serif";
  ctx.fillText("GeoLattice", 46, 51);
  ctx.fillStyle = "#cbd5e1";
  ctx.font = "500 15px system-ui, -apple-system, Segoe UI, sans-serif";
  ctx.fillText("· Censorship-Resistant Freenet Map", 146, 50);

  const dateLabel = opts.utcIsoDate ?? `${new Date().toISOString().slice(0, 16).replace("T", " ")} UTC`;
  ctx.font = "600 14px ui-monospace, SFMono-Regular, Consolas, monospace";
  const dateW = Math.ceil(ctx.measureText(dateLabel).width) + 28;
  drawRoundedRect(ctx, W - dateW - 28, 28, dateW, 34, 17);
  ctx.fillStyle = "rgba(15, 28, 52, 0.88)";
  ctx.fill();
  ctx.strokeStyle = "rgba(148, 163, 184, 0.45)";
  ctx.lineWidth = 1;
  ctx.stroke();
  ctx.fillStyle = "#e2e8f0";
  ctx.fillText(dateLabel, W - dateW - 14, 50);

  // 4. Bottom-right offline QR card
  const qrBoxSize = 176;
  const qrBoxX = W - qrBoxSize - 28;
  const qrBoxY = H - qrBoxSize - 28;
  drawRoundedRect(ctx, qrBoxX - 10, qrBoxY - 10, qrBoxSize + 20, qrBoxSize + 20, 14);
  ctx.fillStyle = "#ffffff";
  ctx.fill();

  try {
    const qr = generateQrMatrix(opts.shareUrl);
    const quiet = 2;
    const totalMods = qr.size + quiet * 2;
    const innerSize = qrBoxSize - 22;
    const scale = Math.max(1, Math.floor(innerSize / totalMods));
    const qrDrawSize = totalMods * scale;
    const ox = Math.floor(qrBoxX + (qrBoxSize - qrDrawSize) / 2);
    const oy = Math.floor(qrBoxY + 2 + (innerSize - qrDrawSize) / 2);
    ctx.fillStyle = "#0b1526";
    for (let r = 0; r < qr.size; r++) {
      for (let c = 0; c < qr.size; c++) {
        if (qr.modules[r * qr.size + c]) {
          ctx.fillRect(ox + (c + quiet) * scale, oy + (r + quiet) * scale, scale, scale);
        }
      }
    }
  } catch {
    ctx.fillStyle = "#0b1526";
    ctx.font = "600 13px system-ui, sans-serif";
    ctx.fillText("Link too long for QR", qrBoxX + 16, qrBoxY + 86);
  }
  ctx.fillStyle = "#0f172a";
  ctx.font = "700 12px system-ui, -apple-system, sans-serif";
  ctx.textAlign = "center";
  ctx.fillText("Scan to open on Freenet", qrBoxX + qrBoxSize / 2, qrBoxY + qrBoxSize - 2);
  ctx.textAlign = "left";

  // 5. Bottom-left title, subtitle, optional city pack badge & compact URL
  const textMaxW = qrBoxX - 58;
  ctx.fillStyle = "#f8fafc";
  ctx.font = "700 34px system-ui, -apple-system, Segoe UI, sans-serif";
  ctx.fillText(truncateText(ctx, opts.title || "GeoLattice Map", textMaxW), 32, H - 106);

  ctx.fillStyle = "#bae6fd";
  ctx.font = "500 17px ui-monospace, SFMono-Regular, Consolas, monospace";
  ctx.fillText(truncateText(ctx, opts.subtitle, textMaxW), 32, H - 72);

  if (opts.packBadge) {
    ctx.fillStyle = "#86efac";
    ctx.font = "600 14px system-ui, -apple-system, sans-serif";
    ctx.fillText(truncateText(ctx, opts.packBadge, textMaxW), 32, H - 46);
  }

  ctx.fillStyle = "#94a3b8";
  ctx.font = "500 13px ui-monospace, SFMono-Regular, Consolas, monospace";
  ctx.fillText(truncateText(ctx, opts.shareUrl, textMaxW), 32, H - 22);

  // Subtle frame border
  ctx.strokeStyle = "rgba(56, 189, 248, 0.35)";
  ctx.lineWidth = 2;
  ctx.strokeRect(1, 1, W - 2, H - 2);

  const blob = await new Promise<Blob>((resolve, reject) => {
    out.toBlob((b) => (b ? resolve(b) : reject(new Error("PNG encoding failed"))), "image/png");
  });
  return { blob, width: W, height: H };
}
