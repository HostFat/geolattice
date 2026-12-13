/**
 * Heavy Event Video metadata & real first-frame CoverFrame extractor (Zero-CDN).
 * - Enforces max 60 s duration client-side before uploading multi-chunk video.
 * - Captures an actual video frame onto an offscreen canvas and encodes a <= 64 KiB
 *   JPEG CoverFrame (falling back to a valid minimal PNG only if the browser codec
 *   cannot decode the stream, e.g. synthetic test buffers).
 */

export const MAX_HEAVY_VIDEO_MS = 60_000;
export const MAX_COVER_FRAME_BYTES = 64 * 1024;
export const MAX_HEAVY_MEDIA_BYTES = 24 * 1024 * 1024; // 64 × 384 KiB chunks

const FALLBACK_1X1_PNG = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48,
  0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00,
  0x00, 0x90, 0x77, 0x53, 0xde, 0x00, 0x00, 0x00, 0x0c, 0x49, 0x44, 0x41, 0x54, 0x08,
  0xd7, 0x63, 0x60, 0x60, 0x60, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01, 0x5c, 0xcd, 0xff,
  0x69, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
]);

async function canvasToBytes(
  canvas: HTMLCanvasElement,
  mime: string,
  quality: number
): Promise<Uint8Array | null> {
  return new Promise((resolve) => {
    canvas.toBlob(
      async (blob) => {
        if (!blob) {
          resolve(null);
          return;
        }
        resolve(new Uint8Array(await blob.arrayBuffer()));
      },
      mime,
      quality
    );
  });
}

export async function extractVideoMetadataAndCoverFrame(file: File): Promise<{
  durationMs: number;
  coverBytes: Uint8Array;
  coverMime: "image/jpeg" | "image/png";
  extractedRealFrame: boolean;
}> {
  if (typeof document === "undefined" || typeof URL === "undefined") {
    return {
      durationMs: 1_000,
      coverBytes: FALLBACK_1X1_PNG,
      coverMime: "image/png",
      extractedRealFrame: false,
    };
  }

  const objUrl = URL.createObjectURL(file);
  const video = document.createElement("video");
  video.muted = true;
  video.playsInline = true;
  video.preload = "auto";
  video.src = objUrl;

  try {
    const loaded = await new Promise<boolean>((resolve) => {
      const timer = window.setTimeout(() => resolve(false), 4_000);
      video.onloadeddata = () => {
        window.clearTimeout(timer);
        resolve(true);
      };
      video.onloadedmetadata = () => {
        if (video.readyState >= 2) {
          window.clearTimeout(timer);
          resolve(true);
        }
      };
      video.onerror = () => {
        window.clearTimeout(timer);
        resolve(false);
      };
      video.load();
    });

    let durationMs = 1_000;
    if (loaded && Number.isFinite(video.duration) && video.duration > 0) {
      durationMs = Math.round(video.duration * 1000);
      if (durationMs > MAX_HEAVY_VIDEO_MS) {
        throw new Error(
          `Video duration ${(durationMs / 1000).toFixed(1)} s exceeds the 60 s Heavy Event limit.`
        );
      }
    }

    if (loaded && video.videoWidth > 0 && video.videoHeight > 0) {
      // Seek slightly past 0.0 s to avoid an all-black first frame when possible
      const seekTarget = Number.isFinite(video.duration) && video.duration > 0.25 ? 0.15 : 0;
      if (seekTarget > 0) {
        await new Promise<void>((resolve) => {
          const t = window.setTimeout(() => resolve(), 1_200);
          video.onseeked = () => {
            window.clearTimeout(t);
            resolve();
          };
          try {
            video.currentTime = seekTarget;
          } catch {
            window.clearTimeout(t);
            resolve();
          }
        });
      }

      const maxDim = 480;
      const scale = Math.min(1, maxDim / Math.max(video.videoWidth, video.videoHeight));
      const w = Math.max(1, Math.round(video.videoWidth * scale));
      const h = Math.max(1, Math.round(video.videoHeight * scale));
      const canvas = document.createElement("canvas");
      canvas.width = w;
      canvas.height = h;
      const ctx = canvas.getContext("2d");
      if (ctx) {
        ctx.drawImage(video, 0, 0, w, h);
        for (const q of [0.78, 0.6, 0.42, 0.28]) {
          const jpg = await canvasToBytes(canvas, "image/jpeg", q);
          if (jpg && jpg.length > 0 && jpg.length <= MAX_COVER_FRAME_BYTES) {
            return {
              durationMs,
              coverBytes: jpg,
              coverMime: "image/jpeg",
              extractedRealFrame: true,
            };
          }
        }
      }
    }

    return {
      durationMs,
      coverBytes: FALLBACK_1X1_PNG,
      coverMime: "image/png",
      extractedRealFrame: false,
    };
  } finally {
    video.src = "";
    URL.revokeObjectURL(objUrl);
  }
}
