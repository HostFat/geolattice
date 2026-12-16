import { describe, expect, it } from "vitest";

import {
  entropyHexToMnemonic24,
  mnemonic24ToEntropyHex,
  parseSeedInputToHex,
  sha256,
} from "../src/crypto/bip39";
import { BIP39_ENGLISH_WORDS } from "../src/crypto/bip39Wordlist";
import { BasemapTileManager } from "../src/map/basemapTileLoader";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

describe("Build #84 — BIP39 24-Word Backup/Restore & HD Basemap Retry", () => {
  it("matches FIPS 180-4 SHA-256 test vectors", () => {
    expect(bytesToHex(sha256(new Uint8Array(0)))).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    expect(bytesToHex(sha256(new TextEncoder().encode("abc")))).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
  });

  it("matches official Bitcoin BIP39 256-bit (24-word) test vectors exactly", () => {
    expect(BIP39_ENGLISH_WORDS.length).toBe(2048);

    // Official BIP39 vector #1: 32 zero bytes
    const vecZero = "00".repeat(32);
    const mZero = entropyHexToMnemonic24(vecZero);
    expect(mZero).toBe(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
    );
    expect(mnemonic24ToEntropyHex(mZero)).toBe(vecZero);

    // Official BIP39 vector #2: 0x7f * 32
    const vec7f = "7f".repeat(32);
    const m7f = entropyHexToMnemonic24(vec7f);
    expect(m7f).toBe(
      "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"
    );
    expect(mnemonic24ToEntropyHex(m7f)).toBe(vec7f);

    // Official BIP39 vector #3: 0x80 * 32
    const vec80 = "80".repeat(32);
    const m80 = entropyHexToMnemonic24(vec80);
    expect(m80).toBe(
      "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless"
    );
    expect(mnemonic24ToEntropyHex(m80)).toBe(vec80);

    // Official BIP39 vector #4: 0xff * 32
    const vecFf = "ff".repeat(32);
    const mFf = entropyHexToMnemonic24(vecFf);
    expect(mFf).toBe(
      "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"
    );
    expect(mnemonic24ToEntropyHex(mFf)).toBe(vecFf);
  });

  it("supports numbered pasted lists, legacy 64-hex seeds, and rejects corrupted checksums", () => {
    const seedHex = "a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff01";
    const phrase = entropyHexToMnemonic24(seedHex);
    const numbered = phrase
      .split(" ")
      .map((w, i) => `${i + 1}. ${w}`)
      .join("\n");

    const parsedBip = parseSeedInputToHex(numbered);
    expect(parsedBip.format).toBe("bip39-24");
    expect(parsedBip.seedHex).toBe(seedHex);

    const parsedHex = parseSeedInputToHex(seedHex.toUpperCase());
    expect(parsedHex.format).toBe("hex-64");
    expect(parsedHex.seedHex).toBe(seedHex);

    // Corrupt last word -> checksum MUST fail
    const badWords = phrase.split(" ");
    badWords[23] = badWords[23] === "abandon" ? "ability" : "abandon";
    expect(() => parseSeedInputToHex(badWords.join(" "))).toThrow(/checksum/i);

    // Wrong word count -> rejected
    expect(() => parseSeedInputToHex(phrase.split(" ").slice(0, 12).join(" "))).toThrow(/24 BIP39 words/i);
  });

  it("clears tile failure cooldown when toggling HD basemap OFF -> ON so missing tiles retry immediately", async () => {
    let calls = 0;
    const mgr = new BasemapTileManager({ onUpdate: () => {} });
    mgr.setFetcher(async () => {
      calls++;
      return null; // simulate transient P2P miss
    });

    // First viewport request near London triggers fetch and puts tiles in failedUntil cooldown
    mgr.getVisibleTilesAndPrefetch(-0.5, 51.2, 0.2, 51.7, 10);
    await new Promise((r) => setTimeout(r, 25));
    const afterFirst = calls;
    expect(afterFirst).toBeGreaterThan(0);

    // Immediate second call without toggling HD stays on cooldown (no extra calls)
    mgr.getVisibleTilesAndPrefetch(-0.5, 51.2, 0.2, 51.7, 10);
    await new Promise((r) => setTimeout(r, 25));
    expect(calls).toBe(afterFirst);

    // Toggling HD OFF -> ON clears failedUntil and retries immediately!
    mgr.setEnabled(false);
    mgr.setEnabled(true);
    mgr.getVisibleTilesAndPrefetch(-0.5, 51.2, 0.2, 51.7, 10);
    await new Promise((r) => setTimeout(r, 25));
    expect(calls).toBeGreaterThan(afterFirst);
  });
});
