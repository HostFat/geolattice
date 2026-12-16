import { describe, expect, it } from "vitest";
import { LOCALE_DICTS, matchLocaleCode, SUPPORTED_LOCALES, t } from "../src/i18n";
import { EN_STRINGS, I18nKey } from "../src/i18n/locales/en";

describe("Build #96 — 14-Language i18n Coverage (Fora Locale Parity)", () => {
  it("matches Fora's exact 14-language roster, order, and RTL flags", () => {
    expect(SUPPORTED_LOCALES.map((l) => l.code)).toEqual([
      "en",
      "it",
      "zh-CN",
      "zh-TW",
      "ru",
      "ar",
      "fa",
      "es",
      "pt-BR",
      "de",
      "fr",
      "tr",
      "uk",
      "ja",
    ]);
    const rtl = SUPPORTED_LOCALES.filter((l) => l.dir === "rtl").map((l) => l.code);
    expect(rtl).toEqual(["ar", "fa"]);
  });

  it("provides non-empty translations for every single key across all 14 locales", () => {
    const enKeys = Object.keys(EN_STRINGS) as I18nKey[];
    expect(enKeys.length).toBeGreaterThan(100);
    for (const loc of SUPPORTED_LOCALES) {
      const dict = LOCALE_DICTS[loc.code];
      expect(dict).toBeDefined();
      for (const k of enKeys) {
        const val = dict[k];
        expect(typeof val, `Missing ${loc.code}:${k}`).toBe("string");
        expect(val.trim().length, `Empty ${loc.code}:${k}`).toBeGreaterThan(0);
      }
      // Verify non-English locales genuinely translate core navigation
      if (loc.code !== "en") {
        expect(t("common.close", loc.code)).not.toBe(EN_STRINGS["common.close"]);
      }
    }
  });

  it("maps browser navigator.language tags cleanly to supported locales", () => {
    expect(matchLocaleCode("en-US")).toBe("en");
    expect(matchLocaleCode("it-IT")).toBe("it");
    expect(matchLocaleCode("zh-CN")).toBe("zh-CN");
    expect(matchLocaleCode("zh-SG")).toBe("zh-CN");
    expect(matchLocaleCode("zh-TW")).toBe("zh-TW");
    expect(matchLocaleCode("zh-HK")).toBe("zh-TW");
    expect(matchLocaleCode("zh-Hant")).toBe("zh-TW");
    expect(matchLocaleCode("pt-PT")).toBe("pt-BR");
    expect(matchLocaleCode("ar-SA")).toBe("ar");
    expect(matchLocaleCode("fa-IR")).toBe("fa");
    expect(matchLocaleCode("uk-UA")).toBe("uk");
    expect(matchLocaleCode("ja-JP")).toBe("ja");
    expect(matchLocaleCode("xx-ZZ")).toBeNull();
  });
});
