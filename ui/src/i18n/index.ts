/**
 * GeoLattice 14-language i18n engine (aligned with Fora's exact locale roster).
 * Zero external dependencies, auto-detects `navigator.language`, persists in localStorage,
 * updates DOM instantaneously without reload, and handles `dir="rtl"` for Arabic & Persian.
 */

import { AR_STRINGS } from "./locales/ar";
import { DE_STRINGS } from "./locales/de";
import { EN_STRINGS, I18nDict, I18nKey } from "./locales/en";
import { ES_STRINGS } from "./locales/es";
import { FA_STRINGS } from "./locales/fa";
import { FR_STRINGS } from "./locales/fr";
import { IT_STRINGS } from "./locales/it";
import { JA_STRINGS } from "./locales/ja";
import { PT_BR_STRINGS } from "./locales/ptBR";
import { RU_STRINGS } from "./locales/ru";
import { TR_STRINGS } from "./locales/tr";
import { UK_STRINGS } from "./locales/uk";
import { ZH_CN_STRINGS } from "./locales/zhCN";
import { ZH_TW_STRINGS } from "./locales/zhTW";

export type LocaleCode =
  | "en"
  | "it"
  | "zh-CN"
  | "zh-TW"
  | "ru"
  | "ar"
  | "fa"
  | "es"
  | "pt-BR"
  | "de"
  | "fr"
  | "tr"
  | "uk"
  | "ja";

export interface LocaleInfo {
  code: LocaleCode;
  nativeName: string;
  badge: string;
  dir: "ltr" | "rtl";
}

export const SUPPORTED_LOCALES: readonly LocaleInfo[] = [
  { code: "en", nativeName: "English", badge: "EN", dir: "ltr" },
  { code: "it", nativeName: "Italiano", badge: "IT", dir: "ltr" },
  { code: "zh-CN", nativeName: "中文 (简体)", badge: "简", dir: "ltr" },
  { code: "zh-TW", nativeName: "中文 (繁體)", badge: "繁", dir: "ltr" },
  { code: "ru", nativeName: "Русский", badge: "RU", dir: "ltr" },
  { code: "ar", nativeName: "العربية", badge: "AR", dir: "rtl" },
  { code: "fa", nativeName: "فارسی", badge: "FA", dir: "rtl" },
  { code: "es", nativeName: "Español", badge: "ES", dir: "ltr" },
  { code: "pt-BR", nativeName: "Português (Brasil)", badge: "PT", dir: "ltr" },
  { code: "de", nativeName: "Deutsch", badge: "DE", dir: "ltr" },
  { code: "fr", nativeName: "Français", badge: "FR", dir: "ltr" },
  { code: "tr", nativeName: "Türkçe", badge: "TR", dir: "ltr" },
  { code: "uk", nativeName: "Українська", badge: "UK", dir: "ltr" },
  { code: "ja", nativeName: "日本語", badge: "JA", dir: "ltr" },
] as const;

export const LOCALE_DICTS: Record<LocaleCode, I18nDict> = {
  en: EN_STRINGS,
  it: IT_STRINGS,
  "zh-CN": ZH_CN_STRINGS,
  "zh-TW": ZH_TW_STRINGS,
  ru: RU_STRINGS,
  ar: AR_STRINGS,
  fa: FA_STRINGS,
  es: ES_STRINGS,
  "pt-BR": PT_BR_STRINGS,
  de: DE_STRINGS,
  fr: FR_STRINGS,
  tr: TR_STRINGS,
  uk: UK_STRINGS,
  ja: JA_STRINGS,
};

const STORAGE_KEY = "geolattice:lang:v1";

let currentLocale: LocaleCode = "en";

export function matchLocaleCode(raw: string | null | undefined): LocaleCode | null {
  if (!raw) return null;
  const norm = raw.trim().toLowerCase().replace(/_/g, "-");
  if (!norm) return null;
  for (const loc of SUPPORTED_LOCALES) {
    if (loc.code.toLowerCase() === norm) return loc.code;
  }
  if (norm.startsWith("zh")) {
    if (norm.includes("tw") || norm.includes("hk") || norm.includes("mo") || norm.includes("hant")) {
      return "zh-TW";
    }
    return "zh-CN";
  }
  if (norm.startsWith("pt")) return "pt-BR";
  const prefix = norm.split("-")[0];
  for (const loc of SUPPORTED_LOCALES) {
    if (loc.code.toLowerCase().split("-")[0] === prefix) return loc.code;
  }
  return null;
}

export function detectInitialLocale(): LocaleCode {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      const saved = matchLocaleCode(window.localStorage.getItem(STORAGE_KEY));
      if (saved) return saved;
    }
  } catch {
    // opaque sandbox or blocked storage
  }
  try {
    if (typeof navigator !== "undefined") {
      const candidates = Array.isArray(navigator.languages) && navigator.languages.length > 0
        ? navigator.languages
        : [navigator.language];
      for (const lang of candidates) {
        const matched = matchLocaleCode(lang);
        if (matched) return matched;
      }
    }
  } catch {
    // ignore
  }
  return "en";
}

export function getLocaleInfo(code: LocaleCode = currentLocale): LocaleInfo {
  return SUPPORTED_LOCALES.find((l) => l.code === code) ?? SUPPORTED_LOCALES[0];
}

export function getLocale(): LocaleCode {
  return currentLocale;
}

export function t(key: I18nKey, code: LocaleCode = currentLocale): string {
  return LOCALE_DICTS[code]?.[key] ?? EN_STRINGS[key] ?? key;
}

export function setLocale(code: LocaleCode, persist = true): LocaleInfo {
  const info = getLocaleInfo(code);
  currentLocale = info.code;
  if (persist) {
    try {
      if (typeof window !== "undefined" && window.localStorage) {
        window.localStorage.setItem(STORAGE_KEY, info.code);
      }
    } catch {
      // ignore opaque sandbox storage error
    }
  }
  if (typeof document !== "undefined") {
    document.documentElement.lang = info.code;
    document.documentElement.dir = info.dir;
  }
  return info;
}

/**
 * Element-ID -> I18nKey bindings for clean, zero-duplication DOM translation across the entire shell.
 * Keeps `shellTemplate.ts` clean and preserves exact English default copy for all existing E2E tests.
 */
const TEXT_ID_MAP: Array<[string, I18nKey]> = [
  ["btn-about-open", "top.about"],
  ["btn-about-mobile", "top.about"],
  ["lang-modal-title", "lang.modal_title"],
  ["btn-lang-close", "common.close"],
  ["btn-local-draft-publish", "common.publish"],
  ["btn-search-this-area", "hud.search_area"],
  ["draw-geom-readout", "hud.draw_hint"],
  ["btn-qdraw-undo", "common.undo"],
  ["btn-qdraw-clear", "common.clear"],
  ["btn-qdraw-cancel", "common.cancel"],
  ["btn-qdraw-done", "common.done"],
  ["measure-readout", "hud.measure_hint"],
  ["btn-measure-undo", "common.undo"],
  ["btn-measure-clear", "common.clear"],
  ["btn-measure-done", "common.done"],
  ["btn-map-toast-share", "common.share"],
  ["btn-app-dialog-cancel", "common.cancel"],
  ["btn-app-dialog-ok", "common.ok"],
  ["ctx-pin-here", "ctx.add_here"],
  ["ctx-measure-here", "ctx.measure_here"],
  ["ctx-share-here", "ctx.share_here"],
  ["ctx-tierc-here-label", "ctx.tierc_here"],
  ["qp-modal-title", "qp.title"],
  ["btn-qp-close", "common.close"],
  ["btn-qp-draw-on-map", "qp.draw_on_map"],
  ["btn-qp-open-full", "qp.more_options"],
  ["btn-qp-publish", "common.publish"],
  ["btn-gps-close", "common.close"],
  ["btn-gps-disable", "gps.turn_off"],
  ["btn-gps-confirm", "gps.enable"],
  ["share-modal-title", "share.title"],
  ["btn-share-close", "common.close"],
  ["btn-share-publish-now", "share.publish_now"],
  ["btn-share-copy-freenet", "common.copy"],
  ["btn-share-copy-local", "common.copy"],
  ["btn-share-export-card", "share.export_card"],
  ["btn-share-native", "share.native"],
  ["share-qr-caption", "share.qr_caption"],
  ["btn-le-new-layer", "le.new_layer"],
  ["btn-le-discover", "le.discover"],
  ["btn-le-close", "common.close"],
  ["btn-le-more", "le.show_more"],
  ["btn-new-layer-close", "common.close"],
  ["btn-reset-demo", "nl.reset_samples"],
  ["btn-new-layer-create", "nl.create_btn"],
  ["about-title", "about.title"],
  ["btn-about-close", "common.close"],
  ["btn-tierc-close", "common.close"],
  ["btn-tierc-community-refresh", "tierc.refresh_here"],
  ["btn-tierc-turbo-open", "tierc.open_turbo"],
  ["btn-tierc-import-file", "tierc.import_btn"],
  ["btn-tierc-subscribe", "tierc.sub_btn"],
  ["btn-tierc-download-builder", "tierc.download_builder"],
  ["btn-tierc-copy-center", "tierc.copy_center"],
  ["btn-batch-import-close", "common.close"],
  ["btn-batch-select-all", "batch.select_all"],
  ["btn-batch-select-none", "batch.select_none"],
  ["btn-batch-import-cancel", "batch.stop"],
  ["btn-batch-import-start", "batch.start"],
  ["btn-sheet-close", "common.close"],
  ["tab-btn-explore", "panel.tab_explore"],
  ["tab-btn-mod", "panel.tab_mod"],
  ["tab-btn-gov", "panel.tab_gov"],
  ["btn-place-search-go", "common.go"],
  ["btn-layer-pack-load", "panel.load_streets"],
  ["btn-new-layer-open", "le.new_layer"],
  ["btn-freenet-discover-ldi", "le.discover"],
  ["btn-share-active-layer", "common.share"],
  ["btn-layer-still-valid", "panel.endorse"],
  ["btn-hide-active-layer", "panel.hide_layer"],
  ["btn-delete-active-draft", "panel.delete_draft"],
  ["btn-forget-active-layer", "panel.forget"],
  ["btn-hide-all-demos", "panel.hide_samples"],
  ["nearby-feed-summary", "panel.nearby_summary"],
  ["map-filters-summary", "panel.filters_summary"],
  ["btn-filter-media-only", "panel.media_only"],
  ["btn-filter-reset", "common.reset"],
  ["btn-signal-deboost", "panel.contest"],
  ["btn-signal-defend", "panel.defend"],
  ["btn-overlay-clear-all", "common.clear"],
  ["btn-import-geo", "panel.import_geo"],
  ["btn-draft-add-vertex", "comp.add_vertex"],
  ["btn-draft-undo", "common.undo"],
  ["btn-draft-clear", "common.clear"],
  ["btn-add-point", "comp.sign_add"],
  ["new-point-link-label", "comp.link_parent"],
  ["btn-share-last-point", "common.share"],
  ["btn-freenet-put-layer", "sync.publish_layer"],
  ["btn-freenet-register-del", "sync.delegate"],
  ["btn-freenet-copy-mnemonic", "sync.copy_24"],
  ["btn-freenet-restore-mnemonic", "common.restore"],
  ["btn-freenet-export-ws", "sync.export_ws"],
  ["btn-freenet-import-ws", "sync.import_ws"],
  ["btn-freenet-burn-identity", "sync.new_identity"],
  ["btn-freenet-wipe-all", "sync.wipe_all"],
  ["btn-freenet-export-seed", "sync.export_hex"],
  ["btn-freenet-import-seed", "common.import"],
  ["btn-copy-pq-bundle", "sync.copy_pq"],
  ["btn-mod-apply", "mod.append"],
  ["btn-overlay-redact", "mod.redact"],
  ["btn-overlay-note", "mod.add_note"],
  ["btn-presidio-advance", "mod.presidio_btn"],
  ["btn-raid-mode", "mod.raid_btn"],
  ["btn-delegate-safety-mod", "mod.delegate_btn"],
  ["btn-pow-report", "mod.report_btn"],
  ["btn-soft-fork", "gov.soft_fork"],
  ["btn-hard-fork", "gov.hard_fork"],
  ["btn-publish-fork-notice", "gov.publish_notice"],
  ["btn-canary-refresh", "gov.canary_refresh"],
  ["btn-propose-succession", "gov.propose_succ"],
  ["btn-import-weighted-ack", "gov.import_ack"],
  ["btn-tm-compare", "tm.diff"],
];

const PLACEHOLDER_ID_MAP: Array<[string, I18nKey]> = [
  ["qp-new-layer-name", "qp.new_layer_name_ph"],
  ["qp-body", "qp.body_ph"],
  ["qp-tags", "qp.tags_ph"],
  ["le-search", "le.search_ph"],
  ["nl-name", "nl.name_ph"],
  ["nl-desc", "nl.desc_ph"],
  ["tierc-freenet-cid", "tierc.sub_ph"],
  ["place-search-input", "panel.search_ph"],
  ["filter-tag", "panel.filter_tag_ph"],
  ["new-text", "comp.obs_ph"],
  ["new-point-tags", "qp.tags_ph"],
  ["freenet-mnemonic-box", "sync.mnemonic_ph"],
];

/** Apply current locale translations to the full GeoLattice shell DOM instantaneously. */
export function applyAppTranslations(root: ParentNode = document): void {
  const info = getLocaleInfo(currentLocale);
  if (typeof document !== "undefined") {
    document.documentElement.lang = info.code;
    document.documentElement.dir = info.dir;
  }

  for (const [id, key] of TEXT_ID_MAP) {
    const el = root.querySelector<HTMLElement>(`#${id}`);
    if (el) el.textContent = t(key);
  }
  for (const [id, key] of PLACEHOLDER_ID_MAP) {
    const el = root.querySelector<HTMLInputElement | HTMLTextAreaElement>(`#${id}`);
    if (el) el.placeholder = t(key);
  }

  // Generic [data-i18n], [data-i18n-placeholder], [data-i18n-title] attributes
  root.querySelectorAll<HTMLElement>("[data-i18n]").forEach((el) => {
    const key = el.dataset.i18n as I18nKey | undefined;
    if (key && key in EN_STRINGS) el.textContent = t(key);
  });
  root.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>("[data-i18n-placeholder]").forEach((el) => {
    const key = el.dataset.i18nPlaceholder as I18nKey | undefined;
    if (key && key in EN_STRINGS) el.placeholder = t(key);
  });
  root.querySelectorAll<HTMLElement>("[data-i18n-title]").forEach((el) => {
    const key = el.dataset.i18nTitle as I18nKey | undefined;
    if (key && key in EN_STRINGS) el.title = t(key);
  });

  // Update desktop & mobile language switcher buttons
  const desktopLangBtn = root.querySelector<HTMLButtonElement>("#btn-lang-open");
  if (desktopLangBtn) {
    desktopLangBtn.textContent = `🌐 ${info.badge}`;
    desktopLangBtn.title = `${t("top.lang_title")}: ${info.nativeName}`;
  }
  const mobileLangBtn = root.querySelector<HTMLButtonElement>("#btn-lang-mobile");
  if (mobileLangBtn) {
    mobileLangBtn.textContent = info.badge;
    mobileLangBtn.title = `${t("top.lang_title")}: ${info.nativeName}`;
    mobileLangBtn.setAttribute("aria-label", `${t("top.lang_title")}: ${info.nativeName}`);
  }

  // Update Advanced/Simple toggle based on current sidebar mode
  const sidebar = root.querySelector<HTMLElement>("#sidebar");
  const advBtn = root.querySelector<HTMLButtonElement>("#btn-toggle-advanced-ui");
  if (advBtn && sidebar) {
    const isSimple = sidebar.classList.contains("simple-mode");
    advBtn.textContent = isSimple ? t("panel.advanced") : t("panel.simple");
  }

  // Update Export / Hide 24 Words button label based on grid visibility
  const mnGrid = root.querySelector<HTMLElement>("#freenet-mnemonic-grid");
  const mnBtn = root.querySelector<HTMLButtonElement>("#btn-freenet-export-mnemonic");
  if (mnBtn) {
    const isVisible = Boolean(mnGrid && mnGrid.style.display !== "none");
    mnBtn.textContent = isVisible ? t("sync.hide_24") : t("sync.export_24");
  }

  // Update data-le-tab / data-le-filter / data-qp-mode / data-nl-mode / data-qp-geom / data-geom / data-feed-filter buttons
  const setAttrText = (sel: string, key: I18nKey) => {
    root.querySelectorAll<HTMLElement>(sel).forEach((el) => {
      el.textContent = t(key);
    });
  };
  setAttrText('button[data-qp-mode="public"], button[data-nl-mode="public"]', "qp.mode_public");
  setAttrText('button[data-qp-mode="local"], button[data-nl-mode="local"]', "qp.mode_local");
  setAttrText('button[data-qp-geom="Point"]', "qp.geom_pin");
  setAttrText('button[data-qp-geom="LineString"], button[data-geom="LineString"]', "qp.geom_line");
  setAttrText('button[data-qp-geom="Polygon"], button[data-geom="Polygon"]', "qp.geom_poly");
  setAttrText('button[data-geom="Point"]', "comp.point");
  setAttrText('button[data-le-filter="all"], button[data-feed-filter="all"]', "common.all");
  setAttrText('button[data-le-filter="Light"]', "le.filter_light");
  setAttrText('button[data-le-filter="Heavy"]', "le.filter_heavy");
  setAttrText('button[data-le-filter="Evergreen"]', "le.filter_evergreen");
  setAttrText('button[data-le-filter="Mine"]', "le.filter_mine");
  setAttrText('button[data-feed-filter="media"]', "panel.filter_media");
  setAttrText('button[data-feed-filter="verified"]', "panel.filter_verified");
  setAttrText('button[data-feed-filter="disputed"]', "panel.filter_disputed");

  // Update Layer Explorer sort & topic defaults + nearby sort + map filter defaults
  const setOpt = (sel: string, key: I18nKey) => {
    const opt = root.querySelector<HTMLOptionElement>(sel);
    if (opt) opt.textContent = t(key);
  };
  setOpt('#le-topic-filter option[value="all"]', "le.topic_all");
  setOpt('#le-sort option[value="score"]', "le.sort_score");
  setOpt('#le-sort option[value="nearest"]', "le.sort_nearest");
  setOpt('#le-sort option[value="evergreen"]', "le.sort_evergreen");
  setOpt('#le-sort option[value="newest"]', "le.sort_newest");
  setOpt('#feed-sort option[value="nearest"]', "le.sort_nearest");
  setOpt('#feed-sort option[value="recent"]', "panel.sort_recent");
  setOpt('#filter-vocab option[value="all"]', "panel.all_categories");
  setOpt('#filter-provenance option[value="all"]', "panel.all_provenance");

  // Highlight active row inside Language Picker modal
  root.querySelectorAll<HTMLButtonElement>("#lang-modal-list button[data-lang-code]").forEach((btn) => {
    const isActive = btn.dataset.langCode === info.code;
    btn.classList.toggle("active", isActive);
    btn.setAttribute("aria-pressed", isActive ? "true" : "false");
  });
}

export type { I18nKey, I18nDict };
