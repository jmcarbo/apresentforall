/**
 * 6-Locale Internationalization & RTL Engine — A Present For All
 * Supports: en, es, ca, fr, de, ar (true dir="rtl")
 */

import en from './locales/en.js';
import es from './locales/es.js';
import ca from './locales/ca.js';
import fr from './locales/fr.js';
import de from './locales/de.js';
import ar from './locales/ar.js';

const LOCALE_META = Object.freeze([
  Object.freeze({ code: 'en', nativeName: 'English', dir: 'ltr', intlTag: 'en-US' }),
  Object.freeze({ code: 'es', nativeName: 'Español', dir: 'ltr', intlTag: 'es-ES' }),
  Object.freeze({ code: 'ca', nativeName: 'Català', dir: 'ltr', intlTag: 'ca-ES' }),
  Object.freeze({ code: 'fr', nativeName: 'Français', dir: 'ltr', intlTag: 'fr-FR' }),
  Object.freeze({ code: 'de', nativeName: 'Deutsch', dir: 'ltr', intlTag: 'de-DE' }),
  Object.freeze({ code: 'ar', nativeName: 'العربية', dir: 'rtl', intlTag: 'ar-EG' }),
]);

const DICTIONARIES = Object.freeze({ en, es, ca, fr, de, ar });

const CURRENCY_FALLBACK_SYMBOLS = Object.freeze({
  EUR: '€',
  USD: '$',
  GBP: '£',
});

let currentLocale = 'en';
let announcerFn = null;
const changeListeners = new Set();

/**
 * Normalize a raw language tag (e.g. "es-MX", "ar") to a supported 2-letter locale or null.
 * @param {string | null | undefined} raw
 * @returns {string | null}
 */
export function normalizeLocale(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return null;
  const base = trimmed.split(/[-_]/)[0];
  return Object.hasOwn(DICTIONARIES, base) ? base : null;
}

/**
 * Return metadata list of all supported locales.
 * @returns {ReadonlyArray<{ code: string, nativeName: string, dir: 'ltr' | 'rtl', intlTag: string }>}
 */
export function getSupportedLocales() {
  return LOCALE_META;
}

/**
 * Return current active 2-letter locale code.
 * @returns {string}
 */
export function getLocale() {
  return currentLocale;
}

/**
 * Return current locale metadata entry.
 * @returns {{ code: string, nativeName: string, dir: 'ltr' | 'rtl', intlTag: string }}
 */
export function getLocaleMeta(code = currentLocale) {
  return LOCALE_META.find((item) => item.code === code) || LOCALE_META[0];
}

/**
 * True when active locale uses right-to-left writing direction.
 * @returns {boolean}
 */
export function isRtl() {
  return getLocaleMeta(currentLocale).dir === 'rtl';
}

/**
 * Register a screen-reader live-region announcer callback.
 * @param {((message: string) => void) | null} fn
 */
export function setAnnouncer(fn) {
  announcerFn = typeof fn === 'function' ? fn : null;
}

/**
 * Subscribe to locale changes. Returns an unsubscribe function.
 * @param {(locale: string) => void} listener
 * @returns {() => void}
 */
export function onLocaleChange(listener) {
  if (typeof listener === 'function') {
    changeListeners.add(listener);
  }
  return () => changeListeners.delete(listener);
}

/**
 * Detect initial locale from optional consented saved value or navigator.languages.
 * @param {string | null | undefined} savedLocale
 * @returns {string}
 */
export function detectInitialLocale(savedLocale = null) {
  const fromSaved = normalizeLocale(savedLocale);
  if (fromSaved) return fromSaved;

  if (typeof navigator !== 'undefined') {
    const candidates = Array.isArray(navigator.languages) && navigator.languages.length > 0
      ? navigator.languages
      : [navigator.language];
    for (const lang of candidates) {
      const match = normalizeLocale(lang);
      if (match) return match;
    }
  }
  return 'en';
}

/**
 * Translate a key with optional {placeholder} interpolation.
 * @param {string} key
 * @param {Record<string, string | number>} [params]
 * @returns {string}
 */
export function t(key, params = null) {
  const dict = DICTIONARIES[currentLocale] || DICTIONARIES.en;
  let template = Object.hasOwn(dict, key)
    ? dict[key]
    : Object.hasOwn(DICTIONARIES.en, key)
      ? DICTIONARIES.en[key]
      : key;

  if (params && typeof params === 'object') {
    template = template.replace(/\{([A-Za-z0-9_]+)\}/g, (match, token) => {
      if (!Object.hasOwn(params, token) || params[token] === undefined || params[token] === null) {
        return match;
      }
      const val = params[token];
      return typeof val === 'number' && Number.isFinite(val) ? formatNumber(val) : String(val);
    });
  }
  return template;
}

/**
 * Translate a pluralized key pair (`${baseKey}_one` / `${baseKey}_other`, plus optional
 * CLDR categories if defined in a dictionary) using `Intl.PluralRules` for the active locale
 * (properly handling French `0` singular and localized numeral formatting).
 * @param {string} baseKey
 * @param {number} count
 * @param {Record<string, string | number>} [params]
 * @returns {string}
 */
export function tp(baseKey, count, params = null) {
  const n = typeof count === 'number' && Number.isFinite(count) ? count : Number(count) || 0;
  const meta = getLocaleMeta(currentLocale);
  let category = Math.abs(n) === 1 ? 'one' : 'other';
  try {
    if (typeof Intl !== 'undefined' && typeof Intl.PluralRules === 'function') {
      category = new Intl.PluralRules(meta.intlTag).select(n);
    }
  } catch {
    // Keep simple fallback
  }

  const dict = DICTIONARIES[currentLocale] || DICTIONARIES.en;
  let key;
  if (n === 0 && Object.hasOwn(dict, `${baseKey}_zero`)) {
    key = `${baseKey}_zero`;
  } else if (n === 0 && Object.hasOwn(DICTIONARIES.en, `${baseKey}_zero`)) {
    key = `${baseKey}_zero`;
  } else {
    const candidate = `${baseKey}_${category}`;
    key = Object.hasOwn(dict, candidate)
      ? candidate
      : Object.hasOwn(dict, `${baseKey}_other`)
        ? `${baseKey}_other`
        : Object.hasOwn(DICTIONARIES.en, candidate)
          ? candidate
          : `${baseKey}_other`;
  }

  const mergedParams = {
    count: formatNumber(n),
    ...(params && typeof params === 'object' ? params : {}),
  };
  return t(key, mergedParams);
}

/**
 * Format an integer or decimal number using the active locale's numeral system & grouping.
 * @param {number | null | undefined} value
 * @returns {string}
 */
export function formatNumber(value) {
  const n = typeof value === 'number' && Number.isFinite(value) ? value : Number(value);
  if (!Number.isFinite(n)) return '0';
  const meta = getLocaleMeta(currentLocale);
  try {
    return new Intl.NumberFormat(meta.intlTag).format(n);
  } catch {
    return String(n);
  }
}

/**
 * Format a whole-number percentage (0..100) using the active locale's percent style & numerals.
 * @param {number | null | undefined} wholePercent
 * @returns {string}
 */
export function formatPercent(wholePercent) {
  const n =
    typeof wholePercent === 'number' && Number.isFinite(wholePercent)
      ? wholePercent
      : Number(wholePercent);
  if (!Number.isFinite(n)) return '';
  const meta = getLocaleMeta(currentLocale);
  try {
    return new Intl.NumberFormat(meta.intlTag, {
      style: 'percent',
      maximumFractionDigits: 0,
    }).format(n / 100);
  } catch {
    return `${Math.round(n)}%`;
  }
}

/**
 * Format integer cents into a localized currency string.
 * In English ("en"), formats EUR as "€68.00", USD as "$68.00", GBP as "£68.00".
 * @param {number | null | undefined} cents
 * @param {string} [currency]
 * @returns {string | null}
 */
export function formatCurrency(cents, currency = 'EUR') {
  if (typeof cents !== 'number' || !Number.isFinite(cents)) return null;
  const code = typeof currency === 'string' && currency.trim()
    ? currency.trim().toUpperCase()
    : 'EUR';
  const amount = cents / 100;
  const meta = getLocaleMeta(currentLocale);

  try {
    return new Intl.NumberFormat(meta.intlTag, {
      style: 'currency',
      currency: code,
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    }).format(amount);
  } catch {
    const sym = Object.hasOwn(CURRENCY_FALLBACK_SYMBOLS, code)
      ? CURRENCY_FALLBACK_SYMBOLS[code]
      : `${code} `;
    const absFormatted = Math.abs(amount).toFixed(2);
    return cents < 0 ? `-${sym}${absFormatted}` : `${sym}${absFormatted}`;
  }
}

/**
 * Format a currency range (minCents..maxCents) cleanly across LTR and RTL locales.
 * @param {number | null | undefined} minCents
 * @param {number | null | undefined} maxCents
 * @param {string} [currency]
 * @returns {string | null}
 */
export function formatCurrencyRange(minCents, maxCents, currency = 'EUR') {
  if (typeof minCents !== 'number' || typeof maxCents !== 'number') return null;
  if (!Number.isFinite(minCents) || !Number.isFinite(maxCents)) return null;
  if (minCents === maxCents) return formatCurrency(minCents, currency);

  const code = typeof currency === 'string' && currency.trim()
    ? currency.trim().toUpperCase()
    : 'EUR';
  const meta = getLocaleMeta(currentLocale);
  try {
    const nf = new Intl.NumberFormat(meta.intlTag, {
      style: 'currency',
      currency: code,
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    });
    if (typeof nf.formatRange === 'function') {
      return nf.formatRange(minCents / 100, maxCents / 100);
    }
  } catch {
    // Fallback below
  }
  const lo = formatCurrency(minCents, code);
  const hi = formatCurrency(maxCents, code);
  return lo && hi ? `${lo}–${hi}` : lo || hi;
}

/**
 * Join a list of short phrases using `Intl.ListFormat` for the active locale.
 * @param {string[]} items
 * @param {{ type?: 'conjunction' | 'disjunction' | 'unit', style?: 'long' | 'short' | 'narrow' }} [options]
 * @returns {string}
 */
export function formatList(items, { type = 'unit', style = 'short' } = {}) {
  const clean = (Array.isArray(items) ? items : []).filter((s) => typeof s === 'string' && s.trim());
  if (clean.length === 0) return '';
  if (clean.length === 1) return clean[0];
  const meta = getLocaleMeta(currentLocale);
  try {
    if (typeof Intl !== 'undefined' && typeof Intl.ListFormat === 'function') {
      return new Intl.ListFormat(meta.intlTag, { type, style }).format(clean);
    }
  } catch {
    // Fallback below
  }
  return clean.join(meta.dir === 'rtl' ? '، ' : ', ');
}

/**
 * Format an ISO date/timestamp string into a localized readable date.
 * @param {string | Date | null | undefined} iso
 * @returns {string}
 */
export function formatDate(iso) {
  if (!iso) return '';
  const date = iso instanceof Date ? iso : new Date(iso);
  if (Number.isNaN(date.getTime())) return String(iso);
  const meta = getLocaleMeta(currentLocale);
  try {
    return new Intl.DateTimeFormat(meta.intlTag, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
    }).format(date);
  } catch {
    return date.toISOString().slice(0, 10);
  }
}

/**
 * Format an ISO timestamp string into a localized date & time string.
 * @param {string | Date | null | undefined} iso
 * @returns {string}
 */
export function formatDateTime(iso) {
  if (!iso) return '';
  const date = iso instanceof Date ? iso : new Date(iso);
  if (Number.isNaN(date.getTime())) return String(iso);
  const meta = getLocaleMeta(currentLocale);
  try {
    return new Intl.DateTimeFormat(meta.intlTag, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    }).format(date);
  } catch {
    return date.toISOString().slice(0, 16).replace('T', ' ');
  }
}

/**
 * Apply translations to all annotated DOM elements, <html lang dir>, <title>, and <meta description>.
 * @param {ParentNode} [root]
 */
export function applyDomTranslations(root = document) {
  if (typeof document === 'undefined') return;
  const meta = getLocaleMeta(currentLocale);

  document.documentElement.lang = meta.code;
  document.documentElement.dir = meta.dir;
  document.title = t('meta.title');

  const descMeta = document.querySelector('meta[name="description"]');
  if (descMeta) {
    descMeta.setAttribute('content', t('meta.description'));
  }

  for (const node of root.querySelectorAll('[data-i18n]')) {
    const key = node.getAttribute('data-i18n');
    if (key) {
      node.textContent = t(key);
    }
  }

  for (const node of root.querySelectorAll('[data-i18n-placeholder]')) {
    const key = node.getAttribute('data-i18n-placeholder');
    if (key) {
      node.setAttribute('placeholder', t(key));
    }
  }

  for (const node of root.querySelectorAll('[data-i18n-aria-label]')) {
    const key = node.getAttribute('data-i18n-aria-label');
    if (key) {
      node.setAttribute('aria-label', t(key));
    }
  }

  for (const node of root.querySelectorAll('[data-i18n-title]')) {
    const key = node.getAttribute('data-i18n-title');
    if (key) {
      node.setAttribute('title', t(key));
    }
  }

  for (const node of root.querySelectorAll('[data-i18n-alt]')) {
    const key = node.getAttribute('data-i18n-alt');
    if (key) {
      node.setAttribute('alt', t(key));
    }
  }

  for (const select of document.querySelectorAll('[data-locale-select]')) {
    if (select.value !== meta.code) {
      select.value = meta.code;
    }
  }
}

/**
 * Switch the active locale, update DOM attributes & static strings, and notify listeners.
 * @param {string} code
 * @param {{ announce?: boolean, notifyListeners?: boolean }} [options]
 * @returns {string}
 */
export function setLocale(code, { announce = true, notifyListeners = true } = {}) {
  const normalized = normalizeLocale(code) || 'en';
  const changed = normalized !== currentLocale;
  currentLocale = normalized;

  applyDomTranslations();

  if (notifyListeners) {
    for (const listener of changeListeners) {
      try {
        listener(currentLocale);
      } catch {
        // Isolate listener errors
      }
    }
  }

  if (announce && changed && typeof announcerFn === 'function') {
    const meta = getLocaleMeta(currentLocale);
    announcerFn(t('sr.locale_changed', { language: meta.nativeName }));
  }

  return currentLocale;
}
