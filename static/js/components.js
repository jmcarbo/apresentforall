/**
 * Pure XSS-Safe DOM Component Builders — A Present For All
 *
 * Security & Privacy Invariants:
 * 1. All dynamic DOM nodes are constructed via createElement / createElementNS
 *    with textContent (ZERO innerHTML / outerHTML / insertAdjacentHTML).
 * 2. All URLs assigned to href/src are strictly validated to be http:// or https://.
 * 3. Cross-origin product thumbnail images and external avatars are strictly gated
 *    behind consent.external_media === true (zero pre-consent third-party requests).
 */

import { t, formatCurrency, formatDateTime } from './i18n/index.js';
import { isExternalMediaAllowed } from './state.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

const CURRENCY_SYMBOLS = Object.freeze({
  EUR: '€',
  USD: '$',
  GBP: '£',
  CAD: 'CA$',
  AUD: 'A$',
  JPY: '¥',
  MXN: 'MX$',
});

/* ==========================================================================
   Currency & Price Helpers
   ========================================================================== */

/**
 * Return display symbol for a 3-letter currency code (falls back to ISO code for unknown currencies).
 * @param {string | null | undefined} code
 * @returns {string}
 */
export function currencySymbol(code) {
  const normalized = typeof code === 'string' && code.trim() ? code.trim().toUpperCase() : 'EUR';
  return Object.hasOwn(CURRENCY_SYMBOLS, normalized) ? CURRENCY_SYMBOLS[normalized] : normalized;
}

/**
 * Format integer cents into a locale-aware currency string via Intl.NumberFormat.
 * @param {number | null | undefined} cents
 * @param {string} [currency]
 * @returns {string | null}
 */
export function formatCents(cents, currency = 'EUR') {
  return formatCurrency(cents, currency);
}

/**
 * Format integer cents for a numeric form input (e.g. "49.99").
 * @param {number | null | undefined} cents
 * @returns {string}
 */
export function centsToInputValue(cents) {
  if (typeof cents !== 'number' || !Number.isFinite(cents)) return '';
  return (cents / 100).toFixed(2);
}

/**
 * Format currency code with symbol for accessible hints (e.g. "USD ($)", "EUR (€)", "CHF").
 * @param {string | null | undefined} code
 * @returns {string}
 */
export function formatCurrencyCodeLabel(code) {
  const upper = String(code || 'EUR').trim().toUpperCase();
  const sym = currencySymbol(upper);
  return sym && sym !== upper ? `${upper} (${sym})` : upper;
}

/**
 * Normalize Arabic-Indic digits (٠-٩), Eastern Arabic-Indic digits (۰-۹),
 * and Arabic decimal/thousands separators into ASCII equivalents.
 * @param {string} str
 * @returns {string}
 */
function normalizeLocalizedDigits(str) {
  return str
    .replace(/[\u0660-\u0669]/g, (d) => String(d.charCodeAt(0) - 0x0660))
    .replace(/[\u06f0-\u06f9]/g, (d) => String(d.charCodeAt(0) - 0x06f0))
    .replace(/\u066b/g, '.')
    .replace(/\u066c/g, ',');
}

/**
 * Parse a user-entered price string (e.g. "49.99", "49,99 €", "1.299,99 €", "1.299 €",
 * "$1,299.99", "1 299,50 €", "٤٩٫٩٩") into exact integer cents.
 * Empty string returns { ok: true, value: null }.
 * @param {string | null | undefined} raw
 * @param {{ currency?: string }} [options]
 * @returns {{ ok: true, value: number | null } | { ok: false, error: string }}
 */
export function parsePriceToCents(raw, { currency = '' } = {}) {
  if (raw == null) return { ok: true, value: null };
  const original = normalizeLocalizedDigits(String(raw)).trim();
  if (!original) return { ok: true, value: null };

  const invalidErr = {
    ok: false,
    error: t('toast.price_invalid'),
  };

  const upperCurrency = String(currency || '').trim().toUpperCase();
  const hasEuroHint =
    upperCurrency === 'EUR' ||
    original.includes('€') ||
    /(?:^|[^A-Za-z])EUR(?:[^A-Za-z]|$)/i.test(original);

  // Repeatable stripping of leading/trailing currency prefixes & suffixes (e.g. "EUR €49.99", "49.99 US$")
  const prefixRe =
    /^(?:CDN\$|US\$|USD\$|CA\$|AU\$|MX\$|NZ\$|HK\$|SG\$|A\$|C\$|S\$|R\$|EUR|USD|GBP|CAD|AUD|CHF|MXN|JPY|BRL|[€$£¥￥])[\s\u00a0\u2009\u202f]*/i;
  const suffixRe =
    /[\s\u00a0\u2009\u202f]*(?:CDN\$|US\$|USD\$|CA\$|AU\$|MX\$|NZ\$|HK\$|SG\$|A\$|C\$|S\$|R\$|EUR|USD|GBP|CAD|AUD|CHF|MXN|JPY|BRL|[€$£¥￥])$/i;

  let cleaned = original;
  for (let i = 0; i < 3; i += 1) {
    const next = cleaned.replace(prefixRe, '').replace(suffixRe, '').trim();
    if (next === cleaned) break;
    cleaned = next;
  }

  // Support standard European whole-unit notation ("49,-", "1.299,-")
  cleaned = cleaned.replace(/[,.]-$/, '').trim();

  if (!cleaned) return invalidErr;

  // Validate space-separated thousands strictly: internal spaces are ONLY allowed as valid
  // 3-digit thousands groups (rejects "49 99" instead of silently multiplying by 100x).
  if (/[\s\u00a0\u2009\u202f]/.test(cleaned)) {
    if (!/^[1-9]\d{0,2}(?:[\s\u00a0\u2009\u202f]\d{3})+(?:[.,]\d{1,2})?$/.test(cleaned)) {
      return invalidErr;
    }
    cleaned = cleaned.replace(/[\s\u00a0\u2009\u202f]+/g, '');
  }

  if (!/^[\d.,]+$/.test(cleaned)) {
    return invalidErr;
  }

  const dotCount = (cleaned.match(/\./g) || []).length;
  const commaCount = (cleaned.match(/,/g) || []).length;

  let intPart = cleaned;
  let fracPart = '';

  if (dotCount > 0 && commaCount > 0) {
    const lastDot = cleaned.lastIndexOf('.');
    const lastComma = cleaned.lastIndexOf(',');
    if (lastComma > lastDot) {
      // Strict European thousands + decimal comma: e.g. 1.299,99
      if (!/^[1-9]\d{0,2}(?:\.\d{3})+,\d{1,2}$/.test(cleaned)) {
        return invalidErr;
      }
      const [iPart, fPart] = cleaned.split(',');
      intPart = iPart.replace(/\./g, '');
      fracPart = fPart;
    } else {
      // Strict US thousands + decimal dot: e.g. 1,299.99
      if (!/^[1-9]\d{0,2}(?:,\d{3})+\.\d{1,2}$/.test(cleaned)) {
        return invalidErr;
      }
      const [iPart, fPart] = cleaned.split('.');
      intPart = iPart.replace(/,/g, '');
      fracPart = fPart;
    }
  } else if (commaCount > 0) {
    if (commaCount > 1) {
      if (!/^[1-9]\d{0,2}(?:,\d{3})+$/.test(cleaned)) {
        return invalidErr;
      }
      intPart = cleaned.replace(/,/g, '');
    } else {
      const [iPart, fPart] = cleaned.split(',');
      if (!iPart || !fPart) {
        return invalidErr;
      }
      if (fPart.length === 3) {
        // US thousands grouping only valid when leading group is 1..999 and not EUR context
        if (!/^[1-9]\d{0,2}$/.test(iPart)) {
          return invalidErr;
        }
        intPart = `${iPart}${fPart}`;
      } else if (fPart.length <= 2) {
        intPart = iPart;
        fracPart = fPart;
      } else {
        return invalidErr;
      }
    }
  } else if (dotCount > 1) {
    if (!/^[1-9]\d{0,2}(?:\.\d{3})+$/.test(cleaned)) {
      return invalidErr;
    }
    intPart = cleaned.replace(/\./g, '');
  } else if (dotCount === 1) {
    const [iPart, fPart] = cleaned.split('.');
    if (!iPart || !fPart) {
      return invalidErr;
    }
    if (fPart.length === 3 && hasEuroHint && /^[1-9]\d{0,2}$/.test(iPart)) {
      // European single-dot thousands e.g. "1.299 €" or "1.299" in an EUR circle
      intPart = `${iPart}${fPart}`;
    } else if (fPart.length <= 2) {
      intPart = iPart;
      fracPart = fPart;
    } else {
      return invalidErr;
    }
  }

  if (!/^\d+$/.test(intPart) || (fracPart && !/^\d{1,2}$/.test(fracPart))) {
    return invalidErr;
  }

  const major = Number(intPart);
  const minor = fracPart ? Number(fracPart.padEnd(2, '0')) : 0;
  const totalCents = major * 100 + minor;

  if (!Number.isSafeInteger(totalCents) || totalCents < 0 || totalCents > 100_000_000) {
    return {
      ok: false,
      error: t('toast.price_range'),
    };
  }

  return { ok: true, value: totalCents };
}

/* ==========================================================================
   URL, Origin & Text Helpers
   ========================================================================== */

/**
 * Validate and normalize an HTTP(S) URL. Returns null for empty, unsafe, or
 * credential-bearing (`user:pass@host`) URLs.
 * @param {string | null | undefined} raw
 * @returns {string | null}
 */
export function sanitizeHttpUrl(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.username || parsed.password) {
      return null;
    }
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.href;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Trim trailing punctuation from an extracted URL token while preserving balanced
 * parentheses/brackets (e.g. Wikipedia URLs like `/wiki/Kettle_(appliance)`).
 * @param {string} token
 * @returns {string}
 */
function stripTrailingUrlPunctuation(token) {
  let openParen = 0;
  let closeParen = 0;
  let openBracket = 0;
  let closeBracket = 0;
  let openBrace = 0;
  let closeBrace = 0;
  for (let i = 0; i < token.length; i += 1) {
    const ch = token[i];
    if (ch === '(') openParen += 1;
    else if (ch === ')') closeParen += 1;
    else if (ch === '[') openBracket += 1;
    else if (ch === ']') closeBracket += 1;
    else if (ch === '{') openBrace += 1;
    else if (ch === '}') closeBrace += 1;
  }

  let end = token.length;
  while (end > 0) {
    const last = token[end - 1];
    if ('.,;:!?…»”’'.includes(last)) {
      end -= 1;
      continue;
    }
    if (last === ')' && closeParen > openParen) {
      closeParen -= 1;
      end -= 1;
      continue;
    }
    if (last === ']' && closeBracket > openBracket) {
      closeBracket -= 1;
      end -= 1;
      continue;
    }
    if (last === '}' && closeBrace > openBrace) {
      closeBrace -= 1;
      end -= 1;
      continue;
    }
    break;
  }
  return token.slice(0, end);
}

/**
 * Normalize pasted store input: extracts the first HTTP(S) link from mobile share text
 * (e.g. "Bialetti Moka https://amzn.eu/d/...") or adds https:// to bare domains
 * (e.g. "www.amazon.es/dp/B00004RFRU"), then validates strictly via sanitizeHttpUrl().
 * @param {string | null | undefined} raw
 * @returns {string | null}
 */
export function normalizePastedStoreUrl(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;

  const direct = sanitizeHttpUrl(trimmed);
  if (direct) return direct;

  const urlMatch = trimmed.match(/https?:\/\/[^\s<>"{}|\\^`]+/i);
  if (urlMatch) {
    const candidate = stripTrailingUrlPunctuation(urlMatch[0]);
    const safe = sanitizeHttpUrl(candidate);
    if (safe) return safe;
  }

  if (
    !/\s/.test(trimmed) &&
    !/^[a-z][a-z0-9+.-]*:/i.test(trimmed) &&
    /^(?:[a-z0-9-]+\.)+[a-z]{2,}(?:[/?#].*)?$/i.test(trimmed)
  ) {
    return sanitizeHttpUrl(`https://${stripTrailingUrlPunctuation(trimmed)}`);
  }

  return null;
}

/**
 * Clamp text cleanly at a word boundary to fit backend length limits.
 * @param {string | null | undefined} raw
 * @param {number} maxLen
 * @returns {string}
 */
export function truncateWishText(raw, maxLen) {
  if (typeof raw !== 'string') return '';
  const collapsed = raw.trim().replace(/\s+/g, ' ');
  if (collapsed.length <= maxLen) return collapsed;
  const clipped = collapsed.slice(0, maxLen);
  const lastSpace = clipped.lastIndexOf(' ');
  if (lastSpace >= Math.floor(maxLen / 2)) {
    return clipped.slice(0, lastSpace).replace(/[\s,;:·-]+$/, '');
  }
  return clipped;
}

/**
 * True if a validated HTTP(S) URL points to a different origin than window.location.
 * @param {string | null} safeUrl
 * @returns {boolean}
 */
export function isCrossOriginUrl(safeUrl) {
  if (!safeUrl) return false;
  try {
    const parsed = new URL(safeUrl);
    if (typeof window !== 'undefined' && window.location && window.location.origin) {
      return parsed.origin !== window.location.origin;
    }
    return true;
  } catch {
    return true;
  }
}

/**
 * True if loading this validated image URL is permitted under current external media consent.
 * Same-origin images are always allowed; cross-origin images require explicit external_media consent.
 * @param {string | null} safeUrl
 * @returns {boolean}
 */
export function canLoadImageUrl(safeUrl) {
  if (!safeUrl) return false;
  if (!isCrossOriginUrl(safeUrl)) return true;
  return isExternalMediaAllowed();
}

/**
 * Extract clean display hostname from a validated URL (e.g. "bookshop.org").
 * @param {string} validUrl
 * @returns {string}
 */
export function formatDomain(validUrl) {
  try {
    const host = new URL(validUrl).hostname;
    return host.replace(/^www\./i, '');
  } catch {
    return t('present.store_fallback');
  }
}

/**
 * Derive 1-2 uppercase initials from a person's name.
 * @param {string | null | undefined} name
 * @returns {string}
 */
export function getInitials(name) {
  if (typeof name !== 'string' || !name.trim()) return '?';
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 1) {
    return parts[0].slice(0, 2).toUpperCase();
  }
  return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
}

/**
 * Derive a single typographic monogram character from a present title.
 * @param {string | null | undefined} title
 * @returns {string}
 */
function getMonogramChar(title) {
  if (typeof title !== 'string' || !title.trim()) return '✦';
  const match = title.trim().match(/[\p{L}\p{N}]/u);
  return match ? match[0].toUpperCase() : title.trim().charAt(0).toUpperCase();
}

/* ==========================================================================
   Core Safe Element & SVG Builders
   ========================================================================== */

/**
 * Safe DOM element helper.
 * @param {string} tag
 * @param {Record<string, unknown>} [attrs]
 * @param {...(Node | string | null | undefined | false)} children
 * @returns {HTMLElement}
 */
export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === 'className') {
      node.className = String(value);
    } else if (key === 'text') {
      node.textContent = String(value);
    } else if (key === 'dataset' && typeof value === 'object') {
      for (const [dKey, dVal] of Object.entries(value)) {
        if (dVal !== undefined && dVal !== null) {
          node.dataset[dKey] = String(dVal);
        }
      }
    } else if (key === 'disabled' && value === true) {
      node.disabled = true;
    } else if (key === 'selected' && value === true) {
      node.selected = true;
    } else {
      node.setAttribute(key, String(value));
    }
  }
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    if (typeof child === 'string') {
      node.appendChild(document.createTextNode(child));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

/**
 * Create a crisp inline SVG icon safely using createElementNS.
 * @param {string} name
 * @param {number} [size]
 * @returns {SVGSVGElement}
 */
export function svgIcon(name, size = 16) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');

  const add = (tag, attrs) => {
    const child = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      child.setAttribute(k, String(v));
    }
    svg.appendChild(child);
  };

  switch (name) {
    case 'check':
      add('polyline', { points: '20 6 9 17 4 12' });
      break;
    case 'check-circle':
      add('circle', { cx: 12, cy: 12, r: 9 });
      add('polyline', { points: '9 12 11 14 15 10' });
      break;
    case 'alert-circle':
      add('circle', { cx: 12, cy: 12, r: 9 });
      add('line', { x1: 12, y1: 8, x2: 12, y2: 12 });
      add('line', { x1: 12, y1: 16, x2: 12.01, y2: 16 });
      break;
    case 'alert-triangle':
      add('path', { d: 'M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z' });
      add('line', { x1: 12, y1: 9, x2: 12, y2: 13 });
      add('line', { x1: 12, y1: 17, x2: 12.01, y2: 17 });
      break;
    case 'gift':
      add('rect', { x: 3, y: 8, width: 18, height: 4, rx: 1 });
      add('path', { d: 'M12 8v13' });
      add('path', { d: 'M19 12v7a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2v-7' });
      add('path', { d: 'M7.5 8a2.5 2.5 0 0 1 0-5A4.8 8 0 0 1 12 8a4.8 8 0 0 1 4.5-5 2.5 2.5 0 0 1 0 5' });
      break;
    case 'lock':
      add('rect', { x: 5, y: 11, width: 14, height: 10, rx: 2 });
      add('path', { d: 'M8 11V7a4 4 0 0 1 8 0v4' });
      break;
    case 'shield':
      add('path', { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z' });
      add('path', { d: 'm9 12 2 2 4-4' });
      break;
    case 'image':
      add('rect', { x: 3, y: 3, width: 18, height: 18, rx: 2 });
      add('circle', { cx: 8.5, cy: 8.5, r: 1.5 });
      add('polyline', { points: '21 15 16 10 5 21' });
      break;
    case 'bag':
      add('path', { d: 'M6 2 3 6v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V6l-3-4z' });
      add('line', { x1: 3, y1: 6, x2: 21, y2: 6 });
      add('path', { d: 'M16 10a4 4 0 0 1-8 0' });
      break;
    case 'home':
      add('path', { d: 'M3 10.5 12 3l9 7.5' });
      add('path', { d: 'M5 9.5V20a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V9.5' });
      break;
    case 'mail':
      add('rect', { x: 2, y: 4, width: 20, height: 16, rx: 2 });
      add('polyline', { points: '22,6 12,13 2,6' });
      break;
    case 'plus':
      add('line', { x1: 12, y1: 5, x2: 12, y2: 19 });
      add('line', { x1: 5, y1: 12, x2: 19, y2: 12 });
      break;
    case 'wallet':
      add('path', { d: 'M20 7H4a2 2 0 0 0-2 2v10a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2z' });
      add('path', { d: 'M16 14h.01' });
      add('path', { d: 'M4 7V5a2 2 0 0 1 2-2h11' });
      break;
    case 'external':
      add('path', { d: 'M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6' });
      add('polyline', { points: '15 3 21 3 21 9' });
      add('line', { x1: 10, y1: 14, x2: 21, y2: 3 });
      break;
    case 'edit':
      add('path', { d: 'M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7' });
      add('path', { d: 'M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z' });
      break;
    case 'trash':
      add('polyline', { points: '3 6 5 6 21 6' });
      add('path', { d: 'M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2' });
      break;
    case 'user':
      add('path', { d: 'M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2' });
      add('circle', { cx: 12, cy: 7, r: 4 });
      break;
    case 'users':
      add('path', { d: 'M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2' });
      add('circle', { cx: 9, cy: 7, r: 4 });
      add('path', { d: 'M22 21v-2a4 4 0 0 0-3-3.87' });
      add('path', { d: 'M16 3.13a4 4 0 0 1 0 7.75' });
      break;
    case 'user-plus':
      add('path', { d: 'M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2' });
      add('circle', { cx: 8.5, cy: 7, r: 4 });
      add('line', { x1: 20, y1: 8, x2: 20, y2: 14 });
      add('line', { x1: 23, y1: 11, x2: 17, y2: 11 });
      break;
    case 'eye':
      add('path', { d: 'M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z' });
      add('circle', { cx: 12, cy: 12, r: 3 });
      break;
    case 'eye-off':
      add('path', { d: 'M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94' });
      add('path', { d: 'M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19' });
      add('path', { d: 'M14.12 14.12a3 3 0 1 1-4.24-4.24' });
      add('line', { x1: 1, y1: 1, x2: 23, y2: 23 });
      break;
    case 'clock':
      add('circle', { cx: 12, cy: 12, r: 9 });
      add('polyline', { points: '12 7 12 12 15 14' });
      break;
    default:
      add('circle', { cx: 12, cy: 12, r: 8 });
  }
  return svg;
}

/* ==========================================================================
   Shared Subcomponents
   ========================================================================== */

/**
 * Populate an existing avatar container element with either an img or initials.
 * Cross-origin avatars are strictly gated behind external_media consent.
 * @param {HTMLElement} container
 * @param {string | null | undefined} name
 * @param {string | null | undefined} avatarUrl
 */
export function populateAvatar(container, name, avatarUrl) {
  container.replaceChildren();
  const safeUrl = sanitizeHttpUrl(avatarUrl);
  const initials = getInitials(name);

  if (safeUrl && canLoadImageUrl(safeUrl)) {
    const img = el('img', {
      className: 'avatar__img',
      src: safeUrl,
      alt: '',
      referrerpolicy: 'no-referrer',
      loading: 'lazy',
    });
    img.addEventListener('error', () => {
      container.replaceChildren(document.createTextNode(initials));
    });
    container.appendChild(img);
  } else {
    container.textContent = initials;
  }
}

/**
 * Build a standalone avatar element.
 * @param {{ name?: string, avatar_url?: string }} user
 * @param {'sm' | 'md' | ''} [size]
 * @param {string} [variant]
 * @returns {HTMLElement}
 */
export function buildAvatar(user, size = '', variant = '') {
  const parts = ['avatar'];
  if (size) parts.push(`avatar--${size}`);
  if (variant) parts.push(`avatar--${variant}`);
  const box = el('span', { className: parts.join(' '), 'aria-hidden': 'true' });
  populateAvatar(box, user?.name, user?.avatar_url);
  return box;
}

/**
 * Build a subgroup / family emblem avatar.
 * @param {'sm' | 'md'} [size]
 * @returns {HTMLElement}
 */
export function buildFamilyAvatar(size = 'md') {
  const iconSize = size === 'sm' ? 14 : 18;
  return el(
    'span',
    { className: `avatar avatar--${size} avatar--family`, 'aria-hidden': 'true' },
    svgIcon('home', iconSize)
  );
}

/**
 * Build an editorial price badge if price_cents is set (or muted badge if requested).
 * @param {number | null | undefined} priceCents
 * @param {string} currency
 * @param {{ showMutedUnset?: boolean }} [opts]
 * @returns {HTMLElement | null}
 */
export function buildPriceBadge(priceCents, currency = 'EUR', { showMutedUnset = false } = {}) {
  const formatted = formatCents(priceCents, currency);
  if (formatted) {
    return el('span', { className: 'price-badge', text: formatted });
  }
  if (showMutedUnset) {
    return el('span', { className: 'price-badge price-badge--muted', text: t('present.no_price') });
  }
  return null;
}

/**
 * Build an editorial monogram placeholder for presents without an image.
 * @param {string} title
 * @param {string | null} [safeStoreUrl]
 * @returns {HTMLElement}
 */
export function buildMonogram(title, safeStoreUrl = null) {
  const hint = safeStoreUrl ? formatDomain(safeStoreUrl) : t('present.wishlist_item');
  return el(
    'div',
    { className: 'present-card__monogram' },
    el('span', {
      className: 'present-card__monogram-letter',
      'aria-hidden': 'true',
      text: getMonogramChar(title),
    }),
    el('span', { className: 'present-card__monogram-hint', text: hint })
  );
}

/**
 * Build a warm-editorial local SVG placeholder when cross-origin product images are blocked
 * prior to external_media consent — ZERO external image HTTP requests made.
 * @param {string} safeImgUrl
 * @param {{ compact?: boolean }} [opts]
 * @returns {HTMLElement}
 */
export function buildExternalMediaPlaceholder(safeImgUrl, { compact = false } = {}) {
  const host = formatDomain(safeImgUrl);
  if (compact) {
    return el(
      'button',
      {
        type: 'button',
        className: 'external-media-gate external-media-gate--compact',
        dataset: { action: 'enable-external-media' },
        'aria-label': `${t('media_gate.load_btn')} (${host})`,
        title: t('media_gate.load_btn'),
      },
      el('span', { className: 'external-media-gate__icon', 'aria-hidden': 'true' }, svgIcon('image', 16))
    );
  }

  return el(
    'div',
    { className: 'external-media-gate', role: 'group', 'aria-label': t('media_gate.title') },
    el('span', { className: 'external-media-gate__icon', 'aria-hidden': 'true' }, svgIcon('image', 20)),
    el('span', { className: 'external-media-gate__title', text: t('media_gate.title') }),
    el('span', { className: 'external-media-gate__host', text: host }),
    el(
      'button',
      {
        type: 'button',
        className: 'btn btn--secondary external-media-gate__btn',
        dataset: { action: 'enable-external-media' },
      },
      svgIcon('eye', 14),
      el('span', { text: t('media_gate.load_btn') })
    )
  );
}

/**
 * Build present media area with strict pre-consent cross-origin gating + monogram fallback.
 * @param {object} present
 * @param {string | null} safeStoreUrl
 * @returns {HTMLElement}
 */
function buildPresentMedia(present, safeStoreUrl) {
  const wrapper = el('div', { className: 'present-card__media' });
  const safeImg = sanitizeHttpUrl(present.image_url);

  if (safeImg) {
    if (!canLoadImageUrl(safeImg)) {
      wrapper.appendChild(buildExternalMediaPlaceholder(safeImg));
      return wrapper;
    }

    wrapper.classList.add('present-card__media--filled');
    const img = el('img', {
      className: 'present-card__img',
      src: safeImg,
      alt: present.name || t('present.gift_photo_alt'),
      loading: 'lazy',
      referrerpolicy: 'no-referrer',
    });
    const fallbackToMonogram = () => {
      if (!img.isConnected) return;
      wrapper.classList.remove('present-card__media--filled');
      wrapper.replaceChildren(buildMonogram(present.name, safeStoreUrl));
    };
    img.addEventListener('error', fallbackToMonogram);
    img.addEventListener('load', () => {
      if (img.naturalWidth <= 2 || img.naturalHeight <= 2) {
        fallbackToMonogram();
      }
    });
    wrapper.appendChild(img);
  } else {
    wrapper.appendChild(buildMonogram(present.name, safeStoreUrl));
  }
  return wrapper;
}

/**
 * Build safe external store link.
 * @param {string | null} safeUrl
 * @returns {HTMLElement | null}
 */
function buildStoreLink(safeUrl) {
  if (!safeUrl) return null;
  const domain = formatDomain(safeUrl);
  return el(
    'a',
    {
      className: 'present-card__store-link',
      href: safeUrl,
      target: '_blank',
      rel: 'noopener noreferrer',
      'aria-label': t('present.store_link_aria', { domain }),
    },
    el('span', { text: t('present.store_link', { domain }) })
  );
}

/* ==========================================================================
   Budget Status Helpers (Accessible Color + Icon + Text)
   ========================================================================== */

function normalizeBudgetStatus(rawStatus, budgetCents, committedCents) {
  if (typeof budgetCents !== 'number' || !Number.isFinite(budgetCents) || budgetCents < 0) {
    return 'unset';
  }
  if (typeof rawStatus === 'string') {
    const s = rawStatus.toLowerCase();
    if (s === 'unbudgeted' || s === 'unset' || s === 'no_budget') return 'unset';
    if (s === 'over_budget' || s === 'over') return 'over_budget';
    if (s === 'near_limit' || s === 'near' || s === 'warning') return 'near_limit';
    if (s === 'on_track' || s === 'ok' || s === 'under') return 'on_track';
  }
  const committed = typeof committedCents === 'number' ? committedCents : 0;
  if (committed > budgetCents) return 'over_budget';
  if (budgetCents > 0 && committed >= budgetCents * 0.85) return 'near_limit';
  return 'on_track';
}

function buildBudgetStatusBadge(status, customLabel = null) {
  switch (status) {
    case 'over_budget':
      return el(
        'span',
        { className: 'status-badge status-badge--over-budget' },
        svgIcon('alert-triangle', 14),
        el('span', { text: customLabel || t('budget.status_over') })
      );
    case 'near_limit':
      return el(
        'span',
        { className: 'status-badge status-badge--near-limit' },
        svgIcon('alert-circle', 14),
        el('span', { text: customLabel || t('budget.status_near') })
      );
    case 'on_track':
      return el(
        'span',
        { className: 'status-badge status-badge--on-track' },
        svgIcon('check-circle', 14),
        el('span', { text: customLabel || t('budget.status_on_track') })
      );
    default:
      return el(
        'span',
        { className: 'status-badge status-badge--neutral' },
        svgIcon('wallet', 14),
        el('span', { text: customLabel || t('budget.status_no_cap') })
      );
  }
}

function buildProgressBar({
  committedCents,
  purchasedCents,
  budgetCents,
  status,
  currency = 'EUR',
  ariaLabel,
  showLegend = false,
}) {
  const safeCommitted = typeof committedCents === 'number' && committedCents > 0 ? committedCents : 0;
  const safePurchased = Math.min(
    safeCommitted,
    typeof purchasedCents === 'number' && purchasedCents > 0 ? purchasedCents : 0
  );
  const toBuyCents = Math.max(0, safeCommitted - safePurchased);
  const safeBudget = typeof budgetCents === 'number' && budgetCents >= 0 ? budgetCents : 0;

  let rawPct = 0;
  let purchasedWidthPct = 0;
  let toBuyWidthPct = 0;

  if (safeBudget === 0) {
    if (safeCommitted > 0) {
      rawPct = 100;
      purchasedWidthPct = (safePurchased / safeCommitted) * 100;
      toBuyWidthPct = 100 - purchasedWidthPct;
    }
  } else {
    rawPct = Math.round((safeCommitted / safeBudget) * 100);
    if (safeCommitted > safeBudget) {
      purchasedWidthPct = (safePurchased / safeCommitted) * 100;
      toBuyWidthPct = 100 - purchasedWidthPct;
    } else {
      purchasedWidthPct = (safePurchased / safeBudget) * 100;
      toBuyWidthPct = (toBuyCents / safeBudget) * 100;
    }
  }

  const statusMod =
    status === 'over_budget'
      ? 'over-budget'
      : status === 'near_limit'
        ? 'near-limit'
        : 'on-track';

  const remainingCents = safeBudget - safeCommitted;
  const tailText =
    remainingCents < 0
      ? t('budget.over_amount', { amount: formatCents(Math.abs(remainingCents), currency) })
      : t('budget.remaining', { amount: formatCents(remainingCents, currency) });

  const valueText = t('budget.valuetext', {
    committed: formatCents(safeCommitted, currency),
    budget: formatCents(safeBudget, currency),
    purchased: formatCents(safePurchased, currency),
    toBuy: formatCents(toBuyCents, currency),
    tail: tailText,
  });

  const track = el('div', {
    className: 'budget-progress__track',
    role: 'progressbar',
    'aria-label': ariaLabel,
    'aria-valuemin': '0',
    'aria-valuemax': '100',
    'aria-valuenow': String(Math.min(100, Math.max(0, rawPct))),
    'aria-valuetext': valueText,
  });

  if (purchasedWidthPct > 0) {
    const purchasedSeg = el('div', {
      className: `budget-progress__purchased budget-progress__purchased--${statusMod}`,
    });
    purchasedSeg.style.width = `${purchasedWidthPct.toFixed(2)}%`;
    track.appendChild(purchasedSeg);
  }

  if (toBuyWidthPct > 0) {
    const committedSeg = el('div', {
      className: `budget-progress__committed budget-progress__committed--${statusMod}`,
    });
    committedSeg.style.width = `${toBuyWidthPct.toFixed(2)}%`;
    track.appendChild(committedSeg);
  }

  const wrapper = el('div', { className: 'budget-progress' }, track);

  if (showLegend) {
    const pSwatchCls =
      status === 'over_budget'
        ? 'budget-progress__swatch budget-progress__swatch--purchased-over'
        : status === 'near_limit'
          ? 'budget-progress__swatch budget-progress__swatch--purchased-near'
          : 'budget-progress__swatch budget-progress__swatch--purchased';
    const cSwatchCls =
      status === 'over_budget'
        ? 'budget-progress__swatch budget-progress__swatch--committed-over'
        : status === 'near_limit'
          ? 'budget-progress__swatch budget-progress__swatch--committed-near'
          : 'budget-progress__swatch budget-progress__swatch--committed';

    wrapper.appendChild(
      el(
        'div',
        { className: 'budget-progress__legend', 'aria-hidden': 'true' },
        el(
          'span',
          { className: 'budget-progress__legend-item' },
          el('span', { className: pSwatchCls }),
          el('span', {
            text: t('budget.legend_purchased', { amount: formatCents(safePurchased, currency) }),
          })
        ),
        el(
          'span',
          { className: 'budget-progress__legend-item' },
          el('span', { className: cSwatchCls }),
          el('span', {
            text: t('budget.legend_to_buy', { amount: formatCents(toBuyCents, currency) }),
          })
        )
      )
    );
  }

  return wrapper;
}

/* ==========================================================================
   View 1: My Wishlist Card
   Default (Surprise Shield Active): ZERO claim/buyer UI.
   Admin Reveal Mode (revealOwnClaims === true): shows opt-in status pill.
   ========================================================================== */

/**
 * @param {object} present
 * @param {string} [currency]
 * @param {{ revealOwnClaims?: boolean }} [opts]
 * @returns {HTMLElement}
 */
export function buildMyWishlistCard(present, currency = 'EUR', { revealOwnClaims = false } = {}) {
  const safeStoreUrl = sanitizeHttpUrl(present.url);
  const card = el('article', {
    className: 'present-card',
    dataset: { presentId: present.id },
  });

  card.appendChild(buildPresentMedia(present, safeStoreUrl));

  const body = el('div', { className: 'present-card__body' });

  const statusItems = [];
  if (revealOwnClaims === true) {
    const buyerName = present.claimed_by_name || t('present.someone_in_circle');
    if (present.purchased === true) {
      statusItems.push(
        el(
          'span',
          { className: 'status-badge status-badge--purchased' },
          svgIcon('check-circle', 14),
          el('span', { text: t('admin.card_purchased_by', { name: buyerName }) })
        )
      );
    } else if (present.claimed_by_name || present.claimed_by_id) {
      statusItems.push(
        el(
          'span',
          { className: 'status-badge status-badge--other' },
          svgIcon('gift', 14),
          el('span', { text: t('admin.card_claimed_by', { name: buyerName }) })
        )
      );
    } else {
      statusItems.push(
        el(
          'span',
          { className: 'status-badge status-badge--neutral' },
          el('span', { text: t('admin.card_available_unclaimed') })
        )
      );
    }
  }

  const priceBadge = buildPriceBadge(present.price_cents, currency);
  if (priceBadge) {
    statusItems.push(priceBadge);
  }

  if (statusItems.length > 0) {
    body.appendChild(el('div', { className: 'present-card__status-row' }, ...statusItems));
  }

  body.appendChild(
    el('h3', {
      className: 'present-card__title',
      title: present.name || t('present.untitled'),
      text: present.name || t('present.untitled'),
    })
  );

  if (present.description && present.description.trim()) {
    body.appendChild(el('p', { className: 'present-card__desc', text: present.description.trim() }));
  }

  const storeLink = buildStoreLink(safeStoreUrl);
  if (storeLink) {
    body.appendChild(storeLink);
  }
  card.appendChild(body);

  const footer = el('div', { className: 'present-card__footer' });
  const editBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn--secondary',
      dataset: { action: 'edit-present', presentId: present.id },
    },
    svgIcon('edit', 15),
    el('span', { text: t('present.edit') })
  );

  const deleteBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn--danger-outline',
      dataset: { action: 'delete-present', presentId: present.id },
    },
    svgIcon('trash', 15),
    el('span', { text: t('present.delete') })
  );

  footer.appendChild(editBtn);
  footer.appendChild(deleteBtn);
  card.appendChild(footer);

  return card;
}

export const buildMyPresentCard = buildMyWishlistCard;

/* ==========================================================================
   View 2: Group Wishlists (Coordination View)
   ========================================================================== */

/**
 * Build uncluttered filter pills for All, Families/Subgroups, Children/No-login, and Signed-in Members.
 * @param {{ subgroups: Array<object>, managedPersons: Array<object>, members: Array<object> }} data
 * @param {string} selectedFilter
 * @returns {DocumentFragment}
 */
export function buildMemberFilterPills({ subgroups = [], managedPersons = [], members = [] }, selectedFilter) {
  const frag = document.createDocumentFragment();

  const countIn = (list) =>
    list.reduce((sum, entry) => sum + (Array.isArray(entry.presents) ? entry.presents.length : 0), 0);

  const totalPresents = countIn(subgroups) + countIn(managedPersons) + countIn(members);

  frag.appendChild(
    el(
      'button',
      {
        type: 'button',
        className: 'filter-pill',
        'aria-pressed': selectedFilter === 'all' ? 'true' : 'false',
        dataset: { action: 'filter-member', memberId: 'all' },
      },
      el('span', { text: t('others.filter_all') }),
      el('span', { className: 'filter-pill__count', text: `(${totalPresents})` })
    )
  );

  for (const entry of subgroups) {
    const sg = entry.subgroup || entry;
    if (!sg?.id) continue;
    const key = `subgroup:${sg.id}`;
    const sgPresents = Array.isArray(entry.presents) ? entry.presents.length : 0;
    const memberCount = members
      .filter((m) => String(m.user?.subgroup_id ?? '') === String(sg.id))
      .reduce((sum, m) => sum + (Array.isArray(m.presents) ? m.presents.length : 0), 0);
    const personCount = managedPersons
      .filter((p) => String((p.person || p)?.subgroup_id ?? '') === String(sg.id))
      .reduce((sum, p) => sum + (Array.isArray(p.presents) ? p.presents.length : 0), 0);
    const totalSg = sgPresents + memberCount + personCount;

    frag.appendChild(
      el(
        'button',
        {
          type: 'button',
          className: 'filter-pill',
          'aria-pressed': selectedFilter === key ? 'true' : 'false',
          dataset: { action: 'filter-member', memberId: key },
        },
        svgIcon('home', 14),
        el('span', { text: sg.name || t('people.family_fallback') }),
        el('span', { className: 'filter-pill__count', text: `(${totalSg})` })
      )
    );
  }

  for (const entry of managedPersons) {
    const person = entry.person || entry;
    if (!person?.id) continue;
    const key = `person:${person.id}`;
    const count = Array.isArray(entry.presents) ? entry.presents.length : 0;
    frag.appendChild(
      el(
        'button',
        {
          type: 'button',
          className: 'filter-pill',
          'aria-pressed': selectedFilter === key ? 'true' : 'false',
          dataset: { action: 'filter-member', memberId: key },
        },
        el('span', { text: person.name || t('people.person_fallback') }),
        el('span', { className: 'filter-pill__count', text: `(${count})` })
      )
    );
  }

  for (const entry of members) {
    const uid = String(entry.user?.id ?? '');
    if (!uid) continue;
    const count = Array.isArray(entry.presents) ? entry.presents.length : 0;
    frag.appendChild(
      el(
        'button',
        {
          type: 'button',
          className: 'filter-pill',
          'aria-pressed': String(selectedFilter) === uid ? 'true' : 'false',
          dataset: { action: 'filter-member', memberId: uid },
        },
        el('span', { text: entry.user?.name || t('app.member_fallback') }),
        el('span', { className: 'filter-pill__count', text: `(${count})` })
      )
    );
  }

  return frag;
}

/**
 * Build a single present card in Group Wishlists view with strict status badges & optional price badge.
 * @param {object} present
 * @param {boolean} isBusy
 * @param {string} [currency]
 * @param {{ canManage?: boolean }} [opts]
 * @returns {HTMLElement}
 */
export function buildOtherPresentCard(
  present,
  isBusy = false,
  currency = 'EUR',
  { canManage = false } = {}
) {
  const safeStoreUrl = sanitizeHttpUrl(present.url);
  const claimedByMe = Boolean(present.claimed_by_me);
  const claimedByOther = !claimedByMe && Boolean(present.claimed_by_id || present.claimed_by_name);
  const purchased = Boolean(present.purchased);

  let cardModifier = '';
  if (claimedByMe) cardModifier = ' present-card--claimed-me';
  else if (claimedByOther) cardModifier = ' present-card--claimed-other';

  const card = el('article', {
    className: `present-card${cardModifier}`,
    dataset: { presentId: present.id },
  });

  card.appendChild(buildPresentMedia(present, safeStoreUrl));

  const body = el('div', { className: 'present-card__body' });

  // Accessible status badge (Color + Icon + Text) + Price badge
  const statusRow = el('div', { className: 'present-card__status-row' });
  if (claimedByMe) {
    if (purchased) {
      statusRow.appendChild(
        el(
          'span',
          { className: 'status-badge status-badge--purchased' },
          svgIcon('check-circle', 14),
          el('span', { text: t('present.status_purchased_by_you') })
        )
      );
    } else {
      statusRow.appendChild(
        el(
          'span',
          { className: 'status-badge status-badge--mine' },
          svgIcon('bag', 14),
          el('span', { text: t('present.status_buying') })
        )
      );
    }
  } else if (claimedByOther) {
    const buyerName = present.claimed_by_name || t('present.someone_in_circle');
    statusRow.appendChild(
      el(
        'span',
        { className: 'status-badge status-badge--other' },
        svgIcon('lock', 14),
        el('span', { text: t('present.status_claimed_by', { name: buyerName }) })
      )
    );
  } else {
    statusRow.appendChild(
      el(
        'span',
        { className: 'status-badge status-badge--available' },
        svgIcon('check-circle', 14),
        el('span', { text: t('present.status_available') })
      )
    );
  }

  const priceBadge = buildPriceBadge(present.price_cents, currency);
  if (priceBadge) {
    statusRow.appendChild(priceBadge);
  }

  body.appendChild(statusRow);
  body.appendChild(
    el('h3', {
      className: 'present-card__title',
      title: present.name || t('present.untitled'),
      text: present.name || t('present.untitled'),
    })
  );

  if (present.description && present.description.trim()) {
    body.appendChild(el('p', { className: 'present-card__desc', text: present.description.trim() }));
  }

  const storeLink = buildStoreLink(safeStoreUrl);
  if (storeLink) {
    body.appendChild(storeLink);
  }

  card.appendChild(body);

  // Action footer
  const footer = el('div', { className: 'present-card__footer present-card__footer--stack' });

  if (claimedByMe) {
    footer.appendChild(
      el(
        'button',
        {
          type: 'button',
          className: 'btn btn--secondary btn--full',
          disabled: isBusy,
          dataset: { action: 'unclaim', presentId: present.id },
        },
        el('span', { text: isBusy ? t('present.updating') : t('present.release') })
      )
    );
    footer.appendChild(
      el('span', {
        className: 'present-card__claim-note present-card__claim-note--mine',
        text: t('present.saved_in_shopping'),
      })
    );
  } else if (claimedByOther) {
    footer.appendChild(
      el(
        'button',
        {
          type: 'button',
          className: 'btn btn--claimed-disabled btn--full',
          disabled: true,
          'aria-disabled': 'true',
        },
        svgIcon('lock', 15),
        el('span', { text: t('present.already_claimed') })
      )
    );
    const buyerName = present.claimed_by_name || t('present.another_member');
    footer.appendChild(
      el('span', {
        className: 'present-card__claim-note',
        text: t('present.covered_note', { name: buyerName }),
      })
    );
  } else {
    footer.appendChild(
      el(
        'button',
        {
          type: 'button',
          className: 'btn btn--primary btn--full',
          disabled: isBusy,
          dataset: { action: 'claim', presentId: present.id },
        },
        svgIcon('gift', 15),
        el('span', { text: isBusy ? t('present.claiming') : t('present.claim_cta') })
      )
    );
  }

  if (canManage) {
    footer.appendChild(
      el(
        'div',
        { className: 'present-card__admin-actions' },
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn--ghost',
            disabled: isBusy,
            dataset: { action: 'edit-present', presentId: present.id },
          },
          svgIcon('edit', 15),
          el('span', { text: t('present.edit') })
        ),
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn--danger-outline',
            disabled: isBusy,
            dataset: { action: 'delete-present', presentId: present.id },
          },
          svgIcon('trash', 15),
          el('span', { text: t('admin.remove_btn') })
        )
      )
    );
  }

  card.appendChild(footer);
  return card;
}

export const buildGroupPresentCard = buildOtherPresentCard;

/**
 * Build a Shared Family / Subgroup wishlist section.
 * @param {object} entry
 * @param {Set<string>} busyIds
 * @param {string} currency
 * @returns {HTMLElement}
 */
export function buildSubgroupWishlistSection(entry, busyIds, currency = 'EUR') {
  const sg = entry.subgroup || entry;
  const presents = Array.isArray(entry.presents) ? entry.presents : [];
  const availableCount = presents.filter((p) => !p.claimed_by_id && !p.claimed_by_me).length;

  const section = el('section', {
    className: 'recipient-section',
    'aria-label': t('others.shared_aria', { name: sg.name }),
  });

  const badges = el('div', { className: 'recipient-header__badges' });
  badges.appendChild(
    el(
      'span',
      { className: 'recipient-badge recipient-badge--family' },
      svgIcon('home', 12),
      el('span', { text: t('others.shared_badge') })
    )
  );

  const mainInfo = el(
    'div',
    { className: 'recipient-header__main' },
    el('h3', { className: 'recipient-header__name', text: t('others.shared_title', { name: sg.name }) }),
    sg.description ? el('p', { className: 'recipient-header__note', text: sg.description }) : null,
    badges
  );

  const actions = el(
    'div',
    { className: 'recipient-header__actions' },
    el('span', {
      className: 'recipient-header__meta',
      text:
        presents.length === 0
          ? t('others.no_shared_wishes')
          : t('others.available_of', { available: availableCount, total: presents.length }),
    }),
    el(
      'button',
      {
        type: 'button',
        className: 'btn btn--secondary',
        dataset: {
          action: 'add-for-target',
          targetKind: 'subgroup',
          targetId: sg.id,
          targetName: sg.name,
        },
      },
      svgIcon('plus', 15),
      el('span', { text: t('others.add_for_family') })
    )
  );

  const header = el(
    'div',
    { className: 'recipient-header' },
    el('div', { className: 'recipient-header__identity' }, buildFamilyAvatar('md'), mainInfo),
    actions
  );

  section.appendChild(header);

  if (presents.length === 0) {
    section.appendChild(
      el(
        'div',
        { className: 'empty-state' },
        el('p', {
          className: 'empty-state__text',
          text: t('others.shared_empty', { name: sg.name }),
        })
      )
    );
  } else {
    const grid = el('div', { className: 'presents-grid' });
    for (const present of presents) {
      grid.appendChild(buildOtherPresentCard(present, busyIds.has(String(present.id)), currency));
    }
    section.appendChild(grid);
  }

  return section;
}

/**
 * Build a Non-Login Person (e.g., Child or Relative) wishlist section.
 * Displays calm COPPA / GDPR Art. 8 Minor Privacy Protected badge when person.is_minor is true.
 * @param {object} entry
 * @param {Set<string>} busyIds
 * @param {string} currency
 * @returns {HTMLElement}
 */
export function buildManagedPersonWishlistSection(entry, busyIds, currency = 'EUR') {
  const person = entry.person || entry;
  const presents = Array.isArray(entry.presents) ? entry.presents : [];
  const availableCount = presents.filter((p) => !p.claimed_by_id && !p.claimed_by_me).length;

  const section = el('section', {
    className: 'recipient-section',
    'aria-label': t('others.person_wishlist_aria', { name: person.name }),
  });

  const badges = el('div', { className: 'recipient-header__badges' });
  if (person.is_minor) {
    badges.appendChild(
      el(
        'span',
        { className: 'recipient-badge recipient-badge--minor' },
        svgIcon('shield', 12),
        el('span', { text: t('people.minor_privacy_protected') })
      )
    );
  } else {
    badges.appendChild(
      el(
        'span',
        { className: 'recipient-badge recipient-badge--nologin' },
        svgIcon('user', 12),
        el('span', { text: t('others.managed_badge') })
      )
    );
  }
  if (person.subgroup_name) {
    badges.appendChild(
      el(
        'span',
        { className: 'recipient-badge recipient-badge--family' },
        svgIcon('home', 12),
        el('span', { text: person.subgroup_name })
      )
    );
  }
  if (person.email && !person.is_minor) {
    badges.appendChild(
      el(
        'span',
        { className: 'recipient-badge recipient-badge--email' },
        svgIcon('mail', 12),
        el('span', { text: person.email })
      )
    );
  }

  const mainInfo = el(
    'div',
    { className: 'recipient-header__main' },
    el('h3', {
      className: 'recipient-header__name',
      text: t('others.person_wishlist_title', { name: person.name }),
    }),
    person.notes ? el('p', { className: 'recipient-header__note', text: person.notes }) : null,
    badges,
    el('p', {
      className: 'recipient-header__helper',
      text: t('others.managed_helper'),
    })
  );

  const actions = el(
    'div',
    { className: 'recipient-header__actions' },
    el('span', {
      className: 'recipient-header__meta',
      text:
        presents.length === 0
          ? t('others.no_wishes_yet')
          : t('others.available_of', { available: availableCount, total: presents.length }),
    }),
    el(
      'button',
      {
        type: 'button',
        className: 'btn btn--secondary',
        dataset: {
          action: 'add-for-target',
          targetKind: 'managed_person',
          targetId: person.id,
          targetName: person.name,
        },
      },
      svgIcon('plus', 15),
      el('span', { text: t('others.add_for_person', { name: person.name }) })
    )
  );

  const header = el(
    'div',
    { className: 'recipient-header' },
    el('div', { className: 'recipient-header__identity' }, buildAvatar(person, 'md', 'nologin'), mainInfo),
    actions
  );

  section.appendChild(header);

  if (presents.length === 0) {
    section.appendChild(
      el(
        'div',
        { className: 'empty-state' },
        el('p', {
          className: 'empty-state__text',
          text: t('others.managed_empty', { name: person.name }),
        })
      )
    );
  } else {
    const grid = el('div', { className: 'presents-grid' });
    for (const present of presents) {
      grid.appendChild(buildOtherPresentCard(present, busyIds.has(String(present.id)), currency));
    }
    section.appendChild(grid);
  }

  return section;
}

/**
 * Build a recipient section grouping all wishes for one signed-in group member.
 * @param {{ user: object, presents: Array<object> }} entry
 * @param {Set<string>} busyIds
 * @param {string} [currency]
 * @param {string | null} [subgroupNameFallback]
 * @param {{ isAdmin?: boolean }} [opts]
 * @returns {HTMLElement}
 */
export function buildRecipientSection(
  entry,
  busyIds,
  currency = 'EUR',
  subgroupNameFallback = null,
  { isAdmin = false } = {}
) {
  const user = entry.user || { id: '', name: t('app.member_fallback') };
  const presents = Array.isArray(entry.presents) ? entry.presents : [];
  const availableCount = presents.filter((p) => !p.claimed_by_id && !p.claimed_by_me).length;

  const section = el('section', {
    className: 'recipient-section',
    'aria-label': t('others.person_wishlist_aria', { name: user.name }),
  });

  const badges = el('div', { className: 'recipient-header__badges' });
  const subgroupName = user.subgroup_name || subgroupNameFallback;
  if (subgroupName) {
    badges.appendChild(
      el(
        'span',
        { className: 'recipient-badge recipient-badge--family' },
        svgIcon('home', 12),
        el('span', { text: subgroupName })
      )
    );
  }

  const mainInfo = el(
    'div',
    { className: 'recipient-header__main' },
    el('h3', {
      className: 'recipient-header__name',
      text: t('others.person_wishlist_title', { name: user.name }),
    }),
    badges.childNodes.length > 0 ? badges : null
  );

  const actions = el(
    'div',
    { className: 'recipient-header__actions' },
    el('span', {
      className: 'recipient-header__meta',
      text:
        presents.length === 0
          ? t('others.no_wishes_yet')
          : t('others.available_of', { available: availableCount, total: presents.length }),
    }),
    isAdmin
      ? el(
          'button',
          {
            type: 'button',
            className: 'btn btn--secondary',
            dataset: {
              action: 'add-member-wish',
              userId: user.id,
              userName: user.name || t('app.member_fallback'),
            },
          },
          svgIcon('plus', 15),
          el('span', { text: t('admin.add_wish_btn') })
        )
      : null
  );

  const header = el(
    'div',
    { className: 'recipient-header' },
    el('div', { className: 'recipient-header__identity' }, buildAvatar(user, 'md'), mainInfo),
    actions
  );

  section.appendChild(header);

  if (presents.length === 0) {
    section.appendChild(
      el(
        'div',
        { className: 'empty-state' },
        el('p', {
          className: 'empty-state__text',
          text: isAdmin
            ? t('admin.others_member_empty_admin', { name: user.name })
            : t('others.member_empty', { name: user.name }),
        })
      )
    );
  } else {
    const grid = el('div', { className: 'presents-grid' });
    for (const present of presents) {
      grid.appendChild(
        buildOtherPresentCard(present, busyIds.has(String(present.id)), currency, {
          canManage: isAdmin,
        })
      );
    }
    section.appendChild(grid);
  }

  return section;
}

/* ==========================================================================
   View 3: Shopping & Budgets (Private Budget Overview + Shopping Checklist)
   ========================================================================== */

/**
 * Build the Total Budget Summary block inside #budget-total-summary.
 * @param {object | null} budget
 * @param {string} currency
 * @returns {DocumentFragment}
 */
export function buildBudgetTotalSummary(budget, currency = 'EUR') {
  const frag = document.createDocumentFragment();
  const subgroupEntries = Array.isArray(budget?.subgroups) ? budget.subgroups : [];
  const hasTotalCap =
    typeof budget?.total_budget_cents === 'number' && Number.isFinite(budget.total_budget_cents);
  const hasAnySubgroupCap = subgroupEntries.some(
    (s) => typeof s.budget_cents === 'number' && Number.isFinite(s.budget_cents)
  );

  const committedCents = typeof budget?.total_committed_cents === 'number' ? budget.total_committed_cents : 0;
  const purchasedCents = typeof budget?.total_purchased_cents === 'number' ? budget.total_purchased_cents : 0;
  const unpricedCount = budget?.unpriced_item_count ?? budget?.unpriced_claimed_count ?? 0;

  if (!hasTotalCap && !hasAnySubgroupCap) {
    const copy = el(
      'div',
      { className: 'budget-empty__copy' },
      el('p', { className: 'budget-empty__title', text: t('budget.empty_title') }),
      el('p', {
        className: 'budget-empty__text',
        text:
          committedCents > 0
            ? t('budget.empty_with_spend', {
                committed: formatCents(committedCents, currency),
                purchased: formatCents(purchasedCents, currency),
              })
            : t('budget.empty_no_spend'),
      })
    );

    const cta = el(
      'button',
      {
        type: 'button',
        className: 'btn btn--primary',
        dataset: { action: 'open-edit-budgets' },
      },
      svgIcon('wallet', 15),
      el('span', { text: t('budget.set_my_btn') })
    );

    frag.appendChild(el('div', { className: 'budget-empty' }, copy, cta));
    if (unpricedCount > 0) {
      frag.appendChild(
        el('p', {
          className: 'budget-unpriced-note',
          text: t(
            unpricedCount === 1 ? 'budget.unpriced_note_one' : 'budget.unpriced_note_other',
            { count: unpricedCount }
          ),
        })
      );
    }
    return frag;
  }

  const numbers = el(
    'div',
    { className: 'budget-metrics__numbers' },
    el(
      'div',
      { className: 'budget-metric' },
      el('span', { className: 'budget-metric__label', text: t('budget.metric_committed') }),
      el('span', { className: 'budget-metric__value', text: formatCents(committedCents, currency) })
    ),
    el(
      'div',
      { className: 'budget-metric' },
      el('span', { className: 'budget-metric__label', text: t('budget.metric_purchased') }),
      el('span', { className: 'budget-metric__value', text: formatCents(purchasedCents, currency) })
    ),
    el(
      'div',
      { className: 'budget-metric' },
      el('span', { className: 'budget-metric__label', text: t('budget.metric_total') }),
      el('span', {
        className: 'budget-metric__value',
        text: hasTotalCap ? formatCents(budget.total_budget_cents, currency) : t('budget.no_total_cap'),
      })
    )
  );

  const metricsRow = el('div', { className: 'budget-metrics' }, numbers);

  if (hasTotalCap) {
    const budgetCents = budget.total_budget_cents;
    const remainingCents =
      typeof budget.total_remaining_cents === 'number'
        ? budget.total_remaining_cents
        : budgetCents - committedCents;
    const status = normalizeBudgetStatus(budget.total_status, budgetCents, committedCents);

    let statusLabel;
    if (status === 'over_budget' || remainingCents < 0) {
      statusLabel = t('budget.label_over', {
        amount: formatCents(Math.abs(remainingCents), currency),
      });
    } else if (status === 'near_limit') {
      statusLabel = t('budget.label_near', { amount: formatCents(remainingCents, currency) });
    } else {
      statusLabel = t('budget.label_on_track', { amount: formatCents(remainingCents, currency) });
    }

    metricsRow.appendChild(buildBudgetStatusBadge(status, statusLabel));
    frag.appendChild(metricsRow);
    frag.appendChild(
      buildProgressBar({
        committedCents,
        purchasedCents,
        budgetCents,
        status,
        currency,
        ariaLabel: t('budget.total_progress_aria'),
        showLegend: true,
      })
    );
  } else {
    frag.appendChild(metricsRow);
  }

  if (unpricedCount > 0) {
    frag.appendChild(
      el('p', {
        className: 'budget-unpriced-note',
        text: t(
          unpricedCount === 1
            ? 'budget.includes_unpriced_one'
            : 'budget.includes_unpriced_other',
          { count: unpricedCount }
        ),
      })
    );
  }

  return frag;
}

/**
 * Build per-family / subgroup budget cards inside #budget-subgroups-grid.
 * @param {object | null} budget
 * @param {Array<object>} groupSubgroups
 * @param {string} currency
 * @returns {DocumentFragment}
 */
export function buildBudgetSubgroupsGrid(budget, groupSubgroups = [], currency = 'EUR') {
  const frag = document.createDocumentFragment();
  const entries = Array.isArray(budget?.subgroups) ? budget.subgroups : [];

  const list =
    entries.length > 0
      ? entries
      : groupSubgroups.map((sg) => ({
          subgroup_id: sg.id,
          subgroup_name: sg.name,
          budget_cents: null,
          committed_cents: 0,
          purchased_cents: 0,
          remaining_cents: null,
          status: 'unset',
          unpriced_claimed_count: 0,
        }));

  for (const sg of list) {
    const name = sg.subgroup_name || sg.name || t('people.family_fallback');
    const budgetCents =
      typeof sg.budget_cents === 'number' && Number.isFinite(sg.budget_cents) ? sg.budget_cents : null;
    const committedCents = typeof sg.committed_cents === 'number' ? sg.committed_cents : 0;
    const purchasedCents = typeof sg.purchased_cents === 'number' ? sg.purchased_cents : 0;
    const remainingCents =
      budgetCents !== null
        ? typeof sg.remaining_cents === 'number'
          ? sg.remaining_cents
          : budgetCents - committedCents
        : null;
    const unpriced = sg.unpriced_item_count ?? sg.unpriced_claimed_count ?? sg.unpriced_count ?? 0;
    const status = normalizeBudgetStatus(sg.status, budgetCents, committedCents);

    const card = el('article', {
      className: `budget-subgroup-card${status === 'over_budget' ? ' budget-subgroup-card--over-budget' : ''}`,
    });

    card.appendChild(
      el(
        'div',
        { className: 'budget-subgroup-card__head' },
        el('h3', { className: 'budget-subgroup-card__title', text: name }),
        buildBudgetStatusBadge(status)
      )
    );

    const figureText =
      budgetCents !== null
        ? `${formatCents(committedCents, currency)} / ${formatCents(budgetCents, currency)}`
        : t('budget.committed_no_cap', { amount: formatCents(committedCents, currency) });
    card.appendChild(el('p', { className: 'budget-subgroup-card__figures', text: figureText }));

    if (budgetCents !== null) {
      card.appendChild(
        buildProgressBar({
          committedCents,
          purchasedCents,
          budgetCents,
          status,
          currency,
          ariaLabel: t('budget.family_progress_aria', { name }),
          showLegend: false,
        })
      );
    }

    const footParts = [];
    if (remainingCents !== null) {
      footParts.push(
        remainingCents < 0
          ? t('budget.over_amount', { amount: formatCents(Math.abs(remainingCents), currency) })
          : t('budget.remaining', { amount: formatCents(remainingCents, currency) })
      );
    }
    footParts.push(t('budget.purchased_inline', { amount: formatCents(purchasedCents, currency) }));

    const foot = el(
      'div',
      { className: 'budget-subgroup-card__foot' },
      el('span', { text: footParts.join(' · ') }),
      unpriced > 0 ? el('span', { text: t('budget.unpriced_plus', { count: unpriced }) }) : null
    );
    card.appendChild(foot);
    frag.appendChild(card);
  }

  const unassigned = budget?.unassigned;
  if (unassigned) {
    const uCommitted = typeof unassigned.committed_cents === 'number' ? unassigned.committed_cents : 0;
    const uPurchased = typeof unassigned.purchased_cents === 'number' ? unassigned.purchased_cents : 0;
    const uUnpriced =
      unassigned.unpriced_item_count ?? unassigned.unpriced_claimed_count ?? unassigned.unpriced_count ?? 0;

    if (uCommitted > 0 || uPurchased > 0 || uUnpriced > 0) {
      const card = el('article', { className: 'budget-subgroup-card' });
      card.appendChild(
        el(
          'div',
          { className: 'budget-subgroup-card__head' },
          el('h3', { className: 'budget-subgroup-card__title', text: t('budget.individual_title') }),
          el(
            'span',
            { className: 'status-badge status-badge--neutral' },
            svgIcon('user', 14),
            el('span', { text: t('budget.individual_badge') })
          )
        )
      );
      card.appendChild(
        el('p', {
          className: 'budget-subgroup-card__figures',
          text: t('budget.committed_only', { amount: formatCents(uCommitted, currency) }),
        })
      );
      card.appendChild(
        el(
          'div',
          { className: 'budget-subgroup-card__foot' },
          el('span', {
            text: t('budget.purchased_inline', { amount: formatCents(uPurchased, currency) }),
          }),
          uUnpriced > 0 ? el('span', { text: t('budget.unpriced_plus', { count: uUnpriced }) }) : null
        )
      );
      frag.appendChild(card);
    }
  }

  return frag;
}

/**
 * @param {object} item
 * @param {boolean} isBusy
 * @param {string} [currency]
 * @returns {HTMLElement}
 */
export function buildBuyingItemRow(item, isBusy = false, currency = 'EUR') {
  const safeStoreUrl = sanitizeHttpUrl(item.url);
  const safeImg = sanitizeHttpUrl(item.image_url);
  const purchased = Boolean(item.purchased);

  const row = el('article', {
    className: `buying-item${purchased ? ' buying-item--purchased' : ''}`,
    dataset: { presentId: item.id },
  });

  // Thumbnail or consent-gated placeholder or monogram
  const thumb = el('div', { className: 'buying-item__thumb' });
  if (safeImg) {
    if (!canLoadImageUrl(safeImg)) {
      thumb.appendChild(buildExternalMediaPlaceholder(safeImg, { compact: true }));
    } else {
      thumb.classList.add('buying-item__thumb--filled');
      const img = el('img', {
        className: 'buying-item__img',
        src: safeImg,
        alt: item.name || t('present.gift_photo_alt'),
        loading: 'lazy',
        referrerpolicy: 'no-referrer',
      });
      const fallbackToMonogram = () => {
        if (!img.isConnected) return;
        thumb.classList.remove('buying-item__thumb--filled');
        thumb.replaceChildren(
          el('span', {
            className: 'present-card__monogram-letter',
            'aria-hidden': 'true',
            text: getMonogramChar(item.name),
          })
        );
      };
      img.addEventListener('error', fallbackToMonogram);
      img.addEventListener('load', () => {
        if (img.naturalWidth <= 2 || img.naturalHeight <= 2) {
          fallbackToMonogram();
        }
      });
      thumb.appendChild(img);
    }
  } else {
    thumb.appendChild(
      el('span', {
        className: 'present-card__monogram-letter',
        'aria-hidden': 'true',
        text: getMonogramChar(item.name),
      })
    );
  }
  row.appendChild(thumb);

  // Content
  const content = el('div', { className: 'buying-item__content' });

  const metaRow = el('div', { className: 'buying-item__meta-row' });
  const targetKind = item.target_kind || 'user';
  const recipientName = item.target_name || item.recipient_name || t('app.member_fallback');

  let recipientAvatar;
  let recipientLabel;
  if (targetKind === 'subgroup') {
    recipientAvatar = buildFamilyAvatar('sm');
    recipientLabel = t('buying.for_shared', { name: recipientName });
  } else if (targetKind === 'managed_person') {
    recipientAvatar = buildAvatar({ name: recipientName }, 'sm', 'nologin');
    recipientLabel = t('buying.for_nologin', { name: recipientName });
  } else {
    recipientAvatar = buildAvatar(
      { name: recipientName, avatar_url: item.recipient_avatar_url },
      'sm'
    );
    recipientLabel = t('buying.for_member', { name: recipientName });
  }

  metaRow.appendChild(
    el('span', { className: 'buying-item__recipient' }, recipientAvatar, el('span', { text: recipientLabel }))
  );

  if (item.subgroup_name && targetKind !== 'subgroup') {
    metaRow.appendChild(
      el(
        'span',
        { className: 'recipient-badge recipient-badge--family' },
        svgIcon('home', 12),
        el('span', { text: item.subgroup_name })
      )
    );
  }

  metaRow.appendChild(buildPriceBadge(item.price_cents, currency, { showMutedUnset: true }));
  content.appendChild(metaRow);

  content.appendChild(
    el('h3', { className: 'buying-item__title', text: item.name || t('present.untitled') })
  );

  if (item.description && item.description.trim()) {
    content.appendChild(el('p', { className: 'buying-item__desc', text: item.description.trim() }));
  }

  const storeLink = buildStoreLink(safeStoreUrl);
  if (storeLink) {
    content.appendChild(storeLink);
  }

  row.appendChild(content);

  // Actions
  const actions = el('div', { className: 'buying-item__actions' });

  const purchaseBtn = el(
    'button',
    {
      type: 'button',
      className: purchased ? 'btn btn--sage' : 'btn btn--primary',
      'aria-pressed': purchased ? 'true' : 'false',
      disabled: isBusy,
      dataset: {
        action: 'toggle-purchase',
        presentId: item.id,
        purchased: purchased ? 'true' : 'false',
      },
    },
    svgIcon(purchased ? 'check' : 'bag', 16),
    el('span', { text: purchased ? t('buying.purchased') : t('buying.mark_purchased') })
  );

  const releaseBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn--secondary',
      disabled: isBusy,
      dataset: { action: 'unclaim', presentId: item.id },
    },
    el('span', { text: t('buying.release_claim') })
  );

  actions.appendChild(purchaseBtn);
  actions.appendChild(releaseBtn);
  row.appendChild(actions);

  return row;
}

/* ==========================================================================
   View 4: People & Families Management Builders
   ========================================================================== */

/**
 * Build a Family / Subgroup management card.
 * @param {object} subgroup
 * @param {Array<object>} assignedMembers
 * @param {Array<object>} assignedPersons
 * @returns {HTMLElement}
 */
export function buildSubgroupCard(subgroup, assignedMembers = [], assignedPersons = []) {
  const card = el('article', {
    className: 'subgroup-card',
    dataset: { subgroupId: subgroup.id },
  });

  const head = el(
    'div',
    { className: 'subgroup-card__head' },
    el(
      'div',
      {},
      el('h3', { className: 'subgroup-card__title', text: subgroup.name }),
      subgroup.description ? el('p', { className: 'subgroup-card__desc', text: subgroup.description }) : null
    ),
    buildFamilyAvatar('md')
  );
  card.appendChild(head);

  const membersBox = el('div', { className: 'subgroup-card__members' });
  if (assignedMembers.length === 0 && assignedPersons.length === 0) {
    membersBox.appendChild(
      el('span', {
        className: 'subgroup-card__empty-hint',
        text: t('people.family_empty_members'),
      })
    );
  } else {
    for (const m of assignedMembers) {
      membersBox.appendChild(
        el(
          'span',
          { className: 'member-chip' },
          buildAvatar(m, 'sm'),
          el('span', { text: m.name || t('app.member_fallback') })
        )
      );
    }
    for (const p of assignedPersons) {
      membersBox.appendChild(
        el(
          'span',
          { className: 'member-chip' },
          buildAvatar(p, 'sm', 'nologin'),
          el('span', {
            text: t('people.nologin_chip', { name: p.name || t('people.person_fallback') }),
          })
        )
      );
    }
  }
  card.appendChild(membersBox);

  const actions = el(
    'div',
    { className: 'subgroup-card__actions' },
    el(
      'button',
      {
        type: 'button',
        className: 'btn btn--secondary',
        dataset: {
          action: 'add-for-target',
          targetKind: 'subgroup',
          targetId: subgroup.id,
          targetName: subgroup.name,
        },
      },
      svgIcon('plus', 15),
      el('span', { text: t('people.add_shared_gift') })
    ),
    el(
      'button',
      {
        type: 'button',
        className: 'btn btn--ghost',
        dataset: { action: 'edit-subgroup', subgroupId: subgroup.id },
      },
      svgIcon('edit', 15),
      el('span', { text: t('present.edit') })
    ),
    el(
      'button',
      {
        type: 'button',
        className: 'btn btn--danger-outline',
        dataset: { action: 'delete-subgroup', subgroupId: subgroup.id },
      },
      svgIcon('trash', 15),
      el('span', { text: t('present.delete') })
    )
  );
  card.appendChild(actions);

  return card;
}

/**
 * Helper to create a 1-click Family / Subgroup assignment <select>.
 */
function buildSubgroupSelect({
  targetKind,
  targetId,
  currentSubgroupId,
  subgroups,
  personName,
  disabledSubgroupId = null,
}) {
  const select = el('select', {
    className: 'select select--compact',
    'aria-label': t('people.family_select_aria', { name: personName }),
    dataset: {
      action: 'assign-subgroup',
      targetKind,
      targetId,
    },
  });

  select.appendChild(
    el('option', {
      value: '',
      text: t('people.no_family_option'),
      selected: !currentSubgroupId,
    })
  );

  for (const sg of subgroups) {
    const isSelected = Boolean(currentSubgroupId && String(currentSubgroupId) === String(sg.id));
    const isBlockedOwnSubgroup =
      Boolean(disabledSubgroupId) &&
      String(sg.id) === String(disabledSubgroupId) &&
      !isSelected;

    select.appendChild(
      el('option', {
        value: String(sg.id),
        text: isBlockedOwnSubgroup ? t('people.must_join_themselves', { name: sg.name }) : sg.name,
        selected: isSelected,
        disabled: isBlockedOwnSubgroup,
      })
    );
  }

  return select;
}

/**
 * Build the unified People in This Circle list (Signed-In Members + People Without Login).
 * @param {Array<object>} members
 * @param {Array<object>} managedPersons
 * @param {Array<object>} subgroups
 * @param {string | null} currentUserId
 * @param {{ mySubgroupId?: string | null, createdByUserId?: string | null, isAdmin?: boolean }} [opts]
 * @returns {DocumentFragment}
 */
export function buildPeopleList(
  members = [],
  managedPersons = [],
  subgroups = [],
  currentUserId = null,
  { mySubgroupId = null, createdByUserId = null, isAdmin = false } = {}
) {
  const frag = document.createDocumentFragment();
  const isCreatorFallback =
    Boolean(createdByUserId && currentUserId && String(createdByUserId) === String(currentUserId));
  const actorIsAdmin = Boolean(isAdmin || isCreatorFallback);

  // 1. Signed-In Members Group
  const membersList = el('div', { className: 'people-group__list' });
  for (const member of members) {
    const isMe = Boolean(currentUserId && String(member.id) === String(currentUserId));
    const memberIsCreator =
      typeof member.is_creator === 'boolean'
        ? member.is_creator
        : Boolean(createdByUserId && String(member.id) === String(createdByUserId));
    const memberIsAdmin = Boolean(member.is_admin || memberIsCreator);
    const canEditEmail = isMe || actorIsAdmin;
    const canToggleAdmin = actorIsAdmin && !memberIsCreator && !isMe;

    const nameLabel = isMe
      ? t('app.you_suffix', { name: member.name || t('app.member_fallback') })
      : member.name || t('app.member_fallback');

    const nameRow = el(
      'div',
      { className: 'person-row__name-row' },
      el('span', { className: 'person-row__name', text: nameLabel })
    );

    if (memberIsCreator) {
      nameRow.appendChild(
        el('span', { className: 'role-badge role-badge--creator', text: t('role.creator') })
      );
    } else if (memberIsAdmin) {
      nameRow.appendChild(
        el('span', { className: 'role-badge role-badge--admin', text: t('role.admin') })
      );
    }

    if (member.contact_email) {
      nameRow.appendChild(
        el(
          'span',
          { className: 'recipient-badge recipient-badge--email' },
          svgIcon('mail', 12),
          el('span', { text: t('people.contact_label', { email: member.contact_email }) })
        )
      );
    }

    const subText = member.email
      ? t('people.google_account', { email: member.email })
      : t('people.signed_in_member');

    const identity = el(
      'div',
      { className: 'person-row__identity' },
      buildAvatar(member, 'md'),
      el('div', { className: 'person-row__info' }, nameRow, el('p', { className: 'person-row__sub', text: subText }))
    );

    const controls = el(
      'div',
      { className: 'person-row__controls' },
      buildSubgroupSelect({
        targetKind: 'account_user',
        targetId: member.id,
        currentSubgroupId: member.subgroup_id,
        subgroups,
        personName: member.name || t('app.member_fallback'),
        disabledSubgroupId: isMe ? null : mySubgroupId,
      }),
      canEditEmail
        ? el(
            'button',
            {
              type: 'button',
              className: 'btn btn--secondary',
              dataset: { action: 'edit-member-email', userId: member.id },
            },
            svgIcon('mail', 15),
            el('span', { text: member.contact_email ? t('people.edit_email') : t('people.add_email') })
          )
        : null,
      canToggleAdmin
        ? el(
            'button',
            {
              type: 'button',
              className: memberIsAdmin ? 'btn btn--ghost' : 'btn btn--secondary',
              dataset: {
                action: 'toggle-member-admin',
                userId: member.id,
                nextAdmin: memberIsAdmin ? 'false' : 'true',
              },
            },
            svgIcon('shield', 15),
            el('span', { text: memberIsAdmin ? t('admin.remove_admin_btn') : t('admin.make_admin_btn') })
          )
        : null
    );

    membersList.appendChild(el('div', { className: 'person-row' }, identity, controls));
  }

  frag.appendChild(
    el(
      'div',
      { className: 'people-group' },
      el(
        'div',
        { className: 'people-group__header' },
        el('h3', { className: 'people-group__title', text: t('people.signed_in_heading') }),
        el('span', {
          className: 'section-head__count',
          text: t(members.length === 1 ? 'group_bar.member_one' : 'group_bar.member_other', {
            count: members.length,
          }),
        })
      ),
      membersList
    )
  );

  // 2. People Without Login (Children & Relatives)
  const managedList = el('div', { className: 'people-group__list' });
  if (managedPersons.length === 0) {
    managedList.appendChild(
      el(
        'div',
        { className: 'person-row' },
        el('p', {
          className: 'person-row__sub',
          text: t('people.nologin_empty'),
        })
      )
    );
  } else {
    for (const person of managedPersons) {
      const isMinor = Boolean(person.is_minor);
      const nameRow = el(
        'div',
        { className: 'person-row__name-row' },
        el('span', { className: 'person-row__name', text: person.name || t('people.person_fallback') }),
        el('span', { className: 'recipient-badge recipient-badge--nologin', text: t('people.badge_nologin') })
      );

      if (isMinor) {
        nameRow.appendChild(
          el(
            'span',
            { className: 'recipient-badge recipient-badge--minor' },
            svgIcon('shield', 12),
            el('span', { text: t('people.minor_privacy_protected') })
          )
        );
      } else if (person.email) {
        nameRow.appendChild(
          el(
            'span',
            { className: 'recipient-badge recipient-badge--email' },
            svgIcon('mail', 12),
            el('span', { text: person.email })
          )
        );
      } else {
        nameRow.appendChild(
          el('span', { className: 'recipient-badge', text: t('people.badge_noemail') })
        );
      }

      const info = el('div', { className: 'person-row__info' }, nameRow);
      if (person.notes && person.notes.trim()) {
        info.appendChild(el('p', { className: 'person-row__sub', text: person.notes.trim() }));
      }

      const identity = el(
        'div',
        { className: 'person-row__identity' },
        buildAvatar(person, 'md', 'nologin'),
        info
      );

      const actions = el(
        'div',
        { className: 'person-row__actions' },
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn--secondary',
            dataset: {
              action: 'add-for-target',
              targetKind: 'managed_person',
              targetId: person.id,
              targetName: person.name,
            },
          },
          svgIcon('plus', 15),
          el('span', { text: t('people.add_gift') })
        ),
        person.email && !isMinor
          ? el(
              'button',
              {
                type: 'button',
                className: 'btn btn--secondary',
                dataset: {
                  action: 'email-invite-person',
                  personId: person.id,
                  personEmail: person.email,
                  personName: person.name || '',
                },
              },
              svgIcon('mail', 15),
              el('span', { text: t('mail.invite_btn') })
            )
          : null,
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn--ghost',
            dataset: { action: 'edit-managed-person', personId: person.id },
          },
          svgIcon('edit', 15),
          el('span', { text: t('present.edit') })
        ),
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn--danger-outline',
            dataset: { action: 'delete-managed-person', personId: person.id },
          },
          svgIcon('trash', 15),
          el('span', { text: t('present.delete') })
        )
      );

      const controls = el(
        'div',
        { className: 'person-row__controls' },
        buildSubgroupSelect({
          targetKind: 'managed_person',
          targetId: person.id,
          currentSubgroupId: person.subgroup_id,
          subgroups,
          personName: person.name || t('people.person_fallback'),
        }),
        actions
      );

      managedList.appendChild(el('div', { className: 'person-row' }, identity, controls));
    }
  }

  frag.appendChild(
    el(
      'div',
      { className: 'people-group' },
      el(
        'div',
        { className: 'people-group__header' },
        el('h3', { className: 'people-group__title', text: t('people.nologin_heading') }),
        el('span', {
          className: 'section-head__count',
          text: t(
            managedPersons.length === 1 ? 'people.people_count_one' : 'people.people_count_other',
            { count: managedPersons.length }
          ),
        })
      ),
      managedList
    )
  );

  return frag;
}

/**
 * Build the Pending Members rows for #pending-members-list.
 * @param {Array<object>} pendingMembers
 * @param {{ isAdmin?: boolean }} [opts]
 * @returns {DocumentFragment}
 */
export function buildPendingMembersList(pendingMembers = [], { isAdmin = false } = {}) {
  const frag = document.createDocumentFragment();
  for (const pm of pendingMembers) {
    const displayName = (pm.name && pm.name.trim()) || pm.email || t('admin.pending_fallback');
    const nameRow = el(
      'div',
      { className: 'person-row__name-row' },
      el('span', { className: 'person-row__name', text: displayName }),
      el(
        'span',
        { className: 'recipient-badge recipient-badge--nologin' },
        svgIcon('clock', 12),
        el('span', { text: t('admin.pending_waiting') })
      )
    );

    if (pm.subgroup_name) {
      nameRow.appendChild(
        el(
          'span',
          { className: 'recipient-badge recipient-badge--family' },
          svgIcon('home', 12),
          el('span', { text: pm.subgroup_name })
        )
      );
    }

    if (pm.make_admin) {
      nameRow.appendChild(
        el('span', { className: 'role-badge role-badge--admin', text: t('admin.pending_will_be_admin') })
      );
    }

    const identity = el(
      'div',
      { className: 'person-row__identity' },
      buildAvatar({ name: displayName }, 'md', 'pending'),
      el(
        'div',
        { className: 'person-row__info' },
        nameRow,
        el('p', { className: 'person-row__sub', text: pm.email || '' })
      )
    );

    const controls = isAdmin
      ? el(
          'div',
          { className: 'person-row__controls' },
          el(
            'button',
            {
              type: 'button',
              className: 'btn btn--danger-outline',
              dataset: {
                action: 'remove-pending-member',
                pendingId: pm.id,
                pendingLabel: displayName,
              },
            },
            svgIcon('trash', 15),
            el('span', { text: t('admin.remove_btn') })
          )
        )
      : null;

    frag.appendChild(el('div', { className: 'person-row' }, identity, controls));
  }
  return frag;
}

/* ==========================================================================
   Group Members Strip, Empty States & Toasts
   ========================================================================== */

/**
 * @param {Array<{ id: string, name: string, avatar_url?: string }>} members
 * @param {string | null} currentUserId
 * @param {Array<{ id: string, name: string }>} [managedPersons]
 * @returns {DocumentFragment}
 */
export function buildMembersStrip(members, currentUserId, managedPersons = []) {
  const frag = document.createDocumentFragment();
  for (const member of members) {
    const isMe = currentUserId && String(member.id) === String(currentUserId);
    const label = isMe
      ? t('app.you_suffix', { name: member.name || t('app.member_fallback') })
      : member.name || t('app.member_fallback');
    frag.appendChild(
      el(
        'span',
        { className: 'member-chip' },
        buildAvatar(member, 'sm'),
        el('span', { text: label })
      )
    );
  }
  for (const person of managedPersons) {
    frag.appendChild(
      el(
        'span',
        { className: 'member-chip' },
        buildAvatar(person, 'sm', 'nologin'),
        el('span', {
          text: t('app.nologin_suffix', { name: person.name || t('people.person_fallback') }),
        })
      )
    );
  }
  return frag;
}

/* ==========================================================================
   Safe Group Deletion — Danger Zone & Impact Preview Builders
   ========================================================================== */

/**
 * Build the organizer-only "Delete Circle…" button (never rendered for non-organizers).
 * @returns {HTMLButtonElement}
 */
export function buildDeleteGroupTriggerButton() {
  return el(
    'button',
    {
      type: 'button',
      id: 'btn-open-delete-group',
      className: 'btn btn--danger-outline',
      dataset: { action: 'open-delete-group' },
    },
    svgIcon('trash', 16),
    el('span', { text: t('danger.trigger_btn') })
  );
}

/**
 * Build the 4-metric Impact Summary Grid for the Delete Circle modal.
 * @param {{ member_count?: number, managed_person_count?: number, subgroup_count?: number, present_count?: number }} preview
 * @returns {DocumentFragment}
 */
export function buildDeleteGroupImpactGrid(preview) {
  const frag = document.createDocumentFragment();
  const metrics = [
    { label: t('delete_group.stat_members'), value: Number(preview?.member_count) || 0 },
    { label: t('delete_group.stat_managed'), value: Number(preview?.managed_person_count) || 0 },
    { label: t('delete_group.stat_subgroups'), value: Number(preview?.subgroup_count) || 0 },
    { label: t('delete_group.stat_wishes'), value: Number(preview?.present_count) || 0 },
  ];

  for (const metric of metrics) {
    frag.appendChild(
      el(
        'div',
        { className: 'delete-group-stat' },
        el('span', { className: 'delete-group-stat__value', text: String(metric.value) }),
        el('span', { className: 'delete-group-stat__label', text: metric.label })
      )
    );
  }

  return frag;
}

/**
 * Build the warm amber active-claims warning callout when active claims exist for others.
 * Returns null if both counts are zero.
 * @param {{ my_active_claims_count?: number, visible_other_claims_count?: number }} preview
 * @returns {DocumentFragment | null}
 */
export function buildDeleteGroupClaimsWarning(preview) {
  const myClaims = Math.max(0, Number(preview?.my_active_claims_count) || 0);
  const otherClaims = Math.max(0, Number(preview?.visible_other_claims_count) || 0);
  if (myClaims === 0 && otherClaims === 0) {
    return null;
  }

  let message = '';
  if (myClaims > 0 && otherClaims > 0) {
    message = t('delete_group.claims_both', { myClaims, otherClaims });
  } else if (myClaims > 0) {
    message = t('delete_group.claims_mine', { myClaims });
  } else {
    message = t('delete_group.claims_others', { otherClaims });
  }

  const frag = document.createDocumentFragment();
  frag.appendChild(
    el('span', { className: 'delete-group-warning__icon', 'aria-hidden': 'true' }, svgIcon('alert-triangle', 18))
  );
  frag.appendChild(
    el(
      'div',
      { className: 'delete-group-warning__body' },
      el('p', { className: 'delete-group-warning__title', text: t('delete_group.claims_title') }),
      el('p', { className: 'delete-group-warning__text', text: message })
    )
  );
  return frag;
}

/**
 * Build a warm editorial empty state card.
 * @param {{ icon: string, title: string, text: string, actionLabel?: string, actionName?: string }} opts
 * @returns {HTMLElement}
 */
export function buildEmptyState({ icon, title, text, actionLabel, actionName }) {
  const box = el(
    'div',
    { className: 'empty-state' },
    el('span', { className: 'empty-state__icon', 'aria-hidden': 'true' }, svgIcon(icon, 24)),
    el('h3', { className: 'empty-state__title', text: title }),
    el('p', { className: 'empty-state__text', text })
  );

  if (actionLabel && actionName) {
    box.appendChild(
      el('button', {
        type: 'button',
        className: 'btn btn--primary',
        dataset: { action: actionName },
        text: actionLabel,
      })
    );
  }

  return box;
}

/**
 * Display a toast notification inside #toast-container.
 * @param {HTMLElement} container
 * @param {string} message
 * @param {'success' | 'error' | 'info'} [type]
 * @param {number} [durationMs]
 */
export function showToast(container, message, type = 'info', durationMs = 4200) {
  if (!container) return;
  while (container.children.length >= 2 && container.firstElementChild) {
    container.firstElementChild.remove();
  }
  const toast = el(
    'div',
    { className: `toast toast--${type}` },
    el('span', { text: message })
  );
  container.appendChild(toast);

  window.setTimeout(() => {
    toast.remove();
  }, durationMs);
}

/* ==========================================================================
   Email & Notifications (Resend) Builders
   ========================================================================== */

const MAIL_EVENT_KEY_MAP = Object.freeze({
  circle_invite: 'mail.event_circle_invite',
  shopping_list_summary: 'mail.event_shopping_list_summary',
  wishlist_reminder: 'mail.event_wishlist_reminder',
  test_email: 'mail.event_test_email',
  member_joined: 'mail.event_member_joined',
  wish_added: 'mail.event_wish_added',
  claimed_wish_edited: 'mail.event_claimed_wish_edited',
  claimed_wish_removed: 'mail.event_claimed_wish_removed',
  claim_released: 'mail.event_claim_released',
  group_deleted: 'mail.event_group_deleted',
});

/**
 * Map a snake_case MailEventKind value to a localized human-readable label.
 * @param {string | null | undefined} kind
 * @returns {string}
 */
export function formatMailEventLabel(kind) {
  if (typeof kind !== 'string' || !kind.trim()) return t('mail.event_default');
  const normalized = kind.trim().toLowerCase();
  if (Object.hasOwn(MAIL_EVENT_KEY_MAP, normalized)) {
    return t(MAIL_EVENT_KEY_MAP[normalized]);
  }
  return normalized
    .split('_')
    .filter(Boolean)
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(' ');
}

function formatActivityTimestamp(isoString) {
  return formatDateTime(isoString);
}

/**
 * Build the chronological Personal Email Activity feed for #mail-activity-list.
 * @param {Array<object>} activity
 * @returns {DocumentFragment}
 */
export function buildMailActivityList(activity = []) {
  const frag = document.createDocumentFragment();
  if (!Array.isArray(activity) || activity.length === 0) {
    frag.appendChild(
      el('p', {
        className: 'mail-activity-empty',
        text: t('mail.activity_empty'),
      })
    );
    return frag;
  }

  for (const entry of activity) {
    if (!entry || typeof entry !== 'object') continue;
    const eventLabel = formatMailEventLabel(entry.event_kind);
    const directionLabel =
      entry.direction === 'delivered_to_me' ? t('mail.dir_received') : t('mail.dir_sent');
    const rawStatus = String(entry.status || '').toLowerCase();

    let statusClass = 'status-badge status-badge--neutral';
    let statusIcon = 'mail';
    let statusLabel = t('mail.status_skipped');
    if (rawStatus === 'sent') {
      statusClass = 'status-badge status-badge--on-track';
      statusIcon = 'check-circle';
      statusLabel = t('mail.status_delivered');
    } else if (rawStatus === 'failed') {
      statusClass = 'status-badge status-badge--over-budget';
      statusIcon = 'alert-triangle';
      statusLabel = t('mail.status_failed');
    } else if (rawStatus === 'skipped_disabled') {
      statusClass = 'status-badge status-badge--near-limit';
      statusIcon = 'alert-circle';
      statusLabel = t('mail.status_disabled');
    }

    const badges = el(
      'div',
      { className: 'mail-activity-item__badges' },
      el('span', { className: 'mail-chip mail-chip--event', text: eventLabel }),
      el('span', { className: 'mail-chip mail-chip--direction', text: directionLabel }),
      el('span', { className: statusClass }, svgIcon(statusIcon, 12), el('span', { text: statusLabel }))
    );

    const timeText = formatActivityTimestamp(entry.created_at);
    const topRow = el(
      'div',
      { className: 'mail-activity-item__top' },
      badges,
      timeText ? el('span', { className: 'mail-activity-item__time', text: timeText }) : null
    );

    const metaParts = [];
    const recipientDisplay = entry.recipient_name
      ? `${entry.recipient_name} <${entry.recipient_email}>`
      : entry.recipient_email || '';
    if (recipientDisplay) {
      metaParts.push(el('span', { text: t('mail.activity_to', { recipient: recipientDisplay }) }));
    }
    if (entry.group_name) {
      metaParts.push(el('span', { text: `· ${entry.group_name}` }));
    }
    if (entry.provider_message_id) {
      metaParts.push(
        el('code', {
          className: 'mail-activity-item__msgid',
          text: entry.provider_message_id,
        })
      );
    }

    const item = el(
      'article',
      { className: 'mail-activity-item' },
      topRow,
      el('p', { className: 'mail-activity-item__subject', text: entry.subject || eventLabel }),
      metaParts.length > 0 ? el('div', { className: 'mail-activity-item__meta' }, ...metaParts) : null,
      entry.error_summary
        ? el('p', { className: 'mail-activity-item__error', text: entry.error_summary })
        : null
    );
    frag.appendChild(item);
  }

  return frag;
}

/**
 * Build quick-pick buttons for non-login adult managed persons who have an optional email.
 * Minors are strictly excluded.
 * @param {Array<{ id: string, name: string, email?: string | null, is_minor?: boolean }>} managedPersons
 * @returns {DocumentFragment}
 */
export function buildInviteQuickPicks(managedPersons = []) {
  const frag = document.createDocumentFragment();
  for (const person of managedPersons) {
    if (person?.is_minor) continue;
    const email = String(person?.email || '').trim();
    if (!email) continue;
    const name = String(person?.name || t('people.person_fallback')).trim();
    frag.appendChild(
      el(
        'button',
        {
          type: 'button',
          className: 'mail-quickpick-chip',
          dataset: {
            quickpickEmail: email,
            quickpickName: name,
          },
        },
        svgIcon('mail', 13),
        el('span', { text: `${name} (${email})` })
      )
    );
  }
  return frag;
}
