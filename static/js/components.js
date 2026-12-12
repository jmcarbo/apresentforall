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

import {
  t,
  tp,
  isRtl,
  formatCurrency,
  formatCurrencyRange,
  formatNumber,
  formatPercent,
  formatList,
  formatDateTime,
} from './i18n/index.js';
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

  // URL() can append a trailing note to a URL by encoding its spaces or
  // dropping newlines. Never send the rest of a share message to the store.
  const direct = /\s/.test(trimmed) ? null : sanitizeHttpUrl(trimmed);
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

const SAME_ORIGIN_AVATAR_RE = /^\/api\/avatars\/avt_[0-9a-f]{32}$/;
const SAFE_AVATAR_DATA_URL_RE = /^data:image\/(?:png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/;

/**
 * Validate an avatar URL: allows canonical same-origin uploaded avatars
 * (`/api/avatars/avt_<32 lowercase hex>`) OR validated HTTP(S) URLs (e.g. Google OAuth).
 * Strictly rejects `data:`, `javascript:`, protocol-relative `//`, and path traversal.
 * @param {string | null | undefined} raw
 * @returns {string | null}
 */
export function sanitizeAvatarUrl(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (SAME_ORIGIN_AVATAR_RE.test(trimmed)) {
    return trimmed;
  }
  return sanitizeHttpUrl(trimmed);
}

/**
 * True if a validated URL points to a different origin than window.location.
 * Canonical same-origin avatar paths (`/api/avatars/avt_<32hex>`) are strictly same-origin.
 * @param {string | null} safeUrl
 * @returns {boolean}
 */
export function isCrossOriginUrl(safeUrl) {
  if (!safeUrl) return false;
  if (SAME_ORIGIN_AVATAR_RE.test(safeUrl)) return false;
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
 * Safe SVG element helper built strictly on createElementNS (zero innerHTML).
 * @param {string} tag
 * @param {Record<string, unknown>} [attrs]
 * @param {...(Node | string | null | undefined | false)} children
 * @returns {SVGElement}
 */
export function svgEl(tag, attrs = {}, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === 'text') {
      node.textContent = String(value);
    } else if (key === 'className') {
      node.setAttribute('class', String(value));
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
  if (name === 'arrow-right' || name === 'external') {
    svg.setAttribute('class', 'icon-directional');
  }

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
    case 'bar-chart':
      add('line', { x1: 18, y1: 20, x2: 18, y2: 10 });
      add('line', { x1: 12, y1: 20, x2: 12, y2: 4 });
      add('line', { x1: 6, y1: 20, x2: 6, y2: 14 });
      break;
    case 'refresh-cw':
      add('polyline', { points: '23 4 23 10 17 10' });
      add('polyline', { points: '1 20 1 14 7 14' });
      add('path', { d: 'M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15' });
      break;
    case 'arrow-right':
      svg.setAttribute('class', 'icon-directional');
      add('line', { x1: 5, y1: 12, x2: 19, y2: 12 });
      add('polyline', { points: '12 5 19 12 12 19' });
      break;
    case 'sparkles':
      add('path', { d: 'M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8L12 3z' });
      add('path', { d: 'M19 3v3M20.5 4.5h-3' });
      break;
    case 'camera':
      add('path', {
        d: 'M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z',
      });
      add('circle', { cx: 12, cy: 13, r: 4 });
      break;
    case 'upload':
      add('path', { d: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4' });
      add('polyline', { points: '17 8 12 3 7 8' });
      add('line', { x1: 12, y1: 3, x2: 12, y2: 15 });
      break;
    case 'search':
      add('circle', { cx: 11, cy: 11, r: 8 });
      add('line', { x1: 21, y1: 21, x2: 16.65, y2: 16.65 });
      break;
    case 'sliders':
      add('line', { x1: 4, y1: 21, x2: 4, y2: 14 });
      add('line', { x1: 4, y1: 10, x2: 4, y2: 3 });
      add('line', { x1: 12, y1: 21, x2: 12, y2: 12 });
      add('line', { x1: 12, y1: 8, x2: 12, y2: 3 });
      add('line', { x1: 20, y1: 21, x2: 20, y2: 16 });
      add('line', { x1: 20, y1: 12, x2: 20, y2: 3 });
      add('line', { x1: 1, y1: 14, x2: 7, y2: 14 });
      add('line', { x1: 9, y1: 8, x2: 15, y2: 8 });
      add('line', { x1: 17, y1: 16, x2: 23, y2: 16 });
      break;
    case 'x':
      add('line', { x1: 18, y1: 6, x2: 6, y2: 18 });
      add('line', { x1: 6, y1: 6, x2: 18, y2: 18 });
      break;
    case 'layers':
      add('polygon', { points: '12 2 2 7 12 12 22 7 12 2' });
      add('polyline', { points: '2 17 12 22 22 17' });
      add('polyline', { points: '2 12 12 17 22 12' });
      break;
    default:
      add('circle', { cx: 12, cy: 12, r: 8 });
  }
  return svg;
}

/* ==========================================================================
   Shared Subcomponents
   ========================================================================== */

const AVATAR_CANVAS_SIZE = 256;
const AVATAR_MAX_RAW_BYTES = 15 * 1024 * 1024;
const AVATAR_MAX_ENCODED_BYTES = 512 * 1024;
const ALLOWED_AVATAR_MIME = new Set(['image/png', 'image/jpeg', 'image/jpg', 'image/webp']);
const ALLOWED_AVATAR_EXT_RE = /\.(?:png|jpe?g|webp)$/i;

/**
 * Create a typed avatar processing error with a machine-readable code.
 * @param {string} code
 * @returns {Error & { code: string }}
 */
function avatarPrepError(code) {
  const err = /** @type {Error & { code: string }} */ (new Error(code));
  err.code = code;
  return err;
}

/**
 * Decode a local File into a drawable source without using blob: URLs (CSP-safe).
 * Respects EXIF orientation when createImageBitmap supports imageOrientation.
 * @param {File} file
 * @returns {Promise<{ source: CanvasImageSource, width: number, height: number, close: () => void }>}
 */
async function decodeLocalAvatarFile(file) {
  if (typeof createImageBitmap === 'function') {
    try {
      const bitmap = await createImageBitmap(file, { imageOrientation: 'from-image' });
      return {
        source: bitmap,
        width: bitmap.width,
        height: bitmap.height,
        close: () => {
          try {
            bitmap.close();
          } catch {
            // Ignore already-closed bitmap
          }
        },
      };
    } catch {
      // Fall through to FileReader + HTMLImageElement fallback
    }
  }

  const dataUrl = await new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ''));
    reader.onerror = () => reject(avatarPrepError('decode_failed'));
    reader.readAsDataURL(file);
  });

  const img = await new Promise((resolve, reject) => {
    const image = new Image();
    image.onload = () => resolve(image);
    image.onerror = () => reject(avatarPrepError('decode_failed'));
    image.src = dataUrl;
  });

  return {
    source: img,
    width: img.naturalWidth || img.width || 0,
    height: img.naturalHeight || img.height || 0,
    close: () => {},
  };
}

/**
 * Encode an HTMLCanvasElement to a Blob cleanly.
 * @param {HTMLCanvasElement} canvas
 * @param {string} mimeType
 * @param {number} quality
 * @returns {Promise<Blob | null>}
 */
function canvasToBlob(canvas, mimeType, quality) {
  return new Promise((resolve) => {
    try {
      canvas.toBlob((blob) => resolve(blob), mimeType, quality);
    } catch {
      resolve(null);
    }
  });
}

/**
 * Validate, center-crop, EXIF-strip, and resize a user-selected avatar file to 256×256.
 * Encodes as WebP (0.85) with JPEG fallback, guaranteed <= 512 KiB, and produces a
 * CSP-compatible data: preview URL (no blob: URL needed).
 * @param {File | null | undefined} file
 * @returns {Promise<{ blob: Blob, dataUrl: string, width: number, height: number, sizeBytes: number, contentType: string }>}
 */
export async function prepareAvatarBlob(file) {
  if (!file) {
    throw avatarPrepError('empty');
  }
  if (!file.size || file.size <= 0) {
    throw avatarPrepError('empty');
  }
  if (file.size > AVATAR_MAX_RAW_BYTES) {
    throw avatarPrepError('too_large_raw');
  }

  const mime = String(file.type || '').trim().toLowerCase();
  const fileName = String(file.name || '').trim();
  const mimeOk = mime ? ALLOWED_AVATAR_MIME.has(mime) : ALLOWED_AVATAR_EXT_RE.test(fileName);
  if (!mimeOk) {
    throw avatarPrepError('unsupported_type');
  }

  let decoded;
  try {
    decoded = await decodeLocalAvatarFile(file);
  } catch {
    throw avatarPrepError('decode_failed');
  }

  try {
    const srcW = decoded.width;
    const srcH = decoded.height;
    if (!srcW || !srcH || srcW <= 0 || srcH <= 0) {
      throw avatarPrepError('decode_failed');
    }

    const side = Math.min(srcW, srcH);
    const sx = Math.floor((srcW - side) / 2);
    const sy = Math.floor((srcH - side) / 2);

    const canvas = document.createElement('canvas');
    canvas.width = AVATAR_CANVAS_SIZE;
    canvas.height = AVATAR_CANVAS_SIZE;
    const ctx = canvas.getContext('2d');
    if (!ctx) {
      throw avatarPrepError('decode_failed');
    }

    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = 'high';
    ctx.clearRect(0, 0, AVATAR_CANVAS_SIZE, AVATAR_CANVAS_SIZE);
    ctx.drawImage(
      decoded.source,
      sx,
      sy,
      side,
      side,
      0,
      0,
      AVATAR_CANVAS_SIZE,
      AVATAR_CANVAS_SIZE
    );

    // Prefer WebP for compact lossless/alpha support; fall back to JPEG when unsupported or too large
    let blob = await canvasToBlob(canvas, 'image/webp', 0.85);
    if (!blob || blob.type !== 'image/webp' || blob.size > AVATAR_MAX_ENCODED_BYTES) {
      // Fill light background before JPEG encoding so transparent PNGs don't turn black
      const jpegCanvas = document.createElement('canvas');
      jpegCanvas.width = AVATAR_CANVAS_SIZE;
      jpegCanvas.height = AVATAR_CANVAS_SIZE;
      const jctx = jpegCanvas.getContext('2d');
      if (jctx) {
        jctx.fillStyle = '#ffffff';
        jctx.fillRect(0, 0, AVATAR_CANVAS_SIZE, AVATAR_CANVAS_SIZE);
        jctx.drawImage(canvas, 0, 0);
        blob = await canvasToBlob(jpegCanvas, 'image/jpeg', 0.88);
        if (blob && blob.size > AVATAR_MAX_ENCODED_BYTES) {
          blob = await canvasToBlob(jpegCanvas, 'image/jpeg', 0.76);
        }
      } else {
        blob = await canvasToBlob(canvas, 'image/jpeg', 0.88);
      }
    }

    if (!blob || blob.size <= 0) {
      throw avatarPrepError('decode_failed');
    }
    if (blob.size > AVATAR_MAX_ENCODED_BYTES) {
      throw avatarPrepError('too_large_encoded');
    }

    const previewMime = blob.type === 'image/webp' ? 'image/webp' : 'image/jpeg';
    let dataUrl = '';
    try {
      dataUrl = canvas.toDataURL(previewMime, 0.85);
    } catch {
      dataUrl = '';
    }
    if (!SAFE_AVATAR_DATA_URL_RE.test(dataUrl)) {
      dataUrl = canvas.toDataURL('image/png');
    }

    return {
      blob,
      dataUrl,
      width: AVATAR_CANVAS_SIZE,
      height: AVATAR_CANVAS_SIZE,
      sizeBytes: blob.size,
      contentType: blob.type || previewMime,
    };
  } finally {
    decoded.close();
  }
}

/**
 * Populate an existing avatar container element with either an img or initials.
 * Same-origin uploaded avatars load immediately; cross-origin avatars remain gated behind
 * external_media consent.
 * @param {HTMLElement} container
 * @param {string | null | undefined} name
 * @param {string | null | undefined} avatarUrl
 */
export function populateAvatar(container, name, avatarUrl) {
  container.replaceChildren();
  const safeUrl = sanitizeAvatarUrl(avatarUrl);
  const initials = getInitials(name);

  if (safeUrl && canLoadImageUrl(safeUrl)) {
    const img = el('img', {
      className: 'avatar__img',
      alt: '',
      referrerpolicy: 'no-referrer',
      loading: 'lazy',
      src: safeUrl,
    });
    img.addEventListener('error', () => {
      // The shared editor may have moved on to another person or family.
      if (img.parentNode !== container) return;
      container.replaceChildren(document.createTextNode(initials));
    });
    container.appendChild(img);
  } else {
    container.textContent = initials;
  }
}

/**
 * Populate a local avatar modal/inline preview container. Accepts either a sanitized
 * avatar URL or a freshly canvas-encoded `data:image/(png|jpeg|webp);base64,...` preview.
 * @param {HTMLElement} container
 * @param {string | null | undefined} name
 * @param {string | null | undefined} previewUrl
 */
export function populateAvatarPreview(container, name, previewUrl) {
  container.replaceChildren();
  const initials = getInitials(name);
  const raw = typeof previewUrl === 'string' ? previewUrl.trim() : '';

  if (raw && SAFE_AVATAR_DATA_URL_RE.test(raw)) {
    const img = el('img', {
      className: 'avatar__img',
      src: raw,
      alt: '',
    });
    img.addEventListener('error', () => {
      if (img.parentNode !== container) return;
      container.replaceChildren(document.createTextNode(initials));
    });
    container.appendChild(img);
    return;
  }

  populateAvatar(container, name, raw);
}

/**
 * Build a standalone avatar element.
 * @param {{ name?: string, avatar_url?: string }} user
 * @param {'xs' | 'sm' | 'md' | 'lg' | 'xl' | ''} [size]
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
 * Build a 44×44 accessible avatar button with a subtle camera edit pip.
 * @param {{
 *   entity: { name?: string, avatar_url?: string, has_custom_avatar?: boolean },
 *   variant?: string,
 *   targetKind: 'self' | 'member' | 'managed_person' | 'pending_member' | 'subgroup',
 *   group?: object,
 *   targetId?: string,
 *   ariaLabel: string,
 * }} opts
 * @returns {HTMLButtonElement}
 */
function buildEditableAvatarTrigger({ entity, variant = '', targetKind, targetId = '', ariaLabel, group }) {
  const dataset = {
    action: 'open-avatar-modal',
    avatarTarget: targetKind,
  };
  if (targetId) {
    dataset.avatarId = String(targetId);
    if (targetKind === 'managed_person') {
      dataset.personId = String(targetId);
    }
  }
  return el(
    'button',
    {
      type: 'button',
      className: 'avatar-trigger',
      'aria-label': ariaLabel,
      title: ariaLabel,
      dataset,
    },
    targetKind === 'subgroup'
      ? buildFamilyAvatar('md', entity, group)
      : buildAvatar(entity, 'md', variant),
    el('span', { className: 'avatar-edit-pip', 'aria-hidden': 'true' }, svgIcon('camera', 12))
  );
}

// Always use the full roster, even on a filtered wishlist or shopping list.
export function familyPeople(subgroup, group) {
  // Global search carries a compact, already filtered roster from the matching circle.
  if (Array.isArray(subgroup.family_avatars)) {
    return subgroup.family_avatars.map((person) => ({
      person,
      variant: person.kind === 'managed_person' ? 'nologin' : person.kind === 'pending_member' ? 'pending' : '',
    }));
  }
  const assigned = [];
  for (const [people, variant] of [
    [group?.members, ''],
    [group?.managed_persons, 'nologin'],
    [group?.pending_members, 'pending'],
  ]) {
    for (const person of people || []) {
      if (subgroup.id && person.subgroup_id === subgroup.id) assigned.push({ person, variant });
    }
  }
  return assigned;
}

/**
 * Show the private family photo, falling back to every assigned person's effective
 * avatar or initials. Status buckets already contain their own roster.
 * @param {'xs' | 'sm' | 'md' | 'xl'} size
 * @param {object} subgroup
 * @param {object} [group]
 * @returns {HTMLElement}
 */
export function buildFamilyAvatar(size, subgroup, group = subgroup) {
  if (typeof subgroup.avatar_url === 'string' && SAME_ORIGIN_AVATAR_RE.test(subgroup.avatar_url)) {
    const photo = buildAvatar(subgroup, size, 'family');
    photo.querySelector('img').addEventListener('error', () => {
      photo.replaceWith(buildFamilyFallback(size, subgroup, group));
    });
    return photo;
  }
  return buildFamilyFallback(size, subgroup, group);
}

function buildFamilyFallback(size, subgroup, group) {
  const people = familyPeople(subgroup, group);
  if (people.length) {
    const memberSize = size === 'xl' ? 'md' : size;
    return el(
      'span',
      { className: `family-avatar-stack family-avatar-stack--${size}`, 'aria-hidden': 'true' },
      ...people.map(({ person, variant }) => buildAvatar(person, memberSize, variant))
    );
  }
  const iconSize = size === 'xl' ? 36 : size === 'md' ? 18 : 14;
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
      alt: present.name || t('present.gift_photo_alt'),
      loading: 'lazy',
      referrerpolicy: 'no-referrer',
      src: safeImg,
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

export function normalizeBudgetStatus(rawStatus, budgetCents, committedCents) {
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
 * @param {{ subgroups: Array<object>, managedPersons: Array<object>, members: Array<object>, group: object }} data
 * @param {string} selectedFilter
 * @returns {DocumentFragment}
 */
export function buildMemberFilterPills(
  { subgroups = [], managedPersons = [], members = [], group },
  selectedFilter
) {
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
      el('span', { className: 'filter-pill__count', text: `(${formatNumber(totalPresents)})` })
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
          className: 'filter-pill filter-pill--with-avatar',
          'aria-pressed': selectedFilter === key ? 'true' : 'false',
          dataset: { action: 'filter-member', memberId: key },
        },
        buildFamilyAvatar('xs', sg, group),
        el('span', { text: sg.name || t('people.family_fallback') }),
        el('span', { className: 'filter-pill__count', text: `(${formatNumber(totalSg)})` })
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
          className: 'filter-pill filter-pill--with-avatar',
          'aria-pressed': selectedFilter === key ? 'true' : 'false',
          dataset: { action: 'filter-member', memberId: key },
        },
        buildAvatar(person, 'xs', 'nologin'),
        el('span', { text: person.name || t('people.person_fallback') }),
        el('span', { className: 'filter-pill__count', text: `(${formatNumber(count)})` })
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
          className: 'filter-pill filter-pill--with-avatar',
          'aria-pressed': String(selectedFilter) === uid ? 'true' : 'false',
          dataset: { action: 'filter-member', memberId: uid },
        },
        buildAvatar(entry.user, 'xs'),
        el('span', { text: entry.user?.name || t('app.member_fallback') }),
        el('span', { className: 'filter-pill__count', text: `(${formatNumber(count)})` })
      )
    );
  }

  return frag;
}

// Only Group Wishlists and Shopping receive this projection. The first buyer
// places the order. The server assigns any extra cents in joining order.
function buildSharedPurchase(item, currency) {
  const { buyers, my_share_cents: share, is_lead: isLead } = item.shared_purchase;
  const list = el('ul', { className: 'shared-purchase__buyers', role: 'list' });
  for (const [index, buyer] of buyers.entries()) {
    list.appendChild(
      el(
        'li',
        { className: 'shared-purchase__buyer' },
        buildAvatar(buyer, 'xs'),
        el(
          'span',
          {},
          el('bdi', { text: buyer.name }),
          index === 0 ? el('strong', { className: 'shared-purchase__lead', text: t('shared.lead') }) : null
        ),
        Number.isFinite(buyer.share_cents)
          ? el('bdi', { className: 'shared-purchase__amount', text: formatCents(buyer.share_cents, currency) })
          : null
      )
    );
  }
  let note = '';
  if (!item.purchased && isLead && buyers.length > 1) {
    note = t('shared.handoff', { name: buyers[1].name });
  } else if (!item.purchased && !isLead && Number.isFinite(share)) {
    note = t('shared.changes');
  }
  return el(
    'div',
    { className: 'shared-purchase' },
    el(
      'div',
      { className: 'shared-purchase__heading' },
      svgIcon('users', 16),
      el('strong', { text: t('shared.title', { count: buyers.length }) }),
      Number.isFinite(share)
        ? el('strong', {
            className: 'shared-purchase__share',
            text: t('shared.my_share', { amount: formatCents(share, currency) }),
          })
        : null
    ),
    list,
    note ? el('p', { className: 'shared-purchase__note', text: note }) : null
  );
}

function buildGroupBuyButton(action, item, isBusy) {
  const label = {
    share: t('shared.start'),
    join: t('shared.join'),
    unclaim: t('shared.leave'),
  }[action];
  return el(
    'button',
    {
      type: 'button',
      className: `btn btn--full ${action === 'join' ? 'btn--primary' : 'btn--secondary'}`,
      disabled: isBusy,
      dataset: { action, presentId: item.id },
    },
    action === 'unclaim' ? null : svgIcon('users', 16),
    el('span', { text: isBusy ? t('present.updating') : label })
  );
}

/**
 * Build a single present card in Group Wishlists view with strict status badges & optional price badge.
 * @param {object} present
 * @param {boolean} isBusy
 * @param {string} [currency]
 * @param {{ canManage?: boolean, recipientLabel?: string, group?: object }} [opts]
 * @returns {HTMLElement}
 */
export function buildOtherPresentCard(
  present,
  isBusy = false,
  currency = 'EUR',
  { canManage = false, recipientLabel = null, group } = {}
) {
  const safeStoreUrl = sanitizeHttpUrl(present.url);
  const claimedByMe = Boolean(present.claimed_by_me);
  const claimedByOther = !claimedByMe && Boolean(present.claimed_by_id || present.claimed_by_name);
  const purchased = Boolean(present.purchased);
  const shared = present.shared_purchase;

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
  if (shared) {
    const status = purchased ? 'purchased' : claimedByMe ? 'mine' : 'available';
    const label = purchased
      ? t('buying.purchased')
      : shared.is_lead
        ? t('present.status_buying')
        : claimedByMe ? t('shared.in') : t('shared.open');
    statusRow.appendChild(
      el(
        'span',
        { className: `status-badge status-badge--${status}` },
        svgIcon(purchased ? 'check-circle' : 'users', 14),
        el('span', { text: label })
      )
    );
  } else if (claimedByMe) {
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
  if (recipientLabel) {
    body.appendChild(
      el(
        'span',
        { className: 'present-card__recipient-pill' },
        present.target_kind === 'subgroup'
          ? buildFamilyAvatar('xs', { id: present.target_id, avatar_url: present.recipient_avatar_url }, group)
          : svgIcon('user', 12),
        el('span', { text: t('search.meta_for', { name: recipientLabel }) })
      )
    );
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

  // Action footer
  const footer = el('div', { className: 'present-card__footer present-card__footer--stack' });

  if (shared) {
    body.appendChild(buildSharedPurchase(present, currency));
    if (!purchased) {
      footer.appendChild(buildGroupBuyButton(claimedByMe ? 'unclaim' : 'join', present, isBusy));
    }
    if (claimedByMe) {
      footer.appendChild(
        el('span', {
          className: 'present-card__claim-note present-card__claim-note--mine',
          text: t('present.saved_in_shopping'),
        })
      );
    } else if (!purchased && Number.isFinite(present.price_cents)) {
      // The next buyer would join last, after all remainder cents have been allocated.
      const estimate = Math.floor(present.price_cents / (shared.buyers.length + 1));
      footer.appendChild(
        el('span', {
          className: 'present-card__claim-note',
          text: t('shared.estimate', { amount: formatCents(estimate, currency) }),
        })
      );
    }
  } else if (claimedByMe) {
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
    footer.appendChild(buildGroupBuyButton('share', present, isBusy));
    footer.appendChild(el('span', { className: 'present-card__claim-note', text: t('shared.hint') }));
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

  if (footer.childElementCount) card.appendChild(footer);
  return card;
}

export const buildGroupPresentCard = buildOtherPresentCard;

/**
 * Build a Shared Family / Subgroup wishlist section.
 * @param {object} entry
 * @param {Set<string>} busyIds
 * @param {string} currency
 * @param {{ isAdmin?: boolean, group?: object }} [opts]
 * @returns {HTMLElement}
 */
export function buildSubgroupWishlistSection(
  entry,
  busyIds,
  currency = 'EUR',
  { isAdmin = false, group } = {}
) {
  const sg = entry.subgroup || entry;
  const presents = Array.isArray(entry.presents) ? entry.presents : [];
  const availableCount = presents.filter((p) => !p.claimed_by_id && !p.claimed_by_me).length;

  const section = el('section', {
    className: 'recipient-section',
    'aria-label': t('others.shared_aria', { name: sg.name }),
    dataset: {
      recipientKey: `subgroup:${sg.id}`,
      recipientKind: 'subgroup',
      recipientId: String(sg.id),
      subgroupId: String(sg.id),
    },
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
    el('div', { className: 'recipient-header__identity' }, buildFamilyAvatar('md', sg, group), mainInfo),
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
      grid.appendChild(
        buildOtherPresentCard(present, busyIds.has(String(present.id)), currency, {
          canManage: Boolean(present.can_manage ?? isAdmin),
        })
      );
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
 * @param {{ isAdmin?: boolean }} [opts]
 * @returns {HTMLElement}
 */
export function buildManagedPersonWishlistSection(
  entry,
  busyIds,
  currency = 'EUR',
  { isAdmin = false } = {}
) {
  const person = entry.person || entry;
  const presents = Array.isArray(entry.presents) ? entry.presents : [];
  const availableCount = presents.filter((p) => !p.claimed_by_id && !p.claimed_by_me).length;

  const section = el('section', {
    className: 'recipient-section',
    'aria-label': t('others.person_wishlist_aria', { name: person.name }),
    dataset: {
      recipientKey: `person:${person.id}`,
      recipientKind: 'managed_person',
      recipientId: String(person.id),
      personId: String(person.id),
    },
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
      grid.appendChild(
        buildOtherPresentCard(present, busyIds.has(String(present.id)), currency, {
          canManage: Boolean(present.can_manage ?? true),
        })
      );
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
    dataset: {
      recipientKey: `user:${user.id}`,
      recipientKind: 'account_user',
      recipientId: String(user.id),
      userId: String(user.id),
    },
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
          canManage: Boolean(present.can_manage ?? isAdmin),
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
          text: tp('budget.unpriced_note', unpricedCount),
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
        text: tp('budget.includes_unpriced', unpricedCount),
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
 * @param {object} [group]
 * @returns {HTMLElement}
 */
export function buildBuyingItemRow(item, isBusy = false, currency = 'EUR', group = null) {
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
        alt: item.name || t('present.gift_photo_alt'),
        loading: 'lazy',
        referrerpolicy: 'no-referrer',
        src: safeImg,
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
    recipientAvatar = buildFamilyAvatar(
      'sm',
      { id: item.target_id, avatar_url: item.recipient_avatar_url },
      group
    );
    recipientLabel = t('buying.for_shared', { name: recipientName });
  } else if (targetKind === 'managed_person') {
    recipientAvatar = buildAvatar(
      { name: recipientName, avatar_url: item.recipient_avatar_url },
      'sm',
      'nologin'
    );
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

  const shared = item.shared_purchase;
  if (shared) {
    content.appendChild(buildSharedPurchase(item, currency));
    if (purchased && !shared.is_lead) {
      metaRow.appendChild(
        el(
          'span',
          { className: 'status-badge status-badge--purchased' },
          svgIcon('check-circle', 14),
          el('span', { text: t('buying.purchased') })
        )
      );
    }
  }

  row.appendChild(content);

  // Actions
  const actions = el('div', { className: 'buying-item__actions' });

  if (!shared || shared.is_lead) {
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
    actions.appendChild(purchaseBtn);
  }
  if (!shared) {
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
    actions.appendChild(releaseBtn);
  } else if (!purchased) {
    actions.appendChild(buildGroupBuyButton('unclaim', item, isBusy));
  }
  if (actions.childElementCount) row.appendChild(actions);

  return row;
}

/* ==========================================================================
   View 4: People & Families Management Builders
   ========================================================================== */

/**
 * Build a Family / Subgroup management card.
 * @param {object} subgroup
 * @param {object} group
 * @returns {HTMLElement}
 */
export function buildSubgroupCard(subgroup, group) {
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
    buildEditableAvatarTrigger({
      entity: subgroup,
      targetKind: 'subgroup',
      targetId: subgroup.id,
      ariaLabel: t('avatar.trigger_family', { name: subgroup.name }),
      group,
    })
  );
  card.appendChild(head);

  const membersBox = el('div', { className: 'subgroup-card__members' });
  const people = familyPeople(subgroup, group);
  if (!people.length) {
    membersBox.appendChild(
      el('span', {
        className: 'subgroup-card__empty-hint',
        text: t('people.family_empty_members'),
      })
    );
  } else {
    for (const { person, variant } of people) {
      let label = person.name || t('app.member_fallback');
      if (variant === 'nologin') {
        label = t('people.nologin_chip', { name: person.name || t('people.person_fallback') });
      } else if (variant === 'pending') {
        label = `${person.name || t('admin.pending_fallback')} · ${t('admin.pending_waiting')}`;
      }
      membersBox.appendChild(
        el(
          'span',
          { className: 'member-chip' },
          buildAvatar(person, 'sm', variant),
          el('span', { text: label })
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
  { mySubgroupId = null, createdByUserId = null, isAdmin = false, hideEmptyGroups = false } = {}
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

    const canEditPhoto = isMe || actorIsAdmin;
    const memberName = member.name || t('app.member_fallback');
    const memberHasGroupAvatar = Boolean(member.has_group_avatar);
    const photoTargetKind = isMe && !(memberHasGroupAvatar && actorIsAdmin) ? 'self' : 'member';
    const photoTargetId = photoTargetKind === 'member' ? String(member.id) : '';
    const photoDataset = photoTargetId
      ? {
          action: 'open-avatar-modal',
          avatarTarget: photoTargetKind,
          avatarId: photoTargetId,
        }
      : { action: 'open-avatar-modal', avatarTarget: 'self' };

    const avatarEl = canEditPhoto
      ? buildEditableAvatarTrigger({
          entity: member,
          targetKind: photoTargetKind,
          targetId: photoTargetId,
          ariaLabel:
            photoTargetKind === 'self'
              ? t('avatar.change_self_aria', { name: memberName })
              : t('avatar.change_member_aria', { name: memberName }),
        })
      : buildAvatar(member, 'md');

    const identity = el(
      'div',
      { className: 'person-row__identity' },
      avatarEl,
      el('div', { className: 'person-row__info' }, nameRow, el('p', { className: 'person-row__sub', text: subText }))
    );

    const memberActionButtons = [
      canEditPhoto
        ? el(
            'button',
            {
              type: 'button',
              className: 'btn btn--secondary',
              'aria-label': t('avatar.photo_btn_aria', { name: memberName }),
              dataset: photoDataset,
            },
            svgIcon('camera', 15),
            el('span', { text: t('avatar.photo_btn') })
          )
        : null,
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
        : null,
    ].filter(Boolean);

    const controls = el(
      'div',
      { className: 'person-row__controls' },
      buildSubgroupSelect({
        targetKind: 'account_user',
        targetId: member.id,
        currentSubgroupId: member.subgroup_id,
        subgroups,
        personName: memberName,
        disabledSubgroupId: isMe ? null : mySubgroupId,
      }),
      memberActionButtons.length > 0
        ? el('div', { className: 'person-row__actions' }, ...memberActionButtons)
        : null
    );

    membersList.appendChild(
      el('div', { className: 'person-row', dataset: { userId: String(member.id) } }, identity, controls)
    );
  }

  if (!hideEmptyGroups || members.length > 0) {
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
            text: tp('group_bar.member', members.length),
          })
        ),
        membersList
      )
    );
  }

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
      const personName = person.name || t('people.person_fallback');
      const nameRow = el(
        'div',
        { className: 'person-row__name-row' },
        el('span', { className: 'person-row__name', text: personName }),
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
        buildEditableAvatarTrigger({
          entity: person,
          variant: 'nologin',
          targetKind: 'managed_person',
          targetId: person.id,
          ariaLabel: t('avatar.change_person_aria', {
            name: personName,
          }),
        }),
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
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn--secondary',
            'aria-label': t('avatar.photo_btn_aria', { name: personName }),
            dataset: {
              action: 'open-avatar-modal',
              avatarTarget: 'managed_person',
              avatarId: String(person.id),
              personId: String(person.id),
            },
          },
          svgIcon('camera', 15),
          el('span', { text: t('avatar.photo_btn') })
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
          personName,
        }),
        actions
      );

      managedList.appendChild(
        el('div', { className: 'person-row', dataset: { personId: String(person.id) } }, identity, controls)
      );
    }
  }

  if (!hideEmptyGroups || managedPersons.length > 0) {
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
            text: tp('people.people_count', managedPersons.length),
          })
        ),
        managedList
      )
    );
  }

  return frag;
}

/**
 * Build the Pending Members rows for #pending-members-list.
 * @param {Array<object>} pendingMembers
 * @param {{ isAdmin?: boolean, mailConfigured?: boolean, busyPendingIds?: Set<string> | null }} [opts]
 * @returns {DocumentFragment}
 */
export function buildPendingMembersList(
  pendingMembers = [],
  { isAdmin = false, mailConfigured = false, busyPendingIds = null } = {}
) {
  const frag = document.createDocumentFragment();
  for (const pm of pendingMembers) {
    const displayName = (pm.name && pm.name.trim()) || pm.email || t('admin.pending_fallback');
    const pendingId = String(pm.id);
    const isBusy = Boolean(busyPendingIds && busyPendingIds.has(pendingId));
    const pendingEntity = {
      name: displayName,
      avatar_url: pm.avatar_url || null,
      has_custom_avatar: Boolean(pm.has_custom_avatar || pm.avatar_url),
    };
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

    const avatarEl = isAdmin
      ? buildEditableAvatarTrigger({
          entity: pendingEntity,
          variant: 'pending',
          targetKind: 'pending_member',
          targetId: pm.id,
          ariaLabel: t('avatar.change_person_aria', { name: displayName }),
        })
      : buildAvatar(pendingEntity, 'md', 'pending');

    let inviteMetaEl = null;
    if (isAdmin) {
      if (pm.last_invited_at) {
        const formattedTime = formatDateTime(pm.last_invited_at);
        if (formattedTime) {
          inviteMetaEl = el(
            'p',
            { className: 'person-row__meta' },
            svgIcon('clock', 12),
            el('span', { text: t('admin.pending_last_invited', { time: formattedTime }) })
          );
        }
      } else if (pm.last_invited_at === null) {
        inviteMetaEl = el(
          'p',
          { className: 'person-row__meta' },
          svgIcon('clock', 12),
          el('span', { text: t('admin.pending_not_invited_yet') })
        );
      }
    }

    const identity = el(
      'div',
      { className: 'person-row__identity' },
      avatarEl,
      el(
        'div',
        { className: 'person-row__info' },
        nameRow,
        el(
          'p',
          { className: 'person-row__sub' },
          el('span', { className: 'person-row__email', dir: 'ltr', text: pm.email || '' })
        ),
        inviteMetaEl
      )
    );

    const resendBtnAttrs = {
      type: 'button',
      className: 'btn btn--secondary btn--resend-invite',
      disabled: !mailConfigured,
      title: mailConfigured
        ? t('admin.pending_resend_title_ready')
        : t('admin.pending_resend_title_disabled'),
      'aria-disabled': isBusy ? 'true' : undefined,
      'aria-busy': isBusy ? 'true' : 'false',
      'aria-label': isBusy
        ? t('admin.pending_resending_aria', { name: displayName })
        : t('admin.pending_resend_aria', { name: displayName }),
      dataset: {
        action: 'resend-pending-invite',
        pendingId,
        pendingLabel: displayName,
      },
    };
    if (!mailConfigured) {
      resendBtnAttrs['aria-describedby'] = 'pending-members-mail-hint';
    }

    const resendBtn = el(
      'button',
      resendBtnAttrs,
      isBusy ? el('span', { className: 'spinner', 'aria-hidden': 'true' }) : svgIcon('mail', 15),
      el('span', { text: isBusy ? t('mail.sending') : t('admin.pending_resend_btn') })
    );

    const controls = isAdmin
      ? el(
          'div',
          { className: 'person-row__controls' },
          el(
            'div',
            { className: 'person-row__actions' },
            resendBtn,
            el(
              'button',
              {
                type: 'button',
                className: 'btn btn--secondary',
                'aria-label': t('avatar.photo_btn_aria', { name: displayName }),
                dataset: {
                  action: 'open-avatar-modal',
                  avatarTarget: 'pending_member',
                  avatarId: pendingId,
                },
              },
              svgIcon('camera', 15),
              el('span', { text: t('avatar.photo_btn') })
            ),
            el(
              'button',
              {
                type: 'button',
                className: 'btn btn--danger-outline',
                disabled: isBusy,
                'aria-label': t('admin.pending_remove_aria', { name: displayName }),
                dataset: {
                  action: 'remove-pending-member',
                  pendingId,
                  pendingLabel: displayName,
                },
              },
              svgIcon('trash', 15),
              el('span', { text: t('admin.remove_btn') })
            )
          )
        )
      : null;

    frag.appendChild(
      el('div', { className: 'person-row', dataset: { pendingId: String(pm.id) } }, identity, controls)
    );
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
        el('span', { className: 'delete-group-stat__value', text: formatNumber(metric.value) }),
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

/* ==========================================================================
   Group Status Page Components (Aggregated, Surprise-Shielded, Zero Budgets)
   ========================================================================== */

const KNOWN_MISSING_ACTION_KINDS = new Set([
  'group_needs_members',
  'viewer_missing_wishes',
  'members_missing_wishes',
  'managed_persons_missing_wishes',
  'pending_members_waiting',
  'empty_subgroups',
  'subgroups_missing_wishes',
  'unclaimed_others_wishes',
  'unassigned_people',
  'viewer_wishes_missing_price',
  'others_wishes_missing_price',
]);

function truncateSvgLabel(text, maxChars = 22) {
  const chars = Array.from(String(text || '').trim());
  if (chars.length <= maxChars) return chars.join('');
  return `${chars.slice(0, Math.max(1, maxChars - 1)).join('')}…`;
}

function localizeStatusTargetName(target) {
  if (!target) return '';
  const raw = String(target.name || '').trim();
  if (raw === 'You') return t('status.you');
  return raw || t('app.member_fallback');
}

function resolveMissingActionCtaLabel(action, { isAdmin, mailConfigured }) {
  const firstTarget = Array.isArray(action.affected_targets) ? action.affected_targets[0] : null;
  const firstTargetName = firstTarget ? localizeStatusTargetName(firstTarget) : '';
  switch (action.kind) {
    case 'group_needs_members':
      return mailConfigured ? t('status.cta.invite_family') : t('status.cta.copy_invite');
    case 'viewer_missing_wishes':
      return t('status.cta.add_first_wish');
    case 'members_missing_wishes':
      if (isAdmin && mailConfigured) return t('status.cta.send_reminder');
      if (isAdmin && firstTarget) return t('status.cta.add_wish_for', { name: firstTargetName });
      return t('status.cta.view_group_wishlists');
    case 'managed_persons_missing_wishes':
      return firstTarget
        ? t('status.cta.add_wish_for', { name: firstTargetName })
        : t('status.cta.add_wish');
    case 'pending_members_waiting':
      return t('status.cta.review_pending');
    case 'empty_subgroups':
      return t('status.cta.assign_members');
    case 'subgroups_missing_wishes':
      return firstTarget
        ? t('status.cta.add_shared_wish_for', { name: firstTargetName })
        : t('status.cta.view_group_wishlists');
    case 'unclaimed_others_wishes':
      return t('status.cta.browse_open_wishes');
    case 'unassigned_people':
      return t('status.cta.assign_to_family');
    case 'viewer_wishes_missing_price':
      return t('status.cta.add_prices');
    case 'others_wishes_missing_price':
      return t('status.cta.view_group_wishlists');
    default:
      return t('status.cta.take_action');
  }
}

/**
 * Build the Missing Actions Priority Spotlight cards (or calm All Caught Up celebration).
 * @param {object} status
 * @param {{ isAdmin: boolean, mailConfigured: boolean }} opts
 * @returns {DocumentFragment}
 */
export function getLocalizedMissingActionCopy(action) {
  const count = Number(action?.count) || 0;
  const formattedCount = formatNumber(count);
  const hasLocalizedKind = KNOWN_MISSING_ACTION_KINDS.has(action?.kind);
  const titleText = hasLocalizedKind
    ? tp(`status.action.${action.kind}.title`, count, { count: formattedCount })
    : action?.title || '';
  const descText = hasLocalizedKind
    ? t(`status.action.${action.kind}.desc`, { count: formattedCount })
    : action?.description || '';
  return { titleText, descText, count, formattedCount };
}

export function buildStatusMissingActions(status, { isAdmin = false, mailConfigured = false } = {}) {
  const frag = document.createDocumentFragment();
  const actions = Array.isArray(status?.missing_actions) ? status.missing_actions : [];

  if (actions.length === 0) {
    frag.appendChild(
      el(
        'div',
        { className: 'status-all-clear', id: 'status-all-clear-card' },
        el('span', { className: 'status-all-clear__icon', 'aria-hidden': 'true' }, svgIcon('check-circle', 24)),
        el(
          'div',
          {},
          el('h3', {
            className: 'status-all-clear__title',
            text: t('status.all_clear_title'),
          }),
          el('p', {
            className: 'status-all-clear__desc',
            text: t('status.all_clear_desc'),
          })
        )
      )
    );
    return frag;
  }

  for (const action of actions) {
    const severity = String(action.severity || 'medium');
    const severityLabel =
      severity === 'high'
        ? t('status.severity.high')
        : severity === 'low'
          ? t('status.severity.low')
          : t('status.severity.medium');
    const severityIcon =
      severity === 'high' ? 'alert-triangle' : severity === 'low' ? 'sparkles' : 'alert-circle';
    const badgeClass = `status-badge status-badge--priority-${severity}`;

    const { titleText, descText, count, formattedCount } = getLocalizedMissingActionCopy(action);

    const targets = Array.isArray(action.affected_targets) ? action.affected_targets : [];
    const visibleTargets = targets.slice(0, 4);
    const overflowCount = Math.max(0, targets.length - visibleTargets.length);

    let targetsNode = null;
    if (visibleTargets.length > 0) {
      const chips = visibleTargets.map((target) =>
        el(
          'span',
          { className: 'status-target-chip' },
          el('span', { text: localizeStatusTargetName(target) }),
          target.subgroup_name
            ? el('span', { className: 'status-target-chip__meta', text: `· ${target.subgroup_name}` })
            : null
        )
      );
      if (overflowCount > 0) {
        chips.push(
          el('span', {
            className: 'status-target-chip',
            text: t('status.more_targets', { count: formatNumber(overflowCount) }),
          })
        );
      }
      targetsNode = el('div', { className: 'status-action-card__targets' }, ...chips);
    }

    const firstTarget = targets[0] || null;
    const ctaLabel = resolveMissingActionCtaLabel(action, { isAdmin, mailConfigured });
    const ctaVariant = severity === 'high' ? 'btn btn--primary' : 'btn btn--secondary';

    const card = el(
      'article',
      {
        className: `status-action-card status-action-card--${severity}`,
        dataset: { actionKind: action.kind },
      },
      el(
        'div',
        { className: 'status-action-card__head' },
        el('span', { className: badgeClass }, svgIcon(severityIcon, 14), el('span', { text: severityLabel })),
        el('span', {
          className: 'status-action-card__count',
          text: tp('status.item_count', count, { count: formattedCount }),
        })
      ),
      el('h3', { className: 'status-action-card__title', text: titleText }),
      el('p', { className: 'status-action-card__desc', text: descText }),
      targetsNode,
      el(
        'div',
        { className: 'status-action-card__footer' },
        el(
          'button',
          {
            type: 'button',
            className: `${ctaVariant} status-action-card__cta`,
            dataset: {
              action: 'status-resolve',
              missingKind: action.kind,
              suggestedTab: action.suggested_tab || '',
              targetKind: firstTarget?.kind || '',
              targetId: firstTarget?.id || '',
              targetName: firstTarget ? localizeStatusTargetName(firstTarget) : '',
            },
          },
          el('span', { text: ctaLabel }),
          svgIcon('arrow-right', 15)
        )
      )
    );
    frag.appendChild(card);
  }

  return frag;
}

/**
 * Build a single editorial radial SVG donut gauge card using CSS semantic tokens
 * so High Contrast AAA and Reduced Motion modes adapt automatically.
 * @param {object} opts
 * @returns {HTMLElement}
 */
function buildDonutGaugeCard({
  id,
  title,
  percent,
  centerValue,
  centerSub,
  tone = 'shield',
  caption,
  subText,
  shieldNote = null,
  actionButton = null,
  ariaSummary,
}) {
  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  const clampedPct =
    typeof percent === 'number' && Number.isFinite(percent)
      ? Math.max(0, Math.min(100, percent))
      : 0;
  const dashOffset = circumference * (1 - clampedPct / 100);
  const centerChars = Array.from(String(centerValue || '')).length;
  const valueFontSize = centerChars > 7 ? '14' : centerChars > 5 ? '17' : '22';
  const subChars = Array.from(String(centerSub || '')).length;
  const subFontSize = subChars > 11 ? '10.5' : '12';

  const svg = svgEl(
    'svg',
    {
      className: 'status-donut',
      viewBox: '0 0 140 140',
      width: '140',
      height: '140',
      role: 'img',
      'aria-labelledby': `${id}-svg-title ${id}-svg-desc`,
    },
    svgEl('title', { id: `${id}-svg-title`, text: title }),
    svgEl('desc', { id: `${id}-svg-desc`, text: ariaSummary }),
    svgEl('circle', {
      className: 'status-donut__guide',
      cx: '70',
      cy: '70',
      r: '59',
    }),
    svgEl('circle', {
      className: 'status-donut__guide',
      cx: '70',
      cy: '70',
      r: '45',
    }),
    svgEl('circle', {
      className: 'status-donut__track',
      cx: '70',
      cy: '70',
      r: String(radius),
    }),
    clampedPct > 0
      ? svgEl('circle', {
          className: `status-donut__arc status-donut__arc--${tone}`,
          cx: '70',
          cy: '70',
          r: String(radius),
          'stroke-linecap': 'round',
          'stroke-dasharray': circumference.toFixed(2),
          'stroke-dashoffset': dashOffset.toFixed(2),
          transform: 'rotate(-90 70 70)',
        })
      : null,
    svgEl('text', {
      className: 'status-donut__value',
      x: '70',
      y: '68',
      'text-anchor': 'middle',
      'font-size': valueFontSize,
      text: centerValue,
    }),
    svgEl('text', {
      className: 'status-donut__sub',
      x: '70',
      y: '88',
      'text-anchor': 'middle',
      'font-size': subFontSize,
      text: centerSub,
    })
  );

  return el(
    'article',
    { className: 'status-gauge-card', id },
    el('h3', { className: 'status-gauge-card__title', text: title }),
    el('div', { className: 'status-gauge-card__svg-wrap' }, svg),
    el('p', { className: 'status-gauge-card__caption', text: caption }),
    subText ? el('p', { className: 'status-gauge-card__sub', text: subText }) : null,
    shieldNote
      ? el(
          'span',
          { className: 'status-gauge-card__shield-note' },
          svgIcon('shield', 13),
          el('span', { text: shieldNote })
        )
      : null,
    actionButton
  );
}

/**
 * Build the 3 radial SVG donut gauge cards for Band 3.
 * @param {object} status
 * @returns {DocumentFragment}
 */
export function buildStatusGauges(status) {
  const frag = document.createDocumentFragment();
  const totals = status?.totals || {};
  const coord = status?.coordination || {};

  // Gauge 1: Wishlist Participation
  const activePeople = totals.active_people_count || 0;
  const withWishes = totals.active_people_with_wishes_count || 0;
  const withoutWishes = totals.active_people_without_wishes_count || 0;
  const pendingCount = totals.pending_member_count || 0;
  const partPct = totals.wishlist_readiness_percent;
  const partTone =
    partPct == null ? 'muted' : partPct >= 80 ? 'sage' : partPct >= 40 ? 'amber' : 'accent';
  const partPctText = partPct != null ? formatPercent(partPct) : '—';

  frag.appendChild(
    buildDonutGaugeCard({
      id: 'gauge-wishlist-participation',
      title: t('status.gauge.participation.title'),
      percent: partPct ?? 0,
      centerValue: partPctText,
      centerSub: t('status.ratio_of', {
        part: formatNumber(withWishes),
        total: formatNumber(activePeople),
      }),
      tone: partTone,
      caption:
        withoutWishes === 0 && activePeople > 0
          ? t('status.gauge.participation.all_ready')
          : t('status.gauge.participation.partial', {
              ready: formatNumber(withWishes),
              missing: formatNumber(withoutWishes),
            }),
      subText:
        pendingCount > 0
          ? tp('status.gauge.participation.pending', pendingCount, {
              count: formatNumber(pendingCount),
            })
          : t('status.gauge.participation.foot_default'),
      ariaSummary: t('status.gauge.participation.aria', {
        percent: partPct != null ? formatPercent(partPct) : formatPercent(0),
        withWishes: formatNumber(withWishes),
        active: formatNumber(activePeople),
      }),
    })
  );

  // Gauge 2: Others' Wishes Coverage (Strictly Aggregated & Surprise-Shielded)
  const visibility = coord.visibility || 'no_eligible_wishes';
  const eligible = coord.eligible_wish_count || 0;
  const shieldedOwn = coord.shielded_own_wish_count || 0;
  const minThreshold = coord.min_aggregate_threshold || 3;

  if (visibility === 'aggregated') {
    const covPct = coord.coverage_percent ?? 0;
    const claimed = coord.claimed_wish_count ?? 0;
    const unclaimed = coord.unclaimed_wish_count ?? 0;
    const covTone = covPct >= 75 ? 'sage' : covPct >= 35 ? 'amber' : 'accent';
    const covPctText = formatPercent(covPct);
    frag.appendChild(
      buildDonutGaugeCard({
        id: 'gauge-others-coverage',
        title: t('status.gauge.coverage.title'),
        percent: covPct,
        centerValue: covPctText,
        centerSub: t('status.ratio_of', {
          part: formatNumber(claimed),
          total: formatNumber(eligible),
        }),
        tone: covTone,
        caption: t('status.gauge.coverage.detail', {
          claimed: formatNumber(claimed),
          unclaimed: formatNumber(unclaimed),
        }),
        subText: t('status.gauge.coverage.foot_note'),
        shieldNote:
          shieldedOwn > 0
            ? tp('status.gauge.coverage.shielded', shieldedOwn, {
                count: formatNumber(shieldedOwn),
              })
            : t('status.gauge.coverage.shielded_generic'),
        ariaSummary: t('status.gauge.coverage.aria_aggregated', {
          percent: covPctText,
          claimed: formatNumber(claimed),
          eligible: formatNumber(eligible),
        }),
      })
    );
  } else if (visibility === 'suppressed_small_sample') {
    frag.appendChild(
      buildDonutGaugeCard({
        id: 'gauge-others-coverage',
        title: t('status.gauge.coverage.title'),
        percent: 0,
        centerValue: t('status.gauge.coverage.hidden_value'),
        centerSub: t('status.gauge.coverage.hidden_sub', {
          min: formatNumber(minThreshold),
        }),
        tone: 'shield',
        caption: t('status.gauge.coverage.hidden_detail', {
          min: formatNumber(minThreshold),
        }),
        subText: t('status.gauge.coverage.hidden_foot'),
        shieldNote:
          shieldedOwn > 0
            ? tp('status.gauge.coverage.hidden_pill', shieldedOwn, {
                count: formatNumber(shieldedOwn),
              })
            : t('status.gauge.coverage.hidden_pill_default'),
        ariaSummary: t('status.gauge.coverage.aria_suppressed', {
          min: formatNumber(minThreshold),
        }),
      })
    );
  } else {
    frag.appendChild(
      buildDonutGaugeCard({
        id: 'gauge-others-coverage',
        title: t('status.gauge.coverage.title'),
        percent: 0,
        centerValue: '—',
        centerSub: t('status.gauge.coverage.none_value'),
        tone: 'shield',
        caption: t('status.gauge.coverage.none_detail'),
        subText: t('status.gauge.coverage.none_foot'),
        shieldNote:
          shieldedOwn > 0
            ? tp('status.gauge.coverage.hidden_pill', shieldedOwn, {
                count: formatNumber(shieldedOwn),
              })
            : t('status.gauge.coverage.shield_active'),
        ariaSummary: t('status.gauge.coverage.aria_none'),
      })
    );
  }

  // Gauge 3: Family & Subgroup Organization
  const subgroupCount = totals.subgroup_count || 0;
  const assignedPeople = totals.assigned_active_people_count || 0;
  const unassignedPeople = totals.unassigned_active_people_count || 0;
  const emptySubgroups = totals.empty_subgroup_count || 0;
  const sharedWishes = totals.shared_wish_count || 0;
  const assignPct = totals.subgroup_assignment_percent;

  if (subgroupCount === 0) {
    frag.appendChild(
      buildDonutGaugeCard({
        id: 'gauge-family-organization',
        title: t('status.gauge.families.title'),
        percent: 0,
        centerValue: formatNumber(0),
        centerSub: t('status.gauge.families.center_sub'),
        tone: 'shield',
        caption: t('status.gauge.families.empty_detail'),
        subText: t('status.gauge.families.empty_foot'),
        actionButton: el(
          'button',
          {
            type: 'button',
            className: 'btn btn--secondary status-gauge-card__action',
            dataset: { action: 'open-new-subgroup' },
          },
          svgIcon('plus', 15),
          el('span', { text: t('status.gauge.families.create_btn') })
        ),
        ariaSummary: t('status.gauge.families.aria_empty'),
      })
    );
  } else {
    const assignPctText = formatPercent(assignPct ?? 0);
    frag.appendChild(
      buildDonutGaugeCard({
        id: 'gauge-family-organization',
        title: t('status.gauge.families.title'),
        percent: assignPct ?? 0,
        centerValue: assignPctText,
        centerSub: t('status.ratio_of', {
          part: formatNumber(assignedPeople),
          total: formatNumber(activePeople),
        }),
        tone: 'shield',
        caption:
          unassignedPeople === 0
            ? tp('status.gauge.families.all_grouped', subgroupCount, {
                people: formatNumber(activePeople),
                count: formatNumber(subgroupCount),
              })
            : t('status.gauge.families.partial_grouped', {
                assigned: formatNumber(assignedPeople),
                unassigned: formatNumber(unassignedPeople),
              }),
        subText:
          emptySubgroups > 0
            ? tp('status.gauge.families.empty_subgroups', emptySubgroups, {
                count: formatNumber(emptySubgroups),
              })
            : tp('status.gauge.families.shared_wishes', sharedWishes, {
                count: formatNumber(sharedWishes),
              }),
        ariaSummary: t('status.gauge.families.aria', {
          percent: assignPctText,
          assigned: formatNumber(assignedPeople),
          active: formatNumber(activePeople),
        }),
      })
    );
  }

  return frag;
}

/**
 * Build the Subgroup & Unassigned Comparison dual-channel SVG chart + legend + mobile fallback + SR table.
 * Fully localized, CSS-token themed for High Contrast AAA, and mirrored horizontally in RTL locales.
 * @param {object} status
 * @returns {{ legend: DocumentFragment, body: DocumentFragment }}
 */
export function buildStatusSubgroupChart(status) {
  const rtl = isRtl();
  const legend = document.createDocumentFragment();
  const legendEntries = [
    ['status-legend-swatch--active', t('status.chart.legend_signed_in')],
    ['status-legend-swatch--nologin', t('status.chart.legend_nologin')],
    ['status-legend-swatch--pending', t('status.chart.legend_pending')],
    ['status-legend-swatch--wishes', t('status.chart.legend_personal')],
    ['status-legend-swatch--shared', t('status.chart.legend_shared')],
  ];
  for (const [swatchClass, label] of legendEntries) {
    legend.appendChild(
      el(
        'span',
        { className: 'status-legend-item' },
        el('span', { className: `status-legend-swatch ${swatchClass}`, 'aria-hidden': 'true' }),
        el('span', { text: label })
      )
    );
  }

  const body = document.createDocumentFragment();
  const subgroups = Array.isArray(status?.subgroups) ? status.subgroups : [];
  const unassigned = status?.unassigned || null;

  const rows = subgroups.map((sg) => ({
    key: sg.id,
    name: sg.name,
    isViewerSubgroup: Boolean(sg.is_viewer_subgroup),
    isUnassigned: false,
    memberCount: sg.member_count || 0,
    managedCount: sg.managed_person_count || 0,
    pendingCount: sg.pending_member_count || 0,
    activeCount: sg.active_people_count || 0,
    readyCount: sg.active_people_with_wishes_count || 0,
    personalWishes: (sg.member_wish_count || 0) + (sg.managed_person_wish_count || 0),
    sharedWishes: sg.shared_wish_count || 0,
    totalWishes: sg.total_wish_count || 0,
  }));

  if (
    unassigned &&
    ((unassigned.active_people_count || 0) > 0 ||
      (unassigned.pending_member_count || 0) > 0 ||
      (unassigned.total_wish_count || 0) > 0)
  ) {
    rows.push({
      key: 'unassigned',
      name:
        subgroups.length > 0
          ? t('status.chart.unassigned_label')
          : t('status.chart.no_subgroups_label'),
      isViewerSubgroup: false,
      isUnassigned: true,
      memberCount: unassigned.member_count || 0,
      managedCount: unassigned.managed_person_count || 0,
      pendingCount: unassigned.pending_member_count || 0,
      activeCount: unassigned.active_people_count || 0,
      readyCount: unassigned.active_people_with_wishes_count || 0,
      personalWishes: (unassigned.member_wish_count || 0) + (unassigned.managed_person_wish_count || 0),
      sharedWishes: unassigned.shared_wish_count || 0,
      totalWishes: unassigned.total_wish_count || 0,
    });
  }

  if (rows.length === 0) {
    body.appendChild(
      el('p', {
        className: 'status-chart-card__sub',
        text: t('status.chart_empty'),
      })
    );
    return { legend, body };
  }

  const maxPeople = Math.max(
    1,
    ...rows.map((r) => r.memberCount + r.managedCount + r.pendingCount)
  );
  const maxWishes = Math.max(1, ...rows.map((r) => r.totalWishes));

  // --- Desktop / Tablet Inline SVG Chart (880px viewBox, full RTL mirror support) ---
  const rowH = 66;
  const topPad = 18;
  const bottomPad = 12;
  const svgW = 880;
  const svgH = topPad + rows.length * rowH + bottomPad;
  const barW = 388;
  const labelX = rtl ? svgW - 4 : 4;
  const barX = rtl ? svgW - 232 - barW : 232;
  const readoutX = rtl ? barX - 16 : 636;

  const defs = svgEl(
    'defs',
    {},
    svgEl(
      'pattern',
      {
        id: 'status-pat-pending',
        width: '8',
        height: '8',
        patternUnits: 'userSpaceOnUse',
        patternTransform: 'rotate(45)',
      },
      svgEl('rect', { className: 'status-chart__pat-bg', width: '8', height: '8' }),
      svgEl('line', {
        className: 'status-chart__pat-stripe',
        x1: '2',
        y1: '0',
        x2: '2',
        y2: '8',
        'stroke-width': '3.5',
      })
    ),
    svgEl(
      'pattern',
      {
        id: 'status-pat-shared',
        width: '8',
        height: '8',
        patternUnits: 'userSpaceOnUse',
      },
      svgEl('rect', { className: 'status-chart__pat-bg', width: '8', height: '8' }),
      svgEl('line', {
        className: 'status-chart__pat-stripe',
        x1: '2',
        y1: '0',
        x2: '2',
        y2: '8',
        'stroke-width': '3.5',
      })
    )
  );

  const svgChildren = [
    svgEl('title', {
      id: 'status-subgroup-chart-svg-title',
      text: t('status.chart.svg_title'),
    }),
    svgEl('desc', {
      id: 'status-subgroup-chart-svg-desc',
      text: t('status.chart.svg_desc'),
    }),
    defs,
  ];

  // Subtle vertical grid guide lines inside bar area
  for (let i = 0; i <= 4; i += 1) {
    const gx = barX + (barW * i) / 4;
    svgChildren.push(
      svgEl('line', {
        className: 'status-chart__row-sep',
        x1: gx.toFixed(1),
        y1: String(topPad - 4),
        x2: gx.toFixed(1),
        y2: String(svgH - bottomPad),
      })
    );
  }

  const pushStackedSegments = ({ yPos, height, rx, segments, maxVal, minSegW }) => {
    if (rtl) {
      let curRight = barX + barW;
      for (const [val, segClass, patternUrl] of segments) {
        if (val <= 0) continue;
        const segW = Math.max(minSegW, (val / maxVal) * barW);
        const clampedW = Math.min(segW, curRight - barX);
        if (clampedW > 0) {
          const segX = curRight - clampedW;
          const attrs = {
            className: segClass,
            x: segX.toFixed(1),
            y: String(yPos),
            width: clampedW.toFixed(1),
            height: String(height),
            rx: String(rx),
          };
          if (patternUrl) attrs.fill = patternUrl;
          svgChildren.push(svgEl('rect', attrs));
          curRight -= clampedW;
        }
      }
    } else {
      let curX = barX;
      for (const [val, segClass, patternUrl] of segments) {
        if (val <= 0) continue;
        const segW = Math.max(minSegW, (val / maxVal) * barW);
        const clampedW = Math.min(segW, barX + barW - curX);
        if (clampedW > 0) {
          const attrs = {
            className: segClass,
            x: curX.toFixed(1),
            y: String(yPos),
            width: clampedW.toFixed(1),
            height: String(height),
            rx: String(rx),
          };
          if (patternUrl) attrs.fill = patternUrl;
          svgChildren.push(svgEl('rect', attrs));
          curX += clampedW;
        }
      }
    }
  };

  rows.forEach((row, idx) => {
    const y = topPad + idx * rowH;
    const totalPeopleRow = row.memberCount + row.managedCount + row.pendingCount;
    const isEmptyRow = row.activeCount === 0 && row.pendingCount === 0;

    if (idx > 0) {
      svgChildren.push(
        svgEl('line', {
          className: 'status-chart__row-sep',
          x1: '0',
          y1: String(y - 6),
          x2: String(svgW),
          y2: String(y - 6),
        })
      );
    }

    const rowReadyText = isEmptyRow
      ? t('status.chart.row_empty')
      : `${t('status.chart.row_ready', {
          ready: formatNumber(row.readyCount),
          active: formatNumber(row.activeCount),
        })}${row.isViewerSubgroup ? ` · ${t('status.chart.row_your_family')}` : ''}`;

    const labelGroup = svgEl(
      'g',
      {},
      svgEl('title', { text: row.name }),
      svgEl('text', {
        className: 'status-chart__label',
        x: String(labelX),
        y: String(y + 18),
        'text-anchor': 'start',
        'unicode-bidi': 'plaintext',
        text: truncateSvgLabel(row.name, 24),
      }),
      svgEl('text', {
        className: isEmptyRow
          ? 'status-chart__sublabel status-chart__sublabel--empty'
          : 'status-chart__sublabel',
        x: String(labelX),
        y: String(y + 38),
        'text-anchor': 'start',
        text: truncateSvgLabel(rowReadyText, 28),
      })
    );
    svgChildren.push(labelGroup);

    // Track 1 (People Composition)
    svgChildren.push(
      svgEl('rect', {
        className: 'status-chart__track',
        x: String(barX),
        y: String(y + 8),
        width: String(barW),
        height: '12',
        rx: '6',
      })
    );
    if (totalPeopleRow === 0) {
      const emptyW = 72;
      svgChildren.push(
        svgEl('rect', {
          className: 'status-chart__empty-people',
          x: String(rtl ? barX + barW - emptyW : barX),
          y: String(y + 8),
          width: String(emptyW),
          height: '12',
          rx: '6',
        })
      );
    } else {
      pushStackedSegments({
        yPos: y + 8,
        height: 12,
        rx: 4,
        maxVal: maxPeople,
        minSegW: 8,
        segments: [
          [row.memberCount, 'status-chart__seg--active', null],
          [row.managedCount, 'status-chart__seg--nologin', null],
          [row.pendingCount, 'status-chart__seg--pending', 'url(#status-pat-pending)'],
        ],
      });
    }

    // Track 2 (Wish Volume)
    svgChildren.push(
      svgEl('rect', {
        className: 'status-chart__track',
        x: String(barX),
        y: String(y + 27),
        width: String(barW),
        height: '14',
        rx: '7',
      })
    );
    if (row.totalWishes === 0) {
      const emptyW = 78;
      svgChildren.push(
        svgEl('rect', {
          className: 'status-chart__empty-wishes',
          x: String(rtl ? barX + barW - emptyW : barX),
          y: String(y + 27),
          width: String(emptyW),
          height: '14',
          rx: '7',
        })
      );
    } else {
      pushStackedSegments({
        yPos: y + 27,
        height: 14,
        rx: 5,
        maxVal: maxWishes,
        minSegW: 10,
        segments: [
          [row.personalWishes, 'status-chart__seg--wishes', null],
          [row.sharedWishes, 'status-chart__seg--shared', 'url(#status-pat-shared)'],
        ],
      });
    }

    // Tabular readout
    const peopleParts = [];
    if (row.memberCount > 0) {
      peopleParts.push(t('status.chart.signed_in_count', { count: formatNumber(row.memberCount) }));
    }
    if (row.managedCount > 0) {
      peopleParts.push(t('status.chart.nologin_count', { count: formatNumber(row.managedCount) }));
    }
    if (row.pendingCount > 0) {
      peopleParts.push(t('status.chart.pending_count', { count: formatNumber(row.pendingCount) }));
    }
    const peopleSummary = truncateSvgLabel(
      peopleParts.length > 0 ? peopleParts.join(' · ') : t('status.chart.zero_people'),
      32
    );

    const wishTotalText = tp('status.wish_count', row.totalWishes, {
      count: formatNumber(row.totalWishes),
    });
    const wishesSummary = truncateSvgLabel(
      row.totalWishes === 0
        ? t('status.chart.zero_wishes_missing')
        : row.sharedWishes > 0
          ? `${wishTotalText} (${t('status.chart.shared_count', { count: formatNumber(row.sharedWishes) })})`
          : wishTotalText,
      32
    );

    svgChildren.push(
      svgEl('text', {
        className: 'status-chart__readout',
        x: String(readoutX),
        y: String(y + 18),
        'text-anchor': 'start',
        text: peopleSummary,
      }),
      svgEl('text', {
        className:
          row.totalWishes === 0
            ? 'status-chart__readout status-chart__readout--missing'
            : 'status-chart__readout',
        x: String(readoutX),
        y: String(y + 39),
        'text-anchor': 'start',
        text: wishesSummary,
      })
    );
  });

  const desktopSvg = svgEl(
    'svg',
    {
      className: 'status-chart-svg status-chart-svg--desktop',
      viewBox: `0 0 ${svgW} ${svgH}`,
      direction: rtl ? 'rtl' : 'ltr',
      role: 'img',
      'aria-labelledby': 'status-subgroup-chart-svg-title',
      'aria-describedby': 'status-subgroup-chart-svg-desc',
    },
    ...svgChildren
  );
  body.appendChild(desktopSvg);

  // --- Mobile Responsive CSS-Patterned Bars Fallback (<= 640px, visual companion to SR table) ---
  const buildMobileSegment = (variant, pct) => {
    const seg = el('span', { className: `status-mobile-seg status-mobile-seg--${variant}` });
    const safePct = Math.max(0, Math.min(100, Number(pct) || 0));
    seg.style.width = `${safePct.toFixed(1)}%`;
    return seg;
  };

  const mobileWrap = el('div', { className: 'status-chart-mobile', 'aria-hidden': 'true' });
  for (const row of rows) {
    const totalPeopleRow = row.memberCount + row.managedCount + row.pendingCount;
    const peopleTrack = el('div', { className: 'status-mobile-track', 'aria-hidden': 'true' });
    if (totalPeopleRow === 0) {
      peopleTrack.appendChild(el('span', { className: 'status-mobile-seg status-mobile-seg--empty-people' }));
    } else {
      for (const [val, variant] of [
        [row.memberCount, 'active'],
        [row.managedCount, 'nologin'],
        [row.pendingCount, 'pending'],
      ]) {
        if (val > 0) {
          peopleTrack.appendChild(buildMobileSegment(variant, (val / maxPeople) * 100));
        }
      }
    }

    const wishesTrack = el('div', { className: 'status-mobile-track', 'aria-hidden': 'true' });
    if (row.totalWishes === 0) {
      wishesTrack.appendChild(el('span', { className: 'status-mobile-seg status-mobile-seg--empty-wishes' }));
    } else {
      for (const [val, variant] of [
        [row.personalWishes, 'wishes'],
        [row.sharedWishes, 'shared'],
      ]) {
        if (val > 0) {
          wishesTrack.appendChild(buildMobileSegment(variant, (val / maxWishes) * 100));
        }
      }
    }

    const peopleDetail = formatList([
      t('status.chart.signed_in_count', { count: formatNumber(row.memberCount) }),
      t('status.chart.nologin_count', { count: formatNumber(row.managedCount) }),
      t('status.chart.pending_count', { count: formatNumber(row.pendingCount) }),
    ]);
    const wishesDetail = formatList([
      t('status.chart.personal_count', { count: formatNumber(row.personalWishes) }),
      t('status.chart.shared_count', { count: formatNumber(row.sharedWishes) }),
    ]);

    mobileWrap.appendChild(
      el(
        'div',
        { className: 'status-bar-mobile-row' },
        el(
          'div',
          { className: 'status-bar-mobile-row__head' },
          el('span', { className: 'status-bar-mobile-row__name', text: row.name }),
          el('span', {
            className: 'status-bar-mobile-row__sub',
            text:
              row.activeCount === 0 && row.pendingCount === 0
                ? t('status.chart.mobile_empty')
                : t('status.chart.mobile_ready', {
                    ready: formatNumber(row.readyCount),
                    active: formatNumber(row.activeCount),
                  }),
          })
        ),
        el(
          'div',
          { className: 'status-bar-mobile-row__track' },
          el(
            'div',
            { className: 'status-bar-mobile-row__meta' },
            el('span', { text: t('status.chart.mobile_people') }),
            el('span', {
              text:
                totalPeopleRow === 0
                  ? t('status.chart.zero_people_missing')
                  : `${formatNumber(totalPeopleRow)} (${peopleDetail})`,
            })
          ),
          peopleTrack
        ),
        el(
          'div',
          { className: 'status-bar-mobile-row__track' },
          el(
            'div',
            { className: 'status-bar-mobile-row__meta' },
            el('span', { text: t('status.chart.mobile_wishes') }),
            el('span', {
              className: row.totalWishes === 0 ? 'status-bar-mobile-row__missing' : '',
              text:
                row.totalWishes === 0
                  ? t('status.chart.zero_wishes_missing')
                  : `${formatNumber(row.totalWishes)} (${wishesDetail})`,
            })
          ),
          wishesTrack
        )
      )
    );
  }
  body.appendChild(mobileWrap);

  // --- Screen-Reader Accessible Data Table (single non-duplicated AT source across desktop & mobile) ---
  const srTable = el(
    'div',
    { className: 'sr-only' },
    el(
      'table',
      {},
      el('caption', { text: t('status.chart.table_caption') }),
      el(
        'thead',
        {},
        el(
          'tr',
          {},
          el('th', { scope: 'col', text: t('status.chart.col_group') }),
          el('th', { scope: 'col', text: t('status.chart.col_signed_in') }),
          el('th', { scope: 'col', text: t('status.chart.col_nologin') }),
          el('th', { scope: 'col', text: t('status.chart.col_pending') }),
          el('th', { scope: 'col', text: t('status.chart.col_personal') }),
          el('th', { scope: 'col', text: t('status.chart.col_shared') })
        )
      ),
      el(
        'tbody',
        {},
        ...rows.map((r) =>
          el(
            'tr',
            {},
            el('th', { scope: 'row', text: r.name }),
            el('td', { text: formatNumber(r.memberCount) }),
            el('td', { text: formatNumber(r.managedCount) }),
            el('td', { text: formatNumber(r.pendingCount) }),
            el('td', { text: formatNumber(r.personalWishes) }),
            el('td', { text: formatNumber(r.sharedWishes) })
          )
        )
      )
    )
  );
  body.appendChild(srTable);

  return { legend, body };
}

function buildWishPips(wishCount) {
  const pips = [];
  for (let i = 0; i < 5; i += 1) {
    let cls = 'status-wish-pip';
    if (wishCount === 0) {
      cls += ' status-wish-pip--missing';
    } else if (i < Math.min(wishCount, 5)) {
      cls += ' status-wish-pip--filled';
    }
    pips.push(el('span', { className: cls }));
  }
  return el('span', { className: 'status-wish-pips', 'aria-hidden': 'true' }, ...pips);
}

function buildStatusMemberRow(member) {
  const tags = [];
  if (member.is_viewer) {
    tags.push(el('span', { className: 'status-mini-tag status-mini-tag--you', text: t('status.you') }));
  }
  if (member.is_creator) {
    tags.push(el('span', { className: 'status-mini-tag status-mini-tag--admin', text: t('role.creator') }));
  } else if (member.is_admin) {
    tags.push(el('span', { className: 'status-mini-tag status-mini-tag--admin', text: t('role.admin') }));
  }

  const wishCount = member.wish_count || 0;
  const wishBadge = member.has_wishes
    ? el(
        'span',
        { className: 'status-badge status-badge--available' },
        svgIcon('check-circle', 13),
        el('span', {
          text: tp('status.wish_count', wishCount, { count: formatNumber(wishCount) }),
        })
      )
    : el(
        'span',
        { className: 'status-badge status-badge--priority-high' },
        svgIcon('alert-circle', 13),
        el('span', { text: t('status.missing_wishes_badge') })
      );

  return el(
    'div',
    { className: `status-member-row${member.has_wishes ? '' : ' status-member-row--missing'}` },
    el(
      'div',
      { className: 'status-member-row__person' },
      buildAvatar(member, 'sm'),
      el(
        'div',
        { className: 'status-member-row__info' },
        el('span', { className: 'status-member-row__name', text: member.name }),
        tags.length > 0 ? el('div', { className: 'status-member-row__tags' }, ...tags) : null
      )
    ),
    el('div', { className: 'status-member-row__wishes' }, buildWishPips(wishCount), wishBadge)
  );
}

function buildStatusManagedPersonRow(person) {
  const wishCount = person.wish_count || 0;
  const wishBadge = person.has_wishes
    ? el(
        'span',
        { className: 'status-badge status-badge--available' },
        svgIcon('check-circle', 13),
        el('span', {
          text: tp('status.wish_count', wishCount, { count: formatNumber(wishCount) }),
        })
      )
    : el(
        'span',
        { className: 'status-badge status-badge--priority-high' },
        svgIcon('alert-circle', 13),
        el('span', { text: t('status.missing_wishes_badge') })
      );

  const tags = [el('span', { className: 'status-mini-tag', text: t('people.badge_nologin') })];
  if (person.is_minor) {
    tags.push(
      el(
        'span',
        { className: 'status-mini-tag status-mini-tag--minor' },
        svgIcon('shield', 12),
        el('span', { text: t('people.minor_privacy_protected') })
      )
    );
  }

  return el(
    'div',
    { className: `status-member-row${person.has_wishes ? '' : ' status-member-row--missing'}` },
    el(
      'div',
      { className: 'status-member-row__person' },
      buildAvatar(person, 'sm', 'nologin'),
      el(
        'div',
        { className: 'status-member-row__info' },
        el('span', { className: 'status-member-row__name', text: person.name }),
        el('div', { className: 'status-member-row__tags' }, ...tags)
      )
    ),
    el('div', { className: 'status-member-row__wishes' }, buildWishPips(wishCount), wishBadge)
  );
}

function buildStatusPendingRow(
  pending,
  { isAdmin = false, mailConfigured = false, busyPendingIds = null } = {}
) {
  const displayName = (pending.name && pending.name.trim()) || t('admin.pending_fallback');
  const pendingId = String(pending.id);
  const isBusy = Boolean(busyPendingIds && busyPendingIds.has(pendingId));

  const resendBtn =
    isAdmin && mailConfigured
      ? el(
          'button',
          {
            type: 'button',
            className: 'btn btn--secondary btn--resend-invite status-pending-resend-btn',
            title: t('admin.pending_resend_title_ready'),
            'aria-disabled': isBusy ? 'true' : undefined,
            'aria-busy': isBusy ? 'true' : 'false',
            'aria-label': isBusy
              ? t('admin.pending_resending_aria', { name: displayName })
              : t('admin.pending_resend_aria', { name: displayName }),
            dataset: {
              action: 'resend-pending-invite',
              pendingId,
              pendingLabel: displayName,
            },
          },
          isBusy
            ? el('span', { className: 'spinner', 'aria-hidden': 'true' })
            : svgIcon('mail', 15),
          el('span', { text: isBusy ? t('mail.sending') : t('admin.pending_resend_btn') })
        )
      : null;

  return el(
    'div',
    { className: 'status-member-row status-member-row--pending' },
    el(
      'div',
      { className: 'status-member-row__person' },
      buildAvatar(pending, 'sm', 'pending'),
      el(
        'div',
        { className: 'status-member-row__info' },
        el('span', { className: 'status-member-row__name', text: displayName }),
        el(
          'div',
          { className: 'status-member-row__tags' },
          el('span', { className: 'status-mini-tag', text: t('status.invited') }),
          pending.make_admin
            ? el('span', {
                className: 'status-mini-tag status-mini-tag--admin',
                text: t('admin.pending_will_be_admin'),
              })
            : null
        )
      )
    ),
    el(
      'div',
      { className: 'status-member-row__wishes' },
      el(
        'span',
        { className: 'status-badge status-badge--priority-medium' },
        svgIcon('clock', 13),
        el('span', { text: t('status.waiting_signin') })
      ),
      resendBtn
    )
  );
}

function buildSubgroupBucketCard(
  bucket,
  {
    isSubgroup,
    currency,
    hasOtherSubgroups,
    isAdmin = false,
    mailConfigured = false,
    busyPendingIds = null,
  }
) {
  const missingCount =
    (bucket.active_people_without_wishes_count || 0) + (bucket.pending_member_count || 0);
  const isEmpty = Boolean(bucket.is_empty);

  let healthBadge;
  if (isEmpty) {
    healthBadge = el(
      'span',
      { className: 'status-badge status-badge--priority-medium' },
      svgIcon('alert-circle', 13),
      el('span', { text: t('status.subgroup.empty_badge') })
    );
  } else if (missingCount === 0 && (bucket.active_people_count || 0) > 0) {
    healthBadge = el(
      'span',
      { className: 'status-badge status-badge--available' },
      svgIcon('check-circle', 13),
      el('span', { text: t('status.subgroup.ready_badge') })
    );
  } else {
    healthBadge = el(
      'span',
      { className: 'status-badge status-badge--priority-high' },
      svgIcon('alert-triangle', 13),
      el('span', {
        text: t('status.subgroup.missing_badge', { count: formatNumber(missingCount) }),
      })
    );
  }

  const cardClasses = ['status-subgroup-card'];
  if (isSubgroup && bucket.is_viewer_subgroup) cardClasses.push('status-subgroup-card--mine');
  if (!isSubgroup) cardClasses.push('status-subgroup-card--unassigned');

  const titleText = isSubgroup
    ? bucket.name
    : hasOtherSubgroups
      ? t('status.subgroup.unassigned_title')
      : t('status.subgroup.all_members_title');

  const readinessPct = Math.max(
    0,
    Math.min(100, Number(bucket.wishlist_readiness_percent) || 0)
  );
  const readinessPctText = formatPercent(readinessPct);
  const fillMod =
    readinessPct >= 80
      ? ''
      : readinessPct > 0
        ? ' status-progress-fill--partial'
        : ' status-progress-fill--empty';
  const progressFill = el('div', { className: `status-progress-fill${fillMod}` });
  progressFill.style.width = `${readinessPct}%`;

  const pricedStr =
    bucket.total_wish_count > 0
      ? t('status.subgroup.priced_ratio', {
          priced: formatNumber(bucket.priced_wish_count || 0),
          total: formatNumber(bucket.total_wish_count || 0),
        })
      : t('status.subgroup.no_wishes_yet');

  const avgFormatted =
    bucket.wishlist_average_value_cents != null
      ? formatCurrency(bucket.wishlist_average_value_cents, currency)
      : null;

  const memberRows = [];
  for (const m of bucket.members || []) memberRows.push(buildStatusMemberRow(m));
  for (const mp of bucket.managed_persons || []) memberRows.push(buildStatusManagedPersonRow(mp));
  for (const pm of bucket.pending_members || []) {
    memberRows.push(buildStatusPendingRow(pm, { isAdmin, mailConfigured, busyPendingIds }));
  }

  const footerBtns = [];
  if (isSubgroup) {
    if (isEmpty) {
      footerBtns.push(
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn--secondary',
            dataset: { action: 'status-resolve', missingKind: 'empty_subgroups' },
          },
          svgIcon('users', 15),
          el('span', { text: t('status.subgroup.assign_people') })
        )
      );
    } else {
      footerBtns.push(
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn--secondary',
            dataset: {
              action: 'status-view-subgroup',
              subgroupId: bucket.id,
              isMine: bucket.is_viewer_subgroup ? 'true' : 'false',
            },
          },
          svgIcon('gift', 15),
          el('span', {
            text: bucket.is_viewer_subgroup
              ? t('status.subgroup.open_my_wishlist')
              : t('status.subgroup.view_wishlists'),
          })
        )
      );
      footerBtns.push(
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn--ghost',
            dataset: {
              action: 'add-for-target',
              targetKind: 'subgroup',
              targetId: bucket.id,
              targetName: bucket.name,
            },
          },
          svgIcon('plus', 15),
          el('span', { text: t('status.subgroup.add_shared_wish') })
        )
      );
    }
  } else if (hasOtherSubgroups) {
    footerBtns.push(
      el(
        'button',
        {
          type: 'button',
          className: 'btn btn--secondary',
          dataset: { action: 'status-resolve', missingKind: 'unassigned_people' },
        },
        svgIcon('home', 15),
        el('span', { text: t('status.subgroup.assign_to_family') })
      )
    );
  }

  return el(
    'article',
    {
      className: cardClasses.join(' '),
      dataset: { statusSubgroupId: isSubgroup ? bucket.id : 'unassigned' },
    },
    el(
      'div',
      { className: 'status-subgroup-card__head' },
      el(
        'div',
        { className: 'status-subgroup-card__identity' },
        isSubgroup
          ? buildFamilyAvatar('sm', bucket)
          : el('span', { className: 'avatar avatar--sm', 'aria-hidden': 'true' }, svgIcon('users', 15)),
        el(
          'div',
          { className: 'status-subgroup-card__title-wrap' },
          el(
            'div',
            { className: 'status-subgroup-card__title-row' },
            el('h3', { className: 'status-subgroup-card__title', text: titleText }),
            isSubgroup && bucket.is_viewer_subgroup
              ? el(
                  'span',
                  { className: 'shield-pill' },
                  svgIcon('shield', 12),
                  el('span', { text: t('status.your_family') })
                )
              : null
          ),
          isSubgroup && bucket.description
            ? el('p', { className: 'status-subgroup-card__desc', text: bucket.description })
            : null
        )
      ),
      healthBadge
    ),
    el(
      'div',
      { className: 'status-subgroup-card__metrics' },
      el(
        'div',
        { className: 'status-subgroup-metric' },
        el('span', { className: 'status-subgroup-metric__label', text: t('status.subgroup.metric_people') }),
        el('span', {
          className: 'status-subgroup-metric__value',
          text:
            bucket.pending_member_count > 0
              ? `${formatNumber(bucket.active_people_count || 0)} + ${t('status.subgroup.metric_pending', {
                  count: formatNumber(bucket.pending_member_count),
                })}`
              : formatNumber(bucket.active_people_count || 0),
        })
      ),
      el(
        'div',
        { className: 'status-subgroup-metric' },
        el('span', { className: 'status-subgroup-metric__label', text: t('status.subgroup.metric_wishes') }),
        el('span', {
          className: 'status-subgroup-metric__value',
          text:
            bucket.shared_wish_count > 0
              ? `${formatNumber(bucket.total_wish_count || 0)} (${t('status.subgroup.metric_shared', {
                  count: formatNumber(bucket.shared_wish_count),
                })})`
              : formatNumber(bucket.total_wish_count || 0),
        })
      ),
      el(
        'div',
        { className: 'status-subgroup-metric' },
        el('span', { className: 'status-subgroup-metric__label', text: t('status.subgroup.metric_prices') }),
        el('span', {
          className: 'status-subgroup-metric__value',
          text: avgFormatted
            ? `${pricedStr} · ${t('status.subgroup.metric_avg', { avg: avgFormatted })}`
            : pricedStr,
        })
      )
    ),
    bucket.active_people_count > 0
      ? el(
          'div',
          { className: 'status-progress-block' },
          el(
            'div',
            { className: 'status-progress-block__head' },
            el('span', {
              text: t('status.subgroup.readiness_label', {
                withWishes: formatNumber(bucket.active_people_with_wishes_count || 0),
                active: formatNumber(bucket.active_people_count || 0),
              }),
            }),
            el('span', { className: 'status-progress-block__pct', text: readinessPctText })
          ),
          el(
            'div',
            {
              className: 'status-progress-track',
              role: 'progressbar',
              'aria-label': t('status.subgroup.progress_aria', { name: titleText }),
              'aria-valuemin': '0',
              'aria-valuemax': '100',
              'aria-valuenow': String(readinessPct),
              'aria-valuetext': t('status.subgroup.progress_valuetext', {
                percent: readinessPctText,
                withWishes: formatNumber(bucket.active_people_with_wishes_count || 0),
                active: formatNumber(bucket.active_people_count || 0),
              }),
            },
            progressFill
          )
        )
      : null,
    memberRows.length > 0
      ? el('div', { className: 'status-member-list' }, ...memberRows)
      : el(
          'div',
          { className: 'status-subgroup-card__empty-note' },
          svgIcon('alert-circle', 16),
          el('span', { text: t('status.subgroup.empty_body') })
        ),
    footerBtns.length > 0 ? el('div', { className: 'status-subgroup-card__footer' }, ...footerBtns) : null
  );
}

/**
 * Build the Families, Subgroups & Members Visual Map cards grid (Band 4).
 * @param {object} status
 * @param {{ preserveOrder?: boolean, hasOtherSubgroups?: boolean | null, isAdmin?: boolean, mailConfigured?: boolean, busyPendingIds?: Map<string, unknown> | Set<string> | null }} [opts]
 * @returns {DocumentFragment}
 */
export function buildStatusSubgroupsGrid(
  status,
  {
    preserveOrder = false,
    hasOtherSubgroups = null,
    isAdmin = false,
    mailConfigured = false,
    busyPendingIds = null,
  } = {}
) {
  const frag = document.createDocumentFragment();
  const currency = status?.currency || 'EUR';
  const subgroups = Array.isArray(status?.subgroups) ? status.subgroups : [];
  const unassigned = status?.unassigned || null;
  const effectiveHasOtherSubgroups =
    hasOtherSubgroups !== null ? Boolean(hasOtherSubgroups) : subgroups.length > 0;

  // Show viewer's own family first in default order; respect explicit user sort otherwise
  const orderedSubgroups = preserveOrder
    ? [...subgroups]
    : [...subgroups].sort((a, b) => {
        if (a.is_viewer_subgroup !== b.is_viewer_subgroup) {
          return a.is_viewer_subgroup ? -1 : 1;
        }
        return 0;
      });

  for (const sg of orderedSubgroups) {
    frag.appendChild(
      buildSubgroupBucketCard(sg, {
        isSubgroup: true,
        currency,
        hasOtherSubgroups: effectiveHasOtherSubgroups,
        isAdmin,
        mailConfigured,
        busyPendingIds,
      })
    );
  }

  const hasUnassigned =
    unassigned &&
    ((unassigned.active_people_count || 0) > 0 ||
      (unassigned.pending_member_count || 0) > 0 ||
      (unassigned.total_wish_count || 0) > 0);

  if (hasUnassigned) {
    frag.appendChild(
      buildSubgroupBucketCard(unassigned, {
        isSubgroup: false,
        currency,
        hasOtherSubgroups: effectiveHasOtherSubgroups,
        isAdmin,
        mailConfigured,
        busyPendingIds,
      })
    );
  }

  return frag;
}

/**
 * Build the Circle Snapshot 4-tile aggregated KPI strip (Band 5).
 * Explicitly shows catalog wish prices only — NEVER individual budgets.
 * @param {object} status
 * @returns {DocumentFragment}
 */
export function buildStatusKpiGrid(status) {
  const frag = document.createDocumentFragment();
  const totals = status?.totals || {};
  const currency = status?.currency || 'EUR';

  const avgPrice =
    totals.wishlist_average_value_cents != null
      ? formatCurrency(totals.wishlist_average_value_cents, currency)
      : '—';
  const formattedRange = formatCurrencyRange(
    totals.wishlist_min_price_cents,
    totals.wishlist_max_price_cents,
    currency
  );
  const rangeText = formattedRange ? ` · ${formattedRange}` : '';

  const subgroupCount = totals.subgroup_count || 0;
  const emptySubgroups = totals.empty_subgroup_count || 0;

  const tiles = [
    {
      id: 'kpi-people',
      label: t('status.kpi.people_label'),
      icon: 'users',
      value: formatNumber(totals.active_people_count || 0),
      meta: t('status.kpi.people_meta', {
        signedIn: formatNumber(totals.member_count || 0),
        nologin: formatNumber(totals.managed_person_count || 0),
        pending: formatNumber(totals.pending_member_count || 0),
      }),
    },
    {
      id: 'kpi-subgroups',
      label: t('status.kpi.families_label'),
      icon: 'home',
      value: formatNumber(subgroupCount),
      meta:
        subgroupCount === 0
          ? t('status.kpi.families_none')
          : t('status.kpi.families_meta', {
              active: formatNumber(Math.max(0, subgroupCount - emptySubgroups)),
              empty: formatNumber(emptySubgroups),
              unassigned: formatNumber(totals.unassigned_active_people_count || 0),
            }),
    },
    {
      id: 'kpi-wishes',
      label: t('status.kpi.wishes_label'),
      icon: 'gift',
      value: formatNumber(totals.total_wish_count || 0),
      meta: t('status.kpi.wishes_meta', {
        personal: formatNumber((totals.member_wish_count || 0) + (totals.managed_person_wish_count || 0)),
        shared: formatNumber(totals.shared_wish_count || 0),
      }),
    },
    {
      id: 'kpi-catalog-prices',
      label: t('status.kpi.avg_price_label'),
      icon: 'sparkles',
      value: avgPrice,
      meta: t('status.kpi.avg_price_meta', {
        priced: formatNumber(totals.priced_wish_count || 0),
        total: formatNumber(totals.total_wish_count || 0),
        range: rangeText,
      }),
    },
  ];

  for (const tile of tiles) {
    frag.appendChild(
      el(
        'article',
        { className: 'status-kpi-card', id: tile.id },
        el(
          'div',
          { className: 'status-kpi-card__head' },
          el('span', { className: 'status-kpi-card__label', text: tile.label }),
          el('span', { className: 'status-kpi-card__icon', 'aria-hidden': 'true' }, svgIcon(tile.icon, 16))
        ),
        el('p', { className: 'status-kpi-card__value', text: tile.value }),
        el('p', { className: 'status-kpi-card__meta', text: tile.meta })
      )
    );
  }

  return frag;
}


