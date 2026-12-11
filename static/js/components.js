/**
 * Pure XSS-Safe DOM Component Builders — A Present For All
 *
 * Security invariant: All dynamic DOM nodes are constructed via createElement /
 * createElementNS with textContent, and all URLs assigned to href/src are
 * strictly validated to be http:// or https://.
 */

const SVG_NS = 'http://www.w3.org/2000/svg';

const CURRENCY_SYMBOLS = Object.freeze({
  EUR: '€',
  USD: '$',
  GBP: '£',
});

/* ==========================================================================
   Currency & Price Helpers
   ========================================================================== */

/**
 * Return display symbol for a 3-letter currency code.
 * @param {string | null | undefined} code
 * @returns {string}
 */
export function currencySymbol(code) {
  const normalized = typeof code === 'string' ? code.trim().toUpperCase() : 'EUR';
  return Object.hasOwn(CURRENCY_SYMBOLS, normalized) ? CURRENCY_SYMBOLS[normalized] : '€';
}

/**
 * Format integer cents into a clean currency string (e.g. "€49.99").
 * @param {number | null | undefined} cents
 * @param {string} [currency]
 * @returns {string | null}
 */
export function formatCents(cents, currency = 'EUR') {
  if (typeof cents !== 'number' || !Number.isFinite(cents)) return null;
  const sym = currencySymbol(currency);
  const absFormatted = (Math.abs(cents) / 100).toFixed(2);
  return cents < 0 ? `-${sym}${absFormatted}` : `${sym}${absFormatted}`;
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
 * Parse a user-entered price string (e.g. "49.99", "49,99", "€50") into integer cents.
 * Empty string returns { ok: true, value: null }.
 * @param {string | null | undefined} raw
 * @returns {{ ok: true, value: number | null } | { ok: false, error: string }}
 */
export function parsePriceToCents(raw) {
  if (raw == null) return { ok: true, value: null };
  let cleaned = String(raw).trim();
  if (!cleaned) return { ok: true, value: null };

  // Strip leading currency symbols and spaces
  cleaned = cleaned.replace(/^[€$£\s]+/, '').trim();
  // Support European decimal comma when no dot is present
  if (cleaned.includes(',') && !cleaned.includes('.')) {
    cleaned = cleaned.replace(',', '.');
  } else {
    cleaned = cleaned.replace(/,/g, '');
  }

  if (!/^\d+(\.\d{1,2})?$/.test(cleaned)) {
    return {
      ok: false,
      error: 'Please enter a valid non-negative amount with up to 2 decimals (e.g. 49.99).',
    };
  }

  const parsed = Number(cleaned);
  if (!Number.isFinite(parsed) || parsed < 0 || parsed > 1_000_000) {
    return {
      ok: false,
      error: 'Please enter an amount between 0 and 1,000,000.',
    };
  }

  return { ok: true, value: Math.round(parsed * 100) };
}

/* ==========================================================================
   URL & Text Helpers
   ========================================================================== */

/**
 * Validate and normalize an HTTP(S) URL. Returns null for empty or unsafe URLs.
 * @param {string | null | undefined} raw
 * @returns {string | null}
 */
export function sanitizeHttpUrl(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.href;
    }
    return null;
  } catch {
    return null;
  }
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
    return 'store';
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
  const match = title.trim().match(/[A-Za-z0-9]/);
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
      add('line', { x1: 5, y1: 12, x2: 19, y2: 12 });
      add('polyline', { points: '12 5 19 12 12 19' });
      break;
    case 'sparkles':
      add('path', { d: 'M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8L12 3z' });
      add('path', { d: 'M19 3v3M20.5 4.5h-3' });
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
 * @param {HTMLElement} container
 * @param {string | null | undefined} name
 * @param {string | null | undefined} avatarUrl
 */
export function populateAvatar(container, name, avatarUrl) {
  container.replaceChildren();
  const safeUrl = sanitizeHttpUrl(avatarUrl);
  const initials = getInitials(name);

  if (safeUrl) {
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
    return el('span', { className: 'price-badge price-badge--muted', text: 'No price set' });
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
  const hint = safeStoreUrl ? formatDomain(safeStoreUrl) : 'Wishlist item';
  return el(
    'div',
    { className: 'present-card__monogram' },
    el('span', { className: 'present-card__monogram-letter', 'aria-hidden': 'true', text: getMonogramChar(title) }),
    el('span', { className: 'present-card__monogram-hint', text: hint })
  );
}

/**
 * Build present media area with safe image + automatic monogram fallback on error.
 * @param {object} present
 * @param {string | null} safeStoreUrl
 * @returns {HTMLElement}
 */
function buildPresentMedia(present, safeStoreUrl) {
  const wrapper = el('div', { className: 'present-card__media' });
  const safeImg = sanitizeHttpUrl(present.image_url);

  if (safeImg) {
    const img = el('img', {
      className: 'present-card__img',
      src: safeImg,
      alt: present.name || 'Gift photo',
      loading: 'lazy',
      referrerpolicy: 'no-referrer',
    });
    img.addEventListener('error', () => {
      wrapper.replaceChildren(buildMonogram(present.name, safeStoreUrl));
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
      'aria-label': `View store at ${domain} (opens in new tab)`,
    },
    el('span', { text: `View store (${domain}) ↗` })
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
        el('span', { text: customLabel || 'Over budget' })
      );
    case 'near_limit':
      return el(
        'span',
        { className: 'status-badge status-badge--near-limit' },
        svgIcon('alert-circle', 14),
        el('span', { text: customLabel || 'Near limit' })
      );
    case 'on_track':
      return el(
        'span',
        { className: 'status-badge status-badge--on-track' },
        svgIcon('check-circle', 14),
        el('span', { text: customLabel || 'On track' })
      );
    default:
      return el(
        'span',
        { className: 'status-badge status-badge--neutral' },
        svgIcon('wallet', 14),
        el('span', { text: customLabel || 'No cap' })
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
      ? `${formatCents(Math.abs(remainingCents), currency)} over budget`
      : `${formatCents(remainingCents, currency)} remaining`;

  const valueText = `${formatCents(safeCommitted, currency)} of ${formatCents(safeBudget, currency)} used (${formatCents(safePurchased, currency)} purchased, ${formatCents(toBuyCents, currency)} to buy), ${tailText}`;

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
          el('span', { text: `Purchased (${formatCents(safePurchased, currency)})` })
        ),
        el(
          'span',
          { className: 'budget-progress__legend-item' },
          el('span', { className: cSwatchCls }),
          el('span', { text: `To buy (${formatCents(toBuyCents, currency)})` })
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
    const buyerName = present.claimed_by_name || 'someone in your circle';
    if (present.purchased === true) {
      statusItems.push(
        el(
          'span',
          { className: 'status-badge status-badge--purchased' },
          svgIcon('check-circle', 14),
          el('span', { text: `Purchased by ${buyerName}` })
        )
      );
    } else if (present.claimed_by_name || present.claimed_by_id) {
      statusItems.push(
        el(
          'span',
          { className: 'status-badge status-badge--other' },
          svgIcon('gift', 14),
          el('span', { text: `Claimed by ${buyerName}` })
        )
      );
    } else {
      statusItems.push(
        el(
          'span',
          { className: 'status-badge status-badge--neutral' },
          el('span', { text: 'Available — not claimed yet' })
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

  body.appendChild(el('h3', { className: 'present-card__title', text: present.name || 'Untitled wish' }));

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
    el('span', { text: 'Edit' })
  );

  const deleteBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn--danger-outline',
      dataset: { action: 'delete-present', presentId: present.id },
    },
    svgIcon('trash', 15),
    el('span', { text: 'Delete' })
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
      el('span', { text: 'All' }),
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
        el('span', { text: sg.name || 'Family' }),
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
        el('span', { text: person.name || 'Person' }),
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
        el('span', { text: entry.user?.name || 'Member' }),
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
          el('span', { text: 'Purchased by you' })
        )
      );
    } else {
      statusRow.appendChild(
        el(
          'span',
          { className: 'status-badge status-badge--mine' },
          svgIcon('bag', 14),
          el('span', { text: "You're buying this" })
        )
      );
    }
  } else if (claimedByOther) {
    const buyerName = present.claimed_by_name || 'someone in your circle';
    statusRow.appendChild(
      el(
        'span',
        { className: 'status-badge status-badge--other' },
        svgIcon('lock', 14),
        el('span', { text: `Claimed by ${buyerName}` })
      )
    );
  } else {
    statusRow.appendChild(
      el(
        'span',
        { className: 'status-badge status-badge--available' },
        svgIcon('check-circle', 14),
        el('span', { text: 'Available' })
      )
    );
  }

  const priceBadge = buildPriceBadge(present.price_cents, currency);
  if (priceBadge) {
    statusRow.appendChild(priceBadge);
  }

  body.appendChild(statusRow);
  body.appendChild(el('h3', { className: 'present-card__title', text: present.name || 'Untitled wish' }));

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
        el('span', { text: isBusy ? 'Updating…' : 'Release' })
      )
    );
    footer.appendChild(
      el('span', {
        className: 'present-card__claim-note present-card__claim-note--mine',
        text: 'Saved in your Shopping & Budgets list',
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
        el('span', { text: 'Already claimed' })
      )
    );
    const buyerName = present.claimed_by_name || 'Another member';
    footer.appendChild(
      el('span', {
        className: 'present-card__claim-note',
        text: `${buyerName} has this covered — no duplicate needed`,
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
        el('span', { text: isBusy ? 'Claiming…' : "I'll buy this" })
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
          el('span', { text: 'Edit' })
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
          el('span', { text: 'Remove' })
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
 * @param {object | null} subgroupBudget
 * @returns {HTMLElement}
 */
export function buildSubgroupWishlistSection(entry, busyIds, currency = 'EUR') {
  const sg = entry.subgroup || entry;
  const presents = Array.isArray(entry.presents) ? entry.presents : [];
  const availableCount = presents.filter((p) => !p.claimed_by_id && !p.claimed_by_me).length;

  const section = el('section', {
    className: 'recipient-section',
    'aria-label': `Shared wishes for ${sg.name}`,
  });

  const badges = el('div', { className: 'recipient-header__badges' });
  badges.appendChild(
    el('span', { className: 'recipient-badge recipient-badge--family' }, svgIcon('home', 12), el('span', { text: 'Shared family gifts' }))
  );

  const mainInfo = el(
    'div',
    { className: 'recipient-header__main' },
    el('h3', { className: 'recipient-header__name', text: `Shared for ${sg.name}` }),
    sg.description ? el('p', { className: 'recipient-header__note', text: sg.description }) : null,
    badges
  );

  const actions = el(
    'div',
    { className: 'recipient-header__actions' },
    el('span', {
      className: 'recipient-header__meta',
      text: presents.length === 0 ? 'No shared wishes yet' : `${availableCount} of ${presents.length} available`,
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
      el('span', { text: 'Add gift for this family' })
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
          text: `No shared gifts added for ${sg.name} yet. Anyone in the circle can suggest a shared household gift.`,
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
    'aria-label': `${person.name}'s wishlist`,
  });

  const badges = el('div', { className: 'recipient-header__badges' });
  badges.appendChild(
    el(
      'span',
      { className: 'recipient-badge recipient-badge--nologin' },
      svgIcon('user', 12),
      el('span', { text: 'No login · managed' })
    )
  );
  if (person.subgroup_name) {
    badges.appendChild(
      el('span', { className: 'recipient-badge recipient-badge--family' }, svgIcon('home', 12), el('span', { text: person.subgroup_name }))
    );
  }
  if (person.email) {
    badges.appendChild(
      el('span', { className: 'recipient-badge recipient-badge--email' }, svgIcon('mail', 12), el('span', { text: person.email }))
    );
  }

  const mainInfo = el(
    'div',
    { className: 'recipient-header__main' },
    el('h3', { className: 'recipient-header__name', text: `${person.name}'s Wishlist` }),
    person.notes ? el('p', { className: 'recipient-header__note', text: person.notes }) : null,
    badges,
    el('p', {
      className: 'recipient-header__helper',
      text: 'Managed profile — claims visible to signed-in members to prevent duplicates.',
    })
  );

  const actions = el(
    'div',
    { className: 'recipient-header__actions' },
    el('span', {
      className: 'recipient-header__meta',
      text: presents.length === 0 ? 'No wishes added yet' : `${availableCount} of ${presents.length} available`,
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
      el('span', { text: `Add gift for ${person.name}` })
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
          text: `No gifts added for ${person.name} yet. Click “Add gift for ${person.name}” above to add ideas everyone can coordinate on.`,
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
  const user = entry.user || { id: '', name: 'Member' };
  const presents = Array.isArray(entry.presents) ? entry.presents : [];
  const availableCount = presents.filter((p) => !p.claimed_by_id && !p.claimed_by_me).length;

  const section = el('section', {
    className: 'recipient-section',
    'aria-label': `${user.name}'s wishlist`,
  });

  const badges = el('div', { className: 'recipient-header__badges' });
  const subgroupName = user.subgroup_name || subgroupNameFallback;
  if (subgroupName) {
    badges.appendChild(
      el('span', { className: 'recipient-badge recipient-badge--family' }, svgIcon('home', 12), el('span', { text: subgroupName }))
    );
  }

  const mainInfo = el(
    'div',
    { className: 'recipient-header__main' },
    el('h3', { className: 'recipient-header__name', text: `${user.name}'s Wishlist` }),
    badges.childNodes.length > 0 ? badges : null
  );

  const actions = el(
    'div',
    { className: 'recipient-header__actions' },
    el('span', {
      className: 'recipient-header__meta',
      text:
        presents.length === 0
          ? 'No wishes added yet'
          : `${availableCount} of ${presents.length} available`,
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
              userName: user.name || 'Member',
            },
          },
          svgIcon('plus', 15),
          el('span', { text: 'Add Wish' })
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
            ? `${user.name} hasn't added any wishes to this circle yet. As an admin, you can click “+ Add Wish” above to add one for them.`
            : `${user.name} hasn't added any wishes to this circle yet.`,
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
  const hasTotalCap = typeof budget?.total_budget_cents === 'number' && Number.isFinite(budget.total_budget_cents);
  const hasAnySubgroupCap = subgroupEntries.some(
    (s) => typeof s.budget_cents === 'number' && Number.isFinite(s.budget_cents)
  );

  const committedCents = typeof budget?.total_committed_cents === 'number' ? budget.total_committed_cents : 0;
  const purchasedCents = typeof budget?.total_purchased_cents === 'number' ? budget.total_purchased_cents : 0;
  const unpricedCount =
    budget?.unpriced_item_count ?? budget?.unpriced_claimed_count ?? 0;

  if (!hasTotalCap && !hasAnySubgroupCap) {
    const copy = el(
      'div',
      { className: 'budget-empty__copy' },
      el('p', { className: 'budget-empty__title', text: 'Set a total or per-family budget to stay on track' }),
      el('p', {
        className: 'budget-empty__text',
        text:
          committedCents > 0
            ? `You currently have ${formatCents(committedCents, currency)} committed (${formatCents(purchasedCents, currency)} purchased). Add optional private caps any time.`
            : 'Keep track of your total spend and per-family limits privately. Only you can ever see your budgets.',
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
      el('span', { text: 'Set my budgets' })
    );

    frag.appendChild(el('div', { className: 'budget-empty' }, copy, cta));
    if (unpricedCount > 0) {
      frag.appendChild(
        el('p', {
          className: 'budget-unpriced-note',
          text: `${unpricedCount} claimed ${unpricedCount === 1 ? 'gift has' : 'gifts have'} no price set yet.`,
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
      el('span', { className: 'budget-metric__label', text: 'Committed' }),
      el('span', { className: 'budget-metric__value', text: formatCents(committedCents, currency) })
    ),
    el(
      'div',
      { className: 'budget-metric' },
      el('span', { className: 'budget-metric__label', text: 'Purchased' }),
      el('span', { className: 'budget-metric__value', text: formatCents(purchasedCents, currency) })
    ),
    el(
      'div',
      { className: 'budget-metric' },
      el('span', { className: 'budget-metric__label', text: 'Total Budget' }),
      el('span', {
        className: 'budget-metric__value',
        text: hasTotalCap ? formatCents(budget.total_budget_cents, currency) : 'No total cap',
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
      statusLabel = `Over budget · ${formatCents(Math.abs(remainingCents), currency)} over`;
    } else if (status === 'near_limit') {
      statusLabel = `Near limit · ${formatCents(remainingCents, currency)} remaining`;
    } else {
      statusLabel = `On track · ${formatCents(remainingCents, currency)} remaining`;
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
        ariaLabel: 'Total gift budget progress',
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
        text: `Includes ${unpricedCount} claimed ${unpricedCount === 1 ? 'gift' : 'gifts'} without a price set.`,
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

  // Show cards if budget has subgroup breakdown entries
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
    const name = sg.subgroup_name || sg.name || 'Family';
    const budgetCents = typeof sg.budget_cents === 'number' && Number.isFinite(sg.budget_cents) ? sg.budget_cents : null;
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
        : `${formatCents(committedCents, currency)} committed · No budget set`;
    card.appendChild(el('p', { className: 'budget-subgroup-card__figures', text: figureText }));

    if (budgetCents !== null) {
      card.appendChild(
        buildProgressBar({
          committedCents,
          purchasedCents,
          budgetCents,
          status,
          currency,
          ariaLabel: `${name} budget progress`,
          showLegend: false,
        })
      );
    }

    const footParts = [];
    if (remainingCents !== null) {
      footParts.push(
        remainingCents < 0
          ? `${formatCents(Math.abs(remainingCents), currency)} over budget`
          : `${formatCents(remainingCents, currency)} remaining`
      );
    }
    footParts.push(`Purchased: ${formatCents(purchasedCents, currency)}`);

    const foot = el(
      'div',
      { className: 'budget-subgroup-card__foot' },
      el('span', { text: footParts.join(' · ') }),
      unpriced > 0
        ? el('span', { text: `+${unpriced} unpriced` })
        : null
    );
    card.appendChild(foot);
    frag.appendChild(card);
  }

  // Individual / Unassigned spend card (only when any spend or unpriced gift falls outside subgroups)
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
          el('h3', { className: 'budget-subgroup-card__title', text: 'Individual / Unassigned' }),
          el('span', { className: 'status-badge status-badge--neutral' }, svgIcon('user', 14), el('span', { text: 'Individual' }))
        )
      );
      card.appendChild(
        el('p', {
          className: 'budget-subgroup-card__figures',
          text: `${formatCents(uCommitted, currency)} committed`,
        })
      );
      card.appendChild(
        el(
          'div',
          { className: 'budget-subgroup-card__foot' },
          el('span', { text: `Purchased: ${formatCents(uPurchased, currency)}` }),
          uUnpriced > 0 ? el('span', { text: `+${uUnpriced} unpriced` }) : null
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

  // Thumbnail or monogram
  const thumb = el('div', { className: 'buying-item__thumb' });
  if (safeImg) {
    const img = el('img', {
      className: 'buying-item__img',
      src: safeImg,
      alt: item.name || 'Gift photo',
      loading: 'lazy',
      referrerpolicy: 'no-referrer',
    });
    img.addEventListener('error', () => {
      thumb.replaceChildren(
        el('span', {
          className: 'present-card__monogram-letter',
          'aria-hidden': 'true',
          text: getMonogramChar(item.name),
        })
      );
    });
    thumb.appendChild(img);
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
  const recipientName = item.target_name || item.recipient_name || 'Member';

  let recipientAvatar;
  let recipientLabel;
  if (targetKind === 'subgroup') {
    recipientAvatar = buildFamilyAvatar('sm');
    recipientLabel = `For ${recipientName} · Shared`;
  } else if (targetKind === 'managed_person') {
    recipientAvatar = buildAvatar({ name: recipientName }, 'sm', 'nologin');
    recipientLabel = `For ${recipientName} · No login`;
  } else {
    recipientAvatar = buildAvatar({ name: recipientName, avatar_url: item.recipient_avatar_url }, 'sm');
    recipientLabel = `For ${recipientName}`;
  }

  metaRow.appendChild(
    el('span', { className: 'buying-item__recipient' }, recipientAvatar, el('span', { text: recipientLabel }))
  );

  if (item.subgroup_name && targetKind !== 'subgroup') {
    metaRow.appendChild(
      el('span', { className: 'recipient-badge recipient-badge--family' }, svgIcon('home', 12), el('span', { text: item.subgroup_name }))
    );
  }

  metaRow.appendChild(buildPriceBadge(item.price_cents, currency, { showMutedUnset: true }));
  content.appendChild(metaRow);

  content.appendChild(el('h3', { className: 'buying-item__title', text: item.name || 'Untitled wish' }));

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
    el('span', { text: purchased ? 'Purchased' : 'Mark as Purchased' })
  );

  const releaseBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn--secondary',
      disabled: isBusy,
      dataset: { action: 'unclaim', presentId: item.id },
    },
    el('span', { text: 'Release claim' })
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
        text: 'No people assigned yet — use the family selector below to add members or children.',
      })
    );
  } else {
    for (const m of assignedMembers) {
      membersBox.appendChild(
        el('span', { className: 'member-chip' }, buildAvatar(m, 'sm'), el('span', { text: m.name || 'Member' }))
      );
    }
    for (const p of assignedPersons) {
      membersBox.appendChild(
        el(
          'span',
          { className: 'member-chip' },
          buildAvatar(p, 'sm', 'nologin'),
          el('span', { text: `${p.name || 'Person'} · No login` })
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
      el('span', { text: 'Add shared gift' })
    ),
    el(
      'button',
      {
        type: 'button',
        className: 'btn btn--ghost',
        dataset: { action: 'edit-subgroup', subgroupId: subgroup.id },
      },
      svgIcon('edit', 15),
      el('span', { text: 'Edit' })
    ),
    el(
      'button',
      {
        type: 'button',
        className: 'btn btn--danger-outline',
        dataset: { action: 'delete-subgroup', subgroupId: subgroup.id },
      },
      svgIcon('trash', 15),
      el('span', { text: 'Delete' })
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
    'aria-label': `Family or subgroup for ${personName}`,
    dataset: {
      action: 'assign-subgroup',
      targetKind,
      targetId,
    },
  });

  select.appendChild(
    el('option', {
      value: '',
      text: 'No family / Individual',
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
        text: isBlockedOwnSubgroup ? `${sg.name} (they must join themselves)` : sg.name,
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

    const nameRow = el(
      'div',
      { className: 'person-row__name-row' },
      el('span', { className: 'person-row__name', text: isMe ? `${member.name} (You)` : member.name || 'Member' })
    );

    if (memberIsCreator) {
      nameRow.appendChild(
        el('span', { className: 'role-badge role-badge--creator', text: 'Creator' })
      );
    } else if (memberIsAdmin) {
      nameRow.appendChild(
        el('span', { className: 'role-badge role-badge--admin', text: 'Admin' })
      );
    }

    if (member.contact_email) {
      nameRow.appendChild(
        el(
          'span',
          { className: 'recipient-badge recipient-badge--email' },
          svgIcon('mail', 12),
          el('span', { text: `Contact: ${member.contact_email}` })
        )
      );
    }

    const subText = member.email
      ? `Google account: ${member.email}`
      : 'Signed-in member';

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
        personName: member.name || 'Member',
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
            el('span', { text: member.contact_email ? 'Edit email' : 'Add email' })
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
            el('span', { text: memberIsAdmin ? 'Remove Admin' : 'Make Admin' })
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
        el('h3', { className: 'people-group__title', text: 'Signed-In Members' }),
        el('span', {
          className: 'section-head__count',
          text: `${members.length} ${members.length === 1 ? 'member' : 'members'}`,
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
          text: 'No non-login people added yet. Add children or relatives who won’t sign in so everyone can coordinate their gifts together.',
        })
      )
    );
  } else {
    for (const person of managedPersons) {
      const nameRow = el(
        'div',
        { className: 'person-row__name-row' },
        el('span', { className: 'person-row__name', text: person.name || 'Person' }),
        el('span', { className: 'recipient-badge recipient-badge--nologin', text: 'No login' }),
        person.email
          ? el('span', { className: 'recipient-badge recipient-badge--email' }, svgIcon('mail', 12), el('span', { text: person.email }))
          : el('span', { className: 'recipient-badge', text: 'No email' })
      );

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
          el('span', { text: 'Add gift' })
        ),
        person.email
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
              el('span', { text: 'Email Invite' })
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
          el('span', { text: 'Edit' })
        ),
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn--danger-outline',
            dataset: { action: 'delete-managed-person', personId: person.id },
          },
          svgIcon('trash', 15),
          el('span', { text: 'Delete' })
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
          personName: person.name || 'Person',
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
        el('h3', { className: 'people-group__title', text: 'People Without Login (e.g., Children)' }),
        el('span', {
          className: 'section-head__count',
          text: `${managedPersons.length} ${managedPersons.length === 1 ? 'person' : 'people'}`,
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
    const displayName = (pm.name && pm.name.trim()) || pm.email || 'Pending member';
    const nameRow = el(
      'div',
      { className: 'person-row__name-row' },
      el('span', { className: 'person-row__name', text: displayName }),
      el(
        'span',
        { className: 'recipient-badge recipient-badge--nologin' },
        svgIcon('clock', 12),
        el('span', { text: 'Waiting for sign-in' })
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
        el('span', { className: 'role-badge role-badge--admin', text: 'Will join as Admin' })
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
            el('span', { text: 'Remove' })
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
    const label = isMe ? `${member.name} (You)` : member.name;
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
        el('span', { text: `${person.name} (No login)` })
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
    el('span', { text: 'Delete Circle…' })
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
    { label: 'Members', value: Number(preview?.member_count) || 0 },
    { label: 'Non-Login People', value: Number(preview?.managed_person_count) || 0 },
    { label: 'Families / Subgroups', value: Number(preview?.subgroup_count) || 0 },
    { label: 'Total Wishes', value: Number(preview?.present_count) || 0 },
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
    message =
      `You have ${myClaims} active gift ${myClaims === 1 ? 'commitment' : 'commitments'} for others, ` +
      `and ${otherClaims} ${otherClaims === 1 ? 'gift' : 'gifts'} for other members/kids ` +
      `${otherClaims === 1 ? 'is' : 'are'} currently claimed.`;
  } else if (myClaims > 0) {
    message =
      `You have ${myClaims} active gift ${myClaims === 1 ? 'commitment' : 'commitments'} for others in this circle. ` +
      `Deleting the circle will permanently remove those shopping commitments.`;
  } else {
    message =
      `${otherClaims} ${otherClaims === 1 ? 'gift' : 'gifts'} for other members/kids ` +
      `${otherClaims === 1 ? 'is' : 'are'} currently claimed in this circle. ` +
      `Deleting the circle will permanently remove those active claims.`;
  }

  const frag = document.createDocumentFragment();
  frag.appendChild(
    el('span', { className: 'delete-group-warning__icon', 'aria-hidden': 'true' }, svgIcon('alert-triangle', 18))
  );
  frag.appendChild(
    el(
      'div',
      { className: 'delete-group-warning__body' },
      el('p', { className: 'delete-group-warning__title', text: 'Active gift commitments in this circle' }),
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

const MAIL_EVENT_LABELS = Object.freeze({
  circle_invite: 'Circle Invite',
  shopping_list_summary: 'Shopping List',
  wishlist_reminder: 'Wishlist Reminder',
  test_email: 'Test Email',
  member_joined: 'New Member Joined',
  wish_added: 'New Wish Added',
  claimed_wish_edited: 'Claimed Wish Updated',
  claimed_wish_removed: 'Claimed Wish Removed',
  claim_released: 'Wish Released',
  group_deleted: 'Circle Closed',
});

/**
 * Map a snake_case MailEventKind value to a warm human-readable label.
 * @param {string | null | undefined} kind
 * @returns {string}
 */
export function formatMailEventLabel(kind) {
  if (typeof kind !== 'string' || !kind.trim()) return 'Email';
  const normalized = kind.trim().toLowerCase();
  if (Object.hasOwn(MAIL_EVENT_LABELS, normalized)) {
    return MAIL_EVENT_LABELS[normalized];
  }
  return normalized
    .split('_')
    .filter(Boolean)
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(' ');
}

function formatActivityTimestamp(isoString) {
  if (!isoString) return '';
  try {
    const date = new Date(isoString);
    if (Number.isNaN(date.getTime())) return '';
    return date.toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return '';
  }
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
        text: 'No email activity yet. Invites you send, shopping list exports, and notifications delivered to you will appear here.',
      })
    );
    return frag;
  }

  for (const entry of activity) {
    if (!entry || typeof entry !== 'object') continue;
    const eventLabel = formatMailEventLabel(entry.event_kind);
    const directionLabel = entry.direction === 'delivered_to_me' ? 'Received' : 'Sent';
    const rawStatus = String(entry.status || '').toLowerCase();

    let statusClass = 'status-badge status-badge--neutral';
    let statusIcon = 'mail';
    let statusLabel = 'Skipped';
    if (rawStatus === 'sent') {
      statusClass = 'status-badge status-badge--on-track';
      statusIcon = 'check-circle';
      statusLabel = 'Delivered';
    } else if (rawStatus === 'failed') {
      statusClass = 'status-badge status-badge--over-budget';
      statusIcon = 'alert-triangle';
      statusLabel = 'Failed';
    } else if (rawStatus === 'skipped_disabled') {
      statusClass = 'status-badge status-badge--near-limit';
      statusIcon = 'alert-circle';
      statusLabel = 'Disabled';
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
      metaParts.push(el('span', { text: `To: ${recipientDisplay}` }));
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
 * Build quick-pick buttons for non-login managed persons who have an optional email.
 * @param {Array<{ id: string, name: string, email?: string | null }>} managedPersons
 * @returns {DocumentFragment}
 */
export function buildInviteQuickPicks(managedPersons = []) {
  const frag = document.createDocumentFragment();
  for (const person of managedPersons) {
    const email = String(person?.email || '').trim();
    if (!email) continue;
    const name = String(person?.name || 'Contact').trim();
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

function truncateSvgLabel(text, maxChars = 22) {
  const s = String(text || '').trim();
  if (s.length <= maxChars) return s;
  return `${s.slice(0, maxChars - 1)}…`;
}

function resolveMissingActionCtaLabel(action, { isAdmin, mailConfigured }) {
  const firstTarget = Array.isArray(action.affected_targets) ? action.affected_targets[0] : null;
  switch (action.kind) {
    case 'group_needs_members':
      return mailConfigured ? 'Invite family & friends' : 'Copy invite code';
    case 'viewer_missing_wishes':
      return 'Add your first wish';
    case 'members_missing_wishes':
      if (isAdmin && mailConfigured) return 'Send wishlist reminder';
      if (isAdmin && firstTarget) return `Add wish for ${firstTarget.name}`;
      return 'View in Group Wishlists';
    case 'managed_persons_missing_wishes':
      return firstTarget ? `Add wish for ${firstTarget.name}` : 'Add a wish';
    case 'pending_members_waiting':
      return 'Review pending members';
    case 'empty_subgroups':
      return 'Assign members';
    case 'subgroups_missing_wishes':
      return firstTarget ? `Add shared wish for ${firstTarget.name}` : 'View Group Wishlists';
    case 'unclaimed_others_wishes':
      return 'Browse open wishes';
    case 'unassigned_people':
      return 'Assign to a family';
    case 'viewer_wishes_missing_price':
      return 'Add prices to your wishes';
    case 'others_wishes_missing_price':
      return 'View Group Wishlists';
    default:
      return 'Take action';
  }
}

/**
 * Build the Missing Actions Priority Spotlight cards (or calm All Caught Up celebration).
 * @param {object} status
 * @param {{ isAdmin: boolean, mailConfigured: boolean }} opts
 * @returns {DocumentFragment}
 */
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
            text: 'All caught up — your circle is ready!',
          }),
          el('p', {
            className: 'status-all-clear__desc',
            text: 'Every person has wishlist ideas, subgroups are organized, and there are no pending gaps right now.',
          })
        )
      )
    );
    return frag;
  }

  for (const action of actions) {
    const severity = String(action.severity || 'medium');
    const severityLabel =
      severity === 'high' ? 'Action needed' : severity === 'low' ? 'Optional polish' : 'Needs attention';
    const severityIcon =
      severity === 'high' ? 'alert-triangle' : severity === 'low' ? 'sparkles' : 'alert-circle';
    const badgeClass = `status-badge status-badge--priority-${severity}`;

    const targets = Array.isArray(action.affected_targets) ? action.affected_targets : [];
    const visibleTargets = targets.slice(0, 4);
    const overflowCount = Math.max(0, targets.length - visibleTargets.length);

    let targetsNode = null;
    if (visibleTargets.length > 0) {
      const chips = visibleTargets.map((t) =>
        el(
          'span',
          { className: 'status-target-chip' },
          el('span', { text: t.name }),
          t.subgroup_name
            ? el('span', { className: 'status-target-chip__meta', text: `· ${t.subgroup_name}` })
            : null
        )
      );
      if (overflowCount > 0) {
        chips.push(el('span', { className: 'status-target-chip', text: `+${overflowCount} more` }));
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
          text: `${action.count} ${action.count === 1 ? 'item' : 'items'}`,
        })
      ),
      el('h3', { className: 'status-action-card__title', text: action.title }),
      el('p', { className: 'status-action-card__desc', text: action.description }),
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
              targetName: firstTarget?.name || '',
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
 * Build a single editorial radial SVG donut gauge card.
 * @param {object} opts
 * @returns {HTMLElement}
 */
function buildDonutGaugeCard({
  id,
  title,
  percent,
  centerValue,
  centerSub,
  accentColor,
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
    // Outer & inner editorial paper guide rings
    svgEl('circle', {
      cx: '70',
      cy: '70',
      r: '59',
      fill: 'none',
      stroke: '#E6DFD3',
      'stroke-width': '1',
    }),
    svgEl('circle', {
      cx: '70',
      cy: '70',
      r: '45',
      fill: 'none',
      stroke: '#E6DFD3',
      'stroke-width': '1',
    }),
    // Background track
    svgEl('circle', {
      cx: '70',
      cy: '70',
      r: String(radius),
      fill: 'none',
      stroke: '#F3EDE3',
      'stroke-width': '14',
    }),
    // Progress arc (omitted when 0 to avoid a stray dot with round linecap)
    clampedPct > 0
      ? svgEl('circle', {
          className: 'status-donut__arc',
          cx: '70',
          cy: '70',
          r: String(radius),
          fill: 'none',
          stroke: accentColor,
          'stroke-width': '14',
          'stroke-linecap': 'round',
          'stroke-dasharray': circumference.toFixed(2),
          'stroke-dashoffset': dashOffset.toFixed(2),
          transform: 'rotate(-90 70 70)',
        })
      : null,
    // Center primary metric
    svgEl('text', {
      x: '70',
      y: '68',
      'text-anchor': 'middle',
      'font-family': "Fraunces, Georgia, 'Times New Roman', serif",
      'font-size': centerValue.length > 5 ? '18' : '24',
      'font-weight': '700',
      fill: '#1E1B18',
      text: centerValue,
    }),
    // Center secondary sublabel
    svgEl('text', {
      x: '70',
      y: '88',
      'text-anchor': 'middle',
      'font-family': "Plus Jakarta Sans, -apple-system, BlinkMacSystemFont, sans-serif",
      'font-size': '12',
      'font-weight': '600',
      fill: '#59524B',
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
  const partPct = totals.wishlist_readiness_percent;
  const partColor =
    partPct == null ? '#6E665E' : partPct >= 80 ? '#246342' : partPct >= 40 ? '#8A4B08' : '#B8421B';

  frag.appendChild(
    buildDonutGaugeCard({
      id: 'gauge-wishlist-participation',
      title: 'Wishlist Participation',
      percent: partPct ?? 0,
      centerValue: partPct != null ? `${partPct}%` : '—',
      centerSub: `${withWishes} of ${activePeople}`,
      accentColor: partColor,
      caption:
        withoutWishes === 0 && activePeople > 0
          ? 'Everyone has added wishes'
          : `${withWishes} ready · ${withoutWishes} missing wishes`,
      subText:
        totals.pending_member_count > 0
          ? `${totals.pending_member_count} invited ${totals.pending_member_count === 1 ? 'member' : 'members'} still waiting to sign in`
          : 'Signed-in members and non-login people combined',
      ariaSummary: `Wishlist participation: ${withWishes} of ${activePeople} active people have wishes (${partPct ?? 0}%).`,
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
    const covColor = covPct >= 75 ? '#246342' : covPct >= 35 ? '#8A4B08' : '#B8421B';
    frag.appendChild(
      buildDonutGaugeCard({
        id: 'gauge-others-coverage',
        title: 'Others’ Wishes Covered',
        percent: covPct,
        centerValue: `${covPct}%`,
        centerSub: `${claimed} of ${eligible}`,
        accentColor: covColor,
        caption: `${claimed} covered · ${unclaimed} still open`,
        subText: 'Circle-wide aggregate only — never shows who bought or which individual gift was purchased',
        shieldNote:
          shieldedOwn > 0
            ? `Excludes your ${shieldedOwn} Surprise-Shielded ${shieldedOwn === 1 ? 'wish' : 'wishes'}`
            : 'Excludes your Surprise-Shielded wishes',
        ariaSummary: `Others' wishes covered: ${claimed} of ${eligible} non-recipient wishes are covered (${covPct}%), ${unclaimed} open. Excludes ${shieldedOwn} Surprise-Shielded wishes.`,
      })
    );
  } else if (visibility === 'suppressed_small_sample') {
    frag.appendChild(
      buildDonutGaugeCard({
        id: 'gauge-others-coverage',
        title: 'Others’ Wishes Covered',
        percent: 0,
        centerValue: 'Hidden',
        centerSub: `${eligible} < ${minThreshold} min`,
        accentColor: '#2C436E',
        caption: `Protected while fewer than ${minThreshold} wishes exist from others`,
        subText: 'Prevents singling out individual gifts until more wishes are added',
        shieldNote:
          shieldedOwn > 0
            ? `Your ${shieldedOwn} ${shieldedOwn === 1 ? 'wish stays' : 'wishes stay'} Surprise-Shielded`
            : 'Small-sample privacy guard active',
        ariaSummary: `Others' wishes coverage is hidden for privacy because fewer than ${minThreshold} non-recipient wishes exist (${eligible} currently).`,
      })
    );
  } else {
    frag.appendChild(
      buildDonutGaugeCard({
        id: 'gauge-others-coverage',
        title: 'Others’ Wishes Covered',
        percent: 0,
        centerValue: '—',
        centerSub: '0 eligible',
        accentColor: '#2C436E',
        caption: 'No wishes from other people yet',
        subText: 'Aggregate coverage appears automatically once others add wishes',
        shieldNote:
          shieldedOwn > 0
            ? `Your ${shieldedOwn} ${shieldedOwn === 1 ? 'wish stays' : 'wishes stay'} Surprise-Shielded`
            : 'Surprise Shield Active',
        ariaSummary: 'No wishes from other circle members exist yet.',
      })
    );
  }

  // Gauge 3: Family & Subgroup Organization
  const subgroupCount = totals.subgroup_count || 0;
  const assignedPeople = totals.assigned_active_people_count || 0;
  const unassignedPeople = totals.unassigned_active_people_count || 0;
  const assignPct = totals.subgroup_assignment_percent;

  if (subgroupCount === 0) {
    frag.appendChild(
      buildDonutGaugeCard({
        id: 'gauge-family-organization',
        title: 'Family Organization',
        percent: 0,
        centerValue: '0',
        centerSub: 'families',
        accentColor: '#2C436E',
        caption: 'No subgroups created yet',
        subText: 'Group couples or households into families for shared gifts & clearer readiness',
        actionButton: el(
          'button',
          {
            type: 'button',
            className: 'btn btn--secondary status-gauge-card__action',
            dataset: { action: 'open-new-subgroup' },
          },
          svgIcon('plus', 15),
          el('span', { text: 'Create a Family' })
        ),
        ariaSummary: 'No family subgroups have been created in this circle yet.',
      })
    );
  } else {
    frag.appendChild(
      buildDonutGaugeCard({
        id: 'gauge-family-organization',
        title: 'Family Organization',
        percent: assignPct ?? 0,
        centerValue: assignPct != null ? `${assignPct}%` : '0%',
        centerSub: `${assignedPeople} of ${activePeople}`,
        accentColor: '#2C436E',
        caption:
          unassignedPeople === 0
            ? `All ${activePeople} people grouped across ${subgroupCount} ${subgroupCount === 1 ? 'family' : 'families'}`
            : `${assignedPeople} grouped · ${unassignedPeople} unassigned`,
        subText:
          totals.empty_subgroup_count > 0
            ? `${totals.empty_subgroup_count} empty ${totals.empty_subgroup_count === 1 ? 'subgroup needs' : 'subgroups need'} members`
            : `${totals.shared_wish_count || 0} shared family ${totals.shared_wish_count === 1 ? 'wish' : 'wishes'} across subgroups`,
        ariaSummary: `Family organization: ${assignedPeople} of ${activePeople} active people assigned across ${subgroupCount} subgroups (${assignPct ?? 0}%).`,
      })
    );
  }

  return frag;
}

/**
 * Build the Subgroup & Unassigned Comparison dual-channel SVG chart + legend + mobile fallback + SR table.
 * @param {object} status
 * @returns {{ legend: DocumentFragment, body: DocumentFragment }}
 */
export function buildStatusSubgroupChart(status) {
  const legend = document.createDocumentFragment();
  const legendEntries = [
    ['status-legend-swatch--active', 'Signed-in members'],
    ['status-legend-swatch--nologin', 'No-login people'],
    ['status-legend-swatch--pending', 'Pending sign-in'],
    ['status-legend-swatch--wishes', 'Personal wishes'],
    ['status-legend-swatch--shared', 'Shared family wishes'],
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
      name: subgroups.length > 0 ? 'Unassigned / Independent' : 'Circle Members (No Subgroups)',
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
        text: 'Add members or family subgroups to see the comparison chart.',
      })
    );
    return { legend, body };
  }

  const maxPeople = Math.max(
    1,
    ...rows.map((r) => r.memberCount + r.managedCount + r.pendingCount)
  );
  const maxWishes = Math.max(1, ...rows.map((r) => r.totalWishes));

  // --- Desktop / Tablet Inline SVG Chart (expanded 880px viewBox for unclipped 3-part readouts) ---
  const rowH = 66;
  const topPad = 18;
  const bottomPad = 12;
  const svgW = 880;
  const svgH = topPad + rows.length * rowH + bottomPad;
  const barX = 232;
  const barW = 388;
  const readoutX = 636;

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
      svgEl('rect', { width: '8', height: '8', fill: '#FDF3E3' }),
      svgEl('rect', { width: '4', height: '8', fill: '#8A4B08' })
    ),
    svgEl(
      'pattern',
      {
        id: 'status-pat-shared',
        width: '8',
        height: '8',
        patternUnits: 'userSpaceOnUse',
      },
      svgEl('rect', { width: '8', height: '8', fill: '#FDF3E3' }),
      svgEl('rect', { width: '4', height: '8', fill: '#8A4B08' })
    )
  );

  const svgChildren = [
    svgEl('title', { text: 'Subgroups and unassigned member composition and wishlist volume chart' }),
    svgEl('desc', {
      text: `Compares ${rows.length} groups by signed-in members, non-login people, pending invites, personal wishes, and shared family wishes.`,
    }),
    defs,
  ];

  // Subtle vertical grid guide lines inside bar area
  for (let i = 0; i <= 4; i += 1) {
    const gx = barX + (barW * i) / 4;
    svgChildren.push(
      svgEl('line', {
        x1: gx.toFixed(1),
        y1: String(topPad - 4),
        x2: gx.toFixed(1),
        y2: String(svgH - bottomPad),
        stroke: '#EFE7DA',
        'stroke-width': '1',
      })
    );
  }

  rows.forEach((row, idx) => {
    const y = topPad + idx * rowH;
    const totalPeopleRow = row.memberCount + row.managedCount + row.pendingCount;

    if (idx > 0) {
      svgChildren.push(
        svgEl('line', {
          x1: '0',
          y1: String(y - 6),
          x2: String(svgW),
          y2: String(y - 6),
          stroke: '#F3EDE3',
          'stroke-width': '1',
        })
      );
    }

    // Left label column
    const labelGroup = svgEl(
      'g',
      {},
      svgEl('title', { text: row.name }),
      svgEl('text', {
        x: '4',
        y: String(y + 18),
        'font-family': "Plus Jakarta Sans, -apple-system, BlinkMacSystemFont, sans-serif",
        'font-size': '13.5',
        'font-weight': '700',
        fill: '#1E1B18',
        text: truncateSvgLabel(row.name, 26),
      }),
      svgEl('text', {
        x: '4',
        y: String(y + 38),
        'font-family': "Plus Jakarta Sans, -apple-system, BlinkMacSystemFont, sans-serif",
        'font-size': '11.5',
        'font-weight': '500',
        fill: '#59524B',
        text:
          row.activeCount === 0 && row.pendingCount === 0
            ? 'Empty subgroup · Missing members'
            : `${row.readyCount}/${row.activeCount} active ready${row.isViewerSubgroup ? ' · Your family' : ''}`,
      })
    );
    svgChildren.push(labelGroup);

    // Track 1 (People Composition)
    svgChildren.push(
      svgEl('rect', {
        x: String(barX),
        y: String(y + 8),
        width: String(barW),
        height: '12',
        rx: '6',
        fill: '#F3EDE3',
      })
    );
    if (totalPeopleRow === 0) {
      svgChildren.push(
        svgEl('rect', {
          x: String(barX),
          y: String(y + 8),
          width: '72',
          height: '12',
          rx: '6',
          fill: '#FDF3E3',
          stroke: '#8A4B08',
          'stroke-width': '1.2',
          'stroke-dasharray': '4 3',
        })
      );
    } else {
      let curX = barX;
      const peopleSegs = [
        [row.memberCount, '#246342', null],
        [row.managedCount, '#2C436E', null],
        [row.pendingCount, 'url(#status-pat-pending)', '#8A4B08'],
      ];
      for (const [val, fill, stroke] of peopleSegs) {
        if (val <= 0) continue;
        const segW = Math.max(8, (val / maxPeople) * barW);
        const clampedW = Math.min(segW, barX + barW - curX);
        if (clampedW > 0) {
          svgChildren.push(
            svgEl('rect', {
              x: curX.toFixed(1),
              y: String(y + 8),
              width: clampedW.toFixed(1),
              height: '12',
              rx: '4',
              fill,
              stroke: stroke || '#FFFFFF',
              'stroke-width': stroke ? '1' : '1.2',
            })
          );
          curX += clampedW;
        }
      }
    }

    // Track 2 (Wish Volume)
    svgChildren.push(
      svgEl('rect', {
        x: String(barX),
        y: String(y + 27),
        width: String(barW),
        height: '14',
        rx: '7',
        fill: '#F3EDE3',
      })
    );
    if (row.totalWishes === 0) {
      svgChildren.push(
        svgEl('rect', {
          x: String(barX),
          y: String(y + 27),
          width: '78',
          height: '14',
          rx: '7',
          fill: '#FCEEE9',
          stroke: '#B8421B',
          'stroke-width': '1.3',
          'stroke-dasharray': '4 3',
        })
      );
    } else {
      let curX = barX;
      const wishSegs = [
        [row.personalWishes, '#B8421B', null],
        [row.sharedWishes, 'url(#status-pat-shared)', '#8A4B08'],
      ];
      for (const [val, fill, stroke] of wishSegs) {
        if (val <= 0) continue;
        const segW = Math.max(10, (val / maxWishes) * barW);
        const clampedW = Math.min(segW, barX + barW - curX);
        if (clampedW > 0) {
          svgChildren.push(
            svgEl('rect', {
              x: curX.toFixed(1),
              y: String(y + 27),
              width: clampedW.toFixed(1),
              height: '14',
              rx: '5',
              fill,
              stroke: stroke || '#FFFFFF',
              'stroke-width': stroke ? '1' : '1.2',
            })
          );
          curX += clampedW;
        }
      }
    }

    // Right tabular readout
    const peopleParts = [];
    if (row.memberCount > 0) peopleParts.push(`${row.memberCount} signed-in`);
    if (row.managedCount > 0) peopleParts.push(`${row.managedCount} no-login`);
    if (row.pendingCount > 0) peopleParts.push(`${row.pendingCount} pending`);
    const peopleSummary = truncateSvgLabel(
      peopleParts.length > 0 ? peopleParts.join(' · ') : '0 people',
      38
    );

    const wishesSummary = truncateSvgLabel(
      row.totalWishes === 0
        ? '0 wishes — Missing'
        : row.sharedWishes > 0
          ? `${row.totalWishes} ${row.totalWishes === 1 ? 'wish' : 'wishes'} (${row.sharedWishes} shared)`
          : `${row.totalWishes} ${row.totalWishes === 1 ? 'wish' : 'wishes'}`,
      38
    );

    svgChildren.push(
      svgEl('text', {
        x: String(readoutX),
        y: String(y + 18),
        'font-family': "Plus Jakarta Sans, -apple-system, BlinkMacSystemFont, sans-serif",
        'font-size': '12',
        'font-weight': '600',
        fill: '#59524B',
        text: peopleSummary,
      }),
      svgEl('text', {
        x: String(readoutX),
        y: String(y + 39),
        'font-family': "Plus Jakarta Sans, -apple-system, BlinkMacSystemFont, sans-serif",
        'font-size': '12.5',
        'font-weight': '700',
        fill: row.totalWishes === 0 ? '#B8421B' : '#1E1B18',
        text: wishesSummary,
      })
    );
  });

  const desktopSvg = svgEl(
    'svg',
    {
      className: 'status-chart-svg status-chart-svg--desktop',
      viewBox: `0 0 ${svgW} ${svgH}`,
      role: 'img',
      'aria-label': 'Subgroups and unassigned comparison bar chart',
    },
    ...svgChildren
  );
  body.appendChild(desktopSvg);

  // --- Mobile Responsive CSS-Patterned Bars Fallback (<= 640px, matches legend hatches & 100% CSP-safe) ---
  const buildMobileSegment = (variant, pct) => {
    const seg = el('span', { className: `status-mobile-seg status-mobile-seg--${variant}` });
    const safePct = Math.max(0, Math.min(100, Number(pct) || 0));
    seg.style.width = `${safePct.toFixed(1)}%`;
    return seg;
  };

  const mobileWrap = el('div', { className: 'status-chart-mobile' });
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
                ? 'Empty family'
                : `${row.readyCount}/${row.activeCount} ready`,
          })
        ),
        el(
          'div',
          { className: 'status-bar-mobile-row__track' },
          el(
            'div',
            { className: 'status-bar-mobile-row__meta' },
            el('span', { text: 'People' }),
            el('span', {
              text:
                totalPeopleRow === 0
                  ? '0 people — Missing'
                  : `${totalPeopleRow} (${row.memberCount} signed-in, ${row.managedCount} no-login, ${row.pendingCount} pending)`,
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
            el('span', { text: 'Wishes' }),
            el('span', {
              className: row.totalWishes === 0 ? 'status-bar-mobile-row__missing' : '',
              text:
                row.totalWishes === 0
                  ? '0 wishes — Missing'
                  : `${row.totalWishes} (${row.personalWishes} personal, ${row.sharedWishes} shared)`,
            })
          ),
          wishesTrack
        )
      )
    );
  }
  body.appendChild(mobileWrap);

  // --- Screen-Reader Accessible Data Table (wrapped in div.sr-only so display:table never widens scrollWidth) ---
  const srTable = el(
    'div',
    { className: 'sr-only' },
    el(
      'table',
      {},
      el('caption', { text: 'Subgroups and unassigned member and wishlist breakdown' }),
      el(
        'thead',
        {},
        el(
          'tr',
          {},
          el('th', { scope: 'col', text: 'Group' }),
          el('th', { scope: 'col', text: 'Signed-in' }),
          el('th', { scope: 'col', text: 'No-login' }),
          el('th', { scope: 'col', text: 'Pending' }),
          el('th', { scope: 'col', text: 'Personal wishes' }),
          el('th', { scope: 'col', text: 'Shared wishes' })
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
            el('td', { text: String(r.memberCount) }),
            el('td', { text: String(r.managedCount) }),
            el('td', { text: String(r.pendingCount) }),
            el('td', { text: String(r.personalWishes) }),
            el('td', { text: String(r.sharedWishes) })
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
  if (member.is_viewer) tags.push(el('span', { className: 'status-mini-tag status-mini-tag--you', text: 'You' }));
  if (member.is_creator) {
    tags.push(el('span', { className: 'status-mini-tag status-mini-tag--admin', text: 'Creator' }));
  } else if (member.is_admin) {
    tags.push(el('span', { className: 'status-mini-tag status-mini-tag--admin', text: 'Admin' }));
  }

  const wishBadge = member.has_wishes
    ? el(
        'span',
        { className: 'status-badge status-badge--available' },
        svgIcon('check-circle', 13),
        el('span', { text: `${member.wish_count} ${member.wish_count === 1 ? 'wish' : 'wishes'}` })
      )
    : el(
        'span',
        { className: 'status-badge status-badge--priority-high' },
        svgIcon('alert-circle', 13),
        el('span', { text: '0 wishes · Missing' })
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
    el('div', { className: 'status-member-row__wishes' }, buildWishPips(member.wish_count), wishBadge)
  );
}

function buildStatusManagedPersonRow(person) {
  const wishBadge = person.has_wishes
    ? el(
        'span',
        { className: 'status-badge status-badge--available' },
        svgIcon('check-circle', 13),
        el('span', { text: `${person.wish_count} ${person.wish_count === 1 ? 'wish' : 'wishes'}` })
      )
    : el(
        'span',
        { className: 'status-badge status-badge--priority-high' },
        svgIcon('alert-circle', 13),
        el('span', { text: '0 wishes · Missing' })
      );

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
        el(
          'div',
          { className: 'status-member-row__tags' },
          el('span', { className: 'status-mini-tag', text: 'No login' })
        )
      )
    ),
    el('div', { className: 'status-member-row__wishes' }, buildWishPips(person.wish_count), wishBadge)
  );
}

function buildStatusPendingRow(pending) {
  return el(
    'div',
    { className: 'status-member-row status-member-row--pending' },
    el(
      'div',
      { className: 'status-member-row__person' },
      buildAvatar(pending, 'sm', 'nologin'),
      el(
        'div',
        { className: 'status-member-row__info' },
        el('span', { className: 'status-member-row__name', text: pending.name }),
        el(
          'div',
          { className: 'status-member-row__tags' },
          el('span', { className: 'status-mini-tag', text: 'Invited' }),
          pending.make_admin
            ? el('span', { className: 'status-mini-tag status-mini-tag--admin', text: 'Will join as Admin' })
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
        el('span', { text: 'Waiting sign-in' })
      )
    )
  );
}

function buildSubgroupBucketCard(bucket, { isSubgroup, currency, hasOtherSubgroups }) {
  const missingCount =
    (bucket.active_people_without_wishes_count || 0) + (bucket.pending_member_count || 0);
  const isEmpty = Boolean(bucket.is_empty);

  let healthBadge;
  if (isEmpty) {
    healthBadge = el(
      'span',
      { className: 'status-badge status-badge--priority-medium' },
      svgIcon('alert-circle', 13),
      el('span', { text: 'Empty family' })
    );
  } else if (missingCount === 0 && (bucket.active_people_count || 0) > 0) {
    healthBadge = el(
      'span',
      { className: 'status-badge status-badge--available' },
      svgIcon('check-circle', 13),
      el('span', { text: 'All ready' })
    );
  } else {
    healthBadge = el(
      'span',
      { className: 'status-badge status-badge--priority-high' },
      svgIcon('alert-triangle', 13),
      el('span', { text: `${missingCount} missing` })
    );
  }

  const cardClasses = ['status-subgroup-card'];
  if (isSubgroup && bucket.is_viewer_subgroup) cardClasses.push('status-subgroup-card--mine');
  if (!isSubgroup) cardClasses.push('status-subgroup-card--unassigned');

  const titleText = isSubgroup
    ? bucket.name
    : hasOtherSubgroups
      ? 'Unassigned / Independent Members'
      : 'Circle Members';

  const readinessPct = Math.max(
    0,
    Math.min(100, Number(bucket.wishlist_readiness_percent) || 0)
  );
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
      ? `${bucket.priced_wish_count}/${bucket.total_wish_count} priced`
      : 'No wishes yet';

  const avgFormatted =
    bucket.wishlist_average_value_cents != null
      ? formatCents(bucket.wishlist_average_value_cents, currency)
      : null;

  const memberRows = [];
  for (const m of bucket.members || []) memberRows.push(buildStatusMemberRow(m));
  for (const mp of bucket.managed_persons || []) memberRows.push(buildStatusManagedPersonRow(mp));
  for (const pm of bucket.pending_members || []) memberRows.push(buildStatusPendingRow(pm));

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
          el('span', { text: 'Assign people' })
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
          el('span', { text: bucket.is_viewer_subgroup ? 'Open My Wishlist' : 'View Wishlists' })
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
          el('span', { text: 'Add Shared Wish' })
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
        el('span', { text: 'Assign to a Family' })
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
        isSubgroup ? buildFamilyAvatar('sm') : el('span', { className: 'avatar avatar--sm', 'aria-hidden': 'true' }, svgIcon('users', 15)),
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
                  el('span', { text: 'Your Family' })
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
        el('span', { className: 'status-subgroup-metric__label', text: 'People' }),
        el('span', {
          className: 'status-subgroup-metric__value',
          text:
            bucket.pending_member_count > 0
              ? `${bucket.active_people_count} + ${bucket.pending_member_count} pending`
              : String(bucket.active_people_count || 0),
        })
      ),
      el(
        'div',
        { className: 'status-subgroup-metric' },
        el('span', { className: 'status-subgroup-metric__label', text: 'Wishes' }),
        el('span', {
          className: 'status-subgroup-metric__value',
          text:
            bucket.shared_wish_count > 0
              ? `${bucket.total_wish_count} (${bucket.shared_wish_count} shared)`
              : String(bucket.total_wish_count || 0),
        })
      ),
      el(
        'div',
        { className: 'status-subgroup-metric' },
        el('span', { className: 'status-subgroup-metric__label', text: 'Catalog Prices' }),
        el('span', {
          className: 'status-subgroup-metric__value',
          text: avgFormatted ? `${pricedStr} · avg ${avgFormatted}` : pricedStr,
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
              text: `${bucket.active_people_with_wishes_count} of ${bucket.active_people_count} active people have wishes`,
            }),
            el('span', { className: 'status-progress-block__pct', text: `${readinessPct}%` })
          ),
          el(
            'div',
            {
              className: 'status-progress-track',
              role: 'progressbar',
              'aria-valuemin': '0',
              'aria-valuemax': '100',
              'aria-valuenow': String(readinessPct),
              'aria-valuetext': `${bucket.active_people_with_wishes_count} of ${bucket.active_people_count} active people have wishes (${readinessPct}%)`,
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
          el('span', { text: 'No members or non-login people assigned to this family yet.' })
        ),
    footerBtns.length > 0 ? el('div', { className: 'status-subgroup-card__footer' }, ...footerBtns) : null
  );
}

/**
 * Build the Families, Subgroups & Members Visual Map cards grid (Band 4).
 * @param {object} status
 * @returns {DocumentFragment}
 */
export function buildStatusSubgroupsGrid(status) {
  const frag = document.createDocumentFragment();
  const currency = status?.currency || 'EUR';
  const subgroups = Array.isArray(status?.subgroups) ? status.subgroups : [];
  const unassigned = status?.unassigned || null;

  // Show viewer's own family first, preserving alphabetical order for the rest
  const orderedSubgroups = [...subgroups].sort((a, b) => {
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
        hasOtherSubgroups: subgroups.length > 0,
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
        hasOtherSubgroups: subgroups.length > 0,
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
  const t = status?.totals || {};
  const currency = status?.currency || 'EUR';

  const avgPrice =
    t.wishlist_average_value_cents != null
      ? formatCents(t.wishlist_average_value_cents, currency)
      : '—';
  const minPrice =
    t.wishlist_min_price_cents != null ? formatCents(t.wishlist_min_price_cents, currency) : null;
  const maxPrice =
    t.wishlist_max_price_cents != null ? formatCents(t.wishlist_max_price_cents, currency) : null;
  const rangeText =
    minPrice && maxPrice
      ? minPrice === maxPrice
        ? ` · ${minPrice}`
        : ` · ${minPrice}–${maxPrice}`
      : '';

  const tiles = [
    {
      id: 'kpi-people',
      label: 'People',
      icon: 'users',
      value: String(t.active_people_count || 0),
      meta: `${t.member_count || 0} signed-in · ${t.managed_person_count || 0} no-login · ${t.pending_member_count || 0} pending`,
    },
    {
      id: 'kpi-subgroups',
      label: 'Families & Subgroups',
      icon: 'home',
      value: String(t.subgroup_count || 0),
      meta:
        (t.subgroup_count || 0) === 0
          ? 'No subgroups created yet'
          : `${(t.subgroup_count || 0) - (t.empty_subgroup_count || 0)} active · ${t.empty_subgroup_count || 0} empty · ${t.unassigned_active_people_count || 0} unassigned`,
    },
    {
      id: 'kpi-wishes',
      label: 'Total Wishes',
      icon: 'gift',
      value: String(t.total_wish_count || 0),
      meta: `${(t.member_wish_count || 0) + (t.managed_person_wish_count || 0)} personal · ${t.shared_wish_count || 0} shared family`,
    },
    {
      id: 'kpi-catalog-prices',
      label: 'Avg Catalog Wish Price',
      icon: 'sparkles',
      value: avgPrice,
      meta: `${t.priced_wish_count || 0} of ${t.total_wish_count || 0} priced${rangeText} · Budgets stay private`,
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

