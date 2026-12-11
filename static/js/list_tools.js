/**
 * Universal Progressive-Disclosure List Search, Facet, Grouping & Sorting Engine
 * — A Present For All
 *
 * Formally verified invariants (Verus Theorems 54, 55, 56):
 * - Progressive Disclosure (Zero Clutter):
 *   LIST_TOOLBAR_MIN_ITEMS = 3. Lists with 0..2 items hide the toolbar completely
 *   and auto-reset state to defaults (preventing hidden-filter traps).
 * - Canonical Anatomy Equivalence across all 10 UNIVERSAL_LIST_SURFACES:
 *   Single primary row with <= MAX_TOOLBAR_PRIMARY_CONTROLS (4) controls (Search,
 *   Group-By, Filters toggle), collapsible drawer, on-demand active-filter strip,
 *   and canonical empty-match recovery card.
 * - XSS-Safe DOM Construction:
 *   Zero innerHTML / outerHTML / insertAdjacentHTML; safe highlight splitting uses
 *   strictly createTextNode + <mark class="search-mark">.
 */

import { el, svgIcon } from './components.js';
import {
  t,
  tp,
  formatNumber,
  formatCurrency,
  formatCurrencyRange,
  getLocaleMeta,
} from './i18n/index.js';
import { LIST_TOOLBAR_DEFAULTS, createInitialListToolbarsState } from './state.js';

export { createInitialListToolbarsState };
export const LIST_DEFAULTS = LIST_TOOLBAR_DEFAULTS;
export const LIST_TOOLBAR_MIN_ITEMS = 3;
export const MAX_TOOLBAR_PRIMARY_CONTROLS = 4;
export const UNIVERSAL_LIST_SURFACES = Object.freeze([
  'my-wishlist',
  'my-subgroup-wishlist',
  'others-wishlists',
  'my-buying',
  'budget-subgroups',
  'subgroups',
  'people',
  'status-missing-actions',
  'status-subgroups',
  'mail-activity',
]);

/* ==========================================================================
   1. Linear-Time Diacritic/Locale Normalization & Safe Highlighting
   ========================================================================== */

const CHAR_FOLD_MAP = Object.freeze({
  ß: 'ss',
  æ: 'ae',
  œ: 'oe',
  ł: 'l',
  ŀ: 'l',
  đ: 'd',
  ø: 'o',
  ı: 'i',
  أ: 'ا',
  إ: 'ا',
  آ: 'ا',
  ٱ: 'ا',
  ة: 'ه',
  ى: 'ي',
  ئ: 'ي',
  ؤ: 'و',
});

const IGNORED_MARK_RE = /^[\u0300-\u036f\u064b-\u065f\u0670\u06d6-\u06ed\u0640\u00ad\u200c-\u200f\u2066-\u2069]$/;
const IGNORED_MARKS_GLOBAL_RE = /[\u0300-\u036f\u064b-\u065f\u0670\u06d6-\u06ed\u0640\u00ad\u200c-\u200f\u2066-\u2069]/g;

/**
 * Normalize text for diacritic-, case-, Catalan l·l-, and Arabic-aware matching.
 * Linear time, zero ReDoS risk, parity with Rust `domain::search::normalize_search_text`.
 * @param {unknown} value
 * @returns {string}
 */
export function normalizeSearchText(value) {
  if (value === null || value === undefined) return '';
  const decomposed = String(value)
    .normalize('NFD')
    .toLowerCase()
    .replace(IGNORED_MARKS_GLOBAL_RE, '');

  const chars = Array.from(decomposed);
  let out = '';
  let prevSpace = true;
  let prevWasL = false;
  for (let idx = 0; idx < chars.length; idx += 1) {
    const ch = chars[idx];
    if (ch === '\u00b7') {
      if (prevWasL && chars[idx + 1] === 'l') {
        continue;
      }
      if (!prevSpace) {
        out += ' ';
        prevSpace = true;
      }
      prevWasL = false;
      continue;
    }
    const mapped = CHAR_FOLD_MAP[ch];
    if (mapped) {
      out += mapped;
      prevSpace = false;
      prevWasL = mapped === 'l';
    } else if (/[\p{L}\p{N}]/u.test(ch)) {
      out += ch;
      prevSpace = false;
      prevWasL = ch === 'l';
    } else if (!prevSpace) {
      out += ' ';
      prevSpace = true;
      prevWasL = false;
    } else {
      prevWasL = false;
    }
  }
  return out.trim();
}

/**
 * Split a query into up to 10 deduplicated normalized tokens.
 * @param {string} query
 * @returns {string[]}
 */
export function tokenizeSearchQuery(query) {
  const norm = normalizeSearchText(query);
  if (!norm) return [];
  const seen = new Set();
  const tokens = [];
  for (const part of norm.split(' ')) {
    if (!part || seen.has(part)) continue;
    seen.add(part);
    tokens.push(part);
    if (tokens.length >= 10) break;
  }
  return tokens;
}

/**
 * Check whether every query token appears in at least one searchable string field.
 * @param {Array<unknown>} fields
 * @param {string[]} tokens
 * @returns {boolean}
 */
export function matchesSearchTokens(fields, tokens) {
  if (!Array.isArray(tokens) || tokens.length === 0) return true;
  const combined = fields.map((f) => normalizeSearchText(f)).join(' ');
  for (const tok of tokens) {
    if (!combined.includes(tok)) return false;
  }
  return true;
}

/**
 * Compare two strings using the active application locale (never the browser OS locale).
 * @param {unknown} a
 * @param {unknown} b
 * @returns {number}
 */
export function compareLocalizedText(a, b) {
  const intlTag = getLocaleMeta()?.intlTag || 'en-US';
  return String(a ?? '').localeCompare(String(b ?? ''), intlTag, { sensitivity: 'base' });
}

/**
 * Partition plain text into non-overlapping [start, end) UTF-16 ranges matching query tokens
 * without mutating or interpreting HTML. Extends spans across trailing combining marks
 * (NFD accents & Arabic harakat) and stays 1:1 with UTF-16 code units for non-BMP characters.
 * @param {string} text
 * @param {string} query
 * @returns {Array<[number, number]>}
 */
export function computeHighlightRanges(text, query) {
  const source = String(text || '');
  const tokens = tokenizeSearchQuery(query);
  if (!source || tokens.length === 0) return [];

  const normUnits = [];
  const origStarts = [];
  const origEnds = [];
  let prevWasL = false;

  const pushMappedUnit = (str, start, end) => {
    for (let u = 0; u < str.length; u += 1) {
      normUnits.push(str[u]);
      origStarts.push(start);
      origEnds.push(end);
    }
  };

  for (let i = 0; i < source.length; ) {
    const cp = source.codePointAt(i);
    const ch = String.fromCodePoint(cp);
    const nextIdx = i + ch.length;

    // Catalan geminated ela (`l·l` / `L·L`): keep middle dot attached to preceding `l`
    if (ch === '\u00b7') {
      const nextCh = nextIdx < source.length ? source[nextIdx] : '';
      if (prevWasL && (nextCh === 'l' || nextCh === 'L')) {
        if (origEnds.length > 0 && normUnits[normUnits.length - 1] !== ' ') {
          origEnds[origEnds.length - 1] = nextIdx;
        }
        i = nextIdx;
        continue;
      }
      if (normUnits.length > 0 && normUnits[normUnits.length - 1] !== ' ') {
        pushMappedUnit(' ', i, nextIdx);
      }
      prevWasL = false;
      i = nextIdx;
      continue;
    }

    // Combining diacritic / harakat / BiDi format mark: keep attached to previous span
    if (IGNORED_MARK_RE.test(ch)) {
      if (origEnds.length > 0 && normUnits[normUnits.length - 1] !== ' ') {
        origEnds[origEnds.length - 1] = nextIdx;
      }
      i = nextIdx;
      continue;
    }

    const stripped = ch
      .normalize('NFD')
      .toLowerCase()
      .replace(IGNORED_MARKS_GLOBAL_RE, '');

    for (const sub of stripped) {
      const folded = CHAR_FOLD_MAP[sub] || sub;
      for (const fch of folded) {
        if (/[\p{L}\p{N}]/u.test(fch)) {
          pushMappedUnit(fch, i, nextIdx);
          prevWasL = fch === 'l';
        } else if (normUnits.length > 0 && normUnits[normUnits.length - 1] !== ' ') {
          pushMappedUnit(' ', i, nextIdx);
          prevWasL = false;
        } else {
          prevWasL = false;
        }
      }
    }
    i = nextIdx;
  }

  const normStr = normUnits.join('');
  if (!normStr) return [];

  const rawRanges = [];
  for (const tok of tokens) {
    if (!tok) continue;
    let pos = 0;
    while (pos <= normStr.length - tok.length) {
      const idx = normStr.indexOf(tok, pos);
      if (idx === -1) break;
      const start = origStarts[idx];
      const end = origEnds[idx + tok.length - 1];
      if (typeof start === 'number' && typeof end === 'number' && end > start) {
        rawRanges.push([start, end]);
      }
      pos = idx + tok.length;
    }
  }

  if (rawRanges.length === 0) return [];
  rawRanges.sort((a, b) => a[0] - b[0] || a[1] - b[1]);

  const merged = [rawRanges[0]];
  for (let i = 1; i < rawRanges.length; i += 1) {
    const prev = merged[merged.length - 1];
    const curr = rawRanges[i];
    if (curr[0] <= prev[1]) {
      prev[1] = Math.max(prev[1], curr[1]);
    } else {
      merged.push(curr);
    }
  }
  return merged;
}

/**
 * Build a strictly XSS-safe DocumentFragment with <mark class="search-mark"> spans.
 * Theorem 56 invariant: fragment.textContent === String(text) with zero HTML parsing.
 * @param {string} text
 * @param {string} query
 * @returns {DocumentFragment}
 */
export function buildHighlightedFragment(text, query) {
  const source = String(text ?? '');
  const frag = document.createDocumentFragment();
  const ranges = computeHighlightRanges(source, query);
  if (ranges.length === 0) {
    frag.appendChild(document.createTextNode(source));
    return frag;
  }
  let cursor = 0;
  for (const [start, end] of ranges) {
    if (start > cursor) {
      frag.appendChild(document.createTextNode(source.slice(cursor, start)));
    }
    frag.appendChild(el('mark', { className: 'search-mark', text: source.slice(start, end) }));
    cursor = end;
  }
  if (cursor < source.length) {
    frag.appendChild(document.createTextNode(source.slice(cursor)));
  }
  return frag;
}

/* ==========================================================================
   2. Exact Grouping Partition Helper (Theorem 54)
   ========================================================================== */

/**
 * Partition an array of items into disjoint, non-empty buckets preserving exact count.
 * @template T
 * @param {T[]} items
 * @param {(item: T) => { key: string, label: string, order?: number }} getGroupMeta
 * @returns {Array<{ key: string, label: string, order: number, items: T[] }>}
 */
export function partitionItemsByGroup(items, getGroupMeta) {
  const map = new Map();
  for (const item of items) {
    const meta = getGroupMeta(item);
    const key = String(meta?.key ?? 'other');
    const label = String(meta?.label ?? '');
    const order = typeof meta?.order === 'number' ? meta.order : 100;
    if (!map.has(key)) {
      map.set(key, { key, label, order, items: [] });
    }
    map.get(key).items.push(item);
  }
  return Array.from(map.values()).sort(
    (a, b) => a.order - b.order || compareLocalizedText(a.label, b.label)
  );
}

/**
 * Classify a wish price into a consistent currency- & locale-aware price tier.
 * @param {number | null | undefined} priceCents
 * @param {string} [currency='EUR']
 * @returns {{ key: string, label: string, order: number }}
 */
export function getPriceTierMeta(priceCents, currency = 'EUR') {
  if (typeof priceCents !== 'number' || !Number.isFinite(priceCents)) {
    return { key: 'unpriced', label: t('list_tools.tier_unpriced'), order: 4 };
  }
  if (priceCents < 2500) {
    return {
      key: 'under_25',
      label: t('list_tools.tier_under_amount', { amount: formatCurrency(2500, currency) }),
      order: 0,
    };
  }
  if (priceCents < 5000) {
    return {
      key: 'from_25_to_50',
      label: formatCurrencyRange(2500, 5000, currency),
      order: 1,
    };
  }
  if (priceCents < 10000) {
    return {
      key: 'from_50_to_100',
      label: formatCurrencyRange(5000, 10000, currency),
      order: 2,
    };
  }
  return {
    key: 'over_100',
    label: t('list_tools.tier_over_amount', { amount: formatCurrency(10000, currency) }),
    order: 3,
  };
}

/* ==========================================================================
   3. Canonical List Toolbar State & Helpers
   ========================================================================== */

/**
 * Enforce Theorem 55 P1 BEFORE filtering items on any surface:
 * 1. If `totalItems < LIST_TOOLBAR_MIN_ITEMS` (3), auto-reset state to defaults
 *    so no hidden filter can ever trap items when a list shrinks from 3 -> 2.
 * 2. If dynamic facet options changed (e.g., deleted family/recipient), reset stale
 *    facet selections to their default BEFORE item filtering runs.
 *
 * @param {object} toolbarState
 * @param {string} surface
 * @param {number} totalItems
 * @param {Array<{ key: string, options: Array<{ value: string }> }>} [facetDefs]
 * @param {Array<{ value: string }>} [groupOptions]
 */
export function prepareListToolbarState(
  toolbarState,
  surface,
  totalItems,
  facetDefs = null,
  groupOptions = null
) {
  const def = LIST_DEFAULTS[surface];
  if (!toolbarState || !def) return;
  if (totalItems < LIST_TOOLBAR_MIN_ITEMS) {
    resetListToolbarState(toolbarState, surface);
    return;
  }
  if (Array.isArray(facetDefs)) {
    const activeKeys = new Set();
    for (const fdef of facetDefs) {
      activeKeys.add(fdef.key);
      const currentVal = toolbarState.facets[fdef.key] ?? def.facets[fdef.key] ?? 'all';
      if (!fdef.options.some((o) => o.value === currentVal)) {
        toolbarState.facets[fdef.key] = def.facets[fdef.key] ?? 'all';
      }
    }
    for (const [k, defVal] of Object.entries(def.facets)) {
      if (!activeKeys.has(k)) {
        toolbarState.facets[k] = defVal;
      }
    }
  }
  if (Array.isArray(groupOptions) && groupOptions.length > 0) {
    if (!groupOptions.some((o) => o.value === toolbarState.groupBy)) {
      toolbarState.groupBy = def.groupBy;
    }
  }
}

export function resetListToolbarState(toolbarState, surface) {
  const def = LIST_DEFAULTS[surface];
  if (!toolbarState || !def) return;
  toolbarState.query = '';
  toolbarState.groupBy = def.groupBy;
  toolbarState.sortBy = def.sortBy;
  toolbarState.facets = { ...def.facets };
  toolbarState.drawerOpen = false;
}

export function countActiveDrawerControls(toolbarState, surface) {
  const def = LIST_DEFAULTS[surface];
  if (!toolbarState || !def) return 0;
  let count = 0;
  for (const [k, defVal] of Object.entries(def.facets)) {
    if ((toolbarState.facets?.[k] ?? defVal) !== defVal) {
      count += 1;
    }
  }
  if (toolbarState.sortBy !== def.sortBy) {
    count += 1;
  }
  return count;
}

export function isListToolbarDefault(toolbarState, surface, extraChips = []) {
  const def = LIST_DEFAULTS[surface];
  if (!toolbarState || !def) return true;
  if (String(toolbarState.query || '').trim() !== '') return false;
  if (toolbarState.groupBy !== def.groupBy) return false;
  if (countActiveDrawerControls(toolbarState, surface) > 0) return false;
  if (Array.isArray(extraChips) && extraChips.length > 0) return false;
  return true;
}

/* ==========================================================================
   4. Canonical Focus-Preserving Universal List Toolbar Renderer (Theorem 55)
   ========================================================================== */

/**
 * Sync (mount once, then patch in-place) a canonical progressive-disclosure list toolbar.
 *
 * Preserves input focus & cursor position while typing.
 * Automatically hides & resets when totalItems < LIST_TOOLBAR_MIN_ITEMS (3).
 *
 * @param {HTMLElement | null} containerEl
 * @param {{
 *   surface: string,
 *   totalItems: number,
 *   matchedItems: number,
 *   searchPlaceholder: string,
 *   searchLabel: string,
 *   groupOptions: Array<{ value: string, label: string }>,
 *   facetDefs: Array<{ key: string, label: string, options: Array<{ value: string, label: string }> }>,
 *   sortOptions: Array<{ value: string, label: string }>,
 *   extraActiveChips?: Array<{ id: string, label: string, onRemove: () => void }>,
 *   onChange: () => void,
 *   onReset?: () => void,
 * }} config
 * @param {{ query: string, groupBy: string, sortBy: string, facets: Record<string, string>, drawerOpen: boolean }} toolbarState
 * @returns {boolean} true if toolbar is visible
 */
/**
 * Fully tear down and scrub a mounted list toolbar (for logout, 401 expiry, and GDPR Art. 17 erasure).
 * @param {HTMLElement | null} containerEl
 */
export function destroyListToolbar(containerEl) {
  if (!containerEl) return;
  const existingRoot = containerEl.querySelector('.list-toolbar');
  if (existingRoot) {
    if (existingRoot._ltSrTimer) {
      clearTimeout(existingRoot._ltSrTimer);
      existingRoot._ltSrTimer = null;
    }
    existingRoot._ltLastSr = '';
    existingRoot._ltConfig = null;
    existingRoot._ltState = null;
  }
  containerEl.replaceChildren();
  containerEl.hidden = true;
  containerEl.setAttribute('aria-hidden', 'true');
}

export function syncListToolbar(containerEl, config, toolbarState) {
  if (!containerEl || !toolbarState) return false;

  const { surface, totalItems, matchedItems } = config;
  const visible = totalItems >= LIST_TOOLBAR_MIN_ITEMS;

  if (!visible) {
    // Theorem 55 P1: Auto-reset below threshold so no hidden filter can ever trap items.
    resetListToolbarState(toolbarState, surface);
    const existingRoot = containerEl.querySelector('.list-toolbar');
    if (existingRoot) {
      if (existingRoot._ltSrTimer) {
        clearTimeout(existingRoot._ltSrTimer);
        existingRoot._ltSrTimer = null;
      }
      existingRoot._ltLastSr = '';
      const srStatus = existingRoot.querySelector('[data-toolbar-role="sr-status"]');
      if (srStatus) srStatus.textContent = '';
      const searchInput = existingRoot.querySelector('[data-toolbar-role="search"]');
      if (searchInput) searchInput.value = '';
      const clearBtn = existingRoot.querySelector('[data-toolbar-role="clear-search"]');
      if (clearBtn) clearBtn.hidden = true;
      const activeBar = existingRoot.querySelector('[data-toolbar-role="active-bar"]');
      if (activeBar) activeBar.hidden = true;
      const activeChips = existingRoot.querySelector('[data-toolbar-role="active-chips"]');
      if (activeChips) activeChips.replaceChildren();
      const drawer = existingRoot.querySelector('[data-toolbar-role="drawer"]');
      if (drawer) drawer.hidden = true;
    }
    containerEl.hidden = true;
    containerEl.setAttribute('aria-hidden', 'true');
    return false;
  }

  containerEl.hidden = false;
  containerEl.removeAttribute('aria-hidden');

  // Ensure canonical DOM skeleton exists once inside containerEl
  let root = containerEl.querySelector('.list-toolbar');
  if (!root) {
    root = createToolbarSkeleton(surface);
    containerEl.replaceChildren(root);
  }

  // Keep latest callbacks bound on root without re-binding listeners
  root._ltConfig = config;
  root._ltState = toolbarState;
  root.setAttribute('aria-label', config.searchLabel);

  // Validate active facet values against current dynamic options (e.g. deleted family)
  for (const fdef of config.facetDefs || []) {
    const currentVal = toolbarState.facets[fdef.key] ?? 'all';
    const valid = fdef.options.some((o) => o.value === currentVal);
    if (!valid) {
      toolbarState.facets[fdef.key] = 'all';
    }
  }

  // 1. Update Search Input & Clear Button (preserving focus & cursor!)
  const searchLabel = root.querySelector('[data-toolbar-role="search-label"]');
  const searchInput = root.querySelector('[data-toolbar-role="search"]');
  const clearBtn = root.querySelector('[data-toolbar-role="clear-search"]');
  if (searchLabel) searchLabel.textContent = config.searchLabel;
  if (searchInput) {
    searchInput.placeholder = config.searchPlaceholder;
    searchInput.setAttribute('aria-label', config.searchLabel);
    if (document.activeElement !== searchInput && searchInput.value !== toolbarState.query) {
      searchInput.value = toolbarState.query;
    }
  }
  if (clearBtn) {
    clearBtn.hidden = String(toolbarState.query || '').length === 0;
    clearBtn.setAttribute('aria-label', t('list_tools.clear_search_aria'));
    clearBtn.title = t('list_tools.clear_search_aria');
  }

  // 2. Update Group-By Select (preserving selection)
  const groupLabel = root.querySelector('[data-toolbar-role="group-label"]');
  const groupSelect = root.querySelector('[data-toolbar-role="group-select"]');
  if (groupLabel) groupLabel.textContent = t('list_tools.group_by_label');
  if (groupSelect) {
    groupSelect.setAttribute('aria-label', t('list_tools.group_by_label'));
    syncSelectOptions(groupSelect, config.groupOptions || [], toolbarState.groupBy);
  }

  // 3. Update Filters Toggle Button & Active Badge
  const filtersBtn = root.querySelector('[data-toolbar-role="filters-toggle"]');
  const filtersText = root.querySelector('[data-toolbar-role="filters-label"]');
  const filtersBadge = root.querySelector('[data-toolbar-role="filters-badge"]');
  const drawer = root.querySelector('[data-toolbar-role="drawer"]');
  const activeDrawerCount = countActiveDrawerControls(toolbarState, surface);

  if (filtersText) filtersText.textContent = t('list_tools.filters_btn');
  if (filtersBtn) {
    filtersBtn.setAttribute('aria-expanded', toolbarState.drawerOpen ? 'true' : 'false');
    filtersBtn.classList.toggle('is-active', toolbarState.drawerOpen || activeDrawerCount > 0);
  }
  if (filtersBadge) {
    if (activeDrawerCount > 0) {
      filtersBadge.hidden = false;
      filtersBadge.textContent = formatNumber(activeDrawerCount);
    } else {
      filtersBadge.hidden = true;
      filtersBadge.textContent = '';
    }
  }

  // 4. Update Collapsible Drawer (Facets + Sort)
  if (drawer) {
    drawer.hidden = !toolbarState.drawerOpen;
    syncDrawerControls(drawer, config, toolbarState);
  }

  // 5. Update Active-Filter Summary Strip (on-demand only!)
  const activeBar = root.querySelector('[data-toolbar-role="active-bar"]');
  const extraChips = Array.isArray(config.extraActiveChips) ? config.extraActiveChips : [];
  const isDefault = isListToolbarDefault(toolbarState, surface, extraChips);
  const summaryText = t('list_tools.showing_of', {
    shown: matchedItems,
    total: totalItems,
  });

  if (activeBar) {
    activeBar.hidden = isDefault;
    if (!isDefault) {
      const summaryEl = activeBar.querySelector('[data-toolbar-role="active-summary"]');
      const chipsWrap = activeBar.querySelector('[data-toolbar-role="active-chips"]');
      const resetBtn = activeBar.querySelector('[data-toolbar-role="reset"]');
      if (summaryEl) {
        summaryEl.textContent = summaryText;
      }
      if (resetBtn) {
        resetBtn.textContent = t('list_tools.reset_btn');
      }
      if (chipsWrap) {
        renderActiveChips(chipsWrap, config, toolbarState, extraChips, root);
      }
    }
  }

  // 6. Persistent never-hidden SR live status (debounced to prevent announcement storms)
  const srStatus = root.querySelector('[data-toolbar-role="sr-status"]');
  if (srStatus) {
    const nextAnnouncement = isDefault ? '' : summaryText;
    if (root._ltSrTimer) {
      clearTimeout(root._ltSrTimer);
      root._ltSrTimer = null;
    }
    if (root._ltLastSr !== nextAnnouncement) {
      root._ltSrTimer = setTimeout(() => {
        root._ltSrTimer = null;
        root._ltLastSr = nextAnnouncement;
        const message = isDefault ? summaryText : nextAnnouncement;
        srStatus.textContent = '';
        requestAnimationFrame(() => {
          if (srStatus.isConnected && !containerEl.hidden) {
            srStatus.textContent = message;
          }
        });
      }, 250);
    }
  }

  return true;
}

function createToolbarSkeleton(surface) {
  const searchId = `lt-search-${surface}`;
  const groupId = `lt-group-${surface}`;
  const drawerId = `lt-drawer-${surface}`;

  const searchLabel = el('label', {
    className: 'sr-only',
    for: searchId,
    'data-toolbar-role': 'search-label',
  });
  const searchInput = el('input', {
    id: searchId,
    type: 'search',
    className: 'list-toolbar__input',
    autocomplete: 'off',
    spellcheck: 'false',
    'data-toolbar-role': 'search',
  });
  const clearBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn--ghost list-toolbar__clear',
      'data-toolbar-role': 'clear-search',
      hidden: true,
    },
    svgIcon('x', 15)
  );
  const searchBox = el(
    'div',
    { className: 'list-toolbar__search' },
    el('span', { className: 'list-toolbar__search-icon', 'aria-hidden': 'true' }, svgIcon('search', 16)),
    searchLabel,
    searchInput,
    clearBtn
  );

  const groupLabel = el('label', {
    className: 'sr-only',
    for: groupId,
    'data-toolbar-role': 'group-label',
  });
  const groupSelect = el('select', {
    id: groupId,
    className: 'select list-toolbar__group-select',
    'data-toolbar-role': 'group-select',
  });

  const filtersBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn--secondary list-toolbar__filters-btn',
      'data-toolbar-role': 'filters-toggle',
      'aria-expanded': 'false',
      'aria-controls': drawerId,
    },
    svgIcon('sliders', 15),
    el('span', { className: 'list-toolbar__filters-label', 'data-toolbar-role': 'filters-label' }),
    el('span', {
      className: 'list-toolbar__filter-badge',
      'data-toolbar-role': 'filters-badge',
      hidden: true,
    })
  );

  const primaryRow = el(
    'div',
    { className: 'list-toolbar__primary' },
    searchBox,
    groupLabel,
    groupSelect,
    filtersBtn
  );

  const drawer = el('div', {
    id: drawerId,
    className: 'list-toolbar__drawer',
    'data-toolbar-role': 'drawer',
    hidden: true,
  });

  const activeBar = el(
    'div',
    {
      className: 'list-toolbar__active-bar',
      'data-toolbar-role': 'active-bar',
      hidden: true,
    },
    el('span', {
      className: 'list-toolbar__summary',
      'data-toolbar-role': 'active-summary',
    }),
    el('div', { className: 'list-toolbar__chips', 'data-toolbar-role': 'active-chips' }),
    el('button', {
      type: 'button',
      className: 'btn btn--ghost list-toolbar__reset',
      'data-toolbar-role': 'reset',
    })
  );

  const srStatus = el('span', {
    className: 'sr-only',
    role: 'status',
    'aria-live': 'polite',
    'aria-atomic': 'true',
    'data-toolbar-role': 'sr-status',
  });

  const root = el(
    'div',
    {
      className: 'list-toolbar',
      role: 'search',
      'data-list-toolbar': surface,
    },
    primaryRow,
    drawer,
    activeBar,
    srStatus
  );
  root._ltLastSr = '';

  // Bind stable event listeners once
  searchInput.addEventListener('input', () => {
    const st = root._ltState;
    const cfg = root._ltConfig;
    if (!st || !cfg) return;
    st.query = searchInput.value;
    cfg.onChange();
  });

  searchInput.addEventListener('keydown', (event) => {
    if (event.isComposing || event.keyCode === 229) return;
    if (event.key === 'Escape' && searchInput.value) {
      event.preventDefault();
      event.stopPropagation();
      const st = root._ltState;
      const cfg = root._ltConfig;
      if (!st || !cfg) return;
      st.query = '';
      searchInput.value = '';
      cfg.onChange();
    }
  });

  clearBtn.addEventListener('click', () => {
    const st = root._ltState;
    const cfg = root._ltConfig;
    if (!st || !cfg) return;
    st.query = '';
    searchInput.value = '';
    cfg.onChange();
    searchInput.focus();
  });

  groupSelect.addEventListener('change', () => {
    const st = root._ltState;
    const cfg = root._ltConfig;
    if (!st || !cfg) return;
    st.groupBy = groupSelect.value;
    cfg.onChange();
  });

  filtersBtn.addEventListener('click', () => {
    const st = root._ltState;
    const cfg = root._ltConfig;
    if (!st || !cfg) return;
    st.drawerOpen = !st.drawerOpen;
    cfg.onChange();
  });

  // Escape anywhere inside toolbar (including Filters toggle or drawer) closes the open
  // drawer cleanly without leaking to parent <dialog> modals and returns focus to Filters.
  root.addEventListener('keydown', (event) => {
    if (event.isComposing || event.keyCode === 229) return;
    if (event.key === 'Escape') {
      const st = root._ltState;
      const cfg = root._ltConfig;
      if (!st || !cfg || !st.drawerOpen) return;
      event.preventDefault();
      event.stopPropagation();
      st.drawerOpen = false;
      cfg.onChange();
      filtersBtn.focus();
    }
  });

  activeBar.querySelector('[data-toolbar-role="reset"]').addEventListener('click', () => {
    const st = root._ltState;
    const cfg = root._ltConfig;
    if (!st || !cfg) return;
    resetListToolbarState(st, surface);
    searchInput.value = '';
    if (typeof cfg.onReset === 'function') {
      cfg.onReset();
    } else {
      cfg.onChange();
    }
    searchInput.focus();
  });

  return root;
}

function syncSelectOptions(selectEl, options, selectedValue) {
  const sig = options.map((o) => `${o.value}\u0000${o.label}`).join('\u0001');
  if (selectEl.dataset.optSig !== sig) {
    selectEl.replaceChildren(
      ...options.map((o) => el('option', { value: o.value, text: o.label }))
    );
    selectEl.dataset.optSig = sig;
  }
  if (selectEl.value !== selectedValue) {
    selectEl.value = selectedValue;
  }
}

function syncDrawerControls(drawer, config, toolbarState) {
  const surface = config.surface;
  const fields = [];
  for (const fdef of config.facetDefs || []) {
    fields.push({
      kind: 'facet',
      key: fdef.key,
      id: `lt-facet-${surface}-${fdef.key}`,
      label: fdef.label,
      options: fdef.options,
      value: toolbarState.facets[fdef.key] ?? 'all',
    });
  }
  if (Array.isArray(config.sortOptions) && config.sortOptions.length > 0) {
    fields.push({
      kind: 'sort',
      key: 'sortBy',
      id: `lt-sort-${surface}`,
      label: t('list_tools.sort_by_label'),
      options: config.sortOptions,
      value: toolbarState.sortBy,
    });
  }

  const structSig = fields.map((f) => `${f.kind}:${f.key}`).join('|');
  if (drawer.dataset.structSig !== structSig) {
    const grid = el('div', { className: 'list-toolbar__drawer-grid' });
    for (const f of fields) {
      const sel = el('select', {
        id: f.id,
        className: 'select list-toolbar__drawer-select',
        'data-drawer-kind': f.kind,
        'data-drawer-key': f.key,
      });
      sel.addEventListener('change', () => {
        const root = drawer.closest('.list-toolbar');
        const st = root?._ltState;
        const cfg = root?._ltConfig;
        if (!st || !cfg) return;
        if (f.kind === 'sort') {
          st.sortBy = sel.value;
        } else {
          st.facets[f.key] = sel.value;
        }
        cfg.onChange();
      });
      grid.appendChild(
        el(
          'div',
          { className: 'list-toolbar__field' },
          el('label', { className: 'list-toolbar__field-label', for: f.id, text: f.label }),
          sel
        )
      );
    }
    drawer.replaceChildren(grid);
    drawer.dataset.structSig = structSig;
  }

  for (const f of fields) {
    const labelEl = drawer.querySelector(`label[for="${f.id}"]`);
    const selEl = drawer.querySelector(`#${f.id}`);
    if (labelEl) labelEl.textContent = f.label;
    if (selEl) {
      syncSelectOptions(selEl, f.options, f.value);
    }
  }
}

function restoreFocusAfterChipRemove(root, removedIndex) {
  if (!root) return;
  const activeBar = root.querySelector('[data-toolbar-role="active-bar"]');
  if (activeBar && !activeBar.hidden) {
    const remaining = Array.from(activeBar.querySelectorAll('.list-toolbar__chip'));
    if (remaining.length > 0) {
      const target = remaining[Math.min(removedIndex, remaining.length - 1)];
      target.focus();
      return;
    }
    const resetBtn = activeBar.querySelector('[data-toolbar-role="reset"]');
    if (resetBtn && !resetBtn.hidden) {
      resetBtn.focus();
      return;
    }
  }
  const searchInput = root.querySelector('[data-toolbar-role="search"]');
  if (searchInput) searchInput.focus();
}

function renderActiveChips(chipsWrap, config, toolbarState, extraChips, root) {
  const { surface } = config;
  const def = LIST_DEFAULTS[surface];
  const entries = [];

  const q = String(toolbarState.query || '').trim();
  if (q) {
    entries.push({
      label: t('list_tools.chip_query', { query: q }),
      onRemove: () => {
        toolbarState.query = '';
        config.onChange();
      },
    });
  }

  if (toolbarState.groupBy !== def.groupBy) {
    const opt = (config.groupOptions || []).find((o) => o.value === toolbarState.groupBy);
    if (opt) {
      entries.push({
        label: opt.label,
        onRemove: () => {
          toolbarState.groupBy = def.groupBy;
          config.onChange();
        },
      });
    }
  }

  for (const fdef of config.facetDefs || []) {
    const val = toolbarState.facets[fdef.key] ?? 'all';
    const defVal = def.facets[fdef.key] ?? 'all';
    if (val !== defVal) {
      const opt = fdef.options.find((o) => o.value === val);
      if (opt) {
        entries.push({
          label: t('list_tools.chip_pair', { label: fdef.label, value: opt.label }),
          onRemove: () => {
            toolbarState.facets[fdef.key] = defVal;
            config.onChange();
          },
        });
      }
    }
  }

  if (toolbarState.sortBy !== def.sortBy) {
    const opt = (config.sortOptions || []).find((o) => o.value === toolbarState.sortBy);
    if (opt) {
      entries.push({
        label: t('list_tools.chip_pair', { label: t('list_tools.sort_by_label'), value: opt.label }),
        onRemove: () => {
          toolbarState.sortBy = def.sortBy;
          config.onChange();
        },
      });
    }
  }

  for (const extra of extraChips) {
    entries.push({ label: extra.label, onRemove: extra.onRemove });
  }

  const nodes = entries.map((entry, idx) =>
    buildRemovableChip(entry.label, () => {
      entry.onRemove();
      restoreFocusAfterChipRemove(root, idx);
    })
  );

  chipsWrap.replaceChildren(...nodes);
}

function buildRemovableChip(label, onRemove) {
  const btn = el(
    'button',
    {
      type: 'button',
      className: 'list-toolbar__chip',
      'aria-label': t('list_tools.remove_filter_aria', { label }),
    },
    el('span', { className: 'list-toolbar__chip-text', text: label }),
    el('span', { className: 'list-toolbar__chip-x', 'aria-hidden': 'true' }, svgIcon('x', 13))
  );
  btn.addEventListener('click', onRemove);
  return btn;
}

/* ==========================================================================
   5. Canonical Grouped Section & Empty-Match Recovery Builders
   ========================================================================== */

/**
 * Build a consistent editorial group section wrapping grouped list items.
 * @param {{ label: string, count: number, bodyClassName?: string, children: Node[] }} opts
 * @returns {HTMLElement}
 */
export function buildListGroupSection({ label, count, bodyClassName = '', children = [] }) {
  const header = el(
    'div',
    { className: 'list-group-section__header' },
    el('h3', { className: 'list-group-section__title', text: label }),
    el('span', {
      className: 'list-group-section__count',
      text: tp('list_tools.item_count', count, { count }),
    })
  );
  const body = el('div', { className: bodyClassName || 'list-group-section__body' }, ...children);
  return el('section', { className: 'list-group-section' }, header, body);
}

/**
 * Build the canonical empty-search-match recovery state with 1-click clear button.
 * @param {{ onReset: () => void, title?: string, description?: string }} opts
 * @returns {HTMLElement}
 */
export function buildListEmptyMatch({ onReset, title = null, description = null }) {
  const resetBtn = el('button', {
    type: 'button',
    className: 'btn btn--secondary',
    'data-toolbar-role': 'empty-reset',
    text: t('list_tools.clear_filters_btn'),
  });
  resetBtn.addEventListener('click', onReset);

  return el(
    'div',
    { className: 'list-empty-match' },
    el('span', { className: 'list-empty-match__icon', 'aria-hidden': 'true' }, svgIcon('search', 22)),
    el('h3', {
      className: 'list-empty-match__title',
      text: title || t('list_tools.empty_match_title'),
    }),
    el('p', {
      className: 'list-empty-match__desc',
      text: description || t('list_tools.empty_match_desc'),
    }),
    resetBtn
  );
}
