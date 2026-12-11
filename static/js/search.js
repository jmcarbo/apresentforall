/**
 * Global Search Command Palette & Faceted Search Controller — A Present For All
 *
 * Security & Privacy Invariants (Verus Theorems 52, 53, 54, 56):
 * - Consumes Surprise-Shield-safe GET /api/search responses; never displays claim/purchase
 *   status controls or badges for `my_wish` items.
 * - Zero innerHTML / outerHTML / insertAdjacentHTML: highlights built strictly via
 *   buildHighlightedFragment (createTextNode + <mark class="search-mark">).
 * - External product thumbnails strictly gated via canLoadImageUrl() (GDPR/CNIL).
 * - Native <dialog> focus trap & restoration via compliance.js openModal/closeModal.
 */

import * as api from './api.js';
import {
  buildAvatar,
  buildFamilyAvatar,
  buildPriceBadge,
  canLoadImageUrl,
  el,
  sanitizeHttpUrl,
  svgIcon,
} from './components.js';
import { announce, closeModal, openModal } from './compliance.js';
import { formatNumber, t, tp } from './i18n/index.js';
import { buildHighlightedFragment, buildListEmptyMatch } from './list_tools.js';
import { state } from './state.js';

const ENTITY_FACET_ORDER = Object.freeze([
  'all',
  'other_wish',
  'my_wish',
  'buying',
  'person',
  'subgroup',
  'group',
]);

const ENTITY_LABEL_KEYS = Object.freeze({
  all: 'search.entity_all',
  other_wish: 'search.entity_other_wish',
  my_wish: 'search.entity_my_wish',
  buying: 'search.entity_buying',
  person: 'search.entity_person',
  subgroup: 'search.entity_subgroup',
  group: 'search.entity_group',
});

const STATUS_COMPATIBLE_ENTITIES = new Set(['all', 'other_wish', 'buying']);

const searchState = {
  query: '',
  entity: 'all',
  groupId: '',
  status: 'all',
  groupBy: 'entity',
  activeIndex: -1,
  loading: false,
  error: null,
  lastResponse: null,
  flatItems: [],
  debounceTimer: null,
  abortController: null,
  initialized: false,
  onNavigate: null,
};

function getElements() {
  return {
    dialog: document.getElementById('modal-global-search'),
    headerBtn: document.getElementById('btn-global-search'),
    headerKbd: document.getElementById('btn-global-search-kbd'),
    input: document.getElementById('global-search-input'),
    clearBtn: document.getElementById('btn-global-search-clear'),
    entityBar: document.getElementById('global-search-entity-facets'),
    scopeSelect: document.getElementById('global-search-scope'),
    statusWrap: document.getElementById('global-search-status-wrap'),
    statusSelect: document.getElementById('global-search-status'),
    groupBySelect: document.getElementById('global-search-group-by'),
    resetBtn: document.getElementById('btn-global-search-reset'),
    countEl: document.getElementById('global-search-count'),
    spinnerEl: document.getElementById('global-search-spinner'),
    liveEl: document.getElementById('global-search-live'),
    emptyEl: document.getElementById('global-search-empty'),
    resultsEl: document.getElementById('global-search-results'),
  };
}

function isApplePlatform() {
  const plat = String(navigator?.userAgentData?.platform || navigator?.platform || '');
  return /mac|iphone|ipad|ipod/i.test(plat);
}

function isEditableElement(node) {
  if (!node || !(node instanceof HTMLElement)) return false;
  const tag = node.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
  if (node.isContentEditable) return true;
  return false;
}

function isDefaultSearchFilters() {
  return (
    String(searchState.query || '').trim() === '' &&
    searchState.entity === 'all' &&
    searchState.groupId === '' &&
    searchState.status === 'all' &&
    searchState.groupBy === 'entity'
  );
}

export function updateGlobalSearchTriggerVisibility() {
  const { headerBtn, headerKbd } = getElements();
  if (!headerBtn) return;
  const shouldShow = Boolean(state.user) && Array.isArray(state.groups) && state.groups.length > 0;
  headerBtn.hidden = !shouldShow;
  const isApple = isApplePlatform();
  if (headerKbd) {
    headerKbd.textContent = isApple ? '⌘K' : t('search.kbd_ctrl_k');
  }
  const ariaLabel = isApple ? t('search.header_aria_mac') : t('search.header_aria');
  headerBtn.setAttribute('aria-label', ariaLabel);
  headerBtn.title = ariaLabel;
}

/**
 * Clear all in-memory search state AND all rendered DOM nodes inside the search palette
 * so logout / account erasure never leaves previous-user data in the DOM.
 */
export function resetGlobalSearchState() {
  if (searchState.debounceTimer) {
    clearTimeout(searchState.debounceTimer);
    searchState.debounceTimer = null;
  }
  if (searchState.abortController) {
    searchState.abortController.abort();
    searchState.abortController = null;
  }
  searchState.query = '';
  searchState.entity = 'all';
  searchState.groupId = '';
  searchState.status = 'all';
  searchState.groupBy = 'entity';
  searchState.activeIndex = -1;
  searchState.loading = false;
  searchState.error = null;
  searchState.lastResponse = null;
  searchState.flatItems = [];

  const els = getElements();
  if (els.dialog?.open) {
    closeModal(els.dialog, { skipReturnFocus: true });
  }
  if (els.input) {
    els.input.value = '';
    els.input.setAttribute('aria-expanded', 'false');
    els.input.removeAttribute('aria-activedescendant');
  }
  if (els.clearBtn) els.clearBtn.hidden = true;
  if (els.resetBtn) els.resetBtn.hidden = true;
  if (els.countEl) els.countEl.textContent = '';
  if (els.liveEl) els.liveEl.textContent = '';
  if (els.spinnerEl) els.spinnerEl.hidden = true;
  if (els.scopeSelect) els.scopeSelect.replaceChildren();
  if (els.statusSelect) els.statusSelect.value = 'all';
  if (els.groupBySelect) els.groupBySelect.value = 'entity';
  if (els.entityBar) els.entityBar.replaceChildren();
  if (els.emptyEl) {
    els.emptyEl.replaceChildren();
    els.emptyEl.hidden = true;
  }
  if (els.resultsEl) {
    els.resultsEl.replaceChildren();
    els.resultsEl.hidden = false;
    els.resultsEl.classList.remove('is-loading');
    els.resultsEl.setAttribute('aria-busy', 'false');
  }
}

export function initGlobalSearch({ onNavigate }) {
  if (searchState.initialized) {
    searchState.onNavigate = onNavigate;
    return;
  }
  searchState.initialized = true;
  searchState.onNavigate = onNavigate;

  const els = getElements();
  updateGlobalSearchTriggerVisibility();

  if (els.headerBtn) {
    els.headerBtn.addEventListener('click', () => {
      openGlobalSearch({ returnFocusTo: els.headerBtn });
    });
  }

  // Global keyboard shortcut: Cmd+K (macOS) / Ctrl+K (Windows/Linux).
  // No bare single-key shortcut (WCAG 2.1.4 Level A compliance & zero browser Quick Find hijack).
  document.addEventListener('keydown', (event) => {
    if (event.isComposing || event.keyCode === 229 || event.defaultPrevented) return;
    const canOpen = Boolean(state.user) && Array.isArray(state.groups) && state.groups.length > 0;
    if (!canOpen) return;

    if (
      (event.metaKey || event.ctrlKey) &&
      !event.altKey &&
      !event.shiftKey &&
      event.key.toLowerCase() === 'k'
    ) {
      // On macOS, preserve native Cocoa Ctrl+K (kill-to-end-of-line) inside editable controls.
      if (isApplePlatform() && event.ctrlKey && !event.metaKey && isEditableElement(document.activeElement)) {
        return;
      }
      const openDialog = document.querySelector('dialog[open]');
      // Never stack over another open modal (Delete Circle, Account Erasure, Edit Present, etc.)
      if (openDialog && openDialog !== els.dialog) {
        return;
      }
      event.preventDefault();
      if (els.dialog?.open) {
        els.input?.focus();
        els.input?.select();
      } else {
        openGlobalSearch({ returnFocusTo: document.activeElement });
      }
    }
  });

  if (els.input) {
    els.input.addEventListener('input', () => {
      searchState.query = els.input.value;
      searchState.activeIndex = -1;
      syncSearchControlsDom();
      scheduleSearchFetch(140);
    });

    els.input.addEventListener('keydown', (event) => {
      if (event.isComposing || event.keyCode === 229) return;
      if (event.key === 'ArrowDown') {
        event.preventDefault();
        moveActiveResult(1);
      } else if (event.key === 'ArrowUp') {
        event.preventDefault();
        moveActiveResult(-1);
      } else if (event.key === 'Enter') {
        event.preventDefault();
        const currentQuery = String(searchState.query || '').trim();
        const isStale =
          Boolean(searchState.debounceTimer) ||
          searchState.loading ||
          !searchState.lastResponse ||
          String(searchState.lastResponse.query || '') !== currentQuery;
        if (isStale) {
          if (searchState.debounceTimer) {
            scheduleSearchFetch(0);
          }
          return;
        }
        if (searchState.flatItems.length > 0) {
          const idx = searchState.activeIndex >= 0 ? searchState.activeIndex : 0;
          activateResultAt(idx);
        }
      } else if (event.key === 'Escape') {
        event.preventDefault();
        closeGlobalSearch();
      }
    });
  }

  if (els.clearBtn) {
    els.clearBtn.addEventListener('click', () => {
      searchState.query = '';
      if (els.input) els.input.value = '';
      searchState.activeIndex = -1;
      syncSearchControlsDom();
      scheduleSearchFetch(0);
      els.input?.focus();
    });
  }

  if (els.scopeSelect) {
    els.scopeSelect.addEventListener('change', () => {
      searchState.groupId = els.scopeSelect.value;
      searchState.activeIndex = -1;
      syncSearchControlsDom();
      scheduleSearchFetch(0);
    });
  }

  if (els.statusSelect) {
    els.statusSelect.addEventListener('change', () => {
      searchState.status = els.statusSelect.value;
      searchState.activeIndex = -1;
      syncSearchControlsDom();
      scheduleSearchFetch(0);
    });
  }

  if (els.groupBySelect) {
    els.groupBySelect.addEventListener('change', () => {
      searchState.groupBy = els.groupBySelect.value;
      searchState.activeIndex = -1;
      syncSearchControlsDom();
      scheduleSearchFetch(0);
    });
  }

  if (els.resetBtn) {
    els.resetBtn.addEventListener('click', () => {
      resetFiltersAndRefetch();
      els.input?.focus();
    });
  }

  if (els.dialog) {
    els.dialog.addEventListener('keydown', (event) => {
      if (event.isComposing || event.keyCode === 229) return;
      // Allow ArrowUp/ArrowDown from inside the results container too (not only combobox input)
      if (
        (event.key === 'ArrowDown' || event.key === 'ArrowUp') &&
        event.target !== els.input &&
        els.resultsEl?.contains(event.target)
      ) {
        event.preventDefault();
        moveActiveResult(event.key === 'ArrowDown' ? 1 : -1);
        els.input?.focus();
        return;
      }
      if (
        (event.key === 'Enter' || event.key === ' ') &&
        event.target instanceof Element &&
        els.resultsEl?.contains(event.target)
      ) {
        const row = event.target.closest('.search-result-item');
        if (row) {
          event.preventDefault();
          const idx = Number(row.dataset.flatIdx);
          if (Number.isInteger(idx) && idx >= 0) {
            activateResultAt(idx);
          }
        }
      }
    });

    els.dialog.addEventListener('close', () => {
      // A queued close must not abort the search started by a rapid reopen.
      if (els.dialog.open) return;
      if (searchState.debounceTimer) {
        clearTimeout(searchState.debounceTimer);
        searchState.debounceTimer = null;
      }
      if (searchState.abortController) {
        searchState.abortController.abort();
        searchState.abortController = null;
      }
      searchState.loading = false;
      updateLoadingIndicator();
    });
  }
}

export function openGlobalSearch({ returnFocusTo = null } = {}) {
  const els = getElements();
  if (!els.dialog) return;

  // Validate group scope still exists in user's circles
  if (
    searchState.groupId &&
    !state.groups.some((g) => String(g.id) === String(searchState.groupId))
  ) {
    searchState.groupId = '';
  }

  // Invalidate cached response counts/items so post-mutation reopens never show stale data
  searchState.lastResponse = null;
  searchState.flatItems = [];
  searchState.activeIndex = -1;
  searchState.error = null;
  if (els.resultsEl) {
    els.resultsEl.replaceChildren();
    els.resultsEl.hidden = false;
  }
  if (els.emptyEl) {
    els.emptyEl.replaceChildren();
    els.emptyEl.hidden = true;
  }
  if (els.countEl) els.countEl.textContent = '';
  if (els.input) {
    els.input.setAttribute('aria-expanded', 'false');
    els.input.removeAttribute('aria-activedescendant');
  }

  syncScopeSelectOptions();
  syncSearchControlsDom();
  openModal(els.dialog, { returnFocusTo: returnFocusTo || els.headerBtn });

  if (els.input) {
    els.input.value = searchState.query;
    els.input.focus();
    els.input.select();
  }

  scheduleSearchFetch(0);
}

export function closeGlobalSearch({ skipReturnFocus = false } = {}) {
  const { dialog } = getElements();
  if (dialog?.open) {
    closeModal(dialog, { skipReturnFocus });
  }
}

export function refreshGlobalSearchLocale() {
  updateGlobalSearchTriggerVisibility();
  const { dialog } = getElements();
  if (!dialog?.open) return;
  syncScopeSelectOptions();
  syncSearchControlsDom();
  renderGlobalSearchResults();
}

function resetFiltersAndRefetch() {
  const { input } = getElements();
  searchState.query = '';
  searchState.entity = 'all';
  searchState.groupId = '';
  searchState.status = 'all';
  searchState.groupBy = 'entity';
  searchState.activeIndex = -1;
  if (input) input.value = '';
  syncSearchControlsDom();
  scheduleSearchFetch(0);
}

function syncScopeSelectOptions() {
  const { scopeSelect } = getElements();
  if (!scopeSelect) return;
  const opts = [el('option', { value: '', text: t('search.scope_all_circles') })];
  for (const grp of state.groups || []) {
    const isCurrent = String(grp.id) === String(state.activeGroupId);
    const label = isCurrent
      ? t('search.scope_current_circle', { name: grp.name })
      : grp.name;
    opts.push(el('option', { value: String(grp.id), text: label }));
  }
  scopeSelect.replaceChildren(...opts);
  scopeSelect.value = searchState.groupId;
}

function syncSearchControlsDom() {
  const els = getElements();
  if (els.clearBtn) {
    els.clearBtn.hidden = String(searchState.query || '').length === 0;
  }

  // Progressive disclosure + Surprise Shield: status facet hidden when entity is my_wish/person/subgroup/group
  const statusVisible = STATUS_COMPATIBLE_ENTITIES.has(searchState.entity);
  if (!statusVisible && searchState.status !== 'all') {
    searchState.status = 'all';
  }
  if (els.statusWrap) {
    els.statusWrap.hidden = !statusVisible;
  }
  if (els.statusSelect) {
    els.statusSelect.value = searchState.status;
  }
  if (els.scopeSelect && els.scopeSelect.value !== searchState.groupId) {
    els.scopeSelect.value = searchState.groupId;
  }
  if (els.groupBySelect && els.groupBySelect.value !== searchState.groupBy) {
    els.groupBySelect.value = searchState.groupBy;
  }
  if (els.resetBtn) {
    els.resetBtn.hidden = isDefaultSearchFilters();
  }

  renderEntityFacetPills();
}

function renderEntityFacetPills() {
  const { entityBar } = getElements();
  if (!entityBar) return;

  const byEntity = Array.isArray(searchState.lastResponse?.facets?.by_entity)
    ? searchState.lastResponse.facets.by_entity
    : [];
  const countMap = new Map();
  let sumAll = 0;
  for (const f of byEntity) {
    const c = Number(f.count) || 0;
    countMap.set(f.entity_kind, c);
    sumAll += c;
  }
  const hasCounts = byEntity.length > 0;

  // Mount stable facet buttons once, then patch in-place so keyboard focus is never dropped!
  if (entityBar.childElementCount !== ENTITY_FACET_ORDER.length) {
    const pills = ENTITY_FACET_ORDER.map((kind) => {
      const btn = el(
        'button',
        {
          type: 'button',
          className: 'filter-pill search-facet-pill',
          'aria-pressed': 'false',
          dataset: { searchEntity: kind },
        },
        el('span', { className: 'search-facet-pill__label' }),
        el('span', { className: 'filter-pill__count', hidden: true })
      );
      btn.addEventListener('click', () => {
        if (searchState.entity === kind) return;
        searchState.entity = kind;
        if (!STATUS_COMPATIBLE_ENTITIES.has(kind)) {
          searchState.status = 'all';
        }
        searchState.activeIndex = -1;
        syncSearchControlsDom();
        scheduleSearchFetch(0);
      });
      return btn;
    });
    entityBar.replaceChildren(...pills);
  }

  for (const kind of ENTITY_FACET_ORDER) {
    const btn = entityBar.querySelector(`button[data-search-entity="${kind}"]`);
    if (!btn) continue;
    const selected = searchState.entity === kind;
    const count = kind === 'all' ? sumAll : countMap.get(kind) ?? 0;
    btn.classList.toggle('is-active', selected);
    btn.classList.toggle('is-zero', hasCounts && !selected && count === 0);
    btn.setAttribute('aria-pressed', selected ? 'true' : 'false');

    const labelEl = btn.querySelector('.search-facet-pill__label');
    if (labelEl) labelEl.textContent = t(ENTITY_LABEL_KEYS[kind]);

    const countEl = btn.querySelector('.filter-pill__count');
    if (countEl) {
      countEl.hidden = !hasCounts;
      countEl.dataset.facetCount = String(count);
      countEl.textContent = hasCounts ? `(${formatNumber(count)})` : '';
    }
  }
}

function scheduleSearchFetch(delayMs) {
  if (searchState.debounceTimer) {
    clearTimeout(searchState.debounceTimer);
    searchState.debounceTimer = null;
  }
  if (delayMs <= 0) {
    runGlobalSearchFetch();
  } else {
    searchState.debounceTimer = setTimeout(() => {
      searchState.debounceTimer = null;
      runGlobalSearchFetch();
    }, delayMs);
  }
}

async function runGlobalSearchFetch() {
  if (searchState.abortController) {
    searchState.abortController.abort();
  }
  const controller = new AbortController();
  searchState.abortController = controller;
  searchState.loading = true;
  searchState.error = null;
  updateLoadingIndicator();

  try {
    const resp = await api.globalSearch(
      {
        q: searchState.query,
        entity: searchState.entity,
        group_id: searchState.groupId || null,
        status: STATUS_COMPATIBLE_ENTITIES.has(searchState.entity) ? searchState.status : 'all',
        group_by: searchState.groupBy,
        sort: 'relevance',
        limit: 40,
      },
      { signal: controller.signal }
    );
    if (controller.signal.aborted || searchState.abortController !== controller) return;

    searchState.abortController = null;
    searchState.lastResponse = resp;
    searchState.loading = false;
    searchState.error = null;
    syncSearchControlsDom();
    renderGlobalSearchResults();
  } catch (err) {
    if (err?.name === 'AbortError' || controller.signal.aborted || searchState.abortController !== controller) {
      return;
    }
    searchState.abortController = null;
    searchState.lastResponse = null;
    searchState.loading = false;
    searchState.error = api.localizeApiError(err, 'search.error_generic');
    syncSearchControlsDom();
    updateLoadingIndicator();
    renderGlobalSearchResults();
  }
}

function updateLoadingIndicator() {
  const { spinnerEl, resultsEl } = getElements();
  if (spinnerEl) spinnerEl.hidden = !searchState.loading;
  if (resultsEl) {
    resultsEl.classList.toggle('is-loading', searchState.loading);
    resultsEl.setAttribute('aria-busy', searchState.loading ? 'true' : 'false');
  }
}

function renderGlobalSearchResults() {
  const els = getElements();
  if (!els.resultsEl) return;

  updateLoadingIndicator();

  if (searchState.error) {
    searchState.flatItems = [];
    searchState.activeIndex = -1;
    if (els.countEl) els.countEl.textContent = '';
    if (els.liveEl) els.liveEl.textContent = '';
    if (els.input) {
      els.input.setAttribute('aria-expanded', 'false');
      els.input.removeAttribute('aria-activedescendant');
    }
    els.resultsEl.replaceChildren();
    els.resultsEl.hidden = true;
    if (els.emptyEl) {
      els.emptyEl.hidden = false;
      els.emptyEl.replaceChildren(
        el(
          'div',
          { className: 'list-empty-match', role: 'alert' },
          el('span', { className: 'list-empty-match__icon', 'aria-hidden': 'true' }, svgIcon('alert-circle', 22)),
          el('p', { className: 'list-empty-match__desc', text: searchState.error })
        )
      );
    }
    return;
  }

  const resp = searchState.lastResponse;
  if (!resp) {
    searchState.flatItems = [];
    if (els.input) {
      els.input.setAttribute('aria-expanded', 'false');
      els.input.removeAttribute('aria-activedescendant');
    }
    return;
  }

  const results = Array.isArray(resp.results) ? resp.results : [];
  const totalMatches = Number(resp.total_matches) || 0;
  const truncated = Boolean(resp.truncated);

  const countText = truncated
    ? t('search.count_truncated', { shown: results.length, total: totalMatches })
    : tp('search.count_total', totalMatches, { count: totalMatches });

  if (els.countEl) els.countEl.textContent = countText;
  if (els.liveEl) {
    els.liveEl.textContent = '';
    requestAnimationFrame(() => {
      if (els.liveEl && els.dialog?.open && !searchState.error && searchState.lastResponse === resp) {
        els.liveEl.textContent = countText;
      }
    });
  }

  if (results.length === 0) {
    searchState.flatItems = [];
    searchState.activeIndex = -1;
    if (els.input) {
      els.input.setAttribute('aria-expanded', 'false');
      els.input.removeAttribute('aria-activedescendant');
    }
    els.resultsEl.replaceChildren();
    els.resultsEl.hidden = true;
    if (els.emptyEl) {
      els.emptyEl.hidden = false;
      els.emptyEl.replaceChildren(
        buildListEmptyMatch({
          title: t('search.empty_title'),
          description: t('search.empty_desc'),
          onReset: () => {
            resetFiltersAndRefetch();
            els.input?.focus();
          },
        })
      );
    }
    return;
  }

  if (els.emptyEl) {
    els.emptyEl.replaceChildren();
    els.emptyEl.hidden = true;
  }
  els.resultsEl.hidden = false;
  if (els.input) {
    els.input.setAttribute('aria-expanded', 'true');
  }

  // Highlight against the query that produced this response so highlights always match rendered rows
  const renderedQuery = typeof resp.query === 'string' ? resp.query : searchState.query;

  // Build WAI-ARIA 1.2 compliant listbox structure (role="group" -> role="option")
  const flatItems = [];
  const frag = document.createDocumentFragment();
  const groups = Array.isArray(resp.groups) ? resp.groups : [];

  if (searchState.groupBy !== 'none' && groups.length > 0) {
    let grpCounter = 0;
    for (const grp of groups) {
      const idxs = Array.isArray(grp.item_indices) ? grp.item_indices : [];
      if (idxs.length === 0) continue;

      const label = grp.entity_kind
        ? t(ENTITY_LABEL_KEYS[grp.entity_kind] || 'search.entity_all')
        : grp.label;
      const hdrId = `global-search-grp-hdr-${grpCounter}`;
      grpCounter += 1;

      const groupList = el('div', { className: 'search-result-group__list', role: 'none' });
      for (const origIdx of idxs) {
        const item = results[origIdx];
        if (!item) continue;
        const flatIdx = flatItems.length;
        flatItems.push(item);
        groupList.appendChild(buildSearchResultRow(item, flatIdx, renderedQuery));
      }

      frag.appendChild(
        el(
          'div',
          {
            className: 'search-result-group',
            role: 'group',
            'aria-labelledby': hdrId,
            dataset: { groupKey: grp.key },
          },
          el(
            'div',
            { className: 'search-result-group__header', role: 'presentation', 'aria-hidden': 'true' },
            el('span', { id: hdrId, className: 'search-result-group__title', text: label }),
            el('span', {
              className: 'search-result-group__count',
              'aria-hidden': 'true',
              text: formatNumber(grp.total_matches ?? idxs.length),
            })
          ),
          groupList
        )
      );
    }
  } else {
    const flatList = el('div', { className: 'search-result-group__list', role: 'none' });
    for (const item of results) {
      const flatIdx = flatItems.length;
      flatItems.push(item);
      flatList.appendChild(buildSearchResultRow(item, flatIdx, renderedQuery));
    }
    frag.appendChild(flatList);
  }

  searchState.flatItems = flatItems;
  if (searchState.activeIndex >= flatItems.length) {
    searchState.activeIndex = flatItems.length - 1;
  }

  els.resultsEl.replaceChildren(frag);
  syncActiveResultHighlight();
}

function buildSearchResultRow(item, flatIdx, query) {
  const optId = `global-search-opt-${flatIdx}`;
  const isActive = flatIdx === searchState.activeIndex;

  // Start visual (36x36): avatar / family / circle / wish thumbnail (consent-gated!)
  let leadingNode;
  if (item.entity_kind === 'person') {
    const personAvatarVariant =
      item.target_kind === 'managed_person'
        ? 'nologin'
        : item.target_kind === 'pending_member' || item.is_pending
          ? 'pending'
          : '';
    leadingNode = buildAvatar(
      { name: item.title, avatar_url: item.avatar_url || null },
      'sm',
      personAvatarVariant
    );
  } else if (item.entity_kind === 'subgroup') {
    leadingNode = buildFamilyAvatar('sm', item);
  } else if (item.entity_kind === 'group') {
    leadingNode = el(
      'span',
      { className: 'search-result-item__icon-box', 'aria-hidden': 'true' },
      svgIcon('gift', 16)
    );
  } else {
    const safeImg = sanitizeHttpUrl(item.image_url);
    if (safeImg && canLoadImageUrl(safeImg)) {
      const img = el('img', {
        className: 'search-result-item__thumb',
        src: safeImg,
        alt: '',
        loading: 'lazy',
        referrerpolicy: 'no-referrer',
      });
      img.addEventListener('error', () => {
        img.replaceWith(
          el(
            'span',
            { className: 'search-result-item__icon-box', 'aria-hidden': 'true' },
            svgIcon('gift', 16)
          )
        );
      });
      leadingNode = img;
    } else {
      leadingNode = el(
        'span',
        { className: 'search-result-item__icon-box', 'aria-hidden': 'true' },
        svgIcon(item.entity_kind === 'buying' ? 'bag' : 'gift', 16)
      );
    }
  }

  // Title with strictly XSS-safe highlight spans wrapped in <bdi> for RTL BiDi isolation
  const titleBdi = el('bdi');
  titleBdi.appendChild(buildHighlightedFragment(item.title, query));
  const titleNode = el('span', { className: 'search-result-item__title' }, titleBdi);

  // Calm, non-redundant metadata subtitle
  const metaParts = [];
  // Do not repeat entity type when already grouped under that entity's section header
  if (searchState.groupBy !== 'entity') {
    metaParts.push(t(ENTITY_LABEL_KEYS[item.entity_kind] || 'search.entity_all'));
  }
  if (item.entity_kind === 'group') {
    if (item.currency) metaParts.push(item.currency);
    if (item.subtitle && item.subtitle !== item.currency) {
      metaParts.push(item.subtitle);
    } else if (item.description && item.description !== item.currency) {
      metaParts.push(item.description);
    }
    if (metaParts.length === 0) {
      metaParts.push(t(ENTITY_LABEL_KEYS.group));
    }
  } else {
    if (item.group_name && searchState.groupBy !== 'group') {
      metaParts.push(item.group_name);
    }
    const isPersonalMyWish = item.entity_kind === 'my_wish' && item.target_kind !== 'subgroup';
    if (
      !isPersonalMyWish &&
      item.target_name &&
      item.entity_kind !== 'person' &&
      item.entity_kind !== 'subgroup' &&
      item.target_name !== item.title
    ) {
      metaParts.push(t('search.meta_for', { name: item.target_name }));
    }
    if (item.subgroup_name && item.entity_kind === 'person') {
      metaParts.push(item.subgroup_name);
    }
    if (item.is_pending) {
      metaParts.push(t('admin.pending_waiting'));
    }
  }

  const metaNode = el('span', { className: 'search-result-item__meta' });
  metaParts.forEach((part, idx) => {
    if (idx > 0) metaNode.appendChild(document.createTextNode(' · '));
    const partBdi = el('bdi');
    partBdi.appendChild(buildHighlightedFragment(part, query));
    metaNode.appendChild(partBdi);
  });

  // Trailing badges (STRICT Surprise Shield: NEVER render claim status on my_wish!)
  const badges = [];
  if (item.entity_kind === 'my_wish') {
    badges.push(
      el(
        'span',
        { className: 'status-badge status-badge--shield' },
        svgIcon('shield', 12),
        el('span', { text: t('search.badge_shielded') })
      )
    );
  } else if (item.claim_status) {
    badges.push(buildSearchStatusBadge(item));
  }

  if (typeof item.price_cents === 'number' && Number.isFinite(item.price_cents)) {
    badges.push(buildPriceBadge(item.price_cents, item.currency || 'EUR'));
  }

  const row = el(
    'div',
    {
      id: optId,
      role: 'option',
      tabindex: '-1',
      className: `search-result-item${isActive ? ' search-result-item--active' : ''}`,
      'aria-selected': isActive ? 'true' : 'false',
      dataset: {
        resultKey: item.result_key,
        entityKind: item.entity_kind,
        flatIdx: String(flatIdx),
      },
    },
    el('span', { className: 'search-result-item__leading', 'aria-hidden': 'true' }, leadingNode),
    el('span', { className: 'search-result-item__body' }, titleNode, metaNode),
    badges.length > 0 ? el('span', { className: 'search-result-item__badges' }, ...badges) : null,
    el('span', { className: 'search-result-item__arrow', 'aria-hidden': 'true' }, svgIcon('arrow-right', 15))
  );

  row.addEventListener('mousedown', (event) => {
    // Keep combobox input focused so mouse click doesn't fight aria-activedescendant
    event.preventDefault();
  });

  row.addEventListener('mouseenter', () => {
    searchState.activeIndex = flatIdx;
    syncActiveResultHighlight();
  });

  row.addEventListener('click', () => {
    activateResultAt(flatIdx);
  });

  return row;
}

function buildSearchStatusBadge(item) {
  switch (item.claim_status) {
    case 'available':
      return el(
        'span',
        { className: 'status-badge status-badge--available' },
        svgIcon('gift', 12),
        el('span', { text: t('present.status_available') })
      );
    case 'purchased':
      return el(
        'span',
        { className: 'status-badge status-badge--purchased' },
        svgIcon('check', 12),
        el('span', {
          text: item.claimed_by_me ? t('present.status_purchased_by_you') : t('search.status_purchased'),
        })
      );
    case 'claimed_by_me':
      return el(
        'span',
        { className: 'status-badge status-badge--mine' },
        svgIcon('bag', 12),
        el('span', { text: t('present.status_buying') })
      );
    case 'claimed_by_other':
    default:
      return el(
        'span',
        { className: 'status-badge status-badge--other' },
        svgIcon('lock', 12),
        el('span', {
          text: item.claimed_by_name
            ? t('present.status_claimed_by', { name: item.claimed_by_name })
            : t('search.status_claimed_other'),
        })
      );
  }
}

function moveActiveResult(delta) {
  const len = searchState.flatItems.length;
  if (len === 0) return;
  if (searchState.activeIndex < 0) {
    searchState.activeIndex = delta > 0 ? 0 : len - 1;
  } else {
    searchState.activeIndex = (searchState.activeIndex + delta + len) % len;
  }
  syncActiveResultHighlight({ scroll: true });
}

function syncActiveResultHighlight({ scroll = false } = {}) {
  const { resultsEl, input } = getElements();
  if (!resultsEl) return;
  const rows = resultsEl.querySelectorAll('.search-result-item');
  let activeId = '';
  rows.forEach((row) => {
    const idx = Number(row.dataset.flatIdx);
    const active = idx === searchState.activeIndex;
    row.classList.toggle('search-result-item--active', active);
    row.setAttribute('aria-selected', active ? 'true' : 'false');
    if (active) {
      activeId = row.id;
      if (scroll) {
        row.scrollIntoView({ block: 'nearest' });
      }
    }
  });
  if (input) {
    if (activeId) {
      input.setAttribute('aria-activedescendant', activeId);
    } else {
      input.removeAttribute('aria-activedescendant');
    }
  }
}

function activateResultAt(idx) {
  const item = searchState.flatItems[idx];
  if (!item) return;
  // Skip returning focus to #btn-global-search so deep-link navigation cleanly owns focus & scroll.
  // Screen-reader announcement fires inside onNavigate after any cross-circle async render settles.
  closeGlobalSearch({ skipReturnFocus: true });
  if (typeof searchState.onNavigate === 'function') {
    searchState.onNavigate(item);
  }
}
