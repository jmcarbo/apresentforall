/**
 * Centralized Application State — A Present For All
 *
 * Privacy-by-Design localStorage Gating:
 * Optional preference keys (apfa_active_group_id, apfa_active_tab, apfa_locale,
 * apfa_a11y) are NEVER written to localStorage unless consent.preferences === true,
 * and are immediately cleared whenever preferences consent is withdrawn or GPC is active.
 */

import { t } from './i18n/index.js';

export const STORAGE_KEYS = Object.freeze({
  ACTIVE_GROUP_ID: 'apfa_active_group_id',
  ACTIVE_TAB: 'apfa_active_tab',
  LOCALE: 'apfa_locale',
  A11Y: 'apfa_a11y',
});

const VALID_TABS = new Set([
  'my-wishlist',
  'others-wishlists',
  'my-buying',
  'people-families',
  'group-status',
]);

export const DEFAULT_A11Y = Object.freeze({
  contrast: 'default',     // 'default' | 'high' | 'standard'
  textScale: '100',        // '100' | '115' | '130'
  reducedMotion: false,    // boolean
  readingSpacing: false,   // boolean
});

function detectBrowserGpc() {
  return Boolean(typeof navigator !== 'undefined' && navigator.globalPrivacyControl === true);
}

function createDefaultConsent() {
  const gpc = detectBrowserGpc();
  return {
    loaded: false,
    has_choice: false,
    necessary: true,
    preferences: false,
    external_media: false,
    gpc_signal_detected: gpc,
    gpc_applied: gpc,
    locale: 'en',
    policy_version: '2026-12-10',
    updated_at: null,
    expires_at: null,
    ttl_days: 180,
  };
}

function readRawStorage(key) {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function removeRawStorage(key) {
  try {
    window.localStorage.removeItem(key);
  } catch {
    // Ignore storage quota / private mode failures
  }
}

function writeConsentedStorage(key, value) {
  if (!isPreferencesStorageAllowed()) {
    removeRawStorage(key);
    return;
  }
  try {
    if (value == null || value === '') {
      window.localStorage.removeItem(key);
    } else {
      window.localStorage.setItem(key, String(value));
    }
  } catch {
    // Ignore storage quota / private mode failures
  }
}

export function clearPreferenceStorage() {
  removeRawStorage(STORAGE_KEYS.ACTIVE_GROUP_ID);
  removeRawStorage(STORAGE_KEYS.ACTIVE_TAB);
  removeRawStorage(STORAGE_KEYS.LOCALE);
  removeRawStorage(STORAGE_KEYS.A11Y);
}

export const LIST_TOOLBAR_DEFAULTS = Object.freeze({
  'my-wishlist': { groupBy: 'none', sortBy: 'newest', facets: { price: 'all', link: 'all' } },
  'my-subgroup-wishlist': { groupBy: 'none', sortBy: 'newest', facets: { price: 'all', link: 'all' } },
  'others-wishlists': {
    groupBy: 'recipient',
    sortBy: 'default',
    facets: { recipient: 'all', status: 'all', recipientType: 'all', price: 'all' },
  },
  'my-buying': { groupBy: 'none', sortBy: 'status', facets: { status: 'all', family: 'all' } },
  'budget-subgroups': { groupBy: 'none', sortBy: 'name', facets: { status: 'all' } },
  subgroups: { groupBy: 'none', sortBy: 'name', facets: { members: 'all' } },
  people: { groupBy: 'type', sortBy: 'name', facets: { type: 'all', family: 'all' } },
  'status-missing-actions': { groupBy: 'none', sortBy: 'severity', facets: { severity: 'all' } },
  'status-subgroups': { groupBy: 'none', sortBy: 'default', facets: { readiness: 'all' } },
  'mail-activity': { groupBy: 'none', sortBy: 'newest', facets: { direction: 'all', status: 'all' } },
});

export function createInitialListToolbarsState() {
  const store = {};
  for (const [surface, def] of Object.entries(LIST_TOOLBAR_DEFAULTS)) {
    store[surface] = {
      query: '',
      groupBy: def.groupBy,
      sortBy: def.sortBy,
      facets: { ...def.facets },
      drawerOpen: false,
    };
  }
  return store;
}

function createInitialState() {
  return {
    user: null,
    groups: [],
    activeGroupId: null,
    activeGroupDetail: null,
    groupStatus: null,
    groupStatusError: false,
    activeTab: 'my-wishlist',
    selectedMemberId: 'all',
    myWishlist: [],
    myWishlistRevealOwnClaims: false,
    mySubgroupWishlist: [],
    mySubgroup: null,
    othersWishlists: [],      // [{ user: { id, name, avatar_url, subgroup_id, subgroup_name }, presents: [...] }]
    othersManagedPersons: [], // [{ person: { id, name, email, notes, subgroup_id, subgroup_name, is_minor, parental_consent_attested }, presents: [...] }]
    othersSubgroups: [],      // [{ subgroup: { id, name, description }, presents: [...] }]
    myBuying: [],
    myBudget: null,
    pendingDeletePresent: null,
    pendingConfirmAction: null,
    busyPresentIds: new Set(),
    busyPendingResendIds: new Map(),
    mailStatus: null,
    mailPreferences: null,
    mailActivity: [],
    consent: createDefaultConsent(),
    legalNotice: null,
    a11y: { ...DEFAULT_A11Y },
    listToolbars: createInitialListToolbarsState(),
  };
}

export const state = createInitialState();

export function resetState({ clearAllStorage = false } = {}) {
  removeRawStorage(STORAGE_KEYS.ACTIVE_GROUP_ID);
  removeRawStorage(STORAGE_KEYS.ACTIVE_TAB);
  const prevConsent = { ...state.consent };
  const prevLegalNotice = state.legalNotice;
  const prevA11y = { ...state.a11y };

  if (clearAllStorage) {
    clearPreferenceStorage();
  }

  const fresh = createInitialState();
  fresh.activeGroupId = null;
  fresh.activeTab = 'my-wishlist';
  fresh.legalNotice = prevLegalNotice;
  if (!clearAllStorage) {
    fresh.consent = prevConsent;
    fresh.a11y = prevA11y;
  }
  Object.assign(state, fresh);
}

/* ==========================================================================
   Consent, Compliance & Accessibility State
   ========================================================================== */

export function setLegalNotice(notice) {
  state.legalNotice = notice || null;
}

export function isGpcActive() {
  return Boolean(state.consent?.gpc_signal_detected || detectBrowserGpc());
}

export function isPreferencesStorageAllowed() {
  return Boolean(state.consent?.preferences) && !isGpcActive();
}

export function isExternalMediaAllowed() {
  return Boolean(state.consent?.external_media) && !isGpcActive();
}

export function setConsent(next = {}, { currentLocale = null, persistRuntime = false } = {}) {
  const prevAllowed = isPreferencesStorageAllowed();
  const browserGpc = detectBrowserGpc();
  const gpcLive = Boolean(next.gpc_signal_detected || browserGpc);
  const gpcApplied = Boolean(next.gpc_applied ?? gpcLive);

  state.consent = {
    loaded: next.loaded !== undefined ? Boolean(next.loaded) : true,
    has_choice: next.has_choice !== undefined ? Boolean(next.has_choice) : state.consent.has_choice,
    necessary: true,
    preferences: gpcLive ? false : Boolean(next.preferences),
    external_media: gpcLive ? false : Boolean(next.external_media),
    gpc_signal_detected: gpcLive,
    gpc_applied: gpcApplied,
    locale: next.locale || state.consent.locale || 'en',
    policy_version: next.policy_version || state.consent.policy_version || '2026-12-10',
    updated_at: next.updated_at !== undefined ? next.updated_at : state.consent.updated_at,
    expires_at: next.expires_at !== undefined ? next.expires_at : state.consent.expires_at,
    ttl_days: typeof next.ttl_days === 'number' ? next.ttl_days : state.consent.ttl_days || 180,
  };

  if (!isPreferencesStorageAllowed()) {
    clearPreferenceStorage();
  } else if (!prevAllowed && persistRuntime) {
    // User actively enabled Functional Preferences — persist current runtime choices
    writeConsentedStorage(STORAGE_KEYS.ACTIVE_GROUP_ID, state.activeGroupId);
    writeConsentedStorage(STORAGE_KEYS.ACTIVE_TAB, state.activeTab);
    if (currentLocale) {
      writeConsentedStorage(STORAGE_KEYS.LOCALE, currentLocale);
    }
    writeConsentedStorage(STORAGE_KEYS.A11Y, JSON.stringify(state.a11y));
  }
}

/**
 * Hydrate saved UI/locale/a11y preferences from localStorage ONLY when preferences consent is granted.
 * @returns {{ locale: string | null, a11y: typeof DEFAULT_A11Y | null, activeGroupId: string | null, activeTab: string | null }}
 */
export function hydrateConsentedPreferences() {
  if (!isPreferencesStorageAllowed()) {
    clearPreferenceStorage();
    return { locale: null, a11y: null, activeGroupId: null, activeTab: null };
  }

  const savedGroupId = readRawStorage(STORAGE_KEYS.ACTIVE_GROUP_ID);
  if (savedGroupId && !state.activeGroupId) {
    state.activeGroupId = savedGroupId;
  }

  const savedTab = readRawStorage(STORAGE_KEYS.ACTIVE_TAB);
  if (savedTab && VALID_TABS.has(savedTab)) {
    state.activeTab = savedTab;
  }

  const savedLocale = readRawStorage(STORAGE_KEYS.LOCALE);

  let parsedA11y = null;
  const rawA11y = readRawStorage(STORAGE_KEYS.A11Y);
  if (rawA11y) {
    try {
      const obj = JSON.parse(rawA11y);
      if (obj && typeof obj === 'object') {
        parsedA11y = {
          contrast:
            obj.contrast === 'high' || obj.contrast === 'standard' ? obj.contrast : 'default',
          textScale:
            obj.textScale === '115' || obj.textScale === '130'
              ? obj.textScale
              : obj.fontScale === '115' || obj.fontScale === '130'
                ? obj.fontScale
                : '100',
          reducedMotion: Boolean(obj.reducedMotion || obj.motion === 'reduced'),
          readingSpacing: Boolean(obj.readingSpacing || obj.reading === 'enhanced'),
        };
        state.a11y = { ...parsedA11y };
      }
    } catch {
      parsedA11y = null;
    }
  }

  return {
    locale: savedLocale,
    a11y: parsedA11y,
    activeGroupId: state.activeGroupId,
    activeTab: state.activeTab,
  };
}

export function persistLocalePreference(locale) {
  writeConsentedStorage(STORAGE_KEYS.LOCALE, locale);
}

export function setA11yPreference(partial) {
  state.a11y = {
    ...state.a11y,
    ...partial,
  };
  writeConsentedStorage(STORAGE_KEYS.A11Y, JSON.stringify(state.a11y));
}

export function resetA11yPreferences() {
  state.a11y = { ...DEFAULT_A11Y };
  writeConsentedStorage(STORAGE_KEYS.A11Y, JSON.stringify(state.a11y));
}

/* ==========================================================================
   User, Mail & Group Workspace State
   ========================================================================== */

export function setUser(user) {
  state.user = user;
}

export function setMailStatus(status) {
  state.mailStatus = status || null;
}

export function setMailPreferences(preferences) {
  state.mailPreferences = preferences || null;
}

export function setMailActivity(activity) {
  state.mailActivity = Array.isArray(activity) ? activity : [];
}

export function setGroupStatus(status, { error = false } = {}) {
  state.groupStatus = status || null;
  state.groupStatusError = Boolean(error) && !state.groupStatus;
}

export function clearActiveGroupWorkspace() {
  state.activeGroupDetail = null;
  state.groupStatus = null;
  state.groupStatusError = false;
  state.selectedMemberId = 'all';
  state.myWishlist = [];
  state.myWishlistRevealOwnClaims = false;
  state.mySubgroupWishlist = [];
  state.mySubgroup = null;
  state.othersWishlists = [];
  state.othersManagedPersons = [];
  state.othersSubgroups = [];
  state.myBuying = [];
  state.myBudget = null;
  state.pendingDeletePresent = null;
  state.pendingConfirmAction = null;
  state.busyPresentIds.clear();
  const prevMailToolbar = state.listToolbars?.['mail-activity'];
  state.listToolbars = createInitialListToolbarsState();
  if (prevMailToolbar) {
    state.listToolbars['mail-activity'] = prevMailToolbar;
  }
  state.busyPendingResendIds.clear();
}

export function setGroups(groups) {
  state.groups = Array.isArray(groups) ? groups : [];
  if (state.groups.length === 0) {
    state.activeGroupId = null;
    clearActiveGroupWorkspace();
    writeConsentedStorage(STORAGE_KEYS.ACTIVE_GROUP_ID, null);
    return;
  }

  const stillExists = state.groups.some((g) => String(g.id) === String(state.activeGroupId));
  if (!stillExists) {
    clearActiveGroupWorkspace();
    setActiveGroupId(state.groups[0].id);
  }
}

export function setActiveGroupId(groupId) {
  const nextId = groupId != null ? String(groupId) : null;
  if (state.activeGroupId !== nextId) {
    clearActiveGroupWorkspace();
  }
  state.activeGroupId = nextId;
  state.selectedMemberId = 'all';
  writeConsentedStorage(STORAGE_KEYS.ACTIVE_GROUP_ID, state.activeGroupId);
}

export function setActiveGroupDetail(group) {
  state.activeGroupDetail = group || null;
}

export function setActiveTab(tab) {
  if (VALID_TABS.has(tab)) {
    state.activeTab = tab;
    writeConsentedStorage(STORAGE_KEYS.ACTIVE_TAB, tab);
  }
}

export function setSelectedMemberId(memberId) {
  const val = memberId || 'all';
  state.selectedMemberId = val;
  if (state.listToolbars?.['others-wishlists']?.facets) {
    state.listToolbars['others-wishlists'].facets.recipient = val;
  }
}

function isValidFilterSelection(filterKey) {
  if (!filterKey || filterKey === 'all') return true;
  if (filterKey.startsWith('subgroup:')) {
    const sgId = filterKey.slice('subgroup:'.length);
    return state.othersSubgroups.some((e) => String((e.subgroup || e)?.id) === sgId);
  }
  if (filterKey.startsWith('person:')) {
    const pId = filterKey.slice('person:'.length);
    return state.othersManagedPersons.some((e) => String((e.person || e)?.id) === pId);
  }
  return state.othersWishlists.some((e) => String(e.user?.id) === String(filterKey));
}

function syncGroupSummaryFromDetail(group) {
  if (!group || !group.id) return;
  const idx = state.groups.findIndex((g) => String(g.id) === String(group.id));
  if (idx === -1) return;
  const existing = state.groups[idx];
  state.groups[idx] = {
    ...existing,
    name: group.name ?? existing.name,
    description: group.description ?? existing.description,
    currency: group.currency ?? existing.currency,
    is_creator: typeof group.is_creator === 'boolean' ? group.is_creator : existing.is_creator,
    is_admin: typeof group.is_admin === 'boolean' ? group.is_admin : existing.is_admin,
    reveal_own_claims:
      typeof group.reveal_own_claims === 'boolean'
        ? group.reveal_own_claims
        : existing.reveal_own_claims,
    member_count:
      typeof group.member_count === 'number'
        ? group.member_count
        : Array.isArray(group.members)
          ? group.members.length
          : existing.member_count,
    pending_member_count: Array.isArray(group.pending_members)
      ? group.pending_members.length
      : existing.pending_member_count,
  };
}

export function setGroupWorkspaceData({
  group,
  groupStatus,
  groupStatusError,
  myWishlist,
  myWishlistRevealOwnClaims,
  mySubgroupWishlist,
  mySubgroup,
  othersWishlists,
  othersManagedPersons,
  othersSubgroups,
  myBuying,
  myBudget,
}) {
  if (group !== undefined) {
    state.activeGroupDetail = group;
    if (group && typeof group.reveal_own_claims === 'boolean') {
      state.myWishlistRevealOwnClaims = group.reveal_own_claims;
    }
    syncGroupSummaryFromDetail(group);
  }
  if (groupStatus !== undefined) {
    state.groupStatus = groupStatus || null;
    if (groupStatusError === undefined) {
      state.groupStatusError = false;
    }
  }
  if (groupStatusError !== undefined) {
    state.groupStatusError = Boolean(groupStatusError) && !state.groupStatus;
  }
  if (myWishlist !== undefined) {
    state.myWishlist = Array.isArray(myWishlist) ? myWishlist : [];
  }
  if (myWishlistRevealOwnClaims !== undefined) {
    const reveal = Boolean(myWishlistRevealOwnClaims);
    state.myWishlistRevealOwnClaims = reveal;
    if (state.activeGroupDetail) {
      state.activeGroupDetail = {
        ...state.activeGroupDetail,
        reveal_own_claims: reveal,
      };
      syncGroupSummaryFromDetail(state.activeGroupDetail);
    }
  }
  if (mySubgroupWishlist !== undefined) {
    state.mySubgroupWishlist = Array.isArray(mySubgroupWishlist) ? mySubgroupWishlist : [];
  }
  if (mySubgroup !== undefined) {
    state.mySubgroup = mySubgroup || null;
  }
  if (othersWishlists !== undefined) {
    state.othersWishlists = Array.isArray(othersWishlists) ? othersWishlists : [];
  }
  if (othersManagedPersons !== undefined) {
    state.othersManagedPersons = Array.isArray(othersManagedPersons) ? othersManagedPersons : [];
  }
  if (othersSubgroups !== undefined) {
    state.othersSubgroups = Array.isArray(othersSubgroups) ? othersSubgroups : [];
  }
  if (
    othersWishlists !== undefined ||
    othersManagedPersons !== undefined ||
    othersSubgroups !== undefined
  ) {
    if (!isValidFilterSelection(state.selectedMemberId)) {
      state.selectedMemberId = 'all';
      if (state.listToolbars?.['others-wishlists']?.facets) {
        state.listToolbars['others-wishlists'].facets.recipient = 'all';
      }
    }
  }
  if (myBuying !== undefined) {
    state.myBuying = Array.isArray(myBuying) ? myBuying : [];
  }
  if (myBudget !== undefined) {
    state.myBudget = myBudget || null;
  }
}

export function getMissingActionsCount() {
  if (typeof state.groupStatus?.missing_action_count === 'number') {
    return state.groupStatus.missing_action_count;
  }
  return Array.isArray(state.groupStatus?.missing_actions)
    ? state.groupStatus.missing_actions.length
    : 0;
}

/* ==========================================================================
   Derived Selectors
   ========================================================================== */

export function getActiveCurrency() {
  const activeId = state.activeGroupId != null ? String(state.activeGroupId) : null;
  const fromDetail =
    activeId && String(state.activeGroupDetail?.id) === activeId
      ? state.activeGroupDetail?.currency
      : null;
  if (typeof fromDetail === 'string' && fromDetail.trim()) return fromDetail.trim().toUpperCase();
  const fromBudget =
    activeId && String(state.myBudget?.group_id) === activeId ? state.myBudget?.currency : null;
  if (typeof fromBudget === 'string' && fromBudget.trim()) return fromBudget.trim().toUpperCase();
  const summary = state.groups.find((g) => String(g.id) === String(state.activeGroupId));
  if (typeof summary?.currency === 'string' && summary.currency.trim()) {
    return summary.currency.trim().toUpperCase();
  }
  return 'EUR';
}

export function getMembers() {
  return Array.isArray(state.activeGroupDetail?.members) ? state.activeGroupDetail.members : [];
}

export function getManagedPersons() {
  return Array.isArray(state.activeGroupDetail?.managed_persons)
    ? state.activeGroupDetail.managed_persons
    : [];
}

export function getPendingMembers() {
  return Array.isArray(state.activeGroupDetail?.pending_members)
    ? state.activeGroupDetail.pending_members
    : [];
}

export function getSubgroups() {
  return Array.isArray(state.activeGroupDetail?.subgroups) ? state.activeGroupDetail.subgroups : [];
}

export function getTotalPeopleCount() {
  const members = getMembers();
  const managed = getManagedPersons();
  if (members.length > 0 || managed.length > 0) {
    return members.length + managed.length;
  }
  const summary = state.groups.find((g) => String(g.id) === String(state.activeGroupId));
  return typeof summary?.member_count === 'number' ? summary.member_count : 0;
}

export function getActiveGroupSummary() {
  return state.groups.find((g) => String(g.id) === String(state.activeGroupId)) || null;
}

export function isActiveGroupCreator() {
  const detail = state.activeGroupDetail;
  const summary = getActiveGroupSummary();
  if (typeof detail?.is_creator === 'boolean') {
    return detail.is_creator;
  }
  if (typeof summary?.is_creator === 'boolean') {
    return summary.is_creator;
  }
  const createdBy = detail?.created_by || summary?.created_by;
  if (createdBy && state.user?.id) {
    return String(createdBy) === String(state.user.id);
  }
  return false;
}

export function isActiveGroupAdmin() {
  const detail = state.activeGroupDetail;
  const summary = getActiveGroupSummary();
  if (typeof detail?.is_admin === 'boolean') {
    return detail.is_admin;
  }
  if (typeof summary?.is_admin === 'boolean') {
    return summary.is_admin;
  }
  return isActiveGroupCreator();
}

export function canRevealOwnClaims() {
  if (!isActiveGroupAdmin()) return false;
  if (typeof state.activeGroupDetail?.reveal_own_claims === 'boolean') {
    return state.activeGroupDetail.reveal_own_claims;
  }
  if (typeof state.myWishlistRevealOwnClaims === 'boolean') {
    return state.myWishlistRevealOwnClaims;
  }
  return Boolean(getActiveGroupSummary()?.reveal_own_claims);
}

export function getActiveGroupCreatorName() {
  const detail = state.activeGroupDetail;
  const summary = getActiveGroupSummary();
  const explicit = String(detail?.creator_name || summary?.creator_name || '').trim();
  if (explicit) return explicit;
  const createdBy = detail?.created_by || summary?.created_by;
  if (createdBy) {
    const member = getMembers().find((m) => String(m.id) === String(createdBy));
    if (member?.name && member.name.trim()) {
      return member.name.trim();
    }
  }
  return '';
}

export function getMySubgroup() {
  if (state.mySubgroup && state.mySubgroup.id) {
    return state.mySubgroup;
  }
  const myId = state.user?.id;
  if (!myId) return null;
  const me = getMembers().find((m) => String(m.id) === String(myId));
  if (!me || !me.subgroup_id) return null;
  const sg = getSubgroups().find((s) => String(s.id) === String(me.subgroup_id));
  if (sg) return sg;
  return {
    id: me.subgroup_id,
    name: me.subgroup_name || t('people.family_fallback'),
    description: '',
  };
}

export function getVisibleOtherSubgroups() {
  const mySg = getMySubgroup();
  const mySgId = mySg ? String(mySg.id) : null;
  return state.othersSubgroups.filter((entry) => {
    const sg = entry.subgroup || entry;
    if (!sg || !sg.id) return false;
    return !mySgId || String(sg.id) !== mySgId;
  });
}

function countAvailableInEntries(entries) {
  let count = 0;
  for (const entry of entries) {
    const presents = Array.isArray(entry.presents) ? entry.presents : [];
    for (const p of presents) {
      if (!p.claimed_by_id && !p.claimed_by_me) {
        count += 1;
      }
    }
  }
  return count;
}

function countTotalInEntries(entries) {
  let count = 0;
  for (const entry of entries) {
    count += Array.isArray(entry.presents) ? entry.presents.length : 0;
  }
  return count;
}

export function getAvailableOthersCount() {
  return (
    countAvailableInEntries(getVisibleOtherSubgroups()) +
    countAvailableInEntries(state.othersManagedPersons) +
    countAvailableInEntries(state.othersWishlists)
  );
}

export function getTotalOthersPresentsCount() {
  return (
    countTotalInEntries(getVisibleOtherSubgroups()) +
    countTotalInEntries(state.othersManagedPersons) +
    countTotalInEntries(state.othersWishlists)
  );
}

export function buyingCost(item) {
  return item.shared_purchase ? item.shared_purchase.my_share_cents : item.price_cents;
}

export function getBuyingCounts() {
  const total = state.myBuying.length;
  const purchased = state.myBuying.filter((p) => Boolean(p.purchased)).length;
  let committedCents = 0;
  let purchasedCents = 0;
  let pricedCount = 0;
  for (const item of state.myBuying) {
    const cost = buyingCost(item);
    if (Number.isFinite(cost)) {
      committedCents += cost;
      pricedCount += 1;
      if (item.purchased) {
        purchasedCents += cost;
      }
    }
  }
  return { total, purchased, committedCents, purchasedCents, pricedCount };
}

export function findMyPresentById(presentId) {
  const idStr = String(presentId);
  return (
    state.myWishlist.find((p) => String(p.id) === idStr) ||
    state.mySubgroupWishlist.find((p) => String(p.id) === idStr) ||
    null
  );
}

// These lists refresh independently. A moved wish may still appear in the
// previous tab's cache, so use the tab whose card triggered the action.
export function findAnyPresentById(presentId, tab = null) {
  const idStr = String(presentId);
  if (tab !== 'others-wishlists') {
    const mine = state.myWishlist.find((p) => String(p.id) === idStr);
    if (mine) {
      return { present: mine, source: 'my', ownerName: state.user?.name || '' };
    }
    const mySg = state.mySubgroupWishlist.find((p) => String(p.id) === idStr);
    if (mySg) {
      return {
        present: mySg,
        source: 'my_subgroup',
        ownerName: getMySubgroup()?.name || t('people.family_fallback'),
      };
    }
    if (tab === 'my-wishlist') return null;
  }
  for (const entry of state.othersWishlists) {
    const presents = Array.isArray(entry.presents) ? entry.presents : [];
    const found = presents.find((p) => String(p.id) === idStr);
    if (found) {
      return {
        present: found,
        source: 'member',
        ownerName: entry.user?.name || t('app.member_fallback'),
      };
    }
  }
  for (const entry of state.othersManagedPersons) {
    const presents = Array.isArray(entry.presents) ? entry.presents : [];
    const found = presents.find((p) => String(p.id) === idStr);
    if (found) {
      const person = entry.person || entry;
      return {
        present: found,
        source: 'managed_person',
        ownerName: person?.name || t('people.person_fallback'),
      };
    }
  }
  for (const entry of state.othersSubgroups) {
    const presents = Array.isArray(entry.presents) ? entry.presents : [];
    const found = presents.find((p) => String(p.id) === idStr);
    if (found) {
      const sg = entry.subgroup || entry;
      return {
        present: found,
        source: 'subgroup',
        ownerName: sg?.name || t('people.family_fallback'),
      };
    }
  }
  return null;
}

export function findSubgroupBudget(subgroupId) {
  if (!subgroupId || !state.myBudget) return null;
  const list = Array.isArray(state.myBudget.subgroups) ? state.myBudget.subgroups : [];
  const target = String(subgroupId);
  return (
    list.find((entry) => String(entry.subgroup_id ?? entry.id ?? '') === target) || null
  );
}

export function isMailConfigured() {
  return Boolean(state.mailStatus?.configured);
}

export function getMailPublicUrl() {
  const configuredUrl = String(state.mailStatus?.app_public_url || '').trim().replace(/\/+$/, '');
  if (configuredUrl) return configuredUrl;
  return window.location.origin.replace(/\/+$/, '');
}
