/**
 * Centralized Application State — A Present For All
 *
 * Privacy-by-Design localStorage Gating:
 * Optional preference keys (apfa_active_group_id, apfa_active_tab, apfa_locale,
 * apfa_a11y) are NEVER written to localStorage unless consent.preferences === true,
 * and are immediately erased whenever preferences consent is withdrawn.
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
]);

export const DEFAULT_A11Y = Object.freeze({
  contrast: 'default',
  fontScale: '100',
  motion: 'default',
  reading: 'default',
});

function createDefaultConsent() {
  return {
    loaded: false,
    saved: false,
    preferences: false,
    external_media: false,
    gpc_detected: Boolean(typeof navigator !== 'undefined' && navigator.globalPrivacyControl === true),
    policy_version: '2026-12-01',
    updated_at: null,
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
    // Ignore private mode / storage quota errors
  }
}

function writeConsentedStorage(key, value) {
  if (!state.consent.preferences) {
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

function createInitialState() {
  return {
    user: null,
    groups: [],
    activeGroupId: null,
    activeGroupDetail: null,
    activeTab: 'my-wishlist',
    selectedMemberId: 'all',
    myWishlist: [],
    mySubgroupWishlist: [],
    mySubgroup: null,
    othersWishlists: [],      // [{ user: { id, name, avatar_url, subgroup_id, subgroup_name }, presents: [...] }]
    othersManagedPersons: [], // [{ person: { id, name, email, notes, subgroup_id, subgroup_name, is_minor }, presents: [...] }]
    othersSubgroups: [],      // [{ subgroup: { id, name, description }, presents: [...] }]
    myBuying: [],
    myBudget: null,
    pendingDeletePresent: null,
    pendingConfirmAction: null,
    busyPresentIds: new Set(),
    consent: createDefaultConsent(),
    complianceInfo: null,
    a11y: { ...DEFAULT_A11Y },
  };
}

export const state = createInitialState();

export function resetState({ clearAllStorage = false } = {}) {
  removeRawStorage(STORAGE_KEYS.ACTIVE_GROUP_ID);
  removeRawStorage(STORAGE_KEYS.ACTIVE_TAB);
  const prevConsent = { ...state.consent };
  const prevComplianceInfo = state.complianceInfo;
  const prevA11y = { ...state.a11y };

  if (clearAllStorage) {
    clearPreferenceStorage();
  }

  const fresh = createInitialState();
  fresh.activeGroupId = null;
  fresh.activeTab = 'my-wishlist';
  if (!clearAllStorage) {
    fresh.consent = prevConsent;
    fresh.complianceInfo = prevComplianceInfo;
    fresh.a11y = prevA11y;
  }
  Object.assign(state, fresh);
}

/* ==========================================================================
   Consent, Compliance & Accessibility State
   ========================================================================== */

export function setComplianceInfo(info) {
  state.complianceInfo = info || null;
}

export function isPreferencesStorageAllowed() {
  return Boolean(state.consent?.preferences);
}

export function isExternalMediaAllowed() {
  return Boolean(state.consent?.external_media);
}

export function setConsent(next = {}, { currentLocale = null } = {}) {
  const prevPrefs = Boolean(state.consent.preferences);
  const gpcBrowser = Boolean(typeof navigator !== 'undefined' && navigator.globalPrivacyControl === true);

  state.consent = {
    loaded: next.loaded !== undefined ? Boolean(next.loaded) : true,
    saved: next.saved !== undefined ? Boolean(next.saved) : state.consent.saved,
    preferences: Boolean(next.preferences),
    external_media: Boolean(next.external_media),
    gpc_detected: Boolean(next.gpc_detected || gpcBrowser),
    policy_version: next.policy_version || state.consent.policy_version || '2026-12-01',
    updated_at: next.updated_at !== undefined ? next.updated_at : state.consent.updated_at,
  };

  if (!state.consent.preferences) {
    clearPreferenceStorage();
  } else if (!prevPrefs) {
    // User explicitly enabled Functional Preferences — persist current runtime choices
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
  if (!state.consent.preferences) {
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
        parsedA11y = normalizeA11y(obj);
        state.a11y = { ...parsedA11y };
      }
    } catch {
      // Ignore malformed stored JSON
    }
  }

  return {
    locale: savedLocale || null,
    a11y: parsedA11y,
    activeGroupId: state.activeGroupId,
    activeTab: state.activeTab,
  };
}

export function saveLocalePreference(localeCode) {
  if (!state.consent.preferences) return;
  writeConsentedStorage(STORAGE_KEYS.LOCALE, localeCode);
}

function normalizeA11y(raw = {}) {
  const fontScale = ['100', '115', '130'].includes(String(raw.fontScale))
    ? String(raw.fontScale)
    : '100';
  const contrast =
    raw.contrast === 'high' ? 'high' : raw.contrast === 'standard' ? 'standard' : 'default';
  return {
    contrast,
    fontScale,
    motion: raw.motion === 'reduced' ? 'reduced' : 'default',
    reading: raw.reading === 'enhanced' ? 'enhanced' : 'default',
  };
}

export function setA11ySettings(partial = {}) {
  state.a11y = normalizeA11y({ ...state.a11y, ...partial });
  if (state.consent.preferences) {
    writeConsentedStorage(STORAGE_KEYS.A11Y, JSON.stringify(state.a11y));
  }
  return state.a11y;
}

export function resetA11ySettings() {
  state.a11y = { ...DEFAULT_A11Y };
  if (state.consent.preferences) {
    writeConsentedStorage(STORAGE_KEYS.A11Y, JSON.stringify(state.a11y));
  }
  return state.a11y;
}

/* ==========================================================================
   User & Workspace State Mutators
   ========================================================================== */

export function setUser(user) {
  state.user = user;
}

export function setGroups(groups) {
  state.groups = Array.isArray(groups) ? groups : [];
  if (state.groups.length === 0) {
    state.activeGroupId = null;
    state.activeGroupDetail = null;
    removeRawStorage(STORAGE_KEYS.ACTIVE_GROUP_ID);
    return;
  }

  const stillExists = state.groups.some((g) => String(g.id) === String(state.activeGroupId));
  if (!stillExists) {
    setActiveGroupId(state.groups[0].id);
  }
}

export function setActiveGroupId(groupId) {
  state.activeGroupId = groupId != null ? String(groupId) : null;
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
  state.selectedMemberId = memberId || 'all';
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

export function setGroupWorkspaceData({
  group,
  myWishlist,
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
  }
  if (myWishlist !== undefined) {
    state.myWishlist = Array.isArray(myWishlist) ? myWishlist : [];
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
    }
  }
  if (myBuying !== undefined) {
    state.myBuying = Array.isArray(myBuying) ? myBuying : [];
  }
  if (myBudget !== undefined) {
    state.myBudget = myBudget || null;
  }
}

/* ==========================================================================
   Derived Selectors
   ========================================================================== */

export function getActiveCurrency() {
  const fromDetail = state.activeGroupDetail?.currency;
  if (typeof fromDetail === 'string' && fromDetail.trim()) return fromDetail.trim().toUpperCase();
  const fromBudget = state.myBudget?.currency;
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

export function getBuyingCounts() {
  const total = state.myBuying.length;
  const purchased = state.myBuying.filter((p) => Boolean(p.purchased)).length;
  let committedCents = 0;
  let purchasedCents = 0;
  let pricedCount = 0;
  for (const item of state.myBuying) {
    if (typeof item.price_cents === 'number' && Number.isFinite(item.price_cents)) {
      committedCents += item.price_cents;
      pricedCount += 1;
      if (item.purchased) {
        purchasedCents += item.price_cents;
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

export function findSubgroupBudget(subgroupId) {
  if (!subgroupId || !state.myBudget) return null;
  const list = Array.isArray(state.myBudget.subgroups) ? state.myBudget.subgroups : [];
  const target = String(subgroupId);
  return (
    list.find((entry) => String(entry.subgroup_id ?? entry.id ?? '') === target) || null
  );
}
