/**
 * Centralized Application State — A Present For All
 */

const STORAGE_KEYS = {
  ACTIVE_GROUP_ID: 'apfa_active_group_id',
  ACTIVE_TAB: 'apfa_active_tab',
};

const VALID_TABS = new Set(['my-wishlist', 'others-wishlists', 'my-buying']);

function readStorage(key) {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeStorage(key, value) {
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

function createInitialState() {
  const savedTab = readStorage(STORAGE_KEYS.ACTIVE_TAB);
  return {
    user: null,
    groups: [],
    activeGroupId: readStorage(STORAGE_KEYS.ACTIVE_GROUP_ID) || null,
    activeGroupDetail: null,
    activeTab: VALID_TABS.has(savedTab) ? savedTab : 'my-wishlist',
    selectedMemberId: 'all',
    myWishlist: [],
    othersWishlists: [], // [{ user: { id, name, avatar_url }, presents: [...] }]
    myBuying: [],
    pendingDeletePresent: null,
    busyPresentIds: new Set(),
  };
}

export const state = createInitialState();

export function resetState() {
  writeStorage(STORAGE_KEYS.ACTIVE_GROUP_ID, null);
  writeStorage(STORAGE_KEYS.ACTIVE_TAB, null);
  const fresh = createInitialState();
  fresh.activeGroupId = null;
  fresh.activeTab = 'my-wishlist';
  Object.assign(state, fresh);
}

export function setUser(user) {
  state.user = user;
}

export function setGroups(groups) {
  state.groups = Array.isArray(groups) ? groups : [];
  if (state.groups.length === 0) {
    state.activeGroupId = null;
    state.activeGroupDetail = null;
    writeStorage(STORAGE_KEYS.ACTIVE_GROUP_ID, null);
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
  writeStorage(STORAGE_KEYS.ACTIVE_GROUP_ID, state.activeGroupId);
}

export function setActiveGroupDetail(group) {
  state.activeGroupDetail = group || null;
}

export function setActiveTab(tab) {
  if (VALID_TABS.has(tab)) {
    state.activeTab = tab;
    writeStorage(STORAGE_KEYS.ACTIVE_TAB, tab);
  }
}

export function setSelectedMemberId(memberId) {
  state.selectedMemberId = memberId || 'all';
}

export function setGroupWorkspaceData({ group, myWishlist, othersWishlists, myBuying }) {
  if (group !== undefined) {
    state.activeGroupDetail = group;
  }
  if (myWishlist !== undefined) {
    state.myWishlist = Array.isArray(myWishlist) ? myWishlist : [];
  }
  if (othersWishlists !== undefined) {
    state.othersWishlists = Array.isArray(othersWishlists) ? othersWishlists : [];
    // Reset member filter if the selected member is no longer present
    if (
      state.selectedMemberId !== 'all' &&
      !state.othersWishlists.some((entry) => String(entry.user?.id) === String(state.selectedMemberId))
    ) {
      state.selectedMemberId = 'all';
    }
  }
  if (myBuying !== undefined) {
    state.myBuying = Array.isArray(myBuying) ? myBuying : [];
  }
}

/* ==========================================================================
   Derived Selectors
   ========================================================================== */

export function getAvailableOthersCount() {
  let count = 0;
  for (const entry of state.othersWishlists) {
    const presents = Array.isArray(entry.presents) ? entry.presents : [];
    for (const p of presents) {
      if (!p.claimed_by_id && !p.claimed_by_me) {
        count += 1;
      }
    }
  }
  return count;
}

export function getTotalOthersPresentsCount() {
  let count = 0;
  for (const entry of state.othersWishlists) {
    count += Array.isArray(entry.presents) ? entry.presents.length : 0;
  }
  return count;
}

export function getBuyingCounts() {
  const total = state.myBuying.length;
  const purchased = state.myBuying.filter((p) => Boolean(p.purchased)).length;
  return { total, purchased };
}

export function findMyPresentById(presentId) {
  return state.myWishlist.find((p) => String(p.id) === String(presentId)) || null;
}
