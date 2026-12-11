/**
 * Centralized Application State — A Present For All
 */

const STORAGE_KEYS = {
  ACTIVE_GROUP_ID: 'apfa_active_group_id',
  ACTIVE_TAB: 'apfa_active_tab',
};

const VALID_TABS = new Set([
  'my-wishlist',
  'others-wishlists',
  'my-buying',
  'people-families',
  'group-status',
]);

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
    groupStatus: null,
    activeTab: VALID_TABS.has(savedTab) ? savedTab : 'my-wishlist',
    selectedMemberId: 'all',
    myWishlist: [],
    myWishlistRevealOwnClaims: false,
    mySubgroupWishlist: [],
    mySubgroup: null,
    othersWishlists: [],      // [{ user: { id, name, avatar_url, subgroup_id, subgroup_name }, presents: [...] }]
    othersManagedPersons: [], // [{ person: { id, name, email, notes, subgroup_id, subgroup_name }, presents: [...] }]
    othersSubgroups: [],      // [{ subgroup: { id, name, description }, presents: [...] }]
    myBuying: [],
    myBudget: null,
    pendingDeletePresent: null,
    pendingConfirmAction: null,
    busyPresentIds: new Set(),
    mailStatus: null,
    mailPreferences: null,
    mailActivity: [],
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

export function setMailStatus(status) {
  state.mailStatus = status || null;
}

export function setMailPreferences(preferences) {
  state.mailPreferences = preferences || null;
}

export function setMailActivity(activity) {
  state.mailActivity = Array.isArray(activity) ? activity : [];
}

export function setGroupStatus(status) {
  state.groupStatus = status || null;
}

export function clearActiveGroupWorkspace() {
  state.activeGroupDetail = null;
  state.groupStatus = null;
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
}

export function setGroups(groups) {
  state.groups = Array.isArray(groups) ? groups : [];
  if (state.groups.length === 0) {
    state.activeGroupId = null;
    clearActiveGroupWorkspace();
    writeStorage(STORAGE_KEYS.ACTIVE_GROUP_ID, null);
    return;
  }

  const stillExists = state.groups.some((g) => String(g.id) === String(state.activeGroupId));
  if (!stillExists) {
    clearActiveGroupWorkspace();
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
    name: me.subgroup_name || 'My Family',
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

export function findAnyPresentById(presentId) {
  const idStr = String(presentId);
  const mine = state.myWishlist.find((p) => String(p.id) === idStr);
  if (mine) {
    return { present: mine, source: 'my', ownerName: state.user?.name || 'your' };
  }
  const mySg = state.mySubgroupWishlist.find((p) => String(p.id) === idStr);
  if (mySg) {
    return {
      present: mySg,
      source: 'my_subgroup',
      ownerName: getMySubgroup()?.name || 'your family',
    };
  }
  for (const entry of state.othersWishlists) {
    const presents = Array.isArray(entry.presents) ? entry.presents : [];
    const found = presents.find((p) => String(p.id) === idStr);
    if (found) {
      return {
        present: found,
        source: 'member',
        ownerName: entry.user?.name || 'member',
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
        ownerName: person?.name || 'person',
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
        ownerName: sg?.name || 'family',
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
