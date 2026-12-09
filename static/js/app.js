/**
 * Application Controller — A Present For All
 * Connects REST API, state store, and XSS-safe DOM components.
 */

import * as api from './api.js';
import {
  state,
  resetState,
  setUser,
  setGroups,
  setActiveGroupId,
  setActiveTab,
  setSelectedMemberId,
  setGroupWorkspaceData,
  getAvailableOthersCount,
  getTotalOthersPresentsCount,
  getBuyingCounts,
  findMyPresentById,
} from './state.js';
import {
  el,
  sanitizeHttpUrl,
  populateAvatar,
  buildMyWishlistCard,
  buildMemberFilterPills,
  buildRecipientSection,
  buildBuyingItemRow,
  buildMembersStrip,
  buildEmptyState,
  showToast,
} from './components.js';

/* ==========================================================================
   DOM References
   ========================================================================== */

const dom = {
  skipLink: document.getElementById('skip-link'),
  bootView: document.getElementById('boot-view'),
  authView: document.getElementById('auth-view'),
  appView: document.getElementById('app-view'),

  heroImg: document.getElementById('hero-gifts-img'),
  heroFallback: document.getElementById('hero-gifts-fallback'),

  groupSelect: document.getElementById('group-select'),
  btnNewGroup: document.getElementById('btn-new-group'),
  btnJoinGroup: document.getElementById('btn-join-group'),
  userAvatar: document.getElementById('user-profile-avatar'),
  userName: document.getElementById('user-profile-name'),
  btnLogout: document.getElementById('btn-logout'),

  emptyGroupsView: document.getElementById('empty-groups-view'),
  btnEmptyCreateGroup: document.getElementById('btn-empty-create-group'),
  btnEmptyJoinGroup: document.getElementById('btn-empty-join-group'),
  workspaceView: document.getElementById('workspace-view'),

  activeGroupName: document.getElementById('active-group-name'),
  activeGroupDesc: document.getElementById('active-group-desc'),
  groupMembersList: document.getElementById('group-members-list'),
  groupInviteCode: document.getElementById('group-invite-code'),
  btnCopyInvite: document.getElementById('btn-copy-invite'),

  tabs: Array.from(document.querySelectorAll('[role="tab"]')),
  badgeMyWishlist: document.getElementById('badge-my-wishlist'),
  badgeOthersAvailable: document.getElementById('badge-others-available'),
  badgeMyBuying: document.getElementById('badge-my-buying'),

  panelMyWishlist: document.getElementById('panel-my-wishlist'),
  panelOthersWishlists: document.getElementById('panel-others-wishlists'),
  panelMyBuying: document.getElementById('panel-my-buying'),

  addPresentForm: document.getElementById('add-present-form'),
  inputPresentUrl: document.getElementById('input-present-url'),
  btnFetchUrl: document.getElementById('btn-fetch-url'),
  fetchStatus: document.getElementById('fetch-status'),
  inputPresentName: document.getElementById('input-present-name'),
  inputPresentDescription: document.getElementById('input-present-description'),
  inputPresentImageUrl: document.getElementById('input-present-image-url'),
  composerPreview: document.getElementById('composer-preview'),
  previewPresentImageBox: document.getElementById('preview-present-image-box'),
  btnResetPresentForm: document.getElementById('btn-reset-present-form'),
  btnAddPresent: document.getElementById('btn-add-present'),

  myWishlistCount: document.getElementById('my-wishlist-count'),
  myWishlistGrid: document.getElementById('my-wishlist-grid'),

  othersSummary: document.getElementById('others-wishlists-summary'),
  memberFilterBar: document.getElementById('member-filter-bar'),
  othersContainer: document.getElementById('others-wishlists-container'),

  myBuyingStats: document.getElementById('my-buying-stats'),
  myBuyingList: document.getElementById('my-buying-list'),

  modalCreateGroup: document.getElementById('modal-create-group'),
  formCreateGroup: document.getElementById('form-create-group'),
  inputGroupName: document.getElementById('input-group-name'),
  inputGroupDesc: document.getElementById('input-group-desc'),
  btnSubmitGroup: document.getElementById('btn-submit-group'),

  modalJoinGroup: document.getElementById('modal-join-group'),
  formJoinGroup: document.getElementById('form-join-group'),
  inputInviteCode: document.getElementById('input-invite-code'),
  btnSubmitJoin: document.getElementById('btn-submit-join'),

  modalEditPresent: document.getElementById('modal-edit-present'),
  formEditPresent: document.getElementById('form-edit-present'),
  editPresentId: document.getElementById('edit-present-id'),
  editPresentUrl: document.getElementById('edit-present-url'),
  btnEditFetchUrl: document.getElementById('btn-edit-fetch-url'),
  editFetchStatus: document.getElementById('edit-fetch-status'),
  editPresentName: document.getElementById('edit-present-name'),
  editPresentDescription: document.getElementById('edit-present-description'),
  editPresentImageUrl: document.getElementById('edit-present-image-url'),
  btnSavePresent: document.getElementById('btn-save-present'),

  modalConfirmDelete: document.getElementById('modal-confirm-delete'),
  confirmDeleteTitle: document.getElementById('confirm-delete-title'),
  btnConfirmDelete: document.getElementById('btn-confirm-delete'),

  toastContainer: document.getElementById('toast-container'),
};

let lastExtractSeq = 0;
let lastEditExtractSeq = 0;
let lastAutoFetchedUrl = '';
let workspaceLoadSeq = 0;

/* ==========================================================================
   Toast & Status Helpers
   ========================================================================== */

function notify(message, type = 'info') {
  showToast(dom.toastContainer, message, type);
}

function setFetchStatus(container, mode, message) {
  container.replaceChildren();
  container.className = 'fetch-status';
  if (!message) return;

  if (mode === 'loading') {
    container.appendChild(el('span', { className: 'spinner', 'aria-hidden': 'true' }));
    container.appendChild(el('span', { text: message }));
  } else {
    if (mode === 'success') container.classList.add('fetch-status--success');
    if (mode === 'error') container.classList.add('fetch-status--error');
    container.appendChild(el('span', { text: message }));
  }
}

const AUTH_ERROR_MESSAGES = Object.freeze({
  oauth_denied: 'Google sign-in was cancelled. You can try again whenever you are ready.',
  access_denied: 'Google sign-in was cancelled. You can try again whenever you are ready.',
  oauth_failed: 'Could not complete Google sign-in. Please try again.',
  oauth_state_mismatch: 'Your sign-in session expired before completion. Please try signing in again.',
  invalid_state: 'Your sign-in session expired before completion. Please try signing in again.',
  session_expired: 'Your session expired. Please sign in again.',
  missing_code: 'Google sign-in did not return an authorization code. Please try again.',
  email_unverified: 'Your Google account email must be verified to sign in.',
  provider_error: 'Google sign-in is temporarily unavailable. Please try again in a moment.',
  oauth_not_configured: 'Google sign-in is not configured on this server yet.',
});

function mapAuthError(rawCode) {
  if (typeof rawCode !== 'string') {
    return 'Sign-in could not be completed. Please try again.';
  }
  const normalized = rawCode.trim().toLowerCase();
  return Object.hasOwn(AUTH_ERROR_MESSAGES, normalized)
    ? AUTH_ERROR_MESSAGES[normalized]
    : 'Sign-in could not be completed. Please try again.';
}

function updateComposerImagePreview(rawUrl) {
  const box = dom.previewPresentImageBox;
  box.replaceChildren();
  box.className = 'composer-preview__box';

  const safeUrl = sanitizeHttpUrl(rawUrl);
  if (!safeUrl) {
    if (dom.composerPreview) {
      dom.composerPreview.classList.add('composer-preview--empty');
    }
    box.appendChild(el('span', { text: 'Image preview appears here' }));
    return;
  }

  if (dom.composerPreview) {
    dom.composerPreview.classList.remove('composer-preview--empty');
  }
  box.classList.add('composer-preview__box--filled');
  const img = el('img', {
    className: 'composer-preview__img',
    src: safeUrl,
    alt: 'Selected gift preview',
    referrerpolicy: 'no-referrer',
  });
  img.addEventListener('error', () => {
    if (dom.composerPreview) {
      dom.composerPreview.classList.add('composer-preview--empty');
    }
    box.replaceChildren(el('span', { text: 'Could not load image preview' }));
    box.className = 'composer-preview__box';
  });
  box.appendChild(img);
}

/* ==========================================================================
   Hero Illustration Graceful Fallback
   ========================================================================== */

function setupHeroIllustrationFallback() {
  if (!dom.heroImg || !dom.heroFallback) return;

  const showFallback = () => {
    dom.heroImg.hidden = true;
    dom.heroFallback.hidden = false;
  };

  const showImage = () => {
    dom.heroImg.hidden = false;
    dom.heroFallback.hidden = true;
  };

  dom.heroImg.addEventListener('error', showFallback);
  dom.heroImg.addEventListener('load', () => {
    if (dom.heroImg.naturalWidth > 0) {
      showImage();
    } else {
      showFallback();
    }
  });

  if (dom.heroImg.complete && dom.heroImg.naturalWidth === 0) {
    showFallback();
  }
}

/* ==========================================================================
   Modal Helpers
   ========================================================================== */

function openModal(dialog) {
  if (!dialog) return;
  if (typeof dialog.showModal === 'function') {
    if (!dialog.open) {
      dialog.showModal();
    }
  } else {
    dialog.setAttribute('open', '');
  }
}

function closeModal(dialog) {
  if (!dialog) return;
  if (typeof dialog.close === 'function') {
    if (dialog.open) {
      dialog.close();
    }
  } else {
    dialog.removeAttribute('open');
  }
}

function setupModals() {
  const dialogs = [
    dom.modalCreateGroup,
    dom.modalJoinGroup,
    dom.modalEditPresent,
    dom.modalConfirmDelete,
  ];

  for (const dialog of dialogs) {
    if (!dialog) continue;
    // Close on backdrop click
    dialog.addEventListener('click', (event) => {
      if (event.target === dialog) {
        closeModal(dialog);
      }
    });
  }

  document.addEventListener('click', (event) => {
    const closeBtn = event.target.closest('[data-close-modal]');
    if (!closeBtn) return;
    const modalId = closeBtn.getAttribute('data-close-modal');
    const target = modalId ? document.getElementById(modalId) : null;
    closeModal(target);
  });
}

/* ==========================================================================
   View Switching & Rendering
   ========================================================================== */

function showAuthView() {
  dom.bootView.hidden = true;
  dom.appView.hidden = true;
  dom.appView.setAttribute('aria-hidden', 'true');
  dom.authView.hidden = false;
  dom.authView.removeAttribute('aria-hidden');
  if (dom.skipLink) {
    dom.skipLink.setAttribute('href', '#main-content');
  }
}

function showAppView() {
  dom.bootView.hidden = true;
  dom.authView.hidden = true;
  dom.authView.setAttribute('aria-hidden', 'true');
  dom.appView.hidden = false;
  dom.appView.removeAttribute('aria-hidden');
  if (dom.skipLink) {
    dom.skipLink.setAttribute('href', '#app-main-content');
  }
}

function renderUserProfile() {
  if (!state.user) return;
  const displayName = state.user.name || state.user.email || 'Member';
  dom.userName.textContent = displayName;
  populateAvatar(dom.userAvatar, displayName, state.user.avatar_url);
}

function renderGroupSwitcher() {
  dom.groupSelect.replaceChildren();

  if (state.groups.length === 0) {
    dom.groupSelect.disabled = true;
    dom.groupSelect.appendChild(el('option', { value: '', text: 'No circles yet' }));
    return;
  }

  dom.groupSelect.disabled = false;
  for (const group of state.groups) {
    const opt = el('option', { value: String(group.id), text: group.name });
    if (String(group.id) === String(state.activeGroupId)) {
      opt.selected = true;
    }
    dom.groupSelect.appendChild(opt);
  }
}

function renderActiveGroupBar() {
  const detail = state.activeGroupDetail;
  const summary = state.groups.find((g) => String(g.id) === String(state.activeGroupId));
  const group = detail || summary;
  if (!group) return;

  dom.activeGroupName.textContent = group.name || 'Gift Circle';

  const description = (detail?.description ?? summary?.description ?? '').trim();
  if (description) {
    dom.activeGroupDesc.textContent = description;
    dom.activeGroupDesc.hidden = false;
  } else {
    dom.activeGroupDesc.textContent = '';
    dom.activeGroupDesc.hidden = true;
  }

  dom.groupInviteCode.textContent = group.invite_code || '------';

  dom.groupMembersList.replaceChildren();
  const members = Array.isArray(detail?.members) ? detail.members : [];
  if (members.length > 0) {
    dom.groupMembersList.appendChild(buildMembersStrip(members, state.user?.id));
  } else if (typeof group.member_count === 'number') {
    dom.groupMembersList.appendChild(
      el('span', {
        className: 'member-chip',
        text: `${group.member_count} ${group.member_count === 1 ? 'member' : 'members'}`,
      })
    );
  }
}

function renderTabNavigation() {
  const availableOthers = getAvailableOthersCount();
  const { total: myBuyingTotal } = getBuyingCounts();

  dom.badgeMyWishlist.textContent = String(state.myWishlist.length);
  dom.badgeOthersAvailable.textContent = `${availableOthers} open`;
  dom.badgeMyBuying.textContent = String(myBuyingTotal);

  for (const tabBtn of dom.tabs) {
    const isSelected = tabBtn.dataset.tab === state.activeTab;
    tabBtn.setAttribute('aria-selected', isSelected ? 'true' : 'false');
    tabBtn.tabIndex = isSelected ? 0 : -1;
  }

  dom.panelMyWishlist.hidden = state.activeTab !== 'my-wishlist';
  dom.panelOthersWishlists.hidden = state.activeTab !== 'others-wishlists';
  dom.panelMyBuying.hidden = state.activeTab !== 'my-buying';
}

function renderMyWishlist() {
  const count = state.myWishlist.length;
  dom.myWishlistCount.textContent = `${count} ${count === 1 ? 'item' : 'items'}`;
  dom.myWishlistGrid.replaceChildren();

  if (count === 0) {
    dom.myWishlistGrid.className = '';
    dom.myWishlistGrid.appendChild(
      buildEmptyState({
        icon: 'gift',
        title: 'Your wishlist is waiting for its first wish',
        text: 'Paste a product link above or type something you would love to receive. Your circle will coordinate privately behind the Surprise Shield.',
      })
    );
    return;
  }

  dom.myWishlistGrid.className = 'presents-grid';
  for (const present of state.myWishlist) {
    dom.myWishlistGrid.appendChild(buildMyWishlistCard(present));
  }
}

function renderOthersWishlists() {
  const members = state.othersWishlists;
  const available = getAvailableOthersCount();
  const total = getTotalOthersPresentsCount();

  dom.othersSummary.textContent =
    total === 0
      ? ''
      : `${available} available · ${total} total ${total === 1 ? 'wish' : 'wishes'}`;

  dom.memberFilterBar.replaceChildren();
  dom.othersContainer.replaceChildren();

  if (members.length === 0) {
    dom.othersContainer.appendChild(
      buildEmptyState({
        icon: 'users',
        title: 'Invite your circle to join',
        text: 'Once family or friends join with your invite code, their wishlists will appear right here so everyone can coordinate without duplicate gifts.',
        actionLabel: 'Copy invite code',
        actionName: 'copy-invite',
      })
    );
    return;
  }

  dom.memberFilterBar.appendChild(buildMemberFilterPills(members, state.selectedMemberId));

  const visibleMembers =
    state.selectedMemberId === 'all'
      ? members
      : members.filter((entry) => String(entry.user?.id) === String(state.selectedMemberId));

  for (const entry of visibleMembers) {
    dom.othersContainer.appendChild(buildRecipientSection(entry, state.busyPresentIds));
  }
}

function renderMyBuying() {
  const { total, purchased } = getBuyingCounts();
  dom.myBuyingStats.textContent = `${total} ${total === 1 ? 'gift' : 'gifts'} committed · ${purchased} purchased`;

  dom.myBuyingList.replaceChildren();

  if (total === 0) {
    dom.myBuyingList.appendChild(
      buildEmptyState({
        icon: 'bag',
        title: 'Your shopping list is empty',
        text: 'Browse Group Wishlists and click "I\'ll buy this" on any available present to reserve it and track your gift shopping here.',
        actionLabel: 'Browse Group Wishlists',
        actionName: 'go-others-tab',
      })
    );
    return;
  }

  // Sort unpurchased gifts first, then purchased gifts
  const sorted = [...state.myBuying].sort((a, b) => Number(Boolean(a.purchased)) - Number(Boolean(b.purchased)));
  for (const item of sorted) {
    dom.myBuyingList.appendChild(buildBuyingItemRow(item, state.busyPresentIds.has(String(item.id))));
  }
}

function renderWorkspace() {
  renderGroupSwitcher();

  if (state.groups.length === 0 || !state.activeGroupId) {
    dom.emptyGroupsView.hidden = false;
    dom.workspaceView.hidden = true;
    return;
  }

  dom.emptyGroupsView.hidden = true;
  dom.workspaceView.hidden = false;

  renderActiveGroupBar();
  renderTabNavigation();
  renderMyWishlist();
  renderOthersWishlists();
  renderMyBuying();
}

/* ==========================================================================
   Data Loading
   ========================================================================== */

async function loadActiveGroupWorkspace() {
  const groupId = state.activeGroupId;
  if (!groupId) {
    renderWorkspace();
    return;
  }

  const seq = ++workspaceLoadSeq;

  try {
    const [groupRes, myWishlistRes, othersRes, buyingRes] = await Promise.all([
      api.getGroup(groupId),
      api.getMyWishlist(groupId),
      api.getOthersWishlists(groupId),
      api.getMyBuying(groupId),
    ]);

    if (seq !== workspaceLoadSeq) return;

    setGroupWorkspaceData({
      group: groupRes?.group || null,
      myWishlist: myWishlistRes?.presents || [],
      othersWishlists: othersRes?.members || [],
      myBuying: buyingRes?.presents || [],
    });

    renderWorkspace();
  } catch (err) {
    if (seq !== workspaceLoadSeq) return;
    notify(err.message || 'Could not load group wishlists.', 'error');
  }
}

async function refreshCoordinationData() {
  const groupId = state.activeGroupId;
  if (!groupId) return;

  const [othersRes, buyingRes] = await Promise.all([
    api.getOthersWishlists(groupId),
    api.getMyBuying(groupId),
  ]);

  setGroupWorkspaceData({
    othersWishlists: othersRes?.members || [],
    myBuying: buyingRes?.presents || [],
  });

  renderTabNavigation();
  renderOthersWishlists();
  renderMyBuying();
}

async function loadGroupsAndWorkspace() {
  const res = await api.listGroups();
  setGroups(res?.groups || []);
  renderWorkspace();
  if (state.activeGroupId) {
    await loadActiveGroupWorkspace();
  }
}

/* ==========================================================================
   User Actions: Groups & Invite Code
   ========================================================================== */

async function handleCopyInviteCode() {
  const code = dom.groupInviteCode.textContent?.trim();
  if (!code || code === '------') return;

  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(code);
    } else {
      const temp = document.createElement('textarea');
      temp.value = code;
      temp.setAttribute('readonly', '');
      temp.style.position = 'fixed';
      temp.style.opacity = '0';
      document.body.appendChild(temp);
      temp.select();
      document.execCommand('copy');
      temp.remove();
    }

    const origLabel = dom.btnCopyInvite.textContent;
    dom.btnCopyInvite.textContent = 'Copied ✓';
    notify(`Invite code "${code}" copied to clipboard.`, 'success');
    window.setTimeout(() => {
      dom.btnCopyInvite.textContent = origLabel || 'Copy code';
    }, 2000);
  } catch {
    notify(`Invite code: ${code}`, 'info');
  }
}

async function handleCreateGroupSubmit(event) {
  event.preventDefault();
  const name = dom.inputGroupName.value.trim();
  const description = dom.inputGroupDesc.value.trim();

  if (!name) {
    dom.inputGroupName.focus();
    notify('Please give your gift circle a name.', 'error');
    return;
  }

  if (name.length > 100) {
    dom.inputGroupName.focus();
    notify('Circle name must be 100 characters or fewer.', 'error');
    return;
  }

  if (description.length > 500) {
    dom.inputGroupDesc.focus();
    notify('Circle description must be 500 characters or fewer.', 'error');
    return;
  }

  dom.btnSubmitGroup.disabled = true;
  dom.btnSubmitGroup.textContent = 'Creating…';

  try {
    const res = await api.createGroup({ name, description });
    const created = res?.group;
    closeModal(dom.modalCreateGroup);
    dom.formCreateGroup.reset();

    const listRes = await api.listGroups();
    setGroups(listRes?.groups || []);
    if (created?.id) {
      setActiveGroupId(created.id);
    }
    await loadActiveGroupWorkspace();
    notify(`Created "${created?.name || name}". Share the invite code with your circle!`, 'success');
  } catch (err) {
    notify(err.message || 'Could not create group.', 'error');
  } finally {
    dom.btnSubmitGroup.disabled = false;
    dom.btnSubmitGroup.textContent = 'Create Group';
  }
}

async function handleJoinGroupSubmit(event) {
  event.preventDefault();
  const inviteCode = dom.inputInviteCode.value.trim();

  if (!inviteCode) {
    dom.inputInviteCode.focus();
    notify('Please enter an invite code.', 'error');
    return;
  }

  dom.btnSubmitJoin.disabled = true;
  dom.btnSubmitJoin.textContent = 'Joining…';

  try {
    const res = await api.joinGroup(inviteCode);
    const joined = res?.group;
    closeModal(dom.modalJoinGroup);
    dom.formJoinGroup.reset();

    const listRes = await api.listGroups();
    setGroups(listRes?.groups || []);
    if (joined?.id) {
      setActiveGroupId(joined.id);
    }
    await loadActiveGroupWorkspace();
    notify(`Joined "${joined?.name || 'gift circle'}"!`, 'success');
  } catch (err) {
    notify(err.message || 'Invalid or expired invite code.', 'error');
  } finally {
    dom.btnSubmitJoin.disabled = false;
    dom.btnSubmitJoin.textContent = 'Join Group';
  }
}

/* ==========================================================================
   User Actions: URL Metadata Extraction & My Wishlist CRUD
   ========================================================================== */

async function handleExtractUrl(rawUrl, { isAuto = false } = {}) {
  const safeUrl = sanitizeHttpUrl(rawUrl);
  if (!safeUrl) {
    if (!isAuto) {
      setFetchStatus(dom.fetchStatus, 'error', 'Enter a valid link starting with https:// or http://.');
      dom.inputPresentUrl.focus();
    }
    return;
  }

  if (isAuto && safeUrl === lastAutoFetchedUrl) {
    return;
  }
  lastAutoFetchedUrl = safeUrl;

  const seq = ++lastExtractSeq;
  dom.btnFetchUrl.disabled = true;
  setFetchStatus(dom.fetchStatus, 'loading', 'Fetching product details from link…');

  try {
    const meta = await api.extractUrlMetadata(safeUrl);
    if (seq !== lastExtractSeq) return;

    let filledAny = false;
    if (meta?.name && (!isAuto || !dom.inputPresentName.value.trim())) {
      dom.inputPresentName.value = meta.name;
      filledAny = true;
    }
    if (meta?.description && (!isAuto || !dom.inputPresentDescription.value.trim())) {
      dom.inputPresentDescription.value = meta.description;
      filledAny = true;
    }
    if (meta?.image_url && sanitizeHttpUrl(meta.image_url)) {
      dom.inputPresentImageUrl.value = meta.image_url;
      updateComposerImagePreview(meta.image_url);
      filledAny = true;
    }

    if (filledAny) {
      const source = meta.site_name ? ` from ${meta.site_name}` : '';
      setFetchStatus(dom.fetchStatus, 'success', `Details auto-filled${source}. Review or edit before saving.`);
    } else {
      setFetchStatus(dom.fetchStatus, 'error', 'Link reached, but no product details were found — you can type them below.');
    }
  } catch (err) {
    if (seq !== lastExtractSeq) return;
    setFetchStatus(
      dom.fetchStatus,
      'error',
      err.message || 'Could not fetch details from that link — feel free to fill them in manually.'
    );
  } finally {
    if (seq === lastExtractSeq) {
      dom.btnFetchUrl.disabled = false;
    }
  }
}

async function handleEditExtractUrl() {
  const safeUrl = sanitizeHttpUrl(dom.editPresentUrl.value);
  if (!safeUrl) {
    setFetchStatus(dom.editFetchStatus, 'error', 'Enter a valid http:// or https:// link first.');
    dom.editPresentUrl.focus();
    return;
  }

  const seq = ++lastEditExtractSeq;
  dom.btnEditFetchUrl.disabled = true;
  setFetchStatus(dom.editFetchStatus, 'loading', 'Fetching product details…');

  try {
    const meta = await api.extractUrlMetadata(safeUrl);
    if (seq !== lastEditExtractSeq) return;

    if (meta?.name) dom.editPresentName.value = meta.name;
    if (meta?.description) dom.editPresentDescription.value = meta.description;
    if (meta?.image_url && sanitizeHttpUrl(meta.image_url)) {
      dom.editPresentImageUrl.value = meta.image_url;
    }
    setFetchStatus(dom.editFetchStatus, 'success', 'Details updated from link.');
  } catch (err) {
    if (seq !== lastEditExtractSeq) return;
    setFetchStatus(dom.editFetchStatus, 'error', err.message || 'Could not extract details from link.');
  } finally {
    if (seq === lastEditExtractSeq) {
      dom.btnEditFetchUrl.disabled = false;
    }
  }
}

function resetPresentComposer() {
  dom.addPresentForm.reset();
  lastAutoFetchedUrl = '';
  setFetchStatus(dom.fetchStatus, '', '');
  updateComposerImagePreview('');
}

async function handleAddPresentSubmit(event) {
  event.preventDefault();
  if (!state.activeGroupId) return;

  const name = dom.inputPresentName.value.trim();
  const description = dom.inputPresentDescription.value.trim();
  const rawUrl = dom.inputPresentUrl.value.trim();
  const rawImageUrl = dom.inputPresentImageUrl.value.trim();

  if (!rawUrl) {
    dom.inputPresentUrl.focus();
    notify('Please include a product link where your circle can find this present.', 'error');
    return;
  }

  const url = sanitizeHttpUrl(rawUrl);
  if (!url) {
    dom.inputPresentUrl.focus();
    notify('Product link must be a valid URL starting with https:// or http://.', 'error');
    return;
  }

  if (!name) {
    dom.inputPresentName.focus();
    notify('Please enter a name for your wish.', 'error');
    return;
  }

  if (!description) {
    dom.inputPresentDescription.focus();
    notify('Please add a short description (color, size, edition, or notes).', 'error');
    return;
  }

  const image_url = rawImageUrl ? sanitizeHttpUrl(rawImageUrl) : '';
  if (rawImageUrl && !image_url) {
    dom.inputPresentImageUrl.focus();
    notify('Image URL must start with https:// or http://.', 'error');
    return;
  }

  dom.btnAddPresent.disabled = true;
  dom.btnAddPresent.textContent = 'Adding…';

  try {
    await api.createPresent(state.activeGroupId, { name, description, url, image_url });
    resetPresentComposer();

    const myRes = await api.getMyWishlist(state.activeGroupId);
    setGroupWorkspaceData({ myWishlist: myRes?.presents || [] });
    renderTabNavigation();
    renderMyWishlist();

    notify(`Added "${name}" to your wishlist.`, 'success');
  } catch (err) {
    notify(err.message || 'Could not add wish.', 'error');
  } finally {
    dom.btnAddPresent.disabled = false;
    dom.btnAddPresent.textContent = 'Add to My Wishlist';
  }
}

function openEditPresentModal(presentId) {
  const present = findMyPresentById(presentId);
  if (!present) return;

  dom.editPresentId.value = String(present.id);
  dom.editPresentUrl.value = present.url || '';
  dom.editPresentName.value = present.name || '';
  dom.editPresentDescription.value = present.description || '';
  dom.editPresentImageUrl.value = present.image_url || '';
  setFetchStatus(dom.editFetchStatus, '', '');
  openModal(dom.modalEditPresent);
  dom.editPresentName.focus();
}

async function handleEditPresentSubmit(event) {
  event.preventDefault();
  if (!state.activeGroupId) return;

  const presentId = dom.editPresentId.value;
  const name = dom.editPresentName.value.trim();
  const description = dom.editPresentDescription.value.trim();
  const rawUrl = dom.editPresentUrl.value.trim();
  const rawImageUrl = dom.editPresentImageUrl.value.trim();

  if (!rawUrl) {
    dom.editPresentUrl.focus();
    notify('Product link is required.', 'error');
    return;
  }

  const url = sanitizeHttpUrl(rawUrl);
  if (!url) {
    dom.editPresentUrl.focus();
    notify('Product link must be a valid URL starting with https:// or http://.', 'error');
    return;
  }

  if (!name) {
    dom.editPresentName.focus();
    notify('Present name is required.', 'error');
    return;
  }

  if (!description) {
    dom.editPresentDescription.focus();
    notify('Description is required.', 'error');
    return;
  }

  const image_url = rawImageUrl ? sanitizeHttpUrl(rawImageUrl) : '';
  if (rawImageUrl && !image_url) {
    dom.editPresentImageUrl.focus();
    notify('Image URL must start with https:// or http://.', 'error');
    return;
  }

  dom.btnSavePresent.disabled = true;
  dom.btnSavePresent.textContent = 'Saving…';

  try {
    await api.updatePresent(state.activeGroupId, presentId, { name, description, url, image_url });
    closeModal(dom.modalEditPresent);

    const myRes = await api.getMyWishlist(state.activeGroupId);
    setGroupWorkspaceData({ myWishlist: myRes?.presents || [] });
    renderMyWishlist();

    notify(`Updated "${name}".`, 'success');
  } catch (err) {
    notify(err.message || 'Could not save changes.', 'error');
  } finally {
    dom.btnSavePresent.disabled = false;
    dom.btnSavePresent.textContent = 'Save Changes';
  }
}

function openDeleteConfirmModal(presentId) {
  const present = findMyPresentById(presentId);
  if (!present) return;

  state.pendingDeletePresent = present;
  dom.confirmDeleteTitle.textContent = present.name || 'this present';
  openModal(dom.modalConfirmDelete);
  dom.btnConfirmDelete.focus();
}

async function handleConfirmDelete() {
  const present = state.pendingDeletePresent;
  if (!present || !state.activeGroupId) return;

  dom.btnConfirmDelete.disabled = true;
  dom.btnConfirmDelete.textContent = 'Removing…';

  try {
    await api.deletePresent(state.activeGroupId, present.id);
    state.pendingDeletePresent = null;
    closeModal(dom.modalConfirmDelete);

    const myRes = await api.getMyWishlist(state.activeGroupId);
    setGroupWorkspaceData({ myWishlist: myRes?.presents || [] });
    renderTabNavigation();
    renderMyWishlist();

    notify(`Removed "${present.name}" from your wishlist.`, 'info');
  } catch (err) {
    notify(err.message || 'Could not remove wish.', 'error');
  } finally {
    dom.btnConfirmDelete.disabled = false;
    dom.btnConfirmDelete.textContent = 'Remove wish';
  }
}

/* ==========================================================================
   User Actions: Claim, Unclaim, Mark Purchased
   ========================================================================== */

async function handleClaimPresent(presentId) {
  if (!state.activeGroupId || !presentId) return;
  const key = String(presentId);
  if (state.busyPresentIds.has(key)) return;

  state.busyPresentIds.add(key);
  renderOthersWishlists();

  try {
    await api.claimPresent(state.activeGroupId, presentId);
    await refreshCoordinationData();
    notify("Reserved! Added to your 'Presents I'm Buying' list.", 'success');
  } catch (err) {
    // Refresh in case another group member claimed it simultaneously
    await refreshCoordinationData().catch(() => {});
    notify(err.message || 'Could not claim this present.', 'error');
  } finally {
    state.busyPresentIds.delete(key);
    renderOthersWishlists();
    renderMyBuying();
  }
}

async function handleUnclaimPresent(presentId) {
  if (!state.activeGroupId || !presentId) return;
  const key = String(presentId);
  if (state.busyPresentIds.has(key)) return;

  state.busyPresentIds.add(key);
  renderOthersWishlists();
  renderMyBuying();

  try {
    await api.unclaimPresent(state.activeGroupId, presentId);
    await refreshCoordinationData();
    notify('Claim released — others in the circle can now buy this gift.', 'info');
  } catch (err) {
    await refreshCoordinationData().catch(() => {});
    notify(err.message || 'Could not release claim.', 'error');
  } finally {
    state.busyPresentIds.delete(key);
    renderOthersWishlists();
    renderMyBuying();
  }
}

async function handleTogglePurchase(presentId, currentlyPurchased) {
  if (!state.activeGroupId || !presentId) return;
  const key = String(presentId);
  if (state.busyPresentIds.has(key)) return;

  const nextState = !currentlyPurchased;
  state.busyPresentIds.add(key);
  renderMyBuying();

  try {
    await api.setPurchaseStatus(state.activeGroupId, presentId, nextState);
    await refreshCoordinationData();
    notify(nextState ? 'Marked as purchased ✓' : 'Marked as not yet purchased.', 'success');
  } catch (err) {
    notify(err.message || 'Could not update purchase status.', 'error');
  } finally {
    state.busyPresentIds.delete(key);
    renderMyBuying();
    renderOthersWishlists();
  }
}

/* ==========================================================================
   Event Wiring
   ========================================================================== */

function bindEvents() {
  // Group switching & creation/joining
  dom.groupSelect.addEventListener('change', async () => {
    const nextId = dom.groupSelect.value;
    if (!nextId) return;
    setActiveGroupId(nextId);
    await loadActiveGroupWorkspace();
  });

  const openCreateGroup = () => {
    dom.formCreateGroup.reset();
    openModal(dom.modalCreateGroup);
    dom.inputGroupName.focus();
  };

  const openJoinGroup = () => {
    dom.formJoinGroup.reset();
    openModal(dom.modalJoinGroup);
    dom.inputInviteCode.focus();
  };

  dom.btnNewGroup.addEventListener('click', openCreateGroup);
  dom.btnEmptyCreateGroup.addEventListener('click', openCreateGroup);
  dom.btnJoinGroup.addEventListener('click', openJoinGroup);
  dom.btnEmptyJoinGroup.addEventListener('click', openJoinGroup);

  dom.formCreateGroup.addEventListener('submit', handleCreateGroupSubmit);
  dom.formJoinGroup.addEventListener('submit', handleJoinGroupSubmit);
  dom.btnCopyInvite.addEventListener('click', handleCopyInviteCode);

  // Logout
  dom.btnLogout.addEventListener('click', async () => {
    dom.btnLogout.disabled = true;
    try {
      await api.logout();
    } catch {
      // Proceed to signed-out UI even if session was already cleared
    } finally {
      dom.btnLogout.disabled = false;
      resetState();
      showAuthView();
      notify('You have been signed out.', 'info');
    }
  });

  // Primary navigation tabs (click + WAI-ARIA keyboard arrow support)
  for (let i = 0; i < dom.tabs.length; i += 1) {
    const tabBtn = dom.tabs[i];
    tabBtn.addEventListener('click', () => {
      const targetTab = tabBtn.dataset.tab;
      if (targetTab) {
        setActiveTab(targetTab);
        renderTabNavigation();
      }
    });

    tabBtn.addEventListener('keydown', (event) => {
      let nextIdx = null;
      if (event.key === 'ArrowRight') nextIdx = (i + 1) % dom.tabs.length;
      else if (event.key === 'ArrowLeft') nextIdx = (i - 1 + dom.tabs.length) % dom.tabs.length;
      else if (event.key === 'Home') nextIdx = 0;
      else if (event.key === 'End') nextIdx = dom.tabs.length - 1;

      if (nextIdx !== null) {
        event.preventDefault();
        const nextBtn = dom.tabs[nextIdx];
        setActiveTab(nextBtn.dataset.tab);
        renderTabNavigation();
        nextBtn.focus();
      }
    });
  }

  // URL-First Composer: Fetch Details button + gentle auto-fetch on paste
  dom.btnFetchUrl.addEventListener('click', () => {
    handleExtractUrl(dom.inputPresentUrl.value, { isAuto: false });
  });

  dom.inputPresentUrl.addEventListener('paste', (event) => {
    const pasted = event.clipboardData?.getData('text') || '';
    if (sanitizeHttpUrl(pasted)) {
      window.setTimeout(() => {
        handleExtractUrl(dom.inputPresentUrl.value || pasted, { isAuto: true });
      }, 30);
    }
  });

  dom.inputPresentImageUrl.addEventListener('input', () => {
    updateComposerImagePreview(dom.inputPresentImageUrl.value);
  });

  dom.btnResetPresentForm.addEventListener('click', resetPresentComposer);
  dom.addPresentForm.addEventListener('submit', handleAddPresentSubmit);

  // Edit & Delete modals
  dom.btnEditFetchUrl.addEventListener('click', handleEditExtractUrl);
  dom.formEditPresent.addEventListener('submit', handleEditPresentSubmit);
  dom.btnConfirmDelete.addEventListener('click', handleConfirmDelete);

  // Delegated actions across panels (My Wishlist, Group Wishlists, My Buying)
  dom.workspaceView.addEventListener('click', (event) => {
    const actionEl = event.target.closest('[data-action]');
    if (!actionEl) return;

    const action = actionEl.dataset.action;
    const presentId = actionEl.dataset.presentId;

    switch (action) {
      case 'edit-present':
        openEditPresentModal(presentId);
        break;
      case 'delete-present':
        openDeleteConfirmModal(presentId);
        break;
      case 'filter-member':
        setSelectedMemberId(actionEl.dataset.memberId || 'all');
        renderOthersWishlists();
        break;
      case 'claim':
        handleClaimPresent(presentId);
        break;
      case 'unclaim':
        handleUnclaimPresent(presentId);
        break;
      case 'toggle-purchase':
        handleTogglePurchase(presentId, actionEl.dataset.purchased === 'true');
        break;
      case 'copy-invite':
        handleCopyInviteCode();
        break;
      case 'go-others-tab':
        setActiveTab('others-wishlists');
        renderTabNavigation();
        break;
      default:
        break;
    }
  });
}

/* ==========================================================================
   Application Bootstrap
   ========================================================================== */

async function bootstrap() {
  setupHeroIllustrationFallback();
  setupModals();
  bindEvents();

  api.setUnauthorizedHandler(() => {
    resetState();
    showAuthView();
    notify('Your session expired. Please sign in again.', 'info');
  });

  const params = new URLSearchParams(window.location.search);
  const authError = params.get('auth_error');
  const inviteParam = params.get('invite');

  if (authError || inviteParam) {
    const cleanUrl = window.location.pathname + window.location.hash;
    window.history.replaceState({}, document.title, cleanUrl);
  }

  try {
    const me = await api.getMe();
    const user = me?.user || me;
    if (!user || !user.id) {
      showAuthView();
      if (authError) notify(mapAuthError(authError), 'error');
      return;
    }

    setUser(user);
    renderUserProfile();
    showAppView();

    await loadGroupsAndWorkspace();

    if (inviteParam) {
      dom.inputInviteCode.value = inviteParam;
      openModal(dom.modalJoinGroup);
      dom.inputInviteCode.focus();
    }
  } catch (err) {
    if (err.status === 401) {
      showAuthView();
      if (authError) {
        notify(mapAuthError(authError), 'error');
      }
    } else {
      showAuthView();
      notify(err.message || 'Unable to connect right now. Please refresh to try again.', 'error');
    }
  }
}

bootstrap();
