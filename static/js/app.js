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

  btnDeployFly: document.getElementById('btn-deploy-fly'),
  modalDeployFly: document.getElementById('modal-deploy-fly'),
  btnCloseDeployFly: document.getElementById('btn-close-deploy-fly'),
  btnFlyGithubDeploy: document.getElementById('btn-fly-github-deploy'),
  inputFlyAppName: document.getElementById('input-fly-app-name'),
  flyAppNameError: document.getElementById('fly-app-name-error'),
  selectFlyRegion: document.getElementById('select-fly-region'),
  flyRedirectUriPreview: document.getElementById('fly-redirect-uri-preview'),
  btnCopyFlyRedirect: document.getElementById('btn-copy-fly-redirect'),
  flyCliPreview: document.getElementById('fly-cli-preview'),
  btnCopyFlyCli: document.getElementById('btn-copy-fly-cli'),
  flySecretsList: document.getElementById('fly-secrets-list'),
  flyStorageNote: document.getElementById('fly-storage-note'),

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
    dom.modalDeployFly,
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
   Clipboard Utility
   ========================================================================== */

const copyFeedbackTimers = new WeakMap();

async function copyTextToClipboard(text) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    await navigator.clipboard.writeText(text);
    return;
  }
  const temp = document.createElement('textarea');
  temp.value = text;
  temp.setAttribute('readonly', '');
  temp.style.position = 'fixed';
  temp.style.opacity = '0';
  document.body.appendChild(temp);
  temp.select();
  document.execCommand('copy');
  temp.remove();
}

async function copyWithButtonFeedback(button, defaultLabel, text, successMessage, fallbackMessage) {
  if (!text) return;
  try {
    await copyTextToClipboard(text);
    if (button) {
      const existingTimer = copyFeedbackTimers.get(button);
      if (existingTimer) window.clearTimeout(existingTimer);
      button.textContent = 'Copied ✓';
      const timer = window.setTimeout(() => {
        button.textContent = defaultLabel;
        copyFeedbackTimers.delete(button);
      }, 2000);
      copyFeedbackTimers.set(button, timer);
    }
    notify(successMessage, 'success');
  } catch {
    notify(fallbackMessage || text, 'info');
  }
}

/* ==========================================================================
   Self-Hosting: Deploy to Fly.io Guide Modal
   ========================================================================== */

const FLY_APP_NAME_RE = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;
const FLY_REGION_RE = /^[a-z]{3}$/;

const FLY_DEPLOY_DEFAULTS = Object.freeze({
  workflow_url: 'https://github.com/jmcarbo/apresentforall/actions/workflows/fly-deploy.yml',
  default_app_name: 'apresentforall',
  default_region: 'iad',
  callback_path: '/auth/google/callback',
  deploy_script: './scripts/deploy_fly.sh',
  regions: [
    { code: 'iad', label: 'iad — Ashburn (US-East)' },
    { code: 'ord', label: 'ord — Chicago' },
    { code: 'sjc', label: 'sjc — San Jose' },
    { code: 'mad', label: 'mad — Madrid' },
    { code: 'lhr', label: 'lhr — London' },
    { code: 'fra', label: 'fra — Frankfurt' },
    { code: 'ams', label: 'ams — Amsterdam' },
    { code: 'nrt', label: 'nrt — Tokyo' },
    { code: 'syd', label: 'syd — Sydney' },
  ],
  required_secrets: [
    {
      name: 'FLY_API_TOKEN',
      scope: 'GitHub Actions secret',
      description: 'Fly.io org/account deploy token (fly tokens create org -o personal)',
    },
    {
      name: 'GOOGLE_CLIENT_ID',
      scope: 'GitHub / Fly secret',
      description: 'OAuth 2.0 Web Client ID from Google Cloud Console.',
    },
    {
      name: 'GOOGLE_CLIENT_SECRET',
      scope: 'GitHub / Fly secret',
      description: 'OAuth 2.0 Web Client Secret paired with your Client ID.',
    },
  ],
  storage_note:
    'Single-machine stateful mode (--ha=false) keeps plain-file locks consistent on a 1 GB Fly Volume.',
});

const flyDeployState = {
  workflowUrl: FLY_DEPLOY_DEFAULTS.workflow_url,
  callbackPath: FLY_DEPLOY_DEFAULTS.callback_path,
  deployScript: FLY_DEPLOY_DEFAULTS.deploy_script,
  userEditedAppName: false,
  userEditedRegion: false,
  lastValidAppName: FLY_DEPLOY_DEFAULTS.default_app_name,
  fetchSeq: 0,
};

function renderFlySecretsList(secrets) {
  if (!dom.flySecretsList) return;
  const items =
    Array.isArray(secrets) && secrets.length > 0
      ? secrets
      : FLY_DEPLOY_DEFAULTS.required_secrets;

  const frag = document.createDocumentFragment();
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const name = String(item.name || item.key || '').trim();
    if (!name) continue;
    const scope = String(item.scope || item.required_in || item.target || 'Required secret').trim();
    const description = String(item.description || '').trim();

    const li = el(
      'li',
      { className: 'fly-secret-item' },
      el(
        'div',
        { className: 'fly-secret-item__head' },
        el('code', { className: 'fly-secret-item__name', text: name }),
        el('span', { className: 'fly-secret-item__scope', text: scope })
      ),
      description ? el('p', { className: 'fly-secret-item__desc', text: description }) : null
    );
    frag.appendChild(li);
  }

  dom.flySecretsList.replaceChildren(frag);
}

function renderFlyRegionOptions(regions) {
  if (!dom.selectFlyRegion || !Array.isArray(regions) || regions.length === 0) return;

  const normalized = [];
  const seen = new Set();
  for (const entry of regions) {
    if (!entry || typeof entry !== 'object') continue;
    const code = String(entry.code || '').trim().toLowerCase();
    if (!FLY_REGION_RE.test(code) || seen.has(code)) continue;
    seen.add(code);
    const rawLabel = String(entry.label || entry.name || '').trim();
    const label = rawLabel
      ? rawLabel.toLowerCase().startsWith(code)
        ? rawLabel
        : `${code} — ${rawLabel}`
      : code;
    normalized.push({ code, label });
  }
  if (normalized.length === 0) return;

  const prevValue = dom.selectFlyRegion.value;
  const frag = document.createDocumentFragment();
  for (const r of normalized) {
    const opt = el('option', { value: r.code, text: r.label });
    if (r.code === prevValue) opt.selected = true;
    frag.appendChild(opt);
  }
  dom.selectFlyRegion.replaceChildren(frag);
  if (seen.has(prevValue)) {
    dom.selectFlyRegion.value = prevValue;
  }
}

function updateFlyDeployPreviews() {
  if (!dom.inputFlyAppName || !dom.selectFlyRegion) return;

  const rawApp = dom.inputFlyAppName.value.trim();
  const rawRegion = dom.selectFlyRegion.value.trim().toLowerCase();
  const region = FLY_REGION_RE.test(rawRegion) ? rawRegion : FLY_DEPLOY_DEFAULTS.default_region;
  const isValid = FLY_APP_NAME_RE.test(rawApp);

  if (isValid) {
    flyDeployState.lastValidAppName = rawApp;
    dom.inputFlyAppName.classList.remove('input--invalid');
    dom.inputFlyAppName.removeAttribute('aria-invalid');
    if (dom.flyAppNameError) {
      dom.flyAppNameError.textContent = '';
      dom.flyAppNameError.hidden = true;
    }
    if (dom.flyRedirectUriPreview) {
      dom.flyRedirectUriPreview.textContent = `https://${rawApp}.fly.dev${flyDeployState.callbackPath}`;
    }
    if (dom.flyCliPreview) {
      dom.flyCliPreview.textContent = `${flyDeployState.deployScript} --app ${rawApp} --region ${region}`;
    }
    if (dom.btnCopyFlyRedirect) dom.btnCopyFlyRedirect.disabled = false;
    if (dom.btnCopyFlyCli) dom.btnCopyFlyCli.disabled = false;
  } else {
    dom.inputFlyAppName.classList.add('input--invalid');
    dom.inputFlyAppName.setAttribute('aria-invalid', 'true');
    if (dom.flyAppNameError) {
      dom.flyAppNameError.textContent =
        rawApp.length < 3
          ? 'Use 3–63 lowercase letters, numbers, or hyphens.'
          : 'Use lowercase letters, numbers, and hyphens only; start and end with a letter or number.';
      dom.flyAppNameError.hidden = false;
    }
    const previewApp = flyDeployState.lastValidAppName || FLY_DEPLOY_DEFAULTS.default_app_name;
    if (dom.flyRedirectUriPreview) {
      dom.flyRedirectUriPreview.textContent = `https://${previewApp}.fly.dev${flyDeployState.callbackPath}`;
    }
    if (dom.flyCliPreview) {
      dom.flyCliPreview.textContent = `${flyDeployState.deployScript} --app ${previewApp} --region ${region}`;
    }
    if (dom.btnCopyFlyRedirect) dom.btnCopyFlyRedirect.disabled = true;
    if (dom.btnCopyFlyCli) dom.btnCopyFlyCli.disabled = true;
  }
}

function applyFlyDeployInfo(info) {
  const safeWorkflowUrl =
    sanitizeHttpUrl(info?.workflow_url) || sanitizeHttpUrl(FLY_DEPLOY_DEFAULTS.workflow_url);
  if (safeWorkflowUrl && dom.btnFlyGithubDeploy) {
    flyDeployState.workflowUrl = safeWorkflowUrl;
    dom.btnFlyGithubDeploy.href = safeWorkflowUrl;
  }

  if (typeof info?.callback_path === 'string' && /^\/[A-Za-z0-9/_-]+$/.test(info.callback_path.trim())) {
    flyDeployState.callbackPath = info.callback_path.trim();
  }

  if (typeof info?.deploy_script === 'string' && /^[./A-Za-z0-9_-]+$/.test(info.deploy_script.trim())) {
    flyDeployState.deployScript = info.deploy_script.trim();
  }

  if (Array.isArray(info?.regions) && info.regions.length > 0) {
    renderFlyRegionOptions(info.regions);
  }

  if (!flyDeployState.userEditedAppName && dom.inputFlyAppName) {
    const candidateApp = String(info?.default_app_name || info?.app_name || '').trim().toLowerCase();
    if (FLY_APP_NAME_RE.test(candidateApp)) {
      dom.inputFlyAppName.value = candidateApp;
    }
  }

  if (!flyDeployState.userEditedRegion && dom.selectFlyRegion) {
    const candidateRegion = String(
      info?.default_region || info?.primary_region || info?.region || ''
    )
      .trim()
      .toLowerCase();
    if (FLY_REGION_RE.test(candidateRegion)) {
      const hasOption = Array.from(dom.selectFlyRegion.options).some(
        (opt) => opt.value === candidateRegion
      );
      if (hasOption) {
        dom.selectFlyRegion.value = candidateRegion;
      }
    }
  }

  const secrets = info?.required_secrets || info?.secrets || FLY_DEPLOY_DEFAULTS.required_secrets;
  renderFlySecretsList(secrets);

  const note = String(info?.storage_note || info?.note || '').trim();
  if (note && dom.flyStorageNote) {
    dom.flyStorageNote.textContent = note;
  }

  updateFlyDeployPreviews();
}

function initFlyDeployModal() {
  applyFlyDeployInfo(FLY_DEPLOY_DEFAULTS);
}

async function openDeployFlyModal() {
  if (!dom.modalDeployFly) return;
  updateFlyDeployPreviews();
  openModal(dom.modalDeployFly);
  if (dom.btnFlyGithubDeploy) {
    dom.btnFlyGithubDeploy.focus();
  }

  const seq = ++flyDeployState.fetchSeq;
  try {
    const info = await api.getFlyDeployInfo();
    if (seq !== flyDeployState.fetchSeq) return;
    if (info && typeof info === 'object') {
      applyFlyDeployInfo(info);
    }
  } catch {
    // Offline or endpoint unavailable: static defaults remain seamlessly active
  }
}

/* ==========================================================================
   User Actions: Groups & Invite Code
   ========================================================================== */

async function handleCopyInviteCode() {
  const code = dom.groupInviteCode.textContent?.trim();
  if (!code || code === '------') return;

  await copyWithButtonFeedback(
    dom.btnCopyInvite,
    'Copy code',
    code,
    `Invite code "${code}" copied to clipboard.`,
    `Invite code: ${code}`
  );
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

  // Deploy to Fly.io modal & live configuration generator
  if (dom.btnDeployFly) {
    dom.btnDeployFly.addEventListener('click', openDeployFlyModal);
  }

  if (dom.inputFlyAppName) {
    dom.inputFlyAppName.addEventListener('input', () => {
      flyDeployState.userEditedAppName = true;
      updateFlyDeployPreviews();
    });
  }

  if (dom.selectFlyRegion) {
    dom.selectFlyRegion.addEventListener('change', () => {
      flyDeployState.userEditedRegion = true;
      updateFlyDeployPreviews();
    });
  }

  if (dom.btnCopyFlyRedirect) {
    dom.btnCopyFlyRedirect.addEventListener('click', () => {
      const uri = dom.flyRedirectUriPreview?.textContent?.trim() || '';
      copyWithButtonFeedback(
        dom.btnCopyFlyRedirect,
        'Copy',
        uri,
        'Google OAuth2 Redirect URI copied to clipboard.'
      );
    });
  }

  if (dom.btnCopyFlyCli) {
    dom.btnCopyFlyCli.addEventListener('click', () => {
      const cmd = dom.flyCliPreview?.textContent?.trim() || '';
      copyWithButtonFeedback(
        dom.btnCopyFlyCli,
        'Copy',
        cmd,
        'CLI deploy command copied to clipboard.'
      );
    });
  }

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
  initFlyDeployModal();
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
