/**
 * Application Controller — A Present For All
 * Connects REST API, state store, and XSS-safe DOM components.
 */

import * as api from './api.js';
import {
  state,
  resetState,
  clearActiveGroupWorkspace,
  setUser,
  setGroups,
  setActiveGroupId,
  setActiveTab,
  setSelectedMemberId,
  setGroupWorkspaceData,
  getActiveCurrency,
  getMembers,
  getManagedPersons,
  getSubgroups,
  getTotalPeopleCount,
  getActiveGroupSummary,
  isActiveGroupCreator,
  getActiveGroupCreatorName,
  getMySubgroup,
  getVisibleOtherSubgroups,
  getAvailableOthersCount,
  getTotalOthersPresentsCount,
  getBuyingCounts,
  findMyPresentById,
  findSubgroupBudget,
} from './state.js';
import {
  el,
  svgIcon,
  currencySymbol,
  formatCents,
  centsToInputValue,
  parsePriceToCents,
  sanitizeHttpUrl,
  populateAvatar,
  buildMyWishlistCard,
  buildMemberFilterPills,
  buildSubgroupWishlistSection,
  buildManagedPersonWishlistSection,
  buildRecipientSection,
  buildBudgetTotalSummary,
  buildBudgetSubgroupsGrid,
  buildBuyingItemRow,
  buildSubgroupCard,
  buildPeopleList,
  buildMembersStrip,
  buildDeleteGroupTriggerButton,
  buildDeleteGroupImpactGrid,
  buildDeleteGroupClaimsWarning,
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
  activeGroupCurrency: document.getElementById('active-group-currency'),
  activeGroupDesc: document.getElementById('active-group-desc'),
  groupMembersList: document.getElementById('group-members-list'),
  groupInviteCode: document.getElementById('group-invite-code'),
  btnCopyInvite: document.getElementById('btn-copy-invite'),

  tabs: Array.from(document.querySelectorAll('[role="tab"]')),
  badgeMyWishlist: document.getElementById('badge-my-wishlist'),
  badgeOthersAvailable: document.getElementById('badge-others-available'),
  badgeMyBuying: document.getElementById('badge-my-buying'),
  badgePeopleFamilies: document.getElementById('badge-people-families'),

  panelMyWishlist: document.getElementById('panel-my-wishlist'),
  panelOthersWishlists: document.getElementById('panel-others-wishlists'),
  panelMyBuying: document.getElementById('panel-my-buying'),
  panelPeopleFamilies: document.getElementById('panel-people-families'),

  addPresentForm: document.getElementById('add-present-form'),
  inputPresentUrl: document.getElementById('input-present-url'),
  btnFetchUrl: document.getElementById('btn-fetch-url'),
  fetchStatus: document.getElementById('fetch-status'),
  inputPresentName: document.getElementById('input-present-name'),
  inputPresentDescription: document.getElementById('input-present-description'),
  composerMetaRow: document.getElementById('composer-meta-row'),
  composerCurrencyPrefix: document.getElementById('composer-currency-prefix'),
  inputPresentPrice: document.getElementById('input-present-price'),
  fieldPresentTarget: document.getElementById('field-present-target'),
  selectPresentTarget: document.getElementById('select-present-target'),
  inputPresentImageUrl: document.getElementById('input-present-image-url'),
  composerPreview: document.getElementById('composer-preview'),
  previewPresentImageBox: document.getElementById('preview-present-image-box'),
  btnResetPresentForm: document.getElementById('btn-reset-present-form'),
  btnAddPresent: document.getElementById('btn-add-present'),

  myWishlistCount: document.getElementById('my-wishlist-count'),
  myWishlistGrid: document.getElementById('my-wishlist-grid'),
  mySubgroupWishlistSection: document.getElementById('my-subgroup-wishlist-section'),
  mySubgroupWishlistTitle: document.getElementById('my-subgroup-wishlist-title'),
  mySubgroupWishlistCount: document.getElementById('my-subgroup-wishlist-count'),
  mySubgroupWishlistGrid: document.getElementById('my-subgroup-wishlist-grid'),

  othersSummary: document.getElementById('others-wishlists-summary'),
  memberFilterBar: document.getElementById('member-filter-bar'),
  othersContainer: document.getElementById('others-wishlists-container'),

  btnEditBudgets: document.getElementById('btn-edit-budgets'),
  budgetTotalSummary: document.getElementById('budget-total-summary'),
  budgetSubgroupsGrid: document.getElementById('budget-subgroups-grid'),
  myBuyingStats: document.getElementById('my-buying-stats'),
  myBuyingList: document.getElementById('my-buying-list'),

  btnNewSubgroup: document.getElementById('btn-new-subgroup'),
  subgroupsCount: document.getElementById('subgroups-count'),
  subgroupsGrid: document.getElementById('subgroups-grid'),
  btnAddManagedPerson: document.getElementById('btn-add-managed-person'),
  peopleCount: document.getElementById('people-count'),
  peopleList: document.getElementById('people-list'),

  dangerZoneSection: document.getElementById('danger-zone-section'),
  dangerZoneCard: document.getElementById('danger-zone-card'),
  dangerZoneIcon: document.getElementById('danger-zone-icon'),
  dangerZoneDescription: document.getElementById('danger-zone-description'),
  dangerZoneAction: document.getElementById('danger-zone-action'),

  modalCreateGroup: document.getElementById('modal-create-group'),
  formCreateGroup: document.getElementById('form-create-group'),
  inputGroupName: document.getElementById('input-group-name'),
  selectGroupCurrency: document.getElementById('select-group-currency'),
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
  editCurrencyPrefix: document.getElementById('edit-currency-prefix'),
  inputEditPrice: document.getElementById('input-edit-price'),
  editPresentImageUrl: document.getElementById('edit-present-image-url'),
  btnSavePresent: document.getElementById('btn-save-present'),

  modalAddTargetPresent: document.getElementById('modal-add-target-present'),
  formAddTargetPresent: document.getElementById('form-add-target-present'),
  modalAddTargetPresentTitle: document.getElementById('modal-add-target-present-title'),
  modalAddTargetPresentSubtitle: document.getElementById('modal-add-target-present-subtitle'),
  targetPresentKind: document.getElementById('target-present-kind'),
  targetPresentId: document.getElementById('target-present-id'),
  inputTargetPresentUrl: document.getElementById('input-target-present-url'),
  btnTargetFetchUrl: document.getElementById('btn-target-fetch-url'),
  targetFetchStatus: document.getElementById('target-fetch-status'),
  inputTargetPresentName: document.getElementById('input-target-present-name'),
  inputTargetPresentDescription: document.getElementById('input-target-present-description'),
  targetCurrencyPrefix: document.getElementById('target-currency-prefix'),
  inputTargetPresentPrice: document.getElementById('input-target-present-price'),
  inputTargetPresentImageUrl: document.getElementById('input-target-present-image-url'),
  btnSubmitTargetPresent: document.getElementById('btn-submit-target-present'),

  modalEditBudgets: document.getElementById('modal-edit-budgets'),
  formEditBudgets: document.getElementById('form-edit-budgets'),
  budgetTotalCurrencyPrefix: document.getElementById('budget-total-currency-prefix'),
  inputTotalBudget: document.getElementById('input-total-budget'),
  editSubgroupBudgetsList: document.getElementById('edit-subgroup-budgets-list'),
  btnSaveBudgets: document.getElementById('btn-save-budgets'),

  modalSubgroup: document.getElementById('modal-subgroup'),
  formSubgroup: document.getElementById('form-subgroup'),
  modalSubgroupTitle: document.getElementById('modal-subgroup-title'),
  subgroupId: document.getElementById('subgroup-id'),
  inputSubgroupName: document.getElementById('input-subgroup-name'),
  inputSubgroupDesc: document.getElementById('input-subgroup-desc'),
  btnSaveSubgroup: document.getElementById('btn-save-subgroup'),

  modalManagedPerson: document.getElementById('modal-managed-person'),
  formManagedPerson: document.getElementById('form-managed-person'),
  modalManagedPersonTitle: document.getElementById('modal-managed-person-title'),
  personId: document.getElementById('person-id'),
  inputPersonName: document.getElementById('input-person-name'),
  inputPersonEmail: document.getElementById('input-person-email'),
  inputPersonNotes: document.getElementById('input-person-notes'),
  selectPersonSubgroup: document.getElementById('select-person-subgroup'),
  btnSavePerson: document.getElementById('btn-save-person'),

  modalMemberEmail: document.getElementById('modal-member-email'),
  formMemberEmail: document.getElementById('form-member-email'),
  memberEmailUserId: document.getElementById('member-email-user-id'),
  memberEmailContext: document.getElementById('member-email-context'),
  inputMemberContactEmail: document.getElementById('input-member-contact-email'),
  btnSaveMemberEmail: document.getElementById('btn-save-member-email'),

  modalConfirmDelete: document.getElementById('modal-confirm-delete'),
  modalConfirmDeleteTitle: document.getElementById('modal-confirm-delete-title'),
  confirmDeleteMessage: document.getElementById('confirm-delete-message'),
  confirmDeleteTitle: document.getElementById('confirm-delete-title'),
  btnCancelDelete: document.getElementById('btn-cancel-delete'),
  btnConfirmDelete: document.getElementById('btn-confirm-delete'),

  modalDeleteGroup: document.getElementById('modal-delete-group'),
  formDeleteGroup: document.getElementById('form-delete-group'),
  deleteGroupLoading: document.getElementById('delete-group-loading'),
  deleteGroupPreviewError: document.getElementById('delete-group-preview-error'),
  deleteGroupContent: document.getElementById('delete-group-content'),
  deleteGroupImpactGrid: document.getElementById('delete-group-impact-grid'),
  deleteGroupClaimsWarning: document.getElementById('delete-group-claims-warning'),
  deleteGroupExpectedName: document.getElementById('delete-group-expected-name'),
  inputDeleteGroupConfirm: document.getElementById('input-delete-group-confirm'),
  inputDeleteGroupAck: document.getElementById('input-delete-group-ack'),
  btnCancelDeleteGroup: document.getElementById('btn-cancel-delete-group'),
  btnConfirmDeleteGroup: document.getElementById('btn-confirm-delete-group'),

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
let lastTargetExtractSeq = 0;
let lastAutoFetchedUrl = '';
let lastTargetAutoFetchedUrl = '';
let workspaceLoadSeq = 0;

/* ==========================================================================
   Toast & Status Helpers
   ========================================================================== */

function notify(message, type = 'info') {
  showToast(dom.toastContainer, message, type);
}

function setFetchStatus(container, mode, message) {
  if (!container) return;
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
    dom.modalAddTargetPresent,
    dom.modalEditBudgets,
    dom.modalSubgroup,
    dom.modalManagedPerson,
    dom.modalMemberEmail,
    dom.modalConfirmDelete,
    dom.modalDeleteGroup,
    dom.modalDeployFly,
  ];

  for (const dialog of dialogs) {
    if (!dialog) continue;
    dialog.addEventListener('click', (event) => {
      if (event.target === dialog) {
        closeModal(dialog);
      }
    });
  }

  if (dom.modalDeleteGroup) {
    dom.modalDeleteGroup.addEventListener('close', () => {
      resetDeleteGroupModalState();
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

function syncCurrencyUI() {
  const currency = getActiveCurrency();
  const sym = currencySymbol(currency);

  if (dom.activeGroupCurrency) {
    dom.activeGroupCurrency.textContent = `${currency} · ${sym}`;
  }
  if (dom.composerCurrencyPrefix) dom.composerCurrencyPrefix.textContent = sym;
  if (dom.editCurrencyPrefix) dom.editCurrencyPrefix.textContent = sym;
  if (dom.targetCurrencyPrefix) dom.targetCurrencyPrefix.textContent = sym;
  if (dom.budgetTotalCurrencyPrefix) dom.budgetTotalCurrencyPrefix.textContent = sym;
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
  syncCurrencyUI();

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
  const members = getMembers();
  const managed = getManagedPersons();
  if (members.length > 0 || managed.length > 0) {
    dom.groupMembersList.appendChild(buildMembersStrip(members, state.user?.id, managed));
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
  const myTotalWishes = state.myWishlist.length + state.mySubgroupWishlist.length;
  const totalPeople = getTotalPeopleCount();

  dom.badgeMyWishlist.textContent = String(myTotalWishes);
  dom.badgeOthersAvailable.textContent = `${availableOthers} open`;
  dom.badgeMyBuying.textContent = String(myBuyingTotal);
  if (dom.badgePeopleFamilies) {
    dom.badgePeopleFamilies.textContent = String(totalPeople);
  }

  for (const tabBtn of dom.tabs) {
    const isSelected = tabBtn.dataset.tab === state.activeTab;
    tabBtn.setAttribute('aria-selected', isSelected ? 'true' : 'false');
    tabBtn.tabIndex = isSelected ? 0 : -1;
  }

  dom.panelMyWishlist.hidden = state.activeTab !== 'my-wishlist';
  dom.panelOthersWishlists.hidden = state.activeTab !== 'others-wishlists';
  dom.panelMyBuying.hidden = state.activeTab !== 'my-buying';
  if (dom.panelPeopleFamilies) {
    dom.panelPeopleFamilies.hidden = state.activeTab !== 'people-families';
  }
}

function renderComposerTargetSelector() {
  if (!dom.selectPresentTarget) return;
  const prevVal = dom.selectPresentTarget.value || 'self';
  const mySg = getMySubgroup();

  dom.selectPresentTarget.replaceChildren();
  dom.selectPresentTarget.appendChild(el('option', { value: 'self', text: 'Myself' }));

  if (mySg && mySg.id) {
    const sgVal = `subgroup:${mySg.id}`;
    dom.selectPresentTarget.appendChild(
      el('option', { value: sgVal, text: `My family: ${mySg.name}` })
    );
    if (prevVal === sgVal) {
      dom.selectPresentTarget.value = sgVal;
    }
    if (dom.fieldPresentTarget) dom.fieldPresentTarget.hidden = false;
    if (dom.composerMetaRow) dom.composerMetaRow.classList.remove('composer-meta-row--single');
  } else {
    dom.selectPresentTarget.value = 'self';
    if (dom.fieldPresentTarget) dom.fieldPresentTarget.hidden = true;
    if (dom.composerMetaRow) dom.composerMetaRow.classList.add('composer-meta-row--single');
  }
}

function renderMyWishlist() {
  const currency = getActiveCurrency();
  renderComposerTargetSelector();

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
  } else {
    dom.myWishlistGrid.className = 'presents-grid';
    for (const present of state.myWishlist) {
      dom.myWishlistGrid.appendChild(buildMyWishlistCard(present, currency));
    }
  }

  // Strictly Surprise-Shielded Shared Subgroup Wishes
  const mySg = getMySubgroup();
  const sgPresents = state.mySubgroupWishlist;
  if (dom.mySubgroupWishlistSection && mySg && sgPresents.length > 0) {
    dom.mySubgroupWishlistSection.hidden = false;
    if (dom.mySubgroupWishlistTitle) {
      dom.mySubgroupWishlistTitle.textContent = `Shared wishes for ${mySg.name}`;
    }
    if (dom.mySubgroupWishlistCount) {
      dom.mySubgroupWishlistCount.textContent = `${sgPresents.length} ${sgPresents.length === 1 ? 'item' : 'items'}`;
    }
    dom.mySubgroupWishlistGrid.replaceChildren();
    for (const present of sgPresents) {
      dom.mySubgroupWishlistGrid.appendChild(buildMyWishlistCard(present, currency));
    }
  } else if (dom.mySubgroupWishlistSection) {
    dom.mySubgroupWishlistSection.hidden = true;
    if (dom.mySubgroupWishlistGrid) {
      dom.mySubgroupWishlistGrid.replaceChildren();
    }
  }
}

function renderOthersWishlists() {
  const currency = getActiveCurrency();
  const subgroups = getVisibleOtherSubgroups();
  const managedPersons = state.othersManagedPersons;
  const members = state.othersWishlists;
  const available = getAvailableOthersCount();
  const total = getTotalOthersPresentsCount();

  dom.othersSummary.textContent =
    total === 0
      ? ''
      : `${available} available · ${total} total ${total === 1 ? 'wish' : 'wishes'}`;

  dom.memberFilterBar.replaceChildren();
  dom.othersContainer.replaceChildren();

  if (subgroups.length === 0 && managedPersons.length === 0 && members.length === 0) {
    dom.othersContainer.appendChild(
      buildEmptyState({
        icon: 'users',
        title: 'Invite your circle or add family members',
        text: 'Once family or friends join with your invite code — or once you add children or families in People & Families — their wishlists will appear right here.',
        actionLabel: 'Copy invite code',
        actionName: 'copy-invite',
      })
    );
    return;
  }

  dom.memberFilterBar.appendChild(
    buildMemberFilterPills({ subgroups, managedPersons, members }, state.selectedMemberId)
  );

  const filter = state.selectedMemberId || 'all';
  let visibleSubgroups = subgroups;
  let visibleManaged = managedPersons;
  let visibleMembers = members;

  if (filter.startsWith('subgroup:')) {
    const sgId = filter.slice('subgroup:'.length);
    visibleSubgroups = subgroups.filter((e) => String((e.subgroup || e)?.id) === sgId);
    visibleManaged = managedPersons.filter(
      (e) => String((e.person || e)?.subgroup_id ?? '') === sgId
    );
    visibleMembers = members.filter((e) => String(e.user?.subgroup_id ?? '') === sgId);
  } else if (filter.startsWith('person:')) {
    const pId = filter.slice('person:'.length);
    visibleSubgroups = [];
    visibleManaged = managedPersons.filter((e) => String((e.person || e)?.id) === pId);
    visibleMembers = [];
  } else if (filter !== 'all') {
    visibleSubgroups = [];
    visibleManaged = [];
    visibleMembers = members.filter((e) => String(e.user?.id) === String(filter));
  }

  // 1. Shared Family / Subgroup Gifts (for other subgroups — never show private budgets here)
  for (const entry of visibleSubgroups) {
    dom.othersContainer.appendChild(
      buildSubgroupWishlistSection(entry, state.busyPresentIds, currency)
    );
  }

  // 2. People Without Login (Children & Relatives)
  for (const entry of visibleManaged) {
    dom.othersContainer.appendChild(
      buildManagedPersonWishlistSection(entry, state.busyPresentIds, currency)
    );
  }

  // 3. Signed-In Members
  const subgroupMap = new Map(getSubgroups().map((s) => [String(s.id), s.name]));
  for (const entry of visibleMembers) {
    const sgId = entry.user?.subgroup_id ? String(entry.user.subgroup_id) : null;
    const sgName = entry.user?.subgroup_name || (sgId ? subgroupMap.get(sgId) || null : null);
    dom.othersContainer.appendChild(
      buildRecipientSection(entry, state.busyPresentIds, currency, sgName)
    );
  }
}

function renderMyBuying() {
  const currency = getActiveCurrency();
  const budget = state.myBudget;
  const subgroupEntries = Array.isArray(budget?.subgroups) ? budget.subgroups : [];
  const hasAnyBudgetCap =
    (typeof budget?.total_budget_cents === 'number' && Number.isFinite(budget.total_budget_cents)) ||
    subgroupEntries.some(
      (s) => typeof s.budget_cents === 'number' && Number.isFinite(s.budget_cents)
    );

  if (dom.btnEditBudgets) {
    dom.btnEditBudgets.hidden = !hasAnyBudgetCap;
    dom.btnEditBudgets.textContent = 'Edit Budgets';
  }

  // Private Budget Overview Card
  if (dom.budgetTotalSummary) {
    dom.budgetTotalSummary.replaceChildren(buildBudgetTotalSummary(budget, currency));
  }
  if (dom.budgetSubgroupsGrid) {
    const gridFrag = buildBudgetSubgroupsGrid(budget, getSubgroups(), currency);
    dom.budgetSubgroupsGrid.replaceChildren(gridFrag);
    dom.budgetSubgroupsGrid.hidden = dom.budgetSubgroupsGrid.childNodes.length === 0;
  }

  // Shopping Checklist Summary
  const { total, purchased, committedCents, pricedCount } = getBuyingCounts();
  const baseStats = `${total} ${total === 1 ? 'gift' : 'gifts'} committed · ${purchased} purchased`;
  dom.myBuyingStats.textContent =
    pricedCount > 0 ? `${baseStats} · ${formatCents(committedCents, currency)} priced` : baseStats;

  dom.myBuyingList.replaceChildren();

  if (total === 0) {
    dom.myBuyingList.appendChild(
      buildEmptyState({
        icon: 'bag',
        title: 'Your shopping list is empty',
        text: 'Browse Group Wishlists and click "I\'ll buy this" on any available present to reserve it and track your spending here.',
        actionLabel: 'Browse Group Wishlists',
        actionName: 'go-others-tab',
      })
    );
    return;
  }

  const sorted = [...state.myBuying].sort(
    (a, b) => Number(Boolean(a.purchased)) - Number(Boolean(b.purchased))
  );
  for (const item of sorted) {
    dom.myBuyingList.appendChild(
      buildBuyingItemRow(item, state.busyPresentIds.has(String(item.id)), currency)
    );
  }
}

function renderPeopleAndFamilies() {
  if (!dom.subgroupsGrid || !dom.peopleList) return;

  const subgroups = getSubgroups();
  const members = getMembers();
  const managedPersons = getManagedPersons();

  if (dom.subgroupsCount) {
    dom.subgroupsCount.textContent = `${subgroups.length} ${subgroups.length === 1 ? 'family' : 'families'}`;
  }
  if (dom.peopleCount) {
    const totalPeople = members.length + managedPersons.length;
    dom.peopleCount.textContent = `${totalPeople} ${totalPeople === 1 ? 'person' : 'people'}`;
  }

  dom.subgroupsGrid.replaceChildren();
  if (subgroups.length === 0) {
    dom.subgroupsGrid.className = '';
    dom.subgroupsGrid.appendChild(
      buildEmptyState({
        icon: 'home',
        title: 'No families or subgroups yet',
        text: 'Group people into households (like “The Chen Family”) so you can add shared household wishes and set per-family private budgets.',
        actionLabel: '+ New Family / Subgroup',
        actionName: 'open-new-subgroup',
      })
    );
  } else {
    dom.subgroupsGrid.className = 'subgroups-grid';
    for (const sg of subgroups) {
      const sgMembers = members.filter((m) => String(m.subgroup_id ?? '') === String(sg.id));
      const sgPersons = managedPersons.filter((p) => String(p.subgroup_id ?? '') === String(sg.id));
      dom.subgroupsGrid.appendChild(buildSubgroupCard(sg, sgMembers, sgPersons));
    }
  }

  const mySg = getMySubgroup();
  dom.peopleList.replaceChildren(
    buildPeopleList(members, managedPersons, subgroups, state.user?.id, {
      mySubgroupId: mySg?.id || null,
      createdByUserId: state.activeGroupDetail?.created_by || null,
    })
  );

  renderDangerZone();
}

function renderDangerZone() {
  if (
    !dom.dangerZoneSection ||
    !dom.dangerZoneCard ||
    !dom.dangerZoneDescription ||
    !dom.dangerZoneAction
  ) {
    return;
  }

  const isCreator = isActiveGroupCreator();
  const creatorName = getActiveGroupCreatorName();

  dom.dangerZoneDescription.replaceChildren();
  dom.dangerZoneAction.replaceChildren();

  if (isCreator) {
    dom.dangerZoneCard.classList.remove('danger-zone-card--readonly');
    if (dom.dangerZoneIcon) {
      dom.dangerZoneIcon.replaceChildren(svgIcon('alert-triangle', 18));
    }
    dom.dangerZoneDescription.appendChild(
      el('p', {
        className: 'danger-zone-card__desc',
        text: 'Permanently delete this circle and all of its wishes, subgroups, non-login profiles, and private budgets.',
      })
    );
    dom.dangerZoneAction.hidden = false;
    dom.dangerZoneAction.appendChild(buildDeleteGroupTriggerButton());
  } else {
    dom.dangerZoneCard.classList.add('danger-zone-card--readonly');
    if (dom.dangerZoneIcon) {
      dom.dangerZoneIcon.replaceChildren(svgIcon('lock', 18));
    }
    const noteText = creatorName
      ? `Only the circle organizer (${creatorName}) can delete this circle.`
      : 'Only the circle organizer can delete this circle.';
    dom.dangerZoneDescription.appendChild(
      el('p', {
        id: 'danger-zone-non-creator-note',
        className: 'danger-zone-note',
        text: noteText,
      })
    );
    dom.dangerZoneAction.hidden = true;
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
  renderPeopleAndFamilies();
}

/* ==========================================================================
   Peer 404 Recovery (When Organizer Deletes an Active Circle)
   ========================================================================== */

let activeDeletedGroupRecovery = null;

function closeAllGroupScopedModals() {
  const groupModals = [
    dom.modalDeleteGroup,
    dom.modalEditPresent,
    dom.modalAddTargetPresent,
    dom.modalEditBudgets,
    dom.modalSubgroup,
    dom.modalManagedPerson,
    dom.modalMemberEmail,
    dom.modalConfirmDelete,
  ];
  for (const modal of groupModals) {
    closeModal(modal);
  }
}

async function handlePossibleDeletedGroupError(err, failedGroupId) {
  if (!err || err.status !== 404 || !failedGroupId) {
    return false;
  }

  const targetId = String(failedGroupId);
  if (state.activeGroupId && String(state.activeGroupId) !== targetId) {
    return false;
  }

  if (activeDeletedGroupRecovery && activeDeletedGroupRecovery.groupId === targetId) {
    return activeDeletedGroupRecovery.promise;
  }

  const recoveryPromise = (async () => {
    try {
      const listRes = await api.listGroups();
      const groups = Array.isArray(listRes?.groups) ? listRes.groups : [];
      const stillExists = groups.some((g) => String(g.id) === targetId);
      if (stillExists) {
        return false;
      }

      if (state.activeGroupId && String(state.activeGroupId) !== targetId) {
        setGroups(groups);
        renderGroupSwitcher();
        return true;
      }

      closeAllGroupScopedModals();
      clearActiveGroupWorkspace();
      setGroups(groups);
      renderWorkspace();
      notify('That circle was removed by its organizer.', 'info');

      if (state.activeGroupId) {
        await loadActiveGroupWorkspace();
      }
      return true;
    } catch {
      return false;
    } finally {
      if (activeDeletedGroupRecovery?.groupId === targetId) {
        activeDeletedGroupRecovery = null;
      }
    }
  })();

  activeDeletedGroupRecovery = { groupId: targetId, promise: recoveryPromise };
  return recoveryPromise;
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
    const [groupRes, myWishlistRes, othersRes, buyingRes, budgetRes] = await Promise.all([
      api.getGroup(groupId),
      api.getMyWishlist(groupId),
      api.getOthersWishlists(groupId),
      api.getMyBuying(groupId),
      api.getMyBudget(groupId).catch(() => null),
    ]);

    if (seq !== workspaceLoadSeq) return;

    setGroupWorkspaceData({
      group: groupRes?.group || null,
      myWishlist: myWishlistRes?.presents || [],
      mySubgroupWishlist: myWishlistRes?.subgroup_presents || [],
      mySubgroup: myWishlistRes?.my_subgroup || null,
      othersWishlists: othersRes?.members || [],
      othersManagedPersons: othersRes?.managed_persons || [],
      othersSubgroups: othersRes?.subgroups || [],
      myBuying: buyingRes?.presents || [],
      myBudget: budgetRes?.budget || budgetRes || null,
    });

    renderWorkspace();
  } catch (err) {
    if (seq !== workspaceLoadSeq) return;
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(err.message || 'Could not load group wishlists.', 'error');
  }
}

async function refreshCoordinationData() {
  const groupId = state.activeGroupId;
  if (!groupId) return;

  try {
    const [othersRes, buyingRes, budgetRes] = await Promise.all([
      api.getOthersWishlists(groupId),
      api.getMyBuying(groupId),
      api.getMyBudget(groupId).catch(() => null),
    ]);

    if (String(state.activeGroupId) !== String(groupId)) return;

    setGroupWorkspaceData({
      othersWishlists: othersRes?.members || [],
      othersManagedPersons: othersRes?.managed_persons || [],
      othersSubgroups: othersRes?.subgroups || [],
      myBuying: buyingRes?.presents || [],
      myBudget: budgetRes?.budget || budgetRes || null,
    });

    renderTabNavigation();
    renderOthersWishlists();
    renderMyBuying();
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    throw err;
  }
}

async function refreshMyWishlistData() {
  const groupId = state.activeGroupId;
  if (!groupId) return;

  try {
    const myRes = await api.getMyWishlist(groupId);
    if (String(state.activeGroupId) !== String(groupId)) return;

    setGroupWorkspaceData({
      myWishlist: myRes?.presents || [],
      mySubgroupWishlist: myRes?.subgroup_presents || [],
      mySubgroup: myRes?.my_subgroup || null,
    });
    renderTabNavigation();
    renderMyWishlist();
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    throw err;
  }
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
  const currency = dom.selectGroupCurrency?.value || 'EUR';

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
    const res = await api.createGroup({ name, description, currency });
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
   Safe Multi-Step Delete Circle Flow (Organizer-Only)
   ========================================================================== */

const deleteGroupModalState = {
  groupId: null,
  expectedName: '',
  isLoaded: false,
  isSubmitting: false,
  previewSeq: 0,
};

function resetDeleteGroupModalState() {
  deleteGroupModalState.previewSeq += 1;
  deleteGroupModalState.groupId = null;
  deleteGroupModalState.expectedName = '';
  deleteGroupModalState.isLoaded = false;
  deleteGroupModalState.isSubmitting = false;

  if (dom.formDeleteGroup) dom.formDeleteGroup.reset();
  if (dom.inputDeleteGroupConfirm) {
    dom.inputDeleteGroupConfirm.value = '';
    dom.inputDeleteGroupConfirm.disabled = false;
  }
  if (dom.inputDeleteGroupAck) {
    dom.inputDeleteGroupAck.checked = false;
    dom.inputDeleteGroupAck.disabled = false;
  }
  if (dom.deleteGroupExpectedName) dom.deleteGroupExpectedName.textContent = '';
  if (dom.deleteGroupImpactGrid) dom.deleteGroupImpactGrid.replaceChildren();
  if (dom.deleteGroupClaimsWarning) {
    dom.deleteGroupClaimsWarning.replaceChildren();
    dom.deleteGroupClaimsWarning.hidden = true;
  }
  if (dom.deleteGroupPreviewError) {
    dom.deleteGroupPreviewError.textContent = '';
    dom.deleteGroupPreviewError.hidden = true;
  }
  if (dom.deleteGroupContent) dom.deleteGroupContent.hidden = true;
  if (dom.deleteGroupLoading) dom.deleteGroupLoading.hidden = false;
  if (dom.btnCancelDeleteGroup) dom.btnCancelDeleteGroup.disabled = false;
  if (dom.btnConfirmDeleteGroup) {
    dom.btnConfirmDeleteGroup.disabled = true;
    dom.btnConfirmDeleteGroup.textContent = 'Delete Circle Permanently';
  }
}

function syncDeleteGroupConfirmState() {
  if (!dom.btnConfirmDeleteGroup || !dom.inputDeleteGroupConfirm || !dom.inputDeleteGroupAck) {
    return;
  }
  const typed = dom.inputDeleteGroupConfirm.value.trim();
  const expected = deleteGroupModalState.expectedName.trim();
  const matchesName = expected.length > 0 && typed === expected;
  const acknowledged = Boolean(dom.inputDeleteGroupAck.checked);
  dom.btnConfirmDeleteGroup.disabled = !(
    deleteGroupModalState.isLoaded &&
    !deleteGroupModalState.isSubmitting &&
    matchesName &&
    acknowledged
  );
}

async function openDeleteGroupModal() {
  const groupId = state.activeGroupId;
  if (!groupId || !dom.modalDeleteGroup || !isActiveGroupCreator()) return;

  resetDeleteGroupModalState();
  const seq = ++deleteGroupModalState.previewSeq;
  deleteGroupModalState.groupId = groupId;

  const fallbackName = String(
    state.activeGroupDetail?.name || getActiveGroupSummary()?.name || ''
  ).trim();
  deleteGroupModalState.expectedName = fallbackName;

  openModal(dom.modalDeleteGroup);
  if (dom.btnCancelDeleteGroup) {
    dom.btnCancelDeleteGroup.focus();
  }

  try {
    const res = await api.getGroupDeletePreview(groupId);
    if (seq !== deleteGroupModalState.previewSeq) return;

    const preview = res?.preview || res || {};
    const expectedName = String(preview.group_name || preview.name || fallbackName || '').trim();
    deleteGroupModalState.expectedName = expectedName;
    deleteGroupModalState.isLoaded = true;

    if (dom.deleteGroupImpactGrid) {
      dom.deleteGroupImpactGrid.replaceChildren(buildDeleteGroupImpactGrid(preview));
    }

    if (dom.deleteGroupClaimsWarning) {
      const warningFrag = buildDeleteGroupClaimsWarning(preview);
      if (warningFrag) {
        dom.deleteGroupClaimsWarning.replaceChildren(warningFrag);
        dom.deleteGroupClaimsWarning.hidden = false;
      } else {
        dom.deleteGroupClaimsWarning.replaceChildren();
        dom.deleteGroupClaimsWarning.hidden = true;
      }
    }

    if (dom.deleteGroupExpectedName) {
      dom.deleteGroupExpectedName.textContent = expectedName;
    }
    if (dom.deleteGroupLoading) dom.deleteGroupLoading.hidden = true;
    if (dom.deleteGroupPreviewError) dom.deleteGroupPreviewError.hidden = true;
    if (dom.deleteGroupContent) dom.deleteGroupContent.hidden = false;

    syncDeleteGroupConfirmState();
    if (dom.inputDeleteGroupConfirm) {
      dom.inputDeleteGroupConfirm.focus();
    }
  } catch (err) {
    if (seq !== deleteGroupModalState.previewSeq) return;
    if (await handlePossibleDeletedGroupError(err, groupId)) {
      return;
    }
    if (dom.deleteGroupLoading) dom.deleteGroupLoading.hidden = true;
    if (dom.deleteGroupContent) dom.deleteGroupContent.hidden = true;
    if (dom.deleteGroupPreviewError) {
      dom.deleteGroupPreviewError.textContent =
        err.message || 'Could not load circle impact details. Please try again.';
      dom.deleteGroupPreviewError.hidden = false;
    }
    syncDeleteGroupConfirmState();
  }
}

async function handleDeleteGroupSubmit(event) {
  event.preventDefault();
  const groupId = deleteGroupModalState.groupId || state.activeGroupId;
  if (!groupId || !deleteGroupModalState.isLoaded || deleteGroupModalState.isSubmitting) {
    return;
  }

  const typedName = dom.inputDeleteGroupConfirm?.value.trim() || '';
  const expectedName = deleteGroupModalState.expectedName.trim();
  const acknowledged = Boolean(dom.inputDeleteGroupAck?.checked);

  if (!expectedName || typedName !== expectedName || !acknowledged) {
    syncDeleteGroupConfirmState();
    return;
  }

  deleteGroupModalState.isSubmitting = true;
  if (dom.btnConfirmDeleteGroup) {
    dom.btnConfirmDeleteGroup.disabled = true;
    dom.btnConfirmDeleteGroup.textContent = 'Deleting…';
  }
  if (dom.btnCancelDeleteGroup) dom.btnCancelDeleteGroup.disabled = true;
  if (dom.inputDeleteGroupConfirm) dom.inputDeleteGroupConfirm.disabled = true;
  if (dom.inputDeleteGroupAck) dom.inputDeleteGroupAck.disabled = true;

  try {
    await api.deleteGroup(groupId, typedName);
    closeModal(dom.modalDeleteGroup);
    clearActiveGroupWorkspace();
    notify(`Deleted "${expectedName}" permanently.`, 'success');
    await loadGroupsAndWorkspace();
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) {
      return;
    }
    deleteGroupModalState.isSubmitting = false;
    if (dom.btnCancelDeleteGroup) dom.btnCancelDeleteGroup.disabled = false;
    if (dom.inputDeleteGroupConfirm) dom.inputDeleteGroupConfirm.disabled = false;
    if (dom.inputDeleteGroupAck) dom.inputDeleteGroupAck.disabled = false;
    if (dom.btnConfirmDeleteGroup) {
      dom.btnConfirmDeleteGroup.textContent = 'Delete Circle Permanently';
    }
    syncDeleteGroupConfirmState();
    notify(err.message || 'Could not delete this circle.', 'error');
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
    if (
      typeof meta?.price_cents === 'number' &&
      Number.isFinite(meta.price_cents) &&
      dom.inputPresentPrice &&
      (!isAuto || !dom.inputPresentPrice.value.trim())
    ) {
      dom.inputPresentPrice.value = centsToInputValue(meta.price_cents);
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
    if (typeof meta?.price_cents === 'number' && Number.isFinite(meta.price_cents) && dom.inputEditPrice) {
      dom.inputEditPrice.value = centsToInputValue(meta.price_cents);
    }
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

async function handleTargetExtractUrl(rawUrl, { isAuto = false } = {}) {
  const safeUrl = sanitizeHttpUrl(rawUrl);
  if (!safeUrl) {
    if (!isAuto) {
      setFetchStatus(dom.targetFetchStatus, 'error', 'Enter a valid http:// or https:// link first.');
      dom.inputTargetPresentUrl?.focus();
    }
    return;
  }

  if (isAuto && safeUrl === lastTargetAutoFetchedUrl) {
    return;
  }
  lastTargetAutoFetchedUrl = safeUrl;

  const seq = ++lastTargetExtractSeq;
  if (dom.btnTargetFetchUrl) dom.btnTargetFetchUrl.disabled = true;
  setFetchStatus(dom.targetFetchStatus, 'loading', 'Fetching product details…');

  try {
    const meta = await api.extractUrlMetadata(safeUrl);
    if (seq !== lastTargetExtractSeq) return;

    let filledAny = false;
    if (meta?.name && (!isAuto || !dom.inputTargetPresentName.value.trim())) {
      dom.inputTargetPresentName.value = meta.name;
      filledAny = true;
    }
    if (meta?.description && (!isAuto || !dom.inputTargetPresentDescription.value.trim())) {
      dom.inputTargetPresentDescription.value = meta.description;
      filledAny = true;
    }
    if (
      typeof meta?.price_cents === 'number' &&
      Number.isFinite(meta.price_cents) &&
      (!isAuto || !dom.inputTargetPresentPrice.value.trim())
    ) {
      dom.inputTargetPresentPrice.value = centsToInputValue(meta.price_cents);
      filledAny = true;
    }
    if (meta?.image_url && sanitizeHttpUrl(meta.image_url)) {
      dom.inputTargetPresentImageUrl.value = meta.image_url;
      filledAny = true;
    }

    if (filledAny) {
      setFetchStatus(dom.targetFetchStatus, 'success', 'Details auto-filled from link.');
    } else {
      setFetchStatus(dom.targetFetchStatus, 'error', 'Link reached, but no details found — fill them in below.');
    }
  } catch (err) {
    if (seq !== lastTargetExtractSeq) return;
    setFetchStatus(dom.targetFetchStatus, 'error', err.message || 'Could not extract details from link.');
  } finally {
    if (seq === lastTargetExtractSeq && dom.btnTargetFetchUrl) {
      dom.btnTargetFetchUrl.disabled = false;
    }
  }
}

function resetPresentComposer() {
  dom.addPresentForm.reset();
  lastAutoFetchedUrl = '';
  setFetchStatus(dom.fetchStatus, '', '');
  updateComposerImagePreview('');
  renderComposerTargetSelector();
}

async function handleAddPresentSubmit(event) {
  event.preventDefault();
  if (!state.activeGroupId) return;

  const name = dom.inputPresentName.value.trim();
  const description = dom.inputPresentDescription.value.trim();
  const rawUrl = dom.inputPresentUrl.value.trim();
  const rawImageUrl = dom.inputPresentImageUrl.value.trim();
  const priceParsed = parsePriceToCents(dom.inputPresentPrice?.value);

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

  if (!priceParsed.ok) {
    dom.inputPresentPrice?.focus();
    notify(priceParsed.error, 'error');
    return;
  }

  const image_url = rawImageUrl ? sanitizeHttpUrl(rawImageUrl) : '';
  if (rawImageUrl && !image_url) {
    dom.inputPresentImageUrl.focus();
    notify('Image URL must start with https:// or http://.', 'error');
    return;
  }

  const payload = {
    name,
    description,
    url,
    image_url,
    price_cents: priceParsed.value,
  };

  const targetVal = dom.selectPresentTarget?.value || 'self';
  let addedForFamily = false;
  if (targetVal.startsWith('subgroup:')) {
    payload.target_kind = 'subgroup';
    payload.target_id = targetVal.slice('subgroup:'.length);
    addedForFamily = true;
  }

  const groupId = state.activeGroupId;
  dom.btnAddPresent.disabled = true;
  dom.btnAddPresent.textContent = 'Adding…';

  try {
    await api.createPresent(groupId, payload);
    resetPresentComposer();
    await refreshMyWishlistData();
    notify(
      addedForFamily
        ? `Added "${name}" to your shared family wishlist.`
        : `Added "${name}" to your wishlist.`,
      'success'
    );
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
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
  if (dom.inputEditPrice) {
    dom.inputEditPrice.value = centsToInputValue(present.price_cents);
  }
  dom.editPresentImageUrl.value = present.image_url || '';
  syncCurrencyUI();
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
  const priceParsed = parsePriceToCents(dom.inputEditPrice?.value);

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

  if (!priceParsed.ok) {
    dom.inputEditPrice?.focus();
    notify(priceParsed.error, 'error');
    return;
  }

  const image_url = rawImageUrl ? sanitizeHttpUrl(rawImageUrl) : '';
  if (rawImageUrl && !image_url) {
    dom.editPresentImageUrl.focus();
    notify('Image URL must start with https:// or http://.', 'error');
    return;
  }

  const groupId = state.activeGroupId;
  dom.btnSavePresent.disabled = true;
  dom.btnSavePresent.textContent = 'Saving…';

  try {
    await api.updatePresent(groupId, presentId, {
      name,
      description,
      url,
      image_url,
      price_cents: priceParsed.value,
    });
    closeModal(dom.modalEditPresent);
    await refreshMyWishlistData();
    notify(`Updated "${name}".`, 'success');
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(err.message || 'Could not save changes.', 'error');
  } finally {
    dom.btnSavePresent.disabled = false;
    dom.btnSavePresent.textContent = 'Save Changes';
  }
}

/* ==========================================================================
   Add Gift for Non-Login Person (Child) or Family / Subgroup Modal
   ========================================================================== */

function openAddTargetPresentModal({ targetKind, targetId, targetName }) {
  if (!dom.modalAddTargetPresent) return;
  dom.formAddTargetPresent.reset();
  lastTargetAutoFetchedUrl = '';
  setFetchStatus(dom.targetFetchStatus, '', '');
  syncCurrencyUI();

  dom.targetPresentKind.value = targetKind;
  dom.targetPresentId.value = String(targetId);

  if (targetKind === 'subgroup') {
    dom.modalAddTargetPresentTitle.textContent = `Add shared gift for ${targetName}`;
    dom.modalAddTargetPresentSubtitle.textContent =
      'Paste a store link to add a shared family gift that others in the circle can claim.';
  } else {
    dom.modalAddTargetPresentTitle.textContent = `Add gift for ${targetName}`;
    dom.modalAddTargetPresentSubtitle.textContent =
      'Everyone in the circle can coordinate claims for this gift so nobody buys a duplicate.';
  }

  openModal(dom.modalAddTargetPresent);
  dom.inputTargetPresentUrl.focus();
}

async function handleAddTargetPresentSubmit(event) {
  event.preventDefault();
  if (!state.activeGroupId) return;

  const target_kind = dom.targetPresentKind.value;
  const target_id = dom.targetPresentId.value;
  const name = dom.inputTargetPresentName.value.trim();
  const description = dom.inputTargetPresentDescription.value.trim();
  const rawUrl = dom.inputTargetPresentUrl.value.trim();
  const rawImageUrl = dom.inputTargetPresentImageUrl.value.trim();
  const priceParsed = parsePriceToCents(dom.inputTargetPresentPrice?.value);

  if (!rawUrl) {
    dom.inputTargetPresentUrl.focus();
    notify('Please include a product link.', 'error');
    return;
  }

  const url = sanitizeHttpUrl(rawUrl);
  if (!url) {
    dom.inputTargetPresentUrl.focus();
    notify('Product link must start with https:// or http://.', 'error');
    return;
  }

  if (!name) {
    dom.inputTargetPresentName.focus();
    notify('Please enter a present name.', 'error');
    return;
  }

  if (!description) {
    dom.inputTargetPresentDescription.focus();
    notify('Please add a short description.', 'error');
    return;
  }

  if (!priceParsed.ok) {
    dom.inputTargetPresentPrice.focus();
    notify(priceParsed.error, 'error');
    return;
  }

  const image_url = rawImageUrl ? sanitizeHttpUrl(rawImageUrl) : '';
  if (rawImageUrl && !image_url) {
    dom.inputTargetPresentImageUrl.focus();
    notify('Image URL must start with https:// or http://.', 'error');
    return;
  }

  const groupId = state.activeGroupId;
  dom.btnSubmitTargetPresent.disabled = true;
  dom.btnSubmitTargetPresent.textContent = 'Adding…';

  try {
    await api.createPresent(groupId, {
      name,
      description,
      url,
      image_url,
      price_cents: priceParsed.value,
      target_kind,
      target_id,
    });
    closeModal(dom.modalAddTargetPresent);
    await loadActiveGroupWorkspace();
    notify(`Added "${name}".`, 'success');
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(err.message || 'Could not add gift.', 'error');
  } finally {
    dom.btnSubmitTargetPresent.disabled = false;
    dom.btnSubmitTargetPresent.textContent = 'Add Gift';
  }
}

/* ==========================================================================
   Unified Confirmation Modal (Present, Subgroup, or Managed Person)
   ========================================================================== */

function configureConfirmDeleteModal({ heading, bodyPrefix, strongText, bodySuffix, cancelLabel, confirmLabel, action }) {
  state.pendingConfirmAction = action;
  if (dom.modalConfirmDeleteTitle) dom.modalConfirmDeleteTitle.textContent = heading;

  if (dom.confirmDeleteMessage) {
    dom.confirmDeleteMessage.replaceChildren(
      document.createTextNode(bodyPrefix),
      el('strong', { id: 'confirm-delete-title', text: strongText }),
      document.createTextNode(bodySuffix)
    );
    dom.confirmDeleteTitle = document.getElementById('confirm-delete-title');
  } else if (dom.confirmDeleteTitle) {
    dom.confirmDeleteTitle.textContent = strongText;
  }

  if (dom.btnCancelDelete) dom.btnCancelDelete.textContent = cancelLabel;
  if (dom.btnConfirmDelete) dom.btnConfirmDelete.textContent = confirmLabel;

  openModal(dom.modalConfirmDelete);
  dom.btnConfirmDelete.focus();
}

function openDeleteConfirmModal(presentId) {
  const present = findMyPresentById(presentId);
  if (!present) return;

  state.pendingDeletePresent = present;
  configureConfirmDeleteModal({
    heading: 'Remove this wish?',
    bodyPrefix: 'Are you sure you want to remove ',
    strongText: present.name || 'this present',
    bodySuffix: ' from your wishlist? This cannot be undone.',
    cancelLabel: 'Keep wish',
    confirmLabel: 'Remove wish',
    action: { type: 'present', item: present },
  });
}

function openDeleteSubgroupConfirmModal(subgroupId) {
  const sg = getSubgroups().find((s) => String(s.id) === String(subgroupId));
  if (!sg) return;

  configureConfirmDeleteModal({
    heading: 'Delete this family / subgroup?',
    bodyPrefix: 'Are you sure you want to delete ',
    strongText: sg.name || 'this family',
    bodySuffix: '? Assigned people will remain in the circle as individuals.',
    cancelLabel: 'Keep family',
    confirmLabel: 'Delete family',
    action: { type: 'subgroup', item: sg },
  });
}

function openDeleteManagedPersonConfirmModal(personId) {
  const person = getManagedPersons().find((p) => String(p.id) === String(personId));
  if (!person) return;

  configureConfirmDeleteModal({
    heading: 'Remove this person?',
    bodyPrefix: 'Are you sure you want to remove ',
    strongText: person.name || 'this person',
    bodySuffix: ' and their wishlist from this circle? This cannot be undone.',
    cancelLabel: 'Keep person',
    confirmLabel: 'Remove person',
    action: { type: 'managed_person', item: person },
  });
}

async function handleConfirmDelete() {
  const pending = state.pendingConfirmAction;
  const groupId = state.activeGroupId;
  if (!pending || !groupId) return;

  const originalLabel = dom.btnConfirmDelete.textContent || 'Remove';
  dom.btnConfirmDelete.disabled = true;
  dom.btnConfirmDelete.textContent = 'Removing…';

  try {
    if (pending.type === 'present') {
      await api.deletePresent(groupId, pending.item.id);
      state.pendingDeletePresent = null;
      state.pendingConfirmAction = null;
      closeModal(dom.modalConfirmDelete);
      await refreshMyWishlistData();
      notify(`Removed "${pending.item.name}" from your wishlist.`, 'info');
    } else if (pending.type === 'subgroup') {
      await api.deleteSubgroup(groupId, pending.item.id);
      state.pendingConfirmAction = null;
      closeModal(dom.modalConfirmDelete);
      await loadActiveGroupWorkspace();
      notify(`Deleted family "${pending.item.name}".`, 'info');
    } else if (pending.type === 'managed_person') {
      await api.deleteManagedPerson(groupId, pending.item.id);
      state.pendingConfirmAction = null;
      closeModal(dom.modalConfirmDelete);
      await loadActiveGroupWorkspace();
      notify(`Removed "${pending.item.name}" from this circle.`, 'info');
    }
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(err.message || 'Could not complete removal.', 'error');
  } finally {
    dom.btnConfirmDelete.disabled = false;
    dom.btnConfirmDelete.textContent = originalLabel;
  }
}

/* ==========================================================================
   User Actions: Private Gift Budgets
   ========================================================================== */

function openEditBudgetsModal() {
  if (!dom.modalEditBudgets) return;
  syncCurrencyUI();

  const currency = getActiveCurrency();
  const sym = currencySymbol(currency);
  const budget = state.myBudget;
  const subgroups = getSubgroups();

  dom.inputTotalBudget.value = centsToInputValue(budget?.total_budget_cents);

  dom.editSubgroupBudgetsList.replaceChildren();
  if (subgroups.length === 0) {
    dom.editSubgroupBudgetsList.appendChild(
      el('p', {
        className: 'field__hint',
        text: 'Create families or subgroups in the People & Families tab to set per-family budgets.',
      })
    );
  } else {
    for (const sg of subgroups) {
      const existing = findSubgroupBudget(sg.id);
      const inputId = `input-subgroup-budget-${sg.id}`;
      const field = el(
        'div',
        { className: 'field' },
        el('label', { for: inputId, className: 'field__label', text: `${sg.name} budget (optional)` }),
        el(
          'div',
          { className: 'input-currency' },
          el('span', { className: 'input-currency__symbol', 'aria-hidden': 'true', text: sym }),
          el('input', {
            id: inputId,
            type: 'text',
            inputmode: 'decimal',
            className: 'input input-currency__field',
            placeholder: 'e.g. 150.00',
            autocomplete: 'off',
            value: centsToInputValue(existing?.budget_cents),
            dataset: { subgroupBudgetId: String(sg.id) },
          })
        )
      );
      dom.editSubgroupBudgetsList.appendChild(field);
    }
  }

  openModal(dom.modalEditBudgets);
  dom.inputTotalBudget.focus();
}

async function handleSaveBudgetsSubmit(event) {
  event.preventDefault();
  if (!state.activeGroupId) return;

  const totalParsed = parsePriceToCents(dom.inputTotalBudget.value);
  if (!totalParsed.ok) {
    dom.inputTotalBudget.focus();
    notify(`Total budget: ${totalParsed.error}`, 'error');
    return;
  }

  const subgroup_budgets = {};
  const sgInputs = dom.editSubgroupBudgetsList.querySelectorAll('[data-subgroup-budget-id]');
  for (const input of sgInputs) {
    const sgId = input.dataset.subgroupBudgetId;
    const parsed = parsePriceToCents(input.value);
    if (!parsed.ok) {
      input.focus();
      notify(`Family budget: ${parsed.error}`, 'error');
      return;
    }
    if (parsed.value !== null) {
      subgroup_budgets[sgId] = parsed.value;
    }
  }

  const groupId = state.activeGroupId;
  dom.btnSaveBudgets.disabled = true;
  dom.btnSaveBudgets.textContent = 'Saving…';

  try {
    const res = await api.updateMyBudget(groupId, {
      total_budget_cents: totalParsed.value,
      subgroup_budgets,
    });
    setGroupWorkspaceData({ myBudget: res?.budget || res || null });
    closeModal(dom.modalEditBudgets);
    renderMyBuying();
    renderOthersWishlists();
    notify('Your private budgets have been saved.', 'success');
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(err.message || 'Could not save budgets.', 'error');
  } finally {
    dom.btnSaveBudgets.disabled = false;
    dom.btnSaveBudgets.textContent = 'Save Budgets';
  }
}

/* ==========================================================================
   User Actions: People & Families (Subgroups, Managed Persons, Contact Emails)
   ========================================================================== */

function openSubgroupModal(subgroupId = null) {
  if (!dom.modalSubgroup) return;
  dom.formSubgroup.reset();

  if (subgroupId) {
    const sg = getSubgroups().find((s) => String(s.id) === String(subgroupId));
    if (!sg) return;
    dom.modalSubgroupTitle.textContent = 'Edit family / subgroup';
    dom.subgroupId.value = String(sg.id);
    dom.inputSubgroupName.value = sg.name || '';
    dom.inputSubgroupDesc.value = sg.description || '';
    dom.btnSaveSubgroup.textContent = 'Save Changes';
  } else {
    dom.modalSubgroupTitle.textContent = 'New family / subgroup';
    dom.subgroupId.value = '';
    dom.btnSaveSubgroup.textContent = 'Create Family';
  }

  openModal(dom.modalSubgroup);
  dom.inputSubgroupName.focus();
}

async function handleSubgroupSubmit(event) {
  event.preventDefault();
  if (!state.activeGroupId) return;

  const id = dom.subgroupId.value.trim();
  const name = dom.inputSubgroupName.value.trim();
  const description = dom.inputSubgroupDesc.value.trim();

  if (!name) {
    dom.inputSubgroupName.focus();
    notify('Please enter a name for this family or subgroup.', 'error');
    return;
  }

  const groupId = state.activeGroupId;
  dom.btnSaveSubgroup.disabled = true;
  const origLabel = dom.btnSaveSubgroup.textContent;
  dom.btnSaveSubgroup.textContent = 'Saving…';

  try {
    if (id) {
      await api.updateSubgroup(groupId, id, { name, description });
      notify(`Updated family "${name}".`, 'success');
    } else {
      await api.createSubgroup(groupId, { name, description });
      notify(`Created family "${name}".`, 'success');
    }
    closeModal(dom.modalSubgroup);
    await loadActiveGroupWorkspace();
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(err.message || 'Could not save family.', 'error');
  } finally {
    dom.btnSaveSubgroup.disabled = false;
    dom.btnSaveSubgroup.textContent = origLabel;
  }
}

function populatePersonSubgroupSelect(selectedId = '') {
  if (!dom.selectPersonSubgroup) return;
  dom.selectPersonSubgroup.replaceChildren();
  dom.selectPersonSubgroup.appendChild(
    el('option', { value: '', text: 'No family / Individual', selected: !selectedId })
  );
  for (const sg of getSubgroups()) {
    dom.selectPersonSubgroup.appendChild(
      el('option', {
        value: String(sg.id),
        text: sg.name,
        selected: Boolean(selectedId && String(selectedId) === String(sg.id)),
      })
    );
  }
}

function openManagedPersonModal(personId = null) {
  if (!dom.modalManagedPerson) return;
  dom.formManagedPerson.reset();

  if (personId) {
    const person = getManagedPersons().find((p) => String(p.id) === String(personId));
    if (!person) return;
    dom.modalManagedPersonTitle.textContent = `Edit ${person.name}`;
    dom.personId.value = String(person.id);
    dom.inputPersonName.value = person.name || '';
    dom.inputPersonEmail.value = person.email || '';
    dom.inputPersonNotes.value = person.notes || '';
    populatePersonSubgroupSelect(person.subgroup_id || '');
    dom.btnSavePerson.textContent = 'Save Changes';
  } else {
    dom.modalManagedPersonTitle.textContent = 'Add person without login';
    dom.personId.value = '';
    populatePersonSubgroupSelect('');
    dom.btnSavePerson.textContent = 'Add Person';
  }

  openModal(dom.modalManagedPerson);
  dom.inputPersonName.focus();
}

async function handleManagedPersonSubmit(event) {
  event.preventDefault();
  if (!state.activeGroupId) return;

  const id = dom.personId.value.trim();
  const name = dom.inputPersonName.value.trim();
  const email = dom.inputPersonEmail.value.trim();
  const notes = dom.inputPersonNotes.value.trim();
  const subgroup_id = dom.selectPersonSubgroup.value || null;

  if (!name) {
    dom.inputPersonName.focus();
    notify('Please enter a name.', 'error');
    return;
  }

  if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    dom.inputPersonEmail.focus();
    notify('Please enter a valid email address, or leave it blank.', 'error');
    return;
  }

  const groupId = state.activeGroupId;
  dom.btnSavePerson.disabled = true;
  const origLabel = dom.btnSavePerson.textContent;
  dom.btnSavePerson.textContent = 'Saving…';

  try {
    if (id) {
      await api.updateManagedPerson(groupId, id, { name, email, notes, subgroup_id });
      notify(`Updated "${name}".`, 'success');
    } else {
      await api.createManagedPerson(groupId, { name, email, notes, subgroup_id });
      notify(`Added "${name}" to this circle.`, 'success');
    }
    closeModal(dom.modalManagedPerson);
    await loadActiveGroupWorkspace();
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(err.message || 'Could not save person.', 'error');
  } finally {
    dom.btnSavePerson.disabled = false;
    dom.btnSavePerson.textContent = origLabel;
  }
}

function openMemberEmailModal(userId) {
  if (!dom.modalMemberEmail) return;
  const member = getMembers().find((m) => String(m.id) === String(userId));
  if (!member) return;

  dom.formMemberEmail.reset();
  dom.memberEmailUserId.value = String(member.id);
  dom.inputMemberContactEmail.value = member.contact_email || '';
  if (dom.memberEmailContext) {
    dom.memberEmailContext.textContent = member.email
      ? `Editing optional contact email for ${member.name} (Google: ${member.email}).`
      : `Editing optional contact email for ${member.name}.`;
  }

  openModal(dom.modalMemberEmail);
  dom.inputMemberContactEmail.focus();
}

async function handleMemberEmailSubmit(event) {
  event.preventDefault();
  if (!state.activeGroupId) return;

  const userId = dom.memberEmailUserId.value.trim();
  const email = dom.inputMemberContactEmail.value.trim();

  if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    dom.inputMemberContactEmail.focus();
    notify('Please enter a valid email address, or leave blank to clear.', 'error');
    return;
  }

  const groupId = state.activeGroupId;
  dom.btnSaveMemberEmail.disabled = true;
  dom.btnSaveMemberEmail.textContent = 'Saving…';

  try {
    await api.updateMemberEmail(groupId, userId, email || null);
    closeModal(dom.modalMemberEmail);
    await loadActiveGroupWorkspace();
    notify(email ? 'Contact email updated.' : 'Contact email cleared.', 'success');
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(err.message || 'Could not update contact email.', 'error');
  } finally {
    dom.btnSaveMemberEmail.disabled = false;
    dom.btnSaveMemberEmail.textContent = 'Save Email';
  }
}

async function handleAssignSubgroup(selectEl) {
  const groupId = state.activeGroupId;
  if (!groupId || !selectEl) return;
  const target_kind = selectEl.dataset.targetKind;
  const target_id = selectEl.dataset.targetId;
  const subgroup_id = selectEl.value || null;

  selectEl.disabled = true;
  try {
    await api.assignSubgroup(groupId, { target_kind, target_id, subgroup_id });
    await loadActiveGroupWorkspace();
    notify(subgroup_id ? 'Family assignment updated.' : 'Moved to Individual / No family.', 'success');
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(err.message || 'Could not update family assignment.', 'error');
    await loadActiveGroupWorkspace().catch(() => {});
  } finally {
    selectEl.disabled = false;
  }
}

/* ==========================================================================
   User Actions: Claim, Unclaim, Mark Purchased
   ========================================================================== */

async function handleClaimPresent(presentId) {
  const groupId = state.activeGroupId;
  if (!groupId || !presentId) return;
  const key = String(presentId);
  if (state.busyPresentIds.has(key)) return;

  state.busyPresentIds.add(key);
  renderOthersWishlists();

  try {
    await api.claimPresent(groupId, presentId);
    await refreshCoordinationData();

    if (String(state.activeGroupId) !== String(groupId)) return;

    const currency = getActiveCurrency();
    const claimed = state.myBuying.find((p) => String(p.id) === key);
    const sgId =
      claimed?.target_kind === 'subgroup' ? claimed.target_id : claimed?.subgroup_id;
    const sgBudget = sgId ? findSubgroupBudget(sgId) : null;

    if (sgBudget && typeof sgBudget.budget_cents === 'number') {
      const label = sgBudget.subgroup_name || 'Family budget';
      notify(
        `Claimed! ${label}: ${formatCents(sgBudget.committed_cents || 0, currency)} / ${formatCents(sgBudget.budget_cents, currency)}`,
        'success'
      );
    } else if (state.myBudget && typeof state.myBudget.total_budget_cents === 'number') {
      notify(
        `Claimed! Total budget: ${formatCents(state.myBudget.total_committed_cents || 0, currency)} / ${formatCents(state.myBudget.total_budget_cents, currency)}`,
        'success'
      );
    } else {
      notify("Reserved! Added to your 'Shopping & Budgets' list.", 'success');
    }
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    await refreshCoordinationData().catch(() => {});
    notify(err.message || 'Could not claim this present.', 'error');
  } finally {
    state.busyPresentIds.delete(key);
    if (String(state.activeGroupId) === String(groupId)) {
      renderOthersWishlists();
      renderMyBuying();
    }
  }
}

async function handleUnclaimPresent(presentId) {
  const groupId = state.activeGroupId;
  if (!groupId || !presentId) return;
  const key = String(presentId);
  if (state.busyPresentIds.has(key)) return;

  state.busyPresentIds.add(key);
  renderOthersWishlists();
  renderMyBuying();

  try {
    await api.unclaimPresent(groupId, presentId);
    await refreshCoordinationData();
    if (String(state.activeGroupId) !== String(groupId)) return;
    notify('Claim released — others in the circle can now buy this gift.', 'info');
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    await refreshCoordinationData().catch(() => {});
    notify(err.message || 'Could not release claim.', 'error');
  } finally {
    state.busyPresentIds.delete(key);
    if (String(state.activeGroupId) === String(groupId)) {
      renderOthersWishlists();
      renderMyBuying();
    }
  }
}

async function handleTogglePurchase(presentId, currentlyPurchased) {
  const groupId = state.activeGroupId;
  if (!groupId || !presentId) return;
  const key = String(presentId);
  if (state.busyPresentIds.has(key)) return;

  const nextState = !currentlyPurchased;
  state.busyPresentIds.add(key);
  renderMyBuying();

  try {
    await api.setPurchaseStatus(groupId, presentId, nextState);
    await refreshCoordinationData();
    if (String(state.activeGroupId) !== String(groupId)) return;
    notify(nextState ? 'Marked as purchased ✓' : 'Marked as not yet purchased.', 'success');
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(err.message || 'Could not update purchase status.', 'error');
  } finally {
    state.busyPresentIds.delete(key);
    if (String(state.activeGroupId) === String(groupId)) {
      renderMyBuying();
      renderOthersWishlists();
    }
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
    if (dom.selectGroupCurrency) dom.selectGroupCurrency.value = 'EUR';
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

  // Edit Present & Delete Confirm modals
  dom.btnEditFetchUrl.addEventListener('click', handleEditExtractUrl);
  dom.formEditPresent.addEventListener('submit', handleEditPresentSubmit);
  dom.btnConfirmDelete.addEventListener('click', handleConfirmDelete);

  // Add Gift for Specific Child / Family Modal
  if (dom.btnTargetFetchUrl) {
    dom.btnTargetFetchUrl.addEventListener('click', () => {
      handleTargetExtractUrl(dom.inputTargetPresentUrl.value, { isAuto: false });
    });
  }
  if (dom.inputTargetPresentUrl) {
    dom.inputTargetPresentUrl.addEventListener('paste', (event) => {
      const pasted = event.clipboardData?.getData('text') || '';
      if (sanitizeHttpUrl(pasted)) {
        window.setTimeout(() => {
          handleTargetExtractUrl(dom.inputTargetPresentUrl.value || pasted, { isAuto: true });
        }, 30);
      }
    });
  }
  if (dom.formAddTargetPresent) {
    dom.formAddTargetPresent.addEventListener('submit', handleAddTargetPresentSubmit);
  }

  // Private Budgets Modal
  if (dom.btnEditBudgets) {
    dom.btnEditBudgets.addEventListener('click', openEditBudgetsModal);
  }
  if (dom.formEditBudgets) {
    dom.formEditBudgets.addEventListener('submit', handleSaveBudgetsSubmit);
  }

  // People & Families Management Buttons & Modals
  if (dom.btnNewSubgroup) {
    dom.btnNewSubgroup.addEventListener('click', () => openSubgroupModal(null));
  }
  if (dom.formSubgroup) {
    dom.formSubgroup.addEventListener('submit', handleSubgroupSubmit);
  }
  if (dom.btnAddManagedPerson) {
    dom.btnAddManagedPerson.addEventListener('click', () => openManagedPersonModal(null));
  }
  if (dom.formManagedPerson) {
    dom.formManagedPerson.addEventListener('submit', handleManagedPersonSubmit);
  }
  if (dom.formMemberEmail) {
    dom.formMemberEmail.addEventListener('submit', handleMemberEmailSubmit);
  }

  // Safe Multi-Step Delete Circle Modal
  if (dom.inputDeleteGroupConfirm) {
    dom.inputDeleteGroupConfirm.addEventListener('input', syncDeleteGroupConfirmState);
  }
  if (dom.inputDeleteGroupAck) {
    dom.inputDeleteGroupAck.addEventListener('change', syncDeleteGroupConfirmState);
  }
  if (dom.formDeleteGroup) {
    dom.formDeleteGroup.addEventListener('submit', handleDeleteGroupSubmit);
  }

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

  // Delegated click actions across all 4 workspace panels
  dom.workspaceView.addEventListener('click', (event) => {
    const actionEl = event.target.closest('[data-action]');
    if (!actionEl) return;

    // Ignore select elements on click (handled by change listener)
    if (actionEl.tagName === 'SELECT') return;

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
      case 'open-edit-budgets':
        openEditBudgetsModal();
        break;
      case 'open-new-subgroup':
        openSubgroupModal(null);
        break;
      case 'edit-subgroup':
        openSubgroupModal(actionEl.dataset.subgroupId);
        break;
      case 'delete-subgroup':
        openDeleteSubgroupConfirmModal(actionEl.dataset.subgroupId);
        break;
      case 'edit-managed-person':
        openManagedPersonModal(actionEl.dataset.personId);
        break;
      case 'delete-managed-person':
        openDeleteManagedPersonConfirmModal(actionEl.dataset.personId);
        break;
      case 'edit-member-email':
        openMemberEmailModal(actionEl.dataset.userId);
        break;
      case 'add-for-target':
        openAddTargetPresentModal({
          targetKind: actionEl.dataset.targetKind,
          targetId: actionEl.dataset.targetId,
          targetName: actionEl.dataset.targetName || 'Recipient',
        });
        break;
      case 'open-delete-group':
        openDeleteGroupModal();
        break;
      default:
        break;
    }
  });

  // Delegated change actions (1-click Family / Subgroup assignment dropdowns)
  dom.workspaceView.addEventListener('change', (event) => {
    const selectEl = event.target.closest('select[data-action="assign-subgroup"]');
    if (!selectEl) return;
    handleAssignSubgroup(selectEl);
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
