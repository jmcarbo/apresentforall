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
  setMailStatus,
  setMailPreferences,
  setMailActivity,
  setGroups,
  setActiveGroupId,
  setActiveTab,
  setSelectedMemberId,
  setGroupStatus,
  setGroupWorkspaceData,
  getActiveCurrency,
  getMembers,
  getManagedPersons,
  getPendingMembers,
  getSubgroups,
  getTotalPeopleCount,
  getMissingActionsCount,
  getActiveGroupSummary,
  isActiveGroupCreator,
  isActiveGroupAdmin,
  canRevealOwnClaims,
  getActiveGroupCreatorName,
  getMySubgroup,
  getVisibleOtherSubgroups,
  getAvailableOthersCount,
  getTotalOthersPresentsCount,
  getBuyingCounts,
  findMyPresentById,
  findAnyPresentById,
  findSubgroupBudget,
  isMailConfigured,
  getMailPublicUrl,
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
  buildPendingMembersList,
  buildMembersStrip,
  buildDeleteGroupTriggerButton,
  buildDeleteGroupImpactGrid,
  buildDeleteGroupClaimsWarning,
  buildEmptyState,
  showToast,
  buildMailActivityList,
  buildInviteQuickPicks,
  buildStatusMissingActions,
  buildStatusGauges,
  buildStatusSubgroupChart,
  buildStatusSubgroupsGrid,
  buildStatusKpiGrid,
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
  authInviteBanner: document.getElementById('auth-invite-banner'),
  authInviteBannerText: document.getElementById('auth-invite-banner-text'),

  groupSelect: document.getElementById('group-select'),
  btnNewGroup: document.getElementById('btn-new-group'),
  btnJoinGroup: document.getElementById('btn-join-group'),
  btnMailSettings: document.getElementById('btn-mail-settings'),
  mailStatusDot: document.getElementById('mail-status-dot'),
  userAvatar: document.getElementById('user-profile-avatar'),
  userName: document.getElementById('user-profile-name'),
  btnLogout: document.getElementById('btn-logout'),

  emptyGroupsView: document.getElementById('empty-groups-view'),
  btnEmptyCreateGroup: document.getElementById('btn-empty-create-group'),
  btnEmptyJoinGroup: document.getElementById('btn-empty-join-group'),
  workspaceView: document.getElementById('workspace-view'),

  activeGroupName: document.getElementById('active-group-name'),
  activeGroupCurrency: document.getElementById('active-group-currency'),
  activeGroupRoleBadge: document.getElementById('active-group-role-badge'),
  btnEditGroup: document.getElementById('btn-edit-group'),
  activeGroupDesc: document.getElementById('active-group-desc'),
  groupMembersList: document.getElementById('group-members-list'),
  groupInviteCode: document.getElementById('group-invite-code'),
  btnCopyInvite: document.getElementById('btn-copy-invite'),
  btnEmailInvite: document.getElementById('btn-email-invite'),

  tabs: Array.from(document.querySelectorAll('[role="tab"]')),
  badgeMyWishlist: document.getElementById('badge-my-wishlist'),
  badgeOthersAvailable: document.getElementById('badge-others-available'),
  badgeMyBuying: document.getElementById('badge-my-buying'),
  badgePeopleFamilies: document.getElementById('badge-people-families'),
  badgeGroupStatus: document.getElementById('badge-group-status'),

  panelMyWishlist: document.getElementById('panel-my-wishlist'),
  panelOthersWishlists: document.getElementById('panel-others-wishlists'),
  panelMyBuying: document.getElementById('panel-my-buying'),
  panelPeopleFamilies: document.getElementById('panel-people-families'),
  panelGroupStatus: document.getElementById('panel-group-status'),

  btnRefreshGroupStatus: document.getElementById('btn-refresh-group-status'),
  statusMissingActionsSection: document.getElementById('status-missing-actions-section'),
  statusMissingActionsBadge: document.getElementById('status-missing-actions-badge'),
  statusMissingSeverityStrip: document.getElementById('status-missing-severity-strip'),
  statusMissingActionsList: document.getElementById('status-missing-actions-list'),
  statusChartsSubtitle: document.getElementById('status-charts-subtitle'),
  statusGaugesGrid: document.getElementById('status-gauges-grid'),
  statusSubgroupChartLegend: document.getElementById('status-subgroup-chart-legend'),
  statusSubgroupChartBody: document.getElementById('status-subgroup-chart-body'),
  statusSubgroupsCount: document.getElementById('status-subgroups-count'),
  statusSubgroupsGrid: document.getElementById('status-subgroups-grid'),
  statusKpiGrid: document.getElementById('status-kpi-grid'),

  surpriseShieldBanner: document.getElementById('surprise-shield-banner'),
  surpriseShieldIcon: document.getElementById('surprise-shield-icon'),
  surpriseShieldTitle: document.getElementById('surprise-shield-title'),
  surpriseShieldText: document.getElementById('surprise-shield-text'),
  surpriseShieldSummary: document.getElementById('surprise-shield-summary'),
  surpriseShieldActions: document.getElementById('surprise-shield-actions'),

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
  mySubgroupShieldPill: document.getElementById('my-subgroup-shield-pill'),
  mySubgroupWishlistCount: document.getElementById('my-subgroup-wishlist-count'),
  mySubgroupWishlistGrid: document.getElementById('my-subgroup-wishlist-grid'),

  othersSummary: document.getElementById('others-wishlists-summary'),
  memberFilterBar: document.getElementById('member-filter-bar'),
  othersContainer: document.getElementById('others-wishlists-container'),

  btnEditBudgets: document.getElementById('btn-edit-budgets'),
  budgetTotalSummary: document.getElementById('budget-total-summary'),
  budgetSubgroupsGrid: document.getElementById('budget-subgroups-grid'),
  btnEmailShoppingList: document.getElementById('btn-email-shopping-list'),
  btnEmailShoppingListLabel: document.getElementById('btn-email-shopping-list-label'),
  shoppingListMailHint: document.getElementById('shopping-list-mail-hint'),
  myBuyingStats: document.getElementById('my-buying-stats'),
  myBuyingList: document.getElementById('my-buying-list'),

  btnNewSubgroup: document.getElementById('btn-new-subgroup'),
  subgroupsCount: document.getElementById('subgroups-count'),
  subgroupsGrid: document.getElementById('subgroups-grid'),
  btnAdminAddMember: document.getElementById('btn-admin-add-member'),
  btnEmailReminder: document.getElementById('btn-email-reminder'),
  btnAddManagedPerson: document.getElementById('btn-add-managed-person'),
  peopleCount: document.getElementById('people-count'),
  peopleList: document.getElementById('people-list'),
  pendingMembersSection: document.getElementById('pending-members-section'),
  pendingMembersCount: document.getElementById('pending-members-count'),
  pendingMembersList: document.getElementById('pending-members-list'),

  adminShieldControlCard: document.getElementById('admin-shield-control-card'),
  adminShieldCardInner: document.getElementById('admin-shield-card-inner'),
  adminShieldControlIcon: document.getElementById('admin-shield-control-icon'),
  adminShieldControlBadge: document.getElementById('admin-shield-control-badge'),
  adminShieldControlDesc: document.getElementById('admin-shield-control-desc'),
  adminShieldControlActions: document.getElementById('admin-shield-control-actions'),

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
  flyMailStatusBadge: document.getElementById('fly-mail-status-badge'),
  flyOptionalSecretsList: document.getElementById('fly-optional-secrets-list'),
  flyStorageNote: document.getElementById('fly-storage-note'),

  modalMailSettings: document.getElementById('modal-mail-settings'),
  mailProviderPill: document.getElementById('mail-provider-pill'),
  mailProviderDetail: document.getElementById('mail-provider-detail'),
  btnSendTestEmail: document.getElementById('btn-send-test-email'),
  mailTestResult: document.getElementById('mail-test-result'),
  formMailPreferences: document.getElementById('form-mail-preferences'),
  prefAllEmailsEnabled: document.getElementById('pref-all-emails-enabled'),
  mailPrefCategories: document.getElementById('mail-pref-categories'),
  prefNotifyInvites: document.getElementById('pref-notify-invites'),
  prefNotifyWishlist: document.getElementById('pref-notify-wishlist'),
  prefNotifyCoordination: document.getElementById('pref-notify-coordination'),
  prefNotifyLifecycle: document.getElementById('pref-notify-lifecycle'),
  btnSaveMailPrefs: document.getElementById('btn-save-mail-prefs'),
  btnRefreshMailActivity: document.getElementById('btn-refresh-mail-activity'),
  mailActivityList: document.getElementById('mail-activity-list'),

  modalEmailInvite: document.getElementById('modal-email-invite'),
  formEmailInvite: document.getElementById('form-email-invite'),
  emailInviteGroupName: document.getElementById('email-invite-group-name'),
  emailInviteCodePill: document.getElementById('email-invite-code-pill'),
  emailInviteLinkPreview: document.getElementById('email-invite-link-preview'),
  emailInviteDisabledBanner: document.getElementById('email-invite-disabled-banner'),
  emailInviteQuickpicks: document.getElementById('email-invite-quickpicks'),
  emailInviteQuickpicksList: document.getElementById('email-invite-quickpicks-list'),
  inputInviteEmail: document.getElementById('input-invite-email'),
  inputInviteRecipientName: document.getElementById('input-invite-recipient-name'),
  inputInviteNote: document.getElementById('input-invite-note'),
  btnSubmitEmailInvite: document.getElementById('btn-submit-email-invite'),

  modalEmailReminder: document.getElementById('modal-email-reminder'),
  formEmailReminder: document.getElementById('form-email-reminder'),
  emailReminderDisabledBanner: document.getElementById('email-reminder-disabled-banner'),
  selectReminderScope: document.getElementById('select-reminder-scope'),
  fieldReminderTarget: document.getElementById('field-reminder-target'),
  labelReminderTarget: document.getElementById('label-reminder-target'),
  selectReminderTarget: document.getElementById('select-reminder-target'),
  hintReminderTarget: document.getElementById('hint-reminder-target'),
  inputReminderNote: document.getElementById('input-reminder-note'),
  btnSubmitEmailReminder: document.getElementById('btn-submit-email-reminder'),

  modalAdminRevealConfirm: document.getElementById('modal-admin-reveal-confirm'),
  btnConfirmAdminReveal: document.getElementById('btn-confirm-admin-reveal'),

  modalEditGroup: document.getElementById('modal-edit-group'),
  formEditGroup: document.getElementById('form-edit-group'),
  inputEditGroupName: document.getElementById('input-edit-group-name'),
  selectEditGroupCurrency: document.getElementById('select-edit-group-currency'),
  inputEditGroupDesc: document.getElementById('input-edit-group-desc'),
  btnSubmitEditGroup: document.getElementById('btn-submit-edit-group'),

  modalAdminAddMember: document.getElementById('modal-admin-add-member'),
  formAdminAddMember: document.getElementById('form-admin-add-member'),
  inputAdminMemberEmail: document.getElementById('input-admin-member-email'),
  inputAdminMemberName: document.getElementById('input-admin-member-name'),
  selectAdminMemberSubgroup: document.getElementById('select-admin-member-subgroup'),
  inputAdminMemberIsAdmin: document.getElementById('input-admin-member-is-admin'),
  rowAdminMemberSendInvite: document.getElementById('row-admin-member-send-invite'),
  inputAdminMemberSendInvite: document.getElementById('input-admin-member-send-invite'),
  adminMemberSendInviteHint: document.getElementById('admin-member-send-invite-hint'),
  btnSubmitAdminAddMember: document.getElementById('btn-submit-admin-add-member'),

  toastContainer: document.getElementById('toast-container'),
};

let lastExtractSeq = 0;
let lastEditExtractSeq = 0;
let lastTargetExtractSeq = 0;
let lastAutoFetchedUrl = '';
let lastTargetAutoFetchedUrl = '';
let workspaceLoadSeq = 0;
let groupStatusLoadSeq = 0;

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
    dom.modalMailSettings,
    dom.modalEmailInvite,
    dom.modalEmailReminder,
    dom.modalAdminRevealConfirm,
    dom.modalEditGroup,
    dom.modalAdminAddMember,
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
   Deep-Link Invite Persistence (sessionStorage)
   ========================================================================== */

const PENDING_INVITE_STORAGE_KEY = 'apfa_pending_invite_code';

function sanitizeInviteCode(raw) {
  if (typeof raw !== 'string') return '';
  return raw.trim().toUpperCase().replace(/[^A-Z0-9_-]/g, '').slice(0, 64);
}

function getPendingInviteCode() {
  try {
    return sanitizeInviteCode(window.sessionStorage.getItem(PENDING_INVITE_STORAGE_KEY) || '');
  } catch {
    return '';
  }
}

function setPendingInviteCode(code) {
  const clean = sanitizeInviteCode(code);
  try {
    if (clean) {
      window.sessionStorage.setItem(PENDING_INVITE_STORAGE_KEY, clean);
    } else {
      window.sessionStorage.removeItem(PENDING_INVITE_STORAGE_KEY);
    }
  } catch {
    // Ignore storage quota / private mode errors
  }
}

function clearPendingInviteCode() {
  try {
    window.sessionStorage.removeItem(PENDING_INVITE_STORAGE_KEY);
  } catch {
    // Ignore storage errors
  }
}

function renderAuthInviteBanner() {
  if (!dom.authInviteBanner || !dom.authInviteBannerText) return;
  const code = getPendingInviteCode();
  if (code) {
    dom.authInviteBannerText.textContent = `You've been invited to join a gift circle (code ${code}). Sign in with Google to join.`;
    dom.authInviteBanner.hidden = false;
  } else {
    dom.authInviteBannerText.textContent = '';
    dom.authInviteBanner.hidden = true;
  }
}

function consumePendingInviteIfAny() {
  const code = getPendingInviteCode();
  if (!code || !dom.modalJoinGroup || !dom.inputInviteCode) return;
  clearPendingInviteCode();
  dom.inputInviteCode.value = code;
  openModal(dom.modalJoinGroup);
  dom.inputInviteCode.focus();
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
  renderAuthInviteBanner();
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

  const isCreator = isActiveGroupCreator();
  const isAdmin = isActiveGroupAdmin();

  if (dom.activeGroupRoleBadge) {
    if (isCreator) {
      dom.activeGroupRoleBadge.textContent = 'Creator';
      dom.activeGroupRoleBadge.className = 'role-badge role-badge--creator';
      dom.activeGroupRoleBadge.hidden = false;
    } else if (isAdmin) {
      dom.activeGroupRoleBadge.textContent = 'Admin';
      dom.activeGroupRoleBadge.className = 'role-badge role-badge--admin';
      dom.activeGroupRoleBadge.hidden = false;
    } else {
      dom.activeGroupRoleBadge.textContent = '';
      dom.activeGroupRoleBadge.hidden = true;
    }
  }

  if (dom.btnEditGroup) {
    dom.btnEditGroup.hidden = !isAdmin;
  }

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
  const missingActionsCount = getMissingActionsCount();

  dom.badgeMyWishlist.textContent = String(myTotalWishes);
  dom.badgeOthersAvailable.textContent = `${availableOthers} open`;
  dom.badgeMyBuying.textContent = String(myBuyingTotal);
  if (dom.badgePeopleFamilies) {
    dom.badgePeopleFamilies.textContent = String(totalPeople);
  }
  if (dom.badgeGroupStatus) {
    dom.badgeGroupStatus.classList.remove('tab-badge--attention', 'tab-badge--ready');
    dom.badgeGroupStatus.replaceChildren();
    if (!state.groupStatus) {
      dom.badgeGroupStatus.textContent = '0';
      dom.badgeGroupStatus.setAttribute('aria-label', 'Group status');
    } else if (missingActionsCount > 0) {
      dom.badgeGroupStatus.classList.add('tab-badge--attention');
      dom.badgeGroupStatus.appendChild(
        el('span', { className: 'tab-badge__num', text: String(missingActionsCount) })
      );
      dom.badgeGroupStatus.appendChild(
        el('span', { className: 'tab-badge__suffix', text: ' to do' })
      );
      dom.badgeGroupStatus.setAttribute(
        'aria-label',
        `${missingActionsCount} missing ${missingActionsCount === 1 ? 'action' : 'actions'}`
      );
    } else {
      dom.badgeGroupStatus.classList.add('tab-badge--ready');
      dom.badgeGroupStatus.appendChild(el('span', { className: 'tab-badge__num', text: '✓' }));
      dom.badgeGroupStatus.appendChild(el('span', { className: 'tab-badge__suffix', text: ' Ready' }));
      dom.badgeGroupStatus.setAttribute('aria-label', 'All caught up, no missing actions');
    }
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
  if (dom.panelGroupStatus) {
    dom.panelGroupStatus.hidden = state.activeTab !== 'group-status';
  }
}

function syncComposerSubmitButtonLabel() {
  if (!dom.btnAddPresent) return;
  const targetVal = dom.selectPresentTarget?.value || 'self';
  dom.btnAddPresent.textContent = targetVal === 'self' ? 'Add to My Wishlist' : 'Add Wish';
}

function renderComposerTargetSelector() {
  if (!dom.selectPresentTarget) return;
  const prevVal = dom.selectPresentTarget.value || 'self';
  const mySg = getMySubgroup();
  const subgroups = getSubgroups();
  const managedPersons = getManagedPersons();
  const isAdmin = isActiveGroupAdmin();
  const myUserId = state.user?.id ? String(state.user.id) : '';
  const otherMembers = isAdmin
    ? getMembers().filter((m) => String(m.id) !== myUserId)
    : [];

  dom.selectPresentTarget.replaceChildren();
  dom.selectPresentTarget.appendChild(el('option', { value: 'self', text: 'Myself' }));

  const validValues = new Set(['self']);

  if (subgroups.length > 0) {
    const sgGroup = el('optgroup', { label: 'Families / subgroups' });
    for (const sg of subgroups) {
      const val = `subgroup:${sg.id}`;
      const isMine = Boolean(mySg && String(mySg.id) === String(sg.id));
      sgGroup.appendChild(
        el('option', {
          value: val,
          text: isMine ? `My family: ${sg.name}` : sg.name,
        })
      );
      validValues.add(val);
    }
    dom.selectPresentTarget.appendChild(sgGroup);
  }

  if (managedPersons.length > 0) {
    const mpGroup = el('optgroup', { label: 'People without login' });
    for (const person of managedPersons) {
      const val = `person:${person.id}`;
      mpGroup.appendChild(el('option', { value: val, text: person.name || 'Person' }));
      validValues.add(val);
    }
    dom.selectPresentTarget.appendChild(mpGroup);
  }

  if (isAdmin && otherMembers.length > 0) {
    const memberGroup = el('optgroup', { label: 'Circle members (Admin)' });
    for (const member of otherMembers) {
      const val = `user:${member.id}`;
      memberGroup.appendChild(el('option', { value: val, text: member.name || 'Member' }));
      validValues.add(val);
    }
    dom.selectPresentTarget.appendChild(memberGroup);
  }

  const hasExtraTargets = validValues.size > 1;
  if (hasExtraTargets) {
    dom.selectPresentTarget.value = validValues.has(prevVal) ? prevVal : 'self';
    if (dom.fieldPresentTarget) dom.fieldPresentTarget.hidden = false;
    if (dom.composerMetaRow) dom.composerMetaRow.classList.remove('composer-meta-row--single');
  } else {
    dom.selectPresentTarget.value = 'self';
    if (dom.fieldPresentTarget) dom.fieldPresentTarget.hidden = true;
    if (dom.composerMetaRow) dom.composerMetaRow.classList.add('composer-meta-row--single');
  }

  syncComposerSubmitButtonLabel();
}

function renderSurpriseShieldBanner() {
  if (!dom.surpriseShieldBanner) return;

  const isAdmin = isActiveGroupAdmin();
  const revealed = canRevealOwnClaims();

  if (dom.surpriseShieldActions) {
    dom.surpriseShieldActions.replaceChildren();
  }

  if (!isAdmin) {
    dom.surpriseShieldBanner.classList.remove('shield-banner--revealed');
    if (dom.surpriseShieldIcon) {
      dom.surpriseShieldIcon.replaceChildren(svgIcon('shield', 20));
    }
    if (dom.surpriseShieldTitle) {
      dom.surpriseShieldTitle.textContent = 'Surprise Shield Active';
    }
    if (dom.surpriseShieldText) {
      dom.surpriseShieldText.textContent =
        'Others in this group can claim your gifts to avoid duplicates, but buyer status is strictly hidden from you on the server so every gift stays a surprise.';
    }
    if (dom.surpriseShieldSummary) {
      dom.surpriseShieldSummary.textContent = '';
      dom.surpriseShieldSummary.hidden = true;
    }
    if (dom.surpriseShieldActions) {
      dom.surpriseShieldActions.hidden = true;
    }
  } else if (revealed) {
    dom.surpriseShieldBanner.classList.add('shield-banner--revealed');
    if (dom.surpriseShieldIcon) {
      dom.surpriseShieldIcon.replaceChildren(svgIcon('eye', 20));
    }
    if (dom.surpriseShieldTitle) {
      dom.surpriseShieldTitle.textContent = 'Bought Presents Visible (Admin View)';
    }
    if (dom.surpriseShieldText) {
      dom.surpriseShieldText.textContent =
        'Only you can see who claimed or bought your wishes in this circle. Hide them anytime to restore your Surprise Shield.';
    }
    if (dom.surpriseShieldSummary) {
      const allOwn = [...state.myWishlist, ...state.mySubgroupWishlist];
      if (allOwn.length > 0) {
        const claimedCount = allOwn.filter((p) =>
          Boolean(p.claimed_by_name || p.claimed_by_id || p.purchased === true)
        ).length;
        const purchasedCount = allOwn.filter((p) => p.purchased === true).length;
        const availableCount = allOwn.length - claimedCount;
        dom.surpriseShieldSummary.textContent =
          `${claimedCount} claimed · ${purchasedCount} purchased · ${availableCount} available`;
      } else {
        dom.surpriseShieldSummary.textContent = 'No wishes on your list yet';
      }
      dom.surpriseShieldSummary.hidden = false;
    }
    if (dom.surpriseShieldActions) {
      dom.surpriseShieldActions.appendChild(
        el(
          'button',
          {
            type: 'button',
            id: 'btn-toggle-admin-reveal',
            className: 'btn btn--shield-hide',
            dataset: { action: 'toggle-admin-reveal' },
          },
          svgIcon('eye-off', 16),
          el('span', { text: 'Hide Bought Presents' })
        )
      );
      dom.surpriseShieldActions.hidden = false;
    }
  } else {
    dom.surpriseShieldBanner.classList.remove('shield-banner--revealed');
    if (dom.surpriseShieldIcon) {
      dom.surpriseShieldIcon.replaceChildren(svgIcon('shield', 20));
    }
    if (dom.surpriseShieldTitle) {
      dom.surpriseShieldTitle.textContent = 'Surprise Shield Active';
    }
    if (dom.surpriseShieldText) {
      dom.surpriseShieldText.textContent =
        'Others in this group can claim your gifts to avoid duplicates, but buyer status is strictly hidden from you on the server so every gift stays a surprise.';
    }
    if (dom.surpriseShieldSummary) {
      dom.surpriseShieldSummary.textContent = '';
      dom.surpriseShieldSummary.hidden = true;
    }
    if (dom.surpriseShieldActions) {
      dom.surpriseShieldActions.appendChild(
        el(
          'button',
          {
            type: 'button',
            id: 'btn-toggle-admin-reveal',
            className: 'btn btn--shield-action',
            dataset: { action: 'toggle-admin-reveal' },
          },
          svgIcon('eye', 16),
          el('span', { text: 'Unhide Bought Presents' })
        )
      );
      dom.surpriseShieldActions.hidden = false;
    }
  }

  if (dom.mySubgroupShieldPill) {
    dom.mySubgroupShieldPill.replaceChildren();
    if (revealed) {
      dom.mySubgroupShieldPill.className = 'shield-pill shield-pill--revealed';
      dom.mySubgroupShieldPill.appendChild(svgIcon('eye', 14));
      dom.mySubgroupShieldPill.appendChild(el('span', { text: 'Bought Presents Visible (Admin)' }));
    } else {
      dom.mySubgroupShieldPill.className = 'shield-pill';
      dom.mySubgroupShieldPill.appendChild(svgIcon('shield', 14));
      dom.mySubgroupShieldPill.appendChild(el('span', { text: 'Surprise Shield Active' }));
    }
  }
}

function renderMyWishlist() {
  const currency = getActiveCurrency();
  const revealOwnClaims = canRevealOwnClaims();
  renderSurpriseShieldBanner();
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
      dom.myWishlistGrid.appendChild(
        buildMyWishlistCard(present, currency, { revealOwnClaims })
      );
    }
  }

  // Shared Subgroup Wishes (Surprise-Shielded by default, or Admin-revealed)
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
      dom.mySubgroupWishlistGrid.appendChild(
        buildMyWishlistCard(present, currency, { revealOwnClaims })
      );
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
  const isAdmin = isActiveGroupAdmin();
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
      buildRecipientSection(entry, state.busyPresentIds, currency, sgName, { isAdmin })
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

function renderAdminShieldControlCard() {
  if (!dom.adminShieldControlCard || !dom.adminShieldControlActions) return;

  const isAdmin = isActiveGroupAdmin();
  dom.adminShieldControlActions.replaceChildren();

  if (!isAdmin) {
    dom.adminShieldControlCard.hidden = true;
    return;
  }

  const revealed = canRevealOwnClaims();
  dom.adminShieldControlCard.hidden = false;

  if (dom.adminShieldCardInner) {
    dom.adminShieldCardInner.classList.toggle('admin-shield-card--revealed', revealed);
  }
  if (dom.adminShieldControlIcon) {
    dom.adminShieldControlIcon.replaceChildren(svgIcon(revealed ? 'eye' : 'shield', 18));
  }
  if (dom.adminShieldControlBadge) {
    if (revealed) {
      dom.adminShieldControlBadge.className = 'status-badge status-badge--other';
      dom.adminShieldControlBadge.textContent = 'Bought Presents Visible';
    } else {
      dom.adminShieldControlBadge.className = 'status-badge status-badge--shield';
      dom.adminShieldControlBadge.textContent = 'Hidden (Default)';
    }
  }
  if (dom.adminShieldControlDesc) {
    dom.adminShieldControlDesc.textContent = revealed
      ? 'You can currently see who claimed or purchased wishes on your personal and shared family wishlists in this circle. Hide them anytime to restore your Surprise Shield.'
      : 'Your Surprise Shield is active — buyer claims on your own wishes stay strictly hidden on the server unless you choose to unhide them.';
  }

  dom.adminShieldControlActions.appendChild(
    el(
      'button',
      {
        type: 'button',
        className: revealed ? 'btn btn--shield-hide' : 'btn btn--shield-action',
        dataset: { action: 'toggle-admin-reveal' },
      },
      svgIcon(revealed ? 'eye-off' : 'eye', 16),
      el('span', { text: revealed ? 'Hide Bought Presents' : 'Unhide Bought Presents' })
    )
  );
}

function renderPeopleAndFamilies() {
  if (!dom.subgroupsGrid || !dom.peopleList) return;

  const isAdmin = isActiveGroupAdmin();
  const subgroups = getSubgroups();
  const members = getMembers();
  const managedPersons = getManagedPersons();
  const pendingMembers = getPendingMembers();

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
      isAdmin,
    })
  );

  if (dom.pendingMembersSection && dom.pendingMembersList) {
    if (pendingMembers.length > 0) {
      dom.pendingMembersSection.hidden = false;
      if (dom.pendingMembersCount) {
        dom.pendingMembersCount.textContent = `${pendingMembers.length} pending`;
      }
      dom.pendingMembersList.replaceChildren(
        buildPendingMembersList(pendingMembers, { isAdmin })
      );
    } else {
      dom.pendingMembersSection.hidden = true;
      dom.pendingMembersList.replaceChildren();
    }
  }

  if (dom.btnAdminAddMember) {
    dom.btnAdminAddMember.hidden = !isAdmin;
  }
  if (dom.btnEmailReminder) {
    dom.btnEmailReminder.hidden = !isAdmin;
  }

  renderAdminShieldControlCard();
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
      ? `Only the circle creator (${creatorName}) can permanently delete this circle.`
      : 'Only the circle creator can permanently delete this circle.';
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

function renderGroupStatus() {
  if (!dom.panelGroupStatus) return;
  if (dom.btnRefreshGroupStatus) dom.btnRefreshGroupStatus.disabled = false;

  const status = state.groupStatus;
  if (!status) {
    if (dom.statusMissingActionsSection) {
      dom.statusMissingActionsSection.classList.remove(
        'status-spotlight--high',
        'status-spotlight--medium',
        'status-spotlight--clear'
      );
    }
    if (dom.statusMissingActionsBadge) {
      dom.statusMissingActionsBadge.className = 'status-badge status-badge--neutral';
      dom.statusMissingActionsBadge.textContent = 'Loading…';
    }
    if (dom.statusMissingSeverityStrip) dom.statusMissingSeverityStrip.replaceChildren();
    if (dom.statusChartsSubtitle) dom.statusChartsSubtitle.textContent = '';
    if (dom.statusSubgroupsCount) dom.statusSubgroupsCount.textContent = '';
    if (dom.statusMissingActionsList) {
      dom.statusMissingActionsList.replaceChildren(
        buildEmptyState({
          icon: 'bar-chart',
          title: 'Loading circle status…',
          text: 'Aggregating members, subgroups, wishes, and missing actions.',
        })
      );
    }
    if (dom.statusGaugesGrid) dom.statusGaugesGrid.replaceChildren();
    if (dom.statusSubgroupChartLegend) dom.statusSubgroupChartLegend.replaceChildren();
    if (dom.statusSubgroupChartBody) dom.statusSubgroupChartBody.replaceChildren();
    if (dom.statusSubgroupsGrid) dom.statusSubgroupsGrid.replaceChildren();
    if (dom.statusKpiGrid) dom.statusKpiGrid.replaceChildren();
    return;
  }

  const actions = Array.isArray(status.missing_actions) ? status.missing_actions : [];
  const highCount = actions.filter((a) => a.severity === 'high').length;
  const mediumCount = actions.filter((a) => a.severity === 'medium').length;
  const lowCount = actions.filter((a) => a.severity === 'low').length;

  // Band 2: Missing Actions Priority Spotlight
  if (dom.statusMissingActionsSection) {
    dom.statusMissingActionsSection.classList.remove(
      'status-spotlight--high',
      'status-spotlight--medium',
      'status-spotlight--clear'
    );
    if (actions.length === 0) {
      dom.statusMissingActionsSection.classList.add('status-spotlight--clear');
    } else if (highCount > 0) {
      dom.statusMissingActionsSection.classList.add('status-spotlight--high');
    } else {
      dom.statusMissingActionsSection.classList.add('status-spotlight--medium');
    }
  }

  if (dom.statusMissingActionsBadge) {
    dom.statusMissingActionsBadge.className = 'status-badge';
    if (actions.length === 0) {
      dom.statusMissingActionsBadge.classList.add('status-badge--available');
      dom.statusMissingActionsBadge.textContent = 'All caught up';
    } else if (highCount > 0) {
      dom.statusMissingActionsBadge.classList.add('status-badge--priority-high');
      dom.statusMissingActionsBadge.textContent = `${actions.length} ${actions.length === 1 ? 'action' : 'actions'}`;
    } else {
      dom.statusMissingActionsBadge.classList.add('status-badge--priority-medium');
      dom.statusMissingActionsBadge.textContent = `${actions.length} ${actions.length === 1 ? 'action' : 'actions'}`;
    }
  }

  if (dom.statusMissingSeverityStrip) {
    dom.statusMissingSeverityStrip.replaceChildren();
    if (highCount > 0) {
      dom.statusMissingSeverityStrip.appendChild(
        el('span', {
          className: 'status-severity-pill status-severity-pill--high',
          text: `${highCount} high priority`,
        })
      );
    }
    if (mediumCount > 0) {
      dom.statusMissingSeverityStrip.appendChild(
        el('span', {
          className: 'status-severity-pill status-severity-pill--medium',
          text: `${mediumCount} needs attention`,
        })
      );
    }
    if (lowCount > 0) {
      dom.statusMissingSeverityStrip.appendChild(
        el('span', {
          className: 'status-severity-pill status-severity-pill--low',
          text: `${lowCount} optional`,
        })
      );
    }
  }

  if (dom.statusMissingActionsList) {
    dom.statusMissingActionsList.replaceChildren(
      buildStatusMissingActions(status, {
        isAdmin: isActiveGroupAdmin(),
        mailConfigured: isMailConfigured(),
      })
    );
  }

  // Band 3: Donut Gauges & Subgroup Comparison Chart
  if (dom.statusChartsSubtitle) {
    const t = status.totals || {};
    dom.statusChartsSubtitle.textContent = `${t.active_people_count || 0} active · ${t.total_wish_count || 0} wishes · ${status.currency || 'EUR'}`;
  }
  if (dom.statusGaugesGrid) {
    dom.statusGaugesGrid.replaceChildren(buildStatusGauges(status));
  }
  if (dom.statusSubgroupChartLegend && dom.statusSubgroupChartBody) {
    const { legend, body } = buildStatusSubgroupChart(status);
    dom.statusSubgroupChartLegend.replaceChildren(legend);
    dom.statusSubgroupChartBody.replaceChildren(body);
  }

  // Band 4: Families, Subgroups & Members Visual Map
  if (dom.statusSubgroupsCount) {
    const sgCount = status.totals?.subgroup_count || 0;
    const unassignedActive = status.totals?.unassigned_active_people_count || 0;
    if (sgCount === 0) {
      dom.statusSubgroupsCount.textContent = `${status.totals?.active_people_count || 0} people · no families yet`;
    } else if (unassignedActive > 0) {
      dom.statusSubgroupsCount.textContent = `${sgCount} ${sgCount === 1 ? 'family' : 'families'} · ${unassignedActive} unassigned`;
    } else {
      dom.statusSubgroupsCount.textContent = `${sgCount} ${sgCount === 1 ? 'family' : 'families'}`;
    }
  }
  if (dom.statusSubgroupsGrid) {
    dom.statusSubgroupsGrid.replaceChildren(buildStatusSubgroupsGrid(status));
  }

  // Band 5: Circle Snapshot KPI Strip
  if (dom.statusKpiGrid) {
    dom.statusKpiGrid.replaceChildren(buildStatusKpiGrid(status));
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
  renderGroupStatus();
}

/* ==========================================================================
   Peer 404 Recovery (When Organizer Deletes an Active Circle)
   ========================================================================== */

let activeDeletedGroupRecovery = null;

function closeAllGroupScopedModals() {
  const groupModals = [
    dom.modalDeleteGroup,
    dom.modalEditGroup,
    dom.modalAdminAddMember,
    dom.modalAdminRevealConfirm,
    dom.modalEditPresent,
    dom.modalAddTargetPresent,
    dom.modalEditBudgets,
    dom.modalSubgroup,
    dom.modalManagedPerson,
    dom.modalMemberEmail,
    dom.modalConfirmDelete,
    dom.modalEmailInvite,
    dom.modalEmailReminder,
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
      workspaceLoadSeq += 1;
      groupStatusLoadSeq += 1;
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
  const statusSeq = ++groupStatusLoadSeq;

  try {
    const [groupRes, myWishlistRes, othersRes, buyingRes, budgetRes, statusRes] = await Promise.all([
      api.getGroup(groupId),
      api.getMyWishlist(groupId),
      api.getOthersWishlists(groupId),
      api.getMyBuying(groupId),
      api.getMyBudget(groupId).catch(() => null),
      api.getGroupStatus(groupId).catch(() => null),
    ]);

    if (seq !== workspaceLoadSeq) return;

    setGroupWorkspaceData({
      group: groupRes?.group || null,
      groupStatus:
        statusSeq === groupStatusLoadSeq ? statusRes?.status || null : state.groupStatus,
      myWishlist: myWishlistRes?.presents || [],
      myWishlistRevealOwnClaims: Boolean(myWishlistRes?.reveal_own_claims),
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

async function refreshCoordinationData({ includeStatus = true } = {}) {
  const groupId = state.activeGroupId;
  if (!groupId) return;

  const statusSeq = includeStatus ? ++groupStatusLoadSeq : null;

  try {
    const [othersRes, buyingRes, budgetRes, statusRes] = await Promise.all([
      api.getOthersWishlists(groupId),
      api.getMyBuying(groupId),
      api.getMyBudget(groupId).catch(() => null),
      includeStatus ? api.getGroupStatus(groupId).catch(() => null) : Promise.resolve(null),
    ]);

    if (String(state.activeGroupId) !== String(groupId)) return;

    const patch = {
      othersWishlists: othersRes?.members || [],
      othersManagedPersons: othersRes?.managed_persons || [],
      othersSubgroups: othersRes?.subgroups || [],
      myBuying: buyingRes?.presents || [],
      myBudget: budgetRes?.budget || budgetRes || null,
    };
    if (includeStatus && statusSeq === groupStatusLoadSeq && statusRes?.status) {
      patch.groupStatus = statusRes.status;
    }

    setGroupWorkspaceData(patch);

    renderTabNavigation();
    renderOthersWishlists();
    renderMyBuying();
    if (includeStatus && statusSeq === groupStatusLoadSeq) {
      renderGroupStatus();
    }
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    throw err;
  }
}

async function refreshMyWishlistData({ includeStatus = true } = {}) {
  const groupId = state.activeGroupId;
  if (!groupId) return;

  const statusSeq = includeStatus ? ++groupStatusLoadSeq : null;

  try {
    const [myRes, statusRes] = await Promise.all([
      api.getMyWishlist(groupId),
      includeStatus ? api.getGroupStatus(groupId).catch(() => null) : Promise.resolve(null),
    ]);
    if (String(state.activeGroupId) !== String(groupId)) return;

    const patch = {
      myWishlist: myRes?.presents || [],
      myWishlistRevealOwnClaims: Boolean(myRes?.reveal_own_claims),
      mySubgroupWishlist: myRes?.subgroup_presents || [],
      mySubgroup: myRes?.my_subgroup || null,
    };
    if (includeStatus && statusSeq === groupStatusLoadSeq && statusRes?.status) {
      patch.groupStatus = statusRes.status;
    }

    setGroupWorkspaceData(patch);
    renderTabNavigation();
    renderMyWishlist();
    renderAdminShieldControlCard();
    if (includeStatus && statusSeq === groupStatusLoadSeq) {
      renderGroupStatus();
    }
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
  optional_secrets: [
    {
      name: 'RESEND_API_KEY',
      scope: 'Fly.io / GitHub Actions',
      description: 'Resend API key enabling circle invites, shopping lists, reminders, and automatic gifting alerts.',
    },
    {
      name: 'MAIL_FROM',
      scope: 'Fly.io / GitHub Actions',
      description: 'Verified Resend sender address (e.g. A Present For All <gifts@yourdomain.com>).',
    },
    {
      name: 'MAIL_REPLY_TO',
      scope: 'Fly.io / GitHub Actions',
      description: 'Optional Reply-To email address for outgoing notifications.',
    },
    {
      name: 'APP_PUBLIC_URL',
      scope: 'Fly.io / GitHub Actions',
      description: 'Public HTTPS origin used for links inside outgoing emails.',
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

function renderFlySecretsInto(listEl, secrets, fallbackItems, defaultScope) {
  if (!listEl) return;
  const items = Array.isArray(secrets) && secrets.length > 0 ? secrets : fallbackItems;

  const frag = document.createDocumentFragment();
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const name = String(item.name || item.key || '').trim();
    if (!name) continue;
    const scope = String(item.scope || item.required_in || item.target || defaultScope).trim();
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

  listEl.replaceChildren(frag);
}

function renderFlySecretsList(secrets) {
  renderFlySecretsInto(
    dom.flySecretsList,
    secrets,
    FLY_DEPLOY_DEFAULTS.required_secrets,
    'Required secret'
  );
}

function renderFlyOptionalSecretsList(secrets) {
  renderFlySecretsInto(
    dom.flyOptionalSecretsList,
    secrets,
    FLY_DEPLOY_DEFAULTS.optional_secrets,
    'Optional secret'
  );
}

function renderFlyMailStatusBadge(info) {
  if (!dom.flyMailStatusBadge) return;
  const configured = Boolean(info?.mail_configured);
  const provider = String(info?.mail_provider || '').trim();
  const providerLabel = provider && provider !== 'disabled'
    ? provider.charAt(0).toUpperCase() + provider.slice(1)
    : 'Resend';

  dom.flyMailStatusBadge.replaceChildren();
  if (configured) {
    dom.flyMailStatusBadge.className = 'status-badge status-badge--on-track';
    dom.flyMailStatusBadge.appendChild(svgIcon('check-circle', 13));
    dom.flyMailStatusBadge.appendChild(
      el('span', { text: `Configured · ${providerLabel}` })
    );
  } else {
    dom.flyMailStatusBadge.className = 'status-badge status-badge--neutral';
    dom.flyMailStatusBadge.appendChild(svgIcon('mail', 13));
    dom.flyMailStatusBadge.appendChild(el('span', { text: 'Optional · Not configured' }));
  }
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

  const optionalSecrets = info?.optional_secrets || FLY_DEPLOY_DEFAULTS.optional_secrets;
  renderFlyOptionalSecretsList(optionalSecrets);
  renderFlyMailStatusBadge(info);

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
   Email & Notifications (Resend) — Status, Preferences, Activity & Sending
   ========================================================================== */

let mailSettingsLoadSeq = 0;

function renderMailStatusIndicators() {
  const status = state.mailStatus;
  const configured = Boolean(status?.configured);
  const fromAddr = String(status?.from_address || '').trim();

  if (dom.mailStatusDot) {
    dom.mailStatusDot.className = configured
      ? 'mail-status-dot mail-status-dot--on'
      : 'mail-status-dot mail-status-dot--off';
  }
  if (dom.btnMailSettings) {
    const label = configured
      ? 'Email and notifications settings — Resend connected'
      : 'Email and notifications settings — Email not configured';
    dom.btnMailSettings.setAttribute('aria-label', label);
    dom.btnMailSettings.title = configured
      ? `Resend connected (${fromAddr || 'configured'})`
      : 'Email delivery is not configured yet';
  }

  if (dom.mailProviderPill) {
    dom.mailProviderPill.replaceChildren();
    if (configured) {
      dom.mailProviderPill.className = 'status-badge status-badge--on-track';
      dom.mailProviderPill.appendChild(svgIcon('check-circle', 13));
      dom.mailProviderPill.appendChild(el('span', { text: 'Resend Connected' }));
    } else {
      dom.mailProviderPill.className = 'status-badge status-badge--near-limit';
      dom.mailProviderPill.appendChild(svgIcon('alert-circle', 13));
      dom.mailProviderPill.appendChild(el('span', { text: 'Email Not Configured' }));
    }
  }

  if (dom.mailProviderDetail) {
    dom.mailProviderDetail.textContent = configured
      ? fromAddr
        ? `Sending via Resend from ${fromAddr}`
        : 'Sending via Resend is active for this server.'
      : 'Set RESEND_API_KEY & MAIL_FROM to enable email delivery.';
  }

  if (dom.btnSendTestEmail) {
    dom.btnSendTestEmail.disabled = !configured;
    dom.btnSendTestEmail.title = configured
      ? 'Send a verification test email to your address'
      : 'Set RESEND_API_KEY and MAIL_FROM to enable test emails';
  }

  if (dom.btnEmailShoppingList) {
    dom.btnEmailShoppingList.disabled = !configured;
    dom.btnEmailShoppingList.title = configured
      ? 'Email a private copy of your shopping list to yourself'
      : 'Email delivery is not configured on this server yet';
  }
  if (dom.shoppingListMailHint) {
    dom.shoppingListMailHint.hidden = configured;
  }

  if (dom.emailInviteDisabledBanner) {
    dom.emailInviteDisabledBanner.hidden = configured;
  }
  if (dom.btnSubmitEmailInvite) {
    dom.btnSubmitEmailInvite.disabled = !configured;
  }

  if (dom.emailReminderDisabledBanner) {
    dom.emailReminderDisabledBanner.hidden = configured;
  }
  syncReminderSubmitButton();
  syncAdminAddMemberInviteToggle();
}

function setMailTestResult(mode, message) {
  if (!dom.mailTestResult) return;
  dom.mailTestResult.replaceChildren();
  if (!message) {
    dom.mailTestResult.hidden = true;
    dom.mailTestResult.className = 'mail-result-banner';
    return;
  }
  const modifier =
    mode === 'success'
      ? ' mail-result-banner--success'
      : mode === 'error'
        ? ' mail-result-banner--error'
        : ' mail-result-banner--warning';
  dom.mailTestResult.className = `mail-result-banner${modifier}`;
  dom.mailTestResult.appendChild(
    svgIcon(mode === 'success' ? 'check-circle' : mode === 'error' ? 'alert-triangle' : 'alert-circle', 16)
  );
  dom.mailTestResult.appendChild(el('span', { text: message }));
  dom.mailTestResult.hidden = false;
}

function syncMailPrefSubtoggles() {
  const masterEnabled = Boolean(dom.prefAllEmailsEnabled?.checked);
  const subCheckboxes = [
    dom.prefNotifyInvites,
    dom.prefNotifyWishlist,
    dom.prefNotifyCoordination,
    dom.prefNotifyLifecycle,
  ];
  if (dom.mailPrefCategories) {
    dom.mailPrefCategories.classList.toggle('mail-pref-categories--paused', !masterEnabled);
  }
  for (const cb of subCheckboxes) {
    if (!cb) continue;
    cb.disabled = !masterEnabled;
    const row = cb.closest('.mail-toggle-row');
    if (row) {
      row.classList.toggle('mail-toggle-row--disabled', !masterEnabled);
    }
  }
}

function applyMailPreferencesToForm(prefs) {
  if (!prefs) return;
  if (dom.prefAllEmailsEnabled) {
    dom.prefAllEmailsEnabled.checked = Boolean(prefs.all_emails_enabled);
  }
  if (dom.prefNotifyInvites) {
    dom.prefNotifyInvites.checked = Boolean(prefs.notify_invites_and_membership);
  }
  if (dom.prefNotifyWishlist) {
    dom.prefNotifyWishlist.checked = Boolean(prefs.notify_wishlist_updates);
  }
  if (dom.prefNotifyCoordination) {
    dom.prefNotifyCoordination.checked = Boolean(prefs.notify_gift_coordination);
  }
  if (dom.prefNotifyLifecycle) {
    dom.prefNotifyLifecycle.checked = Boolean(prefs.notify_circle_lifecycle);
  }
  syncMailPrefSubtoggles();
}

function renderMailActivity() {
  if (!dom.mailActivityList) return;
  dom.mailActivityList.replaceChildren(buildMailActivityList(state.mailActivity));
}

async function loadMailStatus() {
  try {
    const res = await api.getMailStatus();
    setMailStatus(res?.mail || null);
  } catch {
    setMailStatus(null);
  }
  renderMailStatusIndicators();
}

async function refreshMailActivity({ silent = false } = {}) {
  if (dom.btnRefreshMailActivity && !silent) {
    dom.btnRefreshMailActivity.disabled = true;
    dom.btnRefreshMailActivity.textContent = 'Refreshing…';
  }
  try {
    const res = await api.getMailActivity(30);
    setMailActivity(res?.activity || []);
    renderMailActivity();
  } catch (err) {
    if (!silent) {
      notify(err.message || 'Could not load email activity.', 'error');
    }
  } finally {
    if (dom.btnRefreshMailActivity && !silent) {
      dom.btnRefreshMailActivity.disabled = false;
      dom.btnRefreshMailActivity.textContent = 'Refresh';
    }
  }
}

async function openMailSettingsModal() {
  if (!dom.modalMailSettings) return;
  setMailTestResult('', '');
  renderMailStatusIndicators();
  if (state.mailPreferences) {
    applyMailPreferencesToForm(state.mailPreferences);
  }
  renderMailActivity();
  openModal(dom.modalMailSettings);

  const seq = ++mailSettingsLoadSeq;
  try {
    const [statusRes, prefsRes, activityRes] = await Promise.all([
      api.getMailStatus().catch(() => null),
      api.getMailPreferences().catch(() => null),
      api.getMailActivity(30).catch(() => null),
    ]);
    if (seq !== mailSettingsLoadSeq) return;

    if (statusRes?.mail) {
      setMailStatus(statusRes.mail);
      renderMailStatusIndicators();
    }
    if (prefsRes?.preferences) {
      setMailPreferences(prefsRes.preferences);
      applyMailPreferencesToForm(prefsRes.preferences);
    }
    if (activityRes?.activity) {
      setMailActivity(activityRes.activity);
      renderMailActivity();
    }
  } catch (err) {
    if (seq === mailSettingsLoadSeq) {
      notify(err.message || 'Could not load email settings.', 'error');
    }
  }
}

async function handleSendTestEmail() {
  if (!dom.btnSendTestEmail || !isMailConfigured()) return;
  dom.btnSendTestEmail.disabled = true;
  const origNodes = Array.from(dom.btnSendTestEmail.childNodes);
  dom.btnSendTestEmail.replaceChildren(
    el('span', { className: 'spinner', 'aria-hidden': 'true' }),
    el('span', { text: 'Sending test email…' })
  );
  setMailTestResult('', '');

  try {
    const res = await api.sendTestEmail();
    const delivery = res?.delivery || {};
    if (delivery.status === 'sent') {
      const idSuffix = delivery.provider_message_id
        ? ` · ID ${delivery.provider_message_id}`
        : '';
      const recipientSuffix = delivery.recipient_email ? ` to ${delivery.recipient_email}` : '';
      setMailTestResult('success', `Delivered via Resend${recipientSuffix}${idSuffix}`);
      notify(`Test email sent${recipientSuffix}.`, 'success');
    } else if (delivery.status === 'skipped_disabled') {
      setMailTestResult('warning', 'Email delivery is currently disabled on this server.');
    } else {
      const reason = delivery.error_summary || 'Email provider reported a delivery failure.';
      setMailTestResult('error', reason);
      notify(reason, 'error');
    }
    await refreshMailActivity({ silent: true });
  } catch (err) {
    const msg = err.message || 'Could not send test email.';
    setMailTestResult('error', msg);
    notify(msg, 'error');
  } finally {
    dom.btnSendTestEmail.replaceChildren(...origNodes);
    dom.btnSendTestEmail.disabled = !isMailConfigured();
  }
}

async function handleSaveMailPreferences(event) {
  event.preventDefault();
  if (!dom.btnSaveMailPrefs) return;

  const payload = {
    all_emails_enabled: Boolean(dom.prefAllEmailsEnabled?.checked),
    notify_invites_and_membership: Boolean(dom.prefNotifyInvites?.checked),
    notify_wishlist_updates: Boolean(dom.prefNotifyWishlist?.checked),
    notify_gift_coordination: Boolean(dom.prefNotifyCoordination?.checked),
    notify_circle_lifecycle: Boolean(dom.prefNotifyLifecycle?.checked),
  };

  dom.btnSaveMailPrefs.disabled = true;
  dom.btnSaveMailPrefs.textContent = 'Saving…';

  try {
    const res = await api.updateMailPreferences(payload);
    if (res?.preferences) {
      setMailPreferences(res.preferences);
      applyMailPreferencesToForm(res.preferences);
    }
    notify('Email notification preferences saved.', 'success');
  } catch (err) {
    notify(err.message || 'Could not save email preferences.', 'error');
  } finally {
    dom.btnSaveMailPrefs.disabled = false;
    dom.btnSaveMailPrefs.textContent = 'Save Preferences';
  }
}

function openEmailInviteModal({ prefillEmail = '', prefillName = '' } = {}) {
  if (!dom.modalEmailInvite || !state.activeGroupId) return;

  const detail = state.activeGroupDetail;
  const summary = getActiveGroupSummary();
  const group = detail || summary;
  const code = String(group?.invite_code || dom.groupInviteCode?.textContent || '').trim();

  if (dom.emailInviteGroupName) {
    dom.emailInviteGroupName.textContent = group?.name || 'Gift Circle';
  }
  if (dom.emailInviteCodePill) {
    dom.emailInviteCodePill.textContent = code || '------';
  }
  if (dom.emailInviteLinkPreview) {
    const baseUrl = getMailPublicUrl();
    dom.emailInviteLinkPreview.textContent = code
      ? `${baseUrl}/?invite=${encodeURIComponent(code)}`
      : baseUrl;
  }

  if (dom.formEmailInvite) {
    dom.formEmailInvite.reset();
  }
  if (dom.inputInviteEmail) {
    dom.inputInviteEmail.value = prefillEmail ? String(prefillEmail).trim() : '';
  }
  if (dom.inputInviteRecipientName) {
    dom.inputInviteRecipientName.value = prefillName ? String(prefillName).trim() : '';
  }

  // Quick-picks from non-login managed persons with optional email
  if (dom.emailInviteQuickpicks && dom.emailInviteQuickpicksList) {
    const managedWithEmail = getManagedPersons().filter((p) => String(p?.email || '').trim());
    dom.emailInviteQuickpicksList.replaceChildren();
    if (managedWithEmail.length > 0) {
      dom.emailInviteQuickpicksList.appendChild(buildInviteQuickPicks(managedWithEmail));
      dom.emailInviteQuickpicks.hidden = false;
    } else {
      dom.emailInviteQuickpicks.hidden = true;
    }
  }

  renderMailStatusIndicators();
  openModal(dom.modalEmailInvite);
  if (prefillEmail && dom.inputInviteNote) {
    dom.inputInviteNote.focus();
  } else if (dom.inputInviteEmail) {
    dom.inputInviteEmail.focus();
  }
}

async function handleEmailInviteSubmit(event) {
  event.preventDefault();
  const groupId = state.activeGroupId;
  if (!groupId || !isMailConfigured()) return;

  const email = dom.inputInviteEmail?.value.trim() || '';
  const recipient_name = dom.inputInviteRecipientName?.value.trim() || '';
  const note = dom.inputInviteNote?.value.trim() || '';

  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    dom.inputInviteEmail?.focus();
    notify('Please enter a valid recipient email address.', 'error');
    return;
  }

  if (note.length > 500) {
    dom.inputInviteNote?.focus();
    notify('Personal note must be 500 characters or fewer.', 'error');
    return;
  }

  dom.btnSubmitEmailInvite.disabled = true;
  dom.btnSubmitEmailInvite.textContent = 'Sending…';

  try {
    const res = await api.sendGroupInviteEmail(groupId, { email, recipient_name, note });
    const delivery = res?.delivery || {};
    if (delivery.status === 'sent') {
      closeModal(dom.modalEmailInvite);
      dom.formEmailInvite?.reset();
      const idNote = delivery.provider_message_id
        ? ` (Resend ID ${delivery.provider_message_id})`
        : '';
      notify(`Invitation emailed to ${delivery.recipient_email || email}${idNote}.`, 'success');
      refreshMailActivity({ silent: true });
    } else if (delivery.status === 'skipped_disabled') {
      notify('Email delivery is not configured on this server.', 'info');
    } else {
      notify(delivery.error_summary || 'Could not deliver invitation email.', 'error');
    }
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(err.message || 'Could not send invitation email.', 'error');
  } finally {
    dom.btnSubmitEmailInvite.disabled = !isMailConfigured();
    dom.btnSubmitEmailInvite.textContent = 'Send Invite Email';
  }
}

async function handleEmailShoppingList() {
  const groupId = state.activeGroupId;
  if (!groupId || !dom.btnEmailShoppingList || !isMailConfigured()) return;

  dom.btnEmailShoppingList.disabled = true;
  if (dom.btnEmailShoppingListLabel) {
    dom.btnEmailShoppingListLabel.textContent = 'Sending…';
  }

  try {
    const res = await api.sendShoppingListEmail(groupId);
    const delivery = res?.delivery || {};
    if (delivery.status === 'sent') {
      const targetEmail = delivery.recipient_email || state.user?.email || 'your email';
      const idNote = delivery.provider_message_id
        ? ` (Resend ID ${delivery.provider_message_id})`
        : '';
      notify(`Sent your private shopping list to ${targetEmail}${idNote}.`, 'success');
      refreshMailActivity({ silent: true });
    } else if (delivery.status === 'skipped_disabled') {
      notify('Email delivery is not configured on this server.', 'info');
    } else {
      notify(delivery.error_summary || 'Could not email your shopping list.', 'error');
    }
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(err.message || 'Could not email your shopping list.', 'error');
  } finally {
    if (dom.btnEmailShoppingListLabel) {
      dom.btnEmailShoppingListLabel.textContent = 'Email My Shopping List';
    }
    dom.btnEmailShoppingList.disabled = !isMailConfigured();
  }
}

function syncReminderSubmitButton() {
  if (!dom.btnSubmitEmailReminder) return;
  if (!isMailConfigured()) {
    dom.btnSubmitEmailReminder.disabled = true;
    return;
  }
  const scope = dom.selectReminderScope?.value || 'zero_wishes';
  if (scope === 'member' || scope === 'managed_person') {
    const hasTarget = Boolean(dom.selectReminderTarget?.value);
    dom.btnSubmitEmailReminder.disabled = !hasTarget;
  } else {
    dom.btnSubmitEmailReminder.disabled = false;
  }
}

function syncReminderTargetField() {
  if (!dom.selectReminderScope || !dom.fieldReminderTarget || !dom.selectReminderTarget) return;
  const scope = dom.selectReminderScope.value;

  dom.selectReminderTarget.replaceChildren();
  if (dom.hintReminderTarget) {
    dom.hintReminderTarget.textContent = '';
    dom.hintReminderTarget.hidden = true;
  }

  if (scope === 'member') {
    dom.fieldReminderTarget.hidden = false;
    if (dom.labelReminderTarget) dom.labelReminderTarget.textContent = 'Select circle member';
    const members = getMembers();
    if (members.length === 0) {
      dom.selectReminderTarget.appendChild(el('option', { value: '', text: 'No members available' }));
      if (dom.hintReminderTarget) {
        dom.hintReminderTarget.textContent = 'No signed-in members found in this circle.';
        dom.hintReminderTarget.hidden = false;
      }
    } else {
      for (const m of members) {
        const emailLabel = m.contact_email || m.email || '';
        const text = emailLabel ? `${m.name} (${emailLabel})` : m.name;
        dom.selectReminderTarget.appendChild(el('option', { value: String(m.id), text }));
      }
    }
  } else if (scope === 'managed_person') {
    dom.fieldReminderTarget.hidden = false;
    if (dom.labelReminderTarget) {
      dom.labelReminderTarget.textContent = 'Select non-login contact';
    }
    const eligible = getManagedPersons().filter((p) => String(p?.email || '').trim());
    if (eligible.length === 0) {
      dom.selectReminderTarget.appendChild(
        el('option', { value: '', text: 'No non-login contacts with email' })
      );
      if (dom.hintReminderTarget) {
        dom.hintReminderTarget.textContent =
          'Add an optional email to a non-login person first to send them a reminder.';
        dom.hintReminderTarget.hidden = false;
      }
    } else {
      for (const p of eligible) {
        dom.selectReminderTarget.appendChild(
          el('option', { value: String(p.id), text: `${p.name} (${p.email})` })
        );
      }
    }
  } else {
    dom.fieldReminderTarget.hidden = true;
  }

  syncReminderSubmitButton();
}

function openEmailReminderModal() {
  if (!dom.modalEmailReminder || !state.activeGroupId || !isActiveGroupAdmin()) return;
  if (dom.formEmailReminder) dom.formEmailReminder.reset();
  if (dom.selectReminderScope) dom.selectReminderScope.value = 'zero_wishes';
  syncReminderTargetField();
  renderMailStatusIndicators();
  openModal(dom.modalEmailReminder);
  dom.selectReminderScope?.focus();
}

async function handleEmailReminderSubmit(event) {
  event.preventDefault();
  const groupId = state.activeGroupId;
  if (!groupId || !isActiveGroupAdmin() || !isMailConfigured()) return;

  const scope = dom.selectReminderScope?.value || 'zero_wishes';
  const needsTarget = scope === 'member' || scope === 'managed_person';
  const target_id = needsTarget ? dom.selectReminderTarget?.value || '' : null;
  const note = dom.inputReminderNote?.value.trim() || null;

  if (needsTarget && !target_id) {
    notify('Please choose a recipient for this reminder.', 'error');
    return;
  }

  if (note && note.length > 500) {
    dom.inputReminderNote?.focus();
    notify('Custom message must be 500 characters or fewer.', 'error');
    return;
  }

  dom.btnSubmitEmailReminder.disabled = true;
  dom.btnSubmitEmailReminder.textContent = 'Sending…';

  try {
    const res = await api.sendWishlistReminderEmail(groupId, { scope, target_id, note });
    const batch = res?.batch || { attempted: 0, sent: 0, skipped: 0, failed: 0 };
    closeModal(dom.modalEmailReminder);
    dom.formEmailReminder?.reset();

    const sent = Number(batch.sent) || 0;
    const skipped = Number(batch.skipped) || 0;
    const failed = Number(batch.failed) || 0;

    if (sent === 0 && skipped === 0 && failed === 0) {
      notify('No matching members needed a wishlist reminder.', 'info');
    } else if (failed > 0) {
      notify(
        `Sent ${sent} ${sent === 1 ? 'reminder' : 'reminders'}, ${skipped} skipped, ${failed} failed.`,
        sent > 0 ? 'info' : 'error'
      );
    } else {
      notify(
        `Sent ${sent} ${sent === 1 ? 'reminder' : 'reminders'}, ${skipped} skipped.`,
        sent > 0 ? 'success' : 'info'
      );
    }
    refreshMailActivity({ silent: true });
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(err.message || 'Could not send wishlist reminder.', 'error');
  } finally {
    dom.btnSubmitEmailReminder.textContent = 'Send Reminder';
    syncReminderSubmitButton();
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
    workspaceLoadSeq += 1;
    groupStatusLoadSeq += 1;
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
  let targetKind = 'self';
  let targetLabel = '';
  if (targetVal.startsWith('subgroup:')) {
    const sgId = targetVal.slice('subgroup:'.length);
    payload.target = { kind: 'subgroup', id: sgId };
    targetKind = 'subgroup';
    const sg = getSubgroups().find((s) => String(s.id) === sgId);
    targetLabel = sg?.name || 'family';
  } else if (targetVal.startsWith('person:')) {
    const pId = targetVal.slice('person:'.length);
    payload.target = { kind: 'managed_person', id: pId };
    targetKind = 'managed_person';
    const p = getManagedPersons().find((mp) => String(mp.id) === pId);
    targetLabel = p?.name || 'person';
  } else if (targetVal.startsWith('user:')) {
    const uId = targetVal.slice('user:'.length);
    payload.target = { kind: 'account_user', id: uId };
    targetKind = 'account_user';
    const member = getMembers().find((m) => String(m.id) === uId);
    targetLabel = member?.name || 'member';
  }

  const groupId = state.activeGroupId;
  dom.btnAddPresent.disabled = true;
  dom.btnAddPresent.textContent = 'Adding…';

  try {
    await api.createPresent(groupId, payload);
    resetPresentComposer();
    if (targetKind === 'self') {
      await refreshMyWishlistData();
      notify(`Added "${name}" to your wishlist.`, 'success');
    } else {
      await loadActiveGroupWorkspace();
      if (targetKind === 'account_user') {
        notify(`Added wish to ${targetLabel}'s wishlist!`, 'success');
      } else if (targetKind === 'managed_person') {
        notify(`Added "${name}" to ${targetLabel}'s wishlist.`, 'success');
      } else {
        notify(`Added "${name}" to ${targetLabel}'s shared wishlist.`, 'success');
      }
    }
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(err.message || 'Could not add wish.', 'error');
  } finally {
    dom.btnAddPresent.disabled = false;
    syncComposerSubmitButtonLabel();
  }
}

function openEditPresentModal(presentId) {
  const found = findAnyPresentById(presentId);
  const present = found?.present || findMyPresentById(presentId);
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
    await Promise.all([
      refreshMyWishlistData(),
      refreshCoordinationData({ includeStatus: false }),
    ]);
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
   Add Gift for Member (Admin), Non-Login Person (Child) or Family / Subgroup
   ========================================================================== */

let activeTargetPresentName = '';

function openAddTargetPresentModal({ targetKind, targetId, targetName }) {
  if (!dom.modalAddTargetPresent) return;
  dom.formAddTargetPresent.reset();
  lastTargetAutoFetchedUrl = '';
  activeTargetPresentName = targetName || 'Recipient';
  setFetchStatus(dom.targetFetchStatus, '', '');
  syncCurrencyUI();

  dom.targetPresentKind.value = targetKind;
  dom.targetPresentId.value = String(targetId);

  if (targetKind === 'subgroup') {
    dom.modalAddTargetPresentTitle.textContent = `Add shared gift for ${targetName}`;
    dom.modalAddTargetPresentSubtitle.textContent =
      'Paste a store link to add a shared family gift that others in the circle can claim.';
  } else if (targetKind === 'account_user') {
    dom.modalAddTargetPresentTitle.textContent = `Add wish for ${targetName}`;
    dom.modalAddTargetPresentSubtitle.textContent =
      `As a group admin, you can add a wish directly to ${targetName}'s wishlist so others can coordinate claims.`;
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
      target: {
        kind: target_kind,
        id: target_id,
      },
    });
    closeModal(dom.modalAddTargetPresent);
    await loadActiveGroupWorkspace();
    if (target_kind === 'account_user' && activeTargetPresentName) {
      notify(`Added wish to ${activeTargetPresentName}'s wishlist!`, 'success');
    } else {
      notify(`Added "${name}".`, 'success');
    }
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
  const found = findAnyPresentById(presentId);
  const present = found?.present || findMyPresentById(presentId);
  if (!present) return;

  const source = found?.source || 'my';
  const ownerName = found?.ownerName || '';
  const whereText =
    source === 'member' && ownerName
      ? ` from ${ownerName}'s wishlist? This cannot be undone.`
      : source === 'my_subgroup'
        ? ' from your shared family wishlist? This cannot be undone.'
        : ' from your wishlist? This cannot be undone.';

  state.pendingDeletePresent = present;
  configureConfirmDeleteModal({
    heading: 'Remove this wish?',
    bodyPrefix: 'Are you sure you want to remove ',
    strongText: present.name || 'this present',
    bodySuffix: whereText,
    cancelLabel: 'Keep wish',
    confirmLabel: 'Remove wish',
    action: { type: 'present', item: present, source, ownerName },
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
      await Promise.all([
        refreshMyWishlistData(),
        refreshCoordinationData({ includeStatus: false }),
      ]);
      const toastMsg =
        pending.source === 'member' && pending.ownerName
          ? `Removed "${pending.item.name}" from ${pending.ownerName}'s wishlist.`
          : `Removed "${pending.item.name}" from your wishlist.`;
      notify(toastMsg, 'info');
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
   Group Admin Actions (Edit Circle, Add Member, Admin Role, Pending, Shield)
   ========================================================================== */

let adminRevealToggleInFlight = false;

function handleToggleAdminRevealClick() {
  if (!state.activeGroupId || !isActiveGroupAdmin() || adminRevealToggleInFlight) return;
  if (canRevealOwnClaims()) {
    handleSetAdminRevealOwnClaims(false);
  } else {
    openModal(dom.modalAdminRevealConfirm);
    dom.btnConfirmAdminReveal?.focus();
  }
}

async function handleSetAdminRevealOwnClaims(nextReveal) {
  const groupId = state.activeGroupId;
  if (!groupId || !isActiveGroupAdmin() || adminRevealToggleInFlight) return;

  adminRevealToggleInFlight = true;
  if (dom.btnConfirmAdminReveal && nextReveal) {
    dom.btnConfirmAdminReveal.disabled = true;
    dom.btnConfirmAdminReveal.textContent = 'Updating…';
  }
  const toggleButtons = document.querySelectorAll('[data-action="toggle-admin-reveal"]');
  for (const btn of toggleButtons) {
    btn.disabled = true;
  }

  try {
    const res = await api.setAdminRevealOwnClaims(groupId, nextReveal);
    const actualReveal = Boolean(res?.reveal_own_claims ?? nextReveal);
    setGroupWorkspaceData({
      group: res?.group || state.activeGroupDetail,
      myWishlistRevealOwnClaims: actualReveal,
    });
    if (nextReveal) {
      closeModal(dom.modalAdminRevealConfirm);
    }
    await refreshMyWishlistData();
    renderActiveGroupBar();
    renderAdminShieldControlCard();
    notify(
      actualReveal
        ? 'Bought presents are now visible to you in this circle.'
        : 'Surprise Shield restored — your bought presents are hidden again.',
      actualReveal ? 'info' : 'success'
    );
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(err.message || 'Could not update Surprise Shield setting.', 'error');
  } finally {
    adminRevealToggleInFlight = false;
    if (dom.btnConfirmAdminReveal) {
      dom.btnConfirmAdminReveal.disabled = false;
      dom.btnConfirmAdminReveal.textContent = 'Yes, Unhide Bought Presents';
    }
    const freshButtons = document.querySelectorAll('[data-action="toggle-admin-reveal"]');
    for (const btn of freshButtons) {
      btn.disabled = false;
    }
  }
}

function openEditGroupModal() {
  if (!dom.modalEditGroup || !state.activeGroupId || !isActiveGroupAdmin()) return;
  const detail = state.activeGroupDetail;
  const summary = getActiveGroupSummary();
  const group = detail || summary;
  if (!group) return;

  if (dom.formEditGroup) dom.formEditGroup.reset();
  if (dom.inputEditGroupName) dom.inputEditGroupName.value = group.name || '';
  if (dom.selectEditGroupCurrency) dom.selectEditGroupCurrency.value = getActiveCurrency();
  if (dom.inputEditGroupDesc) dom.inputEditGroupDesc.value = group.description || '';

  openModal(dom.modalEditGroup);
  dom.inputEditGroupName?.focus();
}

async function handleEditGroupSubmit(event) {
  event.preventDefault();
  const groupId = state.activeGroupId;
  if (!groupId || !isActiveGroupAdmin()) return;

  const name = dom.inputEditGroupName?.value.trim() || '';
  const description = dom.inputEditGroupDesc?.value.trim() || '';
  const currency = dom.selectEditGroupCurrency?.value || 'EUR';

  if (!name) {
    dom.inputEditGroupName?.focus();
    notify('Circle name is required.', 'error');
    return;
  }
  if (name.length > 100) {
    dom.inputEditGroupName?.focus();
    notify('Circle name must be 100 characters or fewer.', 'error');
    return;
  }
  if (description.length > 500) {
    dom.inputEditGroupDesc?.focus();
    notify('Circle description must be 500 characters or fewer.', 'error');
    return;
  }

  dom.btnSubmitEditGroup.disabled = true;
  dom.btnSubmitEditGroup.textContent = 'Saving…';

  try {
    const res = await api.updateGroup(groupId, { name, description, currency });
    if (res?.group) {
      setGroupWorkspaceData({ group: res.group });
    }
    closeModal(dom.modalEditGroup);
    await loadActiveGroupWorkspace();
    notify(`Updated circle "${res?.group?.name || name}".`, 'success');
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(err.message || 'Could not update circle details.', 'error');
  } finally {
    dom.btnSubmitEditGroup.disabled = false;
    dom.btnSubmitEditGroup.textContent = 'Save Circle Changes';
  }
}

function syncAdminAddMemberInviteToggle() {
  if (!dom.inputAdminMemberSendInvite) return;
  const configured = isMailConfigured();
  dom.inputAdminMemberSendInvite.disabled = !configured;
  if (!configured) {
    dom.inputAdminMemberSendInvite.checked = false;
  }
  if (dom.rowAdminMemberSendInvite) {
    dom.rowAdminMemberSendInvite.classList.toggle('mail-toggle-row--disabled', !configured);
  }
  if (dom.adminMemberSendInviteHint) {
    dom.adminMemberSendInviteHint.textContent = configured
      ? 'Email them a welcome invitation with the circle link right away.'
      : 'Email delivery is not configured on this server yet — configure Resend to send invitations automatically.';
  }
}

function populateAdminMemberSubgroupSelect() {
  if (!dom.selectAdminMemberSubgroup) return;
  dom.selectAdminMemberSubgroup.replaceChildren();
  dom.selectAdminMemberSubgroup.appendChild(
    el('option', { value: '', text: 'No family / Individual', selected: true })
  );
  for (const sg of getSubgroups()) {
    dom.selectAdminMemberSubgroup.appendChild(
      el('option', { value: String(sg.id), text: sg.name })
    );
  }
}

function openAdminAddMemberModal() {
  if (!dom.modalAdminAddMember || !state.activeGroupId || !isActiveGroupAdmin()) return;
  if (dom.formAdminAddMember) dom.formAdminAddMember.reset();
  populateAdminMemberSubgroupSelect();
  syncAdminAddMemberInviteToggle();
  openModal(dom.modalAdminAddMember);
  dom.inputAdminMemberEmail?.focus();
}

async function handleAdminAddMemberSubmit(event) {
  event.preventDefault();
  const groupId = state.activeGroupId;
  if (!groupId || !isActiveGroupAdmin()) return;

  const email = dom.inputAdminMemberEmail?.value.trim() || '';
  const name = dom.inputAdminMemberName?.value.trim() || '';
  const subgroup_id = dom.selectAdminMemberSubgroup?.value || null;
  const is_admin = Boolean(dom.inputAdminMemberIsAdmin?.checked);
  const send_invite_email =
    isMailConfigured() && Boolean(dom.inputAdminMemberSendInvite?.checked);

  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    dom.inputAdminMemberEmail?.focus();
    notify('Please enter a valid email address.', 'error');
    return;
  }

  dom.btnSubmitAdminAddMember.disabled = true;
  dom.btnSubmitAdminAddMember.textContent = 'Adding…';

  try {
    const res = await api.adminAddMember(groupId, {
      email,
      name: name || null,
      subgroup_id,
      is_admin,
      send_invite_email,
    });
    if (res?.group) {
      setGroupWorkspaceData({ group: res.group });
    }
    closeModal(dom.modalAdminAddMember);
    dom.formAdminAddMember?.reset();
    await loadActiveGroupWorkspace();

    const displayLabel = name || email;
    const mailNote = res?.invite_email_sent ? ' Invitation email sent.' : '';
    if (res?.outcome === 'member_added') {
      notify(`Added ${displayLabel} directly to this circle.${mailNote}`, 'success');
    } else {
      notify(
        `${displayLabel} added as pending — they'll join automatically when they sign in with Google.${mailNote}`,
        'success'
      );
    }
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(err.message || 'Could not add member.', 'error');
  } finally {
    dom.btnSubmitAdminAddMember.disabled = false;
    dom.btnSubmitAdminAddMember.textContent = 'Add Member';
  }
}

async function handleToggleMemberAdmin(buttonEl) {
  const groupId = state.activeGroupId;
  if (!groupId || !isActiveGroupAdmin() || !buttonEl) return;

  const userId = buttonEl.dataset.userId;
  const nextAdmin = buttonEl.dataset.nextAdmin === 'true';
  if (!userId) return;

  const member = getMembers().find((m) => String(m.id) === String(userId));
  const memberName = member?.name || 'Member';

  buttonEl.disabled = true;
  try {
    const res = await api.setMemberAdmin(groupId, userId, nextAdmin);
    if (res?.group) {
      setGroupWorkspaceData({ group: res.group });
    }
    await loadActiveGroupWorkspace();
    notify(
      nextAdmin
        ? `Granted Group Admin role to ${memberName}.`
        : `Removed Group Admin role from ${memberName}.`,
      'success'
    );
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(err.message || 'Could not update admin role.', 'error');
    buttonEl.disabled = false;
  }
}

async function handleRemovePendingMember(buttonEl) {
  const groupId = state.activeGroupId;
  if (!groupId || !isActiveGroupAdmin() || !buttonEl) return;

  const pendingId = buttonEl.dataset.pendingId;
  const pendingLabel = buttonEl.dataset.pendingLabel || 'pending member';
  if (!pendingId) return;

  buttonEl.disabled = true;
  try {
    const res = await api.removePendingMember(groupId, pendingId);
    if (res?.group) {
      setGroupWorkspaceData({ group: res.group });
    }
    await loadActiveGroupWorkspace();
    notify(`Removed pending member ${pendingLabel}.`, 'info');
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(err.message || 'Could not remove pending member.', 'error');
    buttonEl.disabled = false;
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
    groupStatusLoadSeq += 1;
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
      workspaceLoadSeq += 1;
      groupStatusLoadSeq += 1;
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
        if (targetTab === 'group-status') {
          refreshGroupStatusSilent();
        }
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
        if (nextBtn.dataset.tab === 'group-status') {
          refreshGroupStatusSilent();
        }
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
  if (dom.btnEditGroup) {
    dom.btnEditGroup.addEventListener('click', openEditGroupModal);
  }
  if (dom.formEditGroup) {
    dom.formEditGroup.addEventListener('submit', handleEditGroupSubmit);
  }
  if (dom.btnAdminAddMember) {
    dom.btnAdminAddMember.addEventListener('click', openAdminAddMemberModal);
  }
  if (dom.formAdminAddMember) {
    dom.formAdminAddMember.addEventListener('submit', handleAdminAddMemberSubmit);
  }
  if (dom.btnConfirmAdminReveal) {
    dom.btnConfirmAdminReveal.addEventListener('click', () => {
      handleSetAdminRevealOwnClaims(true);
    });
  }
  if (dom.selectPresentTarget) {
    dom.selectPresentTarget.addEventListener('change', syncComposerSubmitButtonLabel);
  }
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

  // Email & Notifications (Resend) triggers & modals
  if (dom.btnMailSettings) {
    dom.btnMailSettings.addEventListener('click', openMailSettingsModal);
  }
  if (dom.btnSendTestEmail) {
    dom.btnSendTestEmail.addEventListener('click', handleSendTestEmail);
  }
  if (dom.prefAllEmailsEnabled) {
    dom.prefAllEmailsEnabled.addEventListener('change', syncMailPrefSubtoggles);
  }
  if (dom.formMailPreferences) {
    dom.formMailPreferences.addEventListener('submit', handleSaveMailPreferences);
  }
  if (dom.btnRefreshMailActivity) {
    dom.btnRefreshMailActivity.addEventListener('click', () => refreshMailActivity({ silent: false }));
  }
  if (dom.btnEmailInvite) {
    dom.btnEmailInvite.addEventListener('click', () => openEmailInviteModal());
  }
  if (dom.emailInviteQuickpicksList) {
    dom.emailInviteQuickpicksList.addEventListener('click', (event) => {
      const chip = event.target.closest('[data-quickpick-email]');
      if (!chip) return;
      if (dom.inputInviteEmail) {
        dom.inputInviteEmail.value = chip.dataset.quickpickEmail || '';
      }
      if (dom.inputInviteRecipientName) {
        dom.inputInviteRecipientName.value = chip.dataset.quickpickName || '';
      }
      dom.inputInviteNote?.focus();
    });
  }
  if (dom.formEmailInvite) {
    dom.formEmailInvite.addEventListener('submit', handleEmailInviteSubmit);
  }
  if (dom.btnEmailShoppingList) {
    dom.btnEmailShoppingList.addEventListener('click', handleEmailShoppingList);
  }
  if (dom.btnEmailReminder) {
    dom.btnEmailReminder.addEventListener('click', openEmailReminderModal);
  }
  if (dom.selectReminderScope) {
    dom.selectReminderScope.addEventListener('change', syncReminderTargetField);
  }
  if (dom.selectReminderTarget) {
    dom.selectReminderTarget.addEventListener('change', syncReminderSubmitButton);
  }
  if (dom.formEmailReminder) {
    dom.formEmailReminder.addEventListener('submit', handleEmailReminderSubmit);
  }

  // Delegated click actions across all 5 workspace panels
  dom.workspaceView.addEventListener('click', (event) => {
    const actionEl = event.target.closest('[data-action]');
    if (!actionEl) return;

    // Ignore select elements on click (handled by change listener)
    if (actionEl.tagName === 'SELECT') return;

    const action = actionEl.dataset.action;
    const presentId = actionEl.dataset.presentId;

    switch (action) {
      case 'toggle-admin-reveal':
        handleToggleAdminRevealClick();
        break;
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
      case 'email-invite-person':
        openEmailInviteModal({
          prefillEmail: actionEl.dataset.personEmail || '',
          prefillName: actionEl.dataset.personName || '',
        });
        break;
      case 'edit-member-email':
        openMemberEmailModal(actionEl.dataset.userId);
        break;
      case 'toggle-member-admin':
        handleToggleMemberAdmin(actionEl);
        break;
      case 'remove-pending-member':
        handleRemovePendingMember(actionEl);
        break;
      case 'add-member-wish':
        openAddTargetPresentModal({
          targetKind: 'account_user',
          targetId: actionEl.dataset.userId,
          targetName: actionEl.dataset.userName || 'Member',
        });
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
      case 'refresh-group-status':
        handleRefreshGroupStatus();
        break;
      case 'status-resolve':
        handleStatusResolveAction(actionEl);
        break;
      case 'status-view-subgroup':
        handleStatusViewSubgroup(actionEl);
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

async function refreshGroupStatusSilent() {
  const groupId = state.activeGroupId;
  if (!groupId) return;
  const statusSeq = ++groupStatusLoadSeq;
  try {
    const res = await api.getGroupStatus(groupId);
    if (statusSeq !== groupStatusLoadSeq || String(state.activeGroupId) !== String(groupId)) {
      return;
    }
    setGroupStatus(res?.status || null);
    renderTabNavigation();
    renderGroupStatus();
  } catch (err) {
    if (statusSeq !== groupStatusLoadSeq) return;
    await handlePossibleDeletedGroupError(err, groupId);
  }
}

async function handleRefreshGroupStatus() {
  const groupId = state.activeGroupId;
  if (!groupId) return;

  const statusSeq = ++groupStatusLoadSeq;
  const btn = dom.btnRefreshGroupStatus;
  if (btn) btn.disabled = true;

  try {
    const res = await api.getGroupStatus(groupId);
    if (statusSeq !== groupStatusLoadSeq || String(state.activeGroupId) !== String(groupId)) {
      return;
    }
    setGroupStatus(res?.status || null);
    renderTabNavigation();
    renderGroupStatus();
    notify('Group status refreshed.', 'info');
  } catch (err) {
    if (statusSeq !== groupStatusLoadSeq) return;
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(err.message || 'Could not refresh group status.', 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

function handleStatusResolveAction(actionEl) {
  const kind = actionEl.dataset.missingKind || '';
  const targetId = actionEl.dataset.targetId || '';
  const targetName = actionEl.dataset.targetName || '';

  switch (kind) {
    case 'group_needs_members':
      if (isMailConfigured()) {
        openEmailInviteModal();
      } else {
        handleCopyInviteCode();
      }
      break;
    case 'viewer_missing_wishes':
      setActiveTab('my-wishlist');
      renderTabNavigation();
      if (dom.selectPresentTarget) {
        dom.selectPresentTarget.value = 'self';
        syncComposerSubmitButtonLabel();
      }
      dom.addPresentForm?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      dom.inputPresentUrl?.focus();
      break;
    case 'members_missing_wishes':
      if (isActiveGroupAdmin() && isMailConfigured()) {
        openEmailReminderModal();
      } else if (isActiveGroupAdmin() && targetId) {
        openAddTargetPresentModal({
          targetKind: 'account_user',
          targetId,
          targetName: targetName || 'Member',
        });
      } else {
        setActiveTab('others-wishlists');
        setSelectedMemberId(targetId || 'all');
        renderTabNavigation();
        renderOthersWishlists();
      }
      break;
    case 'managed_persons_missing_wishes':
      if (targetId) {
        openAddTargetPresentModal({
          targetKind: 'managed_person',
          targetId,
          targetName: targetName || 'Person',
        });
      } else {
        setActiveTab('others-wishlists');
        renderTabNavigation();
      }
      break;
    case 'pending_members_waiting':
      setActiveTab('people-families');
      renderTabNavigation();
      dom.pendingMembersSection?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      break;
    case 'empty_subgroups':
      setActiveTab('people-families');
      renderTabNavigation();
      document.getElementById('subgroups-section')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      break;
    case 'subgroups_missing_wishes':
      if (targetId) {
        openAddTargetPresentModal({
          targetKind: 'subgroup',
          targetId,
          targetName: targetName || 'Family',
        });
      } else {
        setActiveTab('others-wishlists');
        renderTabNavigation();
      }
      break;
    case 'unclaimed_others_wishes':
    case 'others_wishes_missing_price':
      setActiveTab('others-wishlists');
      setSelectedMemberId('all');
      renderTabNavigation();
      renderOthersWishlists();
      dom.othersContainer?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      break;
    case 'unassigned_people':
      setActiveTab('people-families');
      renderTabNavigation();
      document.getElementById('people-section')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      break;
    case 'viewer_wishes_missing_price':
      setActiveTab('my-wishlist');
      renderTabNavigation();
      dom.myWishlistGrid?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      break;
    default:
      setActiveTab('others-wishlists');
      renderTabNavigation();
      break;
  }
}

function handleStatusViewSubgroup(actionEl) {
  const subgroupId = actionEl.dataset.subgroupId || '';
  const isMine = actionEl.dataset.isMine === 'true';
  if (isMine) {
    setActiveTab('my-wishlist');
    renderTabNavigation();
    dom.mySubgroupWishlistSection?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    return;
  }
  setActiveTab('others-wishlists');
  setSelectedMemberId(subgroupId ? `subgroup:${subgroupId}` : 'all');
  renderTabNavigation();
  renderOthersWishlists();
  dom.othersContainer?.scrollIntoView({ behavior: 'smooth', block: 'start' });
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
    workspaceLoadSeq += 1;
    groupStatusLoadSeq += 1;
    resetState();
    showAuthView();
    notify('Your session expired. Please sign in again.', 'info');
  });

  const params = new URLSearchParams(window.location.search);
  const authError = params.get('auth_error');
  const inviteParam = sanitizeInviteCode(params.get('invite') || '');

  if (inviteParam) {
    setPendingInviteCode(inviteParam);
  }

  if (authError || params.has('invite')) {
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

    await Promise.all([
      loadGroupsAndWorkspace(),
      loadMailStatus(),
    ]);

    consumePendingInviteIfAny();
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
