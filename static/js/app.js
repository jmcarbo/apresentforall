/**
 * Application Controller — A Present For All
 * Connects REST API, consent-gated state store, 6-locale i18n/RTL engine,
 * compliance modals, WCAG AAA accessibility controls, and XSS-safe DOM builders.
 */

import * as api from './api.js';
import {
  t,
  setLocale,
  getLocale,
  isRtl,
  detectInitialLocale,
  onLocaleChange,
  setAnnouncer,
} from './i18n/index.js';
import {
  state,
  resetState,
  setUser,
  setGroups,
  setActiveGroupId,
  setActiveTab,
  setSelectedMemberId,
  setGroupWorkspaceData,
  setComplianceInfo,
  setConsent,
  hydrateConsentedPreferences,
  saveLocalePreference,
  setA11ySettings,
  resetA11ySettings,
  getActiveCurrency,
  getMembers,
  getManagedPersons,
  getSubgroups,
  getTotalPeopleCount,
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
  currencySymbol,
  formatCents,
  centsToInputValue,
  parsePriceToCents,
  sanitizeHttpUrl,
  canLoadImageUrl,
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
  buildEmptyState,
  showToast,
} from './components.js';

/* ==========================================================================
   DOM References
   ========================================================================== */

const dom = {
  skipLink: document.getElementById('skip-link'),
  a11yAnnouncer: document.getElementById('a11y-announcer'),
  a11yAlertAnnouncer: document.getElementById('a11y-alert-announcer'),
  mainContent: document.getElementById('main-content'),
  appMainContent: document.getElementById('app-main-content'),
  bootView: document.getElementById('boot-view'),
  authView: document.getElementById('auth-view'),
  appView: document.getElementById('app-view'),

  selectLocaleAuth: document.getElementById('select-locale-auth'),
  selectLocaleApp: document.getElementById('select-locale-app'),
  btnA11yAuth: document.getElementById('btn-a11y-auth'),
  btnA11yApp: document.getElementById('btn-a11y-app'),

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

  tabs: Array.from(document.querySelectorAll('.workspace-tabs [role="tab"]')),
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

  // Cookie Banner & Preferences Modal
  cookieBanner: document.getElementById('cookie-banner'),
  gpcBadge: document.getElementById('gpc-badge'),
  gpcFooterBadgeAuth: document.getElementById('gpc-footer-badge-auth'),
  gpcFooterBadge: document.getElementById('gpc-footer-badge'),
  btnCookieReject: document.getElementById('btn-cookie-reject'),
  btnCookieAccept: document.getElementById('btn-cookie-accept'),
  btnCookieCustomize: document.getElementById('btn-cookie-customize'),
  modalCookiePrefs: document.getElementById('modal-cookie-prefs'),
  formCookiePrefs: document.getElementById('form-cookie-prefs'),
  cookiePrefsGpcBadge: document.getElementById('cookie-prefs-gpc-badge'),
  toggleConsentPreferences: document.getElementById('toggle-consent-preferences'),
  toggleConsentExternalMedia: document.getElementById('toggle-consent-external-media'),
  btnCookiePrefsReject: document.getElementById('btn-cookie-prefs-reject'),
  btnCookiePrefsAccept: document.getElementById('btn-cookie-prefs-accept'),
  btnSaveCookiePrefs: document.getElementById('btn-save-cookie-prefs'),

  // Legal Disclosures Modal
  modalLegal: document.getElementById('modal-legal'),
  legalTabs: Array.from(document.querySelectorAll('#modal-legal [role="tab"]')),
  legalPanels: {
    privacy: document.getElementById('legal-panel-privacy'),
    terms: document.getElementById('legal-panel-terms'),
    impressum: document.getElementById('legal-panel-impressum'),
    accessibility: document.getElementById('legal-panel-accessibility'),
  },
  legalOperatorUnconfiguredPrivacy: document.getElementById('legal-operator-unconfigured-privacy'),
  legalOperatorUnconfiguredImpressum: document.getElementById('legal-operator-unconfigured-impressum'),
  legalCookieTbody: document.getElementById('legal-cookie-tbody'),
  legalOperatorDl: document.getElementById('legal-operator-dl'),

  // Privacy & My Data Center Modal
  modalPrivacyCenter: document.getElementById('modal-privacy-center'),
  privacyStatusPrefs: document.getElementById('privacy-status-prefs'),
  privacyStatusMedia: document.getElementById('privacy-status-media'),
  privacyCenterGpcBadge: document.getElementById('privacy-center-gpc-badge'),
  btnPrivacyOpenCookies: document.getElementById('btn-privacy-open-cookies'),
  btnExportMyData: document.getElementById('btn-export-my-data'),
  inputDeleteAccountConfirm: document.getElementById('input-delete-account-confirm'),
  btnDeleteMyAccount: document.getElementById('btn-delete-my-account'),

  // Accessibility Modal
  modalA11y: document.getElementById('modal-a11y'),
  toggleA11yContrast: document.getElementById('toggle-a11y-contrast'),
  selectA11yFontScale: document.getElementById('select-a11y-font-scale'),
  toggleA11yMotion: document.getElementById('toggle-a11y-motion'),
  toggleA11yReading: document.getElementById('toggle-a11y-reading'),
  btnA11yReset: document.getElementById('btn-a11y-reset'),

  // Core Modals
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
  inputPersonIsMinor: document.getElementById('input-person-is-minor'),
  minorGuardianWrap: document.getElementById('minor-guardian-wrap'),
  inputPersonGuardianConfirmed: document.getElementById('input-person-guardian-confirmed'),
  inputPersonEmail: document.getElementById('input-person-email'),
  personEmailHint: document.getElementById('person-email-hint'),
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
let activeLegalTab = 'privacy';

const modalReturnFocus = new WeakMap();

/* ==========================================================================
   Screen-Reader Live Announcer, Toasts & Status Helpers
   ========================================================================== */

let announcerTimer = null;
let alertAnnouncerTimer = null;

function announce(message) {
  if (!dom.a11yAnnouncer || !message) return;
  dom.a11yAnnouncer.textContent = '';
  if (announcerTimer) window.clearTimeout(announcerTimer);
  announcerTimer = window.setTimeout(() => {
    dom.a11yAnnouncer.textContent = String(message);
  }, 40);
}

function announceAssertive(message) {
  if (!dom.a11yAlertAnnouncer || !message) return;
  dom.a11yAlertAnnouncer.textContent = '';
  if (alertAnnouncerTimer) window.clearTimeout(alertAnnouncerTimer);
  alertAnnouncerTimer = window.setTimeout(() => {
    dom.a11yAlertAnnouncer.textContent = String(message);
  }, 40);
}

setAnnouncer(announce);

function notify(message, type = 'info') {
  showToast(dom.toastContainer, message, type);
  if (type === 'error' && message) {
    announceAssertive(message);
  }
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

const AUTH_ERROR_KEYS = Object.freeze({
  oauth_denied: 'auth.error.oauth_denied',
  access_denied: 'auth.error.oauth_denied',
  oauth_failed: 'auth.error.oauth_failed',
  oauth_state_mismatch: 'auth.error.oauth_state_mismatch',
  invalid_state: 'auth.error.oauth_state_mismatch',
  session_expired: 'auth.error.session_expired',
  missing_code: 'auth.error.missing_code',
  email_unverified: 'auth.error.email_unverified',
  provider_error: 'auth.error.provider_error',
  oauth_not_configured: 'auth.error.oauth_not_configured',
});

function mapAuthError(rawCode) {
  if (typeof rawCode !== 'string') {
    return t('auth.error.generic');
  }
  const normalized = rawCode.trim().toLowerCase();
  const key = Object.hasOwn(AUTH_ERROR_KEYS, normalized)
    ? AUTH_ERROR_KEYS[normalized]
    : 'auth.error.generic';
  return t(key);
}

function updateComposerImagePreview(rawUrl) {
  const box = dom.previewPresentImageBox;
  if (!box) return;
  box.replaceChildren();
  box.className = 'composer-preview__box';

  const safeUrl = sanitizeHttpUrl(rawUrl);
  if (!safeUrl) {
    if (dom.composerPreview) {
      dom.composerPreview.classList.add('composer-preview--empty');
    }
    box.appendChild(el('span', { text: t('composer.preview_placeholder') }));
    return;
  }

  if (!canLoadImageUrl(safeUrl)) {
    if (dom.composerPreview) {
      dom.composerPreview.classList.remove('composer-preview--empty');
    }
    box.appendChild(
      el('span', {
        className: 'present-card__monogram-privacy',
        title: t('media.preview_hidden_hint'),
        text: t('media.preview_hidden'),
      })
    );
    return;
  }

  if (dom.composerPreview) {
    dom.composerPreview.classList.remove('composer-preview--empty');
  }
  box.classList.add('composer-preview__box--filled');
  const img = el('img', {
    className: 'composer-preview__img',
    src: safeUrl,
    alt: t('composer.preview_alt'),
    referrerpolicy: 'no-referrer',
  });
  img.addEventListener('error', () => {
    if (dom.composerPreview) {
      dom.composerPreview.classList.add('composer-preview--empty');
    }
    box.replaceChildren(el('span', { text: t('composer.preview_error') }));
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
   Accessible Modal Focus Trap & Restoration
   ========================================================================== */

const FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not(:disabled)',
  'input:not(:disabled):not([type="hidden"])',
  'select:not(:disabled)',
  'textarea:not(:disabled)',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

function getVisibleFocusableElements(container) {
  if (!container) return [];
  return Array.from(container.querySelectorAll(FOCUSABLE_SELECTOR)).filter(
    (node) => !node.hidden && !node.closest('[hidden]') && node.offsetParent !== null
  );
}

function openModal(dialog, { returnFocusTo = null } = {}) {
  if (!dialog) return;
  if (returnFocusTo instanceof HTMLElement && !dialog.contains(returnFocusTo)) {
    modalReturnFocus.set(dialog, returnFocusTo);
  } else {
    const activeEl = document.activeElement;
    if (activeEl instanceof HTMLElement && !dialog.contains(activeEl)) {
      modalReturnFocus.set(dialog, activeEl);
    }
  }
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
    restoreModalFocus(dialog);
  }
}

function restoreModalFocus(dialog) {
  const prev = modalReturnFocus.get(dialog);
  modalReturnFocus.delete(dialog);
  window.setTimeout(() => {
    if (document.querySelector('dialog[open]')) return;
    if (
      prev instanceof HTMLElement &&
      prev.isConnected &&
      !prev.disabled &&
      prev.offsetParent !== null
    ) {
      try {
        prev.focus();
        return;
      } catch {
        // Fall through to main landmark
      }
    }
    const fallbackMain = !dom.appView?.hidden ? dom.appMainContent : dom.mainContent;
    if (fallbackMain instanceof HTMLElement && fallbackMain.isConnected) {
      try {
        fallbackMain.focus();
      } catch {
        // Ignore non-focusable element errors
      }
    }
  }, 0);
}

function setupModals() {
  const dialogs = [
    dom.modalCookiePrefs,
    dom.modalLegal,
    dom.modalPrivacyCenter,
    dom.modalA11y,
    dom.modalCreateGroup,
    dom.modalJoinGroup,
    dom.modalEditPresent,
    dom.modalAddTargetPresent,
    dom.modalEditBudgets,
    dom.modalSubgroup,
    dom.modalManagedPerson,
    dom.modalMemberEmail,
    dom.modalConfirmDelete,
    dom.modalDeployFly,
  ];

  for (const dialog of dialogs) {
    if (!dialog) continue;

    // Backdrop click dismissal
    dialog.addEventListener('click', (event) => {
      if (event.target === dialog) {
        closeModal(dialog);
      }
    });

    // Strict Tab / Shift+Tab focus trap inside open dialog
    dialog.addEventListener('keydown', (event) => {
      if (event.key !== 'Tab') return;
      const focusables = getVisibleFocusableElements(dialog);
      if (focusables.length === 0) return;

      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (event.shiftKey) {
        if (document.activeElement === first || !dialog.contains(document.activeElement)) {
          event.preventDefault();
          last.focus();
        }
      } else if (document.activeElement === last || !dialog.contains(document.activeElement)) {
        event.preventDefault();
        first.focus();
      }
    });

    // Restore focus whenever dialog closes (Escape, Cancel, Submit, Backdrop)
    dialog.addEventListener('close', () => {
      restoreModalFocus(dialog);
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
   Accessibility Settings Controller (WCAG 2.1 AA/AAA + EAA)
   ========================================================================== */

function osPrefersMoreContrast() {
  return Boolean(
    typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-contrast: more)').matches
  );
}

function applyA11yToDom() {
  const root = document.documentElement;
  const { contrast, fontScale, motion, reading } = state.a11y;

  if (contrast === 'high') {
    root.dataset.contrast = 'high';
  } else if (contrast === 'standard') {
    root.dataset.contrast = 'standard';
  } else {
    delete root.dataset.contrast;
  }

  if (fontScale === '115' || fontScale === '130') {
    root.dataset.fontScale = fontScale;
  } else {
    delete root.dataset.fontScale;
  }

  if (motion === 'reduced') {
    root.dataset.motion = 'reduced';
  } else {
    delete root.dataset.motion;
  }

  if (reading === 'enhanced') {
    root.dataset.reading = 'enhanced';
  } else {
    delete root.dataset.reading;
  }

  const effectiveHighContrast =
    contrast === 'high' || (contrast === 'default' && osPrefersMoreContrast());
  if (dom.toggleA11yContrast) dom.toggleA11yContrast.checked = effectiveHighContrast;
  if (dom.selectA11yFontScale) dom.selectA11yFontScale.value = fontScale;
  if (dom.toggleA11yMotion) dom.toggleA11yMotion.checked = motion === 'reduced';
  if (dom.toggleA11yReading) dom.toggleA11yReading.checked = reading === 'enhanced';
}

function openA11yModal() {
  if (!dom.modalA11y) return;
  applyA11yToDom();
  openModal(dom.modalA11y);
  if (dom.toggleA11yContrast) {
    dom.toggleA11yContrast.focus();
  }
}

/* ==========================================================================
   Compliance, Cookie Banner, Legal Disclosures & Privacy Center
   ========================================================================== */

const COMPLIANCE_DEFAULTS = Object.freeze({
  policy_version: '2026-12-01',
  operator_configured: true,
  hosting_region: null,
  operator: {
    name: 'A Present For All (Self-Hosted Instance)',
    address: 'Configured by instance operator (LEGAL_OPERATOR_ADDRESS)',
    contact_email: 'privacy@example.invalid',
    dpo_email: 'dpo@example.invalid',
    jurisdiction: 'EU / UK / US / CA (Multi-Jurisdiction Privacy Baseline)',
  },
  cookies: [
    {
      name: 'apfa_session',
      category: 'essential',
      purpose: 'Maintains your authenticated login session.',
      retention: '14 days',
    },
    {
      name: 'apfa_oauth_state',
      category: 'essential',
      purpose: 'Protects Google OAuth 2.0 PKCE login against CSRF attacks.',
      retention: '10 minutes',
    },
    {
      name: 'apfa_consent',
      category: 'essential',
      purpose: 'Remembers your privacy, cookie, and locale consent choices.',
      retention: '180 days',
    },
  ],
});

function encodeBase64UrlNoPad(text) {
  const bytes = new TextEncoder().encode(text);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function decodeBase64UrlNoPad(encoded) {
  const normalized = String(encoded).trim().replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + '='.repeat(padLen);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

function readConsentCookieFallback() {
  try {
    const raw = document.cookie || '';
    const pair = raw
      .split(';')
      .map((s) => s.trim())
      .find((s) => s.startsWith('apfa_consent='));
    if (!pair) return null;
    const rawVal = pair.slice('apfa_consent='.length).trim();
    if (!rawVal) return null;

    let parsed = null;
    try {
      parsed = JSON.parse(decodeBase64UrlNoPad(rawVal));
    } catch {
      parsed = JSON.parse(decodeURIComponent(rawVal));
    }

    if (parsed && typeof parsed === 'object') {
      return {
        saved: true,
        preferences: Boolean(parsed.preferences),
        external_media: Boolean(parsed.external_media),
        gpc_honored: Boolean(parsed.gpc_honored),
        policy_version: parsed.policy_version || '2026-12-01',
        updated_at: parsed.updated_at || parsed.recorded_at || null,
      };
    }
  } catch {
    // Cookie may be malformed or unavailable
  }
  return null;
}

function writeConsentCookieFallback({
  preferences,
  external_media,
  policy_version,
  locale,
  gpc_honored = false,
}) {
  try {
    const payload = JSON.stringify({
      essential: true,
      preferences: Boolean(preferences),
      external_media: Boolean(external_media),
      locale: locale || getLocale(),
      gpc_honored: Boolean(gpc_honored),
      policy_version: policy_version || '2026-12-01',
      recorded_at: new Date().toISOString(),
    });
    const encoded = encodeBase64UrlNoPad(payload);
    const secure = window.location.protocol === 'https:' ? '; Secure' : '';
    document.cookie = `apfa_consent=${encoded}; Path=/; Max-Age=15552000; SameSite=Lax${secure}`;
  } catch {
    // Ignore restricted cookie environments
  }
}

function renderCookieBannerAndBadges() {
  const { saved, gpc_detected } = state.consent;

  if (dom.gpcBadge) {
    dom.gpcBadge.hidden = !gpc_detected;
  }
  if (dom.gpcFooterBadgeAuth) {
    dom.gpcFooterBadgeAuth.hidden = !gpc_detected;
  }
  if (dom.gpcFooterBadge) {
    dom.gpcFooterBadge.hidden = !gpc_detected;
  }
  if (dom.cookiePrefsGpcBadge) {
    dom.cookiePrefsGpcBadge.hidden = !gpc_detected;
  }
  if (dom.privacyCenterGpcBadge) {
    dom.privacyCenterGpcBadge.hidden = !gpc_detected;
  }

  // Per CCPA 11 CCR § 7025: suppress upsell cookie banner when GPC is active (opt-out honored automatically)
  const hideBanner = Boolean(saved || gpc_detected);
  if (dom.cookieBanner) {
    dom.cookieBanner.hidden = hideBanner;
    document.body.classList.toggle('has-cookie-banner', !hideBanner);
  }
}

function syncCookiePrefsModalControls() {
  if (dom.toggleConsentPreferences) {
    dom.toggleConsentPreferences.checked = Boolean(state.consent.preferences);
  }
  if (dom.toggleConsentExternalMedia) {
    dom.toggleConsentExternalMedia.checked = Boolean(state.consent.external_media);
  }
  renderCookieBannerAndBadges();
}

function renderPrivacyCenterStatus() {
  if (dom.privacyStatusPrefs) {
    const on = Boolean(state.consent.preferences);
    dom.privacyStatusPrefs.textContent = on
      ? t('privacy_center.pref_status_on')
      : t('privacy_center.pref_status_off');
    dom.privacyStatusPrefs.className = `status-badge ${on ? 'status-badge--available' : 'status-badge--neutral'}`;
  }
  if (dom.privacyStatusMedia) {
    const on = Boolean(state.consent.external_media);
    dom.privacyStatusMedia.textContent = on
      ? t('privacy_center.media_status_on')
      : t('privacy_center.media_status_off');
    dom.privacyStatusMedia.className = `status-badge ${on ? 'status-badge--available' : 'status-badge--neutral'}`;
  }
  if (dom.privacyCenterGpcBadge) {
    dom.privacyCenterGpcBadge.hidden = !state.consent.gpc_detected;
  }
}

function localizeCookieRow(item) {
  const name = String(item?.name || '').trim();
  switch (name) {
    case 'apfa_session':
      return {
        name,
        category: t('legal.cookie.cat_essential'),
        purpose: t('legal.cookie.session_purpose'),
        retention: t('legal.cookie.session_retention'),
      };
    case 'apfa_oauth_state':
      return {
        name,
        category: t('legal.cookie.cat_essential'),
        purpose: t('legal.cookie.oauth_purpose'),
        retention: t('legal.cookie.oauth_retention'),
      };
    case 'apfa_consent':
      return {
        name,
        category: t('legal.cookie.cat_essential'),
        purpose: t('legal.cookie.consent_purpose'),
        retention: t('legal.cookie.consent_retention'),
      };
    case 'localStorage (apfa_*)':
      return {
        name,
        category: t('legal.cookie.cat_preferences'),
        purpose: t('legal.cookie.localstorage_purpose'),
        retention: t('legal.cookie.localstorage_retention'),
      };
    default: {
      const rawCat = String(item?.category || '').toLowerCase();
      const category =
        rawCat === 'essential'
          ? t('legal.cookie.cat_essential')
          : rawCat === 'preferences'
            ? t('legal.cookie.cat_preferences')
            : item?.category || '';
      return {
        name,
        category,
        purpose: item?.purpose || '',
        retention: item?.retention || item?.duration || item?.max_age || '',
      };
    }
  }
}

function renderLegalModalDynamicContent() {
  const info = state.complianceInfo || COMPLIANCE_DEFAULTS;
  const operator = info.operator || COMPLIANCE_DEFAULTS.operator;
  const policyVersion =
    info.policy_version || state.consent.policy_version || COMPLIANCE_DEFAULTS.policy_version;
  const hostingRegion = info.hosting_region || operator.hosting_region || null;
  const showUnconfiguredNotice = info.operator_configured === false;

  if (dom.legalOperatorUnconfiguredPrivacy) {
    dom.legalOperatorUnconfiguredPrivacy.hidden = !showUnconfiguredNotice;
  }
  if (dom.legalOperatorUnconfiguredImpressum) {
    dom.legalOperatorUnconfiguredImpressum.hidden = !showUnconfiguredNotice;
  }

  const rawCookies =
    Array.isArray(info.cookies) && info.cookies.length > 0
      ? [...info.cookies]
      : [...COMPLIANCE_DEFAULTS.cookies];
  const hasLocalStorageRow = rawCookies.some(
    (c) => typeof c?.name === 'string' && c.name.toLowerCase().includes('localstorage')
  );
  if (!hasLocalStorageRow) {
    rawCookies.push({ name: 'localStorage (apfa_*)' });
  }

  if (dom.legalOperatorDl) {
    dom.legalOperatorDl.replaceChildren();
    const rows = [
      [t('legal.operator_label'), operator.name || COMPLIANCE_DEFAULTS.operator.name],
      [t('legal.address_label'), operator.address || COMPLIANCE_DEFAULTS.operator.address],
      [t('legal.contact_label'), operator.contact_email || COMPLIANCE_DEFAULTS.operator.contact_email],
      [t('legal.dpo_label'), operator.dpo_email || operator.contact_email || COMPLIANCE_DEFAULTS.operator.dpo_email],
      [t('legal.jurisdiction_label'), operator.jurisdiction || COMPLIANCE_DEFAULTS.operator.jurisdiction],
    ];
    if (hostingRegion) {
      rows.push([t('legal.hosting_region_label'), String(hostingRegion)]);
    }
    rows.push([t('legal.version_label'), policyVersion]);

    for (const [label, value] of rows) {
      dom.legalOperatorDl.appendChild(el('dt', { text: label }));
      dom.legalOperatorDl.appendChild(el('dd', { text: String(value) }));
    }
  }

  if (dom.legalCookieTbody) {
    dom.legalCookieTbody.replaceChildren();
    for (const rawItem of rawCookies) {
      if (!rawItem || typeof rawItem !== 'object') continue;
      const item = localizeCookieRow(rawItem);
      const tr = el(
        'tr',
        {},
        el('td', {}, el('code', { text: item.name })),
        el('td', { text: item.category }),
        el('td', { text: item.purpose }),
        el('td', { text: item.retention })
      );
      dom.legalCookieTbody.appendChild(tr);
    }
  }
}

function selectLegalTab(tabName) {
  const valid = ['privacy', 'terms', 'impressum', 'accessibility'].includes(tabName)
    ? tabName
    : 'privacy';
  activeLegalTab = valid;

  for (const btn of dom.legalTabs) {
    const isSelected = btn.dataset.legalPanel === valid;
    btn.setAttribute('aria-selected', isSelected ? 'true' : 'false');
    btn.tabIndex = isSelected ? 0 : -1;
  }

  for (const [key, panel] of Object.entries(dom.legalPanels)) {
    if (panel) {
      panel.hidden = key !== valid;
    }
  }
}

function openLegalModal(tabName = 'privacy') {
  if (!dom.modalLegal) return;
  renderLegalModalDynamicContent();
  selectLegalTab(tabName);
  openModal(dom.modalLegal);
  const activeTabBtn = dom.legalTabs.find((b) => b.dataset.legalPanel === activeLegalTab);
  if (activeTabBtn) activeTabBtn.focus();
}

function openCookiePrefsModal({ returnFocusTo = null } = {}) {
  if (!dom.modalCookiePrefs) return;
  syncCookiePrefsModalControls();
  openModal(dom.modalCookiePrefs, { returnFocusTo });
  if (dom.toggleConsentPreferences) {
    dom.toggleConsentPreferences.focus();
  }
}

function openPrivacyCenterModal() {
  if (!dom.modalPrivacyCenter) return;
  renderPrivacyCenterStatus();
  if (dom.inputDeleteAccountConfirm) {
    dom.inputDeleteAccountConfirm.value = '';
  }
  if (dom.btnDeleteMyAccount) {
    dom.btnDeleteMyAccount.disabled = true;
  }
  openModal(dom.modalPrivacyCenter);
  if (dom.btnExportMyData) {
    dom.btnExportMyData.focus();
  }
}

async function applyConsentUpdate({ preferences, external_media, explicit_user_choice = true }) {
  const policyVersion =
    state.complianceInfo?.policy_version || state.consent.policy_version || '2026-12-01';

  let serverConsent = null;
  try {
    const res = await api.saveComplianceConsent({
      preferences: Boolean(preferences),
      external_media: Boolean(external_media),
      policy_version: policyVersion,
      locale: getLocale(),
      explicit_user_choice: Boolean(explicit_user_choice),
    });
    serverConsent = res?.consent || res || null;
  } catch (err) {
    if (err.status && err.status >= 400 && err.status !== 404) {
      notify(err.message || t('auth.connect_error'), 'error');
      return;
    }
    // Endpoint unavailable (e.g. offline preview) — store Base64URL consent cookie fallback
    writeConsentCookieFallback({
      preferences,
      external_media,
      policy_version: policyVersion,
      locale: getLocale(),
      gpc_honored: state.consent.gpc_detected,
    });
  }

  const effectivePrefs =
    serverConsent?.preferences !== undefined
      ? Boolean(serverConsent.preferences)
      : Boolean(preferences);
  const effectiveMedia =
    serverConsent?.external_media !== undefined
      ? Boolean(serverConsent.external_media)
      : Boolean(external_media);

  setConsent(
    {
      loaded: true,
      saved: true,
      preferences: effectivePrefs,
      external_media: effectiveMedia,
      gpc_detected: Boolean(
        serverConsent?.gpc_honored || serverConsent?.gpc_detected || state.consent.gpc_detected
      ),
      policy_version: serverConsent?.policy_version || policyVersion,
      updated_at: serverConsent?.updated_at || serverConsent?.recorded_at || new Date().toISOString(),
    },
    { currentLocale: getLocale() }
  );

  renderCookieBannerAndBadges();
  renderPrivacyCenterStatus();

  // Immediately re-render media/images across the workspace and composer!
  if (state.user) {
    renderUserProfile();
    renderWorkspace();
    if (dom.inputPresentImageUrl) {
      updateComposerImagePreview(dom.inputPresentImageUrl.value);
    }
  }

  closeModal(dom.modalCookiePrefs);
  announce(t('sr.consent_updated'));

  // Always derive confirmation toast from actual effective/server-returned consent state
  const resolvedToastKey =
    effectivePrefs && effectiveMedia
      ? 'cookie.accepted_toast'
      : !effectivePrefs && !effectiveMedia
        ? 'cookie.rejected_toast'
        : 'cookie.saved_toast';
  notify(t(resolvedToastKey), 'success');
}

async function loadComplianceAndConsent() {
  const browserGpc = Boolean(typeof navigator !== 'undefined' && navigator.globalPrivacyControl === true);

  const [info, consentRes] = await Promise.all([
    api.getComplianceInfo().catch(() => null),
    api.getComplianceConsent().catch(() => null),
  ]);

  if (info && typeof info === 'object') {
    setComplianceInfo(info);
  }

  const serverConsent =
    consentRes?.consent && typeof consentRes.consent === 'object'
      ? consentRes.consent
      : info?.consent && typeof info.consent === 'object'
        ? info.consent
        : null;
  const fallbackCookie = !serverConsent ? readConsentCookieFallback() : null;
  const gpcDetected = Boolean(
    info?.gpc_detected ||
      consentRes?.gpc_detected ||
      serverConsent?.gpc_honored ||
      fallbackCookie?.gpc_honored ||
      browserGpc
  );

  let saved = false;
  let preferences = false;
  let external_media = false;
  let updated_at = null;

  if (serverConsent) {
    saved =
      serverConsent.saved !== undefined
        ? Boolean(serverConsent.saved)
        : Boolean(serverConsent.updated_at || serverConsent.recorded_at || serverConsent.decided);
    preferences = saved ? Boolean(serverConsent.preferences) : false;
    external_media = saved ? Boolean(serverConsent.external_media) : false;
    updated_at = serverConsent.updated_at || serverConsent.recorded_at || null;
  } else if (fallbackCookie) {
    saved = Boolean(fallbackCookie.saved);
    preferences = Boolean(fallbackCookie.preferences);
    external_media = Boolean(fallbackCookie.external_media);
    updated_at = fallbackCookie.updated_at || null;
  } else if (gpcDetected) {
    // Automatically honor GPC opt-out with zero upsell banner
    saved = false;
    preferences = false;
    external_media = false;
  }

  setConsent({
    loaded: true,
    saved,
    preferences,
    external_media,
    gpc_detected: gpcDetected,
    policy_version: info?.policy_version || serverConsent?.policy_version || '2026-12-01',
    updated_at,
  });

  // Hydrate optional preferences ONLY if user granted preferences consent
  const hydrated = hydrateConsentedPreferences();
  const initialLocale = detectInitialLocale(hydrated.locale);
  setLocale(initialLocale, { announce: false, notifyListeners: false });
  applyA11yToDom();
  renderCookieBannerAndBadges();
  renderLegalModalDynamicContent();
  renderPrivacyCenterStatus();
}

async function handleExportMyData() {
  if (!dom.btnExportMyData) return;
  dom.btnExportMyData.disabled = true;
  dom.btnExportMyData.textContent = t('privacy_center.exporting');

  try {
    const data = await api.exportMyData();
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'apresentforall-my-data.json';
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    notify(t('privacy_center.export_success'), 'success');
  } catch (err) {
    notify(err.message || t('privacy_center.export_error'), 'error');
  } finally {
    dom.btnExportMyData.disabled = false;
    dom.btnExportMyData.textContent = t('privacy_center.export_btn');
  }
}

async function handleDeleteMyAccount() {
  if (!dom.inputDeleteAccountConfirm || !dom.btnDeleteMyAccount) return;
  if (dom.inputDeleteAccountConfirm.value.trim() !== 'DELETE') return;

  dom.btnDeleteMyAccount.disabled = true;
  dom.btnDeleteMyAccount.textContent = t('privacy_center.deleting');

  try {
    await api.deleteMyAccount('DELETE');
    closeModal(dom.modalPrivacyCenter);
    resetState({ clearAllStorage: true });
    applyA11yToDom();
    showAuthView();
    renderCookieBannerAndBadges();
    notify(t('privacy_center.delete_success'), 'info');
  } catch (err) {
    notify(err.message || t('privacy_center.delete_error'), 'error');
    dom.btnDeleteMyAccount.disabled = dom.inputDeleteAccountConfirm.value.trim() !== 'DELETE';
  } finally {
    dom.btnDeleteMyAccount.textContent = t('privacy_center.delete_btn');
  }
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
  const displayName = state.user.name || state.user.email || t('app.member_fallback');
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
    dom.groupSelect.appendChild(el('option', { value: '', text: t('app.no_circles_option') }));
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

  dom.activeGroupName.textContent = group.name || t('group_bar.default_name');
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
        text: t(group.member_count === 1 ? 'group_bar.member_one' : 'group_bar.member_other', {
          count: group.member_count,
        }),
      })
    );
  }
}

function getTabDisplayLabel(tabKey) {
  switch (tabKey) {
    case 'my-wishlist':
      return t('tabs.my_wishlist.label');
    case 'others-wishlists':
      return t('tabs.others.label');
    case 'my-buying':
      return t('tabs.buying.label');
    case 'people-families':
      return t('tabs.people.label');
    default:
      return tabKey;
  }
}

function renderTabNavigation() {
  const availableOthers = getAvailableOthersCount();
  const { total: myBuyingTotal } = getBuyingCounts();
  const myTotalWishes = state.myWishlist.length + state.mySubgroupWishlist.length;
  const totalPeople = getTotalPeopleCount();

  dom.badgeMyWishlist.textContent = String(myTotalWishes);
  dom.badgeOthersAvailable.textContent = t('tabs.others.open_badge', { count: availableOthers });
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
  dom.selectPresentTarget.appendChild(el('option', { value: 'self', text: t('composer.target_self') }));

  if (mySg && mySg.id) {
    const sgVal = `subgroup:${mySg.id}`;
    dom.selectPresentTarget.appendChild(
      el('option', { value: sgVal, text: t('composer.target_family', { name: mySg.name }) })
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
  dom.myWishlistCount.textContent = t(count === 1 ? 'my_wishlist.count_one' : 'my_wishlist.count_other', {
    count,
  });
  dom.myWishlistGrid.replaceChildren();

  if (count === 0) {
    dom.myWishlistGrid.className = '';
    dom.myWishlistGrid.appendChild(
      buildEmptyState({
        icon: 'gift',
        title: t('my_wishlist.empty_title'),
        text: t('my_wishlist.empty_text'),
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
      dom.mySubgroupWishlistTitle.textContent = t('my_wishlist.shared_heading', { name: mySg.name });
    }
    if (dom.mySubgroupWishlistCount) {
      dom.mySubgroupWishlistCount.textContent = t(
        sgPresents.length === 1 ? 'my_wishlist.count_one' : 'my_wishlist.count_other',
        { count: sgPresents.length }
      );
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
      : t(total === 1 ? 'others.summary_one' : 'others.summary_other', { available, total });

  dom.memberFilterBar.replaceChildren();
  dom.othersContainer.replaceChildren();

  if (subgroups.length === 0 && managedPersons.length === 0 && members.length === 0) {
    dom.othersContainer.appendChild(
      buildEmptyState({
        icon: 'users',
        title: t('others.empty_title'),
        text: t('others.empty_text'),
        actionLabel: t('group_bar.copy_code'),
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

  for (const entry of visibleSubgroups) {
    dom.othersContainer.appendChild(
      buildSubgroupWishlistSection(entry, state.busyPresentIds, currency)
    );
  }

  for (const entry of visibleManaged) {
    dom.othersContainer.appendChild(
      buildManagedPersonWishlistSection(entry, state.busyPresentIds, currency)
    );
  }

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
    dom.btnEditBudgets.textContent = t('budget.edit_btn');
  }

  if (dom.budgetTotalSummary) {
    dom.budgetTotalSummary.replaceChildren(buildBudgetTotalSummary(budget, currency));
  }
  if (dom.budgetSubgroupsGrid) {
    const gridFrag = buildBudgetSubgroupsGrid(budget, getSubgroups(), currency);
    dom.budgetSubgroupsGrid.replaceChildren(gridFrag);
    dom.budgetSubgroupsGrid.hidden = dom.budgetSubgroupsGrid.childNodes.length === 0;
  }

  const { total, purchased, committedCents, pricedCount } = getBuyingCounts();
  const baseStats = t(total === 1 ? 'buying.stats_one' : 'buying.stats_other', {
    total,
    purchased,
  });
  dom.myBuyingStats.textContent =
    pricedCount > 0
      ? t('buying.stats_priced', { base: baseStats, amount: formatCents(committedCents, currency) })
      : baseStats;

  dom.myBuyingList.replaceChildren();

  if (total === 0) {
    dom.myBuyingList.appendChild(
      buildEmptyState({
        icon: 'bag',
        title: t('buying.empty_title'),
        text: t('buying.empty_text'),
        actionLabel: t('buying.empty_cta'),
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
    dom.subgroupsCount.textContent = t(
      subgroups.length === 1 ? 'people.families_count_one' : 'people.families_count_other',
      { count: subgroups.length }
    );
  }
  if (dom.peopleCount) {
    const totalPeople = members.length + managedPersons.length;
    dom.peopleCount.textContent = t(
      totalPeople === 1 ? 'people.people_count_one' : 'people.people_count_other',
      { count: totalPeople }
    );
  }

  dom.subgroupsGrid.replaceChildren();
  if (subgroups.length === 0) {
    dom.subgroupsGrid.className = '';
    dom.subgroupsGrid.appendChild(
      buildEmptyState({
        icon: 'home',
        title: t('people.families_empty_title'),
        text: t('people.families_empty_text'),
        actionLabel: t('people.new_family_btn'),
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
    notify(err.message || t('toast.group_load_error'), 'error');
  }
}

async function refreshCoordinationData() {
  const groupId = state.activeGroupId;
  if (!groupId) return;

  const [othersRes, buyingRes, budgetRes] = await Promise.all([
    api.getOthersWishlists(groupId),
    api.getMyBuying(groupId),
    api.getMyBudget(groupId).catch(() => null),
  ]);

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
}

async function refreshMyWishlistData() {
  const groupId = state.activeGroupId;
  if (!groupId) return;

  const myRes = await api.getMyWishlist(groupId);
  setGroupWorkspaceData({
    myWishlist: myRes?.presents || [],
    mySubgroupWishlist: myRes?.subgroup_presents || [],
    mySubgroup: myRes?.my_subgroup || null,
  });
  renderTabNavigation();
  renderMyWishlist();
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
      button.textContent = t('group_bar.copied');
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
        rawApp.length < 3 ? t('modal.fly.err_short') : t('modal.fly.err_chars');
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
    t('group_bar.copy_code'),
    code,
    t('group_bar.copy_success', { code }),
    t('group_bar.copy_fallback', { code })
  );
}

async function handleCreateGroupSubmit(event) {
  event.preventDefault();
  const name = dom.inputGroupName.value.trim();
  const description = dom.inputGroupDesc.value.trim();
  const currency = dom.selectGroupCurrency?.value || 'EUR';

  if (!name) {
    dom.inputGroupName.focus();
    notify(t('toast.group_name_required'), 'error');
    return;
  }

  if (name.length > 100) {
    dom.inputGroupName.focus();
    notify(t('toast.group_name_max'), 'error');
    return;
  }

  if (description.length > 500) {
    dom.inputGroupDesc.focus();
    notify(t('toast.group_desc_max'), 'error');
    return;
  }

  dom.btnSubmitGroup.disabled = true;
  dom.btnSubmitGroup.textContent = t('modal.create_group.submitting');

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
    notify(t('toast.group_created', { name: created?.name || name }), 'success');
  } catch (err) {
    notify(err.message || t('toast.group_create_error'), 'error');
  } finally {
    dom.btnSubmitGroup.disabled = false;
    dom.btnSubmitGroup.textContent = t('modal.create_group.submit');
  }
}

async function handleJoinGroupSubmit(event) {
  event.preventDefault();
  const inviteCode = dom.inputInviteCode.value.trim();

  if (!inviteCode) {
    dom.inputInviteCode.focus();
    notify(t('toast.invite_required'), 'error');
    return;
  }

  dom.btnSubmitJoin.disabled = true;
  dom.btnSubmitJoin.textContent = t('modal.join_group.submitting');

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
    notify(t('toast.group_joined', { name: joined?.name || t('group_bar.default_name') }), 'success');
  } catch (err) {
    notify(err.message || t('toast.group_join_error'), 'error');
  } finally {
    dom.btnSubmitJoin.disabled = false;
    dom.btnSubmitJoin.textContent = t('modal.join_group.submit');
  }
}

/* ==========================================================================
   User Actions: URL Metadata Extraction & My Wishlist CRUD
   ========================================================================== */

async function handleExtractUrl(rawUrl, { isAuto = false } = {}) {
  const safeUrl = sanitizeHttpUrl(rawUrl);
  if (!safeUrl) {
    if (!isAuto) {
      setFetchStatus(dom.fetchStatus, 'error', t('toast.url_invalid'));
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
  setFetchStatus(dom.fetchStatus, 'loading', t('toast.url_fetching'));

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
      const source = meta.site_name ? t('toast.url_filled_from', { site: meta.site_name }) : '';
      setFetchStatus(dom.fetchStatus, 'success', t('toast.url_filled', { source }));
    } else {
      setFetchStatus(dom.fetchStatus, 'error', t('toast.url_no_details'));
    }
  } catch (err) {
    if (seq !== lastExtractSeq) return;
    setFetchStatus(dom.fetchStatus, 'error', err.message || t('toast.url_fetch_error'));
  } finally {
    if (seq === lastExtractSeq) {
      dom.btnFetchUrl.disabled = false;
    }
  }
}

async function handleEditExtractUrl() {
  const safeUrl = sanitizeHttpUrl(dom.editPresentUrl.value);
  if (!safeUrl) {
    setFetchStatus(dom.editFetchStatus, 'error', t('toast.url_invalid'));
    dom.editPresentUrl.focus();
    return;
  }

  const seq = ++lastEditExtractSeq;
  dom.btnEditFetchUrl.disabled = true;
  setFetchStatus(dom.editFetchStatus, 'loading', t('toast.url_fetching_short'));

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
    setFetchStatus(dom.editFetchStatus, 'success', t('toast.url_updated'));
  } catch (err) {
    if (seq !== lastEditExtractSeq) return;
    setFetchStatus(dom.editFetchStatus, 'error', err.message || t('toast.url_extract_error'));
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
      setFetchStatus(dom.targetFetchStatus, 'error', t('toast.url_invalid'));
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
  setFetchStatus(dom.targetFetchStatus, 'loading', t('toast.url_fetching_short'));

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
      setFetchStatus(dom.targetFetchStatus, 'success', t('toast.url_filled_short'));
    } else {
      setFetchStatus(dom.targetFetchStatus, 'error', t('toast.url_no_details'));
    }
  } catch (err) {
    if (seq !== lastTargetExtractSeq) return;
    setFetchStatus(dom.targetFetchStatus, 'error', err.message || t('toast.url_extract_error'));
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
    notify(t('toast.present_url_required'), 'error');
    return;
  }

  const url = sanitizeHttpUrl(rawUrl);
  if (!url) {
    dom.inputPresentUrl.focus();
    notify(t('toast.present_url_invalid'), 'error');
    return;
  }

  if (!name) {
    dom.inputPresentName.focus();
    notify(t('toast.present_name_required'), 'error');
    return;
  }

  if (!description) {
    dom.inputPresentDescription.focus();
    notify(t('toast.present_desc_required'), 'error');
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
    notify(t('toast.image_url_invalid'), 'error');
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

  dom.btnAddPresent.disabled = true;
  dom.btnAddPresent.textContent = t('composer.submitting');

  try {
    await api.createPresent(state.activeGroupId, payload);
    resetPresentComposer();
    await refreshMyWishlistData();
    notify(
      t(addedForFamily ? 'toast.present_added_family' : 'toast.present_added', { name }),
      'success'
    );
  } catch (err) {
    notify(err.message || t('toast.present_add_error'), 'error');
  } finally {
    dom.btnAddPresent.disabled = false;
    dom.btnAddPresent.textContent = t('composer.submit');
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
    notify(t('toast.present_url_required'), 'error');
    return;
  }

  const url = sanitizeHttpUrl(rawUrl);
  if (!url) {
    dom.editPresentUrl.focus();
    notify(t('toast.present_url_invalid'), 'error');
    return;
  }

  if (!name) {
    dom.editPresentName.focus();
    notify(t('toast.present_name_required'), 'error');
    return;
  }

  if (!description) {
    dom.editPresentDescription.focus();
    notify(t('toast.present_desc_required'), 'error');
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
    notify(t('toast.image_url_invalid'), 'error');
    return;
  }

  dom.btnSavePresent.disabled = true;
  dom.btnSavePresent.textContent = t('modal.saving');

  try {
    await api.updatePresent(state.activeGroupId, presentId, {
      name,
      description,
      url,
      image_url,
      price_cents: priceParsed.value,
    });
    closeModal(dom.modalEditPresent);
    await refreshMyWishlistData();
    notify(t('toast.present_updated', { name }), 'success');
  } catch (err) {
    notify(err.message || t('toast.present_save_error'), 'error');
  } finally {
    dom.btnSavePresent.disabled = false;
    dom.btnSavePresent.textContent = t('modal.save_changes');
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
    dom.modalAddTargetPresentTitle.textContent = t('modal.target_present.family_title', {
      name: targetName,
    });
    dom.modalAddTargetPresentSubtitle.textContent = t('modal.target_present.family_subtitle');
  } else {
    dom.modalAddTargetPresentTitle.textContent = t('modal.target_present.person_title', {
      name: targetName,
    });
    dom.modalAddTargetPresentSubtitle.textContent = t('modal.target_present.person_subtitle');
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
    notify(t('toast.present_url_required'), 'error');
    return;
  }

  const url = sanitizeHttpUrl(rawUrl);
  if (!url) {
    dom.inputTargetPresentUrl.focus();
    notify(t('toast.present_url_invalid'), 'error');
    return;
  }

  if (!name) {
    dom.inputTargetPresentName.focus();
    notify(t('toast.present_name_required'), 'error');
    return;
  }

  if (!description) {
    dom.inputTargetPresentDescription.focus();
    notify(t('toast.present_desc_required'), 'error');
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
    notify(t('toast.image_url_invalid'), 'error');
    return;
  }

  dom.btnSubmitTargetPresent.disabled = true;
  dom.btnSubmitTargetPresent.textContent = t('composer.submitting');

  try {
    await api.createPresent(state.activeGroupId, {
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
    notify(t('toast.target_added', { name }), 'success');
  } catch (err) {
    notify(err.message || t('toast.target_add_error'), 'error');
  } finally {
    dom.btnSubmitTargetPresent.disabled = false;
    dom.btnSubmitTargetPresent.textContent = t('modal.target_present.submit');
  }
}

/* ==========================================================================
   Unified Confirmation Modal (Present, Subgroup, or Managed Person)
   ========================================================================== */

function configureConfirmDeleteModal({
  heading,
  bodyPrefix,
  strongText,
  bodySuffix,
  cancelLabel,
  confirmLabel,
  action,
}) {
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
    heading: t('modal.delete.present_title'),
    bodyPrefix: t('modal.delete.present_prefix'),
    strongText: present.name || t('modal.delete.present_fallback'),
    bodySuffix: t('modal.delete.present_suffix'),
    cancelLabel: t('modal.delete.present_cancel'),
    confirmLabel: t('modal.delete.present_confirm'),
    action: { type: 'present', item: present },
  });
}

function openDeleteSubgroupConfirmModal(subgroupId) {
  const sg = getSubgroups().find((s) => String(s.id) === String(subgroupId));
  if (!sg) return;

  configureConfirmDeleteModal({
    heading: t('modal.delete.family_title'),
    bodyPrefix: t('modal.delete.family_prefix'),
    strongText: sg.name || t('modal.delete.family_fallback'),
    bodySuffix: t('modal.delete.family_suffix'),
    cancelLabel: t('modal.delete.family_cancel'),
    confirmLabel: t('modal.delete.family_confirm'),
    action: { type: 'subgroup', item: sg },
  });
}

function openDeleteManagedPersonConfirmModal(personId) {
  const person = getManagedPersons().find((p) => String(p.id) === String(personId));
  if (!person) return;

  configureConfirmDeleteModal({
    heading: t('modal.delete.person_title'),
    bodyPrefix: t('modal.delete.person_prefix'),
    strongText: person.name || t('modal.delete.person_fallback'),
    bodySuffix: t('modal.delete.person_suffix'),
    cancelLabel: t('modal.delete.person_cancel'),
    confirmLabel: t('modal.delete.person_confirm'),
    action: { type: 'managed_person', item: person },
  });
}

async function handleConfirmDelete() {
  const pending = state.pendingConfirmAction;
  if (!pending || !state.activeGroupId) return;

  const originalLabel = dom.btnConfirmDelete.textContent || t('present.delete');
  dom.btnConfirmDelete.disabled = true;
  dom.btnConfirmDelete.textContent = t('modal.delete.removing');

  try {
    if (pending.type === 'present') {
      await api.deletePresent(state.activeGroupId, pending.item.id);
      state.pendingDeletePresent = null;
      state.pendingConfirmAction = null;
      closeModal(dom.modalConfirmDelete);
      await refreshMyWishlistData();
      notify(t('toast.present_removed', { name: pending.item.name }), 'info');
    } else if (pending.type === 'subgroup') {
      await api.deleteSubgroup(state.activeGroupId, pending.item.id);
      state.pendingConfirmAction = null;
      closeModal(dom.modalConfirmDelete);
      await loadActiveGroupWorkspace();
      notify(t('toast.family_deleted', { name: pending.item.name }), 'info');
    } else if (pending.type === 'managed_person') {
      await api.deleteManagedPerson(state.activeGroupId, pending.item.id);
      state.pendingConfirmAction = null;
      closeModal(dom.modalConfirmDelete);
      await loadActiveGroupWorkspace();
      notify(t('toast.person_removed', { name: pending.item.name }), 'info');
    }
  } catch (err) {
    notify(err.message || t('toast.remove_error'), 'error');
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
        text: t('modal.budgets.no_families'),
      })
    );
  } else {
    for (const sg of subgroups) {
      const existing = findSubgroupBudget(sg.id);
      const inputId = `input-subgroup-budget-${sg.id}`;
      const field = el(
        'div',
        { className: 'field' },
        el('label', {
          for: inputId,
          className: 'field__label',
          text: t('modal.budgets.family_field_label', { name: sg.name }),
        }),
        el(
          'div',
          { className: 'input-currency' },
          el('span', { className: 'input-currency__symbol', 'aria-hidden': 'true', text: sym }),
          el('input', {
            id: inputId,
            type: 'text',
            inputmode: 'decimal',
            className: 'input input-currency__field',
            placeholder: t('modal.budgets.family_placeholder'),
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
    notify(t('toast.budget_total_error', { error: totalParsed.error }), 'error');
    return;
  }

  const subgroup_budgets = {};
  const sgInputs = dom.editSubgroupBudgetsList.querySelectorAll('[data-subgroup-budget-id]');
  for (const input of sgInputs) {
    const sgId = input.dataset.subgroupBudgetId;
    const parsed = parsePriceToCents(input.value);
    if (!parsed.ok) {
      input.focus();
      notify(t('toast.budget_family_error', { error: parsed.error }), 'error');
      return;
    }
    if (parsed.value !== null) {
      subgroup_budgets[sgId] = parsed.value;
    }
  }

  dom.btnSaveBudgets.disabled = true;
  dom.btnSaveBudgets.textContent = t('modal.saving');

  try {
    const res = await api.updateMyBudget(state.activeGroupId, {
      total_budget_cents: totalParsed.value,
      subgroup_budgets,
    });
    setGroupWorkspaceData({ myBudget: res?.budget || res || null });
    closeModal(dom.modalEditBudgets);
    renderMyBuying();
    renderOthersWishlists();
    notify(t('toast.budgets_saved'), 'success');
  } catch (err) {
    notify(err.message || t('toast.budgets_error'), 'error');
  } finally {
    dom.btnSaveBudgets.disabled = false;
    dom.btnSaveBudgets.textContent = t('modal.budgets.submit');
  }
}

/* ==========================================================================
   User Actions: People & Families (Subgroups, Managed Persons + Minor Safeguards)
   ========================================================================== */

function openSubgroupModal(subgroupId = null) {
  if (!dom.modalSubgroup) return;
  dom.formSubgroup.reset();

  if (subgroupId) {
    const sg = getSubgroups().find((s) => String(s.id) === String(subgroupId));
    if (!sg) return;
    dom.modalSubgroupTitle.textContent = t('modal.subgroup.edit_title');
    dom.subgroupId.value = String(sg.id);
    dom.inputSubgroupName.value = sg.name || '';
    dom.inputSubgroupDesc.value = sg.description || '';
    dom.btnSaveSubgroup.textContent = t('modal.save_changes');
  } else {
    dom.modalSubgroupTitle.textContent = t('modal.subgroup.new_title');
    dom.subgroupId.value = '';
    dom.btnSaveSubgroup.textContent = t('modal.subgroup.create_btn');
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
    notify(t('toast.family_name_required'), 'error');
    return;
  }

  dom.btnSaveSubgroup.disabled = true;
  const origLabel = dom.btnSaveSubgroup.textContent;
  dom.btnSaveSubgroup.textContent = t('modal.saving');

  try {
    if (id) {
      await api.updateSubgroup(state.activeGroupId, id, { name, description });
      notify(t('toast.family_updated', { name }), 'success');
    } else {
      await api.createSubgroup(state.activeGroupId, { name, description });
      notify(t('toast.family_created', { name }), 'success');
    }
    closeModal(dom.modalSubgroup);
    await loadActiveGroupWorkspace();
  } catch (err) {
    notify(err.message || t('toast.family_save_error'), 'error');
  } finally {
    dom.btnSaveSubgroup.disabled = false;
    dom.btnSaveSubgroup.textContent = origLabel;
  }
}

function populatePersonSubgroupSelect(selectedId = '') {
  if (!dom.selectPersonSubgroup) return;
  dom.selectPersonSubgroup.replaceChildren();
  dom.selectPersonSubgroup.appendChild(
    el('option', { value: '', text: t('people.no_family_option'), selected: !selectedId })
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

function syncManagedPersonMinorUI() {
  const isMinor = Boolean(dom.inputPersonIsMinor?.checked);
  if (dom.minorGuardianWrap) {
    dom.minorGuardianWrap.hidden = !isMinor;
  }
  if (dom.inputPersonEmail) {
    if (isMinor) {
      dom.inputPersonEmail.value = '';
      dom.inputPersonEmail.disabled = true;
    } else {
      dom.inputPersonEmail.disabled = false;
    }
  }
  if (dom.inputPersonGuardianConfirmed) {
    if (isMinor) {
      dom.inputPersonGuardianConfirmed.setAttribute('aria-required', 'true');
    } else {
      dom.inputPersonGuardianConfirmed.checked = false;
      dom.inputPersonGuardianConfirmed.removeAttribute('aria-required');
    }
  }
  if (dom.personEmailHint) {
    dom.personEmailHint.textContent = isMinor
      ? t('modal.person.email_hint_minor')
      : t('modal.person.email_hint');
  }
}

function openManagedPersonModal(personId = null) {
  if (!dom.modalManagedPerson) return;
  dom.formManagedPerson.reset();

  if (personId) {
    const person = getManagedPersons().find((p) => String(p.id) === String(personId));
    if (!person) return;
    dom.modalManagedPersonTitle.textContent = t('modal.person.edit_title', { name: person.name });
    dom.personId.value = String(person.id);
    dom.inputPersonName.value = person.name || '';
    dom.inputPersonEmail.value = person.email || '';
    dom.inputPersonNotes.value = person.notes || '';
    if (dom.inputPersonIsMinor) {
      dom.inputPersonIsMinor.checked = Boolean(person.is_minor);
    }
    if (dom.inputPersonGuardianConfirmed) {
      dom.inputPersonGuardianConfirmed.checked = Boolean(person.guardian_confirmed);
    }
    populatePersonSubgroupSelect(person.subgroup_id || '');
    dom.btnSavePerson.textContent = t('modal.save_changes');
  } else {
    dom.modalManagedPersonTitle.textContent = t('modal.person.add_title');
    dom.personId.value = '';
    if (dom.inputPersonIsMinor) dom.inputPersonIsMinor.checked = false;
    if (dom.inputPersonGuardianConfirmed) dom.inputPersonGuardianConfirmed.checked = false;
    populatePersonSubgroupSelect('');
    dom.btnSavePerson.textContent = t('modal.person.add_btn');
  }

  syncManagedPersonMinorUI();
  openModal(dom.modalManagedPerson);
  dom.inputPersonName.focus();
}

async function handleManagedPersonSubmit(event) {
  event.preventDefault();
  if (!state.activeGroupId) return;

  const id = dom.personId.value.trim();
  const name = dom.inputPersonName.value.trim();
  const is_minor = Boolean(dom.inputPersonIsMinor?.checked);
  const guardian_confirmed = is_minor && Boolean(dom.inputPersonGuardianConfirmed?.checked);
  const email = is_minor ? '' : dom.inputPersonEmail.value.trim();
  const notes = dom.inputPersonNotes.value.trim();
  const subgroup_id = dom.selectPersonSubgroup.value || null;

  if (!name) {
    dom.inputPersonName.focus();
    notify(t('toast.person_name_required'), 'error');
    return;
  }

  if (is_minor && !guardian_confirmed) {
    dom.inputPersonGuardianConfirmed?.focus();
    notify(t('toast.person_guardian_required'), 'error');
    return;
  }

  if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    dom.inputPersonEmail.focus();
    notify(t('toast.email_invalid'), 'error');
    return;
  }

  dom.btnSavePerson.disabled = true;
  const origLabel = dom.btnSavePerson.textContent;
  dom.btnSavePerson.textContent = t('modal.saving');

  try {
    const payload = {
      name,
      email: is_minor ? null : email,
      notes,
      subgroup_id,
      is_minor,
      guardian_confirmed,
    };
    if (id) {
      await api.updateManagedPerson(state.activeGroupId, id, payload);
      notify(t('toast.person_updated', { name }), 'success');
    } else {
      await api.createManagedPerson(state.activeGroupId, payload);
      notify(t('toast.person_added', { name }), 'success');
    }
    closeModal(dom.modalManagedPerson);
    await loadActiveGroupWorkspace();
  } catch (err) {
    notify(err.message || t('toast.person_save_error'), 'error');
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
      ? t('modal.member_email.context_with_google', { name: member.name, email: member.email })
      : t('modal.member_email.context_no_google', { name: member.name });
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
    notify(t('toast.email_invalid'), 'error');
    return;
  }

  dom.btnSaveMemberEmail.disabled = true;
  dom.btnSaveMemberEmail.textContent = t('modal.saving');

  try {
    await api.updateMemberEmail(state.activeGroupId, userId, email || null);
    closeModal(dom.modalMemberEmail);
    await loadActiveGroupWorkspace();
    notify(email ? t('toast.contact_email_updated') : t('toast.contact_email_cleared'), 'success');
  } catch (err) {
    notify(err.message || t('toast.contact_email_error'), 'error');
  } finally {
    dom.btnSaveMemberEmail.disabled = false;
    dom.btnSaveMemberEmail.textContent = t('modal.member_email.submit');
  }
}

async function handleAssignSubgroup(selectEl) {
  if (!state.activeGroupId || !selectEl) return;
  const target_kind = selectEl.dataset.targetKind;
  const target_id = selectEl.dataset.targetId;
  const subgroup_id = selectEl.value || null;

  selectEl.disabled = true;
  try {
    await api.assignSubgroup(state.activeGroupId, { target_kind, target_id, subgroup_id });
    await loadActiveGroupWorkspace();
    notify(subgroup_id ? t('toast.family_assigned') : t('toast.family_unassigned'), 'success');
  } catch (err) {
    notify(err.message || t('toast.family_assign_error'), 'error');
    await loadActiveGroupWorkspace().catch(() => {});
  } finally {
    selectEl.disabled = false;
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

    const currency = getActiveCurrency();
    const claimed = state.myBuying.find((p) => String(p.id) === key);
    const sgId =
      claimed?.target_kind === 'subgroup' ? claimed.target_id : claimed?.subgroup_id;
    const sgBudget = sgId ? findSubgroupBudget(sgId) : null;

    if (sgBudget && typeof sgBudget.budget_cents === 'number') {
      const label = sgBudget.subgroup_name || t('people.family_fallback');
      notify(
        t('toast.claimed_family_budget', {
          label,
          committed: formatCents(sgBudget.committed_cents || 0, currency),
          budget: formatCents(sgBudget.budget_cents, currency),
        }),
        'success'
      );
    } else if (state.myBudget && typeof state.myBudget.total_budget_cents === 'number') {
      notify(
        t('toast.claimed_total_budget', {
          committed: formatCents(state.myBudget.total_committed_cents || 0, currency),
          budget: formatCents(state.myBudget.total_budget_cents, currency),
        }),
        'success'
      );
    } else {
      notify(t('toast.claimed_default'), 'success');
    }
  } catch (err) {
    await refreshCoordinationData().catch(() => {});
    notify(err.message || t('toast.claim_error'), 'error');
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
    notify(t('toast.unclaimed'), 'info');
  } catch (err) {
    await refreshCoordinationData().catch(() => {});
    notify(err.message || t('toast.unclaim_error'), 'error');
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
    notify(nextState ? t('toast.marked_purchased') : t('toast.marked_unpurchased'), 'success');
  } catch (err) {
    notify(err.message || t('toast.purchase_error'), 'error');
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
  // Language switchers (synced across Landing & Authenticated headers)
  const onLocaleSelectChange = (event) => {
    const nextCode = event.target.value;
    const applied = setLocale(nextCode, { announce: true });
    saveLocalePreference(applied);
  };
  if (dom.selectLocaleAuth) dom.selectLocaleAuth.addEventListener('change', onLocaleSelectChange);
  if (dom.selectLocaleApp) dom.selectLocaleApp.addEventListener('change', onLocaleSelectChange);

  // Re-render all dynamic views whenever locale changes
  onLocaleChange(() => {
    renderLegalModalDynamicContent();
    renderPrivacyCenterStatus();
    updateFlyDeployPreviews();
    syncManagedPersonMinorUI();
    if (dom.inputPresentImageUrl) {
      updateComposerImagePreview(dom.inputPresentImageUrl.value);
    }
    if (state.user) {
      renderUserProfile();
      renderWorkspace();
    }
  });

  // Global Alt+A shortcut for Accessibility Settings
  document.addEventListener('keydown', (event) => {
    if (event.altKey && !event.ctrlKey && !event.metaKey && event.key.toLowerCase() === 'a') {
      event.preventDefault();
      openA11yModal();
    }
  });

  // Global footer, header & modal trigger actions (Legal tabs, Cookie Settings, Privacy Center, A11y)
  document.addEventListener('click', (event) => {
    const legalTrigger = event.target.closest('[data-legal-tab]');
    if (legalTrigger) {
      openLegalModal(legalTrigger.getAttribute('data-legal-tab') || 'privacy');
      return;
    }

    const actionTrigger = event.target.closest('[data-action]');
    if (!actionTrigger) return;
    const action = actionTrigger.dataset.action;

    if (action === 'open-a11y') {
      openA11yModal();
    } else if (action === 'open-cookie-prefs') {
      const chainedReturnFocus = dom.modalPrivacyCenter?.open
        ? modalReturnFocus.get(dom.modalPrivacyCenter)
        : null;
      closeModal(dom.modalPrivacyCenter);
      openCookiePrefsModal({ returnFocusTo: chainedReturnFocus });
    } else if (action === 'open-privacy-center') {
      openPrivacyCenterModal();
    }
  });

  // Cookie Banner (CNIL/EDPB Equal-Prominence Controls)
  if (dom.btnCookieReject) {
    dom.btnCookieReject.addEventListener('click', () => {
      applyConsentUpdate({
        preferences: false,
        external_media: false,
        explicit_user_choice: true,
      });
    });
  }
  if (dom.btnCookieAccept) {
    dom.btnCookieAccept.addEventListener('click', () => {
      applyConsentUpdate({
        preferences: true,
        external_media: true,
        explicit_user_choice: true,
      });
    });
  }
  if (dom.btnCookieCustomize) {
    dom.btnCookieCustomize.addEventListener('click', () => openCookiePrefsModal());
  }

  // Cookie Preferences Modal
  if (dom.btnCookiePrefsReject) {
    dom.btnCookiePrefsReject.addEventListener('click', () => {
      applyConsentUpdate({
        preferences: false,
        external_media: false,
        explicit_user_choice: true,
      });
    });
  }
  if (dom.btnCookiePrefsAccept) {
    dom.btnCookiePrefsAccept.addEventListener('click', () => {
      applyConsentUpdate({
        preferences: true,
        external_media: true,
        explicit_user_choice: true,
      });
    });
  }
  if (dom.formCookiePrefs) {
    dom.formCookiePrefs.addEventListener('submit', (event) => {
      event.preventDefault();
      applyConsentUpdate({
        preferences: Boolean(dom.toggleConsentPreferences?.checked),
        external_media: Boolean(dom.toggleConsentExternalMedia?.checked),
        explicit_user_choice: true,
      });
    });
  }

  // Legal Disclosures Center Tabs (click + RTL-aware keyboard navigation)
  for (let i = 0; i < dom.legalTabs.length; i += 1) {
    const tabBtn = dom.legalTabs[i];
    tabBtn.addEventListener('click', () => {
      selectLegalTab(tabBtn.dataset.legalPanel);
    });
    tabBtn.addEventListener('keydown', (event) => {
      const rtl = isRtl();
      const forwardKey = rtl ? 'ArrowLeft' : 'ArrowRight';
      const backwardKey = rtl ? 'ArrowRight' : 'ArrowLeft';
      let nextIdx = null;
      if (event.key === forwardKey) nextIdx = (i + 1) % dom.legalTabs.length;
      else if (event.key === backwardKey) nextIdx = (i - 1 + dom.legalTabs.length) % dom.legalTabs.length;
      else if (event.key === 'Home') nextIdx = 0;
      else if (event.key === 'End') nextIdx = dom.legalTabs.length - 1;

      if (nextIdx !== null) {
        event.preventDefault();
        const nextBtn = dom.legalTabs[nextIdx];
        selectLegalTab(nextBtn.dataset.legalPanel);
        nextBtn.focus();
      }
    });
  }

  // Privacy & My Data Center (Export + Account Erasure)
  if (dom.btnExportMyData) {
    dom.btnExportMyData.addEventListener('click', handleExportMyData);
  }
  if (dom.inputDeleteAccountConfirm && dom.btnDeleteMyAccount) {
    dom.inputDeleteAccountConfirm.addEventListener('input', () => {
      dom.btnDeleteMyAccount.disabled = dom.inputDeleteAccountConfirm.value.trim() !== 'DELETE';
    });
  }
  if (dom.btnDeleteMyAccount) {
    dom.btnDeleteMyAccount.addEventListener('click', handleDeleteMyAccount);
  }

  // Accessibility Modal Controls
  if (dom.toggleA11yContrast) {
    dom.toggleA11yContrast.addEventListener('change', () => {
      const checked = dom.toggleA11yContrast.checked;
      const nextContrast = checked ? 'high' : osPrefersMoreContrast() ? 'standard' : 'default';
      setA11ySettings({ contrast: nextContrast });
      applyA11yToDom();
      announce(t('sr.a11y_updated'));
    });
  }
  if (dom.selectA11yFontScale) {
    dom.selectA11yFontScale.addEventListener('change', () => {
      setA11ySettings({ fontScale: dom.selectA11yFontScale.value });
      applyA11yToDom();
      announce(t('sr.a11y_updated'));
    });
  }
  if (dom.toggleA11yMotion) {
    dom.toggleA11yMotion.addEventListener('change', () => {
      setA11ySettings({ motion: dom.toggleA11yMotion.checked ? 'reduced' : 'default' });
      applyA11yToDom();
      announce(t('sr.a11y_updated'));
    });
  }
  if (dom.toggleA11yReading) {
    dom.toggleA11yReading.addEventListener('change', () => {
      setA11ySettings({ reading: dom.toggleA11yReading.checked ? 'enhanced' : 'default' });
      applyA11yToDom();
      announce(t('sr.a11y_updated'));
    });
  }
  if (dom.btnA11yReset) {
    dom.btnA11yReset.addEventListener('click', () => {
      resetA11ySettings();
      applyA11yToDom();
      announce(t('sr.a11y_updated'));
    });
  }

  // Minor Safeguard Toggle inside Managed Person Modal
  if (dom.inputPersonIsMinor) {
    dom.inputPersonIsMinor.addEventListener('change', syncManagedPersonMinorUI);
  }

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
      notify(t('auth.signed_out'), 'info');
    }
  });

  // Primary navigation tabs (click + WAI-ARIA RTL-aware keyboard arrow support)
  for (let i = 0; i < dom.tabs.length; i += 1) {
    const tabBtn = dom.tabs[i];
    tabBtn.addEventListener('click', () => {
      const targetTab = tabBtn.dataset.tab;
      if (targetTab) {
        setActiveTab(targetTab);
        renderTabNavigation();
        announce(t('sr.tab_switched', { tab: getTabDisplayLabel(targetTab) }));
      }
    });

    tabBtn.addEventListener('keydown', (event) => {
      const rtl = isRtl();
      const forwardKey = rtl ? 'ArrowLeft' : 'ArrowRight';
      const backwardKey = rtl ? 'ArrowRight' : 'ArrowLeft';
      let nextIdx = null;

      if (event.key === forwardKey) nextIdx = (i + 1) % dom.tabs.length;
      else if (event.key === backwardKey) nextIdx = (i - 1 + dom.tabs.length) % dom.tabs.length;
      else if (event.key === 'Home') nextIdx = 0;
      else if (event.key === 'End') nextIdx = dom.tabs.length - 1;

      if (nextIdx !== null) {
        event.preventDefault();
        const nextBtn = dom.tabs[nextIdx];
        const targetTab = nextBtn.dataset.tab;
        setActiveTab(targetTab);
        renderTabNavigation();
        nextBtn.focus();
        announce(t('sr.tab_switched', { tab: getTabDisplayLabel(targetTab) }));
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
        t('modal.copy'),
        uri,
        t('modal.fly.copied_redirect')
      );
    });
  }

  if (dom.btnCopyFlyCli) {
    dom.btnCopyFlyCli.addEventListener('click', () => {
      const cmd = dom.flyCliPreview?.textContent?.trim() || '';
      copyWithButtonFeedback(
        dom.btnCopyFlyCli,
        t('modal.copy'),
        cmd,
        t('modal.fly.copied_cli')
      );
    });
  }

  // Delegated click actions across all 4 workspace panels
  dom.workspaceView.addEventListener('click', (event) => {
    const actionEl = event.target.closest('[data-action]');
    if (!actionEl) return;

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
        announce(t('sr.tab_switched', { tab: getTabDisplayLabel('others-wishlists') }));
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
          targetName: actionEl.dataset.targetName || t('app.member_fallback'),
        });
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

  api.setErrorTranslator(t);
  api.setUnauthorizedHandler(() => {
    resetState();
    showAuthView();
    notify(t('auth.error.session_expired'), 'info');
  });

  const params = new URLSearchParams(window.location.search);
  const authError = params.get('auth_error');
  const inviteParam = params.get('invite');

  if (authError || inviteParam) {
    const cleanUrl = window.location.pathname + window.location.hash;
    window.history.replaceState({}, document.title, cleanUrl);
  }

  // Load compliance info, consent state, GPC signal, and consented preferences BEFORE rendering views
  await loadComplianceAndConsent();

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
      notify(err.message || t('auth.connect_error'), 'error');
    }
  }
}

bootstrap();
