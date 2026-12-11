/**
 * Compliance, Accessibility, Focus Management & Privacy Center Module
 * Covers CNIL/EDPB Cookie Consent, GPC Auto-Honoring, Legal Disclosures (DDG § 5 /
 * LSSI-CE / LCEN / Resend Sub-Processor), GDPR Arts. 15/17/20, and WCAG 2.2 AA / EAA.
 */

import * as api from './api.js';
import {
  state,
  setConsent,
  setLegalNotice,
  isGpcActive,
  isPreferencesStorageAllowed,
  isExternalMediaAllowed,
  hydrateConsentedPreferences,
  persistLocalePreference,
  setA11yPreference,
  resetA11yPreferences,
  resetState,
} from './state.js';
import { el, showToast } from './components.js';
import {
  t,
  getLocale,
  isRtl,
  detectInitialLocale,
  setLocale,
  setAnnouncer,
} from './i18n/index.js';

const cDom = {
  livePolite: document.getElementById('a11y-live-polite'),
  liveAssertive: document.getElementById('a11y-live-assertive'),
  toastContainer: document.getElementById('toast-container'),

  // GPC badges
  gpcBadgeAuth: document.getElementById('gpc-badge-auth'),
  gpcBadgeApp: document.getElementById('gpc-badge-app'),

  // Cookie banner
  cookieBanner: document.getElementById('cookie-banner'),
  btnCookieReject: document.getElementById('btn-cookie-reject'),
  btnCookieCustomize: document.getElementById('btn-cookie-customize'),
  btnCookieAccept: document.getElementById('btn-cookie-accept'),

  // Cookie preferences modal
  modalCookiePrefs: document.getElementById('modal-cookie-prefs'),
  formCookiePrefs: document.getElementById('form-cookie-prefs'),
  cookiePrefsGpcNotice: document.getElementById('cookie-prefs-gpc-notice'),
  toggleConsentPreferences: document.getElementById('toggle-consent-preferences'),
  toggleConsentExternalMedia: document.getElementById('toggle-consent-external-media'),
  btnCookiePrefsReject: document.getElementById('btn-cookie-prefs-reject'),
  btnCookiePrefsSave: document.getElementById('btn-cookie-prefs-save'),
  btnCookiePrefsAccept: document.getElementById('btn-cookie-prefs-accept'),

  // Legal disclosures modal
  modalLegal: document.getElementById('modal-legal'),
  legalTabs: Array.from(document.querySelectorAll('#modal-legal [role="tab"]')),
  legalPanels: {
    privacy: document.getElementById('legal-panel-privacy'),
    terms: document.getElementById('legal-panel-terms'),
    imprint: document.getElementById('legal-panel-imprint'),
    accessibility: document.getElementById('legal-panel-accessibility'),
  },
  legalOperatorUnconfiguredPrivacy: document.getElementById('legal-operator-unconfigured-privacy'),
  legalOperatorUnconfiguredImprint: document.getElementById('legal-operator-unconfigured-imprint'),
  legalSubprocessorBlock: document.getElementById('legal-subprocessor-block'),
  legalSubprocessorText: document.getElementById('legal-subprocessor-text'),
  legalPqcBlock: document.getElementById('legal-pqc-block'),
  legalPqcText: document.getElementById('legal-pqc-text'),
  legalPqcFpRow: document.getElementById('legal-pqc-fp-row'),
  legalPqcFingerprint: document.getElementById('legal-pqc-fingerprint'),
  legalCookieTbody: document.getElementById('legal-cookie-tbody'),
  legalOperatorDl: document.getElementById('legal-operator-dl'),

  // Privacy & My Data Center modal
  modalPrivacyData: document.getElementById('modal-privacy-data'),
  privacyStatusPrefs: document.getElementById('privacy-status-prefs'),
  privacyStatusMedia: document.getElementById('privacy-status-media'),
  privacyDataGpcBadge: document.getElementById('privacy-data-gpc-badge'),
  privacyPqcSection: document.getElementById('privacy-pqc-section'),
  privacyPqcModeBadge: document.getElementById('privacy-pqc-mode-badge'),
  privacyPqcGroupBadge: document.getElementById('privacy-pqc-group-badge'),
  privacyPqcTlsBadge: document.getElementById('privacy-pqc-tls-badge'),
  privacyPqcDesc: document.getElementById('privacy-pqc-desc'),
  privacyPqcFpRow: document.getElementById('privacy-pqc-fp-row'),
  privacyPqcFingerprint: document.getElementById('privacy-pqc-fingerprint'),
  btnPrivacyManageCookies: document.getElementById('btn-privacy-manage-cookies'),
  btnExportMyData: document.getElementById('btn-export-my-data'),
  formExportPqc: document.getElementById('form-export-pqc'),
  pqcAdvancedDetails: document.getElementById('pqc-advanced-details'),
  pqcExportError: document.getElementById('pqc-export-error'),
  inputExportPqcPassphrase: document.getElementById('input-export-pqc-passphrase'),
  inputExportPqcPubkey: document.getElementById('input-export-pqc-pubkey'),
  btnExportMyDataPqc: document.getElementById('btn-export-my-data-pqc'),
  inputEraseAccountConfirm: document.getElementById('input-erase-account-confirm'),
  inputEraseAccountAck: document.getElementById('input-erase-account-ack'),
  btnConfirmEraseAccount: document.getElementById('btn-confirm-erase-account'),

  // Accessibility modal
  modalA11y: document.getElementById('modal-a11y'),
  toggleA11yHighContrast: document.getElementById('toggle-a11y-high-contrast'),
  selectA11yTextScale: document.getElementById('select-a11y-text-scale'),
  toggleA11yReducedMotion: document.getElementById('toggle-a11y-reduced-motion'),
  toggleA11yReadingSpacing: document.getElementById('toggle-a11y-reading-spacing'),
  btnA11yReset: document.getElementById('btn-a11y-reset'),
};

let activeLegalTab = 'privacy';
let callbacks = {
  onConsentVisualChange: null,
  onAccountErased: null,
};

const modalReturnFocus = new WeakMap();
const FOCUSABLE_SELECTOR = [
  'a[href]:not([tabindex="-1"])',
  'button:not([disabled]):not([tabindex="-1"])',
  'input:not([disabled]):not([type="hidden"]):not([tabindex="-1"])',
  'select:not([disabled]):not([tabindex="-1"])',
  'textarea:not([disabled]):not([tabindex="-1"])',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

/* ==========================================================================
   Screen-Reader Live Announcements & Toasts
   ========================================================================== */

export function announce(message) {
  if (!cDom.livePolite || !message) return;
  cDom.livePolite.textContent = '';
  window.setTimeout(() => {
    if (cDom.livePolite) cDom.livePolite.textContent = String(message);
  }, 20);
}

export function announceAssertive(message) {
  if (!cDom.liveAssertive || !message) return;
  cDom.liveAssertive.textContent = '';
  window.setTimeout(() => {
    if (cDom.liveAssertive) cDom.liveAssertive.textContent = String(message);
  }, 20);
}

export function notify(message, type = 'info') {
  showToast(cDom.toastContainer, message, type);
  if (type === 'error' && message) {
    announceAssertive(message);
  }
}

/* ==========================================================================
   Accessible Dialog Focus Trap & Chained Focus Restoration
   ========================================================================== */

function getVisibleFocusableElements(container) {
  if (!container) return [];
  return Array.from(container.querySelectorAll(FOCUSABLE_SELECTOR)).filter(
    (node) => !node.closest('[hidden]') && node.offsetParent !== null
  );
}

export function openModal(dialog, { returnFocusTo = null } = {}) {
  if (!dialog) return;
  const trigger =
    returnFocusTo ||
    (document.activeElement instanceof HTMLElement ? document.activeElement : null);
  if (trigger) {
    modalReturnFocus.set(dialog, trigger);
  }

  if (typeof dialog.showModal === 'function') {
    if (!dialog.open) dialog.showModal();
  } else {
    dialog.setAttribute('open', '');
  }
}

export function setModalReturnFocus(dialog, targetEl) {
  if (!dialog) return;
  if (targetEl instanceof HTMLElement) {
    modalReturnFocus.set(dialog, targetEl);
  }
}

export function closeModal(dialog, { returnFocusTo = null, skipReturnFocus = false } = {}) {
  if (!dialog) return;
  if (skipReturnFocus) {
    modalReturnFocus.delete(dialog);
  } else if (returnFocusTo instanceof HTMLElement) {
    modalReturnFocus.set(dialog, returnFocusTo);
  }
  if (typeof dialog.close === 'function') {
    if (dialog.open) dialog.close();
  } else {
    dialog.removeAttribute('open');
    if (!skipReturnFocus) {
      restoreModalFocus(dialog);
    }
  }
}

function restoreModalFocus(dialog) {
  const target = modalReturnFocus.get(dialog);
  modalReturnFocus.delete(dialog);
  if (target && target.isConnected && !target.closest('[hidden]')) {
    const parentDialog = target.closest('dialog');
    if (!parentDialog || parentDialog.open) {
      window.setTimeout(() => {
        try {
          target.focus();
        } catch {
          // Ignore unfocusable element
        }
      }, 0);
    }
  }
}

export function setupModals() {
  document.addEventListener('click', (event) => {
    const closeBtn = event.target.closest('[data-close-modal]');
    if (closeBtn) {
      const id = closeBtn.getAttribute('data-close-modal');
      const dialog = id ? document.getElementById(id) : null;
      if (dialog && dialog.dataset.busy !== 'true') {
        closeModal(dialog);
      }
    }
  });

  const dialogs = document.querySelectorAll('dialog.modal');
  for (const dialog of dialogs) {
    dialog.addEventListener('close', () => {
      // Preserve the new focus target if the dialog has already reopened.
      if (!dialog.open) restoreModalFocus(dialog);
    });

    dialog.addEventListener('click', (event) => {
      if (event.target === dialog && dialog.dataset.busy !== 'true') {
        closeModal(dialog);
      }
    });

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
  }
}

/* ==========================================================================
   WCAG 2.2 AA / EAA Accessibility Controls (#modal-a11y)
   ========================================================================== */

function osPrefersMoreContrast() {
  return Boolean(
    typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-contrast: more)').matches
  );
}

export function applyA11yToDom() {
  const root = document.documentElement;
  const { contrast, textScale, reducedMotion, readingSpacing } = state.a11y;

  if (contrast === 'high') {
    root.setAttribute('data-contrast', 'high');
  } else if (contrast === 'standard') {
    root.setAttribute('data-contrast', 'standard');
  } else {
    root.removeAttribute('data-contrast');
  }

  if (textScale === '115' || textScale === '130') {
    root.setAttribute('data-text-scale', textScale);
  } else {
    root.removeAttribute('data-text-scale');
  }

  if (reducedMotion) {
    root.setAttribute('data-reduced-motion', 'true');
  } else {
    root.removeAttribute('data-reduced-motion');
  }

  if (readingSpacing) {
    root.setAttribute('data-reading-spacing', 'true');
  } else {
    root.removeAttribute('data-reading-spacing');
  }

  if (cDom.toggleA11yHighContrast) {
    cDom.toggleA11yHighContrast.checked =
      contrast === 'high' || (contrast === 'default' && osPrefersMoreContrast());
  }
  if (cDom.selectA11yTextScale) {
    cDom.selectA11yTextScale.value = textScale || '100';
  }
  if (cDom.toggleA11yReducedMotion) {
    cDom.toggleA11yReducedMotion.checked = Boolean(reducedMotion);
  }
  if (cDom.toggleA11yReadingSpacing) {
    cDom.toggleA11yReadingSpacing.checked = Boolean(readingSpacing);
  }
}

export function openA11yModal() {
  if (!cDom.modalA11y) return;
  applyA11yToDom();
  openModal(cDom.modalA11y);
  if (cDom.toggleA11yHighContrast) {
    cDom.toggleA11yHighContrast.focus();
  }
}

/* ==========================================================================
   Cookie Banner, GPC Auto-Honoring & Consent Modal
   ========================================================================== */

export function renderCookieBannerAndBadges() {
  const gpc = isGpcActive();
  const shouldShowBanner = Boolean(state.consent.loaded && !state.consent.has_choice && !gpc);

  if (cDom.cookieBanner) {
    cDom.cookieBanner.hidden = !shouldShowBanner;
  }
  document.body.classList.toggle('has-cookie-banner', shouldShowBanner);

  if (cDom.gpcBadgeAuth) cDom.gpcBadgeAuth.hidden = !gpc;
  if (cDom.gpcBadgeApp) cDom.gpcBadgeApp.hidden = !gpc;
}

function syncCookiePrefsModalControls() {
  const gpc = isGpcActive();
  if (cDom.cookiePrefsGpcNotice) {
    cDom.cookiePrefsGpcNotice.hidden = !gpc;
  }
  if (cDom.toggleConsentPreferences) {
    cDom.toggleConsentPreferences.checked = !gpc && Boolean(state.consent.preferences);
    cDom.toggleConsentPreferences.disabled = gpc;
  }
  if (cDom.toggleConsentExternalMedia) {
    cDom.toggleConsentExternalMedia.checked = !gpc && Boolean(state.consent.external_media);
    cDom.toggleConsentExternalMedia.disabled = gpc;
  }
  if (cDom.btnCookiePrefsAccept) {
    cDom.btnCookiePrefsAccept.disabled = gpc;
  }
}

export function openCookiePrefsModal({ returnFocusTo = null } = {}) {
  if (!cDom.modalCookiePrefs) return;
  syncCookiePrefsModalControls();
  openModal(cDom.modalCookiePrefs, { returnFocusTo });
  if (cDom.toggleConsentPreferences && !cDom.toggleConsentPreferences.disabled) {
    cDom.toggleConsentPreferences.focus();
  } else if (cDom.btnCookiePrefsSave) {
    cDom.btnCookiePrefsSave.focus();
  }
}

export async function applyConsentUpdate({ preferences, external_media }) {
  const gpc = isGpcActive();
  const requestedPrefs = gpc ? false : Boolean(preferences);
  const requestedMedia = gpc ? false : Boolean(external_media);

  let serverConsent = null;
  try {
    const res = await api.saveComplianceConsent({
      preferences: requestedPrefs,
      external_media: requestedMedia,
      locale: getLocale(),
    });
    serverConsent = res?.consent || null;
  } catch (err) {
    if (err.status && err.status >= 400 && err.status !== 404) {
      const msg =
        getLocale() === 'en'
          ? err.message || t('auth.connect_error')
          : api.localizeApiError(err, 'auth.connect_error');
      notify(msg, 'error');
      return;
    }
  }

  setConsent(
    serverConsent
      ? { ...serverConsent, loaded: true, has_choice: true }
      : {
          loaded: true,
          has_choice: true,
          preferences: requestedPrefs,
          external_media: requestedMedia,
          locale: getLocale(),
          updated_at: new Date().toISOString(),
        },
    { currentLocale: getLocale(), persistRuntime: true }
  );

  renderCookieBannerAndBadges();
  renderPrivacyDataStatus();

  if (typeof callbacks.onConsentVisualChange === 'function') {
    callbacks.onConsentVisualChange();
  }

  closeModal(cDom.modalCookiePrefs);
  announce(t('sr.consent_updated'));

  const effectivePrefs = isPreferencesStorageAllowed();
  const effectiveMedia = isExternalMediaAllowed();
  const toastKey =
    effectivePrefs && effectiveMedia
      ? 'cookie.accepted_toast'
      : !effectivePrefs && !effectiveMedia
        ? 'cookie.rejected_toast'
        : 'cookie.saved_toast';
  notify(t(toastKey), 'success');
}

export async function handleEnableExternalMediaClick() {
  if (isGpcActive()) {
    notify(t('media_gate.gpc_blocked_toast'), 'info');
    openCookiePrefsModal();
    return;
  }
  await applyConsentUpdate({
    preferences: state.consent.preferences,
    external_media: true,
  });
}

/* ==========================================================================
   Localized Legal Disclosures Center (#modal-legal)
   ========================================================================== */

function localizeCookieRow(item) {
  const name = String(item?.name || '');
  const lower = name.toLowerCase();
  const rawCat = String(item?.category || '').toLowerCase();

  let category = t('legal.cookie.cat_essential');
  if (rawCat.includes('pref') || rawCat.includes('functional')) {
    category = t('legal.cookie.cat_preferences');
  }

  let purpose = item?.purpose || '';
  let retention = item?.retention || '';

  if (lower === 'apfa_session') {
    purpose = t('legal.cookie.session_purpose');
    retention = t('legal.cookie.session_retention');
  } else if (lower === 'apfa_oauth_state') {
    purpose = t('legal.cookie.oauth_purpose');
    retention = t('legal.cookie.oauth_retention');
  } else if (lower === 'apfa_consent_id' || lower === 'apfa_consent') {
    purpose = t('legal.cookie.consent_purpose');
    retention = t('legal.cookie.consent_retention');
  } else if (lower.includes('localstorage')) {
    purpose = t('legal.cookie.localstorage_purpose');
    retention = t('legal.cookie.localstorage_retention');
  }

  return { name, category, purpose, retention };
}

function pqcStatus() {
  const pqc = state.legalNotice?.pqc;
  return typeof pqc?.enabled === 'boolean' ? pqc : null;
}

function pqcStorageDescription(pqc, legal) {
  if (!pqc.enabled) {
    return t(legal ? 'legal.privacy.pqc_disabled' : 'privacy_center.pqc_desc_disabled');
  }
  if (!pqc.migration_complete) return t('privacy_center.pqc_migration_incomplete');
  const modeKey = pqc.strict_mode
    ? 'legal.privacy.pqc_enabled_strict'
    : 'legal.privacy.pqc_enabled_hybrid';
  return t(legal ? modeKey : 'privacy_center.pqc_desc_enabled', { suite: pqc.algorithm_suite });
}

export function renderLegalModalDynamicContent() {
  const info = state.legalNotice || {};
  const showUnconfigured = info.operator_configured === false;

  if (cDom.legalOperatorUnconfiguredPrivacy) {
    cDom.legalOperatorUnconfiguredPrivacy.hidden = !showUnconfigured;
  }
  if (cDom.legalOperatorUnconfiguredImprint) {
    cDom.legalOperatorUnconfiguredImprint.hidden = !showUnconfigured;
  }

  // Live Resend email sub-processor disclosure
  if (cDom.legalSubprocessorText) {
    if (info.mail_subprocessor_enabled) {
      const provider = info.mail_subprocessor_name || 'Resend';
      const maxEntries = info.mail_retention_max_entries || 100;
      cDom.legalSubprocessorText.textContent = t('legal.privacy.subprocessor_enabled', {
        provider,
        maxEntries,
      });
    } else {
      cDom.legalSubprocessorText.textContent = t('legal.privacy.subprocessor_disabled');
    }
  }

  // Live Post-Quantum Encryption disclosure (NIST FIPS 203 ML-KEM-768 + X25519)
  const pqc = pqcStatus();
  if (cDom.legalPqcBlock) cDom.legalPqcBlock.hidden = !pqc;
  if (cDom.legalPqcText && pqc) {
    cDom.legalPqcText.textContent = pqcStorageDescription(pqc, true);
    if (pqc.outbound_tls_pq_kx) {
      cDom.legalPqcText.textContent += ' ' + t('legal.privacy.pqc_tls');
    }
  }
  if (cDom.legalPqcFpRow && cDom.legalPqcFingerprint) {
    const fp = pqc?.enabled && pqc.active_public_key_fingerprint ? String(pqc.active_public_key_fingerprint) : '';
    cDom.legalPqcFpRow.hidden = !fp;
    cDom.legalPqcFingerprint.textContent = fp;
  }

  // Cookie & Storage Inventory table
  if (cDom.legalCookieTbody) {
    cDom.legalCookieTbody.replaceChildren();
    const serverCookies = Array.isArray(info.cookies) ? [...info.cookies] : [];
    const hasLocalStorageRow = serverCookies.some(
      (c) => typeof c?.name === 'string' && c.name.toLowerCase().includes('localstorage')
    );

    const rows = serverCookies.length > 0
      ? serverCookies
      : [
          {
            name: 'apfa_session',
            category: 'necessary',
            purpose: t('legal.cookie.session_purpose'),
            retention: t('legal.cookie.session_retention'),
          },
          {
            name: 'apfa_oauth_state',
            category: 'necessary',
            purpose: t('legal.cookie.oauth_purpose'),
            retention: t('legal.cookie.oauth_retention'),
          },
          {
            name: 'apfa_consent_id',
            category: 'necessary',
            purpose: t('legal.cookie.consent_purpose'),
            retention: t('legal.cookie.consent_retention'),
          },
        ];

    if (!hasLocalStorageRow) {
      rows.push({
        name: 'localStorage (apfa_*)',
        category: 'preferences',
        purpose: t('legal.cookie.localstorage_purpose'),
        retention: t('legal.cookie.localstorage_retention'),
      });
    }

    for (const rawRow of rows) {
      const row = localizeCookieRow(rawRow);
      cDom.legalCookieTbody.appendChild(
        el(
          'tr',
          {},
          el('td', {}, el('code', { text: row.name })),
          el('td', { text: row.category }),
          el('td', { text: row.purpose }),
          el('td', { text: row.retention })
        )
      );
    }
  }

  // Impressum / Legal Notice details list
  if (cDom.legalOperatorDl) {
    cDom.legalOperatorDl.replaceChildren();
    const entries = [
      [t('legal.operator_label'), info.operator_name || '—'],
      [t('legal.address_label'), info.operator_address || '—'],
      [t('legal.contact_label'), info.contact_email || '—'],
    ];
    if (info.dpo_email) {
      entries.push([t('legal.dpo_label'), info.dpo_email]);
    }
    if (info.register_info) {
      entries.push([t('legal.register_label'), info.register_info]);
    }
    if (info.vat_id) {
      entries.push([t('legal.vat_label'), info.vat_id]);
    }
    entries.push([t('legal.jurisdiction_label'), info.jurisdiction || '—']);
    if (info.hosting_region) {
      entries.push([t('legal.hosting_region_label'), info.hosting_region]);
    }
    entries.push([
      t('legal.version_label'),
      info.privacy_policy_version || state.consent.policy_version || '2026-12-10',
    ]);
    entries.push([
      t('legal.consent_ttl_label'),
      t('legal.consent_ttl_value', { days: info.consent_ttl_days || state.consent.ttl_days || 180 }),
    ]);

    for (const [label, value] of entries) {
      cDom.legalOperatorDl.appendChild(el('dt', { text: label }));
      cDom.legalOperatorDl.appendChild(el('dd', { text: String(value) }));
    }
  }
}

export function selectLegalTab(tabName) {
  const normalized = tabName === 'impressum' ? 'imprint' : tabName;
  const valid = Object.hasOwn(cDom.legalPanels, normalized) ? normalized : 'privacy';
  activeLegalTab = valid;

  for (const btn of cDom.legalTabs) {
    const isSelected = btn.dataset.legalPanel === valid;
    btn.setAttribute('aria-selected', isSelected ? 'true' : 'false');
    btn.tabIndex = isSelected ? 0 : -1;
  }

  for (const [key, panel] of Object.entries(cDom.legalPanels)) {
    if (panel) {
      panel.hidden = key !== valid;
    }
  }
}

export function openLegalModal(tabName = 'privacy') {
  if (!cDom.modalLegal) return;
  renderLegalModalDynamicContent();
  selectLegalTab(tabName);
  openModal(cDom.modalLegal);
  const activeBtn = cDom.legalTabs.find((b) => b.dataset.legalPanel === activeLegalTab);
  if (activeBtn) activeBtn.focus();
}

export async function refreshLegalNoticeForLocale(locale = getLocale()) {
  try {
    const notice = await api.getLegalNotice(locale);
    if (notice && typeof notice === 'object') {
      setLegalNotice(notice);
      renderLegalModalDynamicContent();
      renderPrivacyDataStatus();
    }
  } catch {
    // Keep last loaded legal notice on transient failure
  }
}

/* ==========================================================================
   Privacy & My Data Center (#modal-privacy-data) — GDPR Arts. 15, 17, 20
   ========================================================================== */

export function renderPrivacyDataStatus() {
  const prefsOn = isPreferencesStorageAllowed();
  const mediaOn = isExternalMediaAllowed();
  const gpc = isGpcActive();

  if (cDom.privacyStatusPrefs) {
    cDom.privacyStatusPrefs.textContent = t(
      prefsOn ? 'privacy_center.pref_status_on' : 'privacy_center.pref_status_off'
    );
    cDom.privacyStatusPrefs.className = prefsOn
      ? 'status-badge status-badge--on-track'
      : 'status-badge status-badge--neutral';
  }
  if (cDom.privacyStatusMedia) {
    cDom.privacyStatusMedia.textContent = t(
      mediaOn ? 'privacy_center.media_status_on' : 'privacy_center.media_status_off'
    );
    cDom.privacyStatusMedia.className = mediaOn
      ? 'status-badge status-badge--on-track'
      : 'status-badge status-badge--neutral';
  }
  if (cDom.privacyDataGpcBadge) {
    cDom.privacyDataGpcBadge.hidden = !gpc;
  }

  const pqc = pqcStatus();
  if (cDom.privacyPqcSection) cDom.privacyPqcSection.hidden = !pqc;
  if (cDom.formExportPqc) cDom.formExportPqc.hidden = !pqc?.encrypted_export_available;
  if (cDom.privacyPqcModeBadge) {
    if (pqc?.enabled) {
      cDom.privacyPqcModeBadge.textContent = t(
        pqc.strict_mode ? 'privacy_center.pqc_mode_strict' : 'privacy_center.pqc_mode_hybrid'
      );
      cDom.privacyPqcModeBadge.className = 'status-badge status-badge--shield';
    } else {
      cDom.privacyPqcModeBadge.textContent = t('privacy_center.pqc_mode_disabled');
      cDom.privacyPqcModeBadge.className = 'status-badge status-badge--neutral';
    }
  }
  if (cDom.privacyPqcGroupBadge) {
    cDom.privacyPqcGroupBadge.hidden = !(
      pqc?.enabled && pqc.migration_complete && pqc.group_key_isolation && pqc.crypto_shredding_enabled
    );
  }
  if (cDom.privacyPqcTlsBadge) {
    cDom.privacyPqcTlsBadge.hidden = !pqc?.outbound_tls_pq_kx;
  }
  if (cDom.privacyPqcDesc && pqc) {
    cDom.privacyPqcDesc.textContent = pqcStorageDescription(pqc, false);
  }
  if (cDom.privacyPqcFpRow && cDom.privacyPqcFingerprint) {
    const fp = pqc?.enabled && pqc.active_public_key_fingerprint ? String(pqc.active_public_key_fingerprint) : '';
    cDom.privacyPqcFpRow.hidden = !fp;
    cDom.privacyPqcFingerprint.textContent = fp;
  }
}

function syncEraseAccountButtonState() {
  if (!cDom.btnConfirmEraseAccount || !cDom.inputEraseAccountConfirm || !cDom.inputEraseAccountAck) {
    return;
  }
  const exactMatch = cDom.inputEraseAccountConfirm.value.trim() === 'DELETE MY ACCOUNT';
  const acked = Boolean(cDom.inputEraseAccountAck.checked);
  cDom.btnConfirmEraseAccount.disabled = !(exactMatch && acked);
}

function clearPqcExportError() {
  if (cDom.pqcExportError) {
    cDom.pqcExportError.textContent = '';
    cDom.pqcExportError.hidden = true;
  }
  for (const input of [cDom.inputExportPqcPassphrase, cDom.inputExportPqcPubkey]) {
    if (!input) continue;
    input.removeAttribute('aria-invalid');
    if (input.getAttribute('aria-describedby') === 'pqc-export-error') {
      input.removeAttribute('aria-describedby');
    }
  }
}

function setPqcExportError(message, targetInput = null) {
  clearPqcExportError();
  if (cDom.pqcExportError) {
    cDom.pqcExportError.textContent = message;
    cDom.pqcExportError.hidden = false;
  }
  if (targetInput) {
    targetInput.setAttribute('aria-invalid', 'true');
    targetInput.setAttribute('aria-describedby', 'pqc-export-error');
    targetInput.focus();
  }
}

let pendingPqcExport = null;

function resetPqcExportForm() {
  pendingPqcExport?.abort();
  if (cDom.inputExportPqcPassphrase) cDom.inputExportPqcPassphrase.value = '';
  if (cDom.inputExportPqcPubkey) cDom.inputExportPqcPubkey.value = '';
  if (cDom.pqcAdvancedDetails) cDom.pqcAdvancedDetails.open = false;
  clearPqcExportError();
}

export function openPrivacyDataModal() {
  if (!cDom.modalPrivacyData) return;
  renderPrivacyDataStatus();
  resetPqcExportForm();
  if (cDom.inputEraseAccountConfirm) cDom.inputEraseAccountConfirm.value = '';
  if (cDom.inputEraseAccountAck) cDom.inputEraseAccountAck.checked = false;
  syncEraseAccountButtonState();
  openModal(cDom.modalPrivacyData);
  if (cDom.btnExportMyData) cDom.btnExportMyData.focus();
}

async function handleExportMyData() {
  if (!cDom.btnExportMyData) return;
  cDom.btnExportMyData.disabled = true;
  cDom.btnExportMyData.textContent = t('privacy_center.exporting');

  try {
    const data = await api.exportMyData();
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'apresentforall-data-export.json';
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    notify(t('privacy_center.export_success'), 'success');
  } catch (err) {
    const msg =
      getLocale() === 'en'
        ? err.message || t('privacy_center.export_error')
        : api.localizeApiError(err, 'privacy_center.export_error');
    notify(msg, 'error');
  } finally {
    cDom.btnExportMyData.disabled = false;
    cDom.btnExportMyData.textContent = t('privacy_center.export_btn');
  }
}

async function handleExportMyDataEncrypted() {
  if (!cDom.btnExportMyDataPqc || pendingPqcExport) return;
  clearPqcExportError();
  const pubkey = cDom.pqcAdvancedDetails?.open ? cDom.inputExportPqcPubkey.value.trim() : '';
  const passphrase = cDom.inputExportPqcPassphrase?.value || '';

  if (pubkey && passphrase) {
    const msg = t('privacy_center.pqc_export_both_error');
    setPqcExportError(msg, cDom.inputExportPqcPassphrase);
    notify(msg, 'error');
    return;
  }
  // Match Rust char counts. HTML maxlength silently truncates pasted credentials
  // by UTF-16 code unit, which can make a downloaded backup unrecoverable.
  const validLength = /^.{12,256}$/su.test(passphrase);
  if (!pubkey && (!validLength || !passphrase.trim())) {
    const msg = t('privacy_center.pqc_passphrase_length_error');
    setPqcExportError(msg, cDom.inputExportPqcPassphrase);
    notify(msg, 'error');
    return;
  }

  pendingPqcExport = new AbortController();
  const { signal } = pendingPqcExport;
  cDom.inputExportPqcPassphrase.value = '';
  cDom.btnExportMyDataPqc.disabled = true;
  cDom.btnExportMyDataPqc.textContent = t('privacy_center.pqc_exporting');

  try {
    const payload = pubkey
      ? { mode: 'recipient_public_key', recipient_public_key_b64: pubkey }
      : { mode: 'passphrase', passphrase };
    const bundle = await api.exportMyDataEncrypted(payload, signal);
    if (signal.aborted || !cDom.modalPrivacyData.open) return;
    if (
      bundle?.format !== 'apfa-pqc-export-v1' ||
      bundle.mode !== payload.mode ||
      !bundle.ciphertext_b64 ||
      (pubkey ? bundle.recipient_public_key_b64 !== pubkey : !bundle.passphrase_wrap)
    ) {
      throw new Error(t('privacy_center.pqc_export_error'));
    }
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'apresentforall-data-export.pqc.json';
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    notify(t('privacy_center.pqc_export_success'), 'success');
    announce(t('privacy_center.pqc_export_success'));
  } catch (err) {
    if (signal.aborted || !cDom.modalPrivacyData.open) return;
    const msg =
      getLocale() === 'en'
        ? err.message || t('privacy_center.pqc_export_error')
        : api.localizeApiError(err, 'privacy_center.pqc_export_error');
    setPqcExportError(msg, pubkey ? cDom.inputExportPqcPubkey : cDom.inputExportPqcPassphrase);
    notify(msg, 'error');
  } finally {
    pendingPqcExport = null;
    cDom.btnExportMyDataPqc.disabled = false;
    cDom.btnExportMyDataPqc.textContent = t('privacy_center.pqc_export_btn');
  }
}

async function handleEraseMyAccount() {
  if (!cDom.inputEraseAccountConfirm || !cDom.inputEraseAccountAck || !cDom.btnConfirmEraseAccount) {
    return;
  }
  if (
    cDom.inputEraseAccountConfirm.value.trim() !== 'DELETE MY ACCOUNT' ||
    !cDom.inputEraseAccountAck.checked
  ) {
    return;
  }

  cDom.btnConfirmEraseAccount.disabled = true;
  cDom.btnConfirmEraseAccount.textContent = t('privacy_center.deleting');

  try {
    await api.eraseMyAccount('DELETE MY ACCOUNT');
    closeModal(cDom.modalPrivacyData);
    resetState({ clearAllStorage: true });
    applyA11yToDom();
    renderCookieBannerAndBadges();
    if (typeof callbacks.onAccountErased === 'function') {
      callbacks.onAccountErased();
    }
    notify(t('privacy_center.delete_success'), 'info');
  } catch (err) {
    const msg =
      getLocale() === 'en'
        ? err.message || t('privacy_center.delete_error')
        : api.localizeApiError(err, 'privacy_center.delete_error');
    notify(msg, 'error');
    syncEraseAccountButtonState();
  } finally {
    cDom.btnConfirmEraseAccount.textContent = t('privacy_center.delete_btn');
  }
}

/* ==========================================================================
   Initial Compliance & Consent Bootstrap + Event Binding
   ========================================================================== */

export async function loadComplianceAndConsent() {
  const [noticeRes, consentRes] = await Promise.all([
    api.getLegalNotice().catch(() => api.getPqcStatus().catch(() => null)),
    api.getComplianceConsent().catch(() => null),
  ]);

  if (noticeRes && typeof noticeRes === 'object') {
    setLegalNotice(noticeRes);
  }

  const serverConsent =
    consentRes?.consent && typeof consentRes.consent === 'object' ? consentRes.consent : null;

  if (serverConsent) {
    setConsent({ ...serverConsent, loaded: true }, { persistRuntime: false });
  } else {
    setConsent(
      { loaded: true, has_choice: false, preferences: false, external_media: false },
      { persistRuntime: false }
    );
  }

  // Hydrate optional localStorage preferences ONLY when preferences consent is granted
  const hydrated = hydrateConsentedPreferences();
  const initialLocale = detectInitialLocale(hydrated.locale || serverConsent?.locale || null);
  setLocale(initialLocale, { announce: false, notifyListeners: false });

  // If detected locale differs from legal notice locale, refresh legal notice cleanly
  if (noticeRes && noticeRes.locale && noticeRes.locale !== initialLocale) {
    refreshLegalNoticeForLocale(initialLocale);
  }

  applyA11yToDom();
  renderCookieBannerAndBadges();
  renderLegalModalDynamicContent();
  renderPrivacyDataStatus();
}

export function bindComplianceEvents({ onConsentVisualChange, onAccountErased } = {}) {
  callbacks.onConsentVisualChange = onConsentVisualChange || null;
  callbacks.onAccountErased = onAccountErased || null;
  setAnnouncer(announce);

  // Language switchers (#lang-select-auth, #lang-select-app)
  document.addEventListener('change', (event) => {
    const select = event.target.closest('[data-locale-select]');
    if (!select) return;
    const nextLocale = setLocale(select.value, { announce: true, notifyListeners: true });
    persistLocalePreference(nextLocale);
    refreshLegalNoticeForLocale(nextLocale);
  });

  // Global keyboard shortcut: Alt+A opens Accessibility Settings
  document.addEventListener('keydown', (event) => {
    if (event.altKey && !event.ctrlKey && !event.metaKey && event.key.toLowerCase() === 'a') {
      event.preventDefault();
      openA11yModal();
    }
  });

  // Global click delegation for Legal links, Cookie Settings, Accessibility, Privacy Data Center, External Media Gate
  document.addEventListener('click', (event) => {
    const legalBtn = event.target.closest('[data-open-legal]');
    if (legalBtn) {
      openLegalModal(legalBtn.getAttribute('data-open-legal') || 'privacy');
      return;
    }

    const actionEl = event.target.closest('[data-action]');
    if (!actionEl) return;
    const action = actionEl.dataset.action;
    if (action === 'open-a11y') {
      openA11yModal();
    } else if (action === 'open-cookie-prefs') {
      openCookiePrefsModal({ returnFocusTo: actionEl });
    } else if (action === 'open-privacy-data') {
      openPrivacyDataModal();
    } else if (action === 'enable-external-media') {
      handleEnableExternalMediaClick();
    }
  });

  // Cookie banner equal-prominence actions
  if (cDom.btnCookieReject) {
    cDom.btnCookieReject.addEventListener('click', () => {
      applyConsentUpdate({ preferences: false, external_media: false });
    });
  }
  if (cDom.btnCookieCustomize) {
    cDom.btnCookieCustomize.addEventListener('click', () => {
      openCookiePrefsModal({ returnFocusTo: cDom.btnCookieCustomize });
    });
  }
  if (cDom.btnCookieAccept) {
    cDom.btnCookieAccept.addEventListener('click', () => {
      applyConsentUpdate({ preferences: true, external_media: true });
    });
  }

  // Cookie preferences modal actions
  if (cDom.formCookiePrefs) {
    cDom.formCookiePrefs.addEventListener('submit', (event) => {
      event.preventDefault();
      applyConsentUpdate({
        preferences: Boolean(cDom.toggleConsentPreferences?.checked),
        external_media: Boolean(cDom.toggleConsentExternalMedia?.checked),
      });
    });
  }
  if (cDom.btnCookiePrefsReject) {
    cDom.btnCookiePrefsReject.addEventListener('click', () => {
      applyConsentUpdate({ preferences: false, external_media: false });
    });
  }
  if (cDom.btnCookiePrefsAccept) {
    cDom.btnCookiePrefsAccept.addEventListener('click', () => {
      applyConsentUpdate({ preferences: true, external_media: true });
    });
  }

  // Legal modal tab switching + RTL-aware keyboard arrows
  cDom.legalTabs.forEach((tabBtn, idx) => {
    tabBtn.addEventListener('click', () => {
      selectLegalTab(tabBtn.dataset.legalPanel || 'privacy');
    });
    tabBtn.addEventListener('keydown', (event) => {
      const rtl = isRtl();
      let nextIdx = null;
      if (event.key === 'ArrowRight') {
        nextIdx = rtl
          ? (idx - 1 + cDom.legalTabs.length) % cDom.legalTabs.length
          : (idx + 1) % cDom.legalTabs.length;
      } else if (event.key === 'ArrowLeft') {
        nextIdx = rtl
          ? (idx + 1) % cDom.legalTabs.length
          : (idx - 1 + cDom.legalTabs.length) % cDom.legalTabs.length;
      } else if (event.key === 'Home') {
        nextIdx = 0;
      } else if (event.key === 'End') {
        nextIdx = cDom.legalTabs.length - 1;
      }
      if (nextIdx !== null) {
        event.preventDefault();
        const target = cDom.legalTabs[nextIdx];
        selectLegalTab(target.dataset.legalPanel || 'privacy');
        target.focus();
      }
    });
  });

  // Privacy & My Data Center actions
  if (cDom.btnExportMyData) {
    cDom.btnExportMyData.addEventListener('click', handleExportMyData);
  }
  if (cDom.formExportPqc) {
    cDom.formExportPqc.addEventListener('submit', (event) => {
      event.preventDefault();
      handleExportMyDataEncrypted();
    });
  } else if (cDom.btnExportMyDataPqc) {
    cDom.btnExportMyDataPqc.addEventListener('click', handleExportMyDataEncrypted);
  }
  if (cDom.inputExportPqcPassphrase) {
    cDom.inputExportPqcPassphrase.addEventListener('input', clearPqcExportError);
  }
  if (cDom.inputExportPqcPubkey) {
    cDom.inputExportPqcPubkey.addEventListener('input', clearPqcExportError);
  }
  if (cDom.modalPrivacyData) {
    cDom.modalPrivacyData.addEventListener('close', () => {
      // A delayed close event can arrive after this dialog was reopened.
      if (!cDom.modalPrivacyData.open) resetPqcExportForm();
    });
  }
  if (cDom.inputEraseAccountConfirm) {
    cDom.inputEraseAccountConfirm.addEventListener('input', syncEraseAccountButtonState);
  }
  if (cDom.inputEraseAccountAck) {
    cDom.inputEraseAccountAck.addEventListener('change', syncEraseAccountButtonState);
  }
  if (cDom.btnConfirmEraseAccount) {
    cDom.btnConfirmEraseAccount.addEventListener('click', handleEraseMyAccount);
  }

  // Accessibility controls
  if (cDom.toggleA11yHighContrast) {
    cDom.toggleA11yHighContrast.addEventListener('change', () => {
      setA11yPreference({
        contrast: cDom.toggleA11yHighContrast.checked ? 'high' : 'standard',
      });
      applyA11yToDom();
      announce(t('sr.a11y_updated'));
    });
  }
  if (cDom.selectA11yTextScale) {
    cDom.selectA11yTextScale.addEventListener('change', () => {
      setA11yPreference({ textScale: cDom.selectA11yTextScale.value || '100' });
      applyA11yToDom();
      announce(t('sr.a11y_updated'));
    });
  }
  if (cDom.toggleA11yReducedMotion) {
    cDom.toggleA11yReducedMotion.addEventListener('change', () => {
      setA11yPreference({ reducedMotion: Boolean(cDom.toggleA11yReducedMotion.checked) });
      applyA11yToDom();
      announce(t('sr.a11y_updated'));
    });
  }
  if (cDom.toggleA11yReadingSpacing) {
    cDom.toggleA11yReadingSpacing.addEventListener('change', () => {
      setA11yPreference({ readingSpacing: Boolean(cDom.toggleA11yReadingSpacing.checked) });
      applyA11yToDom();
      announce(t('sr.a11y_updated'));
    });
  }
  if (cDom.btnA11yReset) {
    cDom.btnA11yReset.addEventListener('click', () => {
      resetA11yPreferences();
      applyA11yToDom();
      announce(t('sr.a11y_updated'));
    });
  }
}
