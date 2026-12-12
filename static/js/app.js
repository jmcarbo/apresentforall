/**
 * Application Controller — A Present For All
 * Connects REST API, state store, and XSS-safe DOM components.
 */

import * as api from './api.js';
import { readWishTransfer } from './wish_transfer.js';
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
  buyingCost,
  getBuyingCounts,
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
  formatCurrencyCodeLabel,
  centsToInputValue,
  parsePriceToCents,
  sanitizeHttpUrl,
  normalizePastedStoreUrl,
  truncateWishText,
  canLoadImageUrl,
  buildExternalMediaPlaceholder,
  populateAvatar,
  populateAvatarPreview,
  buildFamilyAvatar,
  familyPeople,
  prepareAvatarBlob,
  buildMyWishlistCard,
  buildOtherPresentCard,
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
  buildMailActivityList,
  formatMailEventLabel,
  buildInviteQuickPicks,
  getLocalizedMissingActionCopy,
  buildStatusMissingActions,
  buildStatusGauges,
  buildStatusSubgroupChart,
  buildStatusSubgroupsGrid,
  buildStatusKpiGrid,
  normalizeBudgetStatus,
} from './components.js';
import {
  t,
  tp,
  isRtl,
  getLocale,
  formatNumber,
  formatList,
  formatDate,
  formatDateTime,
  onLocaleChange,
} from './i18n/index.js';
import {
  announce,
  announceAssertive,
  notify,
  openModal,
  closeModal,
  setModalReturnFocus,
  setupModals,
  loadComplianceAndConsent,
  bindComplianceEvents,
  renderCookieBannerAndBadges,
  renderLegalModalDynamicContent,
  renderPrivacyDataStatus,
} from './compliance.js';
import {
  LIST_TOOLBAR_MIN_ITEMS,
  buildListEmptyMatch,
  buildListGroupSection,
  compareLocalizedText,
  destroyListToolbar,
  getPriceTierMeta,
  isListToolbarDefault,
  matchesSearchTokens,
  partitionItemsByGroup,
  prepareListToolbarState,
  resetListToolbarState,
  syncListToolbar,
  tokenizeSearchQuery,
} from './list_tools.js';
import {
  closeGlobalSearch,
  initGlobalSearch,
  openGlobalSearch,
  refreshGlobalSearchLocale,
  resetGlobalSearchState,
  updateGlobalSearchTriggerVisibility,
} from './search.js';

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
  btnUserProfileAvatar: document.getElementById('btn-user-profile-avatar'),
  userAvatar: document.getElementById('user-profile-avatar'),
  userName: document.getElementById('user-profile-name'),
  btnLogout: document.getElementById('btn-logout'),

  emptyGroupsView: document.getElementById('empty-groups-view'),
  btnEmptyCreateGroup: document.getElementById('btn-empty-create-group'),
  btnEmptyJoinGroup: document.getElementById('btn-empty-join-group'),
  btnEmptyImportGroup: document.getElementById('btn-empty-import-group'),
  workspaceView: document.getElementById('workspace-view'),

  activeGroupName: document.getElementById('active-group-name'),
  activeGroupCurrency: document.getElementById('active-group-currency'),
  activeGroupRoleBadge: document.getElementById('active-group-role-badge'),
  activeGroupPqcBadge: document.getElementById('active-group-pqc-badge'),
  activeGroupPqcFp: document.getElementById('active-group-pqc-fp'),
  activeGroupPqcSr: document.getElementById('active-group-pqc-sr'),
  btnEditGroup: document.getElementById('btn-edit-group'),
  btnGroupBarExport: document.getElementById('btn-group-bar-export'),
  btnGroupBarExportLabel: document.getElementById('btn-group-bar-export-label'),
  btnGroupBarImport: document.getElementById('btn-group-bar-import'),
  activeGroupDesc: document.getElementById('active-group-desc'),
  groupMembersList: document.getElementById('group-members-list'),
  groupInviteCode: document.getElementById('group-invite-code'),
  btnCopyInvite: document.getElementById('btn-copy-invite'),
  btnEmailInvite: document.getElementById('btn-email-invite'),

  tabs: Array.from(document.querySelectorAll('.workspace-tabs [role="tab"]')),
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

  toolbarMyWishlist: document.getElementById('toolbar-my-wishlist'),
  toolbarMySubgroupWishlist: document.getElementById('toolbar-my-subgroup-wishlist'),
  toolbarOthersWishlists: document.getElementById('toolbar-others-wishlists'),
  toolbarBudgetSubgroups: document.getElementById('toolbar-budget-subgroups'),
  toolbarMyBuying: document.getElementById('toolbar-my-buying'),
  toolbarSubgroups: document.getElementById('toolbar-subgroups'),
  toolbarPeople: document.getElementById('toolbar-people'),
  toolbarStatusMissing: document.getElementById('toolbar-status-missing'),
  toolbarStatusSubgroups: document.getElementById('toolbar-status-subgroups'),
  toolbarMailActivity: document.getElementById('toolbar-mail-activity'),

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
  presentPriceCurrencyNote: document.getElementById('present-price-currency-note'),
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
  pendingMembersMailHint: document.getElementById('pending-members-mail-hint'),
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

  groupTransferSection: document.getElementById('group-transfer-section'),
  groupTransferNonAdminNote: document.getElementById('group-transfer-non-admin-note'),
  btnExportGroup: document.getElementById('btn-export-group'),
  btnExportGroupLabel: document.getElementById('btn-export-group-label'),
  btnImportGroup: document.getElementById('btn-import-group'),

  modalImportGroup: document.getElementById('modal-import-group'),
  modalImportHeader: document.getElementById('modal-import-header'),
  btnImportClose: document.getElementById('btn-import-close'),
  formImportGroup: document.getElementById('form-import-group'),
  importFormSteps: document.getElementById('import-form-steps'),
  importDropzone: document.getElementById('import-dropzone'),
  inputImportFile: document.getElementById('input-import-file'),
  btnImportChooseFile: document.getElementById('btn-import-choose-file'),
  btnImportChooseFileLabel: document.getElementById('btn-import-choose-file-label'),
  importDropzoneSpecs: document.getElementById('import-dropzone-specs'),
  importFileError: document.getElementById('import-file-error'),
  importFilePreview: document.getElementById('import-file-preview'),
  importPreviewFilename: document.getElementById('import-preview-filename'),
  importPreviewFilesize: document.getElementById('import-preview-filesize'),
  importPreviewSchema: document.getElementById('import-preview-schema'),
  btnImportClearFile: document.getElementById('btn-import-clear-file'),
  importPreviewGroupName: document.getElementById('import-preview-group-name'),
  importPreviewCurrency: document.getElementById('import-preview-currency'),
  importPreviewExportedAt: document.getElementById('import-preview-exported-at'),
  importPreviewGroupDesc: document.getElementById('import-preview-group-desc'),
  importPreviewStats: document.getElementById('import-preview-stats'),
  importPreviewMinorsNote: document.getElementById('import-preview-minors-note'),

  importStepDestination: document.getElementById('import-step-destination'),
  cardImportDestNew: document.getElementById('card-import-dest-new'),
  radioImportDestNew: document.getElementById('radio-import-dest-new'),
  cardImportDestExisting: document.getElementById('card-import-dest-existing'),
  radioImportDestExisting: document.getElementById('radio-import-dest-existing'),
  importDestExistingHint: document.getElementById('import-dest-existing-hint'),
  importDestNewPanel: document.getElementById('import-dest-new-panel'),
  inputImportNewName: document.getElementById('input-import-new-name'),
  btnImportResetNewName: document.getElementById('btn-import-reset-new-name'),
  inputImportNewNameError: document.getElementById('input-import-new-name-error'),
  selectImportNewCurrency: document.getElementById('select-import-new-currency'),
  inputImportNewDesc: document.getElementById('input-import-new-desc'),

  importDestExistingPanel: document.getElementById('import-dest-existing-panel'),
  selectImportTargetGroup: document.getElementById('select-import-target-group'),
  selectImportNameStrategy: document.getElementById('select-import-name-strategy'),
  fieldImportExistingCustomName: document.getElementById('field-import-existing-custom-name'),
  inputImportExistingCustomName: document.getElementById('input-import-existing-custom-name'),
  inputImportExistingCustomNameError: document.getElementById('input-import-existing-custom-name-error'),
  fieldImportUnregisteredStrategy: document.getElementById('field-import-unregistered-strategy'),
  selectImportUnregisteredStrategy: document.getElementById('select-import-unregistered-strategy'),

  importStepMode: document.getElementById('import-step-mode'),
  cardImportModeMerge: document.getElementById('card-import-mode-merge'),
  radioImportModeMerge: document.getElementById('radio-import-mode-merge'),
  cardImportModeReplace: document.getElementById('card-import-mode-replace'),
  radioImportModeReplace: document.getElementById('radio-import-mode-replace'),
  importWipeCreatorOnlyHint: document.getElementById('import-wipe-creator-only-hint'),
  importWipeDangerPanel: document.getElementById('import-wipe-danger-panel'),
  importWipeWarningTitle: document.getElementById('import-wipe-warning-title'),
  importWipeExpectedName: document.getElementById('import-wipe-expected-name'),
  inputImportWipeConfirm: document.getElementById('input-import-wipe-confirm'),
  inputImportWipeAck: document.getElementById('input-import-wipe-ack'),

  importSubmitError: document.getElementById('import-submit-error'),
  importResultPanel: document.getElementById('import-result-panel'),
  importResultTitle: document.getElementById('import-result-title'),
  importResultStats: document.getElementById('import-result-stats'),
  importResultWarnings: document.getElementById('import-result-warnings'),
  importResultWarningsList: document.getElementById('import-result-warnings-list'),
  btnImportCancel: document.getElementById('btn-import-cancel'),
  btnSubmitImport: document.getElementById('btn-submit-import'),
  btnImportDone: document.getElementById('btn-import-done'),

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
  editPriceCurrencyNote: document.getElementById('edit-price-currency-note'),
  fieldEditPresentTarget: document.getElementById('field-edit-present-target'),
  editPresentTarget: document.getElementById('edit-present-target'),
  editPresentTargetHint: document.getElementById('edit-present-target-hint'),
  editPresentImageUrl: document.getElementById('edit-present-image-url'),
  editImagePreview: document.getElementById('edit-image-preview'),
  previewEditImageBox: document.getElementById('preview-edit-image-box'),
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
  targetPriceCurrencyNote: document.getElementById('target-price-currency-note'),
  inputTargetPresentImageUrl: document.getElementById('input-target-present-image-url'),
  targetImagePreview: document.getElementById('target-image-preview'),
  previewTargetImageBox: document.getElementById('preview-target-image-box'),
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
  personAvatarPreview: document.getElementById('person-avatar-preview'),
  inputPersonAvatarFile: document.getElementById('input-person-avatar-file'),
  btnPersonAvatarChoose: document.getElementById('btn-person-avatar-choose'),
  btnPersonAvatarChooseLabel: document.getElementById('btn-person-avatar-choose-label'),
  btnPersonAvatarRemove: document.getElementById('btn-person-avatar-remove'),
  personAvatarStatus: document.getElementById('person-avatar-status'),
  personAvatarError: document.getElementById('person-avatar-error'),
  inputPersonName: document.getElementById('input-person-name'),
  inputPersonIsMinor: document.getElementById('input-person-is-minor'),
  fieldPersonParentalConsent: document.getElementById('field-person-parental-consent'),
  inputPersonParentalConsent: document.getElementById('input-person-parental-consent'),
  inputPersonEmail: document.getElementById('input-person-email'),
  hintPersonEmail: document.getElementById('hint-person-email'),
  inputPersonNotes: document.getElementById('input-person-notes'),
  selectPersonSubgroup: document.getElementById('select-person-subgroup'),
  btnSavePerson: document.getElementById('btn-save-person'),

  modalAvatar: document.getElementById('modal-avatar'),
  formAvatar: document.getElementById('form-avatar'),
  modalAvatarTitle: document.getElementById('modal-avatar-title'),
  modalAvatarSubtitle: document.getElementById('modal-avatar-subtitle'),
  avatarPrivacyNote: document.querySelector('#modal-avatar .avatar-privacy-note__text'),
  avatarModalPreview: document.getElementById('avatar-modal-preview'),
  avatarModalPersonName: document.getElementById('avatar-modal-person-name'),
  avatarModalSourcePill: document.getElementById('avatar-modal-source-pill'),
  avatarModalContextNote: document.getElementById('avatar-modal-context-note'),
  btnAvatarRemoveSelfGroup: document.getElementById('btn-avatar-remove-self-group'),
  avatarDropzone: document.getElementById('avatar-dropzone'),
  inputAvatarFile: document.getElementById('input-avatar-file'),
  btnAvatarChooseFile: document.getElementById('btn-avatar-choose-file'),
  btnAvatarChooseFileLabel: document.getElementById('btn-avatar-choose-file-label'),
  avatarModalStatus: document.getElementById('avatar-modal-status'),
  avatarModalError: document.getElementById('avatar-modal-error'),
  btnAvatarRemove: document.getElementById('btn-avatar-remove'),
  btnAvatarSave: document.getElementById('btn-avatar-save'),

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
  prefGrouping: document.getElementById('pref-grouping'),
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

function createWishFormState() {
  return {
    seq: 0,
    lastAutoUrls: new Set(),
    sourceUrl: '',
    dirty: new Set(),
    autoFilled: new Set(),
    controller: null,
    hasSharedPhoto: false,
  };
}

const wishFormState = {
  composer: createWishFormState(),
  edit: createWishFormState(),
  target: createWishFormState(),
};
let workspaceLoadSeq = 0;
let coordinationLoadSeq = 0;
let groupStatusLoadSeq = 0;

function setFetchButtonBusy(btn, busy) {
  if (!btn) return;
  if (busy) {
    btn.setAttribute('aria-disabled', 'true');
    btn.setAttribute('aria-busy', 'true');
  } else {
    btn.removeAttribute('aria-disabled');
    btn.removeAttribute('aria-busy');
    btn.disabled = false;
  }
}

function abortWishFormExtraction(kind) {
  const st = wishFormState[kind];
  if (!st) return;
  st.seq += 1;
  if (st.controller) {
    try {
      st.controller.abort();
    } catch {
      // Ignore abort errors
    }
    st.controller = null;
  }
  const btn =
    kind === 'edit'
      ? dom.btnEditFetchUrl
      : kind === 'target'
        ? dom.btnTargetFetchUrl
        : dom.btnFetchUrl;
  setFetchButtonBusy(btn, false);
}

/* ==========================================================================
   Status & Auth Error Helpers
   ========================================================================== */

function formatApiErrorToast(err, fallbackKey) {
  return getLocale() === 'en'
    ? err?.message || t(fallbackKey)
    : api.localizeApiError(err, fallbackKey);
}

function setFetchStatus(container, mode, message) {
  if (!container) return;
  container.replaceChildren();
  container.className = 'fetch-status';
  container.setAttribute('role', mode === 'error' ? 'alert' : 'status');
  if (!message) return;

  if (mode === 'loading') {
    container.appendChild(el('span', { className: 'spinner', 'aria-hidden': 'true' }));
    container.appendChild(el('span', { text: message }));
  } else {
    container.classList.add('fetch-status--callout');
    if (mode === 'success') {
      container.classList.add('fetch-status--success');
      container.appendChild(svgIcon('check-circle', 16));
    } else if (mode === 'warning') {
      container.classList.add('fetch-status--warning');
      container.appendChild(svgIcon('alert-circle', 16));
    } else if (mode === 'error') {
      container.classList.add('fetch-status--error');
      container.appendChild(svgIcon('alert-triangle', 16));
    }
    container.appendChild(el('span', { text: message }));
  }
}

function syncAriaDescribedBy(inputEl, id, include) {
  if (!inputEl || !id) return;
  const current = (inputEl.getAttribute('aria-describedby') || '')
    .split(/\s+/)
    .filter(Boolean);
  const next = include
    ? Array.from(new Set([...current, id]))
    : current.filter((token) => token !== id);
  if (next.length > 0) {
    inputEl.setAttribute('aria-describedby', next.join(' '));
  } else {
    inputEl.removeAttribute('aria-describedby');
  }
}

function setPriceCurrencyNote(container, message, inputEl = null) {
  if (!container) return;
  container.replaceChildren();
  if (!message) {
    container.hidden = true;
    syncAriaDescribedBy(inputEl, container.id, false);
    return;
  }
  container.appendChild(svgIcon('alert-circle', 14));
  container.appendChild(el('span', { text: message }));
  container.hidden = false;
  syncAriaDescribedBy(inputEl, container.id, true);
}

const AUTH_ERROR_KEY_MAP = Object.freeze({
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
  return Object.hasOwn(AUTH_ERROR_KEY_MAP, normalized)
    ? t(AUTH_ERROR_KEY_MAP[normalized])
    : t('auth.error.generic');
}

function updateImagePreview(
  wrapper,
  box,
  rawUrl,
  emptyLabelKey = 'composer.preview_placeholder',
  altTitle = ''
) {
  if (!box) return;
  box.replaceChildren();
  box.className = 'composer-preview__box';

  const safeUrl = sanitizeHttpUrl(rawUrl);
  if (!safeUrl) {
    if (wrapper) {
      wrapper.classList.add('composer-preview--empty');
      wrapper.classList.remove('composer-preview--error');
    }
    box.appendChild(el('span', { text: t(emptyLabelKey) }));
    return;
  }

  if (wrapper) {
    wrapper.classList.remove('composer-preview--empty', 'composer-preview--error');
  }

  // Strictly enforce GDPR/ePrivacy/GPC external media consent before creating any remote <img>.
  if (!canLoadImageUrl(safeUrl)) {
    const compact = Boolean(wrapper && wrapper.classList.contains('modal-image-preview'));
    if (!compact) {
      box.classList.add('composer-preview__box--gated');
    }
    box.appendChild(buildExternalMediaPlaceholder(safeUrl, { compact }));
    return;
  }

  box.classList.add('composer-preview__box--filled');

  const img = el('img', {
    className: 'composer-preview__img',
    alt: altTitle ? `${t('composer.preview_alt')}: ${altTitle}` : t('composer.preview_alt'),
    referrerpolicy: 'no-referrer',
    src: safeUrl,
  });

  const showLoadError = () => {
    if (!img.isConnected) return;
    if (wrapper) {
      wrapper.classList.remove('composer-preview--empty');
      wrapper.classList.add('composer-preview--error');
    }
    const errText = t('composer.preview_error');
    box.replaceChildren(el('span', { text: errText }));
    box.className = 'composer-preview__box';
    announce(errText);
  };

  img.addEventListener('error', showLoadError);
  img.addEventListener('load', () => {
    if (!img.isConnected) return;
    if (img.naturalWidth <= 2 || img.naturalHeight <= 2) {
      showLoadError();
    }
  });
  box.appendChild(img);
}

function updateComposerImagePreview(rawUrl) {
  updateImagePreview(
    dom.composerPreview,
    dom.previewPresentImageBox,
    rawUrl,
    'composer.preview_placeholder',
    dom.inputPresentName?.value.trim() || ''
  );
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
   Group-Specific Modal Cleanup
   ========================================================================== */

function setupAppModalHooks() {
  if (dom.modalDeleteGroup) {
    dom.modalDeleteGroup.addEventListener('close', () => {
      resetDeleteGroupModalState();
    });
  }
  if (dom.modalImportGroup) {
    dom.modalImportGroup.addEventListener('cancel', (event) => {
      if (importModalState.submitting) {
        event.preventDefault();
      }
    });
    dom.modalImportGroup.addEventListener('close', () => {
      resetImportGroupModalState();
    });
  }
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
    dom.authInviteBannerText.textContent = t('auth.invite_banner', { code });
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
  const displayName = state.user.name || state.user.email || t('app.member_fallback');
  dom.userName.textContent = displayName;
  if (dom.btnUserProfileAvatar) {
    const label = t('avatar.header_trigger_aria_named', { name: displayName });
    dom.btnUserProfileAvatar.setAttribute('aria-label', label);
    dom.btnUserProfileAvatar.setAttribute('title', label);
  }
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

  const isCreator = isActiveGroupCreator();
  const isAdmin = isActiveGroupAdmin();

  if (dom.activeGroupRoleBadge) {
    if (isCreator) {
      dom.activeGroupRoleBadge.textContent = t('role.creator');
      dom.activeGroupRoleBadge.className = 'role-badge role-badge--creator';
      dom.activeGroupRoleBadge.hidden = false;
    } else if (isAdmin) {
      dom.activeGroupRoleBadge.textContent = t('role.admin');
      dom.activeGroupRoleBadge.className = 'role-badge role-badge--admin';
      dom.activeGroupRoleBadge.hidden = false;
    } else {
      dom.activeGroupRoleBadge.textContent = '';
      dom.activeGroupRoleBadge.hidden = true;
    }
  }

  if (dom.activeGroupPqcBadge) {
    const fp = detail?.pqc_key_fingerprint ? String(detail.pqc_key_fingerprint) : '';
    const kid = detail?.pqc_key_id ? String(detail.pqc_key_id) : '';
    if (fp && state.legalNotice?.pqc?.migration_complete) {
      const hexPart = fp.startsWith('sha256:') ? fp.slice(7) : fp;
      const shortFp = hexPart.length > 12 ? `${hexPart.slice(0, 12)}…` : hexPart;
      if (dom.activeGroupPqcFp) {
        dom.activeGroupPqcFp.textContent = shortFp;
      }
      const tooltipText = t('group_bar.pqc_isolated_tooltip', {
        kid: kid || 'pqc',
        fp,
      });
      dom.activeGroupPqcBadge.title = tooltipText;
      if (dom.activeGroupPqcSr) {
        dom.activeGroupPqcSr.textContent = ` — ${tooltipText}`;
      }
      dom.activeGroupPqcBadge.hidden = false;
    } else {
      if (dom.activeGroupPqcFp) {
        dom.activeGroupPqcFp.textContent = '';
      }
      if (dom.activeGroupPqcSr) {
        dom.activeGroupPqcSr.textContent = '';
      }
      dom.activeGroupPqcBadge.removeAttribute('title');
      dom.activeGroupPqcBadge.hidden = true;
    }
  }

  if (dom.btnEditGroup) {
    dom.btnEditGroup.hidden = !isAdmin;
  }
  if (dom.btnGroupBarExport) {
    dom.btnGroupBarExport.hidden = !isAdmin;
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
        text: tp('group_bar.member', group.member_count),
      })
    );
  }
}

function getTabDisplayLabel(tabKey) {
  switch (tabKey) {
    case 'others-wishlists':
      return t('tabs.others.label');
    case 'my-buying':
      return t('tabs.buying.label');
    case 'people-families':
      return t('tabs.people.label');
    case 'group-status':
      return t('tabs.status.label');
    default:
      return t('tabs.my_wishlist.label');
  }
}

function renderTabNavigation() {
  const availableOthers = getAvailableOthersCount();
  const { total: myBuyingTotal } = getBuyingCounts();
  const myTotalWishes = state.myWishlist.length + state.mySubgroupWishlist.length;
  const totalPeople = getTotalPeopleCount();
  const missingActionsCount = getMissingActionsCount();

  dom.badgeMyWishlist.textContent = formatNumber(myTotalWishes);
  dom.badgeOthersAvailable.replaceChildren(
    el('span', { className: 'tab-badge__num', text: formatNumber(availableOthers) }),
    el('span', {
      className: 'tab-badge__suffix',
      text: ` ${tp('tabs.others.open_suffix', availableOthers)}`,
    })
  );
  dom.badgeOthersAvailable.setAttribute(
    'aria-label',
    tp('tabs.others.open_badge', availableOthers)
  );
  dom.badgeMyBuying.textContent = formatNumber(myBuyingTotal);
  if (dom.badgePeopleFamilies) {
    dom.badgePeopleFamilies.textContent = formatNumber(totalPeople);
  }
  if (dom.badgeGroupStatus) {
    dom.badgeGroupStatus.classList.remove('tab-badge--attention', 'tab-badge--ready');
    dom.badgeGroupStatus.replaceChildren();
    if (!state.groupStatus) {
      if (state.groupStatusError) {
        dom.badgeGroupStatus.classList.add('tab-badge--attention');
        dom.badgeGroupStatus.textContent = '!';
        dom.badgeGroupStatus.setAttribute('aria-label', t('status.error_title'));
      } else {
        dom.badgeGroupStatus.textContent = '—';
        dom.badgeGroupStatus.setAttribute('aria-label', t('tabs.status.label'));
      }
    } else if (missingActionsCount > 0) {
      dom.badgeGroupStatus.classList.add('tab-badge--attention');
      dom.badgeGroupStatus.appendChild(
        el('span', { className: 'tab-badge__num', text: formatNumber(missingActionsCount) })
      );
      dom.badgeGroupStatus.appendChild(
        el('span', {
          className: 'tab-badge__suffix',
          text: ` ${t('tabs.status.badge_todo_suffix')}`,
        })
      );
      dom.badgeGroupStatus.setAttribute(
        'aria-label',
        tp('tabs.status.badge_todo_aria', missingActionsCount, {
          count: formatNumber(missingActionsCount),
        })
      );
    } else {
      dom.badgeGroupStatus.classList.add('tab-badge--ready');
      dom.badgeGroupStatus.appendChild(el('span', { className: 'tab-badge__num', text: '✓' }));
      dom.badgeGroupStatus.appendChild(
        el('span', {
          className: 'tab-badge__suffix',
          text: ` ${t('tabs.status.badge_ready')}`,
        })
      );
      dom.badgeGroupStatus.setAttribute('aria-label', t('tabs.status.badge_ready_aria'));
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
  dom.btnAddPresent.textContent =
    targetVal === 'self' ? t('composer.submit') : t('admin.add_wish_btn');
}

// A fresh object per opening distinguishes even two edits of the same wish.
let editModalTargetState = null;

function resolvePresentTargetValue(present, found = null) {
  const myUserId = state.user?.id ? String(state.user.id) : '';
  const kind = String(present?.target_kind || '').trim().toLowerCase();
  const id = present?.target_id != null ? String(present.target_id) : '';

  if (kind === 'subgroup' && id) {
    return `subgroup:${id}`;
  }
  if (kind === 'managed_person' && id) {
    return `person:${id}`;
  }
  if (kind === 'account_user' && id) {
    return id === myUserId ? 'self' : `user:${id}`;
  }

  // Fallback for legacy payloads without target_kind/target_id
  const mySgId = getMySubgroup()?.id || state.mySubgroup?.id;
  if (found?.source === 'my_subgroup' && mySgId) {
    return `subgroup:${mySgId}`;
  }
  const recipientId = present?.recipient_id != null ? String(present.recipient_id) : '';
  if (recipientId && recipientId !== myUserId) {
    return `user:${recipientId}`;
  }
  return 'self';
}

function resolveTargetCleanLabel(targetVal, fallbackLabel = '') {
  if (!targetVal || targetVal === 'self') {
    return t('composer.target_self');
  }
  if (targetVal.startsWith('subgroup:')) {
    const sgId = targetVal.slice('subgroup:'.length);
    const sg = getSubgroups().find((s) => String(s.id) === sgId);
    return sg?.name || fallbackLabel || t('people.family_fallback');
  }
  if (targetVal.startsWith('person:')) {
    const pId = targetVal.slice('person:'.length);
    const person = getManagedPersons().find((mp) => String(mp.id) === pId);
    return person?.name || fallbackLabel || t('people.person_fallback');
  }
  if (targetVal.startsWith('user:')) {
    const uId = targetVal.slice('user:'.length);
    const member = getMembers().find((m) => String(m.id) === uId);
    return member?.name || fallbackLabel || t('app.member_fallback');
  }
  return fallbackLabel || t('composer.target_self');
}

function encodeTargetValueToApiPayload(targetVal) {
  const myUserId = state.user?.id ? String(state.user.id) : '';
  if (!targetVal || targetVal === 'self') {
    return myUserId ? { kind: 'account_user', id: myUserId } : null;
  }
  if (targetVal.startsWith('subgroup:')) {
    const id = targetVal.slice('subgroup:'.length);
    return id ? { kind: 'subgroup', id } : null;
  }
  if (targetVal.startsWith('person:')) {
    const id = targetVal.slice('person:'.length);
    return id ? { kind: 'managed_person', id } : null;
  }
  if (targetVal.startsWith('user:')) {
    const id = targetVal.slice('user:'.length);
    return id ? { kind: 'account_user', id } : null;
  }
  return null;
}

function populateWishTargetSelect(
  selectEl,
  {
    selectedValue = 'self',
    fallbackLabel = '',
    allowOtherSubgroups = true,
    includeFallbackOption = false,
  } = {}
) {
  const mySg = getMySubgroup();
  const allSubgroups = getSubgroups();
  const managedPersons = getManagedPersons();
  const isAdmin = isActiveGroupAdmin();
  const myUserId = state.user?.id ? String(state.user.id) : '';
  const otherMembers = isAdmin
    ? getMembers().filter((m) => String(m.id) !== myUserId)
    : [];

  const visibleSubgroups =
    isAdmin || allowOtherSubgroups
      ? allSubgroups
      : allSubgroups.filter((sg) => Boolean(mySg && String(sg.id) === String(mySg.id)));

  selectEl.replaceChildren();
  selectEl.appendChild(el('option', { value: 'self', text: t('composer.target_self') }));

  const validValues = new Set(['self']);

  if (visibleSubgroups.length > 0) {
    const sgGroup = el('optgroup', { label: t('admin.composer_group_subgroups') });
    for (const sg of visibleSubgroups) {
      const val = `subgroup:${sg.id}`;
      const isMine = Boolean(mySg && String(mySg.id) === String(sg.id));
      sgGroup.appendChild(
        el('option', {
          value: val,
          text: isMine ? t('composer.target_family', { name: sg.name }) : sg.name,
        })
      );
      validValues.add(val);
    }
    selectEl.appendChild(sgGroup);
  }

  if (managedPersons.length > 0) {
    const mpGroup = el('optgroup', { label: t('admin.composer_group_managed') });
    for (const person of managedPersons) {
      const val = `person:${person.id}`;
      mpGroup.appendChild(
        el('option', { value: val, text: person.name || t('people.person_fallback') })
      );
      validValues.add(val);
    }
    selectEl.appendChild(mpGroup);
  }

  if (isAdmin && otherMembers.length > 0) {
    const memberGroup = el('optgroup', { label: t('admin.composer_group_members') });
    for (const member of otherMembers) {
      const val = `user:${member.id}`;
      memberGroup.appendChild(
        el('option', { value: val, text: member.name || t('app.member_fallback') })
      );
      validValues.add(val);
    }
    selectEl.appendChild(memberGroup);
  }

  if (includeFallbackOption && selectedValue && !validValues.has(selectedValue)) {
    const fallbackGroup = el('optgroup', {
      label: t('modal.edit_present.target_current_group'),
    });
    fallbackGroup.appendChild(
      el('option', {
        value: selectedValue,
        text: resolveTargetCleanLabel(selectedValue, fallbackLabel),
      })
    );
    selectEl.insertBefore(fallbackGroup, selectEl.firstChild);
    validValues.add(selectedValue);
  }

  selectEl.value = validValues.has(selectedValue) ? selectedValue : 'self';
  return validValues;
}

function renderComposerTargetSelector() {
  if (!dom.selectPresentTarget) return;
  const prevVal = dom.selectPresentTarget.value || 'self';
  const validValues = populateWishTargetSelect(dom.selectPresentTarget, {
    selectedValue: prevVal,
    allowOtherSubgroups: true,
    includeFallbackOption: false,
  });

  const hasExtraTargets = validValues.size > 1;
  if (hasExtraTargets) {
    if (dom.fieldPresentTarget) dom.fieldPresentTarget.hidden = false;
    if (dom.composerMetaRow) dom.composerMetaRow.classList.remove('composer-meta-row--single');
  } else {
    dom.selectPresentTarget.value = 'self';
    if (dom.fieldPresentTarget) dom.fieldPresentTarget.hidden = true;
    if (dom.composerMetaRow) dom.composerMetaRow.classList.add('composer-meta-row--single');
  }

  syncComposerSubmitButtonLabel();
}

/**
 * Updates the Edit Wish modal's recipient hint strictly from target selection state
 * (`selectedValue !== initialValue`). NEVER inspects claim or purchase fields so the
 * Surprise Shield holds unconditionally across all roles and views.
 */
function syncEditPresentTargetHint() {
  if (!editModalTargetState || !dom.editPresentTargetHint || !dom.editPresentTarget) return;
  const currentVal = dom.editPresentTarget.value || 'self';
  const isMoving = currentVal !== editModalTargetState.initialValue;
  const message = !isMoving
    ? t('modal.edit_present.target_hint')
    : currentVal === 'self'
      ? t('modal.edit_present.target_moving_self_hint')
      : t('modal.edit_present.target_moving_hint', {
          target: resolveTargetCleanLabel(currentVal, editModalTargetState.fallbackLabel),
        });
  const desiredState = isMoving ? 'moving' : 'default';

  // Skip no-op DOM mutations on this role="status" live region so screen readers never
  // receive duplicate or spurious announcements on modal open or unchanged state.
  if (
    dom.editPresentTargetHint.dataset.hintState === desiredState &&
    dom.editPresentTargetHint.textContent === message
  ) {
    return;
  }

  dom.editPresentTargetHint.dataset.hintState = desiredState;
  dom.editPresentTargetHint.replaceChildren();
  if (!isMoving) {
    dom.editPresentTargetHint.classList.remove('edit-target-hint--moving');
    dom.editPresentTargetHint.textContent = message;
    return;
  }

  dom.editPresentTargetHint.classList.add('edit-target-hint--moving');
  dom.editPresentTargetHint.appendChild(svgIcon('alert-circle', 14));
  dom.editPresentTargetHint.appendChild(el('span', { text: message }));
}

function renderEditPresentTargetSelector({ preserveSelection = false } = {}) {
  if (!editModalTargetState || !dom.editPresentTarget || !dom.fieldEditPresentTarget) return;
  const desiredVal = preserveSelection
    ? dom.editPresentTarget.value || editModalTargetState.initialValue
    : editModalTargetState.initialValue;
  const validValues = populateWishTargetSelect(dom.editPresentTarget, {
    selectedValue: desiredVal,
    fallbackLabel: editModalTargetState.fallbackLabel,
    allowOtherSubgroups: editModalTargetState.allowOtherSubgroups,
    includeFallbackOption: true,
  });

  // Ensure the initial target stays selectable even when preserveSelection switched away
  if (
    preserveSelection &&
    editModalTargetState.initialValue &&
    !validValues.has(editModalTargetState.initialValue)
  ) {
    const fallbackGroup = el('optgroup', {
      label: t('modal.edit_present.target_current_group'),
    });
    fallbackGroup.appendChild(
      el('option', {
        value: editModalTargetState.initialValue,
        text: resolveTargetCleanLabel(
          editModalTargetState.initialValue,
          editModalTargetState.fallbackLabel
        ),
      })
    );
    dom.editPresentTarget.insertBefore(fallbackGroup, dom.editPresentTarget.firstChild);
    validValues.add(editModalTargetState.initialValue);
    dom.editPresentTarget.value = desiredVal;
  }

  dom.fieldEditPresentTarget.hidden = validValues.size <= 1;
  syncEditPresentTargetHint();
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
      dom.surpriseShieldTitle.textContent = t('shield.title');
    }
    if (dom.surpriseShieldText) {
      dom.surpriseShieldText.textContent = t('shield.text');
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
      dom.surpriseShieldTitle.textContent = t('admin.banner_revealed_title');
    }
    if (dom.surpriseShieldText) {
      dom.surpriseShieldText.textContent = t('admin.banner_revealed_text');
    }
    if (dom.surpriseShieldSummary) {
      const allOwn = [...state.myWishlist, ...state.mySubgroupWishlist];
      if (allOwn.length > 0) {
        const claimedCount = allOwn.filter((p) =>
          Boolean(p.claimed_by_name || p.claimed_by_id || p.purchased === true)
        ).length;
        const purchasedCount = allOwn.filter((p) => p.purchased === true).length;
        const availableCount = allOwn.length - claimedCount;
        dom.surpriseShieldSummary.textContent = t('admin.banner_summary', {
          claimed: claimedCount,
          purchased: purchasedCount,
          available: availableCount,
        });
      } else {
        dom.surpriseShieldSummary.textContent = t('admin.banner_summary_empty');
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
          el('span', { text: t('admin.btn_hide_bought') })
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
      dom.surpriseShieldTitle.textContent = t('shield.title');
    }
    if (dom.surpriseShieldText) {
      dom.surpriseShieldText.textContent = t('shield.text');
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
          el('span', { text: t('admin.btn_unhide_bought') })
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
      dom.mySubgroupShieldPill.appendChild(el('span', { text: t('admin.subgroup_revealed_badge') }));
    } else {
      dom.mySubgroupShieldPill.className = 'shield-pill';
      dom.mySubgroupShieldPill.appendChild(svgIcon('shield', 14));
      dom.mySubgroupShieldPill.appendChild(el('span', { text: t('shield.title') }));
    }
  }
}

function sortPresentsByMode(list, sortBy, { statusRankFn = null, priceFn = null } = {}) {
  const copy = [...list];
  const nameOf = (item) => String(item.present?.name ?? item.name ?? '');
  const priceOf = (item) => {
    const p = item.present ?? item;
    const price = priceFn ? priceFn(p) : p.price_cents;
    return Number.isFinite(price) ? price : null;
  };
  const timeOf = (item) => {
    const p = item.present ?? item;
    return Date.parse(p.updated_at || p.created_at || '') || 0;
  };

  if (sortBy === 'name_asc') {
    copy.sort((a, b) => compareLocalizedText(nameOf(a), nameOf(b)));
  } else if (sortBy === 'price_asc') {
    copy.sort((a, b) => {
      const pa = priceOf(a);
      const pb = priceOf(b);
      if (pa === null && pb === null) return compareLocalizedText(nameOf(a), nameOf(b));
      if (pa === null) return 1;
      if (pb === null) return -1;
      return pa - pb || compareLocalizedText(nameOf(a), nameOf(b));
    });
  } else if (sortBy === 'price_desc') {
    copy.sort((a, b) => {
      const pa = priceOf(a);
      const pb = priceOf(b);
      if (pa === null && pb === null) return compareLocalizedText(nameOf(a), nameOf(b));
      if (pa === null) return 1;
      if (pb === null) return -1;
      return pb - pa || compareLocalizedText(nameOf(a), nameOf(b));
    });
  } else if (sortBy === 'newest') {
    copy.sort((a, b) => timeOf(b) - timeOf(a) || compareLocalizedText(nameOf(a), nameOf(b)));
  } else if (sortBy === 'available_first' && typeof statusRankFn === 'function') {
    copy.sort((a, b) => statusRankFn(a) - statusRankFn(b) || compareLocalizedText(nameOf(a), nameOf(b)));
  }
  return copy;
}

function renderBlindWishlistCollection({
  surface,
  presents,
  toolbarEl,
  gridEl,
  currency,
  revealOwnClaims,
  emptyNode,
  searchLabel = t('list_tools.search_wishes_label'),
  searchPlaceholder = t('list_tools.search_wishes_placeholder'),
  onChange,
}) {
  const tbState = state.listToolbars[surface];
  const total = presents.length;

  const groupOptions = [
    { value: 'none', label: t('list_tools.group_none') },
    { value: 'price_tier', label: t('list_tools.group_price_tier') },
    { value: 'link_status', label: t('list_tools.group_link_status') },
  ];
  const facetDefs = [
    {
      key: 'price',
      label: t('list_tools.facet_price'),
      options: [
        { value: 'all', label: t('list_tools.opt_all') },
        { value: 'priced', label: t('list_tools.opt_priced') },
        { value: 'unpriced', label: t('list_tools.opt_unpriced') },
      ],
    },
    {
      key: 'link',
      label: t('list_tools.facet_link'),
      options: [
        { value: 'all', label: t('list_tools.opt_all') },
        { value: 'with_link', label: t('list_tools.opt_with_link') },
        { value: 'no_link', label: t('list_tools.opt_no_link') },
      ],
    },
  ];
  const sortOptions = [
    { value: 'newest', label: t('list_tools.sort_newest') },
    { value: 'name_asc', label: t('list_tools.sort_name_asc') },
    { value: 'price_asc', label: t('list_tools.sort_price_asc') },
    { value: 'price_desc', label: t('list_tools.sort_price_desc') },
  ];

  // Auto-reset filters before filtering when total < 3 so hidden filters never trap the user
  prepareListToolbarState(tbState, surface, total, facetDefs, groupOptions);

  if (total === 0) {
    syncListToolbar(
      toolbarEl,
      {
        surface,
        totalItems: 0,
        matchedItems: 0,
        searchPlaceholder,
        searchLabel,
        groupOptions: [],
        facetDefs: [],
        sortOptions: [],
        onChange,
      },
      tbState
    );
    gridEl.className = '';
    gridEl.replaceChildren(emptyNode);
    return;
  }

  // Strictly Surprise-Shield-safe filtering: ZERO claim/buyer facets or text fields!
  const tokens = tokenizeSearchQuery(tbState.query);
  const priceFacet = tbState.facets.price || 'all';
  const linkFacet = tbState.facets.link || 'all';

  let filtered = presents.filter((p) => {
    if (!matchesSearchTokens([p.name, p.description, p.url], tokens)) return false;
    const hasPrice = typeof p.price_cents === 'number' && Number.isFinite(p.price_cents);
    if (priceFacet === 'priced' && !hasPrice) return false;
    if (priceFacet === 'unpriced' && hasPrice) return false;
    const hasLink = Boolean(sanitizeHttpUrl(p.url));
    if (linkFacet === 'with_link' && !hasLink) return false;
    if (linkFacet === 'no_link' && hasLink) return false;
    return true;
  });

  filtered = sortPresentsByMode(filtered, tbState.sortBy);

  syncListToolbar(
    toolbarEl,
    {
      surface,
      totalItems: total,
      matchedItems: filtered.length,
      searchPlaceholder,
      searchLabel,
      groupOptions,
      facetDefs,
      sortOptions,
      onChange,
    },
    tbState
  );

  gridEl.replaceChildren();
  if (filtered.length === 0) {
    gridEl.className = '';
    gridEl.appendChild(
      buildListEmptyMatch({
        onReset: () => {
          resetListToolbarState(tbState, surface);
          onChange();
          toolbarEl?.querySelector('[data-toolbar-role="search"]')?.focus();
        },
      })
    );
    return;
  }

  if (tbState.groupBy !== 'none') {
    gridEl.className = 'presents-grid is-grouped';
    const groups = partitionItemsByGroup(filtered, (p) => {
      if (tbState.groupBy === 'price_tier') {
        return getPriceTierMeta(p.price_cents, currency);
      }
      const hasLink = Boolean(sanitizeHttpUrl(p.url));
      return hasLink
        ? { key: 'with_link', label: t('list_tools.opt_with_link'), order: 0 }
        : { key: 'no_link', label: t('list_tools.opt_no_link'), order: 1 };
    });
    for (const grp of groups) {
      gridEl.appendChild(
        buildListGroupSection({
          label: grp.label,
          count: grp.items.length,
          bodyClassName: 'presents-grid',
          children: grp.items.map((present) =>
            buildMyWishlistCard(present, currency, { revealOwnClaims })
          ),
        })
      );
    }
  } else {
    gridEl.className = 'presents-grid';
    for (const present of filtered) {
      gridEl.appendChild(buildMyWishlistCard(present, currency, { revealOwnClaims }));
    }
  }
}

function renderMyWishlist() {
  const currency = getActiveCurrency();
  const revealOwnClaims = canRevealOwnClaims();
  renderSurpriseShieldBanner();
  renderComposerTargetSelector();

  const count = state.myWishlist.length;
  dom.myWishlistCount.textContent = tp('my_wishlist.count', count);

  renderBlindWishlistCollection({
    surface: 'my-wishlist',
    presents: state.myWishlist,
    toolbarEl: dom.toolbarMyWishlist,
    gridEl: dom.myWishlistGrid,
    currency,
    revealOwnClaims,
    searchLabel: t('list_tools.search_my_wishes_label'),
    emptyNode: buildEmptyState({
      icon: 'gift',
      title: t('my_wishlist.empty_title'),
      text: t('my_wishlist.empty_text'),
    }),
    onChange: renderMyWishlist,
  });

  // Shared Subgroup Wishes (Surprise-Shielded by default, or Admin-revealed)
  const mySg = getMySubgroup();
  const sgPresents = state.mySubgroupWishlist;
  if (dom.mySubgroupWishlistSection && mySg && sgPresents.length > 0) {
    dom.mySubgroupWishlistSection.hidden = false;
    if (dom.mySubgroupWishlistTitle) {
      dom.mySubgroupWishlistTitle.textContent = t('my_wishlist.shared_heading', { name: mySg.name });
    }
    if (dom.mySubgroupWishlistCount) {
      dom.mySubgroupWishlistCount.textContent = tp('my_wishlist.count', sgPresents.length);
    }
    renderBlindWishlistCollection({
      surface: 'my-subgroup-wishlist',
      presents: sgPresents,
      toolbarEl: dom.toolbarMySubgroupWishlist,
      gridEl: dom.mySubgroupWishlistGrid,
      currency,
      revealOwnClaims,
      searchLabel: t('list_tools.search_shared_wishes_label'),
      emptyNode: document.createTextNode(''),
      onChange: renderMyWishlist,
    });
  } else if (dom.mySubgroupWishlistSection) {
    dom.mySubgroupWishlistSection.hidden = true;
    prepareListToolbarState(state.listToolbars['my-subgroup-wishlist'], 'my-subgroup-wishlist', 0);
    if (dom.toolbarMySubgroupWishlist) {
      syncListToolbar(
        dom.toolbarMySubgroupWishlist,
        {
          surface: 'my-subgroup-wishlist',
          totalItems: 0,
          matchedItems: 0,
          searchPlaceholder: '',
          searchLabel: '',
          groupOptions: [],
          facetDefs: [],
          sortOptions: [],
          onChange: renderMyWishlist,
        },
        state.listToolbars['my-subgroup-wishlist']
      );
    }
    if (dom.mySubgroupWishlistGrid) {
      dom.mySubgroupWishlistGrid.replaceChildren();
    }
  }
}

function classifyOtherPresentStatus(p) {
  if (p.claimed_by_me && p.purchased) return 'purchased';
  if (p.claimed_by_me) return 'claimed_by_me';
  if (p.claimed_by_id || p.claimed_by_name) {
    return p.purchased ? 'purchased' : 'claimed_by_other';
  }
  return 'available';
}

function renderOthersWishlists() {
  const currency = getActiveCurrency();
  const isAdmin = isActiveGroupAdmin();
  const viewerId = state.user?.id ? String(state.user.id) : '';
  const viewerSubgroupId = getMySubgroup()?.id ? String(getMySubgroup().id) : '';
  const subgroups = getVisibleOtherSubgroups();
  const managedPersons = state.othersManagedPersons;
  const members = state.othersWishlists;
  const available = getAvailableOthersCount();
  const total = getTotalOthersPresentsCount();
  const totalRecipients = subgroups.length + managedPersons.length + members.length;
  const surface = 'others-wishlists';
  const tbState = state.listToolbars[surface];

  dom.othersSummary.textContent =
    total === 0 ? '' : tp('others.summary', total, { available, total });

  dom.memberFilterBar.replaceChildren();
  dom.othersContainer.replaceChildren();

  if (totalRecipients === 0) {
    dom.memberFilterBar.hidden = true;
    setSelectedMemberId('all');
    prepareListToolbarState(tbState, surface, 0);
    syncListToolbar(
      dom.toolbarOthersWishlists,
      {
        surface,
        totalItems: 0,
        matchedItems: 0,
        searchPlaceholder: t('list_tools.search_others_placeholder'),
        searchLabel: t('list_tools.search_others_label'),
        groupOptions: [],
        facetDefs: [],
        sortOptions: [],
        onChange: renderOthersWishlists,
      },
      tbState
    );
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

  const subgroupMap = new Map(getSubgroups().map((s) => [String(s.id), s.name]));
  const hasFamilies = getSubgroups().length > 0;

  // Build unified recipient options for the toolbar facet (replaces duplicate #member-filter-bar when toolbar is visible)
  const recipientOptions = [{ value: 'all', label: t('list_tools.opt_all_recipients') }];
  for (const entry of subgroups) {
    const sg = entry.subgroup || entry;
    if (sg?.id) {
      recipientOptions.push({
        value: `subgroup:${sg.id}`,
        label: sg.name || t('people.family_fallback'),
      });
    }
  }
  for (const entry of managedPersons) {
    const person = entry.person || entry;
    if (person?.id) {
      recipientOptions.push({
        value: `person:${person.id}`,
        label: person.name || t('people.person_fallback'),
      });
    }
  }
  for (const entry of members) {
    if (entry.user?.id) {
      recipientOptions.push({
        value: String(entry.user.id),
        label: entry.user.name || t('app.member_fallback'),
      });
    }
  }

  const groupOptions = [
    { value: 'recipient', label: t('list_tools.group_recipient') },
    ...(hasFamilies ? [{ value: 'family', label: t('list_tools.group_family') }] : []),
    { value: 'status', label: t('list_tools.group_status') },
    { value: 'none', label: t('list_tools.group_none') },
  ];

  const facetDefs = [
    ...(totalRecipients >= 2
      ? [
          {
            key: 'recipient',
            label: t('list_tools.facet_recipient'),
            options: recipientOptions,
          },
        ]
      : []),
    {
      key: 'status',
      label: t('search.status_label'),
      options: [
        { value: 'all', label: t('list_tools.opt_all') },
        { value: 'available', label: t('search.status_available') },
        { value: 'joinable', label: t('shared.open') },
        { value: 'claimed_by_me', label: t('search.status_claimed_me') },
        { value: 'claimed_by_other', label: t('search.status_claimed_other') },
        { value: 'purchased', label: t('search.status_purchased') },
      ],
    },
    {
      key: 'recipientType',
      label: t('list_tools.facet_recipient_type'),
      options: [
        { value: 'all', label: t('list_tools.opt_all') },
        { value: 'member', label: t('list_tools.opt_people_signed_in') },
        { value: 'managed_person', label: t('list_tools.opt_people_nologin') },
        { value: 'subgroup', label: t('search.entity_subgroup') },
      ],
    },
    {
      key: 'price',
      label: t('list_tools.facet_price'),
      options: [
        { value: 'all', label: t('list_tools.opt_all') },
        { value: 'priced', label: t('list_tools.opt_priced') },
        { value: 'unpriced', label: t('list_tools.opt_unpriced') },
      ],
    },
  ];

  const toolbarVisible = total >= LIST_TOOLBAR_MIN_ITEMS;
  const wasToolbarVisible = Boolean(
    dom.toolbarOthersWishlists && !dom.toolbarOthersWishlists.hidden
  );
  const wasNonDefaultBeforePrepare = !isListToolbarDefault(tbState, surface);
  prepareListToolbarState(tbState, surface, total, facetDefs, groupOptions);

  const validRecipientValues = new Set(
    (facetDefs.find((f) => f.key === 'recipient')?.options || []).map((o) => o.value)
  );

  let filter = 'all';
  if (toolbarVisible) {
    // Toolbar owns recipient faceting — hide #member-filter-bar to eliminate double-toolbar clutter.
    // Preserve an active pill selection when transitioning from 2 -> 3 wishes.
    dom.memberFilterBar.hidden = true;
    if (
      (tbState.facets.recipient || 'all') === 'all' &&
      state.selectedMemberId &&
      state.selectedMemberId !== 'all' &&
      validRecipientValues.has(state.selectedMemberId)
    ) {
      tbState.facets.recipient = state.selectedMemberId;
    }
    filter = tbState.facets.recipient || 'all';
    state.selectedMemberId = filter;
  } else if (totalRecipients >= 2) {
    // If wishes just dropped below 3 (toolbar was visible) and auto-reset ran, clear stale selectedMemberId too.
    if (wasToolbarVisible && wasNonDefaultBeforePrepare) {
      state.selectedMemberId = 'all';
    }
    if (state.selectedMemberId !== 'all' && !validRecipientValues.has(state.selectedMemberId)) {
      state.selectedMemberId = 'all';
    }
    dom.memberFilterBar.hidden = false;
    filter = state.selectedMemberId || 'all';
    dom.memberFilterBar.appendChild(
      buildMemberFilterPills({ subgroups, managedPersons, members, group: state.activeGroupDetail }, filter)
    );
  } else {
    dom.memberFilterBar.hidden = true;
    setSelectedMemberId('all');
    filter = 'all';
  }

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

  // Build annotated flat list of wishes across visible recipients for unified search/facets/grouping
  const allEntries = [];
  for (const entry of visibleSubgroups) {
    const sg = entry.subgroup || entry;
    const sgId = sg?.id ? String(sg.id) : '';
    const presents = Array.isArray(entry.presents) ? entry.presents : [];
    for (const p of presents) {
      allEntries.push({
        present: p,
        recipientKind: 'subgroup',
        recipientName: sg?.name || t('people.family_fallback'),
        subgroupId: sgId,
        subgroupName: sg?.name || t('people.family_fallback'),
        canManage: Boolean(
          p.can_manage ??
            (isAdmin ||
              (Boolean(viewerId) && String(p.created_by ?? '') === viewerId) ||
              (Boolean(viewerSubgroupId) && sgId === viewerSubgroupId))
        ),
        entryRef: entry,
      });
    }
  }
  for (const entry of visibleManaged) {
    const person = entry.person || entry;
    const sgId = person?.subgroup_id ? String(person.subgroup_id) : '';
    const sgName = person?.subgroup_name || (sgId ? subgroupMap.get(sgId) || '' : '');
    const presents = Array.isArray(entry.presents) ? entry.presents : [];
    for (const p of presents) {
      allEntries.push({
        present: p,
        recipientKind: 'managed_person',
        recipientName: person?.name || t('people.person_fallback'),
        subgroupId: sgId,
        subgroupName: sgName,
        canManage: Boolean(
          p.can_manage ?? (isAdmin || (Boolean(viewerId) && String(p.created_by ?? '') === viewerId))
        ),
        entryRef: entry,
      });
    }
  }
  for (const entry of visibleMembers) {
    const sgId = entry.user?.subgroup_id ? String(entry.user.subgroup_id) : '';
    const sgName = entry.user?.subgroup_name || (sgId ? subgroupMap.get(sgId) || '' : '');
    const presents = Array.isArray(entry.presents) ? entry.presents : [];
    for (const p of presents) {
      allEntries.push({
        present: p,
        recipientKind: 'member',
        recipientName: entry.user?.name || t('app.member_fallback'),
        subgroupId: sgId,
        subgroupName: sgName,
        canManage: Boolean(p.can_manage ?? isAdmin),
        entryRef: entry,
      });
    }
  }

  const tokens = tokenizeSearchQuery(tbState.query);
  const statusFacet = tbState.facets.status || 'all';
  const recTypeFacet = tbState.facets.recipientType || 'all';
  const priceFacet = tbState.facets.price || 'all';
  const hasWishFilter =
    tokens.length > 0 ||
    statusFacet !== 'all' ||
    recTypeFacet !== 'all' ||
    priceFacet !== 'all';

  const matchesWishEntry = (item) => {
    const p = item.present;
    if (
      !matchesSearchTokens(
        [
          p.name, p.description, p.url, item.recipientName, item.subgroupName, p.claimed_by_name,
          ...(p.shared_purchase?.buyers.map((buyer) => buyer.name) ?? []),
        ],
        tokens
      )
    ) {
      return false;
    }
    if (statusFacet === 'joinable') {
      if (!p.shared_purchase || p.claimed_by_me || p.purchased) return false;
    } else if (statusFacet !== 'all' && classifyOtherPresentStatus(p) !== statusFacet) return false;
    if (recTypeFacet !== 'all' && item.recipientKind !== recTypeFacet) return false;
    const hasPrice = typeof p.price_cents === 'number' && Number.isFinite(p.price_cents);
    if (priceFacet === 'priced' && !hasPrice) return false;
    if (priceFacet === 'unpriced' && hasPrice) return false;
    return true;
  };

  const matchedEntries = sortPresentsByMode(allEntries.filter(matchesWishEntry), tbState.sortBy, {
    statusRankFn: (item) => {
      const st = classifyOtherPresentStatus(item.present);
      if (st === 'available') return 0;
      if (st === 'claimed_by_me') return 1;
      if (st === 'claimed_by_other') return 2;
      return 3;
    },
  });

  const resetAllOthers = () => {
    setSelectedMemberId('all');
    resetListToolbarState(tbState, surface);
    renderOthersWishlists();
    dom.toolbarOthersWishlists?.querySelector('[data-toolbar-role="search"]')?.focus();
  };

  syncListToolbar(
    dom.toolbarOthersWishlists,
    {
      surface,
      totalItems: total,
      matchedItems: matchedEntries.length,
      searchPlaceholder: t('list_tools.search_others_placeholder'),
      searchLabel: t('list_tools.search_others_label'),
      groupOptions,
      facetDefs,
      sortOptions: [
        { value: 'default', label: t('list_tools.sort_default') },
        { value: 'available_first', label: t('list_tools.sort_available_first') },
        { value: 'name_asc', label: t('list_tools.sort_name_asc') },
        { value: 'price_asc', label: t('list_tools.sort_price_asc') },
        { value: 'price_desc', label: t('list_tools.sort_price_desc') },
      ],
      onChange: () => {
        state.selectedMemberId = tbState.facets.recipient || 'all';
        renderOthersWishlists();
      },
      onReset: resetAllOthers,
    },
    tbState
  );

  // Non-recipient grouping empty-match recovery (recipient grouping handles zero-wish name matches below)
  if (tbState.groupBy !== 'recipient' && matchedEntries.length === 0) {
    dom.othersContainer.appendChild(buildListEmptyMatch({ onReset: resetAllOthers }));
    return;
  }

  // Default grouping = 'recipient': preserve native rich recipient section headers & avatars
  if (tbState.groupBy === 'recipient') {
    const matchedIds = new Set(matchedEntries.map((m) => String(m.present.id)));
    let renderedSections = 0;

    const filterAndSortEntryPresents = (presents) => {
      if (!hasWishFilter && tbState.sortBy === 'default') return presents;
      const kept = presents.filter((p) => matchedIds.has(String(p.id)));
      return sortPresentsByMode(kept, tbState.sortBy, {
        statusRankFn: (p) => {
          const st = classifyOtherPresentStatus(p);
          if (st === 'available') return 0;
          if (st === 'claimed_by_me') return 1;
          if (st === 'claimed_by_other') return 2;
          return 3;
        },
      });
    };

    for (const entry of visibleSubgroups) {
      const sg = entry.subgroup || entry;
      const raw = Array.isArray(entry.presents) ? entry.presents : [];
      const presents = filterAndSortEntryPresents(raw);
      const nameMatch =
        tokens.length > 0 &&
        statusFacet === 'all' &&
        priceFacet === 'all' &&
        (recTypeFacet === 'all' || recTypeFacet === 'subgroup') &&
        matchesSearchTokens([sg?.name, sg?.description], tokens);
      if (hasWishFilter && presents.length === 0 && !nameMatch) continue;
      renderedSections += 1;
      dom.othersContainer.appendChild(
        buildSubgroupWishlistSection({ ...entry, presents }, state.busyPresentIds, currency, {
          isAdmin,
          group: state.activeGroupDetail,
        })
      );
    }

    for (const entry of visibleManaged) {
      const person = entry.person || entry;
      const raw = Array.isArray(entry.presents) ? entry.presents : [];
      const presents = filterAndSortEntryPresents(raw);
      const nameMatch =
        tokens.length > 0 &&
        statusFacet === 'all' &&
        priceFacet === 'all' &&
        (recTypeFacet === 'all' || recTypeFacet === 'managed_person') &&
        matchesSearchTokens([person?.name, person?.subgroup_name], tokens);
      if (hasWishFilter && presents.length === 0 && !nameMatch) continue;
      renderedSections += 1;
      dom.othersContainer.appendChild(
        buildManagedPersonWishlistSection({ ...entry, presents }, state.busyPresentIds, currency, {
          isAdmin,
        })
      );
    }

    for (const entry of visibleMembers) {
      const sgId = entry.user?.subgroup_id ? String(entry.user.subgroup_id) : null;
      const sgName = entry.user?.subgroup_name || (sgId ? subgroupMap.get(sgId) || null : null);
      const raw = Array.isArray(entry.presents) ? entry.presents : [];
      const presents = filterAndSortEntryPresents(raw);
      const nameMatch =
        tokens.length > 0 &&
        statusFacet === 'all' &&
        priceFacet === 'all' &&
        (recTypeFacet === 'all' || recTypeFacet === 'member') &&
        matchesSearchTokens([entry.user?.name, sgName], tokens);
      if (hasWishFilter && presents.length === 0 && !nameMatch) continue;
      renderedSections += 1;
      dom.othersContainer.appendChild(
        buildRecipientSection(
          { ...entry, presents },
          state.busyPresentIds,
          currency,
          sgName,
          { isAdmin }
        )
      );
    }

    if (renderedSections === 0) {
      dom.othersContainer.appendChild(buildListEmptyMatch({ onReset: resetAllOthers }));
    }
    return;
  }

  // Non-recipient grouping ('family', 'status', 'none')
  const buildCardWithRecipient = (item) =>
    buildOtherPresentCard(
      item.present,
      state.busyPresentIds.has(String(item.present.id)),
      currency,
      { canManage: item.canManage, recipientLabel: item.recipientName, group: state.activeGroupDetail }
    );

  if (tbState.groupBy === 'none') {
    const grid = el('div', { className: 'presents-grid' });
    for (const item of matchedEntries) {
      grid.appendChild(buildCardWithRecipient(item));
    }
    dom.othersContainer.appendChild(grid);
    return;
  }

  const groups = partitionItemsByGroup(matchedEntries, (item) => {
    if (tbState.groupBy === 'family') {
      return item.subgroupName
        ? { key: `fam:${item.subgroupId || item.subgroupName}`, label: item.subgroupName, order: 1 }
        : { key: 'fam:unassigned', label: t('list_tools.group_unassigned_family'), order: 2 };
    }
    const st = classifyOtherPresentStatus(item.present);
    const map = {
      available: { key: 'available', label: t('search.status_available'), order: 0 },
      claimed_by_me: { key: 'claimed_by_me', label: t('search.status_claimed_me'), order: 1 },
      claimed_by_other: { key: 'claimed_by_other', label: t('search.status_claimed_other'), order: 2 },
      purchased: { key: 'purchased', label: t('search.status_purchased'), order: 3 },
    };
    return map[st] || map.available;
  });

  for (const grp of groups) {
    dom.othersContainer.appendChild(
      buildListGroupSection({
        label: grp.label,
        count: grp.items.length,
        bodyClassName: 'presents-grid',
        children: grp.items.map(buildCardWithRecipient),
      })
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

  // Surface 5: Private Gift Budgets per-family grid (toolbar when >= 3 families)
  if (dom.budgetSubgroupsGrid) {
    const budgetSurface = 'budget-subgroups';
    const bState = state.listToolbars[budgetSurface];
    const baseSubgroups =
      subgroupEntries.length > 0
        ? subgroupEntries
        : getSubgroups().map((sg) => ({
            subgroup_id: sg.id,
            subgroup_name: sg.name,
            budget_cents: null,
            committed_cents: 0,
            purchased_cents: 0,
            remaining_cents: null,
            status: 'unset',
            unpriced_claimed_count: 0,
          }));

    const bGroupOptions = [
      { value: 'none', label: t('list_tools.group_none') },
      { value: 'status', label: t('list_tools.group_budget_status') },
    ];
    const bFacetDefs = [
      {
        key: 'status',
        label: t('list_tools.facet_budget_status'),
        options: [
          { value: 'all', label: t('list_tools.opt_all') },
          { value: 'over_budget', label: t('budget.status_over') },
          { value: 'near_limit', label: t('budget.status_near') },
          { value: 'on_track', label: t('budget.status_on_track') },
          { value: 'unset', label: t('list_tools.opt_unbudgeted') },
        ],
      },
    ];

    const hasActiveUnassignedBudget = Boolean(
      budget?.unassigned &&
        ((Number(budget.unassigned.committed_cents) || 0) > 0 ||
          (Number(budget.unassigned.purchased_cents) || 0) > 0 ||
          (Number(
            budget.unassigned.unpriced_item_count ??
              budget.unassigned.unpriced_claimed_count ??
              budget.unassigned.unpriced_count
          ) || 0) > 0)
    );
    const totalBudgetEntries = baseSubgroups.length + (hasActiveUnassignedBudget ? 1 : 0);

    prepareListToolbarState(bState, budgetSurface, totalBudgetEntries, bFacetDefs, bGroupOptions);

    const bTokens = tokenizeSearchQuery(bState.query);
    const bStatusFacet = bState.facets.status || 'all';
    const normStatus = (sg) =>
      normalizeBudgetStatus(sg.status, sg.budget_cents, sg.committed_cents);

    let filteredBudgetSgs = baseSubgroups.filter((sg) => {
      if (!matchesSearchTokens([sg.subgroup_name], bTokens)) return false;
      if (bStatusFacet !== 'all' && normStatus(sg) !== bStatusFacet) return false;
      return true;
    });

    if (bState.sortBy === 'spend_desc') {
      filteredBudgetSgs = [...filteredBudgetSgs].sort(
        (a, b) =>
          (Number(b.committed_cents) || 0) - (Number(a.committed_cents) || 0) ||
          compareLocalizedText(a.subgroup_name, b.subgroup_name)
      );
    } else {
      filteredBudgetSgs = [...filteredBudgetSgs].sort((a, b) =>
        compareLocalizedText(a.subgroup_name, b.subgroup_name)
      );
    }

    const includeUnassignedInBudget =
      hasActiveUnassignedBudget &&
      (bStatusFacet === 'all' || bStatusFacet === 'unset') &&
      matchesSearchTokens(
        [t('budget.individual_title'), t('list_tools.group_unassigned_family')],
        bTokens
      );

    syncListToolbar(
      dom.toolbarBudgetSubgroups,
      {
        surface: budgetSurface,
        totalItems: totalBudgetEntries,
        matchedItems: filteredBudgetSgs.length + (includeUnassignedInBudget ? 1 : 0),
        searchPlaceholder: t('list_tools.search_budgets_placeholder'),
        searchLabel: t('list_tools.search_budgets_label'),
        groupOptions: bGroupOptions,
        facetDefs: bFacetDefs,
        sortOptions: [
          { value: 'name', label: t('list_tools.sort_name_asc') },
          { value: 'spend_desc', label: t('list_tools.sort_spend_desc') },
        ],
        onChange: renderMyBuying,
      },
      bState
    );

    const budgetHasActiveFilter =
      bTokens.length > 0 || bStatusFacet !== 'all' || bState.groupBy !== 'none';

    dom.budgetSubgroupsGrid.replaceChildren();
    if (
      totalBudgetEntries > 0 &&
      filteredBudgetSgs.length === 0 &&
      !includeUnassignedInBudget &&
      budgetHasActiveFilter
    ) {
      dom.budgetSubgroupsGrid.className = '';
      dom.budgetSubgroupsGrid.hidden = false;
      dom.budgetSubgroupsGrid.appendChild(
        buildListEmptyMatch({
          onReset: () => {
            resetListToolbarState(bState, budgetSurface);
            renderMyBuying();
            dom.toolbarBudgetSubgroups?.querySelector('[data-toolbar-role="search"]')?.focus();
          },
        })
      );
    } else if (
      bState.groupBy === 'status' &&
      (filteredBudgetSgs.length > 0 || includeUnassignedInBudget)
    ) {
      dom.budgetSubgroupsGrid.className = 'budget-subgroups-grid is-grouped';
      dom.budgetSubgroupsGrid.hidden = false;
      const bGroups = partitionItemsByGroup(filteredBudgetSgs, (sg) => {
        const st = normStatus(sg);
        const map = {
          over_budget: { key: 'over_budget', label: t('budget.status_over'), order: 0 },
          near_limit: { key: 'near_limit', label: t('budget.status_near'), order: 1 },
          on_track: { key: 'on_track', label: t('budget.status_on_track'), order: 2 },
          unset: { key: 'unset', label: t('list_tools.opt_unbudgeted'), order: 3 },
        };
        return map[st] || map.unset;
      });

      let unassignedAttached = false;
      for (const grp of bGroups) {
        const attachUnassignedHere = includeUnassignedInBudget && grp.key === 'unset';
        if (attachUnassignedHere) unassignedAttached = true;
        const subBudget = {
          ...(budget || {}),
          subgroups: grp.items,
          unassigned: attachUnassignedHere ? budget.unassigned : null,
        };
        const frag = buildBudgetSubgroupsGrid(subBudget, [], currency);
        dom.budgetSubgroupsGrid.appendChild(
          buildListGroupSection({
            label: grp.label,
            count: grp.items.length + (attachUnassignedHere ? 1 : 0),
            bodyClassName: 'budget-subgroups-grid',
            children: Array.from(frag.childNodes),
          })
        );
      }

      if (includeUnassignedInBudget && !unassignedAttached) {
        const subBudget = {
          ...(budget || {}),
          subgroups: [],
          unassigned: budget.unassigned,
        };
        const frag = buildBudgetSubgroupsGrid(subBudget, [], currency);
        dom.budgetSubgroupsGrid.appendChild(
          buildListGroupSection({
            label: t('list_tools.opt_unbudgeted'),
            count: 1,
            bodyClassName: 'budget-subgroups-grid',
            children: Array.from(frag.childNodes),
          })
        );
      }
    } else {
      dom.budgetSubgroupsGrid.className = 'budget-subgroups-grid';
      const subBudget = budget
        ? {
            ...budget,
            subgroups: filteredBudgetSgs,
            unassigned: includeUnassignedInBudget ? budget.unassigned : null,
          }
        : { subgroups: filteredBudgetSgs, unassigned: null };
      const gridFrag = buildBudgetSubgroupsGrid(subBudget, [], currency);
      dom.budgetSubgroupsGrid.replaceChildren(gridFrag);
      dom.budgetSubgroupsGrid.hidden = dom.budgetSubgroupsGrid.childNodes.length === 0;
    }
  }

  // Surface 4: Shopping List (#my-buying-list)
  const { total, purchased, committedCents, pricedCount } = getBuyingCounts();
  const baseStats = tp('buying.stats', total, {
    total,
    purchased,
  });
  dom.myBuyingStats.textContent =
    pricedCount > 0
      ? t('buying.stats_priced', { base: baseStats, amount: formatCents(committedCents, currency) })
      : baseStats;

  const buyingSurface = 'my-buying';
  const buyState = state.listToolbars[buyingSurface];

  dom.myBuyingList.replaceChildren();
  if (total === 0) {
    prepareListToolbarState(buyState, buyingSurface, 0);
    syncListToolbar(
      dom.toolbarMyBuying,
      {
        surface: buyingSurface,
        totalItems: 0,
        matchedItems: 0,
        searchPlaceholder: t('list_tools.search_buying_placeholder'),
        searchLabel: t('list_tools.search_buying_label'),
        groupOptions: [],
        facetDefs: [],
        sortOptions: [],
        onChange: renderMyBuying,
      },
      buyState
    );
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

  const allSubgroups = getSubgroups();
  const hasFamilies = allSubgroups.length > 0;
  const subgroupMap = new Map(allSubgroups.map((s) => [String(s.id), s.name]));
  const familyNameOf = (item) => {
    const sgId = item.subgroup_id ? String(item.subgroup_id) : '';
    return item.subgroup_name || (sgId ? subgroupMap.get(sgId) || '' : '');
  };
  const familyOptions = [{ value: 'all', label: t('list_tools.opt_all') }];
  const seenFamIds = new Set();
  for (const sg of allSubgroups) {
    const id = String(sg.id);
    if (!seenFamIds.has(id)) {
      seenFamIds.add(id);
      familyOptions.push({ value: id, label: sg.name });
    }
  }
  familyOptions.push({ value: 'unassigned', label: t('list_tools.group_unassigned_family') });

  const buyGroupOptions = [
    { value: 'none', label: t('list_tools.group_none') },
    { value: 'status', label: t('list_tools.group_status') },
    { value: 'recipient', label: t('list_tools.group_recipient') },
    ...(hasFamilies ? [{ value: 'family', label: t('list_tools.group_family') }] : []),
  ];
  const buyFacetDefs = [
    {
      key: 'status',
      label: t('search.status_label'),
      options: [
        { value: 'all', label: t('list_tools.opt_all') },
        { value: 'to_buy', label: t('list_tools.opt_to_buy') },
        { value: 'purchased', label: t('search.status_purchased') },
      ],
    },
    ...(hasFamilies
      ? [
          {
            key: 'family',
            label: t('list_tools.facet_family'),
            options: familyOptions,
          },
        ]
      : []),
  ];

  prepareListToolbarState(buyState, buyingSurface, total, buyFacetDefs, buyGroupOptions);

  const buyTokens = tokenizeSearchQuery(buyState.query);
  const buyStatusFacet = buyState.facets.status || 'all';
  const buyFamilyFacet = buyState.facets.family || 'all';

  let filteredBuying = state.myBuying.filter((item) => {
    const famName = familyNameOf(item);
    if (
      !matchesSearchTokens(
        [
          item.name, item.description, item.target_name, item.recipient_name, famName, item.url,
          ...(item.shared_purchase?.buyers.map((buyer) => buyer.name) ?? []),
        ],
        buyTokens
      )
    ) {
      return false;
    }
    if (buyStatusFacet === 'to_buy' && item.purchased) return false;
    if (buyStatusFacet === 'purchased' && !item.purchased) return false;
    if (buyFamilyFacet === 'unassigned' && item.subgroup_id) return false;
    if (
      buyFamilyFacet !== 'all' &&
      buyFamilyFacet !== 'unassigned' &&
      String(item.subgroup_id ?? '') !== buyFamilyFacet
    ) {
      return false;
    }
    return true;
  });

  if (buyState.sortBy === 'status') {
    filteredBuying = [...filteredBuying].sort(
      (a, b) =>
        Number(Boolean(a.purchased)) - Number(Boolean(b.purchased)) ||
        compareLocalizedText(a.name, b.name)
    );
  } else {
    filteredBuying = sortPresentsByMode(filteredBuying, buyState.sortBy, { priceFn: buyingCost });
  }

  syncListToolbar(
    dom.toolbarMyBuying,
    {
      surface: buyingSurface,
      totalItems: total,
      matchedItems: filteredBuying.length,
      searchPlaceholder: t('list_tools.search_buying_placeholder'),
      searchLabel: t('list_tools.search_buying_label'),
      groupOptions: buyGroupOptions,
      facetDefs: buyFacetDefs,
      sortOptions: [
        { value: 'status', label: t('list_tools.sort_to_buy_first') },
        { value: 'name_asc', label: t('list_tools.sort_name_asc') },
        { value: 'price_asc', label: t('list_tools.sort_price_asc') },
        { value: 'price_desc', label: t('list_tools.sort_price_desc') },
      ],
      onChange: renderMyBuying,
    },
    buyState
  );

  if (filteredBuying.length === 0) {
    dom.myBuyingList.appendChild(
      buildListEmptyMatch({
        onReset: () => {
          resetListToolbarState(buyState, buyingSurface);
          renderMyBuying();
          dom.toolbarMyBuying?.querySelector('[data-toolbar-role="search"]')?.focus();
        },
      })
    );
    return;
  }

  const buildRow = (item) =>
    buildBuyingItemRow(item, state.busyPresentIds.has(String(item.id)), currency, state.activeGroupDetail);

  if (buyState.groupBy !== 'none') {
    const groups = partitionItemsByGroup(filteredBuying, (item) => {
      if (buyState.groupBy === 'status') {
        return item.purchased
          ? { key: 'purchased', label: t('search.status_purchased'), order: 1 }
          : { key: 'to_buy', label: t('list_tools.opt_to_buy'), order: 0 };
      }
      if (buyState.groupBy === 'recipient') {
        const recName = item.target_name || item.recipient_name || t('app.member_fallback');
        const recKey = item.target_id
          ? `rec:${item.target_kind || 'user'}:${item.target_id}`
          : `rec:${recName}`;
        return { key: recKey, label: recName, order: 1 };
      }
      const fam = familyNameOf(item);
      const famId = item.subgroup_id ? String(item.subgroup_id) : '';
      return fam
        ? { key: `fam:${famId || fam}`, label: fam, order: 1 }
        : { key: 'fam:unassigned', label: t('list_tools.group_unassigned_family'), order: 2 };
    });

    for (const grp of groups) {
      dom.myBuyingList.appendChild(
        buildListGroupSection({
          label: grp.label,
          count: grp.items.length,
          bodyClassName: 'buying-list',
          children: grp.items.map(buildRow),
        })
      );
    }
  } else {
    for (const item of filteredBuying) {
      dom.myBuyingList.appendChild(buildRow(item));
    }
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
      dom.adminShieldControlBadge.textContent = t('admin.shield_badge_visible');
    } else {
      dom.adminShieldControlBadge.className = 'status-badge status-badge--shield';
      dom.adminShieldControlBadge.textContent = t('admin.shield_badge_hidden');
    }
  }
  if (dom.adminShieldControlDesc) {
    dom.adminShieldControlDesc.textContent = revealed
      ? t('admin.shield_desc_visible')
      : t('admin.shield_desc_hidden');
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
      el('span', { text: revealed ? t('admin.btn_hide_bought') : t('admin.btn_unhide_bought') })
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
  const subgroupMap = new Map(subgroups.map((s) => [String(s.id), s.name]));

  if (dom.subgroupsCount) {
    dom.subgroupsCount.textContent = tp('people.families_count', subgroups.length);
  }
  if (dom.peopleCount) {
    const totalPeople = members.length + managedPersons.length;
    const basePeopleLabel = tp('people.people_count', totalPeople);
    dom.peopleCount.textContent =
      pendingMembers.length > 0
        ? `${basePeopleLabel} · ${t('admin.pending_count', { count: pendingMembers.length })}`
        : basePeopleLabel;
  }

  // Surface 6: Families & Subgroups (#subgroups-grid)
  const sgSurface = 'subgroups';
  const sgState = state.listToolbars[sgSurface];
  const sgGroupOptions = [
    { value: 'none', label: t('list_tools.group_none') },
    { value: 'size_tier', label: t('list_tools.group_size_tier') },
  ];
  const sgFacetDefs = [
    {
      key: 'members',
      label: t('list_tools.facet_members'),
      options: [
        { value: 'all', label: t('list_tools.opt_all') },
        { value: 'has_members', label: t('list_tools.opt_has_members') },
        { value: 'empty', label: t('list_tools.opt_empty') },
      ],
    },
  ];
  prepareListToolbarState(sgState, sgSurface, subgroups.length, sgFacetDefs, sgGroupOptions);

  dom.subgroupsGrid.replaceChildren();
  if (subgroups.length === 0) {
    syncListToolbar(
      dom.toolbarSubgroups,
      {
        surface: sgSurface,
        totalItems: 0,
        matchedItems: 0,
        searchPlaceholder: t('list_tools.search_families_placeholder'),
        searchLabel: t('list_tools.search_families_label'),
        groupOptions: [],
        facetDefs: [],
        sortOptions: [],
        onChange: renderPeopleAndFamilies,
      },
      sgState
    );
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
    const sgAnnotated = subgroups.map((sg) => {
      const people = familyPeople(sg, state.activeGroupDetail);
      return { sg, people, count: people.length };
    });

    const sgTokens = tokenizeSearchQuery(sgState.query);
    const membersFacet = sgState.facets.members || 'all';
    let filteredSgs = sgAnnotated.filter((entry) => {
      const memberNames = entry.people.map(({ person }) => person.name).join(' ');
      if (!matchesSearchTokens([entry.sg.name, entry.sg.description, memberNames], sgTokens)) {
        return false;
      }
      if (membersFacet === 'has_members' && entry.count === 0) return false;
      if (membersFacet === 'empty' && entry.count > 0) return false;
      return true;
    });

    if (sgState.sortBy === 'most_members') {
      filteredSgs = [...filteredSgs].sort(
        (a, b) => b.count - a.count || compareLocalizedText(a.sg.name, b.sg.name)
      );
    } else {
      filteredSgs = [...filteredSgs].sort((a, b) => compareLocalizedText(a.sg.name, b.sg.name));
    }

    syncListToolbar(
      dom.toolbarSubgroups,
      {
        surface: sgSurface,
        totalItems: subgroups.length,
        matchedItems: filteredSgs.length,
        searchPlaceholder: t('list_tools.search_families_placeholder'),
        searchLabel: t('list_tools.search_families_label'),
        groupOptions: sgGroupOptions,
        facetDefs: sgFacetDefs,
        sortOptions: [
          { value: 'name', label: t('list_tools.sort_name_asc') },
          { value: 'most_members', label: t('list_tools.sort_most_members') },
        ],
        onChange: renderPeopleAndFamilies,
      },
      sgState
    );

    if (filteredSgs.length === 0) {
      dom.subgroupsGrid.className = '';
      dom.subgroupsGrid.appendChild(
        buildListEmptyMatch({
          onReset: () => {
            resetListToolbarState(sgState, sgSurface);
            renderPeopleAndFamilies();
            dom.toolbarSubgroups?.querySelector('[data-toolbar-role="search"]')?.focus();
          },
        })
      );
    } else if (sgState.groupBy === 'size_tier') {
      dom.subgroupsGrid.className = 'subgroups-grid is-grouped';
      const groups = partitionItemsByGroup(filteredSgs, (entry) => {
        if (entry.count === 0) {
          return { key: 'empty', label: t('list_tools.size_empty'), order: 2 };
        }
        if (entry.count <= 3) {
          return { key: 'small', label: t('list_tools.size_1_3'), order: 0 };
        }
        return { key: 'large', label: t('list_tools.size_4_plus'), order: 1 };
      });
      for (const grp of groups) {
        dom.subgroupsGrid.appendChild(
          buildListGroupSection({
            label: grp.label,
            count: grp.items.length,
            bodyClassName: 'subgroups-grid',
            children: grp.items.map((e) => buildSubgroupCard(e.sg, state.activeGroupDetail)),
          })
        );
      }
    } else {
      dom.subgroupsGrid.className = 'subgroups-grid';
      for (const entry of filteredSgs) {
        dom.subgroupsGrid.appendChild(
          buildSubgroupCard(entry.sg, state.activeGroupDetail)
        );
      }
    }
  }

  // Surface 7: People in This Circle (unified across signed-in, non-login, and pending)
  const peopleSurface = 'people';
  const pState = state.listToolbars[peopleSurface];
  const mySg = getMySubgroup();
  const createdByUserId = state.activeGroupDetail?.created_by || null;
  const totalPeopleAll = members.length + managedPersons.length + pendingMembers.length;
  const hasFamilies = subgroups.length > 0;

  const familyOpts = [{ value: 'all', label: t('list_tools.opt_all') }];
  for (const sg of subgroups) {
    familyOpts.push({ value: String(sg.id), label: sg.name });
  }
  familyOpts.push({ value: 'unassigned', label: t('list_tools.group_unassigned_family') });

  const pGroupOptions = [
    { value: 'type', label: t('list_tools.group_account_type') },
    ...(hasFamilies ? [{ value: 'family', label: t('list_tools.group_family') }] : []),
    { value: 'role', label: t('list_tools.group_role') },
    { value: 'none', label: t('list_tools.group_none') },
  ];
  const pFacetDefs = [
    {
      key: 'type',
      label: t('list_tools.facet_account_type'),
      options: [
        { value: 'all', label: t('list_tools.opt_all') },
        { value: 'member', label: t('list_tools.opt_people_signed_in') },
        { value: 'managed', label: t('list_tools.opt_people_nologin') },
        { value: 'pending', label: t('admin.pending_heading') },
        { value: 'admin', label: t('list_tools.opt_admins') },
      ],
    },
    ...(hasFamilies
      ? [
          {
            key: 'family',
            label: t('list_tools.facet_family'),
            options: familyOpts,
          },
        ]
      : []),
  ];
  const pSortOptions = [
    { value: 'name', label: t('list_tools.sort_name_asc') },
    ...(hasFamilies ? [{ value: 'family', label: t('list_tools.sort_family_asc') }] : []),
  ];

  prepareListToolbarState(pState, peopleSurface, totalPeopleAll, pFacetDefs, pGroupOptions);
  if (!hasFamilies && pState.sortBy === 'family') {
    pState.sortBy = 'name';
  }

  const pTokens = tokenizeSearchQuery(pState.query);
  const pTypeFacet = pState.facets.type || 'all';
  const pFamFacet = pState.facets.family || 'all';

  const famMatches = (sgId) => {
    if (pFamFacet === 'all') return true;
    if (pFamFacet === 'unassigned') return !sgId;
    return String(sgId ?? '') === pFamFacet;
  };

  const memberIsAdmin = (m) =>
    Boolean(
      m.is_admin ||
        m.is_creator ||
        (createdByUserId && String(createdByUserId) === String(m.id))
    );

  const filteredMembers = members.filter((m) => {
    const sgName = m.subgroup_name || (m.subgroup_id ? subgroupMap.get(String(m.subgroup_id)) || '' : '');
    if (!matchesSearchTokens([m.name, m.email, m.contact_email, sgName], pTokens)) return false;
    if (!famMatches(m.subgroup_id)) return false;
    if (pTypeFacet === 'managed' || pTypeFacet === 'pending') return false;
    if (pTypeFacet === 'admin' && !memberIsAdmin(m)) return false;
    return true;
  });

  const filteredManaged = managedPersons.filter((p) => {
    const sgName = p.subgroup_name || (p.subgroup_id ? subgroupMap.get(String(p.subgroup_id)) || '' : '');
    // COPPA: never index or match minor email
    const emailField = p.is_minor ? '' : p.email || '';
    if (!matchesSearchTokens([p.name, emailField, p.notes, sgName], pTokens)) return false;
    if (!famMatches(p.subgroup_id)) return false;
    if (pTypeFacet === 'member' || pTypeFacet === 'pending' || pTypeFacet === 'admin') return false;
    return true;
  });

  const filteredPending = pendingMembers.filter((pm) => {
    const sgName = pm.subgroup_name || (pm.subgroup_id ? subgroupMap.get(String(pm.subgroup_id)) || '' : '');
    if (!matchesSearchTokens([pm.name, pm.email, sgName], pTokens)) return false;
    if (!famMatches(pm.subgroup_id)) return false;
    if (pTypeFacet === 'member' || pTypeFacet === 'managed') return false;
    if (pTypeFacet === 'admin' && !pm.make_admin) return false;
    return true;
  });

  const sortPeopleArr = (arr, nameFn, sgFn) => {
    const copy = [...arr];
    if (pState.sortBy === 'family') {
      copy.sort((a, b) => {
        const fa = sgFn(a) || '\uffff';
        const fb = sgFn(b) || '\uffff';
        return compareLocalizedText(fa, fb) || compareLocalizedText(nameFn(a), nameFn(b));
      });
    } else {
      copy.sort((a, b) => compareLocalizedText(nameFn(a), nameFn(b)));
    }
    return copy;
  };

  const sortedMembers = sortPeopleArr(
    filteredMembers,
    (m) => String(m.name || ''),
    (m) => m.subgroup_name || (m.subgroup_id ? subgroupMap.get(String(m.subgroup_id)) || '' : '')
  );
  const sortedManaged = sortPeopleArr(
    filteredManaged,
    (p) => String(p.name || ''),
    (p) => p.subgroup_name || (p.subgroup_id ? subgroupMap.get(String(p.subgroup_id)) || '' : '')
  );
  const sortedPending = sortPeopleArr(
    filteredPending,
    (pm) => String(pm.name || pm.email || ''),
    (pm) => pm.subgroup_name || (pm.subgroup_id ? subgroupMap.get(String(pm.subgroup_id)) || '' : '')
  );

  const matchedPeopleTotal = sortedMembers.length + sortedManaged.length + sortedPending.length;

  syncListToolbar(
    dom.toolbarPeople,
    {
      surface: peopleSurface,
      totalItems: totalPeopleAll,
      matchedItems: matchedPeopleTotal,
      searchPlaceholder: t('list_tools.search_people_placeholder'),
      searchLabel: t('list_tools.search_people_label'),
      groupOptions: pGroupOptions,
      facetDefs: pFacetDefs,
      sortOptions: pSortOptions,
      onChange: renderPeopleAndFamilies,
    },
    pState
  );

  const peopleOpts = {
    mySubgroupId: mySg?.id || null,
    createdByUserId,
    isAdmin,
    hideEmptyGroups: !isListToolbarDefault(pState, peopleSurface),
  };
  const pendingRenderOpts = {
    isAdmin,
    mailConfigured: isMailConfigured(),
    busyPendingIds: state.busyPendingResendIds,
  };

  if (totalPeopleAll > 0 && matchedPeopleTotal === 0) {
    dom.peopleList.replaceChildren(
      buildListEmptyMatch({
        onReset: () => {
          resetListToolbarState(pState, peopleSurface);
          renderPeopleAndFamilies();
          dom.toolbarPeople?.querySelector('[data-toolbar-role="search"]')?.focus();
        },
      })
    );
    if (dom.pendingMembersSection) dom.pendingMembersSection.hidden = true;
    if (dom.pendingMembersList) dom.pendingMembersList.replaceChildren();
  } else if (pState.groupBy === 'type') {
    dom.peopleList.replaceChildren(
      buildPeopleList(sortedMembers, sortedManaged, subgroups, state.user?.id, peopleOpts)
    );
    if (dom.pendingMembersSection && dom.pendingMembersList) {
      if (sortedPending.length > 0) {
        dom.pendingMembersSection.hidden = false;
        if (dom.pendingMembersCount) {
          dom.pendingMembersCount.textContent = t('admin.pending_count', {
            count: sortedPending.length,
          });
        }
        dom.pendingMembersList.replaceChildren(
          buildPendingMembersList(sortedPending, pendingRenderOpts)
        );
      } else {
        dom.pendingMembersSection.hidden = true;
        dom.pendingMembersList.replaceChildren();
      }
    }
  } else {
    // Unified grouping across signed-in, non-login, and pending rows ('family', 'role', 'none')
    if (dom.pendingMembersSection) dom.pendingMembersSection.hidden = true;
    if (dom.pendingMembersList) dom.pendingMembersList.replaceChildren();
    const unified = [];
    for (const m of sortedMembers) {
      const frag = buildPeopleList([m], [], subgroups, state.user?.id, peopleOpts);
      const row = frag.querySelector('.person-row');
      if (row) {
        unified.push({
          row,
          name: String(m.name || ''),
          familyId: m.subgroup_id ? String(m.subgroup_id) : '',
          family: m.subgroup_name || (m.subgroup_id ? subgroupMap.get(String(m.subgroup_id)) || '' : ''),
          roleKey: memberIsAdmin(m) ? 'admin' : 'member',
        });
      }
    }
    for (const p of sortedManaged) {
      const frag = buildPeopleList([], [p], subgroups, state.user?.id, peopleOpts);
      const row = frag.querySelector('.person-row');
      if (row) {
        unified.push({
          row,
          name: String(p.name || ''),
          familyId: p.subgroup_id ? String(p.subgroup_id) : '',
          family: p.subgroup_name || (p.subgroup_id ? subgroupMap.get(String(p.subgroup_id)) || '' : ''),
          roleKey: 'nologin',
        });
      }
    }
    for (const pm of sortedPending) {
      const frag = buildPendingMembersList([pm], pendingRenderOpts);
      const row = frag.firstElementChild;
      if (row) {
        unified.push({
          row,
          name: String(pm.name || pm.email || ''),
          familyId: pm.subgroup_id ? String(pm.subgroup_id) : '',
          family: pm.subgroup_name || (pm.subgroup_id ? subgroupMap.get(String(pm.subgroup_id)) || '' : ''),
          roleKey: pm.make_admin ? 'admin' : 'pending',
        });
      }
    }

    const sortedUnified = sortPeopleArr(unified, (u) => u.name, (u) => u.family);
    dom.peopleList.replaceChildren();

    if (pState.groupBy === 'none') {
      dom.peopleList.appendChild(
        el('div', { className: 'people-group__list' }, ...sortedUnified.map((u) => u.row))
      );
    } else {
      const groups = partitionItemsByGroup(sortedUnified, (u) => {
        if (pState.groupBy === 'family') {
          return u.family
            ? { key: `fam:${u.familyId || u.family}`, label: u.family, order: 1 }
            : { key: 'fam:unassigned', label: t('list_tools.group_unassigned_family'), order: 2 };
        }
        const roleMap = {
          admin: { key: 'admin', label: t('list_tools.opt_admins'), order: 0 },
          member: { key: 'member', label: t('list_tools.opt_people_signed_in'), order: 1 },
          nologin: { key: 'nologin', label: t('list_tools.opt_people_nologin'), order: 2 },
          pending: { key: 'pending', label: t('admin.pending_heading'), order: 3 },
        };
        return roleMap[u.roleKey] || roleMap.member;
      });

      for (const grp of groups) {
        dom.peopleList.appendChild(
          buildListGroupSection({
            label: grp.label,
            count: grp.items.length,
            bodyClassName: 'people-group__list',
            children: grp.items.map((u) => u.row),
          })
        );
      }
    }
  }
  syncPendingResendButtons();

  if (dom.btnAdminAddMember) {
    dom.btnAdminAddMember.hidden = !isAdmin;
  }
  if (dom.btnEmailReminder) {
    dom.btnEmailReminder.hidden = !isAdmin;
  }

  renderAdminShieldControlCard();
  renderGroupTransferSection();
  renderDangerZone();
}

function renderGroupTransferSection() {
  if (!dom.groupTransferSection) return;
  const isAdmin = isActiveGroupAdmin();
  if (dom.btnExportGroup) {
    dom.btnExportGroup.hidden = !isAdmin;
  }
  if (dom.groupTransferNonAdminNote) {
    dom.groupTransferNonAdminNote.hidden = isAdmin;
  }
}

function renderPendingMembersOnly() {
  const pState = state.listToolbars?.people;
  if (pState && !isListToolbarDefault(pState, 'people')) {
    renderPeopleAndFamilies();
    return;
  }
  if (!dom.pendingMembersSection || !dom.pendingMembersList) return;
  const isAdmin = isActiveGroupAdmin();
  const pendingMembers = getPendingMembers();
  if (pendingMembers.length > 0) {
    dom.pendingMembersSection.hidden = false;
    if (dom.pendingMembersCount) {
      dom.pendingMembersCount.textContent = t('admin.pending_count', {
        count: pendingMembers.length,
      });
    }
    dom.pendingMembersList.replaceChildren(
      buildPendingMembersList(pendingMembers, {
        isAdmin,
        mailConfigured: isMailConfigured(),
        busyPendingIds: state.busyPendingResendIds,
      })
    );
  } else {
    dom.pendingMembersSection.hidden = true;
    dom.pendingMembersList.replaceChildren();
  }
  syncPendingResendButtons();
}

function setPendingResendButtonState(btn, { busy, configured }) {
  if (!btn) return;
  const displayName = btn.dataset.pendingLabel || t('admin.pending_fallback');
  const isStatusBtn = btn.classList.contains('status-pending-resend-btn');
  // Keep native `disabled` only for unconfigured mail; while in flight use `aria-disabled`
  // + `aria-busy` so keyboard focus stays attached to the button during network I/O.
  btn.disabled = !configured;
  if (busy) {
    btn.setAttribute('aria-disabled', 'true');
  } else {
    btn.removeAttribute('aria-disabled');
  }
  btn.setAttribute('aria-busy', busy ? 'true' : 'false');
  btn.setAttribute(
    'aria-label',
    busy
      ? t('admin.pending_resending_aria', { name: displayName })
      : t('admin.pending_resend_aria', { name: displayName })
  );
  btn.title = configured
    ? t('admin.pending_resend_title_ready')
    : t('admin.pending_resend_title_disabled');
  if (!isStatusBtn) {
    syncAriaDescribedBy(btn, 'pending-members-mail-hint', !configured);
  }
  btn.replaceChildren(
    busy ? el('span', { className: 'spinner', 'aria-hidden': 'true' }) : svgIcon('mail', 15),
    el('span', { text: busy ? t('mail.sending') : t('admin.pending_resend_btn') })
  );
}

function syncPendingRemoveButtons(pendingId, busy) {
  if (!pendingId) return;
  const selector = `[data-action="remove-pending-member"][data-pending-id="${CSS.escape(pendingId)}"]`;
  for (const container of [dom.pendingMembersList, dom.peopleList]) {
    if (!container) continue;
    for (const btn of container.querySelectorAll(selector)) {
      btn.disabled = Boolean(busy);
    }
  }
}

function syncPendingResendButtons() {
  const configured = isMailConfigured();
  const isAdmin = isActiveGroupAdmin();
  let hasVisiblePending = false;
  for (const container of [dom.pendingMembersList, dom.peopleList]) {
    if (!container) continue;
    const buttons = container.querySelectorAll('[data-action="resend-pending-invite"]');
    const isHiddenSubtree =
      container === dom.pendingMembersList && Boolean(dom.pendingMembersSection?.hidden);
    if (buttons.length > 0 && !isHiddenSubtree) {
      hasVisiblePending = true;
    }
    for (const btn of buttons) {
      const pid = btn.dataset.pendingId || '';
      if (state.busyPendingResendIds.has(pid)) continue;
      btn.disabled = !configured;
      btn.title = configured
        ? t('admin.pending_resend_title_ready')
        : t('admin.pending_resend_title_disabled');
      syncAriaDescribedBy(btn, 'pending-members-mail-hint', !configured);
    }
  }
  if (dom.pendingMembersMailHint) {
    dom.pendingMembersMailHint.hidden = !(isAdmin && !configured && hasVisiblePending);
  }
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
        text: t('danger.creator_desc'),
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
      ? t('danger.non_creator_with_name', { name: creatorName })
      : t('danger.non_creator_generic');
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
    prepareListToolbarState(state.listToolbars['status-missing-actions'], 'status-missing-actions', 0);
    prepareListToolbarState(state.listToolbars['status-subgroups'], 'status-subgroups', 0);
    syncListToolbar(
      dom.toolbarStatusMissing,
      {
        surface: 'status-missing-actions',
        totalItems: 0,
        matchedItems: 0,
        searchPlaceholder: '',
        searchLabel: '',
        groupOptions: [],
        facetDefs: [],
        sortOptions: [],
        onChange: renderGroupStatus,
      },
      state.listToolbars['status-missing-actions']
    );
    syncListToolbar(
      dom.toolbarStatusSubgroups,
      {
        surface: 'status-subgroups',
        totalItems: 0,
        matchedItems: 0,
        searchPlaceholder: '',
        searchLabel: '',
        groupOptions: [],
        facetDefs: [],
        sortOptions: [],
        onChange: renderGroupStatus,
      },
      state.listToolbars['status-subgroups']
    );
    if (dom.statusMissingActionsSection) {
      dom.statusMissingActionsSection.classList.remove(
        'status-spotlight--high',
        'status-spotlight--medium',
        'status-spotlight--clear'
      );
    }
    if (dom.statusMissingActionsBadge) {
      dom.statusMissingActionsBadge.className = state.groupStatusError
        ? 'status-badge status-badge--priority-high'
        : 'status-badge status-badge--neutral';
      dom.statusMissingActionsBadge.textContent = state.groupStatusError
        ? t('status.error_title')
        : t('status.loading_badge');
    }
    if (dom.statusMissingSeverityStrip) dom.statusMissingSeverityStrip.replaceChildren();
    if (dom.statusChartsSubtitle) dom.statusChartsSubtitle.textContent = '';
    if (dom.statusSubgroupsCount) dom.statusSubgroupsCount.textContent = '';
    if (dom.statusMissingActionsList) {
      const emptyCard = buildEmptyState({
        icon: state.groupStatusError ? 'alert-triangle' : 'bar-chart',
        title: state.groupStatusError ? t('status.error_title') : t('status.loading_title'),
        text: state.groupStatusError ? t('status.error_desc') : t('status.loading_desc'),
      });
      if (state.groupStatusError) {
        emptyCard.appendChild(
          el(
            'button',
            {
              type: 'button',
              className: 'btn btn--secondary',
              dataset: { action: 'refresh-group-status' },
            },
            svgIcon('refresh-cw', 15),
            el('span', { text: t('status.retry_btn') })
          )
        );
      }
      dom.statusMissingActionsList.replaceChildren(emptyCard);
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

  // Band 2: Missing Actions Priority Spotlight (Surface 8)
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
      dom.statusMissingActionsBadge.textContent = t('status.all_caught_up_pill');
    } else if (highCount > 0) {
      dom.statusMissingActionsBadge.classList.add('status-badge--priority-high');
      dom.statusMissingActionsBadge.textContent = tp('status.actions_count', actions.length, {
        count: formatNumber(actions.length),
      });
    } else {
      dom.statusMissingActionsBadge.classList.add('status-badge--priority-medium');
      dom.statusMissingActionsBadge.textContent = tp('status.actions_count', actions.length, {
        count: formatNumber(actions.length),
      });
    }
  }

  if (dom.statusMissingSeverityStrip) {
    dom.statusMissingSeverityStrip.replaceChildren();
    if (highCount > 0) {
      dom.statusMissingSeverityStrip.appendChild(
        el('span', {
          className: 'status-severity-pill status-severity-pill--high',
          text: t('status.severity.high_count', { count: formatNumber(highCount) }),
        })
      );
    }
    if (mediumCount > 0) {
      dom.statusMissingSeverityStrip.appendChild(
        el('span', {
          className: 'status-severity-pill status-severity-pill--medium',
          text: t('status.severity.medium_count', { count: formatNumber(mediumCount) }),
        })
      );
    }
    if (lowCount > 0) {
      dom.statusMissingSeverityStrip.appendChild(
        el('span', {
          className: 'status-severity-pill status-severity-pill--low',
          text: t('status.severity.low_count', { count: formatNumber(lowCount) }),
        })
      );
    }
  }

  if (dom.statusMissingActionsList) {
    const actSurface = 'status-missing-actions';
    const actState = state.listToolbars[actSurface];
    const actGroupOptions = [
      { value: 'none', label: t('list_tools.group_none') },
      { value: 'severity', label: t('list_tools.group_severity') },
      { value: 'target_tab', label: t('list_tools.group_target_tab') },
    ];
    const actFacetDefs = [
      {
        key: 'severity',
        label: t('list_tools.facet_severity'),
        options: [
          { value: 'all', label: t('list_tools.opt_all') },
          { value: 'high', label: t('list_tools.sev_high') },
          { value: 'medium', label: t('list_tools.sev_medium') },
          { value: 'low', label: t('list_tools.sev_low') },
        ],
      },
    ];

    prepareListToolbarState(actState, actSurface, actions.length, actFacetDefs, actGroupOptions);

    const actTokens = tokenizeSearchQuery(actState.query);
    const sevFacet = actState.facets.severity || 'all';
    const sevRank = (sev) => (sev === 'high' ? 0 : sev === 'medium' ? 1 : 2);

    let filteredActions = actions.filter((a) => {
      const localized = getLocalizedMissingActionCopy(a);
      const targetsText = (Array.isArray(a.affected_targets) ? a.affected_targets : [])
        .map((tgt) => [
          tgt.name || '',
          tgt.name === 'You' ? t('status.you') : '',
          tgt.subgroup_name || '',
        ].join(' '))
        .join(' ');
      if (
        !matchesSearchTokens(
          [localized.titleText, localized.descText, a.title, a.description, a.kind, targetsText],
          actTokens
        )
      ) {
        return false;
      }
      if (sevFacet !== 'all' && a.severity !== sevFacet) return false;
      return true;
    });

    if (actState.sortBy === 'affected_desc') {
      filteredActions = [...filteredActions].sort(
        (a, b) =>
          (Number(b.count) || 0) - (Number(a.count) || 0) ||
          compareLocalizedText(
            getLocalizedMissingActionCopy(a).titleText,
            getLocalizedMissingActionCopy(b).titleText
          )
      );
    } else if (actState.sortBy === 'title_asc') {
      filteredActions = [...filteredActions].sort((a, b) =>
        compareLocalizedText(
          getLocalizedMissingActionCopy(a).titleText,
          getLocalizedMissingActionCopy(b).titleText
        )
      );
    } else {
      filteredActions = [...filteredActions].sort(
        (a, b) =>
          sevRank(a.severity) - sevRank(b.severity) ||
          (Number(b.count) || 0) - (Number(a.count) || 0)
      );
    }

    syncListToolbar(
      dom.toolbarStatusMissing,
      {
        surface: actSurface,
        totalItems: actions.length,
        matchedItems: filteredActions.length,
        searchPlaceholder: t('list_tools.search_actions_placeholder'),
        searchLabel: t('list_tools.search_actions_label'),
        groupOptions: actGroupOptions,
        facetDefs: actFacetDefs,
        sortOptions: [
          { value: 'severity', label: t('list_tools.sort_severity') },
          { value: 'affected_desc', label: t('list_tools.sort_most_affected') },
          { value: 'title_asc', label: t('list_tools.sort_name_asc') },
        ],
        onChange: renderGroupStatus,
      },
      actState
    );

    const buildOpts = {
      isAdmin: isActiveGroupAdmin(),
      mailConfigured: isMailConfigured(),
    };

    dom.statusMissingActionsList.replaceChildren();
    if (actions.length > 0 && filteredActions.length === 0) {
      dom.statusMissingActionsList.className = '';
      dom.statusMissingActionsList.appendChild(
        buildListEmptyMatch({
          onReset: () => {
            resetListToolbarState(actState, actSurface);
            renderGroupStatus();
            dom.toolbarStatusMissing?.querySelector('[data-toolbar-role="search"]')?.focus();
          },
        })
      );
    } else if (actState.groupBy !== 'none' && filteredActions.length > 0) {
      dom.statusMissingActionsList.className = 'status-actions-grid is-grouped';
      const groups = partitionItemsByGroup(filteredActions, (a) => {
        if (actState.groupBy === 'severity') {
          const map = {
            high: { key: 'high', label: t('list_tools.sev_high'), order: 0 },
            medium: { key: 'medium', label: t('list_tools.sev_medium'), order: 1 },
            low: { key: 'low', label: t('list_tools.sev_low'), order: 2 },
          };
          return map[a.severity] || map.low;
        }
        const tabKey = String(a.suggested_tab || 'group_status').replaceAll('_', '-');
        return { key: tabKey, label: getTabDisplayLabel(tabKey) || tabKey, order: 1 };
      });
      for (const grp of groups) {
        const frag = buildStatusMissingActions({ ...status, missing_actions: grp.items }, buildOpts);
        dom.statusMissingActionsList.appendChild(
          buildListGroupSection({
            label: grp.label,
            count: grp.items.length,
            bodyClassName: 'status-actions-grid',
            children: Array.from(frag.childNodes),
          })
        );
      }
    } else {
      dom.statusMissingActionsList.className = 'status-actions-grid';
      dom.statusMissingActionsList.replaceChildren(
        buildStatusMissingActions({ ...status, missing_actions: filteredActions }, buildOpts)
      );
    }
  }

  // Band 3: Donut Gauges & Subgroup Comparison Chart
  if (dom.statusChartsSubtitle) {
    const totals = status.totals || {};
    const totalWishes = totals.total_wish_count || 0;
    dom.statusChartsSubtitle.textContent = t('status.gauges_meta_live', {
      active: formatNumber(totals.active_people_count || 0),
      wishes: tp('status.wish_count', totalWishes, { count: formatNumber(totalWishes) }),
      currency: status.currency || 'EUR',
    });
  }
  if (dom.statusGaugesGrid) {
    dom.statusGaugesGrid.replaceChildren(buildStatusGauges(status));
  }
  if (dom.statusSubgroupChartLegend && dom.statusSubgroupChartBody) {
    const { legend, body } = buildStatusSubgroupChart(status);
    dom.statusSubgroupChartLegend.replaceChildren(legend);
    dom.statusSubgroupChartBody.replaceChildren(body);
  }

  // Band 4: Families, Subgroups & Members Visual Map (Surface 9)
  if (dom.statusSubgroupsCount) {
    const sgCount = status.totals?.subgroup_count || 0;
    const unassignedActive = status.totals?.unassigned_active_people_count || 0;
    if (sgCount === 0) {
      dom.statusSubgroupsCount.textContent = t('status.families_none_meta', {
        active: formatNumber(status.totals?.active_people_count || 0),
      });
    } else if (unassignedActive > 0) {
      dom.statusSubgroupsCount.textContent = tp('status.families_with_unassigned', sgCount, {
        count: formatNumber(sgCount),
        unassigned: formatNumber(unassignedActive),
      });
    } else {
      dom.statusSubgroupsCount.textContent = tp('status.families_count', sgCount, {
        count: formatNumber(sgCount),
      });
    }
  }
  if (dom.statusSubgroupsGrid) {
    const ssSurface = 'status-subgroups';
    const ssState = state.listToolbars[ssSurface];
    const rawSgs = Array.isArray(status.subgroups) ? status.subgroups : [];
    const hasUnassigned = Boolean(
      status.unassigned &&
        ((status.unassigned.members?.length || 0) > 0 ||
          (status.unassigned.managed_persons?.length || 0) > 0 ||
          (status.unassigned.pending_members?.length || 0) > 0)
    );
    const totalBuckets = rawSgs.length + (hasUnassigned ? 1 : 0);

    const ssGroupOptions = [
      { value: 'none', label: t('list_tools.group_none') },
      { value: 'readiness', label: t('list_tools.group_readiness') },
    ];
    const ssFacetDefs = [
      {
        key: 'readiness',
        label: t('list_tools.facet_readiness'),
        options: [
          { value: 'all', label: t('list_tools.opt_all') },
          { value: 'has_wishes', label: t('list_tools.opt_has_wishes') },
          { value: 'missing_wishes', label: t('list_tools.opt_missing_wishes') },
        ],
      },
    ];

    prepareListToolbarState(ssState, ssSurface, totalBuckets, ssFacetDefs, ssGroupOptions);

    const bucketNamesText = (b) => {
      const parts = [
        b.name || t('status.subgroup.unassigned_title'),
        b.name ? '' : t('list_tools.group_unassigned_family'),
        b.description || '',
      ];
      for (const m of b.members || []) parts.push(m.name || '');
      for (const mp of b.managed_persons || []) parts.push(mp.name || '');
      for (const pm of b.pending_members || []) parts.push(pm.name || '');
      return parts;
    };
    const bucketWishTotal = (b) => Number(b.total_wish_count ?? 0);
    const bucketActiveCount = (b) =>
      Number(
        b.active_people_count ??
          (b.members?.length || 0) + (b.managed_persons?.length || 0)
      );
    const bucketIsEmpty = (b) =>
      Boolean(b.is_empty) ||
      (bucketActiveCount(b) === 0 && (Number(b.pending_member_count) || 0) === 0);
    const bucketHasMissingWishes = (b) =>
      (Number(b.active_people_without_wishes_count) || 0) > 0 ||
      (Number(b.pending_member_count) || 0) > 0 ||
      (b.members || []).some((m) => (Number(m.wish_count) || 0) === 0) ||
      (b.managed_persons || []).some((mp) => (Number(mp.wish_count) || 0) === 0);

    const ssTokens = tokenizeSearchQuery(ssState.query);
    const readinessFacet = ssState.facets.readiness || 'all';

    const matchesBucket = (b) => {
      if (!matchesSearchTokens(bucketNamesText(b), ssTokens)) return false;
      if (readinessFacet === 'has_wishes' && bucketWishTotal(b) === 0) return false;
      if (readinessFacet === 'missing_wishes' && !bucketHasMissingWishes(b)) return false;
      return true;
    };

    let filteredSgs = rawSgs.filter(matchesBucket);
    const includeUnassigned = hasUnassigned && matchesBucket(status.unassigned);

    if (ssState.sortBy === 'wishes_desc') {
      filteredSgs = [...filteredSgs].sort(
        (a, b) =>
          bucketWishTotal(b) - bucketWishTotal(a) ||
          compareLocalizedText(a.name, b.name)
      );
    } else if (ssState.sortBy === 'name_asc') {
      filteredSgs = [...filteredSgs].sort((a, b) => compareLocalizedText(a.name, b.name));
    }

    const matchedBuckets = filteredSgs.length + (includeUnassigned ? 1 : 0);

    syncListToolbar(
      dom.toolbarStatusSubgroups,
      {
        surface: ssSurface,
        totalItems: totalBuckets,
        matchedItems: matchedBuckets,
        searchPlaceholder: t('list_tools.search_status_families_placeholder'),
        searchLabel: t('list_tools.search_status_families_label'),
        groupOptions: ssGroupOptions,
        facetDefs: ssFacetDefs,
        sortOptions: [
          { value: 'default', label: t('list_tools.sort_default') },
          { value: 'wishes_desc', label: t('list_tools.sort_most_wishes') },
          { value: 'name_asc', label: t('list_tools.sort_name_asc') },
        ],
        onChange: renderGroupStatus,
      },
      ssState
    );

    const preserveOrder = ssState.sortBy !== 'default';
    const statusGridOpts = {
      preserveOrder,
      hasOtherSubgroups: rawSgs.length > 0,
      isAdmin: isActiveGroupAdmin(),
      mailConfigured: isMailConfigured(),
      busyPendingIds: state.busyPendingResendIds,
    };
    dom.statusSubgroupsGrid.replaceChildren();
    if (totalBuckets > 0 && matchedBuckets === 0) {
      dom.statusSubgroupsGrid.className = '';
      dom.statusSubgroupsGrid.appendChild(
        buildListEmptyMatch({
          onReset: () => {
            resetListToolbarState(ssState, ssSurface);
            renderGroupStatus();
            dom.toolbarStatusSubgroups?.querySelector('[data-toolbar-role="search"]')?.focus();
          },
        })
      );
    } else if (ssState.groupBy === 'readiness' && matchedBuckets > 0) {
      dom.statusSubgroupsGrid.className = 'status-subgroups-grid is-grouped';
      const items = [
        ...filteredSgs.map((sg) => ({ isUnassigned: false, data: sg })),
        ...(includeUnassigned ? [{ isUnassigned: true, data: status.unassigned }] : []),
      ];
      const groups = partitionItemsByGroup(items, (entry) => {
        if (bucketIsEmpty(entry.data)) {
          return { key: 'empty', label: t('list_tools.size_empty'), order: 2 };
        }
        if (bucketHasMissingWishes(entry.data)) {
          return { key: 'missing', label: t('list_tools.opt_missing_wishes'), order: 0 };
        }
        return { key: 'ready', label: t('list_tools.opt_ready'), order: 1 };
      });
      for (const grp of groups) {
        const subStatus = {
          ...status,
          subgroups: grp.items.filter((i) => !i.isUnassigned).map((i) => i.data),
          unassigned: grp.items.find((i) => i.isUnassigned)?.data || null,
        };
        const frag = buildStatusSubgroupsGrid(subStatus, statusGridOpts);
        dom.statusSubgroupsGrid.appendChild(
          buildListGroupSection({
            label: grp.label,
            count: grp.items.length,
            bodyClassName: 'status-subgroups-grid',
            children: Array.from(frag.childNodes),
          })
        );
      }
    } else {
      dom.statusSubgroupsGrid.className = 'status-subgroups-grid';
      const subStatus = {
        ...status,
        subgroups: filteredSgs,
        unassigned: includeUnassigned ? status.unassigned : null,
      };
      dom.statusSubgroupsGrid.replaceChildren(
        buildStatusSubgroupsGrid(subStatus, statusGridOpts)
      );
    }
  }

  // Band 5: Circle Snapshot KPI Strip
  if (dom.statusKpiGrid) {
    dom.statusKpiGrid.replaceChildren(buildStatusKpiGrid(status));
  }
}

function clearWorkspaceDom({ includeMailActivity = false, includeProfile = false } = {}) {
  const workspaceToolbars = [
    dom.toolbarMyWishlist,
    dom.toolbarMySubgroupWishlist,
    dom.toolbarOthersWishlists,
    dom.toolbarBudgetSubgroups,
    dom.toolbarMyBuying,
    dom.toolbarSubgroups,
    dom.toolbarPeople,
    dom.toolbarStatusMissing,
    dom.toolbarStatusSubgroups,
  ];
  for (const tb of workspaceToolbars) {
    destroyListToolbar(tb);
  }
  if (includeMailActivity) {
    destroyListToolbar(dom.toolbarMailActivity);
    if (dom.mailActivityList) dom.mailActivityList.replaceChildren();
    setMailTestResult('', '');
  }

  const clearContainers = [
    dom.groupMembersList,
    dom.myWishlistGrid,
    dom.mySubgroupWishlistGrid,
    dom.memberFilterBar,
    dom.othersContainer,
    dom.budgetTotalSummary,
    dom.budgetSubgroupsGrid,
    dom.myBuyingList,
    dom.subgroupsGrid,
    dom.peopleList,
    dom.pendingMembersList,
    dom.adminShieldControlActions,
    dom.dangerZoneDescription,
    dom.dangerZoneAction,
    dom.statusMissingSeverityStrip,
    dom.statusMissingActionsList,
    dom.statusGaugesGrid,
    dom.statusSubgroupChartLegend,
    dom.statusSubgroupChartBody,
    dom.statusSubgroupsGrid,
    dom.statusKpiGrid,
  ];
  for (const container of clearContainers) {
    if (container) container.replaceChildren();
  }

  if (dom.activeGroupName) dom.activeGroupName.textContent = '';
  if (dom.activeGroupDesc) dom.activeGroupDesc.textContent = '';
  if (dom.groupInviteCode) dom.groupInviteCode.textContent = '';
  if (dom.othersSummary) dom.othersSummary.textContent = '';
  if (dom.myBuyingStats) dom.myBuyingStats.textContent = '';
  if (dom.mySubgroupWishlistSection) dom.mySubgroupWishlistSection.hidden = true;
  if (dom.pendingMembersSection) dom.pendingMembersSection.hidden = true;
  if (dom.pendingMembersMailHint) dom.pendingMembersMailHint.hidden = true;
  if (dom.memberFilterBar) dom.memberFilterBar.hidden = true;

  if (includeProfile) {
    if (dom.userName) dom.userName.textContent = '';
    if (dom.userAvatar) dom.userAvatar.replaceChildren();
  }
}

function renderWorkspace() {
  renderGroupSwitcher();
  updateGlobalSearchTriggerVisibility();

  if (state.groups.length === 0 || !state.activeGroupId) {
    dom.emptyGroupsView.hidden = false;
    dom.workspaceView.hidden = true;
    clearWorkspaceDom();
    renderGroupStatus();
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
let searchNavSeq = 0;

function closeAllGroupScopedModals({ skipReturnFocus = false } = {}) {
  closeGlobalSearch({ skipReturnFocus });
  const groupModals = [
    dom.modalDeleteGroup,
    dom.modalImportGroup,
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
    closeModal(modal, { skipReturnFocus });
  }
  if (dom.modalAvatar?.open && avatarModalState.targetKind !== 'self') {
    closeModal(dom.modalAvatar, { skipReturnFocus });
  }
}

function teardownAuthenticatedSession({ clearInvite = false, resetAppState = true } = {}) {
  closeAllGroupScopedModals({ skipReturnFocus: true });
  const authModals = [
    dom.modalAvatar,
    dom.modalMailSettings,
    dom.modalCreateGroup,
    dom.modalJoinGroup,
    document.getElementById('modal-privacy-data'),
  ];
  for (const modal of authModals) {
    closeModal(modal, { skipReturnFocus: true });
  }
  const resettableModals = [
    dom.modalDeleteGroup,
    dom.modalImportGroup,
    dom.modalEditGroup,
    dom.modalAdminAddMember,
    dom.modalEditPresent,
    dom.modalAddTargetPresent,
    dom.modalEditBudgets,
    dom.modalSubgroup,
    dom.modalManagedPerson,
    dom.modalMemberEmail,
    dom.modalEmailInvite,
    dom.modalEmailReminder,
    ...authModals,
  ];
  for (const modal of resettableModals) {
    if (!modal) continue;
    for (const form of modal.querySelectorAll('form')) {
      form.reset();
    }
  }
  workspaceLoadSeq += 1;
  groupStatusLoadSeq += 1;
  mailSettingsLoadSeq += 1;
  searchNavSeq += 1;
  lastRenderedMailStatusConfigured = null;
  resetPresentComposer();
  abortWishFormExtraction('edit');
  abortWishFormExtraction('target');
  if (clearInvite) {
    clearPendingInviteCode();
  }
  if (resetAppState) {
    resetState();
  }
  resetGlobalSearchState();
  clearWorkspaceDom({ includeMailActivity: true, includeProfile: true });
  renderWorkspace();
  showAuthView();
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
      resetPresentComposer();
      clearActiveGroupWorkspace();
      setGroups(groups);
      renderWorkspace();
      notify(t('delete_group.peer_removed_toast'), 'info');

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

async function loadActiveGroupWorkspace(fallbackGroup = null) {
  const groupId = state.activeGroupId;
  if (!groupId) {
    renderWorkspace();
    return;
  }

  const seq = ++workspaceLoadSeq;
  const statusSeq = ++groupStatusLoadSeq;

  try {
    let statusFailed = false;
    const [groupRes, myWishlistRes, othersRes, buyingRes, budgetRes, statusRes] = await Promise.all([
      api.getGroup(groupId),
      api.getMyWishlist(groupId),
      api.getOthersWishlists(groupId),
      api.getMyBuying(groupId),
      api.getMyBudget(groupId).catch(() => null),
      api.getGroupStatus(groupId).catch(() => {
        statusFailed = true;
        return null;
      }),
    ]);

    if (seq !== workspaceLoadSeq) return;

    setGroupWorkspaceData({
      group: groupRes?.group || null,
      groupStatus:
        statusSeq === groupStatusLoadSeq ? statusRes?.status || null : state.groupStatus,
      groupStatusError:
        statusSeq === groupStatusLoadSeq ? statusFailed && !statusRes?.status : undefined,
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
    // Keep a committed avatar change visible even if a separate wishlist request fails.
    if (fallbackGroup?.id === state.activeGroupId && seq === workspaceLoadSeq) {
      setGroupWorkspaceData({ group: fallbackGroup });
      renderPeopleAndFamilies();
    }
    notify(formatApiErrorToast(err, 'toast.group_load_error'), 'error');
  }
}

async function refreshCoordinationData({ includeStatus = true } = {}) {
  const groupId = state.activeGroupId;
  if (!groupId) return;

  const seq = ++coordinationLoadSeq;
  const workspace = workspaceLoadSeq;
  const previousBudget = state.myBudget;
  const statusSeq = includeStatus ? ++groupStatusLoadSeq : null;

  try {
    const [othersRes, buyingRes, budgetRes, statusRes] = await Promise.all([
      api.getOthersWishlists(groupId),
      api.getMyBuying(groupId),
      api.getMyBudget(groupId).catch(() => null),
      includeStatus ? api.getGroupStatus(groupId).catch(() => null) : Promise.resolve(null),
    ]);

    if (
      seq !== coordinationLoadSeq ||
      workspace !== workspaceLoadSeq ||
      String(state.activeGroupId) !== String(groupId)
    ) return;

    const patch = {
      othersWishlists: othersRes?.members || [],
      othersManagedPersons: othersRes?.managed_persons || [],
      othersSubgroups: othersRes?.subgroups || [],
      myBuying: buyingRes?.presents || [],
    };
    // A failed read or concurrent save must never erase the current budget.
    if (budgetRes && state.myBudget === previousBudget) patch.myBudget = budgetRes.budget || budgetRes;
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
    if (!budgetRes) {
      notify(t('shared.budget_stale'), 'error');
      return;
    }
    return true;
  } catch (err) {
    if (seq !== coordinationLoadSeq || workspace !== workspaceLoadSeq) return;
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    throw err;
  }
}

async function handleRefreshCoordination(button) {
  if (button.getAttribute('aria-disabled') === 'true') return;
  button.setAttribute('aria-disabled', 'true');
  try {
    if (await refreshCoordinationData()) notify(t('shared.refreshed'), 'info');
  } catch (err) {
    notify(formatApiErrorToast(err, 'toast.group_load_error'), 'error');
  } finally {
    button.removeAttribute('aria-disabled');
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
   Email & Notifications (Resend) — Status, Preferences, Activity & Sending
   ========================================================================== */

let mailSettingsLoadSeq = 0;
let lastRenderedMailStatusConfigured = null;

function renderMailStatusIndicators() {
  const status = state.mailStatus;
  const configured = Boolean(status?.configured);
  const configuredChanged = lastRenderedMailStatusConfigured !== configured;
  lastRenderedMailStatusConfigured = configured;
  const fromAddr = String(status?.from_address || '').trim();

  if (dom.mailStatusDot) {
    dom.mailStatusDot.className = configured
      ? 'mail-status-dot mail-status-dot--on'
      : 'mail-status-dot mail-status-dot--off';
  }
  if (dom.btnMailSettings) {
    const label = configured
      ? t('mail.header_aria_connected')
      : t('mail.header_aria_unconfigured');
    dom.btnMailSettings.setAttribute('aria-label', label);
    dom.btnMailSettings.title = configured
      ? t('mail.header_title_connected', { from: fromAddr || t('mail.configured_fallback') })
      : t('mail.header_title_unconfigured');
  }

  if (dom.mailProviderPill) {
    dom.mailProviderPill.replaceChildren();
    if (configured) {
      dom.mailProviderPill.className = 'status-badge status-badge--on-track';
      dom.mailProviderPill.appendChild(svgIcon('check-circle', 13));
      dom.mailProviderPill.appendChild(el('span', { text: t('mail.status_connected') }));
    } else {
      dom.mailProviderPill.className = 'status-badge status-badge--near-limit';
      dom.mailProviderPill.appendChild(svgIcon('alert-circle', 13));
      dom.mailProviderPill.appendChild(el('span', { text: t('mail.status_not_configured') }));
    }
  }

  if (dom.mailProviderDetail) {
    dom.mailProviderDetail.textContent = configured
      ? fromAddr
        ? t('mail.detail_connected_from', { from: fromAddr })
        : t('mail.detail_connected_generic')
      : t('mail.detail_not_configured');
  }

  if (dom.btnSendTestEmail) {
    dom.btnSendTestEmail.disabled = !configured;
    dom.btnSendTestEmail.title = configured
      ? t('mail.test_btn_title_ready')
      : t('mail.test_btn_title_disabled');
  }

  if (dom.btnEmailShoppingList) {
    dom.btnEmailShoppingList.disabled = !configured;
    dom.btnEmailShoppingList.title = configured
      ? t('mail.shopping_btn_title_ready')
      : t('mail.shopping_btn_title_disabled');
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
  syncPendingResendButtons();
  if (configuredChanged && state.activeGroupId && state.groupStatus) {
    const activeEl = document.activeElement;
    const wasInStatus =
      activeEl instanceof HTMLElement && Boolean(dom.panelGroupStatus?.contains(activeEl));
    const focusedStatusPendingId =
      wasInStatus && activeEl.dataset?.action === 'resend-pending-invite'
        ? activeEl.dataset.pendingId || ''
        : '';
    renderGroupStatus();
    if (
      focusedStatusPendingId &&
      dom.panelGroupStatus &&
      !dom.panelGroupStatus.closest('[hidden]') &&
      !document.querySelector('dialog[open]')
    ) {
      const nextBtn = dom.panelGroupStatus.querySelector(
        `[data-action="resend-pending-invite"][data-pending-id="${CSS.escape(focusedStatusPendingId)}"]`
      );
      if (nextBtn instanceof HTMLElement && !nextBtn.disabled) {
        focusElementSafely(nextBtn);
      } else {
        const statusHeading = document.getElementById('status-subgroups-title');
        if (statusHeading) focusElementSafely(statusHeading);
      }
    }
  }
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
  if (dom.prefGrouping) {
    dom.prefGrouping.disabled = !masterEnabled;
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
  if (dom.prefGrouping) {
    dom.formMailPreferences.elements.grouping.value = prefs.grouping ?? 'smart';
  }
  syncMailPrefSubtoggles();
}

function renderMailActivity() {
  if (!dom.mailActivityList) return;
  const surface = 'mail-activity';
  const tbState = state.listToolbars[surface];
  const items = Array.isArray(state.mailActivity) ? state.mailActivity : [];

  const groupOptions = [
    { value: 'none', label: t('list_tools.group_none') },
    { value: 'event_kind', label: t('list_tools.group_event_type') },
    { value: 'status', label: t('list_tools.group_status') },
  ];
  const facetDefs = [
    {
      key: 'direction',
      label: t('list_tools.facet_direction'),
      options: [
        { value: 'all', label: t('list_tools.opt_all') },
        { value: 'sent_by_me', label: t('mail.dir_sent') },
        { value: 'delivered_to_me', label: t('mail.dir_received') },
      ],
    },
    {
      key: 'status',
      label: t('list_tools.facet_delivery_status'),
      options: [
        { value: 'all', label: t('list_tools.opt_all') },
        { value: 'sent', label: t('list_tools.opt_delivered') },
        { value: 'failed', label: t('list_tools.opt_failed') },
        { value: 'dry_run', label: t('list_tools.opt_dry_run') },
      ],
    },
  ];

  prepareListToolbarState(tbState, surface, items.length, facetDefs, groupOptions);

  if (items.length === 0) {
    syncListToolbar(
      dom.toolbarMailActivity,
      {
        surface,
        totalItems: 0,
        matchedItems: 0,
        searchPlaceholder: t('list_tools.search_mail_placeholder'),
        searchLabel: t('list_tools.search_mail_label'),
        groupOptions: [],
        facetDefs: [],
        sortOptions: [],
        onChange: renderMailActivity,
      },
      tbState
    );
    dom.mailActivityList.replaceChildren(buildMailActivityList([]));
    return;
  }

  const tokens = tokenizeSearchQuery(tbState.query);
  const dirFacet = tbState.facets.direction || 'all';
  const statusFacet = tbState.facets.status || 'all';
  const isSkippedOrDryRun = (st) =>
    st === 'dry_run' || st === 'skipped' || st.startsWith('skipped_');

  let filtered = items.filter((entry) => {
    if (!entry || typeof entry !== 'object') return false;
    const rawStatus = String(entry.status || '').toLowerCase();
    if (
      !matchesSearchTokens(
        [
          formatMailEventLabel(entry.event_kind),
          entry.event_kind,
          entry.group_name,
          entry.recipient_email,
          entry.recipient_name,
          entry.to_email,
          entry.subject,
          rawStatus,
          entry.error_summary,
          entry.error,
        ],
        tokens
      )
    ) {
      return false;
    }
    if (dirFacet !== 'all' && entry.direction !== dirFacet) return false;
    if (statusFacet === 'sent' && rawStatus !== 'sent' && rawStatus !== 'delivered') return false;
    if (statusFacet === 'failed' && rawStatus !== 'failed') return false;
    if (statusFacet === 'dry_run' && !isSkippedOrDryRun(rawStatus)) return false;
    return true;
  });

  if (tbState.sortBy === 'oldest') {
    filtered = [...filtered].sort(
      (a, b) => (Date.parse(a.created_at || '') || 0) - (Date.parse(b.created_at || '') || 0)
    );
  } else {
    filtered = [...filtered].sort(
      (a, b) => (Date.parse(b.created_at || '') || 0) - (Date.parse(a.created_at || '') || 0)
    );
  }

  syncListToolbar(
    dom.toolbarMailActivity,
    {
      surface,
      totalItems: items.length,
      matchedItems: filtered.length,
      searchPlaceholder: t('list_tools.search_mail_placeholder'),
      searchLabel: t('list_tools.search_mail_label'),
      groupOptions,
      facetDefs,
      sortOptions: [
        { value: 'newest', label: t('list_tools.sort_newest') },
        { value: 'oldest', label: t('list_tools.sort_oldest') },
      ],
      onChange: renderMailActivity,
    },
    tbState
  );

  dom.mailActivityList.replaceChildren();
  if (filtered.length === 0) {
    dom.mailActivityList.appendChild(
      buildListEmptyMatch({
        onReset: () => {
          resetListToolbarState(tbState, surface);
          renderMailActivity();
          dom.toolbarMailActivity?.querySelector('[data-toolbar-role="search"]')?.focus();
        },
      })
    );
    return;
  }

  if (tbState.groupBy !== 'none') {
    const groups = partitionItemsByGroup(filtered, (entry) => {
      if (tbState.groupBy === 'status') {
        const st = String(entry.status || '').toLowerCase();
        if (st === 'failed') return { key: 'failed', label: t('list_tools.opt_failed'), order: 0 };
        if (isSkippedOrDryRun(st)) {
          return { key: 'dry_run', label: t('list_tools.opt_dry_run'), order: 2 };
        }
        return { key: 'sent', label: t('list_tools.opt_delivered'), order: 1 };
      }
      const kind = String(entry.event_kind || 'other');
      return { key: kind, label: formatMailEventLabel(kind), order: 1 };
    });
    for (const grp of groups) {
      const frag = buildMailActivityList(grp.items);
      dom.mailActivityList.appendChild(
        buildListGroupSection({
          label: grp.label,
          count: grp.items.length,
          bodyClassName: 'mail-activity-list',
          children: Array.from(frag.childNodes),
        })
      );
    }
  } else {
    dom.mailActivityList.replaceChildren(buildMailActivityList(filtered));
  }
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
    dom.btnRefreshMailActivity.textContent = t('mail.activity_refreshing');
  }
  try {
    const res = await api.getMailActivity(30);
    setMailActivity(res?.activity || []);
    renderMailActivity();
  } catch (err) {
    if (!silent) {
      notify(formatApiErrorToast(err, 'mail.activity_load_error'), 'error');
    }
  } finally {
    if (dom.btnRefreshMailActivity && !silent) {
      dom.btnRefreshMailActivity.disabled = false;
      dom.btnRefreshMailActivity.textContent = t('mail.activity_refresh');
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
  // Don't overwrite saved choices with form defaults while the request is pending.
  dom.formMailPreferences.inert = true;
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
      dom.formMailPreferences.inert = false;
    } else {
      notify(t('mail.load_error'), 'error');
    }
    if (activityRes?.activity) {
      setMailActivity(activityRes.activity);
      renderMailActivity();
    }
  } catch (err) {
    if (seq === mailSettingsLoadSeq) {
      notify(formatApiErrorToast(err, 'mail.load_error'), 'error');
    }
  }
}

async function handleSendTestEmail() {
  if (!dom.btnSendTestEmail || !isMailConfigured()) return;
  dom.btnSendTestEmail.disabled = true;
  const origNodes = Array.from(dom.btnSendTestEmail.childNodes);
  dom.btnSendTestEmail.replaceChildren(
    el('span', { className: 'spinner', 'aria-hidden': 'true' }),
    el('span', { text: t('mail.test_sending') })
  );
  setMailTestResult('', '');

  try {
    const res = await api.sendTestEmail();
    const delivery = res?.delivery || {};
    if (delivery.status === 'sent') {
      const idSuffix = delivery.provider_message_id
        ? t('mail.test_id_suffix', { id: delivery.provider_message_id })
        : '';
      const recipientSuffix = delivery.recipient_email ? ` (${delivery.recipient_email})` : '';
      setMailTestResult(
        'success',
        t('mail.test_delivered', { recipient: recipientSuffix, id: idSuffix })
      );
      notify(t('mail.test_toast', { recipient: recipientSuffix }), 'success');
    } else if (delivery.status === 'skipped_disabled') {
      setMailTestResult('warning', t('mail.test_disabled'));
    } else {
      const reason = delivery.error_summary || t('mail.test_failed');
      setMailTestResult('error', reason);
      notify(reason, 'error');
    }
    await refreshMailActivity({ silent: true });
  } catch (err) {
    const msg = formatApiErrorToast(err, 'mail.test_failed');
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
    grouping: dom.formMailPreferences.elements.grouping.value,
  };

  dom.btnSaveMailPrefs.disabled = true;
  dom.btnSaveMailPrefs.textContent = t('modal.saving');

  try {
    const res = await api.updateMailPreferences(payload);
    if (res?.preferences) {
      setMailPreferences(res.preferences);
      applyMailPreferencesToForm(res.preferences);
    }
    notify(t('mail.prefs_saved_toast'), 'success');
  } catch (err) {
    notify(formatApiErrorToast(err, 'mail.prefs_save_error'), 'error');
  } finally {
    dom.btnSaveMailPrefs.disabled = false;
    dom.btnSaveMailPrefs.textContent = t('mail.prefs_save');
  }
}

function openEmailInviteModal({ prefillEmail = '', prefillName = '' } = {}) {
  if (!dom.modalEmailInvite || !state.activeGroupId) return;

  const detail = state.activeGroupDetail;
  const summary = getActiveGroupSummary();
  const group = detail || summary;
  const code = String(group?.invite_code || dom.groupInviteCode?.textContent || '').trim();

  if (dom.emailInviteGroupName) {
    dom.emailInviteGroupName.textContent = group?.name || t('group_bar.default_name');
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

  // Quick-picks from non-login ADULT managed persons with optional email (minors excluded)
  if (dom.emailInviteQuickpicks && dom.emailInviteQuickpicksList) {
    const managedWithEmail = getManagedPersons().filter(
      (p) => !p?.is_minor && String(p?.email || '').trim()
    );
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
    notify(t('mail.invite_email_invalid'), 'error');
    return;
  }

  if (note.length > 500) {
    dom.inputInviteNote?.focus();
    notify(t('mail.invite_note_max'), 'error');
    return;
  }

  dom.btnSubmitEmailInvite.disabled = true;
  dom.btnSubmitEmailInvite.textContent = t('mail.sending');

  try {
    const res = await api.sendGroupInviteEmail(groupId, { email, recipient_name, note });
    const delivery = res?.delivery || {};
    if (delivery.status === 'sent') {
      closeModal(dom.modalEmailInvite);
      dom.formEmailInvite?.reset();
      const idNote = delivery.provider_message_id
        ? t('mail.invite_id_suffix', { id: delivery.provider_message_id })
        : '';
      notify(
        t('mail.invite_sent_toast', { email: delivery.recipient_email || email, idNote }),
        'success'
      );
      refreshMailActivity({ silent: true });
    } else if (delivery.status === 'skipped_disabled') {
      notify(t('mail.invite_disabled_toast'), 'info');
    } else {
      notify(delivery.error_summary || t('mail.invite_failed_toast'), 'error');
    }
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(formatApiErrorToast(err, 'mail.invite_send_error'), 'error');
  } finally {
    dom.btnSubmitEmailInvite.disabled = !isMailConfigured();
    dom.btnSubmitEmailInvite.textContent = t('mail.invite_submit');
  }
}

async function handleEmailShoppingList() {
  const groupId = state.activeGroupId;
  if (!groupId || !dom.btnEmailShoppingList || !isMailConfigured()) return;

  dom.btnEmailShoppingList.disabled = true;
  if (dom.btnEmailShoppingListLabel) {
    dom.btnEmailShoppingListLabel.textContent = t('mail.sending');
  }

  try {
    const res = await api.sendShoppingListEmail(groupId);
    const delivery = res?.delivery || {};
    if (delivery.status === 'sent') {
      const targetEmail = delivery.recipient_email || state.user?.email || '';
      notify(
        targetEmail
          ? t('mail.shopping_sent_toast', { email: targetEmail })
          : t('mail.shopping_sent_generic'),
        'success'
      );
      refreshMailActivity({ silent: true });
    } else if (delivery.status === 'skipped_disabled') {
      notify(t('mail.invite_disabled_toast'), 'info');
    } else {
      notify(delivery.error_summary || t('mail.shopping_failed_toast'), 'error');
    }
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(formatApiErrorToast(err, 'mail.shopping_failed_toast'), 'error');
  } finally {
    if (dom.btnEmailShoppingListLabel) {
      dom.btnEmailShoppingListLabel.textContent = t('mail.shopping_btn');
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
    if (dom.labelReminderTarget) {
      dom.labelReminderTarget.textContent = t('mail.reminder_target_member_label');
    }
    const members = getMembers();
    if (members.length === 0) {
      dom.selectReminderTarget.appendChild(el('option', { value: '', text: t('mail.reminder_no_members') }));
      if (dom.hintReminderTarget) {
        dom.hintReminderTarget.textContent = t('mail.reminder_no_members');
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
      dom.labelReminderTarget.textContent = t('mail.reminder_target_managed_label');
    }
    const eligible = getManagedPersons().filter(
      (p) => !p?.is_minor && String(p?.email || '').trim()
    );
    if (eligible.length === 0) {
      dom.selectReminderTarget.appendChild(
        el('option', { value: '', text: t('mail.reminder_no_managed_email') })
      );
      if (dom.hintReminderTarget) {
        dom.hintReminderTarget.textContent = t('mail.reminder_no_managed_email');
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
    notify(t('mail.reminder_target_required'), 'error');
    return;
  }

  if (note && note.length > 500) {
    dom.inputReminderNote?.focus();
    notify(t('mail.invite_note_max'), 'error');
    return;
  }

  dom.btnSubmitEmailReminder.disabled = true;
  dom.btnSubmitEmailReminder.textContent = t('mail.sending');

  try {
    const res = await api.sendWishlistReminderEmail(groupId, { scope, target_id, note });
    const batch = res?.batch || { attempted: 0, sent: 0, skipped: 0, failed: 0 };
    closeModal(dom.modalEmailReminder);
    dom.formEmailReminder?.reset();

    const sent = Number(batch.sent) || 0;
    const skipped = Number(batch.skipped) || 0;
    const failed = Number(batch.failed) || 0;

    if (sent === 0 && skipped === 0 && failed === 0) {
      notify(t('mail.reminder_none_matched'), 'info');
    } else if (failed > 0) {
      notify(
        t('mail.reminder_sent_with_failed', { sent, skipped, failed }),
        sent > 0 ? 'info' : 'error'
      );
    } else if (skipped > 0) {
      notify(
        t('mail.reminder_sent_with_skipped', { sent, skipped }),
        sent > 0 ? 'success' : 'info'
      );
    } else {
      notify(t('mail.reminder_sent_simple', { sent }), 'success');
    }
    refreshMailActivity({ silent: true });
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(formatApiErrorToast(err, 'mail.reminder_send_error'), 'error');
  } finally {
    dom.btnSubmitEmailReminder.textContent = t('mail.reminder_submit');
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
    workspaceLoadSeq += 1;
    groupStatusLoadSeq += 1;
    setGroups(listRes?.groups || []);
    if (created?.id) {
      resetPresentComposer();
      setActiveGroupId(created.id);
    }
    renderWorkspace();
    await loadActiveGroupWorkspace();
    notify(t('toast.group_created', { name: created?.name || name }), 'success');
  } catch (err) {
    notify(formatApiErrorToast(err, 'toast.group_create_error'), 'error');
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
    workspaceLoadSeq += 1;
    groupStatusLoadSeq += 1;
    setGroups(listRes?.groups || []);
    if (joined?.id) {
      resetPresentComposer();
      setActiveGroupId(joined.id);
    }
    renderWorkspace();
    await loadActiveGroupWorkspace();
    notify(t('toast.group_joined', { name: joined?.name || t('group_bar.default_name') }), 'success');
  } catch (err) {
    notify(formatApiErrorToast(err, 'toast.group_join_error'), 'error');
  } finally {
    dom.btnSubmitJoin.disabled = false;
    dom.btnSubmitJoin.textContent = t('modal.join_group.submit');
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
    dom.btnConfirmDeleteGroup.textContent = t('delete_group.submit');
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
      dom.deleteGroupPreviewError.textContent = formatApiErrorToast(
        err,
        'delete_group.preview_error'
      );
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
    dom.btnConfirmDeleteGroup.textContent = t('delete_group.deleting');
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
    notify(t('delete_group.deleted_toast', { name: expectedName }), 'success');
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
      dom.btnConfirmDeleteGroup.textContent = t('delete_group.submit');
    }
    syncDeleteGroupConfirmState();
    notify(formatApiErrorToast(err, 'delete_group.delete_error'), 'error');
  }
}

/* ==========================================================================
   User Actions: URL Metadata Extraction & My Wishlist CRUD
   ========================================================================== */

function getWishFormContext(kind) {
  if (kind === 'edit') {
    return {
      kind: 'edit',
      state: wishFormState.edit,
      urlInput: dom.editPresentUrl,
      fetchBtn: dom.btnEditFetchUrl,
      statusBox: dom.editFetchStatus,
      nameInput: dom.editPresentName,
      descInput: dom.editPresentDescription,
      priceInput: dom.inputEditPrice,
      priceNoteBox: dom.editPriceCurrencyNote,
      targetInput: dom.editPresentTarget,
      imageInput: dom.editPresentImageUrl,
      previewWrapper: dom.editImagePreview,
      previewBox: dom.previewEditImageBox,
      emptyPreviewLabelKey: 'composer.no_image',
      errors: {
        url: document.getElementById('edit-present-url-error'),
        name: document.getElementById('edit-present-name-error'),
        description: document.getElementById('edit-present-description-error'),
        price: document.getElementById('input-edit-price-error'),
        target: document.getElementById('edit-present-target-error'),
        image: document.getElementById('edit-present-image-url-error'),
      },
    };
  }
  if (kind === 'target') {
    return {
      kind: 'target',
      state: wishFormState.target,
      urlInput: dom.inputTargetPresentUrl,
      fetchBtn: dom.btnTargetFetchUrl,
      statusBox: dom.targetFetchStatus,
      nameInput: dom.inputTargetPresentName,
      descInput: dom.inputTargetPresentDescription,
      priceInput: dom.inputTargetPresentPrice,
      priceNoteBox: dom.targetPriceCurrencyNote,
      imageInput: dom.inputTargetPresentImageUrl,
      previewWrapper: dom.targetImagePreview,
      previewBox: dom.previewTargetImageBox,
      emptyPreviewLabelKey: 'composer.no_image',
      errors: {
        url: document.getElementById('input-target-present-url-error'),
        name: document.getElementById('input-target-present-name-error'),
        description: document.getElementById('input-target-present-description-error'),
        price: document.getElementById('input-target-present-price-error'),
        image: document.getElementById('input-target-present-image-url-error'),
      },
    };
  }
  return {
    kind: 'composer',
    state: wishFormState.composer,
    urlInput: dom.inputPresentUrl,
    fetchBtn: dom.btnFetchUrl,
    statusBox: dom.fetchStatus,
    nameInput: dom.inputPresentName,
    descInput: dom.inputPresentDescription,
    priceInput: dom.inputPresentPrice,
    priceNoteBox: dom.presentPriceCurrencyNote,
    imageInput: dom.inputPresentImageUrl,
    previewWrapper: dom.composerPreview,
    previewBox: dom.previewPresentImageBox,
    emptyPreviewLabelKey: 'composer.preview_placeholder',
    errors: {
      url: document.getElementById('input-present-url-error'),
      name: document.getElementById('input-present-name-error'),
      description: document.getElementById('input-present-description-error'),
      price: document.getElementById('input-present-price-error'),
      image: document.getElementById('input-present-image-url-error'),
    },
  };
}

function setWishFieldError(inputEl, errorEl, message) {
  if (inputEl) {
    if (message) {
      inputEl.setAttribute('aria-invalid', 'true');
      inputEl.classList.add('input--invalid');
      syncAriaDescribedBy(inputEl, errorEl?.id, true);
    } else {
      inputEl.removeAttribute('aria-invalid');
      inputEl.classList.remove('input--invalid');
      syncAriaDescribedBy(inputEl, errorEl?.id, false);
    }
  }
  if (errorEl) {
    errorEl.textContent = message || '';
    errorEl.hidden = !message;
  }
}

function clearWishFormErrors(ctx) {
  setWishFieldError(ctx.urlInput, ctx.errors.url, '');
  setWishFieldError(ctx.nameInput, ctx.errors.name, '');
  setWishFieldError(ctx.descInput, ctx.errors.description, '');
  setWishFieldError(ctx.priceInput, ctx.errors.price, '');
  setWishFieldError(ctx.targetInput, ctx.errors.target, '');
  setWishFieldError(ctx.imageInput, ctx.errors.image, '');
}

function formatLocalizedFieldList(fieldKeys) {
  const labels = fieldKeys.map((k) => t(k));
  return formatList(labels, { type: 'conjunction', style: 'long' });
}

function mapScrapeErrorToLocalizedMessage(err) {
  const code = typeof err?.body?.error === 'string' ? err.body.error.trim().toLowerCase() : '';
  if (err?.status === 429 || code === 'rate_limited') {
    return t('composer.scrape_error.user_rate_limited');
  }
  const codeKeyMap = {
    scrape_captcha_required: 'composer.scrape_error.captcha_required',
    scrape_not_found: 'composer.scrape_error.not_found',
    scrape_rate_limited: 'composer.scrape_error.rate_limited',
    scrape_timeout: 'composer.scrape_error.timeout',
    scrape_too_many_redirects: 'composer.scrape_error.too_many_redirects',
    scrape_non_html: 'composer.scrape_error.non_html',
  };
  if (Object.hasOwn(codeKeyMap, code)) {
    return t(codeKeyMap[code]);
  }
  if (code === 'validation_error') {
    const msg = typeof err?.message === 'string' ? err.message.toLowerCase() : '';
    if (msg.includes('html')) {
      return t('composer.scrape_error.non_html');
    }
  }
  return t('composer.scrape_error.generic');
}

function clearStaleWishFields(ctx, fieldsToClear) {
  for (const field of fieldsToClear) {
    if (ctx.state.dirty.has(field)) continue;
    if (field === 'name' && ctx.nameInput) {
      ctx.nameInput.value = '';
    } else if (field === 'description' && ctx.descInput) {
      ctx.descInput.value = '';
    } else if (field === 'price' && ctx.priceInput) {
      ctx.priceInput.value = '';
    } else if (field === 'image' && ctx.imageInput) {
      ctx.imageInput.value = '';
      ctx.state.hasSharedPhoto = false;
      updateImagePreview(ctx.previewWrapper, ctx.previewBox, '', ctx.emptyPreviewLabelKey);
    }
    ctx.state.autoFilled.delete(field);
  }
}

function fillWishPhoto(ctx, url) {
  if (!ctx.imageInput || ctx.state.dirty.has('image')) return false;
  if (ctx.imageInput.value === url) return true;
  ctx.imageInput.value = url;
  setWishFieldError(ctx.imageInput, ctx.errors.image, '');
  ctx.state.autoFilled.add('image');
  updateImagePreview(
    ctx.previewWrapper, ctx.previewBox, url, ctx.emptyPreviewLabelKey, ctx.nameInput?.value.trim()
  );
  return true;
}

async function extractIntoWishForm(kind, rawUrl, { isAuto = false, sharedPhoto = null } = {}) {
  const ctx = getWishFormContext(kind);
  const safeUrl = normalizePastedStoreUrl(rawUrl);
  if (!safeUrl) {
    if (!isAuto) {
      setFetchStatus(ctx.statusBox, 'error', t('toast.url_invalid'));
      setWishFieldError(ctx.urlInput, ctx.errors.url, t('toast.present_url_invalid'));
      ctx.urlInput?.focus();
    }
    return;
  }

  setWishFieldError(ctx.urlInput, ctx.errors.url, '');
  // Re-pasting a resolved share link must keep the canonical URL in the form.
  const alreadyRequested = ctx.state.lastAutoUrls.has(safeUrl);
  if (isAuto && alreadyRequested && !sharedPhoto) return;

  if (ctx.urlInput && ctx.urlInput.value.trim() !== safeUrl) {
    ctx.urlInput.value = safeUrl;
  }

  abortWishFormExtraction(kind);
  const sameProduct = alreadyRequested || ctx.state.sourceUrl === safeUrl;
  if (!sameProduct) clearStaleWishFields(ctx, ctx.state.autoFilled);
  // Fill initially empty fields, but respect edits (even clears) made
  // while the request is pending.
  for (const [field, input] of [
    ['name', ctx.nameInput], ['description', ctx.descInput],
    ['price', ctx.priceInput], ['image', ctx.imageInput],
  ]) {
    if (!input?.value.trim()) ctx.state.dirty.delete(field);
  }
  // Keep a supplied photo even when the user saves before a slow store
  // responds. Never downgrade a selected store photo on a failed retry.
  if (sharedPhoto && (!ctx.imageInput?.value || ctx.state.hasSharedPhoto)) {
    ctx.state.hasSharedPhoto = fillWishPhoto(ctx, sharedPhoto);
  }

  const retry = ctx.state.sourceUrl === safeUrl;
  ctx.state.sourceUrl = safeUrl;
  // Only deduplicate the current lookup and its canonical URL. A previous
  // size must be fetched again when switching back to it.
  ctx.state.lastAutoUrls.clear();
  ctx.state.lastAutoUrls.add(safeUrl);

  const expectedGroupId = state.activeGroupId;
  const seq = ctx.state.seq;
  const controller = typeof AbortController === 'function' ? new AbortController() : null;
  ctx.state.controller = controller;

  setFetchButtonBusy(ctx.fetchBtn, true);
  setPriceCurrencyNote(ctx.priceNoteBox, '', ctx.priceInput);
  setFetchStatus(ctx.statusBox, 'loading', t('toast.url_fetching'));

  try {
    const meta = await api.extractUrlMetadata(safeUrl, {
      signal: controller ? controller.signal : undefined,
    });
    if (seq !== ctx.state.seq || String(state.activeGroupId) !== String(expectedGroupId)) {
      return;
    }

    // Apply canonical resolved URL (cleans short links & long Amazon tracking params)
    const canonicalUrl = sanitizeHttpUrl(meta?.url);
    const effectiveUrl = canonicalUrl || safeUrl;
    if (canonicalUrl && ctx.urlInput) {
      ctx.urlInput.value = canonicalUrl;
      ctx.state.lastAutoUrls.add(canonicalUrl);
    }
    ctx.state.sourceUrl = effectiveUrl;

    // Dated listings may fill gaps, but cannot supersede a live result,
    // a supplied photo, or a field the user edited during the lookup.
    const catalogDate = meta?.catalog_date;
    const canOverwrite = (fieldName, inputEl) =>
      inputEl && !ctx.state.dirty.has(fieldName) && !(catalogDate && inputEl.value.trim());
    const shouldClearMissing = (fieldName) => !catalogDate && ctx.state.autoFilled.has(fieldName);

    const filledFieldKeys = [];
    let skippedDirtyCount = 0;

    if (meta?.name) {
      if (canOverwrite('name', ctx.nameInput)) {
        ctx.nameInput.value = truncateWishText(meta.name, 200);
        setWishFieldError(ctx.nameInput, ctx.errors.name, '');
        ctx.state.dirty.delete('name');
        ctx.state.autoFilled.add('name');
        filledFieldKeys.push('composer.field_name');
      } else {
        skippedDirtyCount += 1;
      }
    } else if (shouldClearMissing('name')) {
      clearStaleWishFields(ctx, ['name']);
    }

    if (meta?.description) {
      if (canOverwrite('description', ctx.descInput)) {
        ctx.descInput.value = truncateWishText(meta.description, 2000);
        setWishFieldError(ctx.descInput, ctx.errors.description, '');
        ctx.state.dirty.delete('description');
        ctx.state.autoFilled.add('description');
        filledFieldKeys.push('composer.field_description');
      } else {
        skippedDirtyCount += 1;
      }
    } else if (shouldClearMissing('description')) {
      clearStaleWishFields(ctx, ['description']);
    }

    const activeCurrency = String(getActiveCurrency() || 'EUR').toUpperCase();
    const extractedCurrency =
      typeof meta?.currency === 'string' && meta.currency.trim()
        ? meta.currency.trim().toUpperCase()
        : null;
    const hasPrice =
      typeof meta?.price_cents === 'number' &&
      Number.isFinite(meta.price_cents) &&
      meta.price_cents >= 0;

    let currencyMismatch = false;
    if (hasPrice && ctx.priceInput) {
      if (extractedCurrency && extractedCurrency !== activeCurrency) {
        currencyMismatch = true;
        if (shouldClearMissing('price')) {
          clearStaleWishFields(ctx, ['price']);
        }
        const foreignFormatted = formatCents(meta.price_cents, extractedCurrency);
        setPriceCurrencyNote(
          ctx.priceNoteBox,
          t('composer.currency_mismatch', {
            price: foreignFormatted,
            extractedCurrency,
            circleCurrency: formatCurrencyCodeLabel(activeCurrency),
            activeCurrency,
          }),
          ctx.priceInput
        );
      } else if (canOverwrite('price', ctx.priceInput)) {
        ctx.priceInput.value = centsToInputValue(meta.price_cents);
        setWishFieldError(ctx.priceInput, ctx.errors.price, '');
        ctx.state.dirty.delete('price');
        ctx.state.autoFilled.add('price');
        filledFieldKeys.push('composer.field_price');
        if (!extractedCurrency) {
          setPriceCurrencyNote(
            ctx.priceNoteBox,
            t('composer.currency_unverified', {
              circleCurrency: formatCurrencyCodeLabel(activeCurrency),
            }),
            ctx.priceInput
          );
        }
      } else {
        skippedDirtyCount += 1;
      }
    } else if (ctx.priceInput && shouldClearMissing('price')) {
      clearStaleWishFields(ctx, ['price']);
    }

    const storePhoto = sanitizeHttpUrl(meta?.image_url);
    if (ctx.imageInput) {
      if (storePhoto) {
        if (canOverwrite('image', ctx.imageInput) && fillWishPhoto(ctx, storePhoto)) {
          ctx.state.hasSharedPhoto = false;
          filledFieldKeys.push('composer.field_photo');
        } else {
          skippedDirtyCount += 1;
        }
      } else if (!retry && !ctx.state.hasSharedPhoto && shouldClearMissing('image')) {
        clearStaleWishFields(ctx, ['image']);
      }
    }

    const site = typeof meta?.site_name === 'string' && meta.site_name.trim() ? meta.site_name.trim() : '';
    const hasNameNow = Boolean(ctx.nameInput?.value.trim());
    const hasDescNow = Boolean(ctx.descInput?.value.trim());
    const fieldsFormatted = formatLocalizedFieldList(filledFieldKeys);

    if (catalogDate) {
      // Format a calendar day in local time, including west of UTC.
      const date = formatDate(`${catalogDate}T12:00:00`);
      setFetchStatus(
        ctx.statusBox,
        hasNameNow && hasDescNow ? 'success' : 'warning',
        filledFieldKeys.length
          ? t('composer.catalog_filled', { fields: fieldsFormatted, date })
          : t('composer.catalog_kept', { date })
      );
    } else if (ctx.state.hasSharedPhoto) {
      setFetchStatus(ctx.statusBox, 'warning', t('composer.url_shared_photo'));
    } else if (meta?.link_only === true) {
      setFetchStatus(ctx.statusBox, 'warning', t('composer.url_filled_link_only'));
    } else if (filledFieldKeys.length === 0) {
      if (currencyMismatch) {
        setFetchStatus(
          ctx.statusBox,
          'warning',
          site
            ? t('composer.url_currency_only_with_site', { site })
            : t('composer.url_currency_only_generic')
        );
      } else if (skippedDirtyCount > 0) {
        setFetchStatus(
          ctx.statusBox,
          'success',
          site
            ? t('composer.url_kept_edits_with_site', { site })
            : t('composer.url_kept_edits_generic')
        );
      } else {
        setFetchStatus(
          ctx.statusBox,
          'warning',
          site
            ? t('composer.url_no_details_with_site', { site })
            : t('composer.url_no_details_generic')
        );
      }
    } else if (!hasNameNow || !hasDescNow) {
      const key =
        !hasNameNow && !hasDescNow
          ? site
            ? 'composer.url_filled_missing_both_with_site'
            : 'composer.url_filled_missing_both_generic'
          : !hasNameNow
            ? site
              ? 'composer.url_filled_missing_name_with_site'
              : 'composer.url_filled_missing_name_generic'
            : site
              ? 'composer.url_filled_missing_desc_with_site'
              : 'composer.url_filled_missing_desc_generic';
      setFetchStatus(ctx.statusBox, 'warning', t(key, { fields: fieldsFormatted, site }));
    } else if (currencyMismatch) {
      setFetchStatus(
        ctx.statusBox,
        'success',
        site
          ? t('composer.url_filled_check_currency_with_site', { fields: fieldsFormatted, site })
          : t('composer.url_filled_check_currency_generic', { fields: fieldsFormatted })
      );
    } else {
      setFetchStatus(
        ctx.statusBox,
        'success',
        site
          ? t('composer.url_filled_ready_with_site', { fields: fieldsFormatted, site })
          : t('composer.url_filled_ready_generic', { fields: fieldsFormatted })
      );
    }
  } catch (err) {
    if (err && err.name === 'AbortError') return;
    if (seq !== ctx.state.seq || String(state.activeGroupId) !== String(expectedGroupId)) {
      return;
    }
    ctx.state.lastAutoUrls.delete(safeUrl);
    setFetchStatus(ctx.statusBox, 'error', mapScrapeErrorToLocalizedMessage(err));
  } finally {
    if (seq === ctx.state.seq) {
      ctx.state.controller = null;
      setFetchButtonBusy(ctx.fetchBtn, false);
    }
  }
}

function resetPresentComposer() {
  if (!dom.addPresentForm) return;
  abortWishFormExtraction('composer');
  dom.addPresentForm.reset();
  wishFormState.composer.lastAutoUrls.clear();
  wishFormState.composer.hasSharedPhoto = false;
  wishFormState.composer.sourceUrl = '';
  wishFormState.composer.dirty.clear();
  wishFormState.composer.autoFilled.clear();
  const ctx = getWishFormContext('composer');
  clearWishFormErrors(ctx);
  setFetchStatus(dom.fetchStatus, '', '');
  setPriceCurrencyNote(dom.presentPriceCurrencyNote, '', dom.inputPresentPrice);
  updateComposerImagePreview('');
  renderComposerTargetSelector();
}

function validateWishFormFields(ctx) {
  clearWishFormErrors(ctx);
  const rawUrl = ctx.urlInput?.value.trim() || '';
  const name = ctx.nameInput?.value.trim() || '';
  const description = ctx.descInput?.value.trim() || '';
  const rawImageUrl = ctx.imageInput?.value.trim() || '';
  const priceParsed = parsePriceToCents(ctx.priceInput?.value, {
    currency: getActiveCurrency(),
  });

  const fail = (inputEl, errorEl, message) => {
    setWishFieldError(inputEl, errorEl, message);
    inputEl?.focus();
    notify(message, 'error');
    return null;
  };

  if (!rawUrl) {
    return fail(ctx.urlInput, ctx.errors.url, t('toast.present_url_required'));
  }

  const url = normalizePastedStoreUrl(rawUrl);
  if (!url) {
    return fail(ctx.urlInput, ctx.errors.url, t('toast.present_url_invalid'));
  }
  if (url.length > 2048) {
    return fail(ctx.urlInput, ctx.errors.url, t('toast.present_url_max'));
  }
  if (ctx.urlInput && ctx.urlInput.value.trim() !== url) {
    ctx.urlInput.value = url;
  }

  if (!name) {
    return fail(ctx.nameInput, ctx.errors.name, t('toast.present_name_required'));
  }
  if (name.length > 200) {
    return fail(ctx.nameInput, ctx.errors.name, t('toast.present_name_max'));
  }

  if (!description) {
    return fail(ctx.descInput, ctx.errors.description, t('toast.present_desc_required'));
  }
  if (description.length > 2000) {
    return fail(ctx.descInput, ctx.errors.description, t('toast.present_desc_max'));
  }

  if (!priceParsed.ok) {
    return fail(ctx.priceInput, ctx.errors.price, priceParsed.error);
  }

  const image_url = rawImageUrl ? sanitizeHttpUrl(rawImageUrl) : '';
  if (rawImageUrl && !image_url) {
    return fail(ctx.imageInput, ctx.errors.image, t('toast.image_url_invalid'));
  }
  if (image_url && image_url.length > 2048) {
    return fail(ctx.imageInput, ctx.errors.image, t('toast.image_url_max'));
  }

  return { name, description, url, image_url, price_cents: priceParsed.value };
}

async function handleAddPresentSubmit(event) {
  event.preventDefault();
  if (!state.activeGroupId) return;

  const validated = validateWishFormFields(getWishFormContext('composer'));
  if (!validated) return;
  abortWishFormExtraction('composer');

  const payload = { ...validated };

  const targetVal = dom.selectPresentTarget?.value || 'self';
  let targetKind = 'self';
  let targetLabel = '';
  if (targetVal.startsWith('subgroup:')) {
    const sgId = targetVal.slice('subgroup:'.length);
    payload.target = { kind: 'subgroup', id: sgId };
    targetKind = 'subgroup';
    const sg = getSubgroups().find((s) => String(s.id) === sgId);
    targetLabel = sg?.name || t('people.family_fallback');
  } else if (targetVal.startsWith('person:')) {
    const pId = targetVal.slice('person:'.length);
    payload.target = { kind: 'managed_person', id: pId };
    targetKind = 'managed_person';
    const p = getManagedPersons().find((mp) => String(mp.id) === pId);
    targetLabel = p?.name || t('people.person_fallback');
  } else if (targetVal.startsWith('user:')) {
    const uId = targetVal.slice('user:'.length);
    payload.target = { kind: 'account_user', id: uId };
    targetKind = 'account_user';
    const member = getMembers().find((m) => String(m.id) === uId);
    targetLabel = member?.name || t('app.member_fallback');
  }

  const groupId = state.activeGroupId;
  dom.btnAddPresent.disabled = true;
  dom.btnAddPresent.textContent = t('composer.submitting');

  try {
    await api.createPresent(groupId, payload);
    resetPresentComposer();
    if (targetKind === 'self') {
      await refreshMyWishlistData();
      notify(t('toast.present_added', { name: validated.name }), 'success');
    } else {
      await loadActiveGroupWorkspace();
      if (targetKind === 'account_user') {
        notify(t('admin.added_member_wish_toast', { name: targetLabel }), 'success');
      } else if (targetKind === 'managed_person') {
        notify(
          t('admin.added_person_wish_toast', { item: validated.name, name: targetLabel }),
          'success'
        );
      } else {
        notify(
          t('admin.added_family_wish_toast', { item: validated.name, name: targetLabel }),
          'success'
        );
      }
    }
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(formatApiErrorToast(err, 'toast.present_add_error'), 'error');
  } finally {
    dom.btnAddPresent.disabled = false;
    syncComposerSubmitButtonLabel();
  }
}

function resolveEditPresentOriginContext(presentId, found) {
  const source = found?.source || 'my';
  const openedInTab = state.activeTab || 'my-wishlist';
  let openedCardIndex = 0;
  let openedRecipientKey = '';

  const panel = openedInTab === 'others-wishlists' ? dom.panelOthersWishlists : dom.panelMyWishlist;
  const triggerBtn = panel.querySelector(
    `[data-action="edit-present"][data-present-id="${CSS.escape(String(presentId))}"]`
  );
  if (triggerBtn) {
    const recipientSection = triggerBtn.closest('.recipient-section');
    if (recipientSection?.dataset?.recipientKey) {
      openedRecipientKey = recipientSection.dataset.recipientKey;
    }
    const grid = triggerBtn.closest('.presents-grid');
    if (grid) {
      const buttons = Array.from(grid.querySelectorAll('[data-action="edit-present"]'));
      const idx = buttons.indexOf(triggerBtn);
      if (idx >= 0) openedCardIndex = idx;
    }
  }
  return { openedInTab, openedInSource: source, openedCardIndex, openedRecipientKey };
}

function makeFocusableHeading(elNode) {
  if (!elNode) return null;
  if (!elNode.hasAttribute('tabindex')) {
    elNode.setAttribute('tabindex', '-1');
  }
  return elNode;
}

function resolveEditPresentReturnFocus(presentId, origin) {
  const idEsc = CSS.escape(String(presentId));
  const activePanelId =
    state.activeTab === 'others-wishlists'
      ? 'panel-others-wishlists'
      : state.activeTab === 'my-buying'
        ? 'panel-my-buying'
        : state.activeTab === 'people-families'
          ? 'panel-people-families'
          : state.activeTab === 'group-status'
            ? 'panel-group-status'
            : 'panel-my-wishlist';
  const activePanel = document.getElementById(activePanelId);

  // 1. If the edited card is still visible in the active tab panel, return focus to its Edit button.
  if (activePanel && !activePanel.hidden) {
    const sameCardBtn = activePanel.querySelector(
      `[data-action="edit-present"][data-present-id="${idEsc}"]`
    );
    if (sameCardBtn && !sameCardBtn.closest('[hidden]')) {
      return sameCardBtn;
    }
  }

  // 2. If the wish moved away from My Wishlist or My Subgroup Wishlist, focus adjacent Edit button or section heading.
  if (origin.openedInTab === 'my-wishlist') {
    const primaryGrid =
      origin.openedInSource === 'my_subgroup' ? dom.mySubgroupWishlistGrid : dom.myWishlistGrid;
    if (primaryGrid && !primaryGrid.closest('[hidden]')) {
      const btns = Array.from(primaryGrid.querySelectorAll('[data-action="edit-present"]'));
      if (btns.length > 0) {
        return btns[Math.min(origin.openedCardIndex, btns.length - 1)];
      }
    }
    const fallbackMyBtns = dom.myWishlistGrid
      ? Array.from(dom.myWishlistGrid.querySelectorAll('[data-action="edit-present"]'))
      : [];
    if (fallbackMyBtns.length > 0) {
      return fallbackMyBtns[0];
    }
    const myHeading = document.querySelector('#panel-my-wishlist .section-head h2');
    if (myHeading) return makeFocusableHeading(myHeading);
  }

  // 3. If the wish moved away from a Group Wishlists section, focus adjacent Edit button or section CTA/heading.
  if (origin.openedInTab === 'others-wishlists') {
    if (origin.openedRecipientKey && dom.othersContainer) {
      const origSection = dom.othersContainer.querySelector(
        `.recipient-section[data-recipient-key="${CSS.escape(origin.openedRecipientKey)}"]`
      );
      if (origSection && !origSection.closest('[hidden]')) {
        const btns = Array.from(origSection.querySelectorAll('[data-action="edit-present"]'));
        if (btns.length > 0) {
          return btns[Math.min(origin.openedCardIndex, btns.length - 1)];
        }
        const addBtn = origSection.querySelector(
          '[data-action="add-for-target"], [data-action="add-member-wish"]'
        );
        if (addBtn) return addBtn;
        const heading = origSection.querySelector('h3');
        if (heading) return makeFocusableHeading(heading);
      }
    }
    const activeFilterPill = document.querySelector(
      '#panel-others-wishlists .filter-pill[aria-pressed="true"]'
    );
    if (activeFilterPill) return activeFilterPill;
    const othersHeading = document.querySelector('#panel-others-wishlists .section-head h2');
    if (othersHeading) return makeFocusableHeading(othersHeading);
  }

  // 4. Ultimate non-body fallback: active tab button or main content landmark.
  return (
    document.querySelector('.workspace-tab[aria-selected="true"]') ||
    document.getElementById('app-main-content') ||
    null
  );
}

function openEditPresentModal(presentId) {
  const found = findAnyPresentById(presentId, state.activeTab);
  const present = found?.present;
  if (!present) return;

  abortWishFormExtraction('edit');
  // A saved link has not been looked up in this dialog yet. Allow an
  // explicit paste of the same URL to recover a missing photo or price.
  wishFormState.edit.lastAutoUrls.clear();
  wishFormState.edit.hasSharedPhoto = false;
  wishFormState.edit.sourceUrl = present.url || '';
  wishFormState.edit.dirty.clear();
  wishFormState.edit.autoFilled.clear();

  // Seed dirty set with existing saved wish fields so pasting a new URL that fails,
  // returns partial metadata, or mismatches currency NEVER wipes the user's saved content.
  if (present.name && String(present.name).trim()) wishFormState.edit.dirty.add('name');
  if (present.description && String(present.description).trim()) {
    wishFormState.edit.dirty.add('description');
  }
  if (typeof present.price_cents === 'number' && Number.isFinite(present.price_cents)) {
    wishFormState.edit.dirty.add('price');
  }
  if (present.image_url && String(present.image_url).trim()) {
    wishFormState.edit.dirty.add('image');
  }

  const origin = resolveEditPresentOriginContext(present.id, found);
  const initialTargetVal = resolvePresentTargetValue(present, found);
  editModalTargetState = {
    ...origin,
    presentId: String(present.id),
    initialValue: initialTargetVal,
    fallbackLabel: present.target_name || found?.ownerName || '',
    allowOtherSubgroups: isActiveGroupAdmin() || present.created_by_me === true,
  };
  dom.editPresentTarget.disabled = false;

  dom.editPresentId.value = String(present.id);
  dom.editPresentUrl.value = present.url || '';
  dom.editPresentName.value = present.name || '';
  dom.editPresentDescription.value = present.description || '';
  if (dom.inputEditPrice) {
    dom.inputEditPrice.value = centsToInputValue(present.price_cents);
  }
  dom.editPresentImageUrl.value = present.image_url || '';
  clearWishFormErrors(getWishFormContext('edit'));
  renderEditPresentTargetSelector({ preserveSelection: false });
  syncCurrencyUI();
  setFetchStatus(dom.editFetchStatus, '', '');
  setPriceCurrencyNote(dom.editPriceCurrencyNote, '', dom.inputEditPrice);
  updateImagePreview(
    dom.editImagePreview,
    dom.previewEditImageBox,
    present.image_url || '',
    'composer.no_image',
    present.name || ''
  );
  openModal(dom.modalEditPresent);
  dom.editPresentName.focus();
}

async function handleEditPresentSubmit(event) {
  event.preventDefault();
  if (!state.activeGroupId || !editModalTargetState || dom.btnSavePresent.disabled) return;

  const ctx = getWishFormContext('edit');
  const presentId = dom.editPresentId.value;
  const validated = validateWishFormFields(ctx);
  if (!validated) return;
  abortWishFormExtraction('edit');

  const nextTargetVal = dom.editPresentTarget?.value || editModalTargetState.initialValue;
  const targetChanged = nextTargetVal !== editModalTargetState.initialValue;
  const payload = { ...validated };
  if (targetChanged) {
    const encodedTarget = encodeTargetValueToApiPayload(nextTargetVal);
    if (encodedTarget) {
      payload.target = encodedTarget;
    }
  }

  const originSnapshot = editModalTargetState;
  const stillEditing = () => dom.modalEditPresent.open && editModalTargetState === originSnapshot;
  const targetCleanLabel = resolveTargetCleanLabel(
    nextTargetVal,
    editModalTargetState.fallbackLabel
  );

  const groupId = state.activeGroupId;
  dom.btnSavePresent.disabled = true;
  dom.editPresentTarget.disabled = true;
  dom.btnSavePresent.textContent = t('modal.saving');
  let focusOnError = null;

  try {
    const expected = encodeTargetValueToApiPayload(editModalTargetState.initialValue);
    await api.updatePresent(groupId, presentId, payload, expected);
    if (state.activeGroupId !== groupId) return;
    // The PUT committed. Refresh both sides of the move together. The workspace
    // loader reports any read failure separately so we never invite a second PUT.
    await loadActiveGroupWorkspace();
    if (state.activeGroupId !== groupId) return;
    if (stillEditing()) {
      const returnFocusTo = resolveEditPresentReturnFocus(presentId, originSnapshot);
      closeModal(dom.modalEditPresent, { returnFocusTo });
    } else if (dom.modalEditPresent.open && editModalTargetState) {
      // The refresh replaced the button that opened the newer dialog.
      setModalReturnFocus(
        dom.modalEditPresent,
        resolveEditPresentReturnFocus(editModalTargetState.presentId, editModalTargetState)
      );
    }

    if (targetChanged) {
      let movedMsg;
      if (nextTargetVal === 'self') {
        movedMsg = t('toast.present_moved_self', { name: validated.name });
      } else if (nextTargetVal.startsWith('subgroup:')) {
        movedMsg = t('toast.present_moved_family', {
          name: validated.name,
          target: targetCleanLabel,
        });
      } else {
        movedMsg = t('toast.present_moved_person', {
          name: validated.name,
          target: targetCleanLabel,
        });
      }
      notify(movedMsg, 'success');
      announce(movedMsg);
    } else {
      notify(t('toast.present_updated', { name: validated.name }), 'success');
    }
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    if (state.activeGroupId !== groupId) return;
    const msg = formatApiErrorToast(err, 'toast.present_save_error');
    if (!stillEditing()) {
      notify(msg, 'error');
      return;
    }
    if (
      targetChanged &&
      (err?.status === 400 || err?.status === 403 || err?.status === 404 || err?.status === 409)
    ) {
      setWishFieldError(ctx.targetInput, ctx.errors.target, msg);
      if (dom.editPresentTarget && !dom.fieldEditPresentTarget?.hidden) {
        focusOnError = dom.editPresentTarget;
      } else {
        focusOnError = dom.btnSavePresent;
      }
    } else {
      focusOnError = dom.btnSavePresent;
    }
    notify(msg, 'error');
  } finally {
    dom.btnSavePresent.disabled = false;
    dom.editPresentTarget.disabled = false;
    dom.btnSavePresent.textContent = t('modal.save_changes');
    if (focusOnError && dom.modalEditPresent?.open) {
      focusOnError.focus();
    }
  }
}

/* ==========================================================================
   Add Gift for Member (Admin), Non-Login Person (Child) or Family / Subgroup
   ========================================================================== */

let activeTargetPresentName = '';

function openAddTargetPresentModal({ targetKind, targetId, targetName }) {
  if (!dom.modalAddTargetPresent) return;
  abortWishFormExtraction('target');
  dom.formAddTargetPresent.reset();
  wishFormState.target.lastAutoUrls.clear();
  wishFormState.target.hasSharedPhoto = false;
  wishFormState.target.sourceUrl = '';
  wishFormState.target.dirty.clear();
  wishFormState.target.autoFilled.clear();
  activeTargetPresentName = targetName || t('people.person_fallback');
  clearWishFormErrors(getWishFormContext('target'));
  setFetchStatus(dom.targetFetchStatus, '', '');
  setPriceCurrencyNote(dom.targetPriceCurrencyNote, '', dom.inputTargetPresentPrice);
  updateImagePreview(dom.targetImagePreview, dom.previewTargetImageBox, '', 'composer.no_image');
  syncCurrencyUI();

  dom.targetPresentKind.value = targetKind;
  dom.targetPresentId.value = String(targetId);

  if (targetKind === 'subgroup') {
    dom.modalAddTargetPresentTitle.textContent = t('modal.target_present.family_title', {
      name: targetName,
    });
    dom.modalAddTargetPresentSubtitle.textContent = t('modal.target_present.family_subtitle');
  } else if (targetKind === 'account_user') {
    dom.modalAddTargetPresentTitle.textContent = t('admin.target_member_title', {
      name: targetName,
    });
    dom.modalAddTargetPresentSubtitle.textContent = t('admin.target_member_subtitle', {
      name: targetName,
    });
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
  const validated = validateWishFormFields(getWishFormContext('target'));
  if (!validated) return;
  abortWishFormExtraction('target');

  const groupId = state.activeGroupId;
  dom.btnSubmitTargetPresent.disabled = true;
  dom.btnSubmitTargetPresent.textContent = t('composer.submitting');

  try {
    await api.createPresent(groupId, {
      ...validated,
      target: {
        kind: target_kind,
        id: target_id,
      },
    });
    closeModal(dom.modalAddTargetPresent);
    await loadActiveGroupWorkspace();
    if (target_kind === 'account_user' && activeTargetPresentName) {
      notify(t('admin.added_member_wish_toast', { name: activeTargetPresentName }), 'success');
    } else {
      notify(t('toast.target_added', { name: validated.name }), 'success');
    }
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(formatApiErrorToast(err, 'toast.target_add_error'), 'error');
  } finally {
    dom.btnSubmitTargetPresent.disabled = false;
    dom.btnSubmitTargetPresent.textContent = t('modal.target_present.submit');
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
  const found = findAnyPresentById(presentId, state.activeTab);
  const present = found?.present;
  if (!present) return;

  const source = found?.source || 'my';
  const ownerName = found?.ownerName || '';
  const whereText =
    (source === 'member' || source === 'managed_person' || source === 'subgroup') && ownerName
      ? t('admin.delete_member_wish_suffix', { name: ownerName })
      : source === 'my_subgroup'
        ? t('admin.delete_family_wish_suffix')
        : t('modal.delete.present_suffix');

  state.pendingDeletePresent = present;
  configureConfirmDeleteModal({
    heading: t('modal.delete.present_title'),
    bodyPrefix: t('modal.delete.present_prefix'),
    strongText: present.name || t('modal.delete.present_fallback'),
    bodySuffix: whereText,
    cancelLabel: t('modal.delete.present_cancel'),
    confirmLabel: t('modal.delete.present_confirm'),
    action: { type: 'present', item: present, source, ownerName },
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
  const groupId = state.activeGroupId;
  if (!pending || !groupId) return;

  const originalLabel = dom.btnConfirmDelete.textContent || t('admin.remove_btn');
  dom.btnConfirmDelete.disabled = true;
  dom.btnConfirmDelete.textContent = t('modal.delete.removing');

  try {
    if (pending.type === 'present') {
      const expected = encodeTargetValueToApiPayload(resolvePresentTargetValue(pending.item, pending));
      await api.deletePresent(groupId, pending.item.id, expected);
      state.pendingDeletePresent = null;
      state.pendingConfirmAction = null;
      closeModal(dom.modalConfirmDelete);
      await Promise.all([
        refreshMyWishlistData(),
        refreshCoordinationData({ includeStatus: false }),
      ]);
      const toastMsg =
        (pending.source === 'member' ||
          pending.source === 'managed_person' ||
          pending.source === 'subgroup') &&
        pending.ownerName
          ? t('admin.removed_member_wish_toast', {
              item: pending.item.name,
              name: pending.ownerName,
            })
          : t('toast.present_removed', { name: pending.item.name });
      notify(toastMsg, 'info');
    } else if (pending.type === 'subgroup') {
      await api.deleteSubgroup(groupId, pending.item.id);
      state.pendingConfirmAction = null;
      closeModal(dom.modalConfirmDelete);
      await loadActiveGroupWorkspace();
      notify(t('toast.family_deleted', { name: pending.item.name }), 'info');
    } else if (pending.type === 'managed_person') {
      await api.deleteManagedPerson(groupId, pending.item.id);
      state.pendingConfirmAction = null;
      closeModal(dom.modalConfirmDelete);
      await loadActiveGroupWorkspace();
      notify(t('toast.person_removed', { name: pending.item.name }), 'info');
    }
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(formatApiErrorToast(err, 'toast.remove_error'), 'error');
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
    dom.btnConfirmAdminReveal.textContent = t('present.updating');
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
      actualReveal ? t('admin.reveal_enabled_toast') : t('admin.reveal_disabled_toast'),
      actualReveal ? 'info' : 'success'
    );
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(formatApiErrorToast(err, 'admin.reveal_error'), 'error');
  } finally {
    adminRevealToggleInFlight = false;
    if (dom.btnConfirmAdminReveal) {
      dom.btnConfirmAdminReveal.disabled = false;
      dom.btnConfirmAdminReveal.textContent = t('admin.reveal_modal_confirm');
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
    notify(t('admin.edit_group_name_required'), 'error');
    return;
  }
  if (name.length > 100) {
    dom.inputEditGroupName?.focus();
    notify(t('toast.group_name_max'), 'error');
    return;
  }
  if (description.length > 500) {
    dom.inputEditGroupDesc?.focus();
    notify(t('toast.group_desc_max'), 'error');
    return;
  }

  const prevCurrency = getActiveCurrency();
  dom.btnSubmitEditGroup.disabled = true;
  dom.btnSubmitEditGroup.textContent = t('modal.saving');

  try {
    const res = await api.updateGroup(groupId, { name, description, currency });
    if (res?.group) {
      setGroupWorkspaceData({ group: res.group });
    }
    const nextCurrency = res?.group?.currency || currency;
    if (String(prevCurrency).toUpperCase() !== String(nextCurrency).toUpperCase()) {
      setPriceCurrencyNote(dom.presentPriceCurrencyNote, '', dom.inputPresentPrice);
      if (wishFormState.composer.autoFilled.has('price') && !wishFormState.composer.dirty.has('price')) {
        clearStaleWishFields(getWishFormContext('composer'), ['price']);
      }
    }
    closeModal(dom.modalEditGroup);
    await loadActiveGroupWorkspace();
    notify(t('admin.edit_group_updated_toast', { name: res?.group?.name || name }), 'success');
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(formatApiErrorToast(err, 'admin.edit_group_error'), 'error');
  } finally {
    dom.btnSubmitEditGroup.disabled = false;
    dom.btnSubmitEditGroup.textContent = t('admin.edit_group_submit');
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
      ? t('admin.add_member_send_invite_hint')
      : t('admin.add_member_send_invite_disabled_hint');
  }
}

function populateAdminMemberSubgroupSelect() {
  if (!dom.selectAdminMemberSubgroup) return;
  dom.selectAdminMemberSubgroup.replaceChildren();
  dom.selectAdminMemberSubgroup.appendChild(
    el('option', { value: '', text: t('people.no_family_option'), selected: true })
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
    notify(t('admin.add_member_email_invalid'), 'error');
    return;
  }

  dom.btnSubmitAdminAddMember.disabled = true;
  dom.btnSubmitAdminAddMember.textContent = t('composer.submitting');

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
    const mailNote = res?.invite_email_sent ? t('admin.add_member_invite_sent_note') : '';
    if (res?.outcome === 'member_added') {
      notify(t('admin.add_member_added_direct', { name: displayLabel, mailNote }), 'success');
    } else {
      notify(t('admin.add_member_added_pending', { name: displayLabel, mailNote }), 'success');
    }
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(formatApiErrorToast(err, 'admin.add_member_error'), 'error');
  } finally {
    dom.btnSubmitAdminAddMember.disabled = false;
    dom.btnSubmitAdminAddMember.textContent = t('admin.add_member_submit');
  }
}

async function handleToggleMemberAdmin(buttonEl) {
  const groupId = state.activeGroupId;
  if (!groupId || !isActiveGroupAdmin() || !buttonEl) return;

  const userId = buttonEl.dataset.userId;
  const nextAdmin = buttonEl.dataset.nextAdmin === 'true';
  if (!userId) return;

  const member = getMembers().find((m) => String(m.id) === String(userId));
  const memberName = member?.name || t('app.member_fallback');

  buttonEl.disabled = true;
  try {
    const res = await api.setMemberAdmin(groupId, userId, nextAdmin);
    if (res?.group) {
      setGroupWorkspaceData({ group: res.group });
    }
    await loadActiveGroupWorkspace();
    notify(
      nextAdmin
        ? t('admin.role_granted_toast', { name: memberName })
        : t('admin.role_revoked_toast', { name: memberName }),
      'success'
    );
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(formatApiErrorToast(err, 'admin.role_update_error'), 'error');
    buttonEl.disabled = false;
  }
}

async function handleRemovePendingMember(buttonEl) {
  const groupId = state.activeGroupId;
  if (!groupId || !isActiveGroupAdmin() || !buttonEl) return;

  const pendingId = String(buttonEl.dataset.pendingId || '').trim();
  const pendingLabel = buttonEl.dataset.pendingLabel || t('admin.pending_fallback');
  if (!pendingId || state.busyPendingResendIds.has(pendingId)) return;

  buttonEl.disabled = true;
  try {
    const res = await api.removePendingMember(groupId, pendingId);
    if (res?.group) {
      setGroupWorkspaceData({ group: res.group });
    }
    await loadActiveGroupWorkspace();
    notify(t('admin.pending_removed_toast', { name: pendingLabel }), 'info');
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(formatApiErrorToast(err, 'admin.pending_remove_error'), 'error');
    buttonEl.disabled = false;
  }
}

function getAllPendingResendButtons(pendingId) {
  if (!pendingId) return [];
  return Array.from(
    document.querySelectorAll(
      `[data-action="resend-pending-invite"][data-pending-id="${CSS.escape(pendingId)}"]`
    )
  );
}

let pendingResendReqSeq = 0;

async function handleResendPendingInvite(buttonEl) {
  const groupId = state.activeGroupId;
  if (!groupId || !isActiveGroupAdmin() || !isMailConfigured() || !buttonEl) return;

  const pendingId = String(buttonEl.dataset.pendingId || '').trim();
  const displayName = buttonEl.dataset.pendingLabel || t('admin.pending_fallback');
  if (!pendingId || state.busyPendingResendIds.has(pendingId)) return;

  const reqToken = ++pendingResendReqSeq;
  const reqWorkspaceSeq = workspaceLoadSeq;
  let reloadedWorkspaceSelf = false;
  const isStillActiveContext = () =>
    String(state.activeGroupId) === String(groupId) &&
    (reloadedWorkspaceSelf || reqWorkspaceSeq === workspaceLoadSeq);

  const wasFocused = document.activeElement === buttonEl;
  const startedInStatus = Boolean(buttonEl.closest('#panel-group-status'));
  const panelRoot = startedInStatus
    ? dom.panelGroupStatus
    : document.getElementById('people-section');

  state.busyPendingResendIds.set(pendingId, reqToken);
  for (const btn of getAllPendingResendButtons(pendingId)) {
    setPendingResendButtonState(btn, { busy: true, configured: isMailConfigured() });
  }
  syncPendingRemoveButtons(pendingId, true);

  try {
    const res = await api.resendPendingMemberInvite(groupId, pendingId);
    if (!isStillActiveContext()) return;

    const delivery = res?.delivery || {};
    if (res?.group) {
      setGroupWorkspaceData({ group: res.group });
      const stillPending = (res.group.pending_members || []).some(
        (pm) => String(pm.id) === pendingId
      );
      if (stillPending) {
        renderPendingMembersOnly();
      } else {
        renderActiveGroupBar();
        renderTabNavigation();
        renderPeopleAndFamilies();
        await refreshGroupStatusSilent();
        if (!isStillActiveContext()) return;
      }
    }

    if (delivery.status === 'sent') {
      notify(t('admin.pending_resend_sent_toast', { name: displayName }), 'success');
      refreshMailActivity({ silent: true });
    } else if (delivery.status === 'skipped_disabled') {
      await loadMailStatus();
      if (!isStillActiveContext()) return;
      notify(t('mail.invite_disabled_toast'), 'info');
    } else {
      const failMsg =
        getLocale() === 'en' && delivery.error_summary
          ? delivery.error_summary
          : t('admin.pending_resend_failed_toast');
      notify(failMsg, 'error');
    }
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    if (!isStillActiveContext()) return;

    const apiErrCode = err?.body?.error;
    if (err?.status === 429 || apiErrCode === 'rate_limited') {
      const msg = String(err?.message || '');
      const waitMatch = msg.match(/\bPlease wait (\d+) seconds? before resending\.$/i);
      if (waitMatch) {
        const secs = Math.min(60, Math.max(1, Number.parseInt(waitMatch[1], 10) || 1));
        notify(
          tp('admin.pending_resend_cooldown_seconds', secs, {
            name: displayName,
            seconds: formatNumber(secs),
          }),
          'info'
        );
      } else if (/already being sent/i.test(msg)) {
        notify(t('admin.pending_resend_in_flight', { name: displayName }), 'info');
      } else if (/recently sent/i.test(msg)) {
        notify(t('admin.pending_resend_cooldown_generic', { name: displayName }), 'info');
      } else {
        notify(formatApiErrorToast(err, 'admin.pending_resend_error'), 'info');
      }
    } else if (err?.status === 403 || err?.status === 404 || err?.status === 409) {
      reloadedWorkspaceSelf = true;
      await loadActiveGroupWorkspace();
      if (String(state.activeGroupId) !== String(groupId)) return;
      notify(
        formatApiErrorToast(err, 'admin.pending_resend_error'),
        err?.status === 403 ? 'error' : 'info'
      );
    } else if (err?.status === 400 && /not configured/i.test(String(err?.message || ''))) {
      await loadMailStatus();
      if (!isStillActiveContext()) return;
      notify(t('mail.invite_disabled_toast'), 'info');
    } else {
      notify(formatApiErrorToast(err, 'admin.pending_resend_error'), 'error');
    }
  } finally {
    if (state.busyPendingResendIds.get(pendingId) === reqToken) {
      state.busyPendingResendIds.delete(pendingId);
      if (String(state.activeGroupId) === String(groupId)) {
        const configured = isMailConfigured();
        for (const btn of getAllPendingResendButtons(pendingId)) {
          setPendingResendButtonState(btn, { busy: false, configured });
        }
        syncPendingRemoveButtons(pendingId, false);
      }
    }
    if (isStillActiveContext()) {
      const focusEligible =
        wasFocused &&
        (document.activeElement === buttonEl || document.activeElement === document.body) &&
        Boolean(panelRoot && !panelRoot.closest('[hidden]')) &&
        !document.querySelector('dialog[open]');
      if (focusEligible) {
        const freshBtn = panelRoot.querySelector(
          `[data-action="resend-pending-invite"][data-pending-id="${CSS.escape(pendingId)}"]`
        );
        if (freshBtn instanceof HTMLElement && !freshBtn.disabled) {
          focusElementSafely(freshBtn);
        } else if (startedInStatus) {
          const statusHeading = document.getElementById('status-subgroups-title');
          if (statusHeading) focusElementSafely(statusHeading);
        } else if (dom.pendingMembersSection && !dom.pendingMembersSection.hidden) {
          const pendingHeading = dom.pendingMembersSection.querySelector('h3');
          if (pendingHeading) focusElementSafely(pendingHeading);
        } else {
          const peopleHeading = document.getElementById('people-section-title');
          if (peopleHeading) focusElementSafely(peopleHeading);
        }
      }
    }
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
            dir: 'ltr',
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

  const activeCurrency = getActiveCurrency();
  const totalParsed = parsePriceToCents(dom.inputTotalBudget.value, { currency: activeCurrency });
  if (!totalParsed.ok) {
    dom.inputTotalBudget.focus();
    notify(t('toast.budget_total_error', { error: totalParsed.error }), 'error');
    return;
  }

  const subgroup_budgets = {};
  const sgInputs = dom.editSubgroupBudgetsList.querySelectorAll('[data-subgroup-budget-id]');
  for (const input of sgInputs) {
    const sgId = input.dataset.subgroupBudgetId;
    const parsed = parsePriceToCents(input.value, { currency: activeCurrency });
    if (!parsed.ok) {
      input.focus();
      notify(t('toast.budget_family_error', { error: parsed.error }), 'error');
      return;
    }
    if (parsed.value !== null) {
      subgroup_budgets[sgId] = parsed.value;
    }
  }

  const groupId = state.activeGroupId;
  dom.btnSaveBudgets.disabled = true;
  dom.btnSaveBudgets.textContent = t('modal.saving');

  try {
    const res = await api.updateMyBudget(groupId, {
      total_budget_cents: totalParsed.value,
      subgroup_budgets,
    });
    setGroupWorkspaceData({ myBudget: res?.budget || res || null });
    closeModal(dom.modalEditBudgets);
    renderMyBuying();
    renderOthersWishlists();
    notify(t('toast.budgets_saved'), 'success');
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(formatApiErrorToast(err, 'toast.budgets_error'), 'error');
  } finally {
    dom.btnSaveBudgets.disabled = false;
    dom.btnSaveBudgets.textContent = t('modal.budgets.submit');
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

  const groupId = state.activeGroupId;
  dom.btnSaveSubgroup.disabled = true;
  const origLabel = dom.btnSaveSubgroup.textContent;
  dom.btnSaveSubgroup.textContent = t('modal.saving');

  try {
    if (id) {
      await api.updateSubgroup(groupId, id, { name, description });
      notify(t('toast.family_updated', { name }), 'success');
    } else {
      await api.createSubgroup(groupId, { name, description });
      notify(t('toast.family_created', { name }), 'success');
    }
    closeModal(dom.modalSubgroup);
    await loadActiveGroupWorkspace();
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(formatApiErrorToast(err, 'toast.family_save_error'), 'error');
  } finally {
    dom.btnSaveSubgroup.disabled = false;
    dom.btnSaveSubgroup.textContent = origLabel;
  }
}

function populatePersonSubgroupSelect(selectedId = '') {
  if (!dom.selectPersonSubgroup) return;
  dom.selectPersonSubgroup.replaceChildren();
  dom.selectPersonSubgroup.appendChild(
    el('option', {
      value: '',
      text: t('people.no_family_option'),
      selected: !selectedId,
      dataset: { i18n: 'people.no_family_option' },
    })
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

/**
 * Enforce COPPA / GDPR Art. 8 minor data minimization inside #modal-managed-person.
 */
function syncManagedPersonMinorState() {
  const isMinor = Boolean(dom.inputPersonIsMinor?.checked);
  if (dom.fieldPersonParentalConsent) {
    dom.fieldPersonParentalConsent.hidden = !isMinor;
  }
  if (dom.inputPersonEmail) {
    if (isMinor) {
      dom.inputPersonEmail.value = '';
      dom.inputPersonEmail.disabled = true;
    } else {
      dom.inputPersonEmail.disabled = false;
    }
  }
  if (dom.hintPersonEmail) {
    dom.hintPersonEmail.textContent = isMinor
      ? t('modal.person.email_hint_minor')
      : t('modal.person.email_hint');
  }
  if (!isMinor && dom.inputPersonParentalConsent) {
    dom.inputPersonParentalConsent.checked = false;
  }
}

const personInlineAvatarState = {
  initialUrl: null,
  initialHasCustom: false,
  pendingUpload: null,
  pendingRemove: false,
  errorCode: null,
};

const avatarModalState = {
  session: null,
  targetKind: 'self',
  targetId: null,
  name: '',
  currentUrl: null,
  hasCustomAvatar: false,
  hasPersonalCustomAvatar: false,
  pendingUpload: null,
  busyAction: null,
  errorState: null,
  openedFromHeader: false,
  openedViaAvatarTrigger: false,
};

function hasActiveSelfGroupAvatarOverride() {
  if (!state.activeGroupId || !state.user?.id) return false;
  const meInActiveGroup = getMembers().find((m) => String(m.id) === String(state.user.id));
  return Boolean(meInActiveGroup?.has_group_avatar);
}

function localizeAvatarPrepErrorCode(code) {
  switch (code || '') {
    case 'empty':
      return t('avatar.err_empty');
    case 'unsupported_type':
      return t('avatar.err_unsupported_type');
    case 'too_large_raw':
      return t('avatar.err_too_large_raw');
    case 'too_large_encoded':
      return t('avatar.err_too_large_encoded');
    case 'decode_failed':
      return t('avatar.err_decode_failed');
    default:
      return t('avatar.err_decode_failed');
  }
}

function formatAvatarSizeKb(sizeBytes) {
  const kb = Math.max(1, Math.round(Number(sizeBytes || 0) / 1024));
  return formatNumber(kb);
}

function renderPersonInlineAvatar() {
  if (!dom.personAvatarPreview) return;
  const previewName = dom.inputPersonName?.value.trim() || t('people.person_fallback');
  let previewUrl = null;
  if (personInlineAvatarState.pendingUpload) {
    previewUrl = personInlineAvatarState.pendingUpload.dataUrl;
  } else if (!personInlineAvatarState.pendingRemove) {
    previewUrl = personInlineAvatarState.initialUrl;
  }

  populateAvatarPreview(dom.personAvatarPreview, previewName, previewUrl);

  const hasVisiblePhoto = Boolean(previewUrl);
  if (dom.btnPersonAvatarChooseLabel) {
    dom.btnPersonAvatarChooseLabel.textContent = hasVisiblePhoto
      ? t('avatar.change_photo')
      : t('avatar.choose_photo');
  }
  if (dom.btnPersonAvatarRemove) {
    dom.btnPersonAvatarRemove.hidden = !hasVisiblePhoto;
  }
  if (dom.personAvatarStatus) {
    if (personInlineAvatarState.pendingUpload) {
      dom.personAvatarStatus.textContent = t('avatar.ready_status', {
        kb: formatAvatarSizeKb(personInlineAvatarState.pendingUpload.sizeBytes),
        size: formatNumber(256),
      });
    } else if (personInlineAvatarState.pendingRemove && personInlineAvatarState.initialHasCustom) {
      dom.personAvatarStatus.textContent = t('avatar.inline_will_remove');
    } else {
      dom.personAvatarStatus.textContent = t('avatar.inline_hint');
    }
  }
  if (dom.personAvatarError) {
    if (personInlineAvatarState.errorCode) {
      dom.personAvatarError.textContent = localizeAvatarPrepErrorCode(
        personInlineAvatarState.errorCode
      );
      dom.personAvatarError.hidden = false;
    } else {
      dom.personAvatarError.textContent = '';
      dom.personAvatarError.hidden = true;
    }
  }
}

async function handlePersonInlineAvatarFile(file) {
  if (!file) return;
  personInlineAvatarState.errorCode = null;
  try {
    const prepared = await prepareAvatarBlob(file);
    personInlineAvatarState.pendingUpload = prepared;
    personInlineAvatarState.pendingRemove = false;
    renderPersonInlineAvatar();
    announce(t('sr.avatar_preview_ready'));
  } catch (err) {
    personInlineAvatarState.errorCode = err?.code || 'decode_failed';
    renderPersonInlineAvatar();
  } finally {
    if (dom.inputPersonAvatarFile) {
      dom.inputPersonAvatarFile.value = '';
    }
  }
}

function handlePersonInlineAvatarRemove() {
  personInlineAvatarState.errorCode = null;
  if (personInlineAvatarState.pendingUpload) {
    personInlineAvatarState.pendingUpload = null;
    if (personInlineAvatarState.initialHasCustom) {
      personInlineAvatarState.pendingRemove = true;
    }
  } else if (personInlineAvatarState.initialHasCustom) {
    personInlineAvatarState.pendingRemove = true;
  }
  renderPersonInlineAvatar();
  dom.btnPersonAvatarChoose?.focus();
  announce(t('sr.avatar_inline_removed'));
}

function openManagedPersonModal(personId = null) {
  if (!dom.modalManagedPerson) return;
  dom.formManagedPerson.reset();

  personInlineAvatarState.pendingUpload = null;
  personInlineAvatarState.pendingRemove = false;
  personInlineAvatarState.errorCode = null;
  if (dom.inputPersonAvatarFile) dom.inputPersonAvatarFile.value = '';

  if (personId) {
    const person = getManagedPersons().find((p) => String(p.id) === String(personId));
    if (!person) return;
    dom.modalManagedPersonTitle.textContent = t('modal.person.edit_title', { name: person.name });
    dom.personId.value = String(person.id);
    dom.inputPersonName.value = person.name || '';
    if (dom.inputPersonIsMinor) {
      dom.inputPersonIsMinor.checked = Boolean(person.is_minor);
    }
    if (dom.inputPersonParentalConsent) {
      dom.inputPersonParentalConsent.checked = Boolean(person.parental_consent_attested);
    }
    dom.inputPersonEmail.value = person.is_minor ? '' : person.email || '';
    dom.inputPersonNotes.value = person.notes || '';
    populatePersonSubgroupSelect(person.subgroup_id || '');
    dom.btnSavePerson.textContent = t('modal.save_changes');
    personInlineAvatarState.initialUrl = person.avatar_url || null;
    personInlineAvatarState.initialHasCustom = Boolean(person.has_custom_avatar || person.avatar_url);
  } else {
    dom.modalManagedPersonTitle.textContent = t('modal.person.add_title');
    dom.personId.value = '';
    if (dom.inputPersonIsMinor) dom.inputPersonIsMinor.checked = false;
    if (dom.inputPersonParentalConsent) dom.inputPersonParentalConsent.checked = false;
    populatePersonSubgroupSelect('');
    dom.btnSavePerson.textContent = t('modal.person.add_btn');
    personInlineAvatarState.initialUrl = null;
    personInlineAvatarState.initialHasCustom = false;
  }

  syncManagedPersonMinorState();
  renderPersonInlineAvatar();
  openModal(dom.modalManagedPerson);
  dom.inputPersonName.focus();
}

function resolveManagedPersonReturnFocus(savedPersonId, isEdit) {
  if (isEdit && savedPersonId) {
    const selector = `[data-action="edit-managed-person"][data-person-id="${CSS.escape(String(savedPersonId))}"]`;
    const freshEditBtn = document.querySelector(selector);
    if (freshEditBtn instanceof HTMLElement) return freshEditBtn;
  }
  if (dom.btnAddManagedPerson instanceof HTMLElement) return dom.btnAddManagedPerson;
  return null;
}

async function handleManagedPersonSubmit(event) {
  event.preventDefault();
  if (!state.activeGroupId) return;

  const id = dom.personId.value.trim();
  const name = dom.inputPersonName.value.trim();
  const is_minor = Boolean(dom.inputPersonIsMinor?.checked);
  const parental_consent_attested = is_minor
    ? Boolean(dom.inputPersonParentalConsent?.checked)
    : false;
  const email = is_minor ? '' : dom.inputPersonEmail.value.trim();
  const notes = dom.inputPersonNotes.value.trim();
  const subgroup_id = dom.selectPersonSubgroup.value || null;

  if (!name) {
    dom.inputPersonName.focus();
    notify(t('toast.person_name_required'), 'error');
    return;
  }

  if (is_minor && !parental_consent_attested) {
    dom.inputPersonParentalConsent?.focus();
    notify(t('toast.person_guardian_required'), 'error');
    return;
  }

  if (!is_minor && email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    dom.inputPersonEmail.focus();
    notify(t('toast.email_invalid'), 'error');
    return;
  }

  const groupId = state.activeGroupId;
  const existingPersonIds = new Set(getManagedPersons().map((p) => String(p.id)));
  const stagedUpload = personInlineAvatarState.pendingUpload;
  const stagedRemove = personInlineAvatarState.pendingRemove && personInlineAvatarState.initialHasCustom;

  dom.btnSavePerson.disabled = true;
  const origLabel = dom.btnSavePerson.textContent;
  dom.btnSavePerson.textContent = t('modal.saving');

  try {
    const payload = {
      name,
      email: is_minor ? null : email || null,
      notes,
      subgroup_id,
      is_minor,
      parental_consent_attested,
    };
    let savedPersonId = id;
    if (id) {
      await api.updateManagedPerson(groupId, id, payload);
    } else {
      const createdRes = await api.createManagedPerson(groupId, payload);
      const updatedList = Array.isArray(createdRes?.group?.managed_persons)
        ? createdRes.group.managed_persons
        : [];
      const createdPerson =
        updatedList.find((p) => !existingPersonIds.has(String(p.id))) ||
        [...updatedList].reverse().find((p) => String(p.name || '').trim() === name);
      if (createdPerson?.id) {
        savedPersonId = String(createdPerson.id);
      }
    }

    let avatarSyncError = null;
    if (savedPersonId && stagedUpload) {
      try {
        await api.uploadManagedPersonAvatar(groupId, savedPersonId, stagedUpload.blob);
      } catch (avatarErr) {
        avatarSyncError = avatarErr;
      }
    } else if (savedPersonId && stagedRemove) {
      try {
        await api.deleteManagedPersonAvatar(groupId, savedPersonId);
      } catch (avatarErr) {
        avatarSyncError = avatarErr;
      }
    }

    await loadActiveGroupWorkspace();
    const returnFocusTo = resolveManagedPersonReturnFocus(savedPersonId, Boolean(id));
    closeModal(dom.modalManagedPerson, { returnFocusTo });
    if (avatarSyncError) {
      const fallbackKey = stagedUpload ? 'avatar.upload_error' : 'avatar.remove_error';
      notify(formatApiErrorToast(avatarSyncError, fallbackKey), 'error');
    } else if (id) {
      notify(t('toast.person_updated', { name }), 'success');
    } else {
      notify(t('toast.person_added', { name }), 'success');
    }
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(formatApiErrorToast(err, 'toast.person_save_error'), 'error');
  } finally {
    dom.btnSavePerson.disabled = false;
    dom.btnSavePerson.textContent = origLabel;
  }
}

/* ==========================================================================
   Profile Photo Upload Modal (#modal-avatar)
   ========================================================================== */

function renderAvatarModalError() {
  if (!dom.avatarModalError) return;
  const errState = avatarModalState.errorState;
  if (!errState) {
    dom.avatarModalError.textContent = '';
    dom.avatarModalError.hidden = true;
    return;
  }
  const msg =
    errState.type === 'prep'
      ? localizeAvatarPrepErrorCode(errState.code)
      : formatApiErrorToast(errState.err, errState.fallbackKey);
  dom.avatarModalError.textContent = msg;
  dom.avatarModalError.hidden = false;
}

function resolveAvatarFallbackName(targetKind) {
  if (targetKind === 'self' || targetKind === 'member') return t('app.member_fallback');
  if (targetKind === 'pending_member') return t('admin.pending_fallback');
  if (targetKind === 'subgroup') return t('people.family_fallback');
  return t('people.person_fallback');
}

function renderAvatarModal() {
  if (!dom.modalAvatar) return;
  const kind = avatarModalState.targetKind;
  const isSelf = kind === 'self';
  const isMember = kind === 'member';
  const isPending = kind === 'pending_member';
  const isManaged = kind === 'managed_person';
  const isFamily = kind === 'subgroup';
  const isGroupScopedBadge = isMember || isPending;
  const displayName = avatarModalState.name || resolveAvatarFallbackName(kind);
  const isBusy = Boolean(avatarModalState.busyAction);
  const hasVisiblePhoto = Boolean(
    avatarModalState.pendingUpload || avatarModalState.hasCustomAvatar || avatarModalState.currentUrl
  );

  if (dom.modalAvatarTitle) {
    if (isSelf) {
      dom.modalAvatarTitle.textContent = t('avatar.modal_title_self');
    } else if (isFamily) {
      dom.modalAvatarTitle.textContent = t('avatar.modal_title_family');
    } else if (isMember) {
      dom.modalAvatarTitle.textContent = t('avatar.modal_title_member', { name: displayName });
    } else {
      dom.modalAvatarTitle.textContent = t('avatar.modal_title_person', { name: displayName });
    }
  }
  if (dom.avatarPrivacyNote) {
    const key = isFamily ? 'avatar.privacy_note_family' : 'avatar.privacy_note';
    dom.avatarPrivacyNote.dataset.i18n = key;
    dom.avatarPrivacyNote.textContent = t(key);
  }
  if (dom.modalAvatarSubtitle) {
    if (isSelf) {
      dom.modalAvatarSubtitle.textContent = t('avatar.modal_subtitle_self');
    } else if (isFamily) {
      dom.modalAvatarSubtitle.textContent = t('avatar.modal_subtitle_family');
    } else if (isMember) {
      dom.modalAvatarSubtitle.textContent = t('avatar.modal_subtitle_member', {
        name: displayName,
      });
    } else if (isPending) {
      dom.modalAvatarSubtitle.textContent = t('avatar.modal_subtitle_pending', {
        name: displayName,
      });
    } else {
      dom.modalAvatarSubtitle.textContent = t('avatar.modal_subtitle_person', {
        name: displayName,
      });
    }
  }
  if (dom.avatarModalPersonName) {
    dom.avatarModalPersonName.textContent = displayName;
  }
  if (dom.avatarModalPreview) {
    const preview = dom.avatarModalPreview;
    if (isFamily && !avatarModalState.pendingUpload) {
      const subgroup = { id: avatarModalState.targetId, avatar_url: avatarModalState.currentUrl };
      preview.className = 'avatar-modal__family-preview';
      preview.replaceChildren(buildFamilyAvatar('xl', subgroup, state.activeGroupDetail));
    } else {
      preview.className = 'avatar avatar--xl';
      preview.classList.toggle('avatar--nologin', isManaged);
      preview.classList.toggle('avatar--pending', isPending);
      const previewSrc = avatarModalState.pendingUpload?.dataUrl || avatarModalState.currentUrl;
      populateAvatarPreview(preview, displayName, previewSrc);
    }
  }
  if (dom.avatarModalSourcePill) {
    dom.avatarModalSourcePill.classList.remove(
      'status-badge--available',
      'status-badge--neutral',
      'status-badge--shield'
    );
    let iconName = 'user';
    let labelKey = 'avatar.source_initials';
    if (avatarModalState.pendingUpload) {
      dom.avatarModalSourcePill.classList.add('status-badge--available');
      iconName = 'check-circle';
      labelKey = 'avatar.source_ready';
    } else if (isGroupScopedBadge && avatarModalState.hasCustomAvatar) {
      dom.avatarModalSourcePill.classList.add('status-badge--shield');
      iconName = 'shield';
      labelKey = 'avatar.source_group_custom';
    } else if (avatarModalState.hasCustomAvatar) {
      dom.avatarModalSourcePill.classList.add('status-badge--available');
      iconName = 'check-circle';
      labelKey = 'avatar.source_custom';
    } else if (isFamily) {
      dom.avatarModalSourcePill.classList.add('status-badge--neutral');
      iconName = 'home';
      labelKey = 'avatar.source_no_family_photo';
    } else if (isMember && avatarModalState.hasPersonalCustomAvatar) {
      dom.avatarModalSourcePill.classList.add('status-badge--neutral');
      iconName = 'user';
      labelKey = 'avatar.source_member_personal';
    } else if (avatarModalState.currentUrl) {
      dom.avatarModalSourcePill.classList.add('status-badge--neutral');
      iconName = 'camera';
      labelKey = 'avatar.source_google';
    } else {
      dom.avatarModalSourcePill.classList.add('status-badge--neutral');
    }
    dom.avatarModalSourcePill.replaceChildren(
      svgIcon(iconName, 13),
      el('span', { text: t(labelKey) })
    );
  }
  const selfHasGroupOverride = isSelf && hasActiveSelfGroupAvatarOverride();
  if (dom.avatarModalContextNote) {
    if (isMember && avatarModalState.hasCustomAvatar) {
      dom.avatarModalContextNote.textContent = t('avatar.member_remove_reverts_note');
      dom.avatarModalContextNote.hidden = false;
    } else if (selfHasGroupOverride) {
      dom.avatarModalContextNote.textContent = t('avatar.self_group_override_note');
      dom.avatarModalContextNote.hidden = false;
    } else {
      dom.avatarModalContextNote.textContent = '';
      dom.avatarModalContextNote.hidden = true;
    }
  }
  if (dom.btnAvatarRemoveSelfGroup) {
    dom.btnAvatarRemoveSelfGroup.hidden = !selfHasGroupOverride;
    dom.btnAvatarRemoveSelfGroup.disabled = isBusy;
    dom.btnAvatarRemoveSelfGroup.textContent =
      avatarModalState.busyAction === 'remove-self-group'
        ? t('modal.delete.removing')
        : t('avatar.remove_group');
  }
  if (dom.btnAvatarChooseFileLabel) {
    dom.btnAvatarChooseFileLabel.textContent = hasVisiblePhoto
      ? t('avatar.change_photo')
      : t('avatar.choose_photo');
  }
  if (dom.avatarModalStatus) {
    if (avatarModalState.pendingUpload) {
      dom.avatarModalStatus.textContent = t('avatar.ready_status', {
        kb: formatAvatarSizeKb(avatarModalState.pendingUpload.sizeBytes),
        size: formatNumber(256),
      });
      dom.avatarModalStatus.hidden = false;
    } else {
      dom.avatarModalStatus.textContent = '';
      dom.avatarModalStatus.hidden = true;
    }
  }
  renderAvatarModalError();
  if (dom.btnAvatarRemove) {
    dom.btnAvatarRemove.hidden = !avatarModalState.hasCustomAvatar;
    dom.btnAvatarRemove.disabled = isBusy;
    const removeLabel = isGroupScopedBadge ? t('avatar.remove_group') : t('avatar.remove_custom');
    dom.btnAvatarRemove.textContent =
      avatarModalState.busyAction === 'remove' ? t('modal.delete.removing') : removeLabel;
  }
  if (dom.btnAvatarSave) {
    dom.btnAvatarSave.disabled = !avatarModalState.pendingUpload || isBusy;
    dom.btnAvatarSave.textContent =
      avatarModalState.busyAction === 'save' ? t('modal.saving') : t('avatar.save_photo');
  }
  if (dom.btnAvatarChooseFile) {
    dom.btnAvatarChooseFile.disabled = isBusy;
  }
}

function restoreAvatarModalFocusOnError(preferredEl) {
  if (!dom.modalAvatar?.open || !avatarModalState.errorState) return;
  if (preferredEl instanceof HTMLElement && !preferredEl.hidden && !preferredEl.disabled) {
    preferredEl.focus();
  } else if (dom.btnAvatarChooseFile instanceof HTMLElement && !dom.btnAvatarChooseFile.disabled) {
    dom.btnAvatarChooseFile.focus();
  }
}

function resolveAvatarModalReturnFocus(targetKind, targetId) {
  const triggerFilter = avatarModalState.openedViaAvatarTrigger
    ? 'button.avatar-trigger'
    : 'button:not(.avatar-trigger)';

  if (targetKind === 'self') {
    if (!avatarModalState.openedFromHeader && dom.peopleList) {
      const peopleSelfTrigger =
        dom.peopleList.querySelector(
          `${triggerFilter}[data-action="open-avatar-modal"][data-avatar-target="self"]`
        ) ||
        dom.peopleList.querySelector(
          '[data-action="open-avatar-modal"][data-avatar-target="self"]'
        );
      if (peopleSelfTrigger instanceof HTMLElement) return peopleSelfTrigger;
    }
    return dom.btnUserProfileAvatar instanceof HTMLElement ? dom.btnUserProfileAvatar : null;
  }

  if (targetId) {
    const escapedKind = CSS.escape(String(targetKind));
    const escapedId = CSS.escape(String(targetId));
    const freshTrigger =
      document.querySelector(
        `${triggerFilter}[data-action="open-avatar-modal"][data-avatar-target="${escapedKind}"][data-avatar-id="${escapedId}"]`
      ) ||
      document.querySelector(
        `[data-action="open-avatar-modal"][data-avatar-target="${escapedKind}"][data-avatar-id="${escapedId}"]`
      ) ||
      (targetKind === 'member' && state.user && String(targetId) === String(state.user.id) && dom.peopleList
        ? dom.peopleList.querySelector(
            `${triggerFilter}[data-action="open-avatar-modal"][data-avatar-target="self"]`
          ) ||
          dom.peopleList.querySelector(
            '[data-action="open-avatar-modal"][data-avatar-target="self"]'
          )
        : null) ||
      (targetKind === 'managed_person'
        ? document.querySelector(
            `${triggerFilter}[data-action="open-avatar-modal"][data-person-id="${escapedId}"]`
          ) ||
          document.querySelector(`[data-action="open-avatar-modal"][data-person-id="${escapedId}"]`)
        : null);
    if (freshTrigger instanceof HTMLElement) return freshTrigger;
  }

  return dom.btnUserProfileAvatar instanceof HTMLElement ? dom.btnUserProfileAvatar : null;
}

function openAvatarModal({ targetKind = 'self', targetId = null, personId = null, triggerEl = null } = {}) {
  if (!dom.modalAvatar) return;
  const resolvedId = targetId ?? personId ?? null;
  avatarModalState.openedViaAvatarTrigger = Boolean(
    triggerEl && triggerEl.classList?.contains('avatar-trigger')
  );
  avatarModalState.hasPersonalCustomAvatar = false;

  if (targetKind === 'member') {
    const member = getMembers().find((m) => String(m.id) === String(resolvedId));
    if (!member) return;
    avatarModalState.targetKind = 'member';
    avatarModalState.targetId = String(member.id);
    avatarModalState.name = (member.name || member.email || '').trim();
    avatarModalState.currentUrl = member.avatar_url || null;
    avatarModalState.hasCustomAvatar = Boolean(member.has_group_avatar);
    avatarModalState.hasPersonalCustomAvatar = Boolean(member.has_custom_avatar);
    avatarModalState.openedFromHeader = false;
  } else if (targetKind === 'managed_person' || targetKind === 'subgroup') {
    const targets = targetKind === 'subgroup' ? getSubgroups() : getManagedPersons();
    const target = targets.find((item) => String(item.id) === String(resolvedId));
    if (!target) return;
    avatarModalState.targetKind = targetKind;
    avatarModalState.targetId = String(target.id);
    avatarModalState.name = (target.name || '').trim();
    avatarModalState.currentUrl = target.avatar_url || null;
    avatarModalState.hasCustomAvatar = Boolean(target.has_custom_avatar || target.avatar_url);
    avatarModalState.openedFromHeader = false;
  } else if (targetKind === 'pending_member') {
    const pending = getPendingMembers().find((pm) => String(pm.id) === String(resolvedId));
    if (!pending) return;
    avatarModalState.targetKind = 'pending_member';
    avatarModalState.targetId = String(pending.id);
    avatarModalState.name = (pending.name || pending.email || '').trim();
    avatarModalState.currentUrl = pending.avatar_url || null;
    avatarModalState.hasCustomAvatar = Boolean(pending.has_custom_avatar || pending.avatar_url);
    avatarModalState.openedFromHeader = false;
  } else {
    if (!state.user) return;
    avatarModalState.targetKind = 'self';
    avatarModalState.targetId = null;
    avatarModalState.name = (state.user.name || state.user.email || '').trim();
    avatarModalState.currentUrl = state.user.avatar_url || null;
    avatarModalState.hasCustomAvatar = Boolean(state.user.has_custom_avatar);
    avatarModalState.openedFromHeader = Boolean(
      triggerEl && triggerEl.id === 'btn-user-profile-avatar'
    );
  }

  // A new editor must never inherit an in-flight image decode or save from a previous target.
  avatarModalState.session = { groupId: state.activeGroupId };
  avatarModalState.pendingUpload = null;
  avatarModalState.busyAction = null;
  avatarModalState.errorState = null;
  if (dom.inputAvatarFile) dom.inputAvatarFile.value = '';
  if (dom.avatarDropzone) dom.avatarDropzone.classList.remove('avatar-dropzone--dragover');
  renderAvatarModal();
  openModal(dom.modalAvatar, { returnFocusTo: triggerEl instanceof HTMLElement ? triggerEl : null });
  dom.btnAvatarChooseFile?.focus();
}

function isCurrentAvatarSession(session) {
  return Boolean(
    session &&
    dom.modalAvatar?.open &&
    avatarModalState.session === session &&
    (avatarModalState.targetKind === 'self' || session.groupId === state.activeGroupId)
  );
}

async function handleAvatarModalFile(file) {
  const { session } = avatarModalState;
  if (!file || avatarModalState.busyAction || !isCurrentAvatarSession(session)) return;
  avatarModalState.errorState = null;
  avatarModalState.pendingUpload = null;
  avatarModalState.busyAction = 'prepare';
  renderAvatarModal();
  try {
    const prepared = await prepareAvatarBlob(file);
    if (!isCurrentAvatarSession(session)) return;
    avatarModalState.pendingUpload = prepared;
    announce(t('sr.avatar_preview_ready'));
  } catch (err) {
    if (!isCurrentAvatarSession(session)) return;
    avatarModalState.errorState = { type: 'prep', code: err?.code || 'decode_failed' };
  } finally {
    if (isCurrentAvatarSession(session)) {
      avatarModalState.busyAction = null;
      if (dom.inputAvatarFile) dom.inputAvatarFile.value = '';
      renderAvatarModal();
      if (avatarModalState.errorState) {
        restoreAvatarModalFocusOnError(dom.btnAvatarChooseFile);
      } else if (!dom.modalAvatar.contains(document.activeElement)) {
        // Disabling the file picker while decoding can move keyboard focus to the body.
        dom.btnAvatarSave?.focus();
      }
    }
  }
}

function handleAvatarSubmit(event) {
  event.preventDefault();
  return applyAvatarChange('save');
}

async function applyAvatarChange(action) {
  const { session, targetKind, targetId, pendingUpload } = avatarModalState;
  if (avatarModalState.busyAction || !isCurrentAvatarSession(session)) return;
  const isSelf = targetKind === 'self';
  const groupId = session.groupId;
  const saving = action === 'save';
  const removeOverride = action === 'remove-self-group';
  if (!isSelf && (!groupId || !targetId)) return;
  if (saving && !pendingUpload) return;
  if (action === 'remove' && !avatarModalState.hasCustomAvatar) return;
  if (removeOverride && (!isSelf || groupId !== state.activeGroupId || !hasActiveSelfGroupAvatarOverride())) {
    return;
  }

  const name = avatarModalState.name || resolveAvatarFallbackName(targetKind);
  avatarModalState.busyAction = action;
  avatarModalState.errorState = null;
  renderAvatarModal();

  try {
    let updatedGroup = null;
    if (removeOverride) {
      await api.deleteMemberAvatar(groupId, state.user.id);
    } else if (isSelf) {
      const res = saving ? await api.uploadMyAvatar(pendingUpload.blob) : await api.deleteMyAvatar();
      const updatedUser = res?.user || res;
      if (updatedUser?.id && updatedUser.id === state.user?.id) {
        setUser(updatedUser);
        renderUserProfile();
      }
    } else {
      const operations = {
        member: [api.uploadMemberAvatar, api.deleteMemberAvatar],
        pending_member: [api.uploadPendingMemberAvatar, api.deletePendingMemberAvatar],
        managed_person: [api.uploadManagedPersonAvatar, api.deleteManagedPersonAvatar],
        subgroup: [api.uploadSubgroupAvatar, api.deleteSubgroupAvatar],
      };
      const [upload, remove] = operations[targetKind];
      const res = saving
        ? await upload(groupId, targetId, pendingUpload.blob)
        : await remove(groupId, targetId);
      updatedGroup = res?.group;
    }

    if (state.activeGroupId && (isSelf || state.activeGroupId === groupId)) {
      await loadActiveGroupWorkspace(updatedGroup);
    }
    if (!isCurrentAvatarSession(session)) return;
    const returnFocusTo = resolveAvatarModalReturnFocus(targetKind, targetId);
    closeModal(dom.modalAvatar, { returnFocusTo });

    if (targetKind === 'subgroup') {
      const message = saving ? t('avatar.saved_family', { name }) : t('avatar.removed_family', { name });
      notify(message, 'success');
      announce(message);
    } else if (isSelf && !removeOverride) {
      notify(saving ? t('avatar.saved_self') : t('avatar.removed_self'), 'success');
      announce(saving ? t('sr.avatar_saved_self') : t('sr.avatar_removed_self'));
    } else if (targetKind === 'managed_person') {
      notify(saving ? t('avatar.saved_person', { name }) : t('avatar.removed_person', { name }), 'success');
      announce(saving ? t('sr.avatar_saved_person', { name }) : t('sr.avatar_removed_person', { name }));
    } else {
      notify(saving ? t('avatar.saved_group', { name }) : t('avatar.removed_group', { name }), 'success');
      announce(saving ? t('sr.avatar_saved_group', { name }) : t('sr.avatar_removed_group', { name }));
    }
  } catch (err) {
    if ((!isSelf || removeOverride) && (await handlePossibleDeletedGroupError(err, groupId))) return;
    if (!isCurrentAvatarSession(session)) return;
    const fallbackKey = saving ? 'avatar.upload_error' : 'avatar.remove_error';
    avatarModalState.errorState = { type: 'api', err, fallbackKey };
  } finally {
    if (isCurrentAvatarSession(session)) {
      avatarModalState.busyAction = null;
      renderAvatarModal();
      restoreAvatarModalFocusOnError(
        saving ? dom.btnAvatarSave : removeOverride ? dom.btnAvatarRemoveSelfGroup : dom.btnAvatarRemove
      );
    }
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

  const groupId = state.activeGroupId;
  dom.btnSaveMemberEmail.disabled = true;
  dom.btnSaveMemberEmail.textContent = t('modal.saving');

  try {
    await api.updateMemberEmail(groupId, userId, email || null);
    closeModal(dom.modalMemberEmail);
    await loadActiveGroupWorkspace();
    notify(email ? t('toast.contact_email_updated') : t('toast.contact_email_cleared'), 'success');
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(formatApiErrorToast(err, 'toast.contact_email_error'), 'error');
  } finally {
    dom.btnSaveMemberEmail.disabled = false;
    dom.btnSaveMemberEmail.textContent = t('modal.member_email.submit');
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
    notify(subgroup_id ? t('toast.family_assigned') : t('toast.family_unassigned'), 'success');
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(formatApiErrorToast(err, 'toast.family_assign_error'), 'error');
    await loadActiveGroupWorkspace().catch(() => {});
  } finally {
    selectEl.disabled = false;
  }
}

/* ==========================================================================
   User Actions: Claim, Unclaim, Mark Purchased
   ========================================================================== */

async function handleClaimPresent(presentId, action) {
  const groupId = state.activeGroupId;
  if (!groupId || !presentId) return;
  const key = String(presentId);
  if (state.busyPresentIds.has(key)) return;

  state.busyPresentIds.add(key);
  renderOthersWishlists();

  try {
    const found = findAnyPresentById(presentId, state.activeTab);
    if (!found) return;
    const expected = encodeTargetValueToApiPayload(resolvePresentTargetValue(found.present, found));
    await api.claimPresent(groupId, presentId, expected, action);
    await refreshCoordinationData();

    if (String(state.activeGroupId) !== String(groupId)) return;

    const currency = getActiveCurrency();
    const claimed = state.myBuying.find((p) => String(p.id) === key);
    const sgId =
      claimed?.target_kind === 'subgroup' ? claimed.target_id : claimed?.subgroup_id;
    const sgBudget = sgId ? findSubgroupBudget(sgId) : null;

    if (action === 'share' || action === 'join') {
      notify(action === 'share' ? t('shared.started') : t('shared.joined'), 'success');
    } else if (sgBudget && typeof sgBudget.budget_cents === 'number') {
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
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    await refreshCoordinationData().catch(() => {});
    notify(formatApiErrorToast(err, 'toast.claim_error'), 'error');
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
    const result = await api.unclaimPresent(groupId, presentId);
    await refreshCoordinationData();
    if (String(state.activeGroupId) !== String(groupId)) return;
    notify(result.present.shared_purchase ? t('shared.left') : t('toast.unclaimed'), 'info');
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    await refreshCoordinationData().catch(() => {});
    notify(formatApiErrorToast(err, 'toast.unclaim_error'), 'error');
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
    // Purchase state is strictly buyer-private and never affects /status (Zero-Bought-Gift-Disclosure)
    await refreshCoordinationData({ includeStatus: false });
    if (String(state.activeGroupId) !== String(groupId)) return;
    notify(nextState ? t('toast.marked_purchased') : t('toast.marked_unpurchased'), 'success');
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    await refreshCoordinationData().catch(() => {});
    notify(formatApiErrorToast(err, 'toast.purchase_error'), 'error');
  } finally {
    state.busyPresentIds.delete(key);
    if (String(state.activeGroupId) === String(groupId)) {
      renderMyBuying();
      renderOthersWishlists();
    }
  }
}

/* ==========================================================================
   Group Export & Import (Backup & Transfer)
   ========================================================================== */

const MAX_IMPORT_FILE_BYTES = 4 * 1024 * 1024;
const MAX_IMPORT_FILE_MB = 4;
const GROUP_EXPORT_FORMAT = 'apresentforall-group-export';
const GROUP_EXPORT_SCHEMA_VERSION = 1;

let isExportingGroup = false;

const importModalState = {
  fileName: '',
  fileSize: 0,
  parsedDoc: null,
  previewStats: null,
  destination: 'new', // 'new' | 'existing'
  targetGroupId: '',
  nameStrategy: 'keep_target', // 'keep_target' | 'use_exported' | 'custom'
  mode: 'merge', // 'merge' | 'wipe'
  unregisteredStrategy: 'pending_member',
  submitting: false,
  fileErrorState: null, // { key, params } | null
  submitErrorState: null, // { err, key, params } | null
  newNameErrorKey: null,
  customNameErrorKey: null,
  result: null, // { actionKind, groupName, summary, warnings }
};

function sanitizeExportFilenameSlug(name) {
  const raw = String(name || '')
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '');
  let slug = '';
  let prevDash = false;
  for (const ch of raw) {
    if (/^[A-Za-z0-9]$/.test(ch)) {
      slug += ch.toLowerCase();
      prevDash = false;
    } else if (slug.length > 0 && !prevDash) {
      slug += '-';
      prevDash = true;
    }
    if (slug.length >= 48) break;
  }
  const trimmed = slug.replace(/^-+|-+$/g, '');
  return trimmed || 'group';
}

function buildExportFilename(groupName) {
  return `apresentforall-${sanitizeExportFilenameSlug(groupName)}-export.json`;
}

function getAdminImportableGroups() {
  return (Array.isArray(state.groups) ? state.groups : []).filter((g) =>
    Boolean(g && (g.is_admin || g.is_creator))
  );
}

function findImportTargetGroup(groupId) {
  return getAdminImportableGroups().find((g) => String(g.id) === String(groupId)) || null;
}

function syncExportButtonsBusy(busy) {
  const pairs = [
    [dom.btnExportGroup, dom.btnExportGroupLabel, 'transfer.export_btn'],
    [dom.btnGroupBarExport, dom.btnGroupBarExportLabel, 'transfer.bar_export_btn'],
  ];
  for (const [btn, labelEl, idleKey] of pairs) {
    if (!btn) continue;
    btn.disabled = Boolean(busy);
    btn.setAttribute('aria-busy', busy ? 'true' : 'false');
    if (labelEl) {
      labelEl.textContent = busy ? t('transfer.exporting') : t(idleKey);
    }
  }
}

async function handleExportGroup(triggerBtn = null) {
  if (isExportingGroup || !state.activeGroupId) return;
  const groupId = state.activeGroupId;
  const fallbackName =
    state.activeGroupDetail?.name ||
    state.groups.find((g) => String(g.id) === String(groupId))?.name ||
    t('group_bar.default_name');

  isExportingGroup = true;
  syncExportButtonsBusy(true);
  try {
    const data = await api.exportGroup(groupId);
    if (!state.user) return;
    const exportedName =
      typeof data?.group?.name === 'string' && data.group.name.trim()
        ? data.group.name.trim()
        : fallbackName;
    const filename = buildExportFilename(exportedName);
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    try {
      const link = document.createElement('a');
      link.href = url;
      link.download = filename;
      link.rel = 'noopener';
      document.body.appendChild(link);
      link.click();
      link.remove();
    } finally {
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    const msg = t('transfer.export_success', { name: exportedName, file: filename });
    notify(msg, 'success');
    announce(msg);
  } catch (err) {
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    notify(formatApiErrorToast(err, 'transfer.export_error'), 'error');
  } finally {
    isExportingGroup = false;
    syncExportButtonsBusy(false);
    if (triggerBtn && triggerBtn.isConnected && !triggerBtn.hidden) {
      focusElementSafely(triggerBtn);
    }
  }
}

function formatBackupFileSize(bytes) {
  if (bytes >= 1024 * 1024) {
    return t('transfer.file_size_mb', { size: (bytes / (1024 * 1024)).toFixed(2) });
  }
  const kb = Math.max(0.1, bytes / 1024);
  return t('transfer.file_size_kb', { size: kb.toFixed(1) });
}

function inspectBackupJsonText(rawText) {
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return { ok: false, errorKey: 'transfer.error_invalid_json' };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, errorKey: 'transfer.error_invalid_schema' };
  }
  if (
    parsed.format !== GROUP_EXPORT_FORMAT ||
    parsed.schema_version !== GROUP_EXPORT_SCHEMA_VERSION ||
    !parsed.group ||
    typeof parsed.group !== 'object' ||
    typeof parsed.group.name !== 'string' ||
    !parsed.group.name.trim()
  ) {
    return { ok: false, errorKey: 'transfer.error_invalid_schema' };
  }

  const subgroups = Array.isArray(parsed.subgroups) ? parsed.subgroups : [];
  const members = Array.isArray(parsed.members) ? parsed.members : [];
  const pendingMembers = Array.isArray(parsed.pending_members) ? parsed.pending_members : [];
  const managedPersons = Array.isArray(parsed.managed_persons) ? parsed.managed_persons : [];
  const presents = Array.isArray(parsed.presents) ? parsed.presents : [];
  const minorCount = managedPersons.filter((mp) => Boolean(mp && mp.is_minor)).length;

  return {
    ok: true,
    doc: parsed,
    stats: {
      schemaVersion: parsed.schema_version,
      exportedAt: typeof parsed.exported_at === 'string' ? parsed.exported_at : '',
      groupName: parsed.group.name.trim(),
      groupDesc: typeof parsed.group.description === 'string' ? parsed.group.description.trim() : '',
      currency:
        typeof parsed.group.currency === 'string' && parsed.group.currency.trim()
          ? parsed.group.currency.trim().toUpperCase()
          : 'EUR',
      subgroups: subgroups.length,
      members: members.length,
      managedPersons: managedPersons.length,
      pendingMembers: pendingMembers.length,
      presents: presents.length,
      minorCount,
    },
  };
}

function buildImportStatTile(label, value) {
  const tile = el('div', { className: 'import-stat-tile' });
  tile.appendChild(
    el('span', { className: 'import-stat-tile__value', text: formatNumber(value) })
  );
  tile.appendChild(el('span', { className: 'import-stat-tile__label', text: label }));
  return tile;
}

function localizeImportWarning(warning) {
  if (!warning || typeof warning !== 'object') return '';
  const code = String(warning.code || '');
  const email = String(warning.subject || '');
  const count = Number.isFinite(Number(warning.count)) ? Number(warning.count) : 0;

  switch (code) {
    case 'unregistered_member_wishes_skipped':
      return tp('transfer.warning.unregistered_wishes', count || 1, { email });
    case 'member_imported_as_managed_person':
      return t('transfer.warning.member_as_nologin', { email });
    case 'subgroup_assignment_skipped_surprise_shield':
      return t('transfer.warning.subgroup_shield', { email });
    case 'subgroup_assignment_skipped_claim_conflict':
      return t('transfer.warning.subgroup_claim_conflict', { email });
    case 'pending_member_skipped_active_member':
      return t('transfer.warning.pending_active', { email });
    case 'member_skipped_group_limit':
      return count > 0
        ? tp('transfer.warning.group_limit_with_wishes', count, { email })
        : t('transfer.warning.group_limit', { email });
    default:
      return String(warning.message || '');
  }
}

function localizeImportApiError(err) {
  const status = Number(err?.status || 0);
  const code = String(err?.body?.error || '');
  if (status === 413 || code === 'payload_too_large') {
    return t('transfer.error_file_too_large', { maxMb: MAX_IMPORT_FILE_MB });
  }
  if (status === 415 || code === 'unsupported_media_type') {
    return t('transfer.error_not_json');
  }
  if (status === 429 || code === 'rate_limited') {
    return t('transfer.error_rate_limited');
  }
  if (status === 403 || code === 'forbidden') {
    return t('transfer.error_forbidden');
  }
  return formatApiErrorToast(err, 'transfer.import_error');
}

function setImportFieldError(inputEl, errorEl, message) {
  const text = String(message || '').trim();
  if (errorEl) {
    errorEl.textContent = text;
    errorEl.hidden = !text;
  }
  if (inputEl) {
    if (text) {
      inputEl.setAttribute('aria-invalid', 'true');
      inputEl.classList.add('input--invalid');
      syncAriaDescribedBy(inputEl, errorEl?.id, true);
    } else {
      inputEl.removeAttribute('aria-invalid');
      inputEl.classList.remove('input--invalid');
      syncAriaDescribedBy(inputEl, errorEl?.id, false);
    }
  }
}

function renderImportFileError({ announceNow = false } = {}) {
  if (!dom.importFileError) return;
  const errState = importModalState.fileErrorState;
  if (!errState) {
    dom.importFileError.textContent = '';
    dom.importFileError.hidden = true;
    return;
  }
  const message = t(errState.key, errState.params || {});
  dom.importFileError.textContent = message;
  dom.importFileError.hidden = false;
  if (announceNow) {
    announceAssertive(message);
  }
}

function setImportFileError(key = '', params = null) {
  importModalState.fileErrorState = key ? { key, params: params || {} } : null;
  renderImportFileError({ announceNow: Boolean(key) });
}

function renderImportSubmitError({ announceNow = false } = {}) {
  if (!dom.importSubmitError) return;
  const errState = importModalState.submitErrorState;
  if (!errState) {
    dom.importSubmitError.textContent = '';
    dom.importSubmitError.hidden = true;
    return;
  }
  const message = errState.err
    ? localizeImportApiError(errState.err)
    : t(errState.key, errState.params || {});
  dom.importSubmitError.textContent = message;
  dom.importSubmitError.hidden = false;
  if (announceNow) {
    announceAssertive(message);
  }
}

function setImportSubmitErrorState(nextState = null) {
  importModalState.submitErrorState = nextState;
  renderImportSubmitError({ announceNow: Boolean(nextState) });
}

function clearImportFieldErrors() {
  importModalState.newNameErrorKey = null;
  importModalState.customNameErrorKey = null;
  setImportFieldError(dom.inputImportNewName, dom.inputImportNewNameError, '');
  setImportFieldError(dom.inputImportExistingCustomName, dom.inputImportExistingCustomNameError, '');
}

function clearImportWipeConfirmInputs() {
  if (dom.inputImportWipeConfirm) dom.inputImportWipeConfirm.value = '';
  if (dom.inputImportWipeAck) dom.inputImportWipeAck.checked = false;
}

function syncImportSubmittingLock(busy) {
  if (dom.modalImportGroup) {
    dom.modalImportGroup.dataset.busy = busy ? 'true' : 'false';
  }
  if (dom.btnImportCancel) dom.btnImportCancel.disabled = Boolean(busy);
  if (dom.btnImportClose) dom.btnImportClose.disabled = Boolean(busy);
  if (dom.btnImportChooseFile) dom.btnImportChooseFile.disabled = Boolean(busy);
  if (dom.btnImportClearFile) dom.btnImportClearFile.disabled = Boolean(busy);
  if (dom.btnImportResetNewName) dom.btnImportResetNewName.disabled = Boolean(busy);
  if (dom.radioImportDestNew) dom.radioImportDestNew.disabled = Boolean(busy);
  if (dom.inputImportNewName) dom.inputImportNewName.disabled = Boolean(busy);
  if (dom.selectImportNewCurrency) dom.selectImportNewCurrency.disabled = Boolean(busy);
  if (dom.inputImportNewDesc) dom.inputImportNewDesc.disabled = Boolean(busy);
  if (dom.selectImportTargetGroup) dom.selectImportTargetGroup.disabled = Boolean(busy);
  if (dom.selectImportNameStrategy) dom.selectImportNameStrategy.disabled = Boolean(busy);
  if (dom.inputImportExistingCustomName) dom.inputImportExistingCustomName.disabled = Boolean(busy);
  if (dom.selectImportUnregisteredStrategy) {
    dom.selectImportUnregisteredStrategy.disabled = Boolean(busy);
  }
  if (dom.radioImportModeMerge) dom.radioImportModeMerge.disabled = Boolean(busy);
  if (dom.inputImportWipeConfirm) dom.inputImportWipeConfirm.disabled = Boolean(busy);
  if (dom.inputImportWipeAck) dom.inputImportWipeAck.disabled = Boolean(busy);
}

function resetImportGroupModalState() {
  importModalState.fileName = '';
  importModalState.fileSize = 0;
  importModalState.parsedDoc = null;
  importModalState.previewStats = null;
  importModalState.destination = 'new';
  importModalState.targetGroupId = '';
  importModalState.nameStrategy = 'keep_target';
  importModalState.mode = 'merge';
  importModalState.unregisteredStrategy = 'pending_member';
  importModalState.submitting = false;
  importModalState.fileErrorState = null;
  importModalState.submitErrorState = null;
  importModalState.newNameErrorKey = null;
  importModalState.customNameErrorKey = null;
  importModalState.result = null;

  syncImportSubmittingLock(false);
  if (dom.inputImportFile) dom.inputImportFile.value = '';
  if (dom.inputImportNewName) dom.inputImportNewName.value = '';
  if (dom.selectImportNewCurrency) dom.selectImportNewCurrency.value = 'EUR';
  if (dom.inputImportNewDesc) dom.inputImportNewDesc.value = '';
  if (dom.inputImportExistingCustomName) {
    dom.inputImportExistingCustomName.value = '';
    dom.inputImportExistingCustomName.placeholder = t('transfer.custom_name_placeholder');
  }
  if (dom.selectImportUnregisteredStrategy) {
    dom.selectImportUnregisteredStrategy.value = 'pending_member';
  }
  clearImportWipeConfirmInputs();
  clearImportFieldErrors();
  setImportFileError('');
  setImportSubmitErrorState(null);
  if (dom.modalImportHeader) {
    dom.modalImportHeader.classList.remove('modal__header--danger');
  }
  if (dom.importDropzone) {
    dom.importDropzone.classList.remove('import-dropzone--dragover', 'import-dropzone--loaded');
  }
  if (dom.importFormSteps) dom.importFormSteps.hidden = false;
  if (dom.importResultPanel) dom.importResultPanel.hidden = true;
  if (dom.btnImportCancel) dom.btnImportCancel.hidden = false;
  if (dom.btnSubmitImport) dom.btnSubmitImport.hidden = false;
  if (dom.btnImportDone) dom.btnImportDone.hidden = true;
}

function populateImportTargetDropdown() {
  if (!dom.selectImportTargetGroup) return;
  const adminGroups = getAdminImportableGroups();
  dom.selectImportTargetGroup.replaceChildren();
  for (const g of adminGroups) {
    const isCurrent = String(g.id) === String(state.activeGroupId);
    const label = isCurrent
      ? t('transfer.target_current_option', { name: g.name, currency: g.currency || 'EUR' })
      : t('transfer.target_other_option', { name: g.name, currency: g.currency || 'EUR' });
    const opt = el('option', { value: String(g.id), text: label });
    if (String(g.id) === String(importModalState.targetGroupId)) {
      opt.selected = true;
    }
    dom.selectImportTargetGroup.appendChild(opt);
  }
  if (!findImportTargetGroup(importModalState.targetGroupId) && adminGroups.length > 0) {
    importModalState.targetGroupId = String(adminGroups[0].id);
    dom.selectImportTargetGroup.value = importModalState.targetGroupId;
  }
}

function populateImportNameStrategyDropdown() {
  if (!dom.selectImportNameStrategy) return;
  const target = findImportTargetGroup(importModalState.targetGroupId);
  const targetName = target?.name || t('group_bar.default_name');
  const exportedName = importModalState.previewStats?.groupName || t('group_bar.default_name');

  dom.selectImportNameStrategy.replaceChildren(
    el('option', {
      value: 'keep_target',
      text: t('transfer.name_strategy_keep', { targetName }),
    }),
    el('option', {
      value: 'use_exported',
      text: t('transfer.name_strategy_exported', { exportedName }),
    }),
    el('option', {
      value: 'custom',
      text: t('transfer.name_strategy_custom'),
    })
  );
  dom.selectImportNameStrategy.value = importModalState.nameStrategy;
}

function renderImportPreviewCard() {
  const stats = importModalState.previewStats;
  const hasFile = Boolean(importModalState.parsedDoc && stats);

  if (dom.importDropzoneSpecs) {
    dom.importDropzoneSpecs.textContent = t('transfer.dropzone_specs', {
      maxMb: MAX_IMPORT_FILE_MB,
    });
  }
  if (dom.btnImportChooseFileLabel) {
    dom.btnImportChooseFileLabel.textContent = hasFile
      ? t('transfer.choose_other_file')
      : t('transfer.choose_file');
  }
  if (dom.importDropzone) {
    dom.importDropzone.classList.toggle('import-dropzone--loaded', hasFile);
  }
  if (dom.importFilePreview) {
    dom.importFilePreview.hidden = !hasFile;
  }
  if (!hasFile) return;

  if (dom.importPreviewFilename) {
    dom.importPreviewFilename.textContent = importModalState.fileName;
  }
  if (dom.importPreviewFilesize) {
    dom.importPreviewFilesize.textContent = formatBackupFileSize(importModalState.fileSize);
  }
  if (dom.importPreviewSchema) {
    dom.importPreviewSchema.textContent = t('transfer.schema_badge', {
      version: stats.schemaVersion,
    });
  }
  if (dom.importPreviewGroupName) {
    dom.importPreviewGroupName.textContent = stats.groupName;
  }
  if (dom.importPreviewCurrency) {
    dom.importPreviewCurrency.textContent = `${stats.currency} · ${currencySymbol(stats.currency)}`;
  }
  if (dom.importPreviewExportedAt) {
    const formatted = stats.exportedAt ? formatDateTime(stats.exportedAt) : '';
    if (formatted) {
      dom.importPreviewExportedAt.textContent = t('transfer.exported_at_meta', { date: formatted });
      dom.importPreviewExportedAt.hidden = false;
    } else {
      dom.importPreviewExportedAt.hidden = true;
    }
  }
  if (dom.importPreviewGroupDesc) {
    if (stats.groupDesc) {
      dom.importPreviewGroupDesc.textContent = stats.groupDesc;
      dom.importPreviewGroupDesc.hidden = false;
    } else {
      dom.importPreviewGroupDesc.hidden = true;
    }
  }
  if (dom.importPreviewStats) {
    dom.importPreviewStats.replaceChildren(
      buildImportStatTile(t('transfer.stat_families'), stats.subgroups),
      buildImportStatTile(t('transfer.stat_members'), stats.members),
      buildImportStatTile(t('transfer.stat_nologin'), stats.managedPersons),
      buildImportStatTile(t('transfer.stat_pending'), stats.pendingMembers),
      buildImportStatTile(t('transfer.stat_wishes'), stats.presents)
    );
  }
  if (dom.importPreviewMinorsNote) {
    if (stats.minorCount > 0) {
      dom.importPreviewMinorsNote.textContent = tp('transfer.preview_minors_note', stats.minorCount);
      dom.importPreviewMinorsNote.hidden = false;
    } else {
      dom.importPreviewMinorsNote.hidden = true;
    }
  }
}

function renderImportResultPanel() {
  const res = importModalState.result;
  if (!res) return;

  syncImportSubmittingLock(false);
  if (dom.importFormSteps) dom.importFormSteps.hidden = true;
  if (dom.importResultPanel) dom.importResultPanel.hidden = false;
  if (dom.modalImportHeader) dom.modalImportHeader.classList.remove('modal__header--danger');
  if (dom.btnImportCancel) dom.btnImportCancel.hidden = true;
  if (dom.btnSubmitImport) dom.btnSubmitImport.hidden = true;
  if (dom.btnImportDone) {
    dom.btnImportDone.hidden = false;
    dom.btnImportDone.textContent = t('transfer.result_open_btn', { name: res.groupName });
  }

  const titleKey =
    res.actionKind === 'created'
      ? 'transfer.result_title_created'
      : res.actionKind === 'wipe'
        ? 'transfer.result_title_replaced'
        : 'transfer.result_title_merged';
  if (dom.importResultTitle) {
    dom.importResultTitle.textContent = t(titleKey, { name: res.groupName });
  }

  const s = res.summary || {};
  if (dom.importResultStats) {
    const tiles = [
      buildImportStatTile(t('transfer.result_families_added'), s.subgroups_created || 0),
      buildImportStatTile(
        t('transfer.result_members_linked'),
        (s.members_added || 0) + (s.members_existing || 0)
      ),
      buildImportStatTile(t('transfer.result_pending_added'), s.pending_members_created || 0),
      buildImportStatTile(t('transfer.result_nologin_added'), s.managed_persons_created || 0),
      buildImportStatTile(t('transfer.result_wishes_imported'), s.presents_created || 0),
    ];
    if ((s.subgroups_matched || 0) > 0) {
      tiles.push(buildImportStatTile(t('transfer.result_families_matched'), s.subgroups_matched));
    }
    if ((s.managed_persons_matched || 0) > 0) {
      tiles.push(
        buildImportStatTile(t('transfer.result_nologin_matched'), s.managed_persons_matched)
      );
    }
    if ((s.presents_skipped_duplicate || 0) > 0) {
      tiles.push(
        buildImportStatTile(t('transfer.result_wishes_skipped'), s.presents_skipped_duplicate)
      );
    }
    if ((s.presents_skipped_unregistered || 0) > 0) {
      tiles.push(
        buildImportStatTile(
          t('transfer.result_wishes_unregistered'),
          s.presents_skipped_unregistered
        )
      );
    }
    dom.importResultStats.replaceChildren(...tiles);
  }

  const warnings = Array.isArray(res.warnings) ? res.warnings : [];
  if (dom.importResultWarnings && dom.importResultWarningsList) {
    if (warnings.length > 0) {
      dom.importResultWarningsList.replaceChildren(
        ...warnings.map((w) => el('li', { text: localizeImportWarning(w) }))
      );
      dom.importResultWarnings.hidden = false;
    } else {
      dom.importResultWarningsList.replaceChildren();
      dom.importResultWarnings.hidden = true;
    }
  }
}

function renderImportModalDynamicContent() {
  if (importModalState.result) {
    renderImportResultPanel();
    return;
  }

  syncImportSubmittingLock(importModalState.submitting);
  renderImportPreviewCard();
  renderImportFileError();
  renderImportSubmitError();
  if (importModalState.newNameErrorKey) {
    setImportFieldError(
      dom.inputImportNewName,
      dom.inputImportNewNameError,
      t(importModalState.newNameErrorKey)
    );
  }
  if (importModalState.customNameErrorKey) {
    setImportFieldError(
      dom.inputImportExistingCustomName,
      dom.inputImportExistingCustomNameError,
      t(importModalState.customNameErrorKey)
    );
  }

  const hasFile = Boolean(importModalState.parsedDoc && importModalState.previewStats);
  if (dom.importStepDestination) dom.importStepDestination.hidden = !hasFile;
  if (!hasFile) {
    if (dom.importStepMode) dom.importStepMode.hidden = true;
    if (dom.modalImportHeader) dom.modalImportHeader.classList.remove('modal__header--danger');
    if (dom.btnSubmitImport) {
      dom.btnSubmitImport.disabled = true;
      dom.btnSubmitImport.className = 'btn btn--primary';
      dom.btnSubmitImport.textContent = t('transfer.submit_create');
    }
    return;
  }

  const adminGroups = getAdminImportableGroups();
  const canImportExisting = adminGroups.length > 0;
  if (!canImportExisting && importModalState.destination === 'existing') {
    importModalState.destination = 'new';
  }

  if (dom.radioImportDestNew) {
    dom.radioImportDestNew.checked = importModalState.destination === 'new';
  }
  if (dom.radioImportDestExisting) {
    dom.radioImportDestExisting.disabled = importModalState.submitting || !canImportExisting;
    dom.radioImportDestExisting.checked = importModalState.destination === 'existing';
    syncAriaDescribedBy(dom.radioImportDestExisting, 'import-dest-existing-hint', !canImportExisting);
  }
  if (dom.cardImportDestExisting) {
    dom.cardImportDestExisting.classList.toggle('import-choice-card--disabled', !canImportExisting);
  }
  if (dom.importDestExistingHint) {
    dom.importDestExistingHint.hidden = canImportExisting;
  }

  const isNew = importModalState.destination === 'new';
  if (dom.importDestNewPanel) dom.importDestNewPanel.hidden = !isNew;
  if (dom.importDestExistingPanel) dom.importDestExistingPanel.hidden = isNew;
  if (dom.importStepMode) dom.importStepMode.hidden = isNew;

  if (dom.btnImportResetNewName && dom.inputImportNewName) {
    const exportedName = importModalState.previewStats?.groupName || '';
    dom.btnImportResetNewName.hidden =
      !isNew || dom.inputImportNewName.value.trim() === exportedName;
  }

  if (dom.fieldImportUnregisteredStrategy) {
    dom.fieldImportUnregisteredStrategy.hidden =
      (importModalState.previewStats?.members || 0) === 0;
  }

  let selectedTarget = null;
  let isWipe = false;

  if (!isNew) {
    populateImportTargetDropdown();
    populateImportNameStrategyDropdown();
    selectedTarget = findImportTargetGroup(importModalState.targetGroupId);
    const canWipeTarget = Boolean(selectedTarget?.is_creator);

    if (!canWipeTarget && importModalState.mode === 'wipe') {
      importModalState.mode = 'merge';
      clearImportWipeConfirmInputs();
    }

    if (dom.fieldImportExistingCustomName) {
      dom.fieldImportExistingCustomName.hidden = importModalState.nameStrategy !== 'custom';
    }
    if (dom.radioImportModeMerge) {
      dom.radioImportModeMerge.checked = importModalState.mode === 'merge';
    }
    if (dom.radioImportModeReplace) {
      dom.radioImportModeReplace.disabled = importModalState.submitting || !canWipeTarget;
      dom.radioImportModeReplace.checked = importModalState.mode === 'wipe';
      syncAriaDescribedBy(
        dom.radioImportModeReplace,
        'import-wipe-creator-only-hint',
        !canWipeTarget
      );
    }
    if (dom.cardImportModeReplace) {
      dom.cardImportModeReplace.classList.toggle('import-choice-card--disabled', !canWipeTarget);
    }
    if (dom.importWipeCreatorOnlyHint) {
      dom.importWipeCreatorOnlyHint.hidden = canWipeTarget;
    }

    isWipe = importModalState.mode === 'wipe' && canWipeTarget;
    if (dom.importWipeDangerPanel) {
      dom.importWipeDangerPanel.hidden = !isWipe;
    }
    if (isWipe && selectedTarget) {
      if (dom.importWipeWarningTitle) {
        dom.importWipeWarningTitle.textContent = t('transfer.wipe_warning_title', {
          targetName: selectedTarget.name,
        });
      }
      if (dom.importWipeExpectedName) {
        dom.importWipeExpectedName.textContent = selectedTarget.name;
      }
    }
  }

  if (dom.modalImportHeader) {
    dom.modalImportHeader.classList.toggle('modal__header--danger', isWipe);
  }

  // Compute submit readiness
  let ready = !importModalState.submitting;
  if (isNew) {
    const newName = dom.inputImportNewName?.value.trim() || '';
    if (!newName) ready = false;
  } else {
    if (!selectedTarget) {
      ready = false;
    } else if (
      importModalState.nameStrategy === 'custom' &&
      !(dom.inputImportExistingCustomName?.value.trim() || '')
    ) {
      ready = false;
    } else if (isWipe) {
      const typed = dom.inputImportWipeConfirm?.value.trim() || '';
      const ack = Boolean(dom.inputImportWipeAck?.checked);
      if (typed !== selectedTarget.name.trim() || !ack) {
        ready = false;
      }
    }
  }

  if (dom.btnSubmitImport) {
    dom.btnSubmitImport.disabled = !ready;
    dom.btnSubmitImport.setAttribute('aria-busy', importModalState.submitting ? 'true' : 'false');
    dom.btnSubmitImport.className = isWipe ? 'btn btn--danger' : 'btn btn--primary';
    if (importModalState.submitting) {
      dom.btnSubmitImport.textContent = t('transfer.importing');
    } else if (isNew) {
      dom.btnSubmitImport.textContent = t('transfer.submit_create');
    } else if (isWipe) {
      dom.btnSubmitImport.textContent = t('transfer.submit_replace');
    } else {
      dom.btnSubmitImport.textContent = t('transfer.submit_merge');
    }
  }
}

function openImportGroupModal({ preferCreateNew = false } = {}) {
  if (!dom.modalImportGroup) return;
  resetImportGroupModalState();

  const adminGroups = getAdminImportableGroups();
  const activeIsAdmin = adminGroups.some((g) => String(g.id) === String(state.activeGroupId));

  if (preferCreateNew || adminGroups.length === 0) {
    importModalState.destination = 'new';
    importModalState.targetGroupId = adminGroups.length > 0 ? String(adminGroups[0].id) : '';
  } else if (activeIsAdmin) {
    importModalState.destination = 'existing';
    importModalState.targetGroupId = String(state.activeGroupId);
  } else {
    importModalState.destination = 'new';
    importModalState.targetGroupId = String(adminGroups[0].id);
  }

  renderImportModalDynamicContent();
  openModal(dom.modalImportGroup);
  if (dom.btnImportChooseFile) {
    dom.btnImportChooseFile.focus();
  }
}

async function handleImportFileSelected(file) {
  if (!file || importModalState.submitting || importModalState.result) return;
  setImportFileError('');
  setImportSubmitErrorState(null);
  clearImportFieldErrors();

  const nameLower = String(file.name || '').toLowerCase();
  const mimeLower = String(file.type || '').toLowerCase();
  const looksLikeJson =
    nameLower.endsWith('.json') ||
    mimeLower === 'application/json' ||
    mimeLower.endsWith('+json') ||
    mimeLower === 'text/plain' ||
    mimeLower === '';
  if (!looksLikeJson) {
    importModalState.parsedDoc = null;
    importModalState.previewStats = null;
    renderImportModalDynamicContent();
    setImportFileError('transfer.error_not_json');
    if (dom.btnImportChooseFile) dom.btnImportChooseFile.focus();
    return;
  }

  if (file.size > MAX_IMPORT_FILE_BYTES) {
    importModalState.parsedDoc = null;
    importModalState.previewStats = null;
    renderImportModalDynamicContent();
    setImportFileError('transfer.error_file_too_large', { maxMb: MAX_IMPORT_FILE_MB });
    if (dom.btnImportChooseFile) dom.btnImportChooseFile.focus();
    return;
  }

  let text;
  try {
    text = await file.text();
  } catch {
    if (!state.user || !dom.modalImportGroup?.open || importModalState.submitting || importModalState.result) {
      return;
    }
    importModalState.parsedDoc = null;
    importModalState.previewStats = null;
    renderImportModalDynamicContent();
    setImportFileError('transfer.error_invalid_json');
    if (dom.btnImportChooseFile) dom.btnImportChooseFile.focus();
    return;
  }

  if (!state.user || !dom.modalImportGroup?.open || importModalState.submitting || importModalState.result) {
    return;
  }

  const inspected = inspectBackupJsonText(text);
  if (!inspected.ok) {
    importModalState.parsedDoc = null;
    importModalState.previewStats = null;
    renderImportModalDynamicContent();
    setImportFileError(inspected.errorKey);
    if (dom.btnImportChooseFile) dom.btnImportChooseFile.focus();
    return;
  }

  importModalState.fileName = file.name || 'backup.json';
  importModalState.fileSize = file.size;
  importModalState.parsedDoc = inspected.doc;
  importModalState.previewStats = inspected.stats;
  clearImportWipeConfirmInputs();

  // Pre-fill Create New fields from exported metadata (user can keep or rename)
  if (dom.inputImportNewName) {
    dom.inputImportNewName.value = inspected.stats.groupName;
  }
  if (dom.selectImportNewCurrency) {
    const validCur = ['EUR', 'USD', 'GBP'].includes(inspected.stats.currency)
      ? inspected.stats.currency
      : 'EUR';
    dom.selectImportNewCurrency.value = validCur;
  }
  if (dom.inputImportNewDesc) {
    dom.inputImportNewDesc.value = inspected.stats.groupDesc;
  }
  if (dom.inputImportExistingCustomName) {
    dom.inputImportExistingCustomName.value = '';
    dom.inputImportExistingCustomName.placeholder = inspected.stats.groupName;
  }

  renderImportModalDynamicContent();
  announce(
    t('sr.import_preview_ready', {
      name: inspected.stats.groupName,
      wishes: formatNumber(inspected.stats.presents),
    })
  );
}

async function handleImportGroupSubmit(event) {
  event.preventDefault();
  if (importModalState.submitting || !importModalState.parsedDoc || importModalState.result) return;
  setImportSubmitErrorState(null);

  const isNew = importModalState.destination === 'new';
  const unregisteredStrategy =
    dom.selectImportUnregisteredStrategy?.value || 'pending_member';

  let requestPayload;
  let targetGroupId = '';
  let actionKind = 'created';

  if (isNew) {
    const newName = dom.inputImportNewName?.value.trim() || '';
    if (!newName) {
      importModalState.newNameErrorKey = 'transfer.new_name_required';
      setImportFieldError(
        dom.inputImportNewName,
        dom.inputImportNewNameError,
        t('transfer.new_name_required')
      );
      dom.inputImportNewName?.focus();
      return;
    }
    importModalState.newNameErrorKey = null;
    setImportFieldError(dom.inputImportNewName, dom.inputImportNewNameError, '');

    requestPayload = {
      group_name: newName,
      group_description: dom.inputImportNewDesc?.value.trim() ?? '',
      group_currency: dom.selectImportNewCurrency?.value || 'EUR',
      unregistered_member_strategy: unregisteredStrategy,
      dry_run: false,
      data: importModalState.parsedDoc,
    };
  } else {
    const target = findImportTargetGroup(importModalState.targetGroupId);
    if (!target) {
      setImportSubmitErrorState({ key: 'transfer.import_error' });
      dom.importSubmitError?.focus();
      return;
    }
    targetGroupId = String(target.id);

    if (importModalState.nameStrategy === 'custom') {
      const customName = dom.inputImportExistingCustomName?.value.trim() || '';
      if (!customName) {
        importModalState.customNameErrorKey = 'transfer.custom_name_required';
        setImportFieldError(
          dom.inputImportExistingCustomName,
          dom.inputImportExistingCustomNameError,
          t('transfer.custom_name_required')
        );
        dom.inputImportExistingCustomName?.focus();
        return;
      }
      importModalState.customNameErrorKey = null;
      setImportFieldError(
        dom.inputImportExistingCustomName,
        dom.inputImportExistingCustomNameError,
        ''
      );
    }

    const isWipe = importModalState.mode === 'wipe' && Boolean(target.is_creator);
    if (isWipe) {
      const typed = dom.inputImportWipeConfirm?.value.trim() || '';
      const ack = Boolean(dom.inputImportWipeAck?.checked);
      if (typed !== target.name.trim() || !ack) {
        dom.inputImportWipeConfirm?.focus();
        return;
      }
    }

    actionKind = isWipe ? 'wipe' : 'merge';

    // CRITICAL: In Merge mode, ALWAYS send `metadata_mode: 'keep_existing'` so renaming to the
    // exported name never clobbers the target circle's currency or description!
    let metadataMode = isWipe ? 'use_exported' : 'keep_existing';
    let groupNameOverride = null;
    if (isWipe) {
      if (importModalState.nameStrategy === 'keep_target') {
        groupNameOverride = target.name;
      } else if (importModalState.nameStrategy === 'custom') {
        groupNameOverride = dom.inputImportExistingCustomName.value.trim();
      }
    } else if (importModalState.nameStrategy === 'use_exported') {
      groupNameOverride = importModalState.previewStats?.groupName || null;
    } else if (importModalState.nameStrategy === 'custom') {
      groupNameOverride = dom.inputImportExistingCustomName.value.trim();
    }

    requestPayload = {
      strategy: isWipe ? 'wipe' : 'merge',
      metadata_mode: metadataMode,
      group_name: groupNameOverride,
      unregistered_member_strategy: unregisteredStrategy,
      confirm_group_name: isWipe ? dom.inputImportWipeConfirm?.value.trim() || '' : null,
      dry_run: false,
      data: importModalState.parsedDoc,
    };
  }

  // Guard total serialized request envelope size against the 4 MiB server body cap
  const encodedBytes = new TextEncoder().encode(JSON.stringify(requestPayload)).length;
  if (encodedBytes > MAX_IMPORT_FILE_BYTES) {
    setImportSubmitErrorState({
      key: 'transfer.error_file_too_large',
      params: { maxMb: MAX_IMPORT_FILE_MB },
    });
    dom.importSubmitError?.focus();
    return;
  }

  importModalState.submitting = true;
  renderImportModalDynamicContent();

  try {
    const response = isNew
      ? await api.importNewGroup(requestPayload)
      : await api.importIntoExistingGroup(targetGroupId, requestPayload);

    if (!state.user || !dom.modalImportGroup?.open) return;

    const importedGroup = response?.group;
    const summary = response?.summary || {};
    const warnings = Array.isArray(response?.warnings) ? response.warnings : [];
    const finalName = importedGroup?.name || summary.group_name || t('group_bar.default_name');

    // Immediately refresh groups & switch workspace to the created/imported circle.
    // Isolated in its own try/catch so a transient refresh error never falsely tells the user
    // "Your data was not changed" after the import already committed on the server!
    try {
      workspaceLoadSeq += 1;
      groupStatusLoadSeq += 1;
      resetPresentComposer();
      const listRes = await api.listGroups();
      if (!state.user) return;
      const groups = Array.isArray(listRes?.groups) ? listRes.groups : [];
      setGroups(groups);
      if (importedGroup?.id) {
        setActiveGroupId(importedGroup.id);
      }
      renderGroupSwitcher();
      renderWorkspace();
      if (state.activeGroupId) {
        await loadActiveGroupWorkspace();
      }
    } catch {
      // Import itself succeeded; workspace will resync on next navigation or reload.
    }

    if (!state.user || !dom.modalImportGroup?.open) return;

    importModalState.submitting = false;
    importModalState.result = {
      actionKind,
      groupName: finalName,
      summary,
      warnings,
    };

    if (dom.activeGroupName) {
      if (!dom.activeGroupName.hasAttribute('tabindex')) {
        dom.activeGroupName.setAttribute('tabindex', '-1');
      }
      setModalReturnFocus(dom.modalImportGroup, dom.activeGroupName);
    }

    renderImportResultPanel();
    const toastMsg = t('transfer.import_success_toast', { name: finalName });
    notify(toastMsg, 'success');
    announce(toastMsg);
    if (dom.btnImportDone) {
      dom.btnImportDone.focus();
    }
  } catch (err) {
    importModalState.submitting = false;
    if (!state.user || !dom.modalImportGroup?.open) return;
    if (!isNew && targetGroupId && (await handlePossibleDeletedGroupError(err, targetGroupId))) {
      closeModal(dom.modalImportGroup);
      return;
    }
    renderImportModalDynamicContent();
    setImportSubmitErrorState({ err });
    dom.importSubmitError?.focus();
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
    workspaceLoadSeq += 1;
    groupStatusLoadSeq += 1;
    closeAllGroupScopedModals();
    resetPresentComposer();
    setActiveGroupId(nextId);
    renderWorkspace();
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
  if (dom.btnEmptyImportGroup) {
    dom.btnEmptyImportGroup.addEventListener('click', () =>
      openImportGroupModal({ preferCreateNew: true })
    );
  }
  if (dom.btnGroupBarExport) {
    dom.btnGroupBarExport.addEventListener('click', () => handleExportGroup(dom.btnGroupBarExport));
  }
  if (dom.btnExportGroup) {
    dom.btnExportGroup.addEventListener('click', () => handleExportGroup(dom.btnExportGroup));
  }
  if (dom.btnGroupBarImport) {
    dom.btnGroupBarImport.addEventListener('click', () => openImportGroupModal());
  }
  if (dom.btnImportGroup) {
    dom.btnImportGroup.addEventListener('click', () => openImportGroupModal());
  }

  // Import Group Modal events
  if (dom.btnImportChooseFile && dom.inputImportFile) {
    dom.btnImportChooseFile.addEventListener('click', () => {
      if (importModalState.submitting || importModalState.result) return;
      dom.inputImportFile.value = '';
      dom.inputImportFile.click();
    });
    dom.inputImportFile.addEventListener('change', () => {
      const file = dom.inputImportFile.files?.[0];
      if (file) handleImportFileSelected(file);
    });
  }
  if (dom.importDropzone) {
    dom.importDropzone.addEventListener('dragover', (e) => {
      e.preventDefault();
      if (!importModalState.submitting && !importModalState.result) {
        dom.importDropzone.classList.add('import-dropzone--dragover');
      }
    });
    dom.importDropzone.addEventListener('dragleave', (e) => {
      if (!dom.importDropzone.contains(e.relatedTarget)) {
        dom.importDropzone.classList.remove('import-dropzone--dragover');
      }
    });
    dom.importDropzone.addEventListener('drop', (e) => {
      e.preventDefault();
      dom.importDropzone.classList.remove('import-dropzone--dragover');
      if (importModalState.submitting || importModalState.result) return;
      const file = e.dataTransfer?.files?.[0];
      if (file) handleImportFileSelected(file);
    });
  }
  if (dom.btnImportClearFile) {
    dom.btnImportClearFile.addEventListener('click', () => {
      if (importModalState.submitting) return;
      importModalState.fileName = '';
      importModalState.fileSize = 0;
      importModalState.parsedDoc = null;
      importModalState.previewStats = null;
      if (dom.inputImportFile) dom.inputImportFile.value = '';
      if (dom.inputImportExistingCustomName) {
        dom.inputImportExistingCustomName.value = '';
        dom.inputImportExistingCustomName.placeholder = t('transfer.custom_name_placeholder');
      }
      clearImportWipeConfirmInputs();
      clearImportFieldErrors();
      setImportFileError('');
      setImportSubmitErrorState(null);
      renderImportModalDynamicContent();
      dom.btnImportChooseFile?.focus();
    });
  }
  if (dom.radioImportDestNew) {
    dom.radioImportDestNew.addEventListener('change', () => {
      if (!dom.radioImportDestNew.checked) return;
      importModalState.destination = 'new';
      clearImportFieldErrors();
      setImportSubmitErrorState(null);
      renderImportModalDynamicContent();
    });
  }
  if (dom.radioImportDestExisting) {
    dom.radioImportDestExisting.addEventListener('change', () => {
      if (!dom.radioImportDestExisting.checked) return;
      importModalState.destination = 'existing';
      clearImportFieldErrors();
      setImportSubmitErrorState(null);
      renderImportModalDynamicContent();
    });
  }
  if (dom.inputImportNewName) {
    dom.inputImportNewName.addEventListener('input', () => {
      importModalState.newNameErrorKey = null;
      setImportFieldError(dom.inputImportNewName, dom.inputImportNewNameError, '');
      renderImportModalDynamicContent();
    });
  }
  if (dom.btnImportResetNewName) {
    dom.btnImportResetNewName.addEventListener('click', () => {
      if (dom.inputImportNewName && importModalState.previewStats) {
        dom.inputImportNewName.value = importModalState.previewStats.groupName;
        importModalState.newNameErrorKey = null;
        setImportFieldError(dom.inputImportNewName, dom.inputImportNewNameError, '');
        dom.inputImportNewName.focus();
      }
      renderImportModalDynamicContent();
    });
  }
  if (dom.selectImportTargetGroup) {
    dom.selectImportTargetGroup.addEventListener('change', () => {
      importModalState.targetGroupId = dom.selectImportTargetGroup.value;
      clearImportWipeConfirmInputs();
      setImportSubmitErrorState(null);
      renderImportModalDynamicContent();
    });
  }
  if (dom.selectImportNameStrategy) {
    dom.selectImportNameStrategy.addEventListener('change', () => {
      importModalState.nameStrategy = dom.selectImportNameStrategy.value;
      importModalState.customNameErrorKey = null;
      setImportFieldError(
        dom.inputImportExistingCustomName,
        dom.inputImportExistingCustomNameError,
        ''
      );
      renderImportModalDynamicContent();
      if (importModalState.nameStrategy === 'custom') {
        dom.inputImportExistingCustomName?.focus();
      }
    });
  }
  if (dom.inputImportExistingCustomName) {
    dom.inputImportExistingCustomName.addEventListener('input', () => {
      importModalState.customNameErrorKey = null;
      setImportFieldError(
        dom.inputImportExistingCustomName,
        dom.inputImportExistingCustomNameError,
        ''
      );
      renderImportModalDynamicContent();
    });
  }
  if (dom.selectImportUnregisteredStrategy) {
    dom.selectImportUnregisteredStrategy.addEventListener('change', () => {
      importModalState.unregisteredStrategy = dom.selectImportUnregisteredStrategy.value;
    });
  }
  if (dom.radioImportModeMerge) {
    dom.radioImportModeMerge.addEventListener('change', () => {
      if (!dom.radioImportModeMerge.checked) return;
      importModalState.mode = 'merge';
      clearImportWipeConfirmInputs();
      setImportSubmitErrorState(null);
      renderImportModalDynamicContent();
    });
  }
  if (dom.radioImportModeReplace) {
    dom.radioImportModeReplace.addEventListener('change', () => {
      if (!dom.radioImportModeReplace.checked) return;
      importModalState.mode = 'wipe';
      clearImportWipeConfirmInputs();
      setImportSubmitErrorState(null);
      renderImportModalDynamicContent();
    });
  }
  if (dom.inputImportWipeConfirm) {
    dom.inputImportWipeConfirm.addEventListener('input', () => {
      renderImportModalDynamicContent();
    });
  }
  if (dom.inputImportWipeAck) {
    dom.inputImportWipeAck.addEventListener('change', () => {
      renderImportModalDynamicContent();
    });
  }
  if (dom.formImportGroup) {
    dom.formImportGroup.addEventListener('submit', handleImportGroupSubmit);
  }
  if (dom.btnImportDone) {
    dom.btnImportDone.addEventListener('click', () => {
      if (dom.activeGroupName && !dom.activeGroupName.hasAttribute('tabindex')) {
        dom.activeGroupName.setAttribute('tabindex', '-1');
      }
      closeModal(dom.modalImportGroup, { returnFocusTo: dom.activeGroupName || null });
    });
  }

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
      teardownAuthenticatedSession();
      notify(t('auth.signed_out'), 'info');
    }
  });

  // Primary navigation tabs (click + RTL-aware WAI-ARIA keyboard arrow support)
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
        announce(t('sr.tab_switched', { tab: getTabDisplayLabel(targetTab) }));
      }
    });

    tabBtn.addEventListener('keydown', (event) => {
      const rtl = isRtl();
      let nextIdx = null;
      if (event.key === 'ArrowRight') {
        nextIdx = rtl
          ? (i - 1 + dom.tabs.length) % dom.tabs.length
          : (i + 1) % dom.tabs.length;
      } else if (event.key === 'ArrowLeft') {
        nextIdx = rtl
          ? (i + 1) % dom.tabs.length
          : (i - 1 + dom.tabs.length) % dom.tabs.length;
      } else if (event.key === 'Home') {
        nextIdx = 0;
      } else if (event.key === 'End') {
        nextIdx = dom.tabs.length - 1;
      }

      if (nextIdx !== null) {
        event.preventDefault();
        const nextBtn = dom.tabs[nextIdx];
        const targetTab = nextBtn.dataset.tab;
        setActiveTab(targetTab);
        renderTabNavigation();
        announce(t('sr.tab_switched', { tab: getTabDisplayLabel(targetTab) }));
        nextBtn.focus();
        if (nextBtn.dataset.tab === 'group-status') {
          refreshGroupStatusSilent();
        }
      }
    });
  }

  const bindWishFormUX = (kind) => {
    const ctx = getWishFormContext(kind);
    const setPastedPhoto = (image) => {
      ctx.imageInput.value = image;
      ctx.imageInput.dispatchEvent(new Event('input', { bubbles: true }));
    };
    if (ctx.fetchBtn) {
      ctx.fetchBtn.addEventListener('click', () => {
        if (ctx.fetchBtn.getAttribute('aria-disabled') === 'true') return;
        extractIntoWishForm(kind, ctx.urlInput?.value || '', { isAuto: false });
      });
    }
    if (ctx.urlInput) {
      ctx.urlInput.addEventListener('input', () => {
        setWishFieldError(ctx.urlInput, ctx.errors.url, '');
        // Even a partial edit must invalidate a pending lookup before its
        // result can replace the new URL, title or photo.
        const current = ctx.urlInput.value.trim();
        if (!ctx.state.lastAutoUrls.has(current) && current !== ctx.state.sourceUrl) {
          abortWishFormExtraction(kind);
          clearStaleWishFields(ctx, ctx.state.autoFilled);
          ctx.state.lastAutoUrls.clear();
          ctx.state.hasSharedPhoto = false;
          ctx.state.sourceUrl = '';
          setFetchStatus(ctx.statusBox, '', '');
          setPriceCurrencyNote(ctx.priceNoteBox, '', ctx.priceInput);
        }
      });
      const receiveProduct = (event) => {
        const { url, image } = readWishTransfer(event.clipboardData || event.dataTransfer);
        if (image && !url) {
          // A bare photo must not replace the current product URL.
          event.preventDefault();
          if (ctx.imageInput && !ctx.imageInput.value) {
            setPastedPhoto(image);
            if (!ctx.urlInput.value.trim()) {
              setFetchStatus(ctx.statusBox, 'warning', t('composer.photo_needs_link'));
            }
          }
          return;
        }
        if (!url) return;
        // A shared link replaces the current link, regardless of the cursor.
        event.preventDefault();
        extractIntoWishForm(kind, url, { isAuto: true, sharedPhoto: image });
      };
      ctx.urlInput.addEventListener('paste', receiveProduct);
      ctx.urlInput.addEventListener('drop', receiveProduct);
    }
    if (ctx.nameInput) {
      ctx.nameInput.addEventListener('input', () => {
        ctx.state.dirty.add('name');
        ctx.state.autoFilled.delete('name');
        setWishFieldError(ctx.nameInput, ctx.errors.name, '');
      });
    }
    if (ctx.descInput) {
      ctx.descInput.addEventListener('input', () => {
        ctx.state.dirty.add('description');
        ctx.state.autoFilled.delete('description');
        setWishFieldError(ctx.descInput, ctx.errors.description, '');
      });
    }
    if (ctx.priceInput) {
      ctx.priceInput.addEventListener('input', () => {
        ctx.state.dirty.add('price');
        ctx.state.autoFilled.delete('price');
        setWishFieldError(ctx.priceInput, ctx.errors.price, '');
        setPriceCurrencyNote(ctx.priceNoteBox, '', ctx.priceInput);
      });
    }
    if (ctx.imageInput) {
      const receivePhoto = (event) => {
        const { image } = readWishTransfer(event.clipboardData || event.dataTransfer);
        if (!image) return;
        event.preventDefault();
        setPastedPhoto(image);
      };
      ctx.imageInput.addEventListener('paste', receivePhoto);
      ctx.imageInput.addEventListener('drop', receivePhoto);
      ctx.imageInput.addEventListener('input', () => {
        ctx.state.hasSharedPhoto = false;
        ctx.state.dirty.add('image');
        ctx.state.autoFilled.delete('image');
        setWishFieldError(ctx.imageInput, ctx.errors.image, '');
        updateImagePreview(
          ctx.previewWrapper,
          ctx.previewBox,
          ctx.imageInput.value,
          ctx.emptyPreviewLabelKey,
          ctx.nameInput?.value.trim() || ''
        );
      });
    }
  };

  bindWishFormUX('composer');
  bindWishFormUX('edit');
  bindWishFormUX('target');

  dom.modalEditPresent?.addEventListener('close', () => {
    if (dom.modalEditPresent.open) return;
    abortWishFormExtraction('edit');
    editModalTargetState = null;
    const editCtx = getWishFormContext('edit');
    setWishFieldError(editCtx.targetInput, editCtx.errors.target, '');
    if (dom.editPresentTargetHint?.classList.contains('edit-target-hint--moving')) {
      dom.editPresentTargetHint.classList.remove('edit-target-hint--moving');
      dom.editPresentTargetHint.dataset.hintState = 'default';
      dom.editPresentTargetHint.textContent = t('modal.edit_present.target_hint');
    }
  });
  dom.modalAddTargetPresent?.addEventListener('close', () => {
    abortWishFormExtraction('target');
  });

  dom.btnResetPresentForm.addEventListener('click', resetPresentComposer);
  dom.addPresentForm.addEventListener('submit', handleAddPresentSubmit);

  // Edit Present & Delete Confirm modals
  dom.formEditPresent.addEventListener('submit', handleEditPresentSubmit);
  if (dom.editPresentTarget) {
    dom.editPresentTarget.addEventListener('change', () => {
      const editCtx = getWishFormContext('edit');
      setWishFieldError(editCtx.targetInput, editCtx.errors.target, '');
      syncEditPresentTargetHint();
    });
  }
  dom.btnConfirmDelete.addEventListener('click', handleConfirmDelete);

  // Add Gift for Specific Child / Family Modal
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
  if (dom.inputPersonIsMinor) {
    dom.inputPersonIsMinor.addEventListener('change', syncManagedPersonMinorState);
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

  // Profile photo triggers, modal drag-and-drop & inline managed-person picker
  if (dom.btnUserProfileAvatar) {
    dom.btnUserProfileAvatar.addEventListener('click', () => {
      openAvatarModal({ targetKind: 'self', triggerEl: dom.btnUserProfileAvatar });
    });
  }
  if (dom.modalAvatar) {
    dom.modalAvatar.addEventListener('close', () => {
      if (dom.modalAvatar.open) return;
      avatarModalState.session = null;
      avatarModalState.pendingUpload = null;
      avatarModalState.errorState = null;
      if (dom.inputAvatarFile) dom.inputAvatarFile.value = '';
      if (dom.avatarDropzone) dom.avatarDropzone.classList.remove('avatar-dropzone--dragover');
    });
  }
  if (dom.btnAvatarChooseFile && dom.inputAvatarFile) {
    dom.btnAvatarChooseFile.addEventListener('click', () => {
      dom.inputAvatarFile.click();
    });
  }
  if (dom.inputAvatarFile) {
    dom.inputAvatarFile.addEventListener('change', (event) => {
      const file = event.target.files?.[0];
      if (file) handleAvatarModalFile(file);
    });
  }
  if (dom.avatarDropzone) {
    const clearDrag = () => dom.avatarDropzone.classList.remove('avatar-dropzone--dragover');
    dom.avatarDropzone.addEventListener('dragenter', (event) => {
      event.preventDefault();
      if (!avatarModalState.busyAction) {
        dom.avatarDropzone.classList.add('avatar-dropzone--dragover');
      }
    });
    dom.avatarDropzone.addEventListener('dragover', (event) => {
      event.preventDefault();
      if (!avatarModalState.busyAction) {
        dom.avatarDropzone.classList.add('avatar-dropzone--dragover');
      }
    });
    dom.avatarDropzone.addEventListener('dragleave', (event) => {
      if (!dom.avatarDropzone.contains(event.relatedTarget)) {
        clearDrag();
      }
    });
    dom.avatarDropzone.addEventListener('drop', (event) => {
      event.preventDefault();
      clearDrag();
      const file = event.dataTransfer?.files?.[0];
      if (file) handleAvatarModalFile(file);
    });
  }
  if (dom.formAvatar) {
    dom.formAvatar.addEventListener('submit', handleAvatarSubmit);
  }
  if (dom.btnAvatarRemove) {
    dom.btnAvatarRemove.addEventListener('click', () => applyAvatarChange('remove'));
  }
  if (dom.btnAvatarRemoveSelfGroup) {
    dom.btnAvatarRemoveSelfGroup.addEventListener('click', () => applyAvatarChange('remove-self-group'));
  }
  if (dom.btnPersonAvatarChoose && dom.inputPersonAvatarFile) {
    dom.btnPersonAvatarChoose.addEventListener('click', () => {
      dom.inputPersonAvatarFile.click();
    });
  }
  if (dom.inputPersonAvatarFile) {
    dom.inputPersonAvatarFile.addEventListener('change', (event) => {
      const file = event.target.files?.[0];
      if (file) handlePersonInlineAvatarFile(file);
    });
  }
  if (dom.btnPersonAvatarRemove) {
    dom.btnPersonAvatarRemove.addEventListener('click', handlePersonInlineAvatarRemove);
  }
  if (dom.inputPersonName) {
    dom.inputPersonName.addEventListener('input', () => {
      if (dom.modalManagedPerson?.open) {
        renderPersonInlineAvatar();
      }
    });
  }

  // Delegated click actions across all 5 workspace panels
  dom.workspaceView.addEventListener('click', (event) => {
    const actionEl = event.target.closest('[data-action]');
    if (!actionEl) return;

    if (actionEl.tagName === 'SELECT') return;

    const action = actionEl.dataset.action;
    const presentId = actionEl.dataset.presentId;

    switch (action) {
      case 'open-global-search':
        openGlobalSearch({ returnFocusTo: actionEl });
        break;
      case 'open-avatar-modal': {
        const rawTarget = actionEl.dataset.avatarTarget || 'self';
        const allowedTargets = new Set(['self', 'member', 'managed_person', 'pending_member', 'subgroup']);
        openAvatarModal({
          targetKind: allowedTargets.has(rawTarget) ? rawTarget : 'self',
          targetId: actionEl.dataset.avatarId || actionEl.dataset.personId || null,
          personId: actionEl.dataset.personId || null,
          triggerEl: actionEl,
        });
        break;
      }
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
      case 'refresh-coordination':
        handleRefreshCoordination(actionEl);
        break;
      case 'claim':
      case 'share':
      case 'join':
        handleClaimPresent(presentId, action);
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
      case 'resend-pending-invite':
        handleResendPendingInvite(actionEl);
        break;
      case 'add-member-wish':
        openAddTargetPresentModal({
          targetKind: 'account_user',
          targetId: actionEl.dataset.userId,
          targetName: actionEl.dataset.userName || t('app.member_fallback'),
        });
        break;
      case 'add-for-target':
        openAddTargetPresentModal({
          targetKind: actionEl.dataset.targetKind,
          targetId: actionEl.dataset.targetId,
          targetName: actionEl.dataset.targetName || t('people.person_fallback'),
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

  const refreshAllWishPreviews = () => {
    if (dom.inputPresentImageUrl) {
      updateComposerImagePreview(dom.inputPresentImageUrl.value);
    }
    if (dom.modalEditPresent?.open && dom.editPresentImageUrl) {
      updateImagePreview(
        dom.editImagePreview,
        dom.previewEditImageBox,
        dom.editPresentImageUrl.value,
        'composer.no_image',
        dom.editPresentName?.value.trim() || ''
      );
    }
    if (dom.modalAddTargetPresent?.open && dom.inputTargetPresentImageUrl) {
      updateImagePreview(
        dom.targetImagePreview,
        dom.previewTargetImageBox,
        dom.inputTargetPresentImageUrl.value,
        'composer.no_image',
        dom.inputTargetPresentName?.value.trim() || ''
      );
    }
  };

  // Re-render dynamic views immediately whenever user switches language
  onLocaleChange(() => {
    renderAuthInviteBanner();
    renderCookieBannerAndBadges();
    renderLegalModalDynamicContent();
    renderPrivacyDataStatus();
    renderMailStatusIndicators();
    renderMailActivity();
    refreshGlobalSearchLocale();
    setFetchStatus(dom.fetchStatus, '', '');
    setFetchStatus(dom.editFetchStatus, '', '');
    setFetchStatus(dom.targetFetchStatus, '', '');
    setMailTestResult('', '');
    if (dom.modalManagedPerson?.open) {
      const editingPersonId = dom.personId?.value.trim();
      if (editingPersonId) {
        const editingPerson = getManagedPersons().find(
          (p) => String(p.id) === String(editingPersonId)
        );
        const editName =
          editingPerson?.name || dom.inputPersonName?.value.trim() || t('people.person_fallback');
        if (dom.modalManagedPersonTitle) {
          dom.modalManagedPersonTitle.textContent = t('modal.person.edit_title', {
            name: editName,
          });
        }
        if (dom.btnSavePerson && !dom.btnSavePerson.disabled) {
          dom.btnSavePerson.textContent = t('modal.save_changes');
        }
      } else {
        if (dom.modalManagedPersonTitle) {
          dom.modalManagedPersonTitle.textContent = t('modal.person.add_title');
        }
        if (dom.btnSavePerson && !dom.btnSavePerson.disabled) {
          dom.btnSavePerson.textContent = t('modal.person.add_btn');
        }
      }
      syncManagedPersonMinorState();
      renderPersonInlineAvatar();
    }
    if (dom.modalEditPresent?.open) {
      renderEditPresentTargetSelector({ preserveSelection: true });
      if (dom.btnSavePresent && !dom.btnSavePresent.disabled) {
        dom.btnSavePresent.textContent = t('modal.save_changes');
      }
    }
    if (dom.modalAvatar?.open) {
      renderAvatarModal();
    }
    if (dom.modalImportGroup?.open) {
      renderImportModalDynamicContent();
    }
    if (dom.modalEmailReminder?.open) {
      syncReminderTargetField();
    }
    refreshAllWishPreviews();
    if (state.user) {
      renderUserProfile();
      renderWorkspace();
    }
  });

  // Wire PR #8 Compliance, Consent, Legal, Privacy Data Center & Accessibility Events
  bindComplianceEvents({
    onConsentVisualChange: () => {
      if (state.user) {
        renderUserProfile();
        renderWorkspace();
        refreshAllWishPreviews();
      }
    },
    onAccountErased: () => {
      teardownAuthenticatedSession({ clearInvite: true, resetAppState: false });
    },
  });
}

function prefersReducedMotionNow() {
  return Boolean(
    state.a11y?.reducedMotion ||
      (typeof window !== 'undefined' &&
        typeof window.matchMedia === 'function' &&
        window.matchMedia('(prefers-reduced-motion: reduce)').matches)
  );
}

function scrollElementIntoView(targetEl) {
  if (!targetEl || typeof targetEl.scrollIntoView !== 'function') return;
  targetEl.scrollIntoView({
    behavior: prefersReducedMotionNow() ? 'auto' : 'smooth',
    block: 'start',
  });
}

function focusElementSafely(targetEl) {
  if (!targetEl || typeof targetEl.focus !== 'function') return false;
  if (!targetEl.hasAttribute('tabindex') && targetEl.tabIndex < 0) {
    targetEl.setAttribute('tabindex', '-1');
  }
  try {
    targetEl.focus({ preventScroll: true });
  } catch {
    targetEl.focus();
  }
  return document.activeElement === targetEl;
}

function navigateToTabAndFocus(tabKey, { scrollTarget = null, focusTarget = null, afterSwitch = null } = {}) {
  setActiveTab(tabKey);
  renderTabNavigation();
  if (typeof afterSwitch === 'function') {
    afterSwitch();
  }
  announce(t('sr.tab_switched', { tab: getTabDisplayLabel(tabKey) }));
  if (scrollTarget) {
    scrollElementIntoView(scrollTarget);
  }
  const focused =
    (focusTarget && focusElementSafely(focusTarget)) ||
    (scrollTarget && focusElementSafely(scrollTarget));
  if (!focused) {
    const activeTabBtn = dom.tabs?.find((btn) => btn.dataset.tab === tabKey);
    activeTabBtn?.focus?.();
  }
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
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    if (!state.groupStatus) {
      setGroupStatus(null, { error: true });
      renderTabNavigation();
      renderGroupStatus();
    }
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
    notify(t('status.refreshed_toast'), 'info');
  } catch (err) {
    if (statusSeq !== groupStatusLoadSeq) return;
    if (await handlePossibleDeletedGroupError(err, groupId)) return;
    if (!state.groupStatus) {
      setGroupStatus(null, { error: true });
      renderTabNavigation();
      renderGroupStatus();
    }
    notify(formatApiErrorToast(err, 'status.refresh_error_toast'), 'error');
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
      navigateToTabAndFocus('my-wishlist', {
        scrollTarget: dom.addPresentForm,
        focusTarget: dom.inputPresentUrl,
        afterSwitch: () => {
          if (dom.selectPresentTarget) {
            dom.selectPresentTarget.value = 'self';
            syncComposerSubmitButtonLabel();
          }
        },
      });
      break;
    case 'members_missing_wishes':
      if (isActiveGroupAdmin() && isMailConfigured()) {
        openEmailReminderModal();
      } else if (isActiveGroupAdmin() && targetId) {
        openAddTargetPresentModal({
          targetKind: 'account_user',
          targetId,
          targetName: targetName || t('app.member_fallback'),
        });
      } else {
        resetListToolbarState(state.listToolbars['others-wishlists'], 'others-wishlists');
        setSelectedMemberId(targetId || 'all');
        navigateToTabAndFocus('others-wishlists', {
          scrollTarget: dom.othersContainer,
          afterSwitch: () => renderOthersWishlists(),
        });
      }
      break;
    case 'managed_persons_missing_wishes':
      if (targetId) {
        openAddTargetPresentModal({
          targetKind: 'managed_person',
          targetId,
          targetName: targetName || t('people.person_fallback'),
        });
      } else {
        resetListToolbarState(state.listToolbars['others-wishlists'], 'others-wishlists');
        setSelectedMemberId('all');
        navigateToTabAndFocus('others-wishlists', {
          scrollTarget: dom.othersContainer,
          afterSwitch: () => renderOthersWishlists(),
        });
      }
      break;
    case 'pending_members_waiting':
      resetListToolbarState(state.listToolbars.people, 'people');
      renderPeopleAndFamilies();
      navigateToTabAndFocus('people-families', {
        scrollTarget:
          dom.pendingMembersSection && !dom.pendingMembersSection.hidden
            ? dom.pendingMembersSection
            : document.getElementById('people-section'),
      });
      break;
    case 'empty_subgroups':
      resetListToolbarState(state.listToolbars.subgroups, 'subgroups');
      renderPeopleAndFamilies();
      navigateToTabAndFocus('people-families', {
        scrollTarget: document.getElementById('subgroups-section'),
      });
      break;
    case 'subgroups_missing_wishes':
      if (targetId) {
        openAddTargetPresentModal({
          targetKind: 'subgroup',
          targetId,
          targetName: targetName || t('people.family_fallback'),
        });
      } else {
        resetListToolbarState(state.listToolbars['others-wishlists'], 'others-wishlists');
        setSelectedMemberId('all');
        navigateToTabAndFocus('others-wishlists', {
          scrollTarget: dom.othersContainer,
          afterSwitch: () => renderOthersWishlists(),
        });
      }
      break;
    case 'unclaimed_others_wishes':
    case 'others_wishes_missing_price':
      resetListToolbarState(state.listToolbars['others-wishlists'], 'others-wishlists');
      setSelectedMemberId('all');
      navigateToTabAndFocus('others-wishlists', {
        scrollTarget: dom.othersContainer,
        afterSwitch: () => renderOthersWishlists(),
      });
      break;
    case 'unassigned_people':
      resetListToolbarState(state.listToolbars.people, 'people');
      renderPeopleAndFamilies();
      navigateToTabAndFocus('people-families', {
        scrollTarget: document.getElementById('people-section'),
      });
      break;
    case 'viewer_wishes_missing_price':
      resetListToolbarState(state.listToolbars['my-wishlist'], 'my-wishlist');
      renderMyWishlist();
      navigateToTabAndFocus('my-wishlist', {
        scrollTarget: dom.myWishlistGrid,
      });
      break;
    default:
      resetListToolbarState(state.listToolbars['others-wishlists'], 'others-wishlists');
      setSelectedMemberId('all');
      navigateToTabAndFocus('others-wishlists', {
        scrollTarget: dom.othersContainer,
        afterSwitch: () => renderOthersWishlists(),
      });
      break;
  }
}

function handleStatusViewSubgroup(actionEl) {
  const subgroupId = actionEl.dataset.subgroupId || '';
  const isMine = actionEl.dataset.isMine === 'true';
  if (isMine) {
    resetListToolbarState(state.listToolbars['my-wishlist'], 'my-wishlist');
    resetListToolbarState(state.listToolbars['my-subgroup-wishlist'], 'my-subgroup-wishlist');
    renderMyWishlist();
    navigateToTabAndFocus('my-wishlist', {
      scrollTarget:
        dom.mySubgroupWishlistSection && !dom.mySubgroupWishlistSection.hidden
          ? dom.mySubgroupWishlistSection
          : dom.myWishlistGrid,
    });
    return;
  }
  resetListToolbarState(state.listToolbars['others-wishlists'], 'others-wishlists');
  setSelectedMemberId(subgroupId ? `subgroup:${subgroupId}` : 'all');
  navigateToTabAndFocus('others-wishlists', {
    scrollTarget: dom.othersContainer,
    afterSwitch: () => renderOthersWishlists(),
  });
}

async function navigateToSearchResult(item) {
  if (!item || !item.navigation) return;
  const nav = item.navigation;
  const navSeq = ++searchNavSeq;
  const targetGroupId = String(nav.group_id || item.group_id || '');
  let reloadedWorkspace = false;

  // Switch gift circle first if the search hit belongs to a different circle
  if (targetGroupId && String(state.activeGroupId || '') !== targetGroupId) {
    workspaceLoadSeq += 1;
    groupStatusLoadSeq += 1;
    closeAllGroupScopedModals({ skipReturnFocus: true });
    resetPresentComposer();
    setActiveGroupId(targetGroupId);
    renderWorkspace();
    await loadActiveGroupWorkspace();
    reloadedWorkspace = true;
    if (
      navSeq !== searchNavSeq ||
      !state.user ||
      String(state.activeGroupId || '') !== targetGroupId
    ) {
      return;
    }
  }

  const tabMap = {
    my_wishlist: 'my-wishlist',
    others_wishlists: 'others-wishlists',
    my_buying: 'my-buying',
    people_families: 'people-families',
    group_status: 'group-status',
  };
  const targetTab = tabMap[nav.tab] || 'others-wishlists';

  const resetDestinationTab = () => {
    if (targetTab === 'my-wishlist') {
      resetListToolbarState(state.listToolbars['my-wishlist'], 'my-wishlist');
      resetListToolbarState(state.listToolbars['my-subgroup-wishlist'], 'my-subgroup-wishlist');
      renderMyWishlist();
    } else if (targetTab === 'others-wishlists') {
      setSelectedMemberId('all');
      resetListToolbarState(state.listToolbars['others-wishlists'], 'others-wishlists');
      renderOthersWishlists();
    } else if (targetTab === 'my-buying') {
      resetListToolbarState(state.listToolbars['my-buying'], 'my-buying');
      renderMyBuying();
    } else if (targetTab === 'people-families') {
      resetListToolbarState(state.listToolbars.subgroups, 'subgroups');
      resetListToolbarState(state.listToolbars.people, 'people');
      renderPeopleAndFamilies();
    } else if (targetTab === 'group-status') {
      resetListToolbarState(state.listToolbars['status-missing-actions'], 'status-missing-actions');
      resetListToolbarState(state.listToolbars['status-subgroups'], 'status-subgroups');
      renderGroupStatus();
    }
  };

  resetDestinationTab();
  setActiveTab(targetTab);
  renderTabNavigation();

  const esc = (v) =>
    typeof CSS !== 'undefined' && typeof CSS.escape === 'function'
      ? CSS.escape(String(v))
      : String(v).replace(/["\\]/g, '\\$&');

  const resolveTargetEl = () => {
    const panelEl = document.getElementById(`panel-${targetTab}`);
    if (item.entity_kind === 'group') {
      return document.getElementById('active-group-bar');
    }
    if (!panelEl) return null;
    if (nav.present_id) {
      return panelEl.querySelector(`[data-present-id="${esc(nav.present_id)}"]`);
    }
    if (nav.target_kind === 'subgroup' && nav.target_id) {
      if (targetTab === 'my-wishlist') {
        return dom.mySubgroupWishlistSection && !dom.mySubgroupWishlistSection.hidden
          ? dom.mySubgroupWishlistSection
          : dom.myWishlistGrid;
      }
      return (
        panelEl.querySelector(
          `[data-recipient-kind="subgroup"][data-recipient-id="${esc(nav.target_id)}"]`
        ) || panelEl.querySelector(`[data-subgroup-id="${esc(nav.target_id)}"]`)
      );
    }
    if (nav.target_kind === 'managed_person' && nav.target_id) {
      return (
        panelEl.querySelector(
          `[data-recipient-kind="managed_person"][data-recipient-id="${esc(nav.target_id)}"]`
        ) || panelEl.querySelector(`[data-person-id="${esc(nav.target_id)}"]`)
      );
    }
    if (nav.target_kind === 'pending_member' && nav.target_id) {
      return panelEl.querySelector(`[data-pending-id="${esc(nav.target_id)}"]`);
    }
    if (nav.target_kind === 'account_user' && nav.target_id) {
      if (targetTab === 'my-wishlist') {
        return dom.myWishlistGrid;
      }
      return (
        panelEl.querySelector(
          `[data-recipient-kind="account_user"][data-recipient-id="${esc(nav.target_id)}"]`
        ) || panelEl.querySelector(`[data-user-id="${esc(nav.target_id)}"]`)
      );
    }
    return null;
  };

  let targetEl = resolveTargetEl();
  // Same-group stale workspace fallback: refresh once if a peer added the item since initial load.
  if (!targetEl && !reloadedWorkspace && item.entity_kind !== 'group' && targetGroupId) {
    await loadActiveGroupWorkspace();
    if (
      navSeq !== searchNavSeq ||
      !state.user ||
      String(state.activeGroupId || '') !== targetGroupId
    ) {
      return;
    }
    resetDestinationTab();
    setActiveTab(targetTab);
    renderTabNavigation();
    targetEl = resolveTargetEl();
  }

  if (targetEl) {
    const card =
      targetEl.closest(
        'article, section:not(.tab-panel), .person-row, .buying-item, #my-subgroup-wishlist-section, #my-wishlist-grid'
      ) || targetEl;
    scrollElementIntoView(card);
    focusElementSafely(card);
    card.classList.remove('search-target-highlight');
    void card.offsetWidth;
    card.classList.add('search-target-highlight');
    setTimeout(() => card.classList.remove('search-target-highlight'), 2200);
  } else {
    const activeTabBtn = dom.tabs?.find((btn) => btn.dataset.tab === targetTab);
    activeTabBtn?.focus?.();
  }

  announce(t('search.navigated_sr', { title: item.title }));
}

/* ==========================================================================
   Application Bootstrap
   ========================================================================== */

async function bootstrap() {
  setupHeroIllustrationFallback();
  setupModals();
  setupAppModalHooks();
  bindEvents();
  initGlobalSearch({ onNavigate: navigateToSearchResult });

  // Load compliance, consent, GPC, locale & accessibility BEFORE rendering views, modals, or images
  await loadComplianceAndConsent();

  api.setUnauthorizedHandler(() => {
    teardownAuthenticatedSession();
    notify(t('auth.error.session_expired'), 'info');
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
      notify(formatApiErrorToast(err, 'auth.connect_error'), 'error');
    }
  }
}

bootstrap();
