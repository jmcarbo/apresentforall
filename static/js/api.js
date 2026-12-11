/**
 * API Client — A Present For All
 * Clean Fetch wrapper aligned with the backend REST contract.
 */

import { t } from './i18n/index.js';

export class ApiError extends Error {
  /**
   * @param {number} status
   * @param {string} message
   * @param {unknown} [body]
   */
  constructor(status, message, body = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.body = body;
  }
}

let unauthorizedHandler = null;

/**
 * Register a callback invoked when an authenticated API call returns 401.
 * @param {(() => void) | null} handler
 */
export function setUnauthorizedHandler(handler) {
  unauthorizedHandler = handler;
}

/**
 * Core fetch wrapper.
 * @param {string} path
 * @param {RequestInit & { json?: unknown, suppressUnauthorized?: boolean }} [options]
 * @returns {Promise<any>}
 */
async function request(path, options = {}) {
  const { json, suppressUnauthorized = false, headers = {}, ...rest } = options;
  const reqHeaders = new Headers(headers);
  reqHeaders.set('Accept', 'application/json');
  reqHeaders.set('X-Requested-With', 'fetch');

  const fetchInit = {
    credentials: 'same-origin',
    ...rest,
    headers: reqHeaders,
  };

  if (json !== undefined) {
    reqHeaders.set('Content-Type', 'application/json');
    fetchInit.body = JSON.stringify(json);
  }

  let response;
  try {
    response = await fetch(path, fetchInit);
  } catch (err) {
    if (err && err.name === 'AbortError') {
      throw err;
    }
    throw new ApiError(0, t('errors.network'), err);
  }

  if (response.status === 204) {
    return null;
  }

  const contentType = response.headers.get('content-type') || '';
  let data = null;
  if (contentType.includes('application/json')) {
    try {
      data = await response.json();
    } catch (err) {
      if (err?.name === 'AbortError') throw err;
      data = null;
    }
  } else {
    try {
      const text = await response.text();
      data = text ? { message: text } : null;
    } catch (err) {
      if (err?.name === 'AbortError') throw err;
      data = null;
    }
  }

  if (!response.ok) {
    const serverMessage =
      (data && (data.message || data.error)) ||
      t('errors.request_failed', { status: String(response.status) });

    if (response.status === 401 && !suppressUnauthorized && typeof unauthorizedHandler === 'function') {
      unauthorizedHandler();
    }

    throw new ApiError(response.status, serverMessage, data);
  }

  return data;
}

const API_ERROR_CODE_KEYS = Object.freeze({
  not_found: 'errors.code_not_found',
  forbidden: 'errors.code_forbidden',
  unauthorized: 'errors.code_unauthorized',
  conflict: 'errors.code_conflict',
  rate_limited: 'errors.code_rate_limited',
  validation_error: 'errors.code_validation',
  bad_request: 'errors.code_bad_request',
  payload_too_large: 'errors.code_payload_too_large',
  service_unavailable: 'errors.code_service_unavailable',
});

/**
 * Resolve a localized user-facing message for an ApiError without leaking raw English backend prose
 * when the active locale is non-English.
 * @param {unknown} err
 * @param {string} [fallbackKey]
 * @returns {string}
 */
export function localizeApiError(err, fallbackKey = null) {
  const code = typeof err?.body?.error === 'string' ? err.body.error.trim().toLowerCase() : '';
  if (code && Object.hasOwn(API_ERROR_CODE_KEYS, code)) {
    return t(API_ERROR_CODE_KEYS[code]);
  }
  const status = Number(err?.status) || 0;
  if (status === 0 && !fallbackKey) return t('errors.network');
  if (status === 400) return t('errors.code_bad_request');
  if (status === 401) return t('errors.code_unauthorized');
  if (status === 403) return t('errors.code_forbidden');
  if (status === 404) return t('errors.code_not_found');
  if (status === 409) return t('errors.code_conflict');
  if (status === 413) return t('errors.code_payload_too_large');
  if (status === 429) return t('errors.code_rate_limited');
  if (status === 503) return t('errors.code_service_unavailable');
  if (fallbackKey) return t(fallbackKey);
  if (typeof err?.message === 'string' && err.message.trim()) return err.message;
  return t('errors.request_failed', { status: String(status || 500) });
}

/* ==========================================================================
   Auth & Current User
   ========================================================================== */

export function getMe() {
  return request('/api/me', { method: 'GET', suppressUnauthorized: true });
}

export function logout() {
  return request('/auth/logout', { method: 'POST', suppressUnauthorized: true });
}

export function uploadMyAvatar(blob) {
  return request('/api/me/avatar', {
    method: 'PUT',
    headers: { 'Content-Type': blob?.type || 'image/webp' },
    body: blob,
  });
}

export function deleteMyAvatar() {
  return request('/api/me/avatar', { method: 'DELETE' });
}

/* ==========================================================================
   Groups
   ========================================================================== */

export function listGroups() {
  return request('/api/groups', { method: 'GET' });
}

export function createGroup({ name, description, currency }) {
  return request('/api/groups', {
    method: 'POST',
    json: {
      name,
      description: description || '',
      currency: currency || 'EUR',
    },
  });
}

export function joinGroup(inviteCode) {
  return request('/api/groups/join', {
    method: 'POST',
    json: { invite_code: inviteCode },
  });
}

export function getGroup(groupId) {
  return request(`/api/groups/${encodeURIComponent(groupId)}`, { method: 'GET' });
}

export function getGroupStatus(groupId) {
  return request(`/api/groups/${encodeURIComponent(groupId)}/status`, { method: 'GET' });
}

export function updateGroup(groupId, payload) {
  const body = {};
  if (payload.name !== undefined) body.name = payload.name;
  if (payload.description !== undefined) body.description = payload.description;
  if (payload.currency !== undefined) body.currency = payload.currency;
  return request(`/api/groups/${encodeURIComponent(groupId)}`, {
    method: 'PATCH',
    json: body,
  });
}

export function adminAddMember(groupId, payload) {
  return request(`/api/groups/${encodeURIComponent(groupId)}/members`, {
    method: 'POST',
    json: {
      email: String(payload.email || '').trim(),
      name: payload.name && String(payload.name).trim() ? String(payload.name).trim() : null,
      subgroup_id: payload.subgroup_id || null,
      is_admin: Boolean(payload.is_admin),
      send_invite_email: Boolean(payload.send_invite_email),
    },
  });
}

export function setMemberAdmin(groupId, userId, isAdmin) {
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(userId)}/admin`,
    {
      method: 'PUT',
      json: { is_admin: Boolean(isAdmin) },
    }
  );
}

export function removePendingMember(groupId, pendingId) {
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/pending-members/${encodeURIComponent(pendingId)}`,
    {
      method: 'DELETE',
    }
  );
}

export function resendPendingMemberInvite(groupId, pendingId, note = null) {
  const trimmedNote = note != null ? String(note).trim() : '';
  const body = trimmedNote ? { note: trimmedNote } : {};
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/pending-members/${encodeURIComponent(pendingId)}/resend-invite`,
    {
      method: 'POST',
      json: body,
    }
  );
}

export function setAdminRevealOwnClaims(groupId, revealOwnClaims) {
  return request(`/api/groups/${encodeURIComponent(groupId)}/admin/surprise-shield`, {
    method: 'PUT',
    json: { reveal_own_claims: Boolean(revealOwnClaims) },
  });
}

export function getGroupDeletePreview(groupId) {
  return request(`/api/groups/${encodeURIComponent(groupId)}/delete-preview`, {
    method: 'GET',
  });
}

export function deleteGroup(groupId, confirmName) {
  return request(`/api/groups/${encodeURIComponent(groupId)}`, {
    method: 'DELETE',
    json: { confirm_name: confirmName },
  });
}

export function exportGroup(groupId) {
  return request(`/api/groups/${encodeURIComponent(groupId)}/export`, {
    method: 'GET',
  });
}

export function importNewGroup(payload) {
  const body = {
    data: payload.data,
    unregistered_member_strategy: payload.unregistered_member_strategy || 'pending_member',
    dry_run: Boolean(payload.dry_run),
  };
  if (payload.group_name !== undefined && payload.group_name !== null) {
    body.group_name = payload.group_name;
  }
  if (payload.group_description !== undefined && payload.group_description !== null) {
    body.group_description = payload.group_description;
  }
  if (payload.group_currency !== undefined && payload.group_currency !== null) {
    body.group_currency = payload.group_currency;
  }
  return request('/api/groups/import', {
    method: 'POST',
    json: body,
  });
}

export function importIntoExistingGroup(groupId, payload) {
  const body = {
    strategy: payload.strategy,
    data: payload.data,
    unregistered_member_strategy: payload.unregistered_member_strategy || 'pending_member',
    dry_run: Boolean(payload.dry_run),
  };
  if (payload.metadata_mode) {
    body.metadata_mode = payload.metadata_mode;
  }
  if (payload.group_name !== undefined && payload.group_name !== null) {
    body.group_name = payload.group_name;
  }
  if (payload.group_description !== undefined && payload.group_description !== null) {
    body.group_description = payload.group_description;
  }
  if (payload.group_currency !== undefined && payload.group_currency !== null) {
    body.group_currency = payload.group_currency;
  }
  if (payload.confirm_group_name !== undefined && payload.confirm_group_name !== null) {
    body.confirm_group_name = payload.confirm_group_name;
  }
  return request(`/api/groups/${encodeURIComponent(groupId)}/import`, {
    method: 'POST',
    json: body,
  });
}

/* ==========================================================================
   Members, Non-Login People (Children) & Subgroups (Families)
   ========================================================================== */

export function updateMemberEmail(groupId, userId, email) {
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(userId)}/email`,
    {
      method: 'PUT',
      json: { email: email ? String(email).trim() : null },
    }
  );
}

export function createManagedPerson(groupId, payload) {
  const isMinor = Boolean(payload.is_minor);
  return request(`/api/groups/${encodeURIComponent(groupId)}/managed-persons`, {
    method: 'POST',
    json: {
      name: payload.name,
      email: isMinor ? null : payload.email ? String(payload.email).trim() : null,
      notes: payload.notes ? String(payload.notes).trim() : '',
      subgroup_id: payload.subgroup_id || null,
      is_minor: isMinor,
      parental_consent_attested: isMinor ? Boolean(payload.parental_consent_attested) : false,
    },
  });
}

export function updateManagedPerson(groupId, personId, payload) {
  const isMinor = Boolean(payload.is_minor);
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/managed-persons/${encodeURIComponent(personId)}`,
    {
      method: 'PUT',
      json: {
        name: payload.name,
        email: isMinor ? null : payload.email ? String(payload.email).trim() : null,
        notes: payload.notes ? String(payload.notes).trim() : '',
        subgroup_id: payload.subgroup_id || null,
        is_minor: isMinor,
        parental_consent_attested: isMinor ? Boolean(payload.parental_consent_attested) : false,
      },
    }
  );
}

export function deleteManagedPerson(groupId, personId) {
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/managed-persons/${encodeURIComponent(personId)}`,
    {
      method: 'DELETE',
    }
  );
}

export function uploadMemberAvatar(groupId, userId, blob) {
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(userId)}/avatar`,
    {
      method: 'PUT',
      headers: { 'Content-Type': blob?.type || 'image/webp' },
      body: blob,
    }
  );
}

export function deleteMemberAvatar(groupId, userId) {
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(userId)}/avatar`,
    {
      method: 'DELETE',
    }
  );
}

export function uploadPendingMemberAvatar(groupId, pendingId, blob) {
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/pending-members/${encodeURIComponent(pendingId)}/avatar`,
    {
      method: 'PUT',
      headers: { 'Content-Type': blob?.type || 'image/webp' },
      body: blob,
    }
  );
}

export function deletePendingMemberAvatar(groupId, pendingId) {
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/pending-members/${encodeURIComponent(pendingId)}/avatar`,
    {
      method: 'DELETE',
    }
  );
}

export function uploadManagedPersonAvatar(groupId, personId, blob) {
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/managed-persons/${encodeURIComponent(personId)}/avatar`,
    {
      method: 'PUT',
      headers: { 'Content-Type': blob?.type || 'image/webp' },
      body: blob,
    }
  );
}

export function deleteManagedPersonAvatar(groupId, personId) {
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/managed-persons/${encodeURIComponent(personId)}/avatar`,
    {
      method: 'DELETE',
    }
  );
}

export function uploadSubgroupAvatar(groupId, subgroupId, blob) {
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/subgroups/${encodeURIComponent(subgroupId)}/avatar`,
    {
      method: 'PUT',
      headers: { 'Content-Type': blob?.type || 'image/webp' },
      body: blob,
    }
  );
}

export function deleteSubgroupAvatar(groupId, subgroupId) {
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/subgroups/${encodeURIComponent(subgroupId)}/avatar`,
    {
      method: 'DELETE',
    }
  );
}

export function createSubgroup(groupId, payload) {
  return request(`/api/groups/${encodeURIComponent(groupId)}/subgroups`, {
    method: 'POST',
    json: {
      name: payload.name,
      description: payload.description || '',
    },
  });
}

export function updateSubgroup(groupId, subgroupId, payload) {
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/subgroups/${encodeURIComponent(subgroupId)}`,
    {
      method: 'PUT',
      json: {
        name: payload.name,
        description: payload.description || '',
      },
    }
  );
}

export function deleteSubgroup(groupId, subgroupId) {
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/subgroups/${encodeURIComponent(subgroupId)}`,
    {
      method: 'DELETE',
    }
  );
}

export function assignSubgroup(groupId, { target_kind, target_id, subgroup_id }) {
  return request(`/api/groups/${encodeURIComponent(groupId)}/subgroups/assign`, {
    method: 'PUT',
    json: {
      target_kind,
      target_id,
      subgroup_id: subgroup_id || null,
    },
  });
}

/* ==========================================================================
   URL Metadata Extraction
   ========================================================================== */

export function extractUrlMetadata(url, { signal } = {}) {
  return request('/api/presents/extract-url', {
    method: 'POST',
    json: { url },
    ...(signal ? { signal } : {}),
  });
}

/* ==========================================================================
   My Wishlist & Presents CRUD
   ========================================================================== */

export function getMyWishlist(groupId) {
  return request(`/api/groups/${encodeURIComponent(groupId)}/my-wishlist`, {
    method: 'GET',
  });
}

export function createPresent(groupId, payload) {
  const body = {
    name: payload.name,
    description: payload.description || '',
    url: payload.url || '',
    image_url: payload.image_url || '',
    price_cents: payload.price_cents ?? null,
  };
  if (payload.target && payload.target.kind && payload.target.id) {
    body.target = {
      kind: payload.target.kind,
      id: payload.target.id,
    };
  } else {
    if (payload.target_kind) {
      body.target_kind = payload.target_kind;
    }
    if (payload.target_id) {
      body.target_id = payload.target_id;
    }
  }
  return request(`/api/groups/${encodeURIComponent(groupId)}/presents`, {
    method: 'POST',
    json: body,
  });
}

function expectedTargetQuery(target) {
  if (!target?.kind || !target.id) return '';
  return '?' + new URLSearchParams({
    expected_target_kind: target.kind,
    expected_target_id: target.id,
  });
}

export function updatePresent(groupId, presentId, payload, expectedTarget) {
  const body = {
    name: payload.name,
    description: payload.description || '',
    url: payload.url || '',
    image_url: payload.image_url || '',
    price_cents: payload.price_cents ?? null,
  };
  if (payload.target && payload.target.kind && payload.target.id) {
    body.target = {
      kind: payload.target.kind,
      id: payload.target.id,
    };
  } else {
    if (payload.target_kind) {
      body.target_kind = payload.target_kind;
    }
    if (payload.target_id) {
      body.target_id = payload.target_id;
    }
  }
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/presents/${encodeURIComponent(presentId)}${expectedTargetQuery(expectedTarget)}`,
    {
      method: 'PUT',
      json: body,
    }
  );
}

export function deletePresent(groupId, presentId, expectedTarget) {
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/presents/${encodeURIComponent(presentId)}${expectedTargetQuery(expectedTarget)}`,
    {
      method: 'DELETE',
    }
  );
}

/* ==========================================================================
   Group Wishlists, Buyer Coordination & Private Budgets
   ========================================================================== */

export function getOthersWishlists(groupId) {
  return request(`/api/groups/${encodeURIComponent(groupId)}/others-wishlists`, {
    method: 'GET',
  });
}

export function getMyBuying(groupId) {
  return request(`/api/groups/${encodeURIComponent(groupId)}/my-buying`, {
    method: 'GET',
  });
}

export function getMyBudget(groupId) {
  return request(`/api/groups/${encodeURIComponent(groupId)}/my-budget`, {
    method: 'GET',
  });
}

export function updateMyBudget(groupId, { total_budget_cents, subgroup_budgets }) {
  return request(`/api/groups/${encodeURIComponent(groupId)}/my-budget`, {
    method: 'PUT',
    json: {
      total_budget_cents: total_budget_cents ?? null,
      subgroup_budgets: subgroup_budgets || {},
    },
  });
}

export function claimPresent(groupId, presentId, expectedTarget, action = 'claim') {
  if (!['claim', 'share', 'join'].includes(action)) throw new TypeError('Invalid claim action');
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/presents/${encodeURIComponent(presentId)}/${action}${expectedTargetQuery(expectedTarget)}`,
    {
      method: 'POST',
    }
  );
}

export function unclaimPresent(groupId, presentId) {
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/presents/${encodeURIComponent(presentId)}/claim`,
    {
      method: 'DELETE',
    }
  );
}

export function setPurchaseStatus(groupId, presentId, purchased) {
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/presents/${encodeURIComponent(presentId)}/purchase`,
    {
      method: 'POST',
      json: { purchased: Boolean(purchased) },
    }
  );
}

/* ==========================================================================
   Email & Notifications (Resend)
   ========================================================================== */

export function getMailStatus() {
  return request('/api/mail/status', { method: 'GET' });
}

export function getMailPreferences() {
  return request('/api/mail/preferences', { method: 'GET' });
}

export function updateMailPreferences({
  all_emails_enabled,
  notify_invites_and_membership,
  notify_wishlist_updates,
  notify_gift_coordination,
  notify_circle_lifecycle,
  grouping,
}) {
  return request('/api/mail/preferences', {
    method: 'PUT',
    json: {
      all_emails_enabled: Boolean(all_emails_enabled),
      notify_invites_and_membership: Boolean(notify_invites_and_membership),
      notify_wishlist_updates: Boolean(notify_wishlist_updates),
      notify_gift_coordination: Boolean(notify_gift_coordination),
      notify_circle_lifecycle: Boolean(notify_circle_lifecycle),
      grouping,
    },
  });
}

export function getMailActivity(limit = 30) {
  const safeLimit = Number.isFinite(Number(limit)) ? Math.max(1, Math.min(100, Number(limit))) : 30;
  return request(`/api/mail/activity?limit=${encodeURIComponent(safeLimit)}`, {
    method: 'GET',
  });
}

export function sendTestEmail() {
  return request('/api/mail/test', {
    method: 'POST',
  });
}

export function sendGroupInviteEmail(groupId, { email, recipient_name, note }) {
  const body = {
    email: String(email || '').trim(),
  };
  const trimmedName = recipient_name != null ? String(recipient_name).trim() : '';
  const trimmedNote = note != null ? String(note).trim() : '';
  if (trimmedName) body.recipient_name = trimmedName;
  if (trimmedNote) body.note = trimmedNote;

  return request(`/api/groups/${encodeURIComponent(groupId)}/mail/invite`, {
    method: 'POST',
    json: body,
  });
}

export function sendShoppingListEmail(groupId) {
  return request(`/api/groups/${encodeURIComponent(groupId)}/mail/shopping-list`, {
    method: 'POST',
  });
}

export function sendWishlistReminderEmail(groupId, { scope, target_id, note }) {
  const body = {
    scope: String(scope || 'zero_wishes').trim(),
    target_id: target_id ? String(target_id).trim() : null,
    note: note && String(note).trim() ? String(note).trim() : null,
  };

  return request(`/api/groups/${encodeURIComponent(groupId)}/mail/reminder`, {
    method: 'POST',
    json: body,
  });
}

/* ==========================================================================
   Regulatory Compliance, Consent (CNIL/EDPB/GPC), Legal Notice & GDPR Rights
   ========================================================================== */

export function getLegalNotice(locale = null) {
  const query = locale ? `?locale=${encodeURIComponent(locale)}` : '';
  return request(`/api/compliance/legal-notice${query}`, {
    method: 'GET',
    suppressUnauthorized: true,
  });
}

export function getComplianceConsent() {
  return request('/api/compliance/consent', {
    method: 'GET',
    suppressUnauthorized: true,
  });
}

export function saveComplianceConsent({ preferences, external_media, locale = null }) {
  const body = {
    preferences: Boolean(preferences),
    external_media: Boolean(external_media),
  };
  if (locale) {
    body.locale = String(locale);
  }
  return request('/api/compliance/consent', {
    method: 'PUT',
    suppressUnauthorized: true,
    json: body,
  });
}

export function getPqcStatus() {
  return request('/api/security/pqc', {
    method: 'GET',
    suppressUnauthorized: true,
  });
}

export function exportMyData() {
  return request('/api/compliance/export', { method: 'GET' });
}

export function exportMyDataEncrypted({ mode, passphrase = null, recipient_public_key_b64 = null }, signal) {
  const body = { mode };
  if (mode === 'passphrase') {
    body.passphrase = String(passphrase || '');
  } else if (mode === 'recipient_public_key') {
    body.recipient_public_key_b64 = String(recipient_public_key_b64 || '').trim();
  }
  return request('/api/compliance/export-encrypted', {
    method: 'POST',
    redirect: 'error',
    signal,
    json: body,
  });
}

export function eraseMyAccount(confirm = 'DELETE MY ACCOUNT') {
  return request('/api/compliance/account', {
    method: 'DELETE',
    json: { confirm },
  });
}

/* ==========================================================================
   Global & Faceted Search (Surprise-Shield-Safe)
   ========================================================================== */

/**
 * Execute a Surprise-Shield-safe global faceted search across authorized circles.
 * @param {{
 *   q?: string,
 *   entity?: string,
 *   group_id?: string | null,
 *   status?: string,
 *   has_price?: boolean | null,
 *   min_price_cents?: number | null,
 *   max_price_cents?: number | null,
 *   group_by?: string,
 *   sort?: string,
 *   limit?: number,
 * }} [params]
 * @param {{ signal?: AbortSignal }} [options]
 */
export function globalSearch(params = {}, { signal } = {}) {
  const qs = new URLSearchParams();
  if (params.q && String(params.q).trim()) {
    qs.set('q', String(params.q).trim());
  }
  if (params.entity && params.entity !== 'all') {
    qs.set('entity', String(params.entity));
  }
  if (params.group_id) {
    qs.set('group_id', String(params.group_id));
  }
  if (params.status && params.status !== 'all' && params.status !== 'any') {
    qs.set('status', String(params.status));
  }
  if (typeof params.has_price === 'boolean') {
    qs.set('has_price', params.has_price ? 'true' : 'false');
  }
  if (typeof params.min_price_cents === 'number' && Number.isFinite(params.min_price_cents)) {
    qs.set('min_price_cents', String(Math.max(0, Math.floor(params.min_price_cents))));
  }
  if (typeof params.max_price_cents === 'number' && Number.isFinite(params.max_price_cents)) {
    qs.set('max_price_cents', String(Math.max(0, Math.floor(params.max_price_cents))));
  }
  if (params.group_by && params.group_by !== 'none') {
    qs.set('group_by', String(params.group_by));
  }
  if (params.sort && params.sort !== 'relevance') {
    qs.set('sort', String(params.sort));
  }
  if (typeof params.limit === 'number' && Number.isFinite(params.limit)) {
    qs.set('limit', String(Math.max(1, Math.min(100, Math.floor(params.limit)))));
  }
  const suffix = qs.toString();
  return request(`/api/search${suffix ? `?${suffix}` : ''}`, {
    method: 'GET',
    ...(signal ? { signal } : {}),
  });
}
