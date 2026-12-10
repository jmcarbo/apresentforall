/**
 * API Client — A Present For All
 * Clean Fetch wrapper aligned with the backend REST contract.
 */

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
let errorTranslator = null;

/**
 * Register a callback invoked when an authenticated API call returns 401.
 * @param {(() => void) | null} handler
 */
export function setUnauthorizedHandler(handler) {
  unauthorizedHandler = handler;
}

/**
 * Register a translator function (key, params) => string for fallback API errors.
 * @param {((key: string, params?: Record<string, string | number>) => string) | null} fn
 */
export function setErrorTranslator(fn) {
  errorTranslator = typeof fn === 'function' ? fn : null;
}

function translateError(key, fallback, params = null) {
  if (typeof errorTranslator === 'function') {
    const translated = errorTranslator(key, params);
    if (translated && translated !== key) return translated;
  }
  return fallback;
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
    throw new ApiError(
      0,
      translateError('errors.network', 'Could not reach the server. Please check your connection.'),
      err
    );
  }

  if (response.status === 204) {
    return null;
  }

  const contentType = response.headers.get('content-type') || '';
  let data = null;
  if (contentType.includes('application/json')) {
    try {
      data = await response.json();
    } catch {
      data = null;
    }
  } else {
    try {
      const text = await response.text();
      data = text ? { message: text } : null;
    } catch {
      data = null;
    }
  }

  if (!response.ok) {
    const message =
      (data && (data.message || data.error)) ||
      translateError('errors.request_failed', `Request failed (${response.status}).`, {
        status: response.status,
      });

    if (response.status === 401 && !suppressUnauthorized && typeof unauthorizedHandler === 'function') {
      unauthorizedHandler();
    }

    throw new ApiError(response.status, message, data);
  }

  return data;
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

/* ==========================================================================
   Compliance, Consent, GDPR Data Export & Account Erasure
   ========================================================================== */

export function getComplianceInfo() {
  return request('/api/compliance/info', { method: 'GET', suppressUnauthorized: true });
}

export function getComplianceConsent() {
  return request('/api/compliance/consent', { method: 'GET', suppressUnauthorized: true });
}

export function saveComplianceConsent({
  preferences,
  external_media,
  policy_version,
  locale,
  explicit_user_choice = true,
}) {
  const body = {
    preferences: Boolean(preferences),
    external_media: Boolean(external_media),
    explicit_user_choice: Boolean(explicit_user_choice),
  };
  if (policy_version) {
    body.policy_version = String(policy_version);
  }
  if (locale) {
    body.locale = String(locale);
  }
  return request('/api/compliance/consent', {
    method: 'POST',
    json: body,
    suppressUnauthorized: true,
  });
}

export function exportMyData() {
  return request('/api/me/data-export', { method: 'GET' });
}

export function deleteMyAccount(confirmation = 'DELETE') {
  return request('/api/me/account', {
    method: 'DELETE',
    json: {
      confirm: confirmation,
      confirmation,
    },
  });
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
      guardian_confirmed: isMinor ? Boolean(payload.guardian_confirmed) : false,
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
        guardian_confirmed: isMinor ? Boolean(payload.guardian_confirmed) : false,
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

export function extractUrlMetadata(url) {
  return request('/api/presents/extract-url', {
    method: 'POST',
    json: { url },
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
  if (payload.target_kind) {
    body.target_kind = payload.target_kind;
  }
  if (payload.target_id) {
    body.target_id = payload.target_id;
  }
  return request(`/api/groups/${encodeURIComponent(groupId)}/presents`, {
    method: 'POST',
    json: body,
  });
}

export function updatePresent(groupId, presentId, payload) {
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/presents/${encodeURIComponent(presentId)}`,
    {
      method: 'PUT',
      json: {
        name: payload.name,
        description: payload.description || '',
        url: payload.url || '',
        image_url: payload.image_url || '',
        price_cents: payload.price_cents ?? null,
      },
    }
  );
}

export function deletePresent(groupId, presentId) {
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/presents/${encodeURIComponent(presentId)}`,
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

export function claimPresent(groupId, presentId) {
  return request(
    `/api/groups/${encodeURIComponent(groupId)}/presents/${encodeURIComponent(presentId)}/claim`,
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
   Self-Hosting / Fly.io Deployment Info
   ========================================================================== */

export function getFlyDeployInfo() {
  return request('/api/deploy/fly-info', { method: 'GET', suppressUnauthorized: true });
}
