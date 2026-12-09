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
    throw new ApiError(0, 'Could not reach the server. Please check your connection.', err);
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
      `Request failed (${response.status})`;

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
   Groups
   ========================================================================== */

export function listGroups() {
  return request('/api/groups', { method: 'GET' });
}

export function createGroup({ name, description }) {
  return request('/api/groups', {
    method: 'POST',
    json: { name, description: description || '' },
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
   URL Metadata Extraction
   ========================================================================== */

export function extractUrlMetadata(url) {
  return request('/api/presents/extract-url', {
    method: 'POST',
    json: { url },
  });
}

/* ==========================================================================
   My Wishlist (Private Surprise Zone)
   ========================================================================== */

export function getMyWishlist(groupId) {
  return request(`/api/groups/${encodeURIComponent(groupId)}/my-wishlist`, {
    method: 'GET',
  });
}

export function createPresent(groupId, payload) {
  return request(`/api/groups/${encodeURIComponent(groupId)}/presents`, {
    method: 'POST',
    json: {
      name: payload.name,
      description: payload.description || '',
      url: payload.url || '',
      image_url: payload.image_url || '',
    },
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
   Group Wishlists & Buyer Coordination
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

