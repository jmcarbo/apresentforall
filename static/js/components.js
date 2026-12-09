/**
 * Pure XSS-Safe DOM Component Builders — A Present For All
 *
 * Security invariant: All dynamic DOM nodes are constructed via createElement /
 * createElementNS with textContent, and all URLs assigned to href/src are
 * strictly validated to be http:// or https://.
 */

const SVG_NS = 'http://www.w3.org/2000/svg';

/* ==========================================================================
   URL & Text Helpers
   ========================================================================== */

/**
 * Validate and normalize an HTTP(S) URL. Returns null for empty or unsafe URLs.
 * @param {string | null | undefined} raw
 * @returns {string | null}
 */
export function sanitizeHttpUrl(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.href;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Extract clean display hostname from a validated URL (e.g. "bookshop.org").
 * @param {string} validUrl
 * @returns {string}
 */
export function formatDomain(validUrl) {
  try {
    const host = new URL(validUrl).hostname;
    return host.replace(/^www\./i, '');
  } catch {
    return 'store';
  }
}

/**
 * Derive 1-2 uppercase initials from a person's name.
 * @param {string | null | undefined} name
 * @returns {string}
 */
export function getInitials(name) {
  if (typeof name !== 'string' || !name.trim()) return '?';
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 1) {
    return parts[0].slice(0, 2).toUpperCase();
  }
  return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
}

/**
 * Derive a single typographic monogram character from a present title.
 * @param {string | null | undefined} title
 * @returns {string}
 */
function getMonogramChar(title) {
  if (typeof title !== 'string' || !title.trim()) return '✦';
  const match = title.trim().match(/[A-Za-z0-9]/);
  return match ? match[0].toUpperCase() : title.trim().charAt(0).toUpperCase();
}

/* ==========================================================================
   Core Safe Element & SVG Builders
   ========================================================================== */

/**
 * Safe DOM element helper.
 * @param {string} tag
 * @param {Record<string, unknown>} [attrs]
 * @param {...(Node | string | null | undefined | false)} children
 * @returns {HTMLElement}
 */
export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === 'className') {
      node.className = String(value);
    } else if (key === 'text') {
      node.textContent = String(value);
    } else if (key === 'dataset' && typeof value === 'object') {
      for (const [dKey, dVal] of Object.entries(value)) {
        if (dVal !== undefined && dVal !== null) {
          node.dataset[dKey] = String(dVal);
        }
      }
    } else if (key === 'disabled' && value === true) {
      node.disabled = true;
    } else {
      node.setAttribute(key, String(value));
    }
  }
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    if (typeof child === 'string') {
      node.appendChild(document.createTextNode(child));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

/**
 * Create a crisp inline SVG icon safely using createElementNS.
 * @param {string} name
 * @param {number} [size]
 * @returns {SVGSVGElement}
 */
export function svgIcon(name, size = 16) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');

  const add = (tag, attrs) => {
    const child = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      child.setAttribute(k, String(v));
    }
    svg.appendChild(child);
  };

  switch (name) {
    case 'check':
      add('polyline', { points: '20 6 9 17 4 12' });
      break;
    case 'check-circle':
      add('circle', { cx: 12, cy: 12, r: 9 });
      add('polyline', { points: '9 12 11 14 15 10' });
      break;
    case 'gift':
      add('rect', { x: 3, y: 8, width: 18, height: 4, rx: 1 });
      add('path', { d: 'M12 8v13' });
      add('path', { d: 'M19 12v7a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2v-7' });
      add('path', { d: 'M7.5 8a2.5 2.5 0 0 1 0-5A4.8 8 0 0 1 12 8a4.8 8 0 0 1 4.5-5 2.5 2.5 0 0 1 0 5' });
      break;
    case 'lock':
      add('rect', { x: 5, y: 11, width: 14, height: 10, rx: 2 });
      add('path', { d: 'M8 11V7a4 4 0 0 1 8 0v4' });
      break;
    case 'bag':
      add('path', { d: 'M6 2 3 6v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V6l-3-4z' });
      add('line', { x1: 3, y1: 6, x2: 21, y2: 6 });
      add('path', { d: 'M16 10a4 4 0 0 1-8 0' });
      break;
    case 'external':
      add('path', { d: 'M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6' });
      add('polyline', { points: '15 3 21 3 21 9' });
      add('line', { x1: 10, y1: 14, x2: 21, y2: 3 });
      break;
    case 'edit':
      add('path', { d: 'M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7' });
      add('path', { d: 'M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z' });
      break;
    case 'trash':
      add('polyline', { points: '3 6 5 6 21 6' });
      add('path', { d: 'M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2' });
      break;
    case 'users':
      add('path', { d: 'M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2' });
      add('circle', { cx: 9, cy: 7, r: 4 });
      add('path', { d: 'M22 21v-2a4 4 0 0 0-3-3.87' });
      add('path', { d: 'M16 3.13a4 4 0 0 1 0 7.75' });
      break;
    default:
      add('circle', { cx: 12, cy: 12, r: 8 });
  }
  return svg;
}

/* ==========================================================================
   Shared Subcomponents
   ========================================================================== */

/**
 * Populate an existing avatar container element with either an img or initials.
 * @param {HTMLElement} container
 * @param {string | null | undefined} name
 * @param {string | null | undefined} avatarUrl
 */
export function populateAvatar(container, name, avatarUrl) {
  container.replaceChildren();
  const safeUrl = sanitizeHttpUrl(avatarUrl);
  const initials = getInitials(name);

  if (safeUrl) {
    const img = el('img', {
      className: 'avatar__img',
      src: safeUrl,
      alt: '',
      referrerpolicy: 'no-referrer',
      loading: 'lazy',
    });
    img.addEventListener('error', () => {
      container.replaceChildren(document.createTextNode(initials));
    });
    container.appendChild(img);
  } else {
    container.textContent = initials;
  }
}

/**
 * Build a standalone avatar element.
 * @param {{ name?: string, avatar_url?: string }} user
 * @param {'sm' | 'md' | ''} [size]
 * @returns {HTMLElement}
 */
export function buildAvatar(user, size = '') {
  const cls = size ? `avatar avatar--${size}` : 'avatar';
  const box = el('span', { className: cls, 'aria-hidden': 'true' });
  populateAvatar(box, user?.name, user?.avatar_url);
  return box;
}

/**
 * Build an editorial monogram placeholder for presents without an image.
 * @param {string} title
 * @param {string | null} [safeStoreUrl]
 * @returns {HTMLElement}
 */
export function buildMonogram(title, safeStoreUrl = null) {
  const hint = safeStoreUrl ? formatDomain(safeStoreUrl) : 'Wishlist item';
  return el(
    'div',
    { className: 'present-card__monogram' },
    el('span', { className: 'present-card__monogram-letter', 'aria-hidden': 'true', text: getMonogramChar(title) }),
    el('span', { className: 'present-card__monogram-hint', text: hint })
  );
}

/**
 * Build present media area with safe image + automatic monogram fallback on error.
 * @param {object} present
 * @param {string | null} safeStoreUrl
 * @returns {HTMLElement}
 */
function buildPresentMedia(present, safeStoreUrl) {
  const wrapper = el('div', { className: 'present-card__media' });
  const safeImg = sanitizeHttpUrl(present.image_url);

  if (safeImg) {
    const img = el('img', {
      className: 'present-card__img',
      src: safeImg,
      alt: present.name || 'Gift photo',
      loading: 'lazy',
      referrerpolicy: 'no-referrer',
    });
    img.addEventListener('error', () => {
      wrapper.replaceChildren(buildMonogram(present.name, safeStoreUrl));
    });
    wrapper.appendChild(img);
  } else {
    wrapper.appendChild(buildMonogram(present.name, safeStoreUrl));
  }
  return wrapper;
}

/**
 * Build safe external store link.
 * @param {string | null} safeUrl
 * @returns {HTMLElement | null}
 */
function buildStoreLink(safeUrl) {
  if (!safeUrl) return null;
  const domain = formatDomain(safeUrl);
  return el(
    'a',
    {
      className: 'present-card__store-link',
      href: safeUrl,
      target: '_blank',
      rel: 'noopener noreferrer',
      'aria-label': `View store at ${domain} (opens in new tab)`,
    },
    el('span', { text: `View store (${domain}) ↗` })
  );
}

/* ==========================================================================
   View 1: My Wishlist Card (Private Surprise Zone — ZERO claim/buyer UI)
   ========================================================================== */

/**
 * @param {object} present
 * @returns {HTMLElement}
 */
export function buildMyWishlistCard(present) {
  const safeStoreUrl = sanitizeHttpUrl(present.url);
  const card = el('article', {
    className: 'present-card',
    dataset: { presentId: present.id },
  });

  card.appendChild(buildPresentMedia(present, safeStoreUrl));

  const body = el('div', { className: 'present-card__body' });
  body.appendChild(el('h3', { className: 'present-card__title', text: present.name || 'Untitled wish' }));

  if (present.description && present.description.trim()) {
    body.appendChild(el('p', { className: 'present-card__desc', text: present.description.trim() }));
  }

  const storeLink = buildStoreLink(safeStoreUrl);
  if (storeLink) {
    body.appendChild(storeLink);
  }
  card.appendChild(body);

  const footer = el('div', { className: 'present-card__footer' });
  const editBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn--secondary',
      dataset: { action: 'edit-present', presentId: present.id },
    },
    svgIcon('edit', 15),
    el('span', { text: 'Edit' })
  );

  const deleteBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn--danger-outline',
      dataset: { action: 'delete-present', presentId: present.id },
    },
    svgIcon('trash', 15),
    el('span', { text: 'Delete' })
  );

  footer.appendChild(editBtn);
  footer.appendChild(deleteBtn);
  card.appendChild(footer);

  return card;
}

/* ==========================================================================
   View 2: Group Wishlists (Coordination View)
   ========================================================================== */

/**
 * Build member filter pills bar.
 * @param {Array<{ user: { id: string, name: string }, presents: Array<object> }>} members
 * @param {string} selectedMemberId
 * @returns {DocumentFragment}
 */
export function buildMemberFilterPills(members, selectedMemberId) {
  const frag = document.createDocumentFragment();

  const totalPresents = members.reduce(
    (sum, m) => sum + (Array.isArray(m.presents) ? m.presents.length : 0),
    0
  );

  frag.appendChild(
    el(
      'button',
      {
        type: 'button',
        className: 'filter-pill',
        'aria-pressed': selectedMemberId === 'all' ? 'true' : 'false',
        dataset: { action: 'filter-member', memberId: 'all' },
      },
      el('span', { text: 'All Members' }),
      el('span', { className: 'filter-pill__count', text: `(${totalPresents})` })
    )
  );

  for (const entry of members) {
    const uid = String(entry.user?.id ?? '');
    const count = Array.isArray(entry.presents) ? entry.presents.length : 0;
    frag.appendChild(
      el(
        'button',
        {
          type: 'button',
          className: 'filter-pill',
          'aria-pressed': String(selectedMemberId) === uid ? 'true' : 'false',
          dataset: { action: 'filter-member', memberId: uid },
        },
        el('span', { text: entry.user?.name || 'Member' }),
        el('span', { className: 'filter-pill__count', text: `(${count})` })
      )
    );
  }

  return frag;
}

/**
 * Build a single present card in Group Wishlists view with strict status badges.
 * @param {object} present
 * @param {boolean} isBusy
 * @returns {HTMLElement}
 */
export function buildOtherPresentCard(present, isBusy = false) {
  const safeStoreUrl = sanitizeHttpUrl(present.url);
  const claimedByMe = Boolean(present.claimed_by_me);
  const claimedByOther = !claimedByMe && Boolean(present.claimed_by_id || present.claimed_by_name);
  const purchased = Boolean(present.purchased);

  let cardModifier = '';
  if (claimedByMe) cardModifier = ' present-card--claimed-me';
  else if (claimedByOther) cardModifier = ' present-card--claimed-other';

  const card = el('article', {
    className: `present-card${cardModifier}`,
    dataset: { presentId: present.id },
  });

  card.appendChild(buildPresentMedia(present, safeStoreUrl));

  const body = el('div', { className: 'present-card__body' });

  // Accessible status badge (Color + Icon + Text)
  const statusRow = el('div', { className: 'present-card__status-row' });
  if (claimedByMe) {
    if (purchased) {
      statusRow.appendChild(
        el(
          'span',
          { className: 'status-badge status-badge--purchased' },
          svgIcon('check-circle', 14),
          el('span', { text: 'Purchased by you' })
        )
      );
    } else {
      statusRow.appendChild(
        el(
          'span',
          { className: 'status-badge status-badge--mine' },
          svgIcon('bag', 14),
          el('span', { text: "You're buying this" })
        )
      );
    }
  } else if (claimedByOther) {
    const buyerName = present.claimed_by_name || 'someone in your circle';
    statusRow.appendChild(
      el(
        'span',
        { className: 'status-badge status-badge--other' },
        svgIcon('lock', 14),
        el('span', { text: `Claimed by ${buyerName}` })
      )
    );
  } else {
    statusRow.appendChild(
      el(
        'span',
        { className: 'status-badge status-badge--available' },
        svgIcon('check-circle', 14),
        el('span', { text: 'Available' })
      )
    );
  }

  body.appendChild(statusRow);
  body.appendChild(el('h3', { className: 'present-card__title', text: present.name || 'Untitled wish' }));

  if (present.description && present.description.trim()) {
    body.appendChild(el('p', { className: 'present-card__desc', text: present.description.trim() }));
  }

  const storeLink = buildStoreLink(safeStoreUrl);
  if (storeLink) {
    body.appendChild(storeLink);
  }

  card.appendChild(body);

  // Action footer
  const footer = el('div', { className: 'present-card__footer present-card__footer--stack' });

  if (claimedByMe) {
    footer.appendChild(
      el(
        'button',
        {
          type: 'button',
          className: 'btn btn--secondary btn--full',
          disabled: isBusy,
          dataset: { action: 'unclaim', presentId: present.id },
        },
        el('span', { text: isBusy ? 'Updating…' : 'Release' })
      )
    );
    footer.appendChild(
      el('span', {
        className: 'present-card__claim-note present-card__claim-note--mine',
        text: "Saved in your Presents I'm Buying list",
      })
    );
  } else if (claimedByOther) {
    footer.appendChild(
      el(
        'button',
        {
          type: 'button',
          className: 'btn btn--claimed-disabled btn--full',
          disabled: true,
          'aria-disabled': 'true',
        },
        svgIcon('lock', 15),
        el('span', { text: 'Already claimed' })
      )
    );
    const buyerName = present.claimed_by_name || 'Another member';
    footer.appendChild(
      el('span', {
        className: 'present-card__claim-note',
        text: `${buyerName} has this covered — no duplicate needed`,
      })
    );
  } else {
    footer.appendChild(
      el(
        'button',
        {
          type: 'button',
          className: 'btn btn--primary btn--full',
          disabled: isBusy,
          dataset: { action: 'claim', presentId: present.id },
        },
        svgIcon('gift', 15),
        el('span', { text: isBusy ? 'Claiming…' : "I'll buy this" })
      )
    );
  }

  card.appendChild(footer);
  return card;
}

/**
 * Build a recipient section grouping all wishes for one group member.
 * @param {{ user: { id: string, name: string, avatar_url?: string }, presents: Array<object> }} entry
 * @param {Set<string>} busyIds
 * @returns {HTMLElement}
 */
export function buildRecipientSection(entry, busyIds) {
  const user = entry.user || { id: '', name: 'Member' };
  const presents = Array.isArray(entry.presents) ? entry.presents : [];
  const availableCount = presents.filter((p) => !p.claimed_by_id && !p.claimed_by_me).length;

  const section = el('section', {
    className: 'recipient-section',
    'aria-label': `${user.name}'s wishlist`,
  });

  const header = el(
    'div',
    { className: 'recipient-header' },
    el(
      'div',
      { className: 'recipient-header__identity' },
      buildAvatar(user, 'md'),
      el('h3', { className: 'recipient-header__name', text: `${user.name}'s Wishlist` })
    ),
    el('span', {
      className: 'recipient-header__meta',
      text:
        presents.length === 0
          ? 'No wishes added yet'
          : `${availableCount} of ${presents.length} available`,
    })
  );

  section.appendChild(header);

  if (presents.length === 0) {
    section.appendChild(
      el(
        'div',
        { className: 'empty-state' },
        el('p', {
          className: 'empty-state__text',
          text: `${user.name} hasn't added any wishes to this circle yet.`,
        })
      )
    );
  } else {
    const grid = el('div', { className: 'presents-grid' });
    for (const present of presents) {
      grid.appendChild(buildOtherPresentCard(present, busyIds.has(String(present.id))));
    }
    section.appendChild(grid);
  }

  return section;
}

/* ==========================================================================
   View 3: Presents I'm Buying (Shopping Checklist)
   ========================================================================== */

/**
 * @param {object} item
 * @param {boolean} isBusy
 * @returns {HTMLElement}
 */
export function buildBuyingItemRow(item, isBusy = false) {
  const safeStoreUrl = sanitizeHttpUrl(item.url);
  const safeImg = sanitizeHttpUrl(item.image_url);
  const purchased = Boolean(item.purchased);

  const row = el('article', {
    className: `buying-item${purchased ? ' buying-item--purchased' : ''}`,
    dataset: { presentId: item.id },
  });

  // Thumbnail or monogram
  const thumb = el('div', { className: 'buying-item__thumb' });
  if (safeImg) {
    const img = el('img', {
      className: 'buying-item__img',
      src: safeImg,
      alt: item.name || 'Gift photo',
      loading: 'lazy',
      referrerpolicy: 'no-referrer',
    });
    img.addEventListener('error', () => {
      thumb.replaceChildren(
        el('span', {
          className: 'present-card__monogram-letter',
          'aria-hidden': 'true',
          text: getMonogramChar(item.name),
        })
      );
    });
    thumb.appendChild(img);
  } else {
    thumb.appendChild(
      el('span', {
        className: 'present-card__monogram-letter',
        'aria-hidden': 'true',
        text: getMonogramChar(item.name),
      })
    );
  }
  row.appendChild(thumb);

  // Content
  const content = el('div', { className: 'buying-item__content' });

  const recipientName = item.recipient_name || 'Member';
  const recipientChip = el(
    'span',
    { className: 'buying-item__recipient' },
    buildAvatar({ name: recipientName, avatar_url: item.recipient_avatar_url }, 'sm'),
    el('span', { text: `For ${recipientName}` })
  );
  content.appendChild(recipientChip);

  content.appendChild(el('h3', { className: 'buying-item__title', text: item.name || 'Untitled wish' }));

  if (item.description && item.description.trim()) {
    content.appendChild(el('p', { className: 'buying-item__desc', text: item.description.trim() }));
  }

  const storeLink = buildStoreLink(safeStoreUrl);
  if (storeLink) {
    content.appendChild(storeLink);
  }

  row.appendChild(content);

  // Actions
  const actions = el('div', { className: 'buying-item__actions' });

  const purchaseBtn = el(
    'button',
    {
      type: 'button',
      className: purchased ? 'btn btn--sage' : 'btn btn--primary',
      'aria-pressed': purchased ? 'true' : 'false',
      disabled: isBusy,
      dataset: {
        action: 'toggle-purchase',
        presentId: item.id,
        purchased: purchased ? 'true' : 'false',
      },
    },
    svgIcon(purchased ? 'check' : 'bag', 16),
    el('span', { text: purchased ? 'Purchased' : 'Mark as Purchased' })
  );

  const releaseBtn = el(
    'button',
    {
      type: 'button',
      className: 'btn btn--secondary',
      disabled: isBusy,
      dataset: { action: 'unclaim', presentId: item.id },
    },
    el('span', { text: 'Release claim' })
  );

  actions.appendChild(purchaseBtn);
  actions.appendChild(releaseBtn);
  row.appendChild(actions);

  return row;
}

/* ==========================================================================
   Group Members Strip, Empty States & Toasts
   ========================================================================== */

/**
 * @param {Array<{ id: string, name: string, avatar_url?: string }>} members
 * @param {string | null} currentUserId
 * @returns {DocumentFragment}
 */
export function buildMembersStrip(members, currentUserId) {
  const frag = document.createDocumentFragment();
  for (const member of members) {
    const isMe = currentUserId && String(member.id) === String(currentUserId);
    const label = isMe ? `${member.name} (You)` : member.name;
    frag.appendChild(
      el(
        'span',
        { className: 'member-chip' },
        buildAvatar(member, 'sm'),
        el('span', { text: label })
      )
    );
  }
  return frag;
}

/**
 * Build a warm editorial empty state card.
 * @param {{ icon: string, title: string, text: string, actionLabel?: string, actionName?: string }} opts
 * @returns {HTMLElement}
 */
export function buildEmptyState({ icon, title, text, actionLabel, actionName }) {
  const box = el(
    'div',
    { className: 'empty-state' },
    el('span', { className: 'empty-state__icon', 'aria-hidden': 'true' }, svgIcon(icon, 24)),
    el('h3', { className: 'empty-state__title', text: title }),
    el('p', { className: 'empty-state__text', text })
  );

  if (actionLabel && actionName) {
    box.appendChild(
      el('button', {
        type: 'button',
        className: 'btn btn--primary',
        dataset: { action: actionName },
        text: actionLabel,
      })
    );
  }

  return box;
}

/**
 * Display a toast notification inside #toast-container.
 * @param {HTMLElement} container
 * @param {string} message
 * @param {'success' | 'error' | 'info'} [type]
 * @param {number} [durationMs]
 */
export function showToast(container, message, type = 'info', durationMs = 4200) {
  if (!container) return;
  while (container.children.length >= 2 && container.firstElementChild) {
    container.firstElementChild.remove();
  }
  const toast = el(
    'div',
    { className: `toast toast--${type}` },
    el('span', { text: message })
  );
  container.appendChild(toast);

  window.setTimeout(() => {
    toast.remove();
  }, durationMs);
}
