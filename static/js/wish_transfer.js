/**
 * Read one link or photo deliberately pasted or dropped by the shopper.
 * Only the product URL goes to the lookup API. No clipboard access outside
 * the event, and no clipboard markup ever enters the live document.
 */
import { normalizePastedStoreUrl, sanitizeHttpUrl } from './components.js';

function sharedImageUrl(value) {
  const safe = sanitizeHttpUrl(value?.startsWith('//') ? `https:${value}` : value);
  if (!safe || safe.length > 2048) return null;
  const { protocol, hostname, port, origin, pathname } = new URL(safe);
  const host = hostname.replace(/\.+$/, '');
  // A literal IP, a local service or a request back into this app is not
  // a shared product photo.
  if (
    protocol !== 'https:' || port || origin === window.location.origin ||
    !host.includes('.') || host.split('.').includes('') || host.includes(':') || /^[\d.]+$/.test(host) ||
    /(?:^|\.)(localhost|local|localdomain|internal|flycast|home\.arpa|lan|corp)$/.test(host)
  ) return null;
  const file = pathname.split('/').pop().toLowerCase().replaceAll('_', '-');
  if (/^(?:blank|pixel|spacer|transparent|1x1|logo)\./.test(file) ||
      /placeholder|no-?image/.test(file)) return null;
  return safe;
}

// Some stores copy a placeholder plus a responsive list instead of the
// displayed URL. Keep commas inside CDN transforms and reject hidden origins.
function responsivePhoto(img) {
  for (const attr of ['data-srcset', 'data-lazy-srcset', 'srcset']) {
    const set = img.getAttribute(attr);
    if (!set || set.length > 16384) continue;
    let best = null;
    let score = 0;
    for (const candidate of set.trim().split(/,\s+/, 32)) {
      const [address, size = '1x', extra] = candidate.split(/\s+/, 3);
      if (extra || !/^(?:\d+w|\d+(?:\.\d+)?x)$/.test(size)) continue;
      const rank = Number.parseFloat(size) * (size.endsWith('x') ? 1000 : 1);
      if (!Number.isFinite(rank) || rank <= score) continue;
      const url = sharedImageUrl(address);
      if (!url) continue;
      best = url;
      score = rank;
    }
    if (best) return best;
  }
  return null;
}

function hiddenOrTiny(img) {
  if (img.closest('[hidden], [aria-hidden="true"]')) return true;
  for (let el = img; el; el = el.parentElement) {
    const { display, visibility, opacity } = el.style || {};
    if (display === 'none' || visibility === 'hidden' || opacity === '0') return true;
  }
  return ['width', 'height'].some((key) =>
    [img.getAttribute(key), img.style[key]].some((size) => Number.parseFloat(size) <= 2)
  );
}

function readLinkedPhoto(html) {
  if (!html || html.length > 65536) return null;

  // A document without a browsing context keeps scripts, images, style
  // sheets and frames inert. Read literal attributes, never a supplied base.
  const detached = document.implementation.createHTMLDocument('');
  const range = detached.createRange();
  range.selectNodeContents(detached.body);
  const fragment = range.createContextualFragment(html);
  const photos = fragment.querySelectorAll('img');
  const links = fragment.querySelectorAll('a[href]');
  if (photos.length !== 1) return null;
  const img = photos[0];
  const src = sanitizeHttpUrl(img.getAttribute('src'));
  const href = sanitizeHttpUrl(links[0]?.getAttribute('href'));
  // Remember even a rejected image so its URL cannot become a product link.
  if (links.length > 1 || (links.length && (!href || !links[0].contains(img))) || hiddenOrTiny(img)) {
    return { src };
  }
  const image = sharedImageUrl(img.getAttribute('src')) ||
    sharedImageUrl(img.getAttribute('data-src')) || sharedImageUrl(img.getAttribute('data-lazy-src')) ||
    sharedImageUrl(img.getAttribute('data-original')) || responsivePhoto(img);
  return { src, href: href === src || href === image ? null : href, image };
}

export function readWishTransfer(transfer) {
  const plain = transfer?.getData('text/plain') || '';
  const uriList = transfer?.getData('text/uri-list') || '';
  if (plain.length > 8192 || uriList.length > 8192) return {};
  const uris = uriList.split(/[\r\n]+/)
    .map((line) => line.trim()).filter((line) => line && !line.startsWith('#'));
  const photo = readLinkedPhoto(transfer?.getData('text/html'));

  // Browsers can drag the anchor in uri-list and just the img in HTML,
  // or put the image URL in uri-list and leave its anchor in HTML.
  const product = (url) => url === photo?.src || url === photo?.image ? null : url;
  const textLink = product(normalizePastedStoreUrl(plain));
  const uriLink = uris.length === 1 && !/\s/.test(uris[0]) ? product(sanitizeHttpUrl(uris[0])) : null;
  if (uris.length > 1 || (uriLink && textLink && uriLink !== textLink)) {
    return { url: textLink };
  }
  const link = textLink || uriLink;
  // The visible link takes precedence over a conflicting HTML anchor.
  if (!photo?.image || (link && photo.href && link !== photo.href)) return { url: link };
  return { url: link || photo.href, image: photo.image };
}
