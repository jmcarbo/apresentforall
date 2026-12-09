# UI/UX Design Principles — A Present For All

This document specifies the design system, visual hierarchy, privacy-by-design affordances, accessibility targets, and interaction architecture implemented in the Vanilla HTML5 / CSS3 / ES6 frontend (`static/`).

---

## 1. Visual Aesthetic & Color Psychology (WCAG 2.1 AA/AAA)

**Direction:** Warm Editorial Paper & Craft — tactile stationery, gift wrap linen, and crisp ink typography designed to feel personal, calm, and trustworthy for families and friend circles.

| Role | Token | Hex | Contrast Target & Rationale |
| :--- | :--- | :--- | :--- |
| Canvas Background | `--color-canvas` | `#FAF7F2` | Warm alabaster paper; eliminates clinical glare. |
| Elevated Card Surface | `--color-surface` | `#FFFFFF` | Clean figure-ground separation with subtle hairline `--color-border` (`#E6DFD3`). |
| Secondary Warm Tint | `--color-surface-subtle` | `#F3EDE3` | Common region container for tabs, pills, invite box, and monogram frames. |
| Primary Ink Text | `--color-ink` | `#1E1B18` | > 14:1 contrast on `#FFFFFF` and `#FAF7F2` (WCAG AAA). |
| Secondary Body Ink | `--color-ink-secondary` | `#59524B` | > 6.5:1 on `#FFFFFF`, > 6.1:1 on `#FAF7F2` (WCAG AA/AAA). |
| Primary CTA (Terracotta) | `--color-accent` / `--color-accent-hover` | `#B8421B` / `#9A3412` | > 5.3:1 with `#FFFFFF` text; warm celebratory call-to-action ("Add to My Wishlist", "I'll buy this"). |
| Available / Purchased (Forest Sage) | `--color-sage` on `--color-sage-soft` | `#246342` on `#EAF4EE` | > 6.5:1 contrast; calm positive confirmation for open wishes and completed purchases. |
| Claimed by Someone Else (Amber Slate) | `--color-amber` on `--color-amber-soft` | `#8A4B08` on `#FDF3E3` | > 6.1:1 contrast; clear cautionary signal preventing duplicate gift buying. |
| Privacy / Surprise Shield (Indigo Ink) | `--color-shield` on `--color-shield-soft` | `#2C436E` on `#EEF2F8` | > 8:1 contrast; distinct trust-and-confidentiality tone reserved exclusively for surprise protection messaging. |
| Destructive Action (Crimson) | `--color-danger` | `#A62626` | > 6.4:1 on `#FFFFFF`; reserved for confirmed wish deletion. |

**Non-color redundancy:** Every status badge (`Available`, `You're buying this`, `Purchased by you`, `Claimed by [Name]`) pairs semantic color with an inline SVG icon and explicit text label so status is never communicated by color alone.

---

## 2. Visual Hierarchy & Typographic Scale

- **Font Pairing:** `Fraunces` (warm editorial serif for headings, brand mark, and card titles) paired with `Plus Jakarta Sans` (clean humanist sans for UI controls, body copy, and form inputs), with resilient system fallbacks (`Georgia, serif` and `-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif`) for offline or constrained environments.
- **Modular Scale (`static/css/tokens.css`):**
  - `H1`: `2rem` (`32px`, `line-height: 1.18`), hero display scales smoothly via `clamp(2rem, 4vw, 3rem)`.
  - `H2`: `1.5rem` (`24px`, `line-height: 1.32`).
  - `H3`: `1.125rem` (`18px`, `line-height: 1.32`).
  - `Body`: `1rem` (`16px`, `line-height: 1.55`, constrained reading measure `--measure: 64ch`).
  - `Small`: `0.875rem` (`14px`) for buttons, descriptions, and metadata.
  - `Caption`: `0.75rem` (`12px`) for badges, eyebrows, and labels.

---

## 3. 4pt / 8pt Spacing Grid & Generous Whitespace

All margins, padding, and gaps derive from `--space-1` (`4px`) through `--space-8` (`64px`):

- Micro / inline pairing: `4px`–`8px` (`--space-1`, `--space-2`)
- Component internal padding: `12px`–`24px` (`--space-3` to `--space-5`)
- Section & grid separation: `24px`–`48px` (`--space-5` to `--space-7`)
- Page vertical breathing room: `48px`–`64px` (`--space-7`, `--space-8`)

---

## 4. Gestalt Principles Mapped to Information Architecture

The app strictly separates three distinct mental models inside the workspace tab bar (`.workspace-tabs`, using **Common Region** and active elevation):

1. **My Wishlist (`#tab-my-wishlist` — Private Surprise Zone):**
   - Contains only the user's own wishes, the `#surprise-shield-banner`, and the URL-first composer (`#add-present-form`).
   - **Figure-Ground & Privacy Boundary:** Cards in `#my-wishlist-grid` intentionally contain zero claim/buyer indicators or affordances, matching the server's strict exclusion of buyer data.
2. **Group Wishlists (`#tab-others-wishlists` — Coordination View):**
   - **Proximity & Common Region:** Wishes are grouped into distinct `.recipient-section` blocks headed by the recipient's avatar, name, and live availability count (`X of Y available`).
   - **Similarity:** Every card uses identical anatomy (media/monogram -> status badge -> title -> description -> store link -> action footer), while muted background and a disabled lock button immediately separate claimed gifts from available ones.
3. **Presents I'm Buying (`#tab-my-buying` — Personal Shopping List):**
   - Switches from a browsing card grid to a focused vertical checklist (`.buying-list`) sorted with unpurchased items first, pairing each gift with a clear recipient badge (`For [Name]`), a primary purchase toggle (`Mark as Purchased` / `Purchased` with SVG checkmark), and a privacy reminder (`Recipients cannot see any of this list.`).

---

## 5. Privacy-by-Design UX ("Surprise Shield")

- **Explicit Mental Model:** New and returning users immediately see `#surprise-shield-banner` on **My Wishlist** explaining that others can claim their wishes to prevent duplicates while buyer identity and status remain hidden on the server.
- **Buyer Transparency for Others:** On **Group Wishlists**, items claimed by another circle member show `"Claimed by [Name]"` plus a disabled `"Already claimed"` button and helper text (`"[Name] has this covered — no duplicate needed"`), preventing accidental duplicate purchases.
- **Private Shopping Checklist:** On **Presents I'm Buying**, a persistent indigo badge reaffirms that recipients cannot see any part of the buyer's shopping list.

---

## 6. Fitts's Law & Hick's Law

- **Fitts's Law (Touch Target Sizing):** Every button, select control, text input, filter pill, modal close button, and tab enforces `min-height: 44px` (`--touch-target: 44px`). Primary sign-in (`#btn-google-signin`) is `50px` tall.
- **Hick's Law (Reduced Choice Overload):**
  - **Empty Onboarding:** When a user has no groups, the workspace presents exactly two clear cards — *Create your first gift circle* or *Join with an invite code*.
  - **URL-First Composer:** Paste a URL to auto-populate title, notes, and image preview in one step, while allowing direct manual entry without forcing extra steps.
  - **Member Filter Pills (`#member-filter-bar`):** Large family groups can filter Group Wishlists down to a single recipient in one click while seeing item counts at a glance.

---

## 7. Nielsen's 10 Usability Heuristics

| Heuristic | Implementation |
| :--- | :--- |
| **1. Visibility of System Status** | Boot spinner, URL fetch spinner & status feedback (`#fetch-status`), busy button states (`Claiming…`, `Creating…`), live tab count badges, and `#toast-container` (`aria-live="polite"`). |
| **2. Match Between System & Real World** | Human gift-giving language ("gift circle", "I'll buy this", "Purchased ✓", "Release claim", "Surprise Shield"). |
| **3. User Control & Freedom** | Full edit and delete on own wishes, one-click claim release, reversible purchase checkmarks, Escape/backdrop dismissal on all `<dialog>` modals. |
| **4. Consistency & Standards** | Official Google OAuth2 button styling, consistent card anatomy, uniform badge semantics, standard external link indicators (`↗`). |
| **5. Error Prevention** | Confirmation modal (`#modal-confirm-delete`) before deleting a wish; disabled `"Already claimed"` buttons on others' claims; automatic state refresh on concurrent claim conflicts (`409`). |
| **6. Recognition Rather Than Recall** | Recipient name badges on shopping list items, live member strip in the active group bar, image previews in the composer, and visible invite code with one-click copy. |
| **7. Flexibility & Efficiency of Use** | Automatic URL metadata fetch upon pasting a valid link into `#input-present-url`, plus explicit `Fetch Details` button; keyboard Arrow/Home/End navigation across tabs; `?invite=CODE` deep-link support. |
| **8. Aesthetic & Minimalist Design** | Editorial paper surfaces, restrained accent palette, graceful typographic monogram fallbacks when product photos are unavailable, zero decorative clutter. |
| **9. Help Users Recognize, Diagnose, and Recover from Errors** | Plain-language validation and network error toasts; graceful manual fallback when a store blocks metadata scraping. |
| **10. Help & Documentation** | Contextual microcopy embedded directly where needed (Surprise Shield banner, empty states with direct action buttons, invite code instructions). |

---

## 8. Responsive Design, Accessibility & Frontend Security

- **Responsive Breakpoints (`static/css/layout.css`, `static/css/components.css`):** Fluid layout verified for desktop (`1440px`), tablet (`768px`), and mobile (`390px`) with zero horizontal overflow (`overflow-x: hidden`, flexible grids, stacked mobile tabs and checklist actions).
- **Semantic HTML5 & Keyboard Accessibility:** Proper `<header>`, `<nav>`, `<main>`, `<section>`, `<article>`, `<aside>`, and native `<dialog>` elements; skip-to-content link; visible `:focus-visible` focus rings; WAI-ARIA `tablist`/`tab`/`tabpanel` with arrow-key support; `@media (prefers-reduced-motion: reduce)` compliance.
- **XSS-Safe DOM Architecture (`static/js/components.js`):** Zero `innerHTML` usage across the entire codebase. All dynamic text is rendered exclusively via `textContent` / `document.createTextNode`, inline icons use `document.createElementNS`, and all user-provided `href` and `src` values pass strict `http://`/`https://` protocol validation via `sanitizeHttpUrl()`.
