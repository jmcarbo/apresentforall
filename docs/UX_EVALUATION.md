# Principal UX Evaluation & Information Architecture — Feature Expansion

**Product:** A Present For All  
**Scope:** Expanding the 3-tab Warm Editorial Paper & Craft baseline ([`UX_DESIGN_PRINCIPLES.md`](UX_DESIGN_PRINCIPLES.md), [`static/index.html`](../static/index.html)) to support five interconnected capabilities: **Gift Prices**, **Private Total & Per-Subgroup Budgets**, **Optional Contact Emails**, **Non-Login People (e.g., Children & Relatives)**, and **Subgroups as Gift Units with Shared Wishes**.  
**Design North Star:** Preserve the calm, tactile, surprise-safe joy of family gift-giving as capability depth triples — zero spreadsheet anxiety, zero hidden admin menus, and zero surprise spoilers.

---

## 1. Feature-Growth Complexity Audit

Adding five interdependent domain concepts to a calm consumer app is the exact inflection point where well-loved tools turn into cluttered enterprise forms. Below are the six concrete failure modes that occur if these capabilities are bolted onto the existing 3-tab workspace naively, paired with the architectural guardrails required to prevent them.

| # | Naive Bolt-On Failure Mode | UX & Trust Impact | Architectural Guardrail |
| :--- | :--- | :--- | :--- |
| **1** | **Navigation Sprawl (6–7 Tabs or Hidden Settings Gear)** — Adding *Budgets*, *Families*, *Children*, and *Contacts* as new tabs or tucking them behind a gear icon. | Violates **Hick's Law** and **Miller's Law** ($>5$ top-level choices slows scanning); 6 stacked tabs on `390px` mobile consume ~420px above the fold; burying setup in a gear icon makes non-login children and subgroups undiscoverable for non-technical relatives. | Evolve cleanly from **3 tabs → 4 cohesive mental models**: `My Wishlist`, `Group Wishlists`, `Shopping & Budgets`, and `People & Families`. Desktop renders 4 columns; `≤768px` renders a compact **2×2 grid** keeping content visible above the fold. |
| **2** | **Surprise Shield Ambiguity on Subgroups & Children** — Treating a subgroup gift like an individual gift, or hiding claims on a child's wishlist from the child's parents. | **Catastrophic trust loss.** If Alice belongs to *The Rivera Household* and sees who claimed a shared gift for *The Rivera Household*, the surprise is spoiled. Conversely, if Alice creates a non-login profile for her 6-year-old *Leo* and cannot see claims on Leo's gifts, two relatives buy Leo the same train set. | Enforce an explicit two-rule mental model in both API and UI: **(a)** Shared Subgroup gifts activate the **Surprise Shield** for *every* signed-in member of that subgroup; **(b)** Non-Login individual profiles never log in, so signed-in members *can* coordinate claims on their behalf — surfaced with unmistakable visual labels. |
| **3** | **Budget Anxiety vs. Joy of Giving** — Plastering spend counters across `My Wishlist`, turning `Group Wishlists` into a financial ledger, or flashing harsh red warnings when browsing. | Transforms a celebratory family wishlist into a stressful accounting sheet; risks leaking a buyer's private budget over a shoulder when browsing wishlists together. | Keep wish cards warm and editorial (prices appear as quiet, optional tabular pills like `$48.00`). Confine all budget limits, totals, and progress bars strictly to the buyer's private **`Shopping & Budgets`** tab, using calm, supportive status language (`Under budget`, `Near limit`, `Over budget`). |
| **4** | **Unpriced-Gift Math Illusion** — Silently summing unpriced claimed gifts as `\$0` inside budget progress bars. | Gives buyers false confidence (`"\$90 of \$100 spent — Under budget!"` when 3 other claimed gifts have no price yet), causing real-world overspending and distrust of the budget meter. | Explicitly separate priced totals from unpriced counts in every budget summary (e.g., `\$90.00 committed · + 2 unpriced items`), and provide a non-blocking cue so buyers know the figure covers priced gifts only. |
| **5** | **Composer & Mobile Form Bloat** — Jamming recipient selectors ("Who is this for?"), subgroup selectors, currency pickers, price fields, and email fields into `#add-present-form`. | Turns the fast URL-first composer (`Paste URL → Review → Add`) into a 10-field wall on `390px` mobile, increasing abandonment and causing users to accidentally add someone else's gift to their own wishlist. | Keep `#add-present-form` on `My Wishlist` streamlined (add only a single optional **Price** field auto-filled from URL metadata, plus a lightweight target toggle *only* if the user belongs to a subgroup: `For me` vs. `Shared for [My Family]`). Adding wishes for non-login children or other subgroups launches a focused, **context-preselected modal** right from that person's or family's card. |
| **6** | **Email-as-Identity Confusion** — Requiring an email when creating a non-login child, or implying that adding Grandma's email will send her an invite or create a login. | Parents hesitate to add kids (`"My 5-year-old doesn't have an email!"`); relatives fear spamming Grandma with unwanted account-creation emails. | Decouple **account authentication** (Google OAuth2) from **optional contact email**. Label the field explicitly: `Contact email (optional — not needed for children)` with helper text `For family contact only; does not create a login or send emails.` |

---

## 2. Information Architecture Evolution (3 Tabs → 4 Cohesive Mental Models)

### 2.1 Why 4 Tabs Obey Cognitive Science Laws

The existing baseline splits the workspace into three mental models: *Receive* (`My Wishlist`), *Coordinate* (`Group Wishlists`), and *Buy* (`Presents I'm Buying`). Adding five new capabilities introduces two new user intents: **Budgeting** and **Circle Organization (People, Children, Emails, Subgroups)**.

- **Merging *Presents I'm Buying* + *Budgets* → `Shopping & Budgets` (Gestalt Proximity & Hick's Law):**  
  Budgets have zero meaning in isolation from the gifts a buyer has claimed or purchased. Every budgeting decision happens immediately before or after toggling a claim or marking an item purchased (*"If I keep these 4 items, how close am I to my \$150 limit for The Rivera Household?"*). Co-locating the private budget tracker directly above the shopping checklist inside a single **Common Region** eliminates cross-tab memory load (Recognition over Recall) and avoids adding a 5th tab. For users who never set a budget, Progressive Disclosure collapses the budget panel into a single warm, dismissible-weight prompt strip — adding virtually zero visual noise.
- **Isolating Setup into Tab 4 → `People & Families` (Progressive Disclosure & Frequency Separation):**  
  Creating a family subgroup, adding a non-login child, or updating Grandma's contact email is a **low-frequency setup task** (1–2 times per season). Browsing wishlists and claiming gifts is a **high-frequency task** (dozens of visits). Isolating roster and subgroup management into `People & Families` preserves the serene, clutter-free browsing canvas of `Group Wishlists` while keeping organizational tools 1 click away at top-level navigation (far more discoverable than a hidden settings icon).
- **Miller's Law & Mobile `390px` Geometry:**  
  Four tabs sit cleanly inside working-memory capacity ($4 \pm 1$ chunks). Crucially, on viewports `≤768px`, `.workspace-tabs` should transition from `repeat(4, minmax(0, 1fr))` to a **2×2 grid** (`repeat(2, minmax(0, 1fr))`) rather than the legacy 1-column stack. Stacking 4 two-line tabs vertically on a `390px` phone would eat ~310px of vertical height; a 2×2 grid occupies ~128px, retains `≥52px` touch targets (`>44px` Fitts's Law minimum), and keeps the active panel header visible above the fold.

### 2.2 Workspace Tab Architecture Overview

```mermaid
flowchart LR
    GB["Active Group Bar\n(Circle Name · Currency Pill · Member/Family Summary · Invite Code)"] --> TABS["4-Tab Workspace Bar\n(4-col Desktop · 2×2 Grid Mobile)"]
    TABS --> T1["Tab 1: My Wishlist\n(Receive · Surprise Shield Active)"]
    TABS --> T2["Tab 2: Group Wishlists\n(Browse & Claim · Coordination)"]
    TABS --> T3["Tab 3: Shopping & Budgets\n(Buy & Spend · Strictly Private)"]
    TABS --> T4["Tab 4: People & Families\n(Setup · Roster, Kids & Subgroups)"]
```

### 2.3 Exact Layout Specification of All 4 Tabs

#### Tab 1: `My Wishlist` (`#tab-my-wishlist` — Private Surprise Zone)
*Subtitle:* `What I'd love to receive` · *Badge:* `N` (count of personal + own-subgroup wishes)
1. **Surprise Shield Banner (`#surprise-shield-banner`):** Existing deep indigo (`--color-shield` on `--color-shield-soft`) banner, updated subtly when the user belongs to a subgroup to reassure them: *"Buyer status on your wishes — and on shared gifts for your family — is strictly hidden from you on the server."*
2. **Streamlined URL-First Composer (`#add-present-form`):**
   - **Row 1:** Product Link (`url`, optional or URL-first with `Fetch Details` button) — pasting a URL auto-populates Title, Description, Image, **and Price** (with live status message: `"Fetched title, photo, and price (\$48.00) — review before saving"`).
   - **Row 2 (2-column on desktop, stacked on mobile):** Present Name (`required`) + **Optional Price** input prefixed with the active circle's currency symbol (`\$` / `€` / `£`, `inputmode="decimal"`, placeholder `Optional, e.g. 45.00`).
   - **Row 3:** Description (notes, color, size) + Image URL (optional) + Image Preview box.
   - **Conditional Progressive Disclosure Control (only rendered if user belongs to ≥1 subgroup):** Compact segmented pill — `For: Just me (default)` | `Shared for [Subgroup Name]`. Users not in a subgroup never see this control.
3. **My Personal Wishes Grid (`#my-wishlist-grid`):** Editorial gift cards with optional tabular Price pill, Edit, and Delete buttons. **Zero claim or buyer indicators.**
4. **Conditional Section — Shared Wishes for My Family (`#my-subgroup-wishes`):** Shown *only* when the user is a member of one or more subgroups. Displays shared wishes addressed to their subgroup unit(s) with an Indigo `Surprise Shield · Family Gift` badge, optional price pill, and Edit/Delete actions. **Zero claim or buyer indicators** (preserving full surprise for every signed-in household member).

#### Tab 2: `Group Wishlists` (`#tab-others-wishlists` — Coordination View)
*Subtitle:* `Pick gifts for others` · *Badge:* `N open`
1. **Section Header + Smart Filter Bar (`#member-filter-bar`):**
   - Filter pills with `≥44px` height: `All`, followed by **Family / Subgroup pills** (Home icon + family name + open count, e.g., `🏠 The Chen Family (4)`) and **Individual pills** (Avatar initial + name + open count, including non-login children/relatives).
   - Selecting a Family pill filters smoothly to that subgroup's shared wishes **plus** the individual wishlists of members in that subgroup (excluding the signed-in viewer's own personal wishlist and shielding the viewer's own subgroup's shared wishes).
2. **Recipient Sections (`.recipient-sections`):** Three unmistakable visual headers using Gestalt Common Region & Similarity:
   - **Family / Subgroup Shared Unit Section** (for subgroups the viewer does *not* belong to): Warm linen header strip with Home icon, Subgroup Name (`The Chen Family`), member roster subtitle (`Mei, Ken & Chloe · Shared family gift`), `X of Y open` count, and a subtle `+ Add family wish` ghost button (for adding ideas for non-login-only subgroups like *The Kids* or collaborative household lists).
   - **Non-Login Person Section** (e.g., *Leo*, *Grandma Rosa*): Monogram avatar, Name, calm pill badge `No login · Managed` (plus Subgroup pill if assigned, e.g., `The Rivera Household`), `X of Y open` count, and a clear `+ Add wish for [Name]` button right in the header so parents and relatives can manage wishes in context. Claim status IS visible and claimable by all signed-in circle members (including parents) with a micro-note: `Managed profile — claims visible to signed-in members to prevent duplicates.`
   - **Signed-In Member Section:** Existing avatar, Name, optional Subgroup tag (`The Rivera Household`), and `X of Y open`.
3. **Gift Cards (`.present-card`):**
   - Consistent anatomy: Media/Monogram → Status badge (`Available` / `You're buying this` / `Purchased by you` / `Claimed by [Name]`) + **Price Pill** (right-aligned tabular numeral, e.g., `\$48.00`, omitted cleanly when unpriced) → Title → Description → Store link (`↗`) → Action footer.
   - **Non-Intrusive Budget Impact Cue:** When a user has configured budgets and clicks **`I'll buy this`**, the confirmation toast includes a calm private budget update (e.g., `"Claimed for Leo · The Rivera Household: \$85 / \$120 committed"` or `"Claimed for Leo · Heads up: \$15 over your Rivera Household budget"`). No private budget numbers are ever painted onto the browsable card grid itself.

#### Tab 3: `Shopping & Budgets` (`#tab-shopping-budgets` — Private Buyer Zone)
*Subtitle:* `My list & private budgets` · *Badge:* `N` (claimed count)
1. **Persistent Privacy Bar:** Indigo Surprise Shield banner (`--color-shield` on `--color-shield-soft`): `"Strictly private to you — no one else in the circle can see your shopping list or budgets."`
2. **Private Budget Dashboard (`#budget-dashboard` — Progressive Disclosure):**
   - **Unconfigured State (Zero Clutter):** Calm editorial strip with wallet/ledger icon: `"Want to keep holiday spending on track? Set an optional total budget or per-family limits — strictly private to you."` + **`Set Budgets`** button (`btn--secondary`).
   - **Configured State:**
     - **Total Budget Card (Top Common Region):**
       - Headline figure in tabular numerals: `\$245.00 of \$400.00` + right-aligned Status Pill (`Under budget` in Sage + check icon, `Near limit` ≥80% in Amber + alert-triangle icon, or `Over budget` >100% in Crimson + alert-circle icon).
       - **Dual-Segment Progress Bar** (`role="progressbar"`): Solid Forest Sage segment for **Purchased**, lighter Sage/Amber hatch or soft tint segment for **Committed (not yet bought)**, and warm linen track for **Remaining**.
       - Scannable 3-stat breakdown row: `Purchased: \$110.00` · `Committed: \$135.00` · `Remaining: \$155.00` (or `Over by \$25.00`) + explicit unpriced caveat if applicable (`Excludes 1 unpriced item`).
       - Action: `Edit Budgets` button (`btn--ghost`, `≥44px`).
     - **Per-Family / Subgroup Budget Grid:** Compact responsive cards (2–3 columns desktop, 1 column mobile) for each subgroup with a budget or active claims (e.g., `The Rivera Household`, `The Chen Family`, plus `Other Individuals` when buying for members outside any subgroup). Each card shows Subgroup Name, `Committed + Purchased / Limit`, mini progress bar, status pill (color + icon + text), and remaining amount. Clicking a family budget card filters the shopping checklist below to that family!
3. **Personal Shopping Checklist (`#my-buying-list`):**
   - Header bar with item summary (`4 gifts committed · 1 purchased · \$245.00 total`), filter pills (`All`, `To buy`, `Purchased`), and optional grouping toggle (`Flat list` | `Group by family`).
   - Vertical checklist items sorted unpurchased-first, each displaying: Gift thumbnail/monogram, Title, **Price Pill** (`\$48.00` or muted `No price`), **Recipient & Family Attribution Pill** (`For Leo · The Rivera Household` or `For The Chen Family · Shared gift`), store link (`↗`), primary **`Mark as Purchased`** / **`Purchased ✓`** toggle, and **`Release claim`**.

#### Tab 4: `People & Families` (`#tab-people-families` — Circle Setup & Directory)
*Subtitle:* `Members, kids & subgroups` · *Badge:* `N people`
1. **Top Action Bar & Circle Currency Strip:**
   - Brief plain-language subtitle: `"Organize your circle into families, add children or relatives who won't sign in, and keep optional contact emails handy."`
   - Circle Currency selector (`USD \$`, `EUR €`, `GBP £`, `CAD \$`, `AUD \$`, etc.) with inline note: `"Used to display gift prices and your private budgets."`
2. **Section A: Families & Subgroups (`#subgroups-section`):**
   - Header + primary **`+ New Family / Subgroup`** CTA (`btn--primary`).
   - Responsive card grid (`.subgroups-grid`): Each subgroup card displays Home icon, Subgroup Name (e.g., `The Rivera Household`), member avatar chips (visually distinguishing signed-in vs. `No login` chips), shared-wish count (`2 shared wishes`), and clear action row: **`+ Shared Wish`**, **`Edit Members`**, **`Delete`** (with confirmation modal).
   - Empty state: Warm illustration/icon + `"Group people into families or units (like 'The Chen Family' or 'The Kids') to assign shared gifts and track per-family budgets."` + **`Create First Family`**.
3. **Section B: Everyone in This Circle (`#people-roster-section`):**
   - Header + **`+ Add Person (No Login)`** CTA (`btn--secondary` or `btn--primary`).
   - Clear list/grid of all people in the circle with unmistakable identity pills:
     - **Signed-in Account Member Row/Card:** Avatar, Name, `Signed-in account` pill, Family badge(s) (`The Rivera Household`), optional Contact Email (shows email if set or muted `No contact email`, with `Edit email` action for own profile / permitted members).
     - **Non-Login Person Row/Card:** Warm monogram avatar, Name, `No login · Managed` pill, Family badge (`The Rivera Household`), optional Contact Email (shows `abuela.rosa@example.com` or calm `No email (not needed)`), and action buttons: **`+ Add Wish`**, **`Edit`** (name, optional email, subgroup), **`Remove`** (confirmed).

---

## 3. Self-Explanatory User Journeys (6 End-to-End Flows)

### Journey 1: Adding a Priced Gift via URL Auto-Fill (and Optional Manual Price)
- **Persona:** Maya (Signed-in member adding wishes for the holiday exchange).
- **Entry Point:** Tab 1 (`My Wishlist`) → `#add-present-form` (already visible without opening a modal).
- **Step-by-Step Flow:**
  1. Maya pastes `https://store.example/ceramic-kettle` into `Product link`.
  2. Auto-fetch triggers immediately (debounced on paste) or via `Fetch Details`. `#fetch-status` announces via `aria-live="polite"`: *"Fetching product details…"* with an inline spinner.
  3. Metadata returns Title (`Ceramic Pour-Over Kettle`), Description, Image Preview, and Price (`48.00`). The optional `Price` input (prefixed with circle currency `\$`) populates with `48.00` and receives a brief warm sage highlight (`--color-sage-soft`) for 1.5s. `#fetch-status` updates: *"Found name, photo, and price (\$48.00) — review or edit below."*
  4. **Manual / Fallback Path:** If the store blocks scraping or omits structured price metadata, `#fetch-status` calmly informs: *"Filled title & photo. Price wasn't listed — you can enter an estimate or leave it blank."* Maya can type `48` or leave Price empty without any validation error.
  5. Maya clicks **`Add to My Wishlist`**. Card appears immediately in `#my-wishlist-grid` with a quiet tabular `\$48.00` pill, zero claim badges, and a confirmation toast: *"Added 'Ceramic Pour-Over Kettle' to your wishlist."*
- **Error Prevention & Edge Cases:** Negative numbers or non-numeric strings are prevented (`inputmode="decimal"`, clear inline validation: `"Enter a valid positive amount, like 24.50, or leave blank"`). If the store returns a currency different from the circle's currency, the helper text notes: *"Estimated price fetched — verify amount in [USD \$]."*

### Journey 2: Adding a Child Who Will Never Log In (No Email Required) & Adding Gifts for Them
- **Persona:** Elena (Parent adding her 6-year-old son Mateo so grandparents and aunts can buy his gifts without duplicates).
- **Entry Point:** Tab 4 (`People & Families`) → **`+ Add Person (No Login)`** (also discoverable via an inline helper link in `Group Wishlists` empty/header area: `"Adding wishes for kids? Add them in People & Families →"`).
- **Step-by-Step Flow:**
  1. Native `<dialog id="modal-add-person">` opens with clear title: **`Add someone who won't log in`** and subtitle: *"Great for children, babies, or relatives who prefer you manage their wishlist."*
  2. Form fields (only 1 required!):
     - **Name \*** (required): `Mateo` (placeholder: `e.g. Mateo or Grandma Rosa`).
     - **Family / Subgroup (optional):** Dropdown listing existing subgroups (`None`, `The Rivera Household`, `The Chen Family`, `+ Create new later`). Elena selects `The Rivera Household`.
     - **Contact email (optional):** Blank by default, with reassuring helper text: *"Optional — children don't need an email. Never used to log in or send spam."*
  3. Elena leaves email blank and clicks **`Add Person`**.
  4. Dialog closes; Mateo appears immediately in the roster with a `No login · Managed` pill, `The Rivera Household` badge, and `No email (not needed)`.
  5. **Zero-Dead-End Continuation:** Toast confirms *"Added Mateo to the circle"* AND Mateo's card prominently offers **`+ Add Wish`** (`btn--secondary`). Elena clicks **`+ Add Wish`**.
  6. `<dialog id="modal-add-wish-for">` opens pre-addressed to **`Add a wish for Mateo`** (read-only recipient pill at top so Elena never confuses it with her own wishlist), with the exact same URL-first auto-fill + optional Price fields.
  7. Elena pastes a wooden train set URL (`\$45.00`) and saves. The wish immediately appears under **Mateo** in Tab 2 (`Group Wishlists`), where Elena, aunts, and grandparents can all see and claim it — preventing duplicate toys.

### Journey 3: Adding an Optional Contact Email to a Family Member / Non-Login Relative
- **Persona:** Elena adding `abuela.rosa@example.com` to her non-login grandmother *Grandma Rosa*, and checking/updating her own contact email.
- **Entry Point:** Tab 4 (`People & Families`) → Roster row for `Grandma Rosa` (or Elena's own row).
- **Step-by-Step Flow:**
  1. On `Grandma Rosa`'s card (marked `No login · Managed`), Elena clicks **`Edit`**.
  2. `<dialog id="modal-edit-person">` opens with Name, Family/Subgroup, and **Contact email (optional)** pre-filled or empty.
  3. Inline reassurance states: *"Visible only to members of this circle for coordination. Saving an email will not send an invite or require a login."*
  4. Elena types `abuela.rosa@example.com` and clicks **`Save Changes`**.
  5. If she mistypes `abuela.rosa@` (invalid email format), inline validation under the field explains in plain language: *"Please enter a valid email address (like name@example.com) or leave it blank."*
  6. Upon saving, Grandma Rosa's card updates to display a subtle mail icon + `abuela.rosa@example.com` (with `overflow-wrap: anywhere` for `390px` safety) and an accessible copy/mailto affordance. Clearing the email later cleanly reverts it to `No email`.

### Journey 4: Creating a Family Subgroup Unit, Assigning People, & Assigning a Shared Gift to the Subgroup
- **Persona:** David organizing his extended family into household units and adding a shared family present.
- **Entry Point:** Tab 4 (`People & Families`) → **`+ New Family / Subgroup`**.
- **Step-by-Step Flow:**
  1. `<dialog id="modal-subgroup">` opens: **`Create a family or subgroup`**, subtitle: *"Group people into a household or unit (like 'The Chen Family' or 'The Kids') to assign shared gifts and set per-family budgets."*
  2. David enters Name: `The Chen Family`.
  3. Below, a clean checklist (`44px` tall touch rows) lists everyone in the circle (both signed-in members and non-login people), showing each person's current subgroup if already assigned. David checks `Mei`, `Ken`, and `Chloe (No login)`.
  4. David clicks **`Create Family`**. A new card for **`The Chen Family`** renders in Section A showing member avatars (`Mei, Ken, Chloe`) and `0 shared wishes`.
  5. **Assigning a Shared Gift Directly to the Subgroup:**
     - *Path A (Outsider / Organizer adding a gift idea for another family):* David clicks **`+ Shared Wish`** on `The Chen Family` card (or from `The Chen Family` header in `Group Wishlists`). Modal opens titled **`Add a shared wish for The Chen Family`** with a calm note: *"This gift is for the whole family unit. Signed-in members of The Chen Family won't see who claims it."* David adds `"Catan Family Board Game Bundle"` (`\$68.00`).
     - *Path B (Subgroup member adding a wish for their own household):* When Mei opens Tab 1 (`My Wishlist`), she can switch the composer pill to `Shared for The Chen Family` and add `"Espresso Grinder"` (`\$120.00`). It lands under **"Shared wishes for The Chen Family"** on her Tab 1 — protected by the Indigo Surprise Shield!
  6. **Resulting Views:** David (outside The Chen Family) sees `The Chen Family` as a claimable section in Tab 2 (`Group Wishlists`). Mei and Ken (signed-in members *of* The Chen Family) see the wishes on Tab 1 under the **Surprise Shield** with zero claim or buyer visibility.

### Journey 5: Claiming Gifts Across Individuals, Children, and Subgroups with Surprise Shield Clarity & Budget Impact Cues
- **Persona:** Sarah shopping for three different recipient types in one session.
- **Entry Point:** Tab 2 (`Group Wishlists`).
- **Step-by-Step Flow:**
  1. Sarah uses `#member-filter-bar` to view `All` (or taps `🏠 The Rivera Household` to inspect everyone in that family).
  2. **Claiming for a Signed-In Individual (David):** Sarah sees David's `"Merino Wool Scarf"` (`\$35.00`, badge `Available`). She clicks **`I'll buy this`**. Button transitions `Claiming…` → card updates to `You're buying this` (Sage badge + check icon) with `Release claim` button. Toast confirms: *"Claimed for David · Strictly hidden from David."*
  3. **Claiming for a Non-Login Child (Mateo):** Sarah scrolls to **Mateo** (`No login · Managed · The Rivera Household`). She sees `"Wooden Train Set"` (`\$45.00`). Note in section header confirms: *"Managed profile — claims visible to signed-in members to prevent duplicates."* She clicks **`I'll buy this`**. Because Sarah previously set a `\$120` budget for `The Rivera Household`, her confirmation toast includes a private budget cue: *"Claimed for Mateo · Rivera Household: \$45 / \$120 committed."*
  4. **Claiming for a Shared Family Subgroup (`The Chen Family`):** Sarah sees the `🏠 The Chen Family · Family Gift` section (`Mei, Ken & Chloe`). She claims `"Catan Family Board Game Bundle"` (`\$68.00`). Card switches to `You're buying this`; tooltip/helper text confirms: *"Hidden from Mei and Ken (Surprise Shield)."* Because Sarah's `The Chen Family` budget is `\$60`, the toast gives a gentle, non-blocking amber notice: *"Claimed for The Chen Family · \$8 over your \$60 Chen Family budget (view in Shopping & Budgets)."*
  5. **No Blocking Friction:** Budget overages **never** block claiming a gift — they inform calmly and privately so the buyer retains full agency (Nielsen Heuristic #3: User Control & Freedom).
  6. **Duplicate Prevention for Others:** When Elena views `Group Wishlists`, Mateo's train set shows `Claimed by Sarah` (Amber badge + lock icon) and disabled `Already claimed` button, while David cannot see Sarah's claim on his scarf and Mei/Ken cannot see Sarah's claim on the Chen Family game bundle.

### Journey 6: Defining Private Total & Per-Family Budgets and Tracking Under / Near / Over Status
- **Persona:** Sarah planning her holiday spending across the whole circle and per household.
- **Entry Point:** Tab 3 (`Shopping & Budgets`).
- **Step-by-Step Flow:**
  1. Sarah opens Tab 3 (`Shopping & Budgets`). At the top, the Indigo Privacy Bar reassures her: *"Strictly private to you — no one else in the circle can see your shopping list or budgets."*
  2. She clicks **`Set Budgets`** (or **`Edit Budgets`**). Native `<dialog id="modal-edit-budgets">` opens:
     - **Total Circle Budget (optional):** Currency-prefixed decimal input (`\$400.00`). Helper text: *"Your overall cap across everyone in this circle."*
     - **Per-Family / Subgroup Budgets (optional):** One clean row per subgroup in the circle (`The Rivera Household`: `\$120.00`, `The Chen Family`: `\$60.00`, `The Kids`: blank). Helper text: *"Leave any family blank to track without a limit."*
     - **Smart Validation Hint (non-blocking):** If the sum of per-family limits (`\$450`) exceeds the Total limit (`\$400`), a calm Amber inline note informs: *"Note: Your family limits add up to \$450, which is \$50 above your \$400 total cap."* (Informational, never blocks saving.)
  3. Sarah saves. The **Private Budget Dashboard** animates gently (respecting `prefers-reduced-motion`) to display:
     - **Total Budget Card:** `\$148.00 of \$400.00` · `Under budget` (Forest Sage pill + check icon) · `Purchased: \$0.00 · Committed: \$148.00 · Remaining: \$252.00`.
     - **The Rivera Household Card:** `\$45.00 of \$120.00` · `Under budget` (Sage).
     - **The Chen Family Card:** `\$68.00 of \$60.00` · `Over by \$8.00` (Crimson pill + alert-circle icon, bar capped visually at 100% width with clear overage text).
     - **Other Individuals Card** (for David's `\$35.00` gift, since David isn't in a subgroup): `\$35.00 committed · No limit set`.
  4. Sarah buys Mateo's train set online and clicks **`Mark as Purchased`** on the checklist item below. Immediately:
     - Item badge switches to `Purchased ✓`, moves cleanly below remaining unpurchased items.
     - **Total Budget Card** and **The Rivera Household Card** update live: `Purchased` shifts from `\$0.00` → `\$45.00`, `Committed (to buy)` drops by `\$45.00`, and the dual-segment progress bar visibly fills the solid Purchased portion.
  5. If Sarah also claimed an unpriced gift for Grandma Rosa, both the Total card and relevant bucket display a crisp secondary note: `+ 1 unpriced gift not included in totals`.

---

## 4. Privacy-by-Design Mental Model Matrix

The Surprise Shield is the core emotional promise of **A Present For All**. Adding non-login people, shared subgroup gifts, personal budgets, and contact emails creates nuanced boundaries that must be **enforced on the server** and **communicated unambiguously in the UI**.

### 4.1 Complete Visibility & Permissions Matrix

| Data / Capability | Account Member (Self) | Subgroup Co-Member *(Signed-in member in same subgroup)* | Other Group Member *(Signed-in, outside subgroup)* | Non-Login Person *(e.g., Child / Relative)* |
| :--- | :--- | :--- | :--- | :--- |
| **Own Personal Wishes** (title, desc, link, image, price) | View, Add, Edit, Delete | View only *(on Group Wishlists)* | View only *(on Group Wishlists)* | *Cannot log in* |
| **Claim & Buyer Status on Own Personal Wishes** | **NEVER** *(Server-stripped Surprise Shield)* | **Visible & Claimable** *(e.g., spouse buying for partner)* | **Visible & Claimable** | *Cannot log in* |
| **Shared Subgroup Wishes** (assigned to Subgroup Unit) | View, Add, Edit, Delete *(for own subgroup, on Tab 1)* | View, Add, Edit, Delete *(for shared subgroup, on Tab 1)* | View *(on Tab 2)*; Add permitted for shared unit coordination | *Cannot log in* |
| **Claim & Buyer Status on Shared Subgroup Wishes** | **NEVER** *(Subgroup Surprise Shield active!)* | **NEVER** *(Subgroup Surprise Shield active for EVERY signed-in member of that subgroup!)* | **Visible & Claimable** *(outsiders see who claimed to prevent duplicates)* | *Cannot log in* |
| **Non-Login Person's Personal Wishes** (e.g., Child *Leo*) | *N/A* | **View, Add, Edit, Delete & Claim / See Claims** *(parents & family coordinate so no duplicate gifts)* | **View, Add, Edit, Delete & Claim / See Claims** | *Cannot log in* |
| **Gift Prices** (optional amount in circle currency) | View & Edit on own wishes | View on all circle wishes | View on all circle wishes | *Cannot log in* |
| **Personal Shopping List** (`Shopping & Budgets`) | **Own list ONLY** | **NEVER** *(strictly private per buyer)* | **NEVER** *(strictly private per buyer)* | *Cannot log in* |
| **Total & Per-Subgroup Budgets** (limits, spent, remaining, Over/Under status) | **Own budgets ONLY** | **NEVER** *(even spouses/household co-members cannot see each other's budgets)* | **NEVER** *(server never returns another user's budgets)* | *Cannot log in* |
| **Optional Contact Emails** | View circle emails; Edit own & managed profiles | View circle emails; Edit managed profiles | View circle emails; Edit managed profiles | *Stored on profile; optional; never required for children; no login* |
| **Subgroup & Non-Login Profile Management** | Create/Edit/Delete in `People & Families` | Create/Edit/Delete in `People & Families` | Create/Edit/Delete in `People & Families` | *Managed by circle members* |

> **Critical Design Invariant — Why Subgroup Co-Members CAN Claim Each Other's *Individual* Wishes, But CANNOT See Claims on *Shared Subgroup* Wishes:**  
> Consider *The Rivera Household* containing Alice (signed-in), Bob (signed-in), and Leo (child, non-login):
> - A gift for **Bob** → Bob is shielded; Alice *can* see claims and claim it (spouses buy gifts for each other!).
> - A gift for **Leo** → Leo cannot log in; Alice, Bob, and Aunt Maya *can* all see claims and claim it (prevents Mom and Aunt Maya from buying duplicate LEGO sets).
> - A shared gift for **The Rivera Household** → Both Alice and Bob are co-recipients; the server strips claim/buyer status for **both** Alice and Bob, and neither can claim their own household's shared gift. Aunt Maya (outside the subgroup) sees full claim status and can buy it for the Rivera family!

### 4.2 Surprise Shield Decision Tree (Engineering & UX Alignment)

```mermaid
flowchart TD
    START["Viewer U requests Present P in Circle G"] --> Q1{"Is P assigned to\nIndividual or Subgroup?"}
    Q1 -- "Individual Person R" --> Q2{"Is R a signed-in user\nAND R == U?"}
    Q2 -- "Yes (Own Wish)" --> SHIELD["SURPRISE SHIELD ACTIVE\n• Strip buyer_id, buyer_name, purchased\n• Hide claim/purchase actions\n• Show in Tab 1 (My Wishlist)"]
    Q2 -- "No (Other signed-in user\nOR Non-Login person)" --> VISIBLE["COORDINATION VIEW\n• Show claim status & buyer name\n• Allow Claim / Purchase / Release\n• Show in Tab 2 (Group Wishlists)"]
    Q1 -- "Subgroup Unit S" --> Q3{"Is Viewer U a member\nof Subgroup S?"}
    Q3 -- "Yes (Co-Recipient)" --> SHIELD_SG["SUBGROUP SURPRISE SHIELD ACTIVE\n• Strip buyer_id, buyer_name, purchased\n• Forbid claiming own subgroup gift\n• Show in Tab 1 under 'Shared Family Wishes'"]
    Q3 -- "No (Outside Subgroup S)" --> VISIBLE_SG["SUBGROUP COORDINATION VIEW\n• Show claim status & buyer name\n• Allow Claim / Purchase / Release\n• Show in Tab 2 under Subgroup S section"]
```

---

## 5. Heuristic Evaluation, Accessibility & Mobile Ergonomics Audit

### 5.1 Nielsen's 10 Usability Heuristics (Evaluated Against the 5 New Features)

| # | Heuristic | Concrete Design Requirement for New Capabilities |
| :--- | :--- | :--- |
| **1** | **Visibility of System Status** | Live URL fetch explicitly reports whether price was extracted (`"Fetched title, photo & price (\$48)"` vs. `"Price not found — optional"`); budget progress bars update immediately on claim, unclaim, and purchase toggle with explicit `Under / Near / Over` badges and unpriced-item counts. |
| **2** | **Match Between System & Real World** | Avoid technical database jargon. Use **"Families & Subgroups"** (not "Entities/Units"), **"People without login"** or **"No login · Managed"** (not "Virtual/Shadow Users" or "Null-Auth Profiles"), **"Shared family gift"** (not "Subgroup-Scoped Present"), and **"Committed vs. Purchased"** (not "Allocated/Settled"). |
| **3** | **User Control & Freedom** | Budgets are 100% optional, editable, and clearable at any time; over-budget claims warn calmly without blocking; non-login people can be moved between subgroups or edited freely; optional contact emails can be added or cleared without side effects; all `<dialog>` modals dismiss cleanly on Cancel, Escape, or backdrop click. |
| **4** | **Consistency & Standards** | Reuse existing Warm Editorial tokens (`tokens.css`), uniform card anatomy across Individual, Child, and Subgroup gifts, consistent `tabular-nums` currency formatting across all 4 tabs, and identical URL-first composer behavior whether adding a personal wish, child wish, or shared subgroup wish. |
| **5** | **Error Prevention** | Confirmation modals before deleting a subgroup (explaining what happens to members and shared wishes) or removing a non-login person (warning how many wishes will be affected); server- and UI-enforced prevention of claiming one's own subgroup's shared gifts; client + server validation on price decimals and email syntax; explicit unpriced-gift disclosure on budgets. |
| **6** | **Recognition Rather Than Recall** | Every shopping list item displays both the recipient **and** their subgroup (`For Mateo · The Rivera Household`) so buyers immediately recognize why it counts toward a family budget; Subgroup cards list member names directly instead of cryptic counts alone; Currency symbol sits visibly inside every price/budget input prefix. |
| **7** | **Flexibility & Efficiency of Use** | One-click `+ Add Wish` directly from any non-login person's card in `Group Wishlists` or `People & Families`; automatic price extraction on URL paste; clicking a Per-Family Budget card filters the shopping list to that family; full keyboard Arrow/Home/End navigation across all 4 tabs. |
| **8** | **Aesthetic & Minimalist Design** | Zero decorative clutter: price pills are subtle warm-linen metadata (never bright sale stickers); unconfigured budgets collapse to a single quiet banner; subgroup controls stay hidden on `My Wishlist` if the user belongs to no subgroup. |
| **9** | **Help Users Recognize, Diagnose & Recover from Errors** | Plain-language inline field errors (`"Enter a valid email like name@example.com, or leave blank"`, `"Enter a positive price, e.g. 25.00"`); graceful recovery if URL scraping misses price or returns unexpected currency; automatic state refresh on `409 Conflict` if two relatives claim Mateo's gift simultaneously. |
| **10** | **Help & Documentation** | Contextual microcopy embedded at every decision point: Surprise Shield banner explains shared-family protection; Non-Login modal explains `"Children don't need an email"`; Privacy bar on `Shopping & Budgets` confirms nobody else sees budget limits; Managed-profile header clarifies why claims on kids' wishes are visible. |

### 5.2 Gestalt Principles & Progressive Disclosure

- **Proximity & Common Region:** In `Shopping & Budgets`, grouping the Total Budget card, Per-Family Budget cards, and Shopping Checklist into one unified flow makes financial cause-and-effect unmistakable. In `Group Wishlists`, wrapping a Family Subgroup's shared gifts inside a subtle warm-linen bordered section (`.recipient-section--subgroup`) immediately distinguishes household gifts from individual people.
- **Figure-Ground Separation:** White `--color-surface` cards on `--color-canvas` (`#FAF7F2`) keep price pills (`--color-surface-subtle` fill, `--color-ink` tabular text) readable without competing with the Terracotta primary CTA (`#B8421B`).
- **Similarity & Contrast:** Three distinct recipient badge archetypes — **Signed-in Member** (avatar only), **Non-Login Managed Person** (monogram + warm linen `No login` pill), and **Family Subgroup** (Home icon + warm terracotta-soft `Family Gift` pill) — allow 1-second visual parsing across large family circles.
- **3-Layer Progressive Disclosure:**
  - *Layer 1 (Always Visible):* Wishes, optional price pill, claim CTA, Surprise Shield, active shopping list.
  - *Layer 2 (Visible Only When Used):* Budget dashboard (collapsed to 1-line prompt until configured); `For me / Shared for family` composer switch (hidden until user joins a subgroup); Subgroup filter pills (hidden until ≥1 subgroup exists).
  - *Layer 3 (Dedicated Tab 4 & Modals):* Creating subgroups, adding non-login people, editing optional contact emails, setting currency, editing budget caps.

### 5.3 Accessibility (WCAG 2.1 AA/AAA) & Non-Color Redundancy

| UI Element | Semantic Tokens | Minimum Contrast | Non-Color Redundancy & ARIA |
| :--- | :--- | :--- | :--- |
| **Budget: Under Limit** (`<80%`) | `--color-sage` (`#246342`) on `--color-sage-soft` (`#EAF4EE`) | `> 6.5:1` (AAA) | Checkmark SVG icon + text `"Under budget"` + tabular amounts. |
| **Budget: Near Limit** (`80%–100%`) | `--color-amber` (`#8A4B08`) on `--color-amber-soft` (`#FDF3E3`) | `> 6.1:1` (AA+) | Warning-triangle SVG icon + text `"Near limit"` + remaining amount. |
| **Budget: Over Limit** (`>100%`) | `--color-danger` (`#A62626`) on `--color-danger-soft` (`#FDECEC`) | `> 6.0:1` (AA+) | Alert-circle SVG icon + text `"Over by \$X"` (never color-only!). |
| **Surprise Shield (Personal & Subgroup)** | `--color-shield` (`#2C436E`) on `--color-shield-soft` (`#EEF2F8`) | `> 8.0:1` (AAA) | Shield SVG icon + explicit text (`"Surprise Shield Active"`). |
| **Progress Bars** | Track `#EFE7DA`; Purchased `#246342`; Committed `#8AB89E` (or hatched pattern) | `≥ 3:1` non-text UI contrast | `role="progressbar"`, `aria-valuemin="0"`, `aria-valuemax`, `aria-valuenow`, and full `aria-valuetext` (e.g., `"\$145 of \$200 used (\$45 purchased, \$100 committed), \$55 remaining"`). |
| **Currency & Numbers** | `--color-ink` (`#1E1B18`) on `#FFFFFF` / `#F3EDE3` | `> 12:1` (AAA) | `font-variant-numeric: tabular-nums` on all prices, totals, and remaining balances; `<input inputmode="decimal">` for mobile numeric keyboards. |
| **Modals & Tabs** | Native `<dialog>` + WAI-ARIA `tablist`/`tab`/`tabpanel` | `:focus-visible` ring `--focus-ring` | Full keyboard ArrowLeft/ArrowRight/Home/End tab navigation across all 4 tabs; focus returns to invoking button upon closing any modal. |

### 5.4 Mobile `390px` Ergonomics Checklist

1. **4-Tab 2×2 Grid (`≤768px`):** `.workspace-tabs` switches to `grid-template-columns: repeat(2, minmax(0, 1fr))` with `gap: 8px`, concise tab labels (`My Wishlist`, `Group Wishlists`, `Shopping & Budgets`, `People & Families`), and concise 1-line subtitles (or hidden subtitles below `420px` if wrapping occurs) — keeping total tab bar height `≤136px` and every tab `≥48px` tall.
2. **44px Touch Targets Everywhere:** Every tab button, filter pill, budget edit trigger, subgroup member checkbox row, `+ Add Wish` button, email edit button, and modal close button enforces `min-height: 44px` (`--touch-target`).
3. **Zero Horizontal Overflow (`scrollWidth <= innerWidth`):**
   - Long subgroup names (e.g., `"The Rivera-Gonzalez Extended Household"`), long product titles, and long email addresses (`grandmother.elizabeth.rivera@longdomain.example.com`) wrap gracefully via `min-width: 0` on flex/grid children and `overflow-wrap: anywhere` on email/URL strings.
   - Budget breakdown rows (`Purchased · Committed · Remaining`) wrap into a clean 2-column or stacked layout below `480px` rather than squeezing three currency figures onto one cramped line.
   - Modal bodies scroll vertically (`max-height: calc(100dvh - 140px); overflow-y: auto`) with sticky header/footer so buttons remain reachable when the mobile keyboard opens.

---

## 6. Concrete Measurable Acceptance Criteria

### 6.1 For the UI/UX Designer & Frontend Implementer (`UX-DES-*`)

- **`UX-DES-01` (4-Tab Workspace IA):** `.workspace-tabs` renders exactly 4 WAI-ARIA tabs (`My Wishlist`, `Group Wishlists`, `Shopping & Budgets`, `People & Families`) in a 4-column grid on desktop (`≥769px`) and a 2×2 grid on mobile (`≤768px`), with working ArrowLeft/ArrowRight/Home/End keyboard navigation and live count badges.
- **`UX-DES-02` (URL-First Price Extraction & Manual Override):** `#add-present-form` and wish-for-other modals include an optional decimal `Price` field prefixed with the active circle's currency symbol, auto-populated when URL metadata contains a price, and leaving it blank succeeds cleanly without validation errors.
- **`UX-DES-03` (Zero-Blocker Non-Login Creation):** Creating a non-login person requires **only** a display name; the optional Contact Email input explicitly notes `"Optional — not needed for children"` and does not trigger login or invite flows.
- **`UX-DES-04` (Contextual Wish Creation for Children & Subgroups):** Users can click `+ Add Wish` directly from a non-login person's card or subgroup card (in `Group Wishlists` or `People & Families`), opening a modal clearly pre-addressed to that recipient/subgroup so they never add a child's wish to their own wishlist by mistake.
- **`UX-DES-05` (Subgroup Surprise Shield UI Boundary):** When a signed-in user belongs to a subgroup, shared wishes for their own subgroup render on Tab 1 (`My Wishlist`) under a Surprise Shield header with **zero** buyer/claim indicators and **no** claim buttons; other subgroups render on Tab 2 (`Group Wishlists`) as claimable family sections.
- **`UX-DES-06` (Managed Non-Login Coordination Clarity):** Non-login person sections on Tab 2 (`Group Wishlists`) display a `No login · Managed` badge and concise microcopy confirming that claims are visible to signed-in members to prevent duplicate gifts.
- **`UX-DES-07` (Progressive Disclosure on Budgets):** When a buyer has set no total or per-subgroup budget, `Shopping & Budgets` shows a single-row warm invitation strip rather than empty `\$0 / \$0` meters. Once configured, it renders the Total Budget card (dual-segment Purchased + Committed bar) and Per-Subgroup Budget cards directly above the shopping checklist.
- **`UX-DES-08` (Unpriced Gift Transparency):** Whenever a buyer has claimed ≥1 gift without a price, the budget summary explicitly displays `"+ N unpriced item(s)"` (or `"Excludes N unpriced"`) alongside currency totals.
- **`UX-DES-09` (Non-Blocking Over-Budget Feedback):** Claiming a gift that crosses a total or per-family budget limit succeeds immediately and displays a calm, private budget status cue (toast/badge) without blocking the action or revealing budget figures on `Group Wishlists`.
- **`UX-DES-10` (Non-Color Redundancy & Accessible Meters):** All budget status pills (`Under budget`, `Near limit`, `Over by \$X`) pair semantic color + inline SVG icon + explicit text; all progress bars implement `role="progressbar"` with complete `aria-valuetext`; all currency figures use `font-variant-numeric: tabular-nums`.
- **`UX-DES-11` (Optional Contact Email Management):** Signed-in members can view optional contact emails in `People & Families`, edit/clear emails on non-login people and their own profile, and receive plain-language inline validation for malformed emails.
- **`UX-DES-12` (XSS-Safe DOM Rendering):** Every new UI component (prices, budget summaries, subgroup names, member lists, contact emails) is rendered strictly via `textContent` / `document.createTextNode` and `createElementNS` for SVG icons — zero `innerHTML` usage.

### 6.2 For the E2E QA Engineer (`UX-QA-*`)

- **`UX-QA-01` (End-to-End Priced Gift Auto-Fill & Manual Entry):** Verify pasting a mocked product URL auto-fills name, description, image, and price; verify saving a gift with manual price (`49.95`) renders formatted price pill; verify saving an unpriced gift succeeds and omits the price pill cleanly.
- **`UX-QA-02` (Non-Login Child Lifecycle):** Verify User A creates child `"Mateo"` with blank email, assigns him to `"The Rivera Household"`, adds a wish for Mateo, and User B (and User A) can both see Mateo's wish on `Group Wishlists`, claim it, and see `Claimed by [Name]` to prevent duplicates.
- **`UX-QA-03` (Optional Contact Email CRUD & Validation):** Verify adding an email (`grandma@example.com`) to a non-login relative persists across reload, clearing it reverts to empty state, and submitting an invalid email (`not-an-email`) shows an accessible inline error without crashing.
- **`UX-QA-04` (Subgroup Surprise Shield — Zero Leak Proof):** Create Subgroup `"The Chen Family"` with signed-in members Mei & Ken; add a shared gift to `"The Chen Family"`; have outsider David claim and mark it purchased. Verify **both** API payloads and DOM rendered for Mei AND Ken contain zero buyer ID, zero buyer name, zero claim status, and zero purchase status — and that neither Mei nor Ken can claim it via UI or API (`403`).
- **`UX-QA-05` (Subgroup Co-Member Individual Gift Claim):** With Alice and Bob both in `"The Rivera Household"`, verify Alice **can** see claims on and claim Bob's *personal* wishlist item, while Bob sees zero claim data on his own personal item.
- **`UX-QA-06` (Strict Budget Privacy Cross-User Proof):** User A sets Total Budget `\$300` and Per-Subgroup Budget `\$100` for `"The Rivera Household"`. Verify User B (even a co-member in `"The Rivera Household"`) sees zero of User A's budget values in both API responses and UI DOM.
- **`UX-QA-07` (Live Budget Math & State Transitions):** Verify claiming a `\$40` item increments `Committed` by `\$40` and decrements `Remaining` by `\$40`; toggling `Mark as Purchased` moves `\$40` from `Committed` to `Purchased` without double-counting; crossing 80% triggers `Near limit`; exceeding 100% triggers `Over by \$X`; releasing the claim restores balances immediately.
- **`UX-QA-08` (Unpriced Item Math Accuracy):** Verify claiming one `\$50` gift and one unpriced gift against a `\$100` budget displays `\$50.00 of \$100.00` AND explicitly surfaces the `+ 1 unpriced` indicator.
- **`UX-QA-09` (Subgroup & Non-Login Deletion Guardrails):** Verify deleting a subgroup or non-login person requires explicit modal confirmation and updates all affected tabs (`My Wishlist`, `Group Wishlists`, `Shopping & Budgets`, `People & Families`) cleanly without stale references.
- **`UX-QA-10` (Responsive Zero-Overflow & Touch Targets):** At `390×844` (mobile), `768×1024` (tablet), and `1440×900` (desktop), verify `document.documentElement.scrollWidth <= window.innerWidth` across all 4 tabs and every open modal, with all interactive controls `≥44px` in height.
- **`UX-QA-11` (Keyboard & ARIA Compliance):** Verify full keyboard-only traversal of the 4-tab bar (Arrow keys + Enter/Space), modal focus trap + Escape dismissal, and valid `role="progressbar"` attributes on all rendered budget meters.

### 6.3 For the Principal UI/UX Visual Reviewer (`UX-VIS-*`)

- **`UX-VIS-01` (Warm Editorial Calm Preserved):** Verify the expanded 4-tab workspace still feels like warm tactile stationery (`#FAF7F2` canvas, `#FFFFFF` cards, `Fraunces` serif headings, `Plus Jakarta Sans` UI) — never resembling a dense spreadsheet or fintech dashboard.
- **`UX-VIS-02` (Above-the-Fold Mobile Balance at `390px`):** Verify the 2×2 tab grid on `390px` mobile sits crisply with balanced cell widths, zero clipped text, no awkward badge wrapping, and leaves the active tab's primary heading/banner visible near the top of the viewport.
- **`UX-VIS-03` (Price Pill Visual Restraint):** Verify gift price pills sit cleanly in the card hierarchy using tabular numerals and subtle warm-linen styling — immediately scannable without overpowering the gift title or primary Terracotta CTA.
- **`UX-VIS-04` (Dual-Segment Budget Meter Clarity):** Verify the `Purchased` vs. `Committed` vs. `Remaining` visual distinction is instantly legible at a glance (including in grayscale/color-blind simulation), with clear alignment of dollar figures and zero cramped text on `390px` cards.
- **`UX-VIS-05` (Distinct Yet Harmonious Recipient Headers):** Verify visual differentiation on `Group Wishlists` between Signed-In Members, Non-Login Managed People (`No login` pill), and Shared Family Subgroups (Home icon + warm subtle header region + member list) feels cohesive and self-explanatory without reading a manual.
- **`UX-VIS-06` (Consistent Spacing & Alignment):** Verify strict adherence to the 4pt/8pt spacing scale (`--space-1` through `--space-8`), uniform modal padding/footer alignment across all new dialogs (`Add Person`, `Edit Subgroup`, `Edit Budgets`, `Add Wish For`), and generous whitespace between sections.
- **`UX-VIS-07` (WCAG Contrast Spot-Check):** Verify all new text/badge pairings (price pills, `No login` badges, `Family Gift` pills, `Under / Near / Over` budget badges, email captions, inline helper notes) meet WCAG 2.1 AA (`≥4.5:1` text, `≥3:1` graphical meters).
- **`UX-VIS-08` (Long-Content Stress Resilience):** Verify screenshots with long subgroup names (`35+ chars`), long contact emails (`40+ chars`), 5+ member chips in a subgroup, and 4-digit currency budgets (`\$1,250.00`) show zero overlapping elements, zero truncation bugs, and zero horizontal overflow across `390px`, `768px`, and `1440px`.
