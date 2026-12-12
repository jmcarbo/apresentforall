//! Machine-checked static & HTTP formal witness suite bridging Verus Theorems 40–56
//! (`formal/gift_protocol_proofs.rs`) directly to the real repository source files:
//!   - `static/js/i18n/locales/{en,es,ca,fr,de,ar}.js`
//!   - `static/js/i18n/index.js`
//!   - `static/index.html`
//!   - `static/js/{api,app,components,compliance,list_tools,search,state,wish_transfer}.js`
//!   - `static/css/{tokens,base,layout,components,search}.css`
//!   - `src/adapters/inbound/http/mod.rs` (`Cache-Control: no-cache` on static assets)

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use tower::ServiceExt;

const LOCALES: [&str; 6] = ["en", "es", "ca", "fr", "de", "ar"];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Parse a flat JS locale dictionary (`'key': 'value',` — single- or multi-line string values).
/// Fails immediately on duplicate keys inside a single locale file.
fn parse_locale_file(locale: &str) -> BTreeMap<String, String> {
    let path = repo_root()
        .join("static/js/i18n/locales")
        .join(format!("{locale}.js"));
    let src = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));

    let mut map = BTreeMap::new();
    let bytes = src.as_bytes();
    let mut i = 0;

    // Advance past opening `{`
    while i < bytes.len() && bytes[i] != b'{' {
        i += 1;
    }
    i += 1;

    while i < bytes.len() {
        // Skip whitespace and `//` comments
        while i < bytes.len() {
            if bytes[i].is_ascii_whitespace() || bytes[i] == b',' {
                i += 1;
            } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i += 2;
            } else {
                break;
            }
        }
        if i >= bytes.len() || bytes[i] == b'}' {
            break;
        }

        // Parse quoted key
        let key_quote = bytes[i];
        assert!(
            key_quote == b'\'' || key_quote == b'"',
            "{locale}.js: expected quoted key at byte {i}, got {:?}",
            &src[i..src.len().min(i + 24)]
        );
        let (key, next_i) = parse_js_string(&src, i);
        i = next_i;

        // Skip whitespace and `:`
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        assert_eq!(
            bytes.get(i).copied(),
            Some(b':'),
            "{locale}.js: expected ':' after key '{key}'"
        );
        i += 1;

        // Parse string value (may be concatenated across lines with `+`)
        let mut val = String::new();
        loop {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let (piece, next_i) = parse_js_string(&src, i);
            val.push_str(&piece);
            i = next_i;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if bytes.get(i) == Some(&b'+') {
                i += 1;
            } else {
                break;
            }
        }

        let prev = map.insert(key.clone(), val);
        assert!(
            prev.is_none(),
            "{locale}.js: duplicate i18n key '{key}' detected"
        );
    }

    assert!(
        map.len() >= 1000,
        "{locale}.js: unexpectedly small dictionary ({} keys)",
        map.len()
    );
    map
}

fn parse_js_string(src: &str, start: usize) -> (String, usize) {
    let bytes = src.as_bytes();
    let quote = bytes[start];
    assert!(
        quote == b'\'' || quote == b'"',
        "expected JS string at byte {start}"
    );
    let mut i = start + 1;
    let mut out = String::new();
    while i < bytes.len() {
        let ch = src[i..].chars().next().unwrap();
        if ch == '\\' {
            i += 1;
            let esc = src[i..].chars().next().unwrap();
            match esc {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let hex = &src[i + 1..i + 5];
                    let code = u32::from_str_radix(hex, 16).expect("valid \\uXXXX escape");
                    out.push(char::from_u32(code).expect("valid unicode scalar"));
                    i += 4;
                }
                other => out.push(other),
            }
            i += esc.len_utf8();
        } else if ch as u32 == quote as u32 {
            return (out, i + 1);
        } else {
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    panic!("unterminated JS string starting at byte {start}");
}

fn extract_placeholder_multiset(template: &str) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            if j > start && j < bytes.len() && bytes[j] == b'}' {
                *counts.entry(template[start..j].to_string()).or_insert(0) += 1;
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    counts
}

fn extract_html_i18n_keys(html: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    let prefixes = [
        "data-i18n=\"",
        "data-i18n-placeholder=\"",
        "data-i18n-aria-label=\"",
        "data-i18n-title=\"",
        "data-i18n-alt=\"",
    ];
    for prefix in prefixes {
        let mut offset = 0;
        while let Some(pos) = html[offset..].find(prefix) {
            let start = offset + pos + prefix.len();
            if let Some(end_rel) = html[start..].find('"') {
                let key = html[start..start + end_rel].trim();
                if !key.is_empty() {
                    keys.insert(key.to_string());
                }
                offset = start + end_rel + 1;
            } else {
                break;
            }
        }
    }
    keys
}

fn extract_js_t_and_tp_keys(js: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut t_keys = BTreeSet::new();
    let mut tp_bases = BTreeSet::new();
    let bytes = js.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        // Match standalone `t('...')` or `tp('...')`
        let is_ident_prev = i > 0
            && (bytes[i - 1].is_ascii_alphanumeric()
                || bytes[i - 1] == b'_'
                || bytes[i - 1] == b'.'
                || bytes[i - 1] == b'$');

        if !is_ident_prev && bytes[i] == b't' {
            let (is_tp, call_start) =
                if i + 2 < bytes.len() && bytes[i + 1] == b'p' && bytes[i + 2] == b'(' {
                    (true, i + 3)
                } else if i + 1 < bytes.len() && bytes[i + 1] == b'(' {
                    (false, i + 2)
                } else {
                    i += 1;
                    continue;
                };

            let mut j = call_start;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && (bytes[j] == b'\'' || bytes[j] == b'"') {
                let (key, next_j) = parse_js_string(js, j);
                if key.contains('.')
                    && key
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
                {
                    if is_tp {
                        tp_bases.insert(key);
                    } else {
                        t_keys.insert(key);
                    }
                }
                i = next_j;
                continue;
            }
        }
        i += 1;
    }

    (t_keys, tp_bases)
}

fn hex_to_srgb_luminance_x10000(hex: &str) -> u64 {
    let h = hex.trim().trim_start_matches('#');
    assert_eq!(h.len(), 6, "expected 6-digit hex color, got '{hex}'");
    let r = u8::from_str_radix(&h[0..2], 16).unwrap() as f64 / 255.0;
    let g = u8::from_str_radix(&h[2..4], 16).unwrap() as f64 / 255.0;
    let b = u8::from_str_radix(&h[4..6], 16).unwrap() as f64 / 255.0;
    let lin = |c: f64| {
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    let lum = 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
    (lum * 10_000.0).round() as u64
}

fn wcag_contrast_ratio(hex1: &str, hex2: &str) -> f64 {
    let l1 = hex_to_srgb_luminance_x10000(hex1) as f64 / 10_000.0;
    let l2 = hex_to_srgb_luminance_x10000(hex2) as f64 / 10_000.0;
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

fn parse_css_tokens_in_block(css: &str, block_header: &str) -> BTreeMap<String, String> {
    let start = css
        .find(block_header)
        .unwrap_or_else(|| panic!("CSS block '{block_header}' not found"));
    let open = css[start..].find('{').unwrap() + start + 1;
    let close = css[open..].find('}').unwrap() + open;
    let body = &css[open..close];
    let mut map = BTreeMap::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("--") {
            continue;
        }
        if let Some((name, rest)) = trimmed.split_once(':') {
            let val = rest
                .split("/*")
                .next()
                .unwrap()
                .trim()
                .trim_end_matches(';')
                .trim();
            map.insert(name.trim().to_string(), val.to_string());
        }
    }
    map
}

#[test]
fn formal_witness_theorems_40_to_43_six_locale_i18n_completeness_parity_and_xss_safety() {
    let dicts: BTreeMap<&str, BTreeMap<String, String>> = LOCALES
        .iter()
        .map(|&loc| (loc, parse_locale_file(loc)))
        .collect();
    let en = &dicts["en"];

    // Theorem 40 & 42: Exact key-domain equality & exact {placeholder} multiset equality across all 6 locales
    for &loc in &LOCALES {
        let dict = &dicts[loc];
        let en_keys: BTreeSet<&String> = en.keys().collect();
        let loc_keys: BTreeSet<&String> = dict.keys().collect();
        let missing: Vec<&&String> = en_keys.difference(&loc_keys).collect();
        let extra: Vec<&&String> = loc_keys.difference(&en_keys).collect();
        assert!(
            missing.is_empty() && extra.is_empty(),
            "Theorem 40 FAILED for locale '{loc}': missing={missing:?}, extra={extra:?}"
        );

        for (k, val) in dict {
            assert!(
                !val.trim().is_empty(),
                "Theorem 40 FAILED: empty translation for '{k}' in '{loc}'"
            );
            assert!(
                val.trim() != k,
                "Theorem 41 FAILED: raw key token '{k}' stored verbatim in '{loc}'"
            );
            // Theorem 43: zero raw HTML/script tags in translations
            let lower = val.to_ascii_lowercase();
            assert!(
                !lower.contains("<script")
                    && !lower.contains("</script")
                    && !lower.contains("<img")
                    && !lower.contains("<iframe")
                    && !lower.contains("javascript:"),
                "Theorem 43 FAILED: unsafe HTML/script token in '{loc}.{k}'"
            );
            // Theorem 42: exact placeholder multiset match
            let en_ph = extract_placeholder_multiset(&en[k]);
            let loc_ph = extract_placeholder_multiset(val);
            assert_eq!(
                en_ph, loc_ph,
                "Theorem 42 FAILED: placeholder multiset mismatch for '{loc}.{k}' (en={en_ph:?}, {loc}={loc_ph:?})"
            );
        }
    }

    // Theorem 40 & 41: Every data-i18n* attribute in static/index.html exists in all 6 locales
    let html = fs::read_to_string(repo_root().join("static/index.html")).unwrap();
    let html_keys = extract_html_i18n_keys(&html);
    assert!(
        html_keys.len() >= 180,
        "expected >= 180 HTML data-i18n keys, got {}",
        html_keys.len()
    );
    for key in &html_keys {
        assert!(
            en.contains_key(key),
            "Theorem 40/41 FAILED: static/index.html references missing i18n key '{key}'"
        );
    }

    // Theorem 40 & 41: Every static t('...') and tp('...') call in static/js/*.js exists in all 6 locales
    // AND Theorem 43: zero innerHTML / outerHTML / insertAdjacentHTML / document.write / eval across static/js/
    for file in [
        "api.js",
        "app.js",
        "components.js",
        "compliance.js",
        "list_tools.js",
        "search.js",
        "state.js",
        "wish_transfer.js",
        "i18n/index.js",
    ] {
        let js_path = repo_root().join("static/js").join(file);
        let js = fs::read_to_string(&js_path).unwrap();

        for line in js.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") || trimmed.starts_with('*') {
                continue;
            }
            assert!(
                !line.contains(".innerHTML")
                    && !line.contains(".outerHTML")
                    && !line.contains("insertAdjacentHTML")
                    && !line.contains("document.write(")
                    && !line.contains("eval(")
                    && !line.contains("new Function("),
                "Theorem 43 XSS FAILED in {file}: {trimmed}"
            );
        }

        if file == "i18n/index.js" {
            continue;
        }

        let (t_keys, tp_bases) = extract_js_t_and_tp_keys(&js);
        for key in &t_keys {
            assert!(
                en.contains_key(key),
                "Theorem 40/41 FAILED: static/js/{file} calls t('{key}') which is missing from locale dictionaries"
            );
        }
        for base in &tp_bases {
            let k_one = format!("{base}_one");
            let k_other = format!("{base}_other");
            assert!(
                en.contains_key(&k_one) && en.contains_key(&k_other),
                "Theorem 41 FAILED: static/js/{file} calls tp('{base}') without both '{k_one}' and '{k_other}'"
            );
        }
    }

    // Theorem 43 CSP/XSS check on static/index.html: zero inline event handlers or inline scripts
    let lower_html = html.to_ascii_lowercase();
    assert!(
        !lower_html.contains(" onclick=")
            && !lower_html.contains(" onload=")
            && !lower_html.contains(" onerror=")
            && !lower_html.contains(" oninput=")
            && !lower_html.contains(" onchange="),
        "Theorem 43 XSS FAILED: inline on*= handler found in static/index.html"
    );
    for (idx, line) in lower_html.lines().enumerate() {
        if line.contains("<script") {
            assert!(
                line.contains("src="),
                "Theorem 43 CSP FAILED: inline <script> without src= at static/index.html:{}",
                idx + 1
            );
        }
    }

    // Theorem 43: Verify static/js/i18n/index.js sets dir:'rtl' iff code === 'ar'
    let engine = fs::read_to_string(repo_root().join("static/js/i18n/index.js")).unwrap();
    for loc in ["en", "es", "ca", "fr", "de"] {
        assert!(
            engine
                .lines()
                .find(|l| l.contains(&format!("code: '{loc}'")))
                .is_some_and(|l| l.contains("dir: 'ltr'")),
            "Theorem 43 FAILED: locale '{loc}' must have dir: 'ltr'"
        );
    }
    assert!(
        engine
            .lines()
            .find(|l| l.contains("code: 'ar'"))
            .is_some_and(|l| l.contains("dir: 'rtl'")),
        "Theorem 43 FAILED: locale 'ar' must have dir: 'rtl'"
    );
}

#[test]
fn formal_witness_theorems_44_to_48_design_tokens_wcag_grid_and_breakpoints() {
    let tokens_css = fs::read_to_string(repo_root().join("static/css/tokens.css")).unwrap();
    let layout_css = fs::read_to_string(repo_root().join("static/css/layout.css")).unwrap();
    let components_css =
        fs::read_to_string(repo_root().join("static/css/components.css")).unwrap();
    let base_css = fs::read_to_string(repo_root().join("static/css/base.css")).unwrap();
    let verus_src =
        fs::read_to_string(repo_root().join("formal/gift_protocol_proofs.rs")).unwrap();

    let std_tokens = parse_css_tokens_in_block(&tokens_css, ":root {");
    let hc_tokens = parse_css_tokens_in_block(&tokens_css, ":root[data-contrast=\"high\"] {");

    // Theorem 48: Fitts's Law touch target == 44px & all --space-1..--space-9 are multiples of 4px
    assert_eq!(
        std_tokens.get("--touch-target").map(String::as_str),
        Some("44px"),
        "Theorem 48 FAILED: --touch-target must be 44px"
    );
    for idx in 1..=9 {
        let key = format!("--space-{idx}");
        let raw = std_tokens
            .get(&key)
            .unwrap_or_else(|| panic!("missing spacing token {key}"));
        let px: u64 = raw
            .strip_suffix("px")
            .unwrap_or_else(|| panic!("{key} must use px"))
            .parse()
            .unwrap();
        assert_eq!(
            px % 4,
            0,
            "Theorem 48 FAILED: {key}={px}px violates 4pt/8pt grid alignment"
        );
    }

    // Theorem 47: Mechanically parse ALL 33 Verus LUM_* ground-truth constants from
    // formal/gift_protocol_proofs.rs and assert exact equality with static/css/tokens.css!
    let mut verus_lums: BTreeMap<String, u64> = BTreeMap::new();
    for line in verus_src.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("pub const LUM_")
            && let Some((name_part, val_part)) = rest.split_once(": u64 =")
        {
            let const_name = format!("LUM_{}", name_part.trim());
            if const_name == "LUM_SCALE" {
                continue;
            }
            let num_str = val_part
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .replace('_', "");
            let val: u64 = num_str.parse().unwrap_or_else(|e| {
                panic!("Failed to parse Verus constant {const_name} ({num_str}): {e}")
            });
            verus_lums.insert(const_name, val);
        }
    }
    let lum_token_map: [(&str, bool, &str); 33] = [
        ("LUM_CANVAS", false, "--color-canvas"),
        ("LUM_SURFACE", false, "--color-surface"),
        ("LUM_SURFACE_SUBTLE", false, "--color-surface-subtle"),
        ("LUM_SURFACE_HOVER", false, "--color-surface-hover"),
        ("LUM_INK", false, "--color-ink"),
        ("LUM_INK_SECONDARY", false, "--color-ink-secondary"),
        ("LUM_INK_MUTED", false, "--color-ink-muted"),
        ("LUM_ACCENT", false, "--color-accent"),
        ("LUM_ACCENT_HOVER", false, "--color-accent-hover"),
        ("LUM_ACCENT_SOFT", false, "--color-accent-soft"),
        ("LUM_SAGE", false, "--color-sage"),
        ("LUM_SAGE_SOFT", false, "--color-sage-soft"),
        ("LUM_AMBER", false, "--color-amber"),
        ("LUM_AMBER_SOFT", false, "--color-amber-soft"),
        ("LUM_SHIELD", false, "--color-shield"),
        ("LUM_SHIELD_SOFT", false, "--color-shield-soft"),
        ("LUM_DANGER", false, "--color-danger"),
        ("LUM_DANGER_SOFT", false, "--color-danger-soft"),
        ("LUM_HC_INK", true, "--color-ink"),
        ("LUM_HC_INK_SECONDARY", true, "--color-ink-secondary"),
        ("LUM_HC_SURFACE", true, "--color-surface"),
        ("LUM_HC_SURFACE_SUBTLE", true, "--color-surface-subtle"),
        ("LUM_HC_MUTED", true, "--color-ink-muted"),
        ("LUM_HC_ACCENT", true, "--color-accent"),
        ("LUM_HC_ACCENT_SOFT", true, "--color-accent-soft"),
        ("LUM_HC_SAGE", true, "--color-sage"),
        ("LUM_HC_SAGE_SOFT", true, "--color-sage-soft"),
        ("LUM_HC_AMBER", true, "--color-amber"),
        ("LUM_HC_AMBER_SOFT", true, "--color-amber-soft"),
        ("LUM_HC_SHIELD", true, "--color-shield"),
        ("LUM_HC_SHIELD_SOFT", true, "--color-shield-soft"),
        ("LUM_HC_DANGER", true, "--color-danger"),
        ("LUM_HC_DANGER_SOFT", true, "--color-danger-soft"),
    ];
    assert_eq!(
        verus_lums.len(),
        lum_token_map.len(),
        "Theorem 47 FAILED: Verus LUM_* constant count ({}) != audited map ({})",
        verus_lums.len(),
        lum_token_map.len()
    );
    for (verus_const, is_hc, css_token) in lum_token_map {
        let verus_val = *verus_lums
            .get(verus_const)
            .unwrap_or_else(|| panic!("Missing Verus constant {verus_const}"));
        let hex = if is_hc {
            &hc_tokens[css_token]
        } else {
            &std_tokens[css_token]
        };
        let actual_lum = hex_to_srgb_luminance_x10000(hex);
        assert_eq!(
            verus_val, actual_lum,
            "Theorem 47 DRIFT: Verus {verus_const}={verus_val} != tokens.css {css_token} ({hex}) luminance {actual_lum}"
        );
    }

    // Theorem 47: Verify WCAG contrast thresholds on live Standard & High-Contrast AAA token pairs
    let std_pairs = [
        ("--color-ink", "--color-canvas", 7.0),
        ("--color-ink-secondary", "--color-canvas", 7.0),
        ("--color-ink-muted", "--color-canvas", 4.5),
        ("--color-ink-muted", "--color-surface-subtle", 4.5),
        ("--color-accent", "--color-surface", 4.5),
        ("--color-accent", "--color-accent-soft", 4.5),
        ("--color-sage", "--color-surface", 7.0),
        ("--color-sage", "--color-sage-soft", 4.5),
        ("--color-amber", "--color-amber-soft", 4.5),
        ("--color-shield", "--color-shield-soft", 7.0),
        ("--color-danger", "--color-danger-soft", 4.5),
    ];
    for (fg, bg, min_ratio) in std_pairs {
        let r = wcag_contrast_ratio(&std_tokens[fg], &std_tokens[bg]);
        assert!(
            r >= min_ratio,
            "Theorem 47 FAILED (Standard): {fg} ({}) on {bg} ({}) = {r:.2}:1 < {min_ratio:.2}:1",
            std_tokens[fg],
            std_tokens[bg]
        );
    }

    let hc_pairs = [
        ("--color-ink", "--color-surface", 21.0),
        ("--color-ink-muted", "--color-surface", 7.0),
        ("--color-accent", "--color-accent-soft", 7.0),
        ("--color-accent", "--color-surface", 7.0),
        ("--color-sage", "--color-sage-soft", 7.0),
        ("--color-amber", "--color-amber-soft", 7.0),
        ("--color-shield", "--color-shield-soft", 7.0),
        ("--color-danger", "--color-danger-soft", 7.0),
    ];
    for (fg, bg, min_ratio) in hc_pairs {
        let r = wcag_contrast_ratio(&hc_tokens[fg], &hc_tokens[bg]);
        assert!(
            r >= min_ratio,
            "Theorem 47 FAILED (High-Contrast AAA): {fg} ({}) on {bg} ({}) = {r:.2}:1 < {min_ratio:.2}:1",
            hc_tokens[fg],
            hc_tokens[bg]
        );
    }

    // Theorem 44 & 45: CSS breakpoints & single-row invariants match Verus constants
    assert!(
        layout_css.contains("flex-wrap: nowrap;"),
        "Theorem 44 FAILED: desktop .app-header__inner must enforce flex-wrap: nowrap"
    );
    assert!(
        layout_css.contains("@media (max-width: 1023px)")
            && !layout_css.contains("@media (max-width: 1180px)"),
        "Theorem 45 FAILED: desktop 5-tab single-row breakpoint must align with Verus DESKTOP_SINGLE_ROW_MIN_W = 1024px"
    );
    assert!(
        base_css.contains("scroll-padding-top: 88px;"),
        "WCAG 2.2 SC 2.4.11 FAILED: html must set scroll-padding-top for sticky header"
    );
    assert!(
        base_css.contains("@media (forced-colors: active)"),
        "WCAG 2.2 Forced Colors FAILED: base.css must include @media (forced-colors: active)"
    );
    // Ensure zero hardcoded #8A4B08 amber rules remain outside comments in components.css
    for line in components_css.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("/*") || trimmed.starts_with('*') {
            continue;
        }
        assert!(
            !trimmed.contains("#8A4B08"),
            "Theorem 47 AAA FAILED: hardcoded #8A4B08 found in components.css: {trimmed}"
        );
    }
}

#[tokio::test]
async fn formal_witness_theorem_41_static_assets_emit_no_cache_and_api_emits_no_store() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut cfg = apresentforall::config::AppConfig::from_lookup(|_| None);
    cfg.data_dir = tmp.path().to_path_buf();
    cfg.static_dir = repo_root().join("static");
    let app = apresentforall::build_app(&cfg).expect("build_app");

    // Static assets (HTML, locale JS, CSS, search modules) MUST emit Cache-Control: no-cache to prevent split-version skew
    for path in [
        "/",
        "/js/i18n/locales/ca.js",
        "/css/layout.css",
        "/css/search.css",
        "/js/list_tools.js",
        "/js/search.js",
    ] {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "GET {path} failed");
        let cc = resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(
            cc, "no-cache",
            "Theorem 41 FAILED: static asset {path} must return Cache-Control: no-cache (got '{cc}')"
        );
    }

    // API endpoints (including /api/search) MUST still emit Cache-Control: no-store (never downgraded!)
    for (uri, expected_status) in [
        ("/api/health", StatusCode::OK),
        ("/api/search?q=test", StatusCode::UNAUTHORIZED),
    ] {
        let api_resp = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(api_resp.status(), expected_status, "GET {uri} status mismatch");
        let api_cc = api_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(
            api_cc, "no-store",
            "API endpoint {uri} must preserve Cache-Control: no-store (got '{api_cc}')"
        );
    }

    // Auth endpoints MUST also preserve Cache-Control: no-store
    let auth_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth/logout")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let auth_cc = auth_resp
        .headers()
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(
        auth_cc, "no-store",
        "Auth endpoints must preserve Cache-Control: no-store"
    );
}

#[test]
fn formal_witness_theorem_51_avatar_constants_synced_with_verus() {
    use apresentforall::domain::avatar::{
        MAX_AVATAR_BYTES, MAX_AVATAR_DIMENSION, MAX_AVATAR_STORAGE_BYTES, MAX_TOTAL_AVATARS,
    };

    let formal_src = fs::read_to_string(repo_root().join("formal/gift_protocol_proofs.rs"))
        .expect("read formal/gift_protocol_proofs.rs");
    let parse_verus_const = |name: &str| -> u64 {
        let prefix = format!("pub const {name}: u64 =");
        let line = formal_src
            .lines()
            .find(|l| l.trim().starts_with(&prefix))
            .unwrap_or_else(|| panic!("Missing Verus constant {name} in formal/gift_protocol_proofs.rs"));
        let raw = line
            .split('=')
            .nth(1)
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .replace('_', "");
        raw.parse::<u64>()
            .unwrap_or_else(|e| panic!("Failed to parse {name} ({raw}): {e}"))
    };

    assert_eq!(
        parse_verus_const("AVATAR_MAX_BYTES"),
        MAX_AVATAR_BYTES as u64,
        "Theorem 51 DRIFT: Verus AVATAR_MAX_BYTES != domain MAX_AVATAR_BYTES"
    );
    assert_eq!(
        parse_verus_const("AVATAR_MAX_DIM"),
        MAX_AVATAR_DIMENSION as u64,
        "Theorem 51 DRIFT: Verus AVATAR_MAX_DIM != domain MAX_AVATAR_DIMENSION"
    );
    assert_eq!(
        parse_verus_const("AVATAR_MAX_TOTAL"),
        MAX_TOTAL_AVATARS as u64,
        "Theorem 51 DRIFT: Verus AVATAR_MAX_TOTAL != domain MAX_TOTAL_AVATARS"
    );
    assert_eq!(
        parse_verus_const("AVATAR_MAX_STORAGE_BYTES"),
        MAX_AVATAR_STORAGE_BYTES,
        "Theorem 51 DRIFT: Verus AVATAR_MAX_STORAGE_BYTES != domain MAX_AVATAR_STORAGE_BYTES"
    );
}

#[test]
fn formal_witness_theorems_53_and_55_search_and_toolbar_constants_synced_with_verus() {
    use apresentforall::adapters::inbound::http::dto::SEARCH_MAX_RAW_QUERY_STRING_BYTES;
    use apresentforall::domain::search::{
        SEARCH_DEFAULT_LIMIT, SEARCH_MAX_FILTER_PARAM_BYTES, SEARCH_MAX_LIMIT,
        SEARCH_MAX_QUERY_LEN, SEARCH_MAX_RAW_QUERY_BYTES, SEARCH_MAX_TOKENS,
    };

    let formal_src = fs::read_to_string(repo_root().join("formal/gift_protocol_proofs.rs"))
        .expect("read formal/gift_protocol_proofs.rs");
    let search_mod_src = formal_src
        .split("pub mod search_and_ux_consistency_proofs {")
        .nth(1)
        .expect("Missing pub mod search_and_ux_consistency_proofs in gift_protocol_proofs.rs");
    let list_tools_js = fs::read_to_string(repo_root().join("static/js/list_tools.js"))
        .expect("read static/js/list_tools.js");
    let state_js =
        fs::read_to_string(repo_root().join("static/js/state.js")).expect("read static/js/state.js");
    let index_html =
        fs::read_to_string(repo_root().join("static/index.html")).expect("read static/index.html");
    let search_js = fs::read_to_string(repo_root().join("static/js/search.js"))
        .expect("read static/js/search.js");
    let base_css =
        fs::read_to_string(repo_root().join("static/css/base.css")).expect("read static/css/base.css");
    let layout_css = fs::read_to_string(repo_root().join("static/css/layout.css"))
        .expect("read static/css/layout.css");

    let parse_verus_const = |name: &str| -> u64 {
        let prefix = format!("pub const {name}: u64 =");
        let line = search_mod_src
            .lines()
            .find(|l| l.trim().starts_with(&prefix))
            .unwrap_or_else(|| panic!("Missing Verus constant {name} in search_and_ux_consistency_proofs"));
        let raw = line
            .split('=')
            .nth(1)
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .replace('_', "");
        raw.parse::<u64>()
            .unwrap_or_else(|e| panic!("Failed to parse Verus {name} ({raw}): {e}"))
    };

    let parse_js_const = |src: &str, name: &str| -> u64 {
        let prefix = format!("export const {name} =");
        let line = src
            .lines()
            .find(|l| l.trim().starts_with(&prefix))
            .unwrap_or_else(|| panic!("Missing JS constant {name}"));
        let raw = line
            .split('=')
            .nth(1)
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        raw.parse::<u64>()
            .unwrap_or_else(|e| panic!("Failed to parse JS {name} ({raw}): {e}"))
    };

    // Theorem 53: Backend Rust search bounds == Verus constants
    assert_eq!(
        parse_verus_const("SEARCH_MAX_RAW_QUERY_BYTES"),
        SEARCH_MAX_RAW_QUERY_BYTES as u64
    );
    assert_eq!(
        parse_verus_const("SEARCH_MAX_FILTER_PARAM_BYTES"),
        SEARCH_MAX_FILTER_PARAM_BYTES as u64
    );
    assert_eq!(
        parse_verus_const("SEARCH_MAX_RAW_QUERY_STRING_BYTES"),
        SEARCH_MAX_RAW_QUERY_STRING_BYTES as u64
    );
    assert_eq!(parse_verus_const("SEARCH_MAX_QUERY_LEN"), SEARCH_MAX_QUERY_LEN as u64);
    assert_eq!(parse_verus_const("SEARCH_MAX_TOKENS"), SEARCH_MAX_TOKENS as u64);
    assert_eq!(parse_verus_const("SEARCH_DEFAULT_LIMIT"), SEARCH_DEFAULT_LIMIT as u64);
    assert_eq!(parse_verus_const("SEARCH_MAX_LIMIT"), SEARCH_MAX_LIMIT as u64);

    // Theorem 55: Frontend universal list toolbar & header constants == Verus constants
    assert_eq!(
        parse_verus_const("LIST_TOOLBAR_MIN_ITEMS"),
        parse_js_const(&list_tools_js, "LIST_TOOLBAR_MIN_ITEMS"),
        "Theorem 55 DRIFT: Verus LIST_TOOLBAR_MIN_ITEMS != list_tools.js"
    );
    assert_eq!(
        parse_verus_const("MAX_TOOLBAR_PRIMARY_CONTROLS"),
        parse_js_const(&list_tools_js, "MAX_TOOLBAR_PRIMARY_CONTROLS"),
        "Theorem 55 DRIFT: Verus MAX_TOOLBAR_PRIMARY_CONTROLS != list_tools.js"
    );
    assert_eq!(
        parse_verus_const("TOOLBAR_MAX_HEIGHT_PX"),
        64,
        "Theorem 55 DRIFT: Verus TOOLBAR_MAX_HEIGHT_PX must remain 64px"
    );
    assert_eq!(
        parse_verus_const("TOOLBAR_HEIGHT_VARIANCE_MAX_PX"),
        4,
        "Theorem 55 DRIFT: Verus TOOLBAR_HEIGHT_VARIANCE_MAX_PX must remain 4px"
    );
    let desktop_header_max = parse_verus_const("DESKTOP_HEADER_MAX_HEIGHT_PX");
    assert!(
        base_css.contains(&format!("scroll-padding-top: {desktop_header_max}px;")),
        "Theorem 55 DRIFT: base.css scroll-padding-top must match Verus DESKTOP_HEADER_MAX_HEIGHT_PX ({desktop_header_max}px)"
    );
    // Verify layout.css keeps utility icon triggers compact across ALL desktop widths (>=1024px)
    // and collapses .user-pill__name at 1024px..1139px so 10-slot single-row budget never overflows.
    assert!(
        layout_css.contains("@media (min-width: 1024px) {\n  .app-header .btn-search-trigger,"),
        "Theorem 55 DRIFT: layout.css must keep secondary header triggers compact at all desktop widths >=1024px"
    );
    assert!(
        layout_css.contains("@media (min-width: 1024px) and (max-width: 1139px)"),
        "Theorem 55 DRIFT: layout.css missing 1024px..1139px compact .user-pill__name guardrail"
    );

    // Parse UNIVERSAL_LIST_SURFACES array directly rather than substring-matching whole file
    let surfaces_block = list_tools_js
        .split("export const UNIVERSAL_LIST_SURFACES = Object.freeze([")
        .nth(1)
        .and_then(|rest| rest.split("]);").next())
        .expect("Missing UNIVERSAL_LIST_SURFACES array in static/js/list_tools.js");
    let parsed_surfaces: BTreeSet<String> = surfaces_block
        .split('\'')
        .enumerate()
        .filter(|(i, _)| i % 2 == 1)
        .map(|(_, s)| s.to_owned())
        .collect();

    let expected_surfaces = [
        ("my-wishlist", "toolbar-my-wishlist"),
        ("my-subgroup-wishlist", "toolbar-my-subgroup-wishlist"),
        ("others-wishlists", "toolbar-others-wishlists"),
        ("my-buying", "toolbar-my-buying"),
        ("budget-subgroups", "toolbar-budget-subgroups"),
        ("subgroups", "toolbar-subgroups"),
        ("people", "toolbar-people"),
        ("status-missing-actions", "toolbar-status-missing"),
        ("status-subgroups", "toolbar-status-subgroups"),
        ("mail-activity", "toolbar-mail-activity"),
    ];
    assert_eq!(
        parse_verus_const("UNIVERSAL_LIST_SURFACE_COUNT"),
        expected_surfaces.len() as u64,
        "Theorem 55 DRIFT: UNIVERSAL_LIST_SURFACE_COUNT != 10 canonical surfaces"
    );
    assert_eq!(
        parsed_surfaces.len(),
        expected_surfaces.len(),
        "Theorem 55 DRIFT: UNIVERSAL_LIST_SURFACES entry count mismatch"
    );
    for (surface_key, mount_id) in expected_surfaces {
        assert!(
            parsed_surfaces.contains(surface_key),
            "Theorem 55 FAILED: surface '{surface_key}' missing from UNIVERSAL_LIST_SURFACES array"
        );
        assert!(
            state_js.contains(&format!("'{surface_key}'"))
                || state_js.contains(&format!("{surface_key}:")),
            "Theorem 55 FAILED: surface '{surface_key}' missing from LIST_TOOLBAR_DEFAULTS in state.js"
        );
        assert!(
            index_html.contains(&format!("id=\"{mount_id}\"")),
            "Theorem 55 FAILED: mount #{mount_id} missing from static/index.html"
        );
    }

    // Verify JS CHAR_FOLD_MAP stays synced with Rust fold_char for non-NFD characters
    let fold_block = list_tools_js
        .split("const CHAR_FOLD_MAP = Object.freeze({")
        .nth(1)
        .and_then(|rest| rest.split("});").next())
        .expect("Missing CHAR_FOLD_MAP in static/js/list_tools.js");
    for required_fold in ["ß: 'ss'", "ø: 'o'", "ı: 'i'", "ł: 'l'", "ŀ: 'l'", "đ: 'd'", "ئ: 'ي'", "ؤ: 'و'"] {
        assert!(
            fold_block.contains(required_fold),
            "Cross-language normalization DRIFT: CHAR_FOLD_MAP missing `{required_fold}`"
        );
    }

    // Verify all 7 ENTITY_LABEL_KEYS referenced in search.js exist in all 6 locale dictionaries
    let en_src = fs::read_to_string(repo_root().join("static/js/i18n/locales/en.js"))
        .expect("read en.js");
    for entity_key in [
        "search.entity_all",
        "search.entity_other_wish",
        "search.entity_my_wish",
        "search.entity_buying",
        "search.entity_person",
        "search.entity_subgroup",
        "search.entity_group",
    ] {
        assert!(
            search_js.contains(&format!("'{entity_key}'")),
            "Theorem 56 FAILED: ENTITY_LABEL_KEYS in search.js missing '{entity_key}'"
        );
        assert!(
            en_src.contains(&format!("'{entity_key}'")),
            "Theorem 56 FAILED: locale dictionary missing '{entity_key}'"
        );
    }

    // Zero unconsented localStorage writes in search.js or list_tools.js
    for (fname, src) in [("list_tools.js", &list_tools_js), ("search.js", &search_js)] {
        assert!(
            !src.contains("localStorage") && !src.contains("sessionStorage"),
            "Privacy witness FAILED: {fname} must keep search/toolbar state strictly in-memory"
        );
    }
}

#[test]
fn formal_witness_theorem_56_search_css_logical_properties_wcag_and_grid() {
    let search_css = fs::read_to_string(repo_root().join("static/css/search.css"))
        .expect("read static/css/search.css");
    let tokens_css = fs::read_to_string(repo_root().join("static/css/tokens.css"))
        .expect("read static/css/tokens.css");
    let std_tokens = parse_css_tokens_in_block(&tokens_css, ":root {");
    let hc_tokens = parse_css_tokens_in_block(&tokens_css, ":root[data-contrast=\"high\"] {");

    // Strip /* ... */ comments before scanning CSS rules
    let mut cleaned = String::with_capacity(search_css.len());
    let bytes = search_css.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i += 2;
        } else {
            cleaned.push(bytes[i] as char);
            i += 1;
        }
    }

    let forbidden_physical_props = [
        "margin-left",
        "margin-right",
        "padding-left",
        "padding-right",
        "border-left",
        "border-right",
        "border-left-width",
        "border-right-width",
        "border-left-color",
        "border-right-color",
        "border-top-left-radius",
        "border-top-right-radius",
        "border-bottom-left-radius",
        "border-bottom-right-radius",
        "left",
        "right",
        "float",
    ];

    // 1. Line-level hardcoded color scan (hex, rgb/rgba/hsl/hsla)
    for (idx, line) in cleaned.lines().enumerate() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();

        let mut rest = trimmed;
        while let Some(pos) = rest.find('#') {
            let after = &rest[pos + 1..];
            let hex_len = after.chars().take_while(|c| c.is_ascii_hexdigit()).count();
            let next_ch = after.chars().nth(hex_len);
            let is_hex_color = (hex_len == 3 || hex_len == 4 || hex_len == 6 || hex_len == 8)
                && matches!(next_ch, None | Some(';') | Some(' ') | Some(')') | Some(','));
            assert!(
                !is_hex_color,
                "Theorem 56 AAA Token FAILED: hardcoded hex color in static/css/search.css:{}: {trimmed}",
                idx + 1
            );
            rest = after;
        }

        for fn_name in ["rgb(", "rgba(", "hsl(", "hsla("] {
            assert!(
                !lower.contains(fn_name),
                "Theorem 56 AAA Token FAILED: hardcoded {fn_name} color in static/css/search.css:{}: {trimmed}",
                idx + 1
            );
        }
    }

    // 2. Declaration-level scan across all `{ ... }` blocks (catches inline & multi-declaration rules,
    //    whitespace-free `text-align:left`, and negative/fractional off-grid px values).
    for segment in cleaned.split(['{', '}']) {
        for decl in segment.split(';') {
            let trimmed = decl.trim();
            if trimmed.is_empty() || trimmed.starts_with('@') {
                continue;
            }
            if let Some((raw_prop, raw_val)) = trimmed.split_once(':') {
                let prop = raw_prop.trim().to_ascii_lowercase();
                if prop.is_empty()
                    || !prop
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                {
                    continue;
                }
                let val = raw_val.trim().to_ascii_lowercase();

                if prop == "text-align" {
                    assert!(
                        val != "left" && val != "right",
                        "Theorem 56 RTL FAILED: physical text-align '{val}' in static/css/search.css"
                    );
                }

                assert!(
                    !forbidden_physical_props.contains(&prop.as_str()),
                    "Theorem 56 RTL FAILED: physical CSS property '{prop}' in static/css/search.css"
                );

                if prop.starts_with("padding")
                    || prop.starts_with("margin")
                    || prop == "gap"
                    || prop == "row-gap"
                    || prop == "column-gap"
                {
                    for tok in val.split_whitespace() {
                        if let Some(num_str) = tok.strip_suffix("px")
                            && let Ok(px_f) = num_str.parse::<f64>()
                        {
                            let is_int_mult_4 =
                                (px_f.fract().abs() < 1e-9) && ((px_f.round() as i64) % 4 == 0);
                            assert!(
                                is_int_mult_4,
                                "Theorem 56 4pt Grid FAILED: {prop}: {tok} in static/css/search.css is not an integer multiple of 4px"
                            );
                        }
                    }
                }
            }
        }
    }

    // Verify all search/toolbar WCAG contrast pairs directly against tokens.css
    let search_std_pairs = [
        ("--color-amber", "--color-amber-soft", 4.5),
        ("--color-accent", "--color-accent-soft", 4.5),
        ("--color-accent", "--color-canvas", 4.5),
        ("--color-on-accent", "--color-accent", 4.5),
        ("--color-accent-hover", "--color-surface-hover", 4.5),
        ("--color-ink", "--color-accent-soft", 7.0),
        ("--color-ink-secondary", "--color-accent-soft", 4.5),
        ("--color-shield", "--color-shield-soft", 7.0),
        ("--color-shield", "--color-surface-subtle", 4.5),
    ];
    for (fg, bg, min_ratio) in search_std_pairs {
        let r = wcag_contrast_ratio(&std_tokens[fg], &std_tokens[bg]);
        assert!(
            r >= min_ratio,
            "Theorem 56 WCAG Standard FAILED: {fg} on {bg} = {r:.2}:1 < {min_ratio:.2}:1"
        );
    }
    let search_hc_pairs = [
        ("--color-ink", "--color-amber-soft", 7.0),
        ("--color-amber", "--color-amber-soft", 7.0),
        ("--color-accent", "--color-accent-soft", 7.0),
        ("--color-on-accent", "--color-accent", 7.0),
        ("--color-ink", "--color-accent-soft", 7.0),
        ("--color-ink-secondary", "--color-accent-soft", 7.0),
        ("--color-shield", "--color-shield-soft", 7.0),
        ("--color-shield", "--color-surface-subtle", 7.0),
    ];
    for (fg, bg, min_ratio) in search_hc_pairs {
        let r = wcag_contrast_ratio(&hc_tokens[fg], &hc_tokens[bg]);
        assert!(
            r >= min_ratio,
            "Theorem 56 WCAG HC AAA FAILED: {fg} on {bg} = {r:.2}:1 < {min_ratio:.2}:1"
        );
    }

    // Must use Fitts --touch-target, High-Contrast AAA, prefers-contrast, forced-colors, and reduced-motion
    assert!(
        cleaned.contains("var(--touch-target)"),
        "Theorem 55/56 FAILED: search.css must enforce Fitts's Law via var(--touch-target)"
    );
    assert!(
        cleaned.contains("[data-contrast=\"high\"]"),
        "Theorem 56 AAA FAILED: search.css must support High-Contrast AAA mode"
    );
    assert!(
        cleaned.contains("@media (prefers-contrast: more)"),
        "Theorem 56 AAA FAILED: search.css must support @media (prefers-contrast: more)"
    );
    assert!(
        cleaned.contains("@media (forced-colors: active)"),
        "Theorem 56 Forced Colors FAILED: search.css must support @media (forced-colors: active)"
    );
    assert!(
        cleaned.contains("@media (prefers-reduced-motion: reduce)"),
        "Theorem 56 Reduced Motion FAILED: search.css must support @media (prefers-reduced-motion: reduce)"
    );
}

#[test]
fn formal_witness_edit_wish_target_six_locale_translation_quality() {
    let keys = [
        "modal.edit_present.target_hint",
        "modal.edit_present.target_moving_self_hint",
        "modal.edit_present.target_moving_hint",
        "modal.edit_present.target_current_group",
        "toast.present_moved_self",
        "toast.present_moved_person",
        "toast.present_moved_family",
    ];
    let en = parse_locale_file("en");
    for loc in LOCALES {
        let dict = parse_locale_file(loc);
        for key in keys {
            let val = dict
                .get(key)
                .unwrap_or_else(|| panic!("{loc}.js missing required key '{key}'"));
            assert!(!val.trim().is_empty(), "{loc}.js has empty value for '{key}'");
            if loc != "en" {
                assert_ne!(
                    val,
                    &en[key],
                    "{loc}.js left '{key}' untranslated (identical to English)"
                );
            }
            if loc == "ar" {
                assert!(
                    val.chars().any(|c| ('\u{0600}'..='\u{06FF}').contains(&c)),
                    "ar.js key '{key}' must contain genuine Arabic script: {val:?}"
                );
            }
        }
    }
}
