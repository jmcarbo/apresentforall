use crate::domain::entities::{MailEventKind, Present};
use crate::domain::rules::{
    escape_html, format_price_cents_display, sanitize_header_text, validate_http_url,
};
use crate::domain::views::{BudgetSummaryView, BuyingPresentView};

const MAX_SUBJECT_LEN: usize = 160;

/// Rendered email ready for outbound delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedEmail {
    pub subject: String,
    pub html: String,
    pub text: String,
}

fn safe_href(raw_url: &str) -> Option<String> {
    validate_http_url(raw_url, "url")
        .ok()
        .map(|u| escape_html(u.as_str()))
}

fn render_cta_button(label: &str, url: &str) -> String {
    let Some(href) = safe_href(url) else {
        return String::new();
    };
    let safe_label = escape_html(label);
    format!(
        r#"<div style="margin:24px 0 8px 0;">
  <a href="{href}" style="display:inline-block;background-color:#B8421B;color:#FFFFFF;text-decoration:none;font-weight:600;font-size:15px;padding:12px 22px;border-radius:10px;letter-spacing:0.01em;">{safe_label}</a>
</div>"#
    )
}

fn wrap_editorial_html(preheader: &str, eyebrow: &str, heading: &str, body_html: &str, footer_note: &str) -> String {
    let safe_preheader = escape_html(preheader);
    let safe_eyebrow = escape_html(eyebrow);
    let safe_heading = escape_html(heading);
    let safe_footer = escape_html(footer_note);

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>{safe_heading}</title>
</head>
<body style="margin:0;padding:0;background-color:#FAF7F2;color:#1E1B18;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;">
  <div style="display:none;max-height:0;overflow:hidden;opacity:0;color:transparent;">{safe_preheader}</div>
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background-color:#FAF7F2;padding:28px 14px;">
    <tr>
      <td align="center">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:600px;background-color:#FFFFFF;border:1px solid #E8E1D6;border-radius:16px;overflow:hidden;">
          <tr>
            <td style="padding:26px 28px 18px 28px;border-bottom:1px solid #F0EAE0;">
              <div style="font-size:12px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;color:#B8421B;margin-bottom:6px;">{safe_eyebrow}</div>
              <h1 style="margin:0;font-size:22px;line-height:1.3;color:#1E1B18;font-weight:700;">{safe_heading}</h1>
            </td>
          </tr>
          <tr>
            <td style="padding:22px 28px;font-size:15px;line-height:1.6;color:#1E1B18;">
              {body_html}
            </td>
          </tr>
          <tr>
            <td style="padding:16px 28px 22px 28px;background-color:#EEF2F8;border-top:1px solid #DDE5F0;">
              <div style="font-size:12px;line-height:1.5;color:#2C436E;">
                <strong>Surprise Shield™</strong> — {safe_footer}
              </div>
            </td>
          </tr>
        </table>
        <div style="max-width:600px;margin-top:14px;font-size:12px;color:#6E665E;text-align:center;">
          Sent by A Present For All · Manage your notification preferences anytime inside the app.
        </div>
      </td>
    </tr>
  </table>
</body>
</html>"#
    )
}

fn app_base_url(app_public_url: &str) -> String {
    app_public_url.trim().trim_end_matches('/').to_owned()
}

/// 1. Circle invitation email with clickable `/?invite=<code>` link.
pub fn render_circle_invite_email(
    inviter_name: &str,
    group_name: &str,
    group_description: &str,
    invite_code: &str,
    app_public_url: &str,
    recipient_name: Option<&str>,
    note: Option<&str>,
) -> RenderedEmail {
    let base = app_base_url(app_public_url);
    let invite_url = format!("{base}/?invite={}", invite_code.trim());
    let clean_inviter = sanitize_header_text(inviter_name, 120);
    let clean_group = sanitize_header_text(group_name, 120);
    let clean_description = sanitize_header_text(group_description, 500);
    let clean_recipient = recipient_name
        .map(|n| sanitize_header_text(n, 120))
        .filter(|s| !s.is_empty());

    let subject = sanitize_header_text(
        &format!("{clean_inviter} invited you to join \"{clean_group}\" on A Present For All"),
        MAX_SUBJECT_LEN,
    );

    let greeting = match clean_recipient.as_deref() {
        Some(name) => format!("Hi {},", escape_html(name)),
        None => "Hello,".to_owned(),
    };
    let greeting_text = match clean_recipient.as_deref() {
        Some(name) => format!("Hi {name},"),
        None => "Hello,".to_owned(),
    };

    let desc_html = if clean_description.is_empty() {
        String::new()
    } else {
        format!(
            r#"<p style="margin:0 0 14px 0;color:#5C554E;">{}</p>"#,
            escape_html(&clean_description)
        )
    };

    let note_html = match note {
        Some(n) => format!(
            r#"<div style="margin:16px 0;padding:14px 16px;background-color:#FAF7F2;border-left:3px solid #B8421B;border-radius:8px;color:#1E1B18;">
  <div style="font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:#8A5A44;margin-bottom:4px;">Personal note</div>
  <div>{}</div>
</div>"#,
            escape_html(n)
        ),
        None => String::new(),
    };

    let cta = render_cta_button("Join Gift Circle", &invite_url);
    let safe_inviter = escape_html(&clean_inviter);
    let safe_group = escape_html(&clean_group);
    let safe_code = escape_html(invite_code.trim());

    let body_html = format!(
        r#"<p style="margin:0 0 14px 0;">{greeting}</p>
<p style="margin:0 0 14px 0;"><strong>{safe_inviter}</strong> invited you to join the <strong>{safe_group}</strong> gift circle on A Present For All.</p>
{desc_html}
{note_html}
<div style="margin:18px 0;padding:14px 16px;background-color:#FAF7F2;border:1px dashed #D6CBBF;border-radius:10px;text-align:center;">
  <div style="font-size:12px;color:#6E665E;text-transform:uppercase;letter-spacing:0.08em;margin-bottom:4px;">Invite Code</div>
  <div style="font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:20px;font-weight:700;letter-spacing:0.12em;color:#1E1B18;">{safe_code}</div>
</div>
{cta}"#
    );

    let html = wrap_editorial_html(
        &format!("{clean_inviter} invited you to join {clean_group}."),
        "Circle Invitation",
        &format!("You're invited to {clean_group}"),
        &body_html,
        "Your own wishlist stays completely spoiler-free: you will never see who claims or purchases gifts meant for you.",
    );

    let mut text = format!(
        "{greeting_text}\n\n{clean_inviter} invited you to join the \"{clean_group}\" gift circle on A Present For All.\n"
    );
    if !clean_description.is_empty() {
        text.push_str(&format!("\n{clean_description}\n"));
    }
    if let Some(n) = note {
        text.push_str(&format!("\nPersonal note: {n}\n"));
    }
    text.push_str(&format!(
        "\nInvite code: {}\nJoin link: {invite_url}\n\nSurprise Shield: Recipients never see who claims or buys their own gifts.\n",
        invite_code.trim()
    ));

    RenderedEmail {
        subject,
        html,
        text,
    }
}

/// 2. Private shopping list + budget summary email (strictly sent to the buyer's own address).
pub fn render_shopping_list_email(
    buyer_name: &str,
    group_name: &str,
    app_public_url: &str,
    items: &[BuyingPresentView],
    budget: &BudgetSummaryView,
) -> RenderedEmail {
    let base = app_base_url(app_public_url);
    let subject = sanitize_header_text(
        &format!("Your private gift shopping list for \"{group_name}\""),
        MAX_SUBJECT_LEN,
    );
    let currency = &budget.currency;

    let mut items_html = String::new();
    let mut items_text = String::new();

    if items.is_empty() {
        items_html.push_str(
            r#"<p style="margin:0 0 16px 0;color:#5C554E;">You haven't claimed any gifts in this circle yet.</p>"#,
        );
        items_text.push_str("You haven't claimed any gifts in this circle yet.\n");
    } else {
        for item in items {
            let status_label = match &item.shared_purchase {
                _ if item.purchased => "Purchased",
                Some(shared) if shared.is_lead => "You buy for the group",
                Some(_) => "Contributing",
                None => "To buy",
            };
            let status_bg = if item.purchased { "#E6F4EA" } else { "#FEF3E6" };
            let status_fg = if item.purchased { "#1E6F3D" } else { "#9A4A12" };
            let price = |cents: Option<u64>| {
                cents
                    .map(|c| format_price_cents_display(c, currency))
                    .unwrap_or_else(|| "Unpriced".to_owned())
            };
            let price_display = match &item.shared_purchase {
                Some(shared) => format!("Your share: {}", price(shared.my_share_cents)),
                None => price(item.price_cents),
            };
            let subgroup_badge = match item.subgroup_name.as_deref() {
                Some(sg) => format!(
                    r#" <span style="display:inline-block;padding:2px 8px;border-radius:999px;background:#EEF2F8;color:#2C436E;font-size:12px;">{}</span>"#,
                    escape_html(sg)
                ),
                None => String::new(),
            };
            let link_html = safe_href(&item.url)
                .map(|href| {
                    format!(
                        r#"<div style="margin-top:6px;"><a href="{href}" style="color:#B8421B;font-size:13px;text-decoration:underline;">View product link</a></div>"#
                    )
                })
                .unwrap_or_default();

            items_html.push_str(&format!(
                r#"<div style="padding:12px 14px;margin-bottom:10px;border:1px solid #EAE2D7;border-radius:10px;background-color:#FAF7F2;">
  <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
    <strong style="font-size:15px;color:#1E1B18;">{}</strong>
    <span style="display:inline-block;padding:2px 8px;border-radius:999px;background:{status_bg};color:{status_fg};font-size:12px;font-weight:600;">{status_label}</span>
  </div>
  <div style="margin-top:4px;font-size:13px;color:#5C554E;">For: <strong>{}</strong>{subgroup_badge} · {}</div>
  {link_html}
</div>"#,
                escape_html(&item.name),
                escape_html(&item.target_name),
                escape_html(&price_display),
            ));

            let sg_txt = item
                .subgroup_name
                .as_deref()
                .map(|s| format!(" [{s}]"))
                .unwrap_or_default();
            items_text.push_str(&format!(
                "- [{}] {} — for {}{} ({})\n  {}\n",
                status_label, item.name, item.target_name, sg_txt, price_display, item.url
            ));
        }
    }

    let committed_str = format_price_cents_display(budget.total_committed_cents, currency);
    let purchased_str = format_price_cents_display(budget.total_purchased_cents, currency);
    let budget_line_html = match budget.total_budget_cents {
        Some(limit) => {
            let limit_str = format_price_cents_display(limit, currency);
            format!(
                "Committed: <strong>{}</strong> · Purchased: <strong>{}</strong> · Budget cap: <strong>{}</strong>",
                escape_html(&committed_str),
                escape_html(&purchased_str),
                escape_html(&limit_str),
            )
        }
        None => format!(
            "Committed: <strong>{}</strong> · Purchased: <strong>{}</strong>",
            escape_html(&committed_str),
            escape_html(&purchased_str),
        ),
    };

    let mut subgroup_summary_html = String::new();
    let mut subgroup_summary_text = String::new();
    for bucket in &budget.subgroups {
        if bucket.item_count == 0 && bucket.budget_cents.is_none() {
            continue;
        }
        let b_committed = format_price_cents_display(bucket.committed_cents, currency);
        let b_cap = bucket
            .budget_cents
            .map(|c| format!(" / {}", format_price_cents_display(c, currency)))
            .unwrap_or_default();
        subgroup_summary_html.push_str(&format!(
            r#"<li style="margin:4px 0;font-size:13px;color:#5C554E;"><strong>{}</strong>: {}{} ({} item{})</li>"#,
            escape_html(&bucket.subgroup_name),
            escape_html(&b_committed),
            escape_html(&b_cap),
            bucket.item_count,
            if bucket.item_count == 1 { "" } else { "s" }
        ));
        subgroup_summary_text.push_str(&format!(
            "  * {}: {}{} ({} items)\n",
            bucket.subgroup_name, b_committed, b_cap, bucket.item_count
        ));
    }

    let subgroup_block_html = if subgroup_summary_html.is_empty() {
        String::new()
    } else {
        format!(r#"<ul style="margin:10px 0 0 0;padding-left:18px;">{subgroup_summary_html}</ul>"#)
    };

    let cta = render_cta_button("Open My Shopping List", &base);
    let body_html = format!(
        r#"<p style="margin:0 0 14px 0;">Hi {},</p>
<p style="margin:0 0 16px 0;">Here is your private gift shopping checklist for <strong>{}</strong>.</p>
{items_html}
<div style="margin-top:18px;padding:14px 16px;background-color:#FAF7F2;border:1px solid #E8E1D6;border-radius:10px;">
  <div style="font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:#8A5A44;margin-bottom:6px;">Private Budget Summary</div>
  <div style="font-size:14px;color:#1E1B18;">{budget_line_html}</div>
  {subgroup_block_html}
</div>
{cta}"#,
        escape_html(buyer_name),
        escape_html(group_name),
    );

    let html = wrap_editorial_html(
        &format!("Your private shopping checklist for {group_name}."),
        "Private Shopping List",
        &format!("Your Shopping List · {group_name}"),
        &body_html,
        "This checklist was sent exclusively to you. Recipients never see what you have claimed or budgeted.",
    );

    let mut text = format!(
        "Hi {buyer_name},\n\nYour private gift shopping checklist for \"{group_name}\":\n\n{items_text}\nBudget Summary:\n- Committed: {committed_str}\n- Purchased: {purchased_str}\n"
    );
    if let Some(limit) = budget.total_budget_cents {
        text.push_str(&format!(
            "- Budget cap: {}\n",
            format_price_cents_display(limit, currency)
        ));
    }
    if !subgroup_summary_text.is_empty() {
        text.push_str(&format!("By family/group:\n{subgroup_summary_text}"));
    }
    text.push_str(&format!("\nOpen app: {base}\n"));

    RenderedEmail {
        subject,
        html,
        text,
    }
}

/// 3. Organizer wishlist reminder email (strictly ZERO claim/buyer data!).
pub fn render_wishlist_reminder_email(
    organizer_name: &str,
    recipient_name: &str,
    group_name: &str,
    app_public_url: &str,
    note: Option<&str>,
) -> RenderedEmail {
    let base = app_base_url(app_public_url);
    let subject = sanitize_header_text(
        &format!("Friendly reminder: add your wishes to \"{group_name}\""),
        MAX_SUBJECT_LEN,
    );

    let note_html = match note {
        Some(n) => format!(
            r#"<div style="margin:16px 0;padding:14px 16px;background-color:#FAF7F2;border-left:3px solid #B8421B;border-radius:8px;color:#1E1B18;">
  <div style="font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:#8A5A44;margin-bottom:4px;">Note from {}</div>
  <div>{}</div>
</div>"#,
            escape_html(organizer_name),
            escape_html(n),
        ),
        None => String::new(),
    };

    let cta = render_cta_button("Add Your Wishes", &base);
    let body_html = format!(
        r#"<p style="margin:0 0 14px 0;">Hi {},</p>
<p style="margin:0 0 14px 0;"><strong>{}</strong> sent a friendly nudge to add or update your wishlist ideas in <strong>{}</strong> so everyone in the circle has plenty of inspiration.</p>
{note_html}
{cta}"#,
        escape_html(recipient_name),
        escape_html(organizer_name),
        escape_html(group_name),
    );

    let html = wrap_editorial_html(
        &format!("{organizer_name} reminded you to add wishes to {group_name}."),
        "Wishlist Reminder",
        &format!("Share your wishes for {group_name}"),
        &body_html,
        "Your wishlist stays completely blind — surprises stay secret until gift day.",
    );

    let mut text = format!(
        "Hi {recipient_name},\n\n{organizer_name} sent a friendly reminder to add or update your wishes in \"{group_name}\".\n"
    );
    if let Some(n) = note {
        text.push_str(&format!("\nNote from {organizer_name}: {n}\n"));
    }
    text.push_str(&format!("\nOpen app: {base}\n"));

    RenderedEmail {
        subject,
        html,
        text,
    }
}

/// 4. Test email verifying Resend configuration.
pub fn render_test_email(
    user_name: &str,
    provider_name: &str,
    from_address: &str,
    app_public_url: &str,
) -> RenderedEmail {
    let base = app_base_url(app_public_url);
    let subject = sanitize_header_text(
        "A Present For All — Email delivery test succeeded",
        MAX_SUBJECT_LEN,
    );

    let cta = render_cta_button("Return to A Present For All", &base);
    let body_html = format!(
        r#"<p style="margin:0 0 14px 0;">Hi {},</p>
<p style="margin:0 0 14px 0;">Your email integration is configured and working smoothly.</p>
<div style="margin:14px 0;padding:12px 16px;background-color:#FAF7F2;border:1px solid #E8E1D6;border-radius:10px;font-size:13px;color:#5C554E;">
  <div><strong>Provider:</strong> {}</div>
  <div style="margin-top:4px;"><strong>From address:</strong> {}</div>
</div>
{cta}"#,
        escape_html(user_name),
        escape_html(provider_name),
        escape_html(from_address),
    );

    let html = wrap_editorial_html(
        "Email delivery test succeeded.",
        "Email Configuration Test",
        "Email delivery is ready",
        &body_html,
        "All circle notifications follow Surprise Shield privacy guarantees.",
    );

    let text = format!(
        "Hi {user_name},\n\nYour email integration on A Present For All is working.\nProvider: {provider_name}\nFrom: {from_address}\nApp: {base}\n"
    );

    RenderedEmail {
        subject,
        html,
        text,
    }
}

/// 5. Automatic notification to organizer when a new member joins their circle.
pub fn render_member_joined_email(
    organizer_name: &str,
    joined_member_name: &str,
    group_name: &str,
    member_count: usize,
    app_public_url: &str,
) -> RenderedEmail {
    let base = app_base_url(app_public_url);
    let subject = sanitize_header_text(
        &format!("{joined_member_name} joined \"{group_name}\""),
        MAX_SUBJECT_LEN,
    );

    let cta = render_cta_button("View Gift Circle", &base);
    let body_html = format!(
        r#"<p style="margin:0 0 14px 0;">Hi {},</p>
<p style="margin:0 0 14px 0;"><strong>{}</strong> just joined your gift circle <strong>{}</strong>.</p>
<p style="margin:0 0 14px 0;color:#5C554E;">Your circle now has <strong>{member_count}</strong> member{}.</p>
{cta}"#,
        escape_html(organizer_name),
        escape_html(joined_member_name),
        escape_html(group_name),
        if member_count == 1 { "" } else { "s" },
    );

    let html = wrap_editorial_html(
        &format!("{joined_member_name} joined {group_name}."),
        "Circle Update",
        &format!("{joined_member_name} joined {group_name}"),
        &body_html,
        "Every member's own wishlist stays blind to claims and purchases.",
    );

    let text = format!(
        "Hi {organizer_name},\n\n{joined_member_name} just joined your gift circle \"{group_name}\" ({member_count} members total).\n\nOpen app: {base}\n"
    );

    RenderedEmail {
        subject,
        html,
        text,
    }
}

/// 6. Automatic notification to circle peers when a new wish is added.
pub fn render_wish_added_email(
    recipient_name: &str,
    author_name: &str,
    wish_target_name: &str,
    group_name: &str,
    present: &Present,
    currency: &str,
    app_public_url: &str,
) -> RenderedEmail {
    let base = app_base_url(app_public_url);
    let subject = sanitize_header_text(
        &format!("New wish in \"{group_name}\": {}", present.name),
        MAX_SUBJECT_LEN,
    );
    let price_html = present
        .price_cents
        .map(|c| {
            format!(
                r#"<div style="margin-top:6px;font-size:14px;font-weight:600;color:#B8421B;">{}</div>"#,
                escape_html(&format_price_cents_display(c, currency))
            )
        })
        .unwrap_or_default();
    let link_html = safe_href(&present.url)
        .map(|href| {
            format!(
                r#"<div style="margin-top:8px;"><a href="{href}" style="color:#B8421B;font-size:13px;text-decoration:underline;">View item link</a></div>"#
            )
        })
        .unwrap_or_default();

    let cta = render_cta_button("Browse Circle Wishlists", &base);
    let body_html = format!(
        r#"<p style="margin:0 0 14px 0;">Hi {},</p>
<p style="margin:0 0 14px 0;"><strong>{}</strong> added a new wish for <strong>{}</strong> in <strong>{}</strong>:</p>
<div style="margin:14px 0;padding:14px 16px;background-color:#FAF7F2;border:1px solid #E8E1D6;border-radius:10px;">
  <div style="font-size:16px;font-weight:700;color:#1E1B18;">{}</div>
  <div style="margin-top:6px;font-size:14px;color:#5C554E;">{}</div>
  {price_html}
  {link_html}
</div>
{cta}"#,
        escape_html(recipient_name),
        escape_html(author_name),
        escape_html(wish_target_name),
        escape_html(group_name),
        escape_html(&present.name),
        escape_html(&present.description),
    );

    let html = wrap_editorial_html(
        &format!("New wish added in {group_name}: {}", present.name),
        "New Wishlist Idea",
        &format!("New wish for {wish_target_name}"),
        &body_html,
        "You can claim this wish in the app without spoiling the surprise for the recipient.",
    );

    let price_txt = present
        .price_cents
        .map(|c| format!(" ({})", format_price_cents_display(c, currency)))
        .unwrap_or_default();
    let text = format!(
        "Hi {recipient_name},\n\n{author_name} added a new wish for {wish_target_name} in \"{group_name}\":\n- {}{price_txt}\n  {}\n  {}\n\nOpen app: {base}\n",
        present.name, present.description, present.url
    );

    RenderedEmail {
        subject,
        html,
        text,
    }
}

/// 7. Private buyer-only heads-up when a wish they claimed was edited or reassigned.
///
/// When `previous.claimed_by.is_some() && updated.claimed_by.is_none()` (a recipient target
/// change automatically released the claim), renders dedicated reassignment copy that states
/// old recipient -> new recipient and confirms the claim was released (never claiming it is
/// "still active"), and omits any re-claim suggestion if `buyer_is_new_recipient` is `true`.
#[allow(clippy::too_many_arguments)]
pub fn render_claimed_wish_edited_email(
    buyer_name: &str,
    group_name: &str,
    previous_target_name: &str,
    updated_target_name: &str,
    buyer_is_new_recipient: bool,
    previous: &Present,
    updated: &Present,
    currency: &str,
    app_public_url: &str,
) -> RenderedEmail {
    let base = app_base_url(app_public_url);
    let claim_released = previous.claimed_by.is_some() && updated.claimed_by.is_none();

    // A name can contain line breaks or bidi overrides even after validation.
    // Keep each label on one line in the plain-text copy, HTML and preheader.
    let clean_label = |value: &str| sanitize_header_text(value, value.len());
    let buyer_name = clean_label(buyer_name);
    let group_name = clean_label(group_name);
    let previous_target_name = clean_label(previous_target_name);
    let updated_target_name = clean_label(updated_target_name);
    let previous_name = clean_label(&previous.name);
    let updated_name = clean_label(&updated.name);

    let prev_price = previous
        .price_cents
        .map(|c| format_price_cents_display(c, currency))
        .unwrap_or_else(|| "Unpriced".to_owned());
    let new_price = updated
        .price_cents
        .map(|c| format_price_cents_display(c, currency))
        .unwrap_or_else(|| "Unpriced".to_owned());

    let new_link_html = safe_href(&updated.url)
        .map(|href| {
            format!(
                r#"<a href="{href}" style="color:#B8421B;text-decoration:underline;">{}</a>"#,
                escape_html(&updated.url)
            )
        })
        .unwrap_or_else(|| escape_html(&updated.url));

    let cta = render_cta_button("Review My Shopping List", &base);

    if claim_released {
        let subject = sanitize_header_text(
            &format!("Heads-up: a gift you claimed in \"{group_name}\" was reassigned"),
            MAX_SUBJECT_LEN,
        );

        let purchased_note_html = if previous.purchased {
            r#"<p style="margin:0 0 14px 0;padding:10px 12px;background-color:#FFF7ED;border:1px solid #F5D0A9;border-radius:8px;font-size:13px;color:#7C3A00;"><strong>Note:</strong> The lead buyer previously marked this item as purchased. Please review your shopping list and budget.</p>"#
        } else {
            ""
        };
        let purchased_note_text = if previous.purchased {
            "\nNote: The lead buyer previously marked this item as purchased. Please review your shopping list and budget.\n"
        } else {
            ""
        };

        let next_step = if buyer_is_new_recipient {
            "Your claim has been automatically released and removed from your shopping list."
        } else {
            "Your claim has been automatically released so your shopping list and budget stay accurate. If you still want to buy this gift for its new recipient, you can claim it again in the app."
        };
        let body_html = format!(
            r#"<p style="margin:0 0 14px 0;">Hi {},</p>
<p style="margin:0 0 14px 0;">A gift you had claimed for <strong>{}</strong> in <strong>{}</strong> was moved to <strong>{}</strong>. {next_step}</p>
{purchased_note_html}
<div style="margin:14px 0;padding:14px 16px;background-color:#FAF7F2;border:1px solid #E8E1D6;border-radius:10px;font-size:14px;">
  <div style="font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:#8A5A44;margin-bottom:6px;">Before</div>
  <div style="font-size:12px;color:#6E665E;margin-bottom:4px;">For: <strong>{}</strong></div>
  <div><strong>{}</strong> · {}</div>
  <div style="font-size:12px;color:#6E665E;word-break:break-all;margin-top:2px;">{}</div>
  <hr style="border:none;border-top:1px solid #E8E1D6;margin:12px 0;" />
  <div style="font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:#2C436E;margin-bottom:6px;">Updated</div>
  <div style="font-size:12px;color:#2C436E;margin-bottom:4px;">For: <strong>{}</strong></div>
  <div><strong>{}</strong> · {}</div>
  <div style="font-size:12px;word-break:break-all;margin-top:2px;">{new_link_html}</div>
</div>
{cta}"#,
            escape_html(&buyer_name),
            escape_html(&previous_target_name),
            escape_html(&group_name),
            escape_html(&updated_target_name),
            escape_html(&previous_target_name),
            escape_html(&previous_name),
            escape_html(&prev_price),
            escape_html(&previous.url),
            escape_html(&updated_target_name),
            escape_html(&updated_name),
            escape_html(&new_price),
        );

        let html = wrap_editorial_html(
            &format!(
                "A gift you claimed for {previous_target_name} was moved to {updated_target_name} and your claim was released."
            ),
            "Private Buyer Heads-Up",
            "A claimed gift was reassigned",
            &body_html,
            "You received this private notice because you previously claimed the gift.",
        );

        let text = format!(
            "Hi {buyer_name},\n\nA gift you had claimed for {previous_target_name} in \"{group_name}\" was moved to {updated_target_name}. {next_step}\n{purchased_note_text}\nBefore (For: {previous_target_name}): {} ({prev_price}) — {}\nUpdated (For: {updated_target_name}): {} ({new_price}) — {}\n\nOpen app: {base}\n",
            previous_name, previous.url, updated_name, updated.url
        );

        return RenderedEmail {
            subject,
            html,
            text,
        };
    }

    let subject = sanitize_header_text(
        &format!("Heads-up: a gift you claimed in \"{group_name}\" was updated"),
        MAX_SUBJECT_LEN,
    );

    let body_html = format!(
        r#"<p style="margin:0 0 14px 0;">Hi {},</p>
<p style="margin:0 0 14px 0;">A gift you claimed for <strong>{}</strong> in <strong>{}</strong> was updated. Your claim is still active. Check your shopping list and budget for changes.</p>
<div style="margin:14px 0;padding:14px 16px;background-color:#FAF7F2;border:1px solid #E8E1D6;border-radius:10px;font-size:14px;">
  <div style="font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:#8A5A44;margin-bottom:6px;">Before</div>
  <div><strong>{}</strong> · {}</div>
  <div style="font-size:12px;color:#6E665E;word-break:break-all;margin-top:2px;">{}</div>
  <hr style="border:none;border-top:1px solid #E8E1D6;margin:12px 0;" />
  <div style="font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:#2C436E;margin-bottom:6px;">Updated</div>
  <div><strong>{}</strong> · {}</div>
  <div style="font-size:12px;word-break:break-all;margin-top:2px;">{new_link_html}</div>
</div>
{cta}"#,
        escape_html(&buyer_name),
        escape_html(&updated_target_name),
        escape_html(&group_name),
        escape_html(&previous_name),
        escape_html(&prev_price),
        escape_html(&previous.url),
        escape_html(&updated_name),
        escape_html(&new_price),
    );

    let html = wrap_editorial_html(
        &format!("A gift you claimed for {updated_target_name} was edited."),
        "Private Buyer Heads-Up",
        "A claimed gift was updated",
        &body_html,
        "Only buyers receive this notice. The recipient was not notified of the claim.",
    );

    let text = format!(
        "Hi {buyer_name},\n\nA gift you claimed for {updated_target_name} in \"{group_name}\" was updated (your claim remains active):\n\nBefore: {} ({prev_price}) — {}\nUpdated: {} ({new_price}) — {}\n\nOpen app: {base}\n",
        previous_name, previous.url, updated_name, updated.url
    );

    RenderedEmail {
        subject,
        html,
        text,
    }
}

/// 8. Private buyer-only heads-up when a wish they claimed was removed.
pub fn render_claimed_wish_removed_email(
    buyer_name: &str,
    group_name: &str,
    wish_target_name: &str,
    removed: &Present,
    currency: &str,
    app_public_url: &str,
) -> RenderedEmail {
    let base = app_base_url(app_public_url);
    let subject = sanitize_header_text(
        &format!("Heads-up: a gift you claimed in \"{group_name}\" was removed"),
        MAX_SUBJECT_LEN,
    );
    let price_str = removed
        .price_cents
        .map(|c| format!(" · {}", format_price_cents_display(c, currency)))
        .unwrap_or_default();

    let cta = render_cta_button("See Other Wishes", &base);
    let body_html = format!(
        r#"<p style="margin:0 0 14px 0;">Hi {},</p>
<p style="margin:0 0 14px 0;">The wish you had claimed for <strong>{}</strong> in <strong>{}</strong> was removed from the wishlist:</p>
<div style="margin:14px 0;padding:14px 16px;background-color:#FAF7F2;border:1px solid #E8E1D6;border-radius:10px;font-size:14px;">
  <div><strong>{}</strong>{}</div>
  <div style="margin-top:4px;font-size:13px;color:#5C554E;">{}</div>
</div>
<p style="margin:0 0 14px 0;color:#5C554E;">You can pick another idea from their wishlist anytime.</p>
{cta}"#,
        escape_html(buyer_name),
        escape_html(wish_target_name),
        escape_html(group_name),
        escape_html(&removed.name),
        escape_html(&price_str),
        escape_html(&removed.description),
    );

    let html = wrap_editorial_html(
        &format!("A gift you claimed for {wish_target_name} was removed."),
        "Private Buyer Heads-Up",
        "A claimed gift was removed",
        &body_html,
        "Only buyers receive this notice. The recipient was not notified of the claim.",
    );

    let text = format!(
        "Hi {buyer_name},\n\nThe wish you had claimed for {wish_target_name} in \"{group_name}\" was removed:\n- {}{price_str}\n\nBrowse other wishes: {base}\n",
        removed.name
    );

    RenderedEmail {
        subject,
        html,
        text,
    }
}

/// 9. Notification to non-recipient peers when a previously claimed wish becomes open again.
pub fn render_claim_released_email(
    peer_name: &str,
    group_name: &str,
    wish_target_name: &str,
    present: &Present,
    currency: &str,
    app_public_url: &str,
) -> RenderedEmail {
    let base = app_base_url(app_public_url);
    let subject = sanitize_header_text(
        &format!("Wish available again in \"{group_name}\": {}", present.name),
        MAX_SUBJECT_LEN,
    );
    let price_str = present
        .price_cents
        .map(|c| format!(" · {}", format_price_cents_display(c, currency)))
        .unwrap_or_default();

    let cta = render_cta_button("View Open Wish", &base);
    let body_html = format!(
        r#"<p style="margin:0 0 14px 0;">Hi {},</p>
<p style="margin:0 0 14px 0;">A wish for <strong>{}</strong> in <strong>{}</strong> is available to claim again:</p>
<div style="margin:14px 0;padding:14px 16px;background-color:#FAF7F2;border:1px solid #E8E1D6;border-radius:10px;font-size:14px;">
  <div><strong>{}</strong>{}</div>
  <div style="margin-top:4px;font-size:13px;color:#5C554E;">{}</div>
</div>
{cta}"#,
        escape_html(peer_name),
        escape_html(wish_target_name),
        escape_html(group_name),
        escape_html(&present.name),
        escape_html(&price_str),
        escape_html(&present.description),
    );

    let html = wrap_editorial_html(
        &format!("{} for {wish_target_name} is open to claim again.", present.name),
        "Gift Coordination",
        &format!("Open wish for {wish_target_name}"),
        &body_html,
        "Only non-recipient circle members receive availability alerts — recipients never see claim changes.",
    );

    let text = format!(
        "Hi {peer_name},\n\nA wish for {wish_target_name} in \"{group_name}\" is available to claim again:\n- {}{price_str}\n\nOpen app: {base}\n",
        present.name
    );

    RenderedEmail {
        subject,
        html,
        text,
    }
}

/// 10. Polite circle closure notice when an organizer deletes a group (ZERO claim/buyer/purchase info!).
pub fn render_group_deleted_email(
    member_name: &str,
    organizer_name: &str,
    group_name: &str,
    app_public_url: &str,
) -> RenderedEmail {
    let base = app_base_url(app_public_url);
    let subject = sanitize_header_text(
        &format!("Gift circle \"{group_name}\" has been closed"),
        MAX_SUBJECT_LEN,
    );

    let cta = render_cta_button("Open A Present For All", &base);
    let body_html = format!(
        r#"<p style="margin:0 0 14px 0;">Hi {},</p>
<p style="margin:0 0 14px 0;"><strong>{}</strong> has closed and removed the <strong>{}</strong> gift circle on A Present For All.</p>
<p style="margin:0 0 14px 0;color:#5C554E;">All wishlists and notes from this circle have been permanently removed.</p>
{cta}"#,
        escape_html(member_name),
        escape_html(organizer_name),
        escape_html(group_name),
    );

    let html = wrap_editorial_html(
        &format!("{organizer_name} closed the {group_name} gift circle."),
        "Circle Closed",
        &format!("\"{group_name}\" has been closed"),
        &body_html,
        "All circle records were removed cleanly without revealing private gift surprises.",
    );

    let text = format!(
        "Hi {member_name},\n\n{organizer_name} has closed and removed the \"{group_name}\" gift circle on A Present For All.\nAll wishlists and notes from this circle have been permanently removed.\n\nOpen app: {base}\n"
    );

    RenderedEmail {
        subject,
        html,
        text,
    }
}

/// A count of eligible events for one member in one circle. Keep the payload
/// independent of wish contents, shopping details and other members' identities.
pub fn render_grouped_email(
    recipient_name: &str,
    group_name: &str,
    kind: MailEventKind,
    count: usize,
    app_public_url: &str,
) -> RenderedEmail {
    let (singular, plural, action) = match kind {
        MailEventKind::WishAdded => (
            "new wish",
            "new wishes",
            "Browse the latest ideas on your circle’s wishlists.",
        ),
        MailEventKind::MemberJoined => (
            "new member",
            "new members",
            "See who joined your circle and explore their wishlists.",
        ),
        MailEventKind::ClaimReleased => (
            "claim released",
            "claims released",
            "Check the wishlists to see which gifts are still available.",
        ),
        MailEventKind::ClaimedWishEdited => (
            "edit to a wish you claimed",
            "edits to wishes you claimed",
            "Review your shopping list and budget before buying.",
        ),
        MailEventKind::ClaimedWishRemoved => (
            "claimed wish removed",
            "claimed wishes removed",
            "Review your shopping list before choosing another gift.",
        ),
        _ => ("update", "updates", "Open your circle to catch up."),
    };
    let heading = format!("{count} {}", if count == 1 { singular } else { plural });
    let recipient = sanitize_header_text(recipient_name, 120);
    let circle = sanitize_header_text(group_name, 120);
    let subject = sanitize_header_text(&format!("{heading} in \"{circle}\""), MAX_SUBJECT_LEN);
    let base = app_base_url(app_public_url);
    let cta = render_cta_button("View Gift Circle", &base);
    let body_html = format!(
        r#"<p style="margin:0 0 14px 0;">Hi {},</p>
<p style="margin:0;">{action}</p>
{cta}"#,
        escape_html(&recipient),
    );
    let footer = "Gift details stay in the app. This summary only includes updates visible to you.";
    let html = wrap_editorial_html(
        action,
        "Circle summary",
        &format!("{heading} in {circle}"),
        &body_html,
        footer,
    );
    let mut text = format!("Hi {recipient},\n\n{heading} in \"{circle}\". {action}\n");
    if let Ok(url) = validate_http_url(&base, "url") {
        text.push_str(&format!("\nView gift circle: {url}\n"));
    }
    text.push_str(&format!("\nSurprise Shield: {footer}\n"));
    RenderedEmail {
        subject,
        html,
        text,
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;
    use crate::domain::entities::BudgetStatus;
    use crate::domain::ids::{GroupId, PresentId, UserId};
    use crate::domain::views::{SharedBuyerView, SharedPurchaseView, UnassignedSpendView};

    fn sample_present() -> Present {
        let now = Utc::now();
        Present {
            id: PresentId::new("prs_1"),
            group_id: GroupId::new("grp_1"),
            recipient_id: UserId::new("usr_alice"),
            recipient_target: None,
            created_by: Some(UserId::new("usr_alice")),
            name: "Cast Iron <Dutch> Oven".to_owned(),
            description: "6qt enameled pot".to_owned(),
            url: "https://shop.example.com/pot".to_owned(),
            image_url: None,
            price_cents: Some(6800),
            claimed_by: None,
            co_buyers: None,
            claimed_at: None,
            purchased: false,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn grouped_email_counts_events_in_both_bodies_and_the_subject() {
        for (kind, expected) in [
            (MailEventKind::WishAdded, "3 new wishes"),
            (MailEventKind::MemberJoined, "3 new members"),
            (MailEventKind::ClaimReleased, "3 claims released"),
            (
                MailEventKind::ClaimedWishEdited,
                "3 edits to wishes you claimed",
            ),
            (MailEventKind::ClaimedWishRemoved, "3 claimed wishes removed"),
        ] {
            let mail = render_grouped_email("Bob", "Winter", kind, 3, "https://gifts.example.com/");
            for part in [&mail.subject, &mail.html, &mail.text] {
                assert!(part.contains(expected));
                assert!(part.contains("Winter"));
            }
            for part in [&mail.html, &mail.text] {
                assert!(part.contains("https://gifts.example.com/"));
                assert!(part.contains("Surprise Shield"));
            }
        }
    }

    #[test]
    fn grouped_email_escapes_names_and_omits_invalid_links() {
        let mail = render_grouped_email(
            "Bob <script>",
            "Winter\r\n\u{202E}<img>",
            MailEventKind::WishAdded,
            1,
            "javascript:alert(1)",
        );
        assert_eq!(mail.subject, "1 new wish in \"Winter <img>\"");
        assert!(mail.html.contains("Bob &lt;script&gt;"));
        assert!(mail.html.contains("Winter &lt;img&gt;"));
        for part in [&mail.html, &mail.text] {
            assert!(!part.contains("javascript:"));
            assert!(!part.contains(['\r', '\u{202E}']));
        }
    }

    #[test]
    fn invite_template_escapes_xss_and_builds_invite_link() {
        let rendered = render_circle_invite_email(
            "Alice <script>alert(1)</script>",
            "Holiday\r\nBcc: evil@x.com Circle",
            "Warm <img src=x onerror=alert(1)> gathering",
            "GIFT-ABCD-EFGH",
            "https://gifts.example.com/",
            Some("Bob <b>"),
            Some("Bring <script>cheer</script>!"),
        );

        assert!(!rendered.subject.contains('\r'));
        assert!(!rendered.subject.contains('\n'));
        assert!(!rendered.html.contains("<script>"));
        assert!(!rendered.html.contains("<img src=x"));
        assert!(rendered.html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(rendered.html.contains("https://gifts.example.com/?invite=GIFT-ABCD-EFGH"));
        assert!(rendered.text.contains("https://gifts.example.com/?invite=GIFT-ABCD-EFGH"));
    }

    #[test]
    fn wishlist_reminder_and_group_deleted_contain_zero_claim_or_buyer_terms() {
        let reminder = render_wishlist_reminder_email(
            "Alice",
            "Bob",
            "Winter Circle",
            "https://gifts.example.com",
            Some("Add two ideas!"),
        );
        for haystack in [&reminder.subject, &reminder.html, &reminder.text] {
            let lower = haystack.to_ascii_lowercase();
            assert!(!lower.contains("claimed"));
            assert!(!lower.contains("buyer"));
            assert!(!lower.contains("purchased"));
        }

        let deleted = render_group_deleted_email(
            "Bob",
            "Alice",
            "Winter Circle",
            "https://gifts.example.com",
        );
        for haystack in [&deleted.subject, &deleted.html, &deleted.text] {
            let lower = haystack.to_ascii_lowercase();
            assert!(!lower.contains("claimed"));
            assert!(!lower.contains("buyer"));
            assert!(!lower.contains("purchased"));
        }
    }

    #[test]
    fn shopping_list_and_present_templates_render_formatted_prices() {
        let now = Utc::now();
        let present = sample_present();
        let buying = vec![BuyingPresentView {
            id: present.id.clone(),
            group_id: present.group_id.clone(),
            recipient_id: present.recipient_id.clone(),
            recipient_name: "Alice".to_owned(),
            recipient_avatar_url: None,
            target_kind: "account_user".to_owned(),
            target_id: "usr_alice".to_owned(),
            target_name: "Alice".to_owned(),
            subgroup_id: None,
            subgroup_name: Some("Smith Family".to_owned()),
            name: present.name.clone(),
            description: present.description.clone(),
            url: present.url.clone(),
            image_url: None,
            price_cents: Some(6800),
            purchased: true,
            shared_purchase: None,
            claimed_at: now,
        }];
        let budget = BudgetSummaryView {
            group_id: GroupId::new("grp_1"),
            currency: "EUR".to_owned(),
            total_budget_cents: Some(10000),
            total_committed_cents: 6800,
            total_purchased_cents: 6800,
            total_remaining_cents: Some(3200),
            total_status: BudgetStatus::Under,
            total_item_count: 1,
            unpriced_item_count: 0,
            subgroups: Vec::new(),
            unassigned: UnassignedSpendView {
                committed_cents: 6800,
                purchased_cents: 6800,
                item_count: 1,
                unpriced_item_count: 0,
            },
            updated_at: Some(now),
        };

        let list = render_shopping_list_email(
            "Bob",
            "Holiday",
            "https://gifts.example.com",
            &buying,
            &budget,
        );
        assert!(list.html.contains("€68.00"));
        assert!(list.html.contains("€100.00"));
        assert!(list.html.contains("Smith Family"));
        assert!(list.html.contains("Cast Iron &lt;Dutch&gt; Oven"));

        let mut shared = buying[0].clone();
        shared.purchased = false;
        shared.price_cents = Some(13_601);
        shared.shared_purchase = Some(SharedPurchaseView {
            buyers: vec![
                SharedBuyerView {
                    id: UserId::new("usr_carol"),
                    name: "Carol".to_owned(),
                    share_cents: Some(6801),
                },
                SharedBuyerView {
                    id: UserId::new("usr_bob"),
                    name: "Bob".to_owned(),
                    share_cents: Some(6800),
                },
            ],
            is_lead: false,
            my_share_cents: Some(6800),
        });
        let contribution = render_shopping_list_email(
            "Bob",
            "Holiday",
            "https://gifts.example.com",
            &[shared],
            &budget,
        );
        for body in [&contribution.html, &contribution.text] {
            assert!(body.contains("Contributing"));
            assert!(body.contains("Your share: €68.00"));
            assert!(!body.contains("€136.01"));
            assert!(!body.contains("Carol"));
            assert!(!body.contains("€68.01"));
        }

        let mut updated = present.clone();
        updated.name = "Cast Iron Oven 7qt".to_owned();
        updated.price_cents = Some(7500);
        let edited = render_claimed_wish_edited_email(
            "Bob",
            "Holiday",
            "Alice",
            "Alice",
            false,
            &present,
            &updated,
            "EUR",
            "https://gifts.example.com",
        );
        assert!(edited.html.contains("€68.00"));
        assert!(edited.html.contains("€75.00"));
        assert!(edited.html.contains("Your claim is still active"));
        assert!(edited.text.contains("Cast Iron Oven 7qt"));

        // Reassigned wish releases claim -> never says "still active", shows old & new recipient,
        // includes purchased note when previously marked purchased, and escapes XSS.
        let mut prev_claimed = present.clone();
        prev_claimed.claimed_by = Some(UserId::new("u_bob"));
        prev_claimed.purchased = true;
        let mut moved = prev_claimed.clone();
        moved.claimed_by = None;
        moved.claimed_at = None;
        moved.purchased = false;
        moved.name = "Cast\r\nIron\u{202E} Oven".to_owned();
        let reassigned = render_claimed_wish_edited_email(
            "Bob",
            "Holiday",
            "Alice <script>alert(1)</script>",
            "Leo\u{2066} Rivera",
            false,
            &prev_claimed,
            &moved,
            "EUR",
            "https://gifts.example.com",
        );
        assert!(reassigned.subject.contains("was reassigned"));
        assert!(!reassigned.html.contains("still active"));
        assert!(!reassigned.text.contains("remains active"));
        assert!(reassigned.html.contains("automatically released"));
        assert!(reassigned.html.contains("previously marked this item as purchased"));
        for body in [&reassigned.html, &reassigned.text] {
            assert!(body.contains("Leo Rivera"));
            assert!(body.contains("Cast Iron Oven"));
            assert!(!body.contains(['\r', '\u{2066}', '\u{202E}']));
        }
        assert!(!reassigned.html.contains("<script>alert(1)</script>"));
        assert!(reassigned.html.contains("claim it again"));

        // When buyer becomes the new recipient, omit the "claim it again" suggestion.
        let moved_to_buyer = render_claimed_wish_edited_email(
            "Bob",
            "Holiday",
            "Alice",
            "Bob",
            true,
            &prev_claimed,
            &moved,
            "EUR",
            "https://gifts.example.com",
        );
        assert!(moved_to_buyer.html.contains("automatically released"));
        assert!(!moved_to_buyer.html.contains("claim it again"));
        assert!(!moved_to_buyer.text.contains("claim it again"));
    }
}
