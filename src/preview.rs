use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use laravel::config::Section;
use laravel::mail::{Email, SentMessage, Transport};
use laravel::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::config::{
    MAX_MAIL_PREVIEW_CAPACITY, MIN_MAIL_PREVIEW_CAPACITY, MailKitConfig, is_preview_allowed,
};
use crate::templates::html_escape;

/// Attachment metadata captured for preview in [`PreviewEmail`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewAttachment {
    pub file_name: String,
    pub mime_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_id: Option<String>,
}

/// Captured email record stored in [`PreviewMailbox`] and returned by the `/_mail` JSON API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewEmail {
    pub id: String,
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub reply_to: Vec<String>,
    pub subject: String,
    pub html: Option<String>,
    pub text: Option<String>,
    pub headers: Vec<(String, String)>,
    pub tags: Vec<(String, String)>,
    pub attachments: Vec<PreviewAttachment>,
    pub received_at: i64,
}

impl PreviewEmail {
    /// Converts a rendered Laravel [`Email`] into a serializable [`PreviewEmail`].
    #[must_use]
    pub fn from_email(email: &Email) -> Self {
        Self::from_email_with_fallback_id(email, None)
    }

    fn from_email_with_fallback_id(email: &Email, fallback_id: Option<String>) -> Self {
        let id = if !email.id().trim().is_empty() {
            email.id().to_owned()
        } else {
            fallback_id.unwrap_or_else(|| "preview".to_owned())
        };

        let received_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));

        Self {
            id,
            from: email.from().to_string(),
            to: email.to().iter().map(ToString::to_string).collect(),
            cc: email.cc().iter().map(ToString::to_string).collect(),
            bcc: email.bcc().iter().map(ToString::to_string).collect(),
            reply_to: email.reply_to().iter().map(ToString::to_string).collect(),
            subject: email.subject().to_owned(),
            html: email.html().map(ToOwned::to_owned),
            text: email.text().map(ToOwned::to_owned),
            headers: email.headers().to_vec(),
            tags: email.tags().to_vec(),
            attachments: email
                .attachments()
                .iter()
                .map(|att| PreviewAttachment {
                    file_name: att.file_name().to_owned(),
                    mime_type: att.mime_type().to_owned(),
                    content_id: att.content_id().map(ToOwned::to_owned),
                })
                .collect(),
            received_at,
        }
    }
}

/// Lightweight summary of a [`PreviewEmail`] returned for inbox listings without copying HTML/text bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewEmailSummary {
    pub id: String,
    pub from: String,
    pub to: Vec<String>,
    pub subject: String,
    pub received_at: i64,
    pub has_html: bool,
    pub has_text: bool,
    pub attachment_count: usize,
}

impl From<&PreviewEmail> for PreviewEmailSummary {
    fn from(msg: &PreviewEmail) -> Self {
        Self {
            id: msg.id.clone(),
            from: msg.from.clone(),
            to: msg.to.clone(),
            subject: msg.subject.clone(),
            received_at: msg.received_at,
            has_html: msg.html.is_some(),
            has_text: msg.text.is_some(),
            attachment_count: msg.attachments.len(),
        }
    }
}

/// Bounded in-memory mailbox holding locally previewed emails (newest first).
#[derive(Debug, Clone)]
pub struct PreviewMailbox {
    inner: Arc<RwLock<VecDeque<Arc<PreviewEmail>>>>,
    capacity: usize,
    next_fallback_id: Arc<AtomicU64>,
}

impl PreviewMailbox {
    /// Creates an empty [`PreviewMailbox`] with `capacity` clamped to `1..=1000`.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let bounded = capacity.clamp(MIN_MAIL_PREVIEW_CAPACITY, MAX_MAIL_PREVIEW_CAPACITY);
        Self {
            inner: Arc::new(RwLock::new(VecDeque::with_capacity(bounded.min(128)))),
            capacity: bounded,
            next_fallback_id: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Maximum number of emails retained before evicting the oldest entries.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Records a Laravel [`Email`] at the front of the mailbox, assigning a unique ID if missing
    /// or colliding and evicting oldest entries past capacity.
    pub fn record(&self, email: &Email) -> PreviewEmail {
        let entry = PreviewEmail::from_email_with_fallback_id(email, Some(String::new()));
        let stored = self.insert_unique(entry);
        (*stored).clone()
    }

    /// Records a pre-constructed [`PreviewEmail`] at the front of the mailbox, assigning a unique
    /// ID if empty or colliding with an existing entry.
    pub fn record_preview(&self, message: PreviewEmail) {
        let _ = self.insert_unique(message);
    }

    fn insert_unique(&self, mut message: PreviewEmail) -> Arc<PreviewEmail> {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while message.id.trim().is_empty() || guard.iter().any(|entry| entry.id == message.id) {
            let seq = self.next_fallback_id.fetch_add(1, Ordering::Relaxed);
            message.id = format!("preview-{seq}");
        }
        let arc = Arc::new(message);
        guard.push_front(Arc::clone(&arc));
        while guard.len() > self.capacity {
            guard.pop_back();
        }
        arc
    }

    /// Returns shallow `Arc` handles to all stored emails ordered newest-first without copying bodies.
    #[must_use]
    pub fn list_shared(&self) -> Vec<Arc<PreviewEmail>> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.iter().map(Arc::clone).collect()
    }

    /// Returns lightweight summaries of all stored emails ordered newest-first (excluding bodies).
    #[must_use]
    pub fn list_summaries(&self) -> Vec<PreviewEmailSummary> {
        let snapshot = self.list_shared();
        snapshot
            .iter()
            .map(|msg| PreviewEmailSummary::from(msg.as_ref()))
            .collect()
    }

    /// Returns all stored emails ordered newest-first.
    #[must_use]
    pub fn list(&self) -> Vec<PreviewEmail> {
        self.list_shared()
            .into_iter()
            .map(|arc| (*arc).clone())
            .collect()
    }

    /// Finds a single email by its `id`, returning a shallow `Arc` handle.
    #[must_use]
    pub fn get_shared(&self, id: &str) -> Option<Arc<PreviewEmail>> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.iter().find(|msg| msg.id == id).map(Arc::clone)
    }

    /// Finds a single email by its `id`.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<PreviewEmail> {
        self.get_shared(id).map(|arc| (*arc).clone())
    }

    /// Deletes the email matching `id`, returning `true` if one was removed.
    pub fn delete(&self, id: &str) -> bool {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pos) = guard.iter().position(|msg| msg.id == id) {
            guard.remove(pos);
            true
        } else {
            false
        }
    }

    /// Removes all stored emails, returning the number of messages cleared.
    pub fn clear(&self) -> usize {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = guard.len();
        guard.clear();
        count
    }

    /// Number of emails currently stored.
    #[must_use]
    pub fn len(&self) -> usize {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.len()
    }

    /// Returns `true` when no emails are currently stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Laravel mail [`Transport`] that captures outgoing emails into a [`PreviewMailbox`].
#[derive(Debug, Clone)]
pub struct PreviewTransport {
    mailbox: PreviewMailbox,
}

impl PreviewTransport {
    /// Creates a [`PreviewTransport`] backed by `mailbox`.
    #[must_use]
    pub const fn new(mailbox: PreviewMailbox) -> Self {
        Self { mailbox }
    }

    /// Returns a reference to the backing [`PreviewMailbox`].
    #[must_use]
    pub const fn mailbox(&self) -> &PreviewMailbox {
        &self.mailbox
    }
}

impl Transport for PreviewTransport {
    async fn send(&self, email: &Email) -> laravel::Result<SentMessage> {
        let recorded = self.mailbox.record(email);
        tracing::debug!(
            id = %recorded.id,
            subject = %recorded.subject,
            to = ?recorded.to,
            "Captured email in local preview mailbox"
        );
        Ok(SentMessage::new(format!("preview:{}", recorded.id)))
    }
}

fn ensure_preview_allowed(config: &MailKitConfig) -> laravel::Result<()> {
    if !is_preview_allowed(config, &laravel::config().app.env) {
        return Err(laravel::abort(404));
    }
    Ok(())
}

fn json_no_store<T: Serialize>(value: T) -> Response {
    Json(value)
        .into_response()
        .with_header("cache-control", "private, no-store")
        .with_header("x-content-type-options", "nosniff")
}

#[derive(Serialize)]
struct MessageListResponse<T> {
    count: usize,
    messages: Vec<T>,
}

/// `GET /_mail` — Self-contained HTML preview inbox UI (strictly non-production).
pub async fn handle_inbox_ui(
    config: Section<MailKitConfig>,
    mailbox: Inject<PreviewMailbox>,
) -> laravel::Result<Response> {
    ensure_preview_allowed(&config)?;

    let prefix = config.normalized_preview_path()?;
    let messages = mailbox.list_shared();
    let html = render_inbox_html_refs(&prefix, &messages);

    Ok(Response::new(html)
        .with_header("content-type", "text/html; charset=utf-8")
        .with_header("cache-control", "private, no-store")
        .with_header("x-content-type-options", "nosniff")
        .with_header("x-frame-options", "SAMEORIGIN"))
}

/// `GET /_mail/api/messages` — Lists captured preview messages as JSON.
///
/// Pass `?summary=true` to return lightweight metadata summaries without HTML/text bodies.
pub async fn handle_list_messages(
    config: Section<MailKitConfig>,
    mailbox: Inject<PreviewMailbox>,
    request: Request,
) -> laravel::Result<Response> {
    ensure_preview_allowed(&config)?;
    let summary_only = request
        .uri()
        .query()
        .is_some_and(|q| {
            q.split('&').any(|pair| {
                matches!(
                    pair.split_once('='),
                    Some(("summary", "true" | "1")) | Some(("fields", "summary"))
                )
            })
        });
    if summary_only {
        let messages = mailbox.list_summaries();
        Ok(json_no_store(MessageListResponse {
            count: messages.len(),
            messages,
        }))
    } else {
        let snapshot = mailbox.list_shared();
        let messages: Vec<&PreviewEmail> = snapshot.iter().map(Arc::as_ref).collect();
        Ok(json_no_store(MessageListResponse {
            count: messages.len(),
            messages,
        }))
    }
}

/// `GET /_mail/api/messages/{id}` — Fetches a single captured preview message or `404`.
pub async fn handle_get_message(
    Params(id): Params<String>,
    config: Section<MailKitConfig>,
    mailbox: Inject<PreviewMailbox>,
) -> laravel::Result<Response> {
    ensure_preview_allowed(&config)?;
    let Some(message) = mailbox.get_shared(&id) else {
        return Err(laravel::abort(404));
    };
    Ok(json_no_store(message.as_ref()))
}

fn ensure_same_origin_mutation(request: &Request) -> laravel::Result<()> {
    if let Some(fetch_site) = request.header("sec-fetch-site").map(str::trim)
        && !fetch_site.is_empty()
        && !fetch_site.eq_ignore_ascii_case("same-origin")
        && !fetch_site.eq_ignore_ascii_case("none")
    {
        return Err(laravel::abort_with(
            403,
            "Cross-origin requests to the mail preview API are forbidden.",
        ));
    }

    if let Some(origin) = request
        .header("origin")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if origin.eq_ignore_ascii_case("null") {
            return Err(laravel::abort_with(
                403,
                "Cross-origin requests to the mail preview API are forbidden.",
            ));
        }
        let parsed_origin = url::Url::parse(origin).map_err(|_| {
            laravel::abort_with(
                403,
                "Cross-origin requests to the mail preview API are forbidden.",
            )
        })?;
        let Some(origin_host) = parsed_origin.host_str() else {
            return Err(laravel::abort_with(
                403,
                "Cross-origin requests to the mail preview API are forbidden.",
            ));
        };
        let Some(host_header) = request
            .header("host")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(laravel::abort_with(
                403,
                "Cross-origin requests to the mail preview API are forbidden.",
            ));
        };
        let expected_host_url =
            url::Url::parse(&format!("{}://{host_header}", parsed_origin.scheme())).map_err(
                |_| {
                    laravel::abort_with(
                        403,
                        "Cross-origin requests to the mail preview API are forbidden.",
                    )
                },
            )?;
        let same_host = expected_host_url
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case(origin_host));
        let same_port =
            parsed_origin.port_or_known_default() == expected_host_url.port_or_known_default();
        if !same_host || !same_port {
            return Err(laravel::abort_with(
                403,
                "Cross-origin requests to the mail preview API are forbidden.",
            ));
        }
    }

    Ok(())
}

/// `DELETE /_mail/api/messages` — Clears all captured preview messages.
pub async fn handle_clear_messages(
    config: Section<MailKitConfig>,
    mailbox: Inject<PreviewMailbox>,
    request: Request,
) -> laravel::Result<Response> {
    clear_messages_inner(&config, &mailbox, &request)
}

/// `POST /_mail/api/clear` — Clears all captured preview messages.
pub async fn handle_clear_messages_post(
    config: Section<MailKitConfig>,
    mailbox: Inject<PreviewMailbox>,
    request: Request,
) -> laravel::Result<Response> {
    clear_messages_inner(&config, &mailbox, &request)
}

fn clear_messages_inner(
    config: &MailKitConfig,
    mailbox: &PreviewMailbox,
    request: &Request,
) -> laravel::Result<Response> {
    ensure_preview_allowed(config)?;
    ensure_same_origin_mutation(request)?;
    let cleared = mailbox.clear();
    Ok(json_no_store(json!({ "cleared": cleared })))
}

/// `DELETE /_mail/api/messages/{id}` — Deletes a single preview message or returns `404`.
pub async fn handle_delete_message(
    Params(id): Params<String>,
    config: Section<MailKitConfig>,
    mailbox: Inject<PreviewMailbox>,
    request: Request,
) -> laravel::Result<Response> {
    ensure_preview_allowed(&config)?;
    ensure_same_origin_mutation(&request)?;
    if !mailbox.delete(&id) {
        return Err(laravel::abort(404));
    }
    Ok(json_no_store(json!({
        "deleted": true,
        "id": id,
    })))
}

/// Renders the self-contained `/_mail` inbox UI with strictly escaped initial messages and
/// sandboxed HTML preview iframe.
#[must_use]
pub fn render_inbox_html(base_path: &str, messages: &[PreviewEmail]) -> String {
    let refs: Vec<&PreviewEmail> = messages.iter().collect();
    render_inbox_html_slice(base_path, &refs)
}

fn render_inbox_html_refs(base_path: &str, messages: &[Arc<PreviewEmail>]) -> String {
    let refs: Vec<&PreviewEmail> = messages.iter().map(Arc::as_ref).collect();
    render_inbox_html_slice(base_path, &refs)
}

fn render_inbox_html_slice(base_path: &str, messages: &[&PreviewEmail]) -> String {
    let safe_base_json = serde_json::to_string(base_path)
        .unwrap_or_else(|_| "\"/_mail\"".to_owned())
        .replace("</", "<\\/");
    let safe_base_attr = html_escape(base_path);

    let mut list_items = String::new();
    if messages.is_empty() {
        list_items.push_str(
            r#"<div class="empty-list">No emails captured yet. Send an email using <code>MAIL_MAILER=preview</code> and refresh.</div>"#,
        );
    } else {
        for (idx, msg) in messages.iter().enumerate() {
            let active_cls = if idx == 0 { " active" } else { "" };
            let subject = if msg.subject.is_empty() {
                "(no subject)".to_owned()
            } else {
                html_escape(&msg.subject)
            };
            let to = html_escape(&msg.to.join(", "));
            let id = html_escape(&msg.id);
            let _ = write!(
                list_items,
                r#"<button type="button" class="msg-item{active_cls}" data-id="{id}"><div class="msg-subject">{subject}</div><div class="msg-meta">{to}</div></button>"#
            );
        }
    }

    let initial_preview = if let Some(first) = messages.first() {
        let subject = if first.subject.is_empty() {
            "(no subject)".to_owned()
        } else {
            html_escape(&first.subject)
        };
        let from = html_escape(&first.from);
        let to = html_escape(&first.to.join(", "));
        let cc = html_escape(&first.cc.join(", "));
        let bcc = html_escape(&first.bcc.join(", "));
        let id = html_escape(&first.id);
        let html_srcdoc = html_escape(first.html.as_deref().unwrap_or(""));
        let text_body = html_escape(first.text.as_deref().unwrap_or("(no plain-text body)"));

        let mut meta_rows = format!(
            r#"<div><span class="lbl">From:</span> <span id="meta-from">{from}</span></div><div><span class="lbl">To:</span> <span id="meta-to">{to}</span></div>"#
        );
        if !first.cc.is_empty() {
            let _ = write!(
                meta_rows,
                r#"<div><span class="lbl">CC:</span> <span id="meta-cc">{cc}</span></div>"#
            );
        }
        if !first.bcc.is_empty() {
            let _ = write!(
                meta_rows,
                r#"<div><span class="lbl">BCC:</span> <span id="meta-bcc">{bcc}</span></div>"#
            );
        }

        let mut headers_html = String::new();
        for (k, v) in &first.headers {
            let _ = write!(
                headers_html,
                "<tr><th>{}</th><td>{}</td></tr>",
                html_escape(k),
                html_escape(v)
            );
        }
        if headers_html.is_empty() {
            headers_html.push_str("<tr><td colspan=\"2\">No custom headers.</td></tr>");
        }

        let has_html = first.html.is_some();
        let html_tab_cls = if has_html { " active" } else { "" };
        let text_tab_cls = if has_html { "" } else { " active" };
        let iframe_section = if has_html {
            format!(
                r#"<iframe id="preview-frame" class="preview-frame" sandbox="" srcdoc="{html_srcdoc}" title="Email HTML Preview"></iframe>"#
            )
        } else {
            r#"<iframe id="preview-frame" class="preview-frame hidden" sandbox="" srcdoc="" title="Email HTML Preview"></iframe>"#.to_owned()
        };
        let text_hidden = if has_html { " hidden" } else { "" };

        format!(
            r#"<div class="detail-head">
  <div class="detail-title-row">
    <h2 id="detail-subject">{subject}</h2>
    <button type="button" id="btn-delete" class="btn btn-danger" data-id="{id}">Delete</button>
  </div>
  <div class="detail-meta" id="detail-meta">{meta_rows}</div>
  <div class="tabs">
    <button type="button" class="tab{html_tab_cls}" data-tab="html">HTML</button>
    <button type="button" class="tab{text_tab_cls}" data-tab="text">Plain Text</button>
    <button type="button" class="tab" data-tab="headers">Headers &amp; Metadata</button>
  </div>
</div>
<div class="detail-body">
  {iframe_section}
  <pre id="preview-text" class="preview-text{text_hidden}">{text_body}</pre>
  <div id="preview-headers" class="preview-headers hidden">
    <table class="meta-table"><tbody>{headers_html}</tbody></table>
  </div>
</div>"#
        )
    } else {
        r#"<div class="empty-detail">Select an email from the inbox to preview it.</div>"#
            .to_owned()
    };

    let count = messages.len();

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Mail Preview ({count})</title>
  <style>
    :root {{
      color-scheme: light dark;
      --bg: #f8fafc;
      --surface: #ffffff;
      --border: #e2e8f0;
      --text: #0f172a;
      --muted: #64748b;
      --accent: #111827;
      --accent-fg: #ffffff;
      --hover: #f1f5f9;
      --danger: #dc2626;
    }}
    @media (prefers-color-scheme: dark) {{
      :root {{
        --bg: #0b0f19;
        --surface: #111827;
        --border: #1f2937;
        --text: #f8fafc;
        --muted: #94a3b8;
        --accent: #f8fafc;
        --accent-fg: #0f172a;
        --hover: #1e293b;
        --danger: #ef4444;
      }}
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      height: 100vh;
      display: flex;
      flex-direction: column;
    }}
    header {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 12px 16px;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
      gap: 12px;
    }}
    .brand {{ display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 15px; }}
    .badge {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 12px;
      background: var(--hover);
      color: var(--muted);
      border: 1px solid var(--border);
    }}
    .actions {{ display: flex; gap: 8px; }}
    .btn {{
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      padding: 6px 12px;
      border-radius: 6px;
      font-size: 13px;
      font-weight: 500;
      cursor: pointer;
    }}
    .btn:hover {{ background: var(--hover); }}
    .btn-danger {{ color: var(--danger); border-color: color-mix(in srgb, var(--danger) 40%, var(--border)); }}
    main {{ flex: 1; display: grid; grid-template-columns: 320px 1fr; min-height: 0; }}
    @media (max-width: 768px) {{ main {{ grid-template-columns: 1fr; }} }}
    aside {{
      background: var(--surface);
      border-right: 1px solid var(--border);
      overflow-y: auto;
      display: flex;
      flex-direction: column;
    }}
    .msg-item {{
      width: 100%;
      text-align: left;
      background: transparent;
      border: 0;
      border-bottom: 1px solid var(--border);
      padding: 12px 14px;
      cursor: pointer;
      color: var(--text);
    }}
    .msg-item:hover, .msg-item.active {{ background: var(--hover); }}
    .msg-subject {{ font-weight: 600; font-size: 14px; margin-bottom: 4px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
    .msg-meta {{ font-size: 12px; color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
    .empty-list, .empty-detail {{ padding: 28px; color: var(--muted); font-size: 14px; }}
    section.detail {{ display: flex; flex-direction: column; min-height: 0; background: var(--bg); }}
    .detail-head {{ background: var(--surface); border-bottom: 1px solid var(--border); padding: 16px 20px 0; }}
    .detail-title-row {{ display: flex; align-items: center; justify-content: space-between; gap: 12px; }}
    .detail-title-row h2 {{ margin: 0 0 8px; font-size: 18px; }}
    .detail-meta {{ font-size: 13px; color: var(--muted); display: grid; gap: 4px; margin-bottom: 12px; }}
    .lbl {{ font-weight: 600; color: var(--text); }}
    .tabs {{ display: flex; gap: 4px; }}
    .tab {{
      border: 0;
      border-bottom: 2px solid transparent;
      background: transparent;
      color: var(--muted);
      padding: 8px 12px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
    }}
    .tab.active {{ color: var(--text); border-bottom-color: var(--accent); }}
    .detail-body {{ flex: 1; min-height: 0; display: flex; flex-direction: column; }}
    .preview-frame {{ flex: 1; width: 100%; border: 0; background: #ffffff; }}
    .preview-text {{
      flex: 1;
      margin: 0;
      padding: 20px;
      overflow: auto;
      white-space: pre-wrap;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 13px;
      line-height: 1.5;
    }}
    .preview-headers {{ flex: 1; padding: 20px; overflow: auto; }}
    .meta-table {{ width: 100%; border-collapse: collapse; background: var(--surface); border: 1px solid var(--border); }}
    .meta-table th, .meta-table td {{
      text-align: left;
      padding: 8px 12px;
      border-bottom: 1px solid var(--border);
      font-size: 13px;
      vertical-align: top;
    }}
    .meta-table th {{ width: 220px; color: var(--muted); font-weight: 600; }}
    .error-banner {{
      padding: 10px 16px;
      background: color-mix(in srgb, var(--danger) 12%, var(--surface));
      border-bottom: 1px solid color-mix(in srgb, var(--danger) 40%, var(--border));
      color: var(--danger);
      font-size: 13px;
      font-weight: 500;
    }}
    .hidden {{ display: none !important; }}
  </style>
</head>
<body data-preview-base="{safe_base_attr}">
  <header>
    <div class="brand">
      <span>Local Mail Preview</span>
      <span class="badge" id="msg-count">{count}</span>
    </div>
    <div class="actions">
      <button type="button" class="btn" id="btn-refresh">Refresh</button>
      <button type="button" class="btn btn-danger" id="btn-clear">Clear All</button>
    </div>
  </header>
  <div id="error-banner" class="error-banner hidden" role="alert"></div>
  <main>
    <aside id="msg-list">{list_items}</aside>
    <section class="detail" id="detail-pane">{initial_preview}</section>
  </main>
  <script>
    (function () {{
      const API_BASE = {safe_base_json};
      let messages = [];
      let selectedId = null;
      let selectedMessage = null;
      let activeTab = "html";
      let loadGeneration = 0;
      let detailGeneration = 0;

      const listEl = document.getElementById("msg-list");
      const detailEl = document.getElementById("detail-pane");
      const countEl = document.getElementById("msg-count");
      const errorEl = document.getElementById("error-banner");

      function showError(message) {{
        errorEl.textContent = message || "Mailbox request failed.";
        errorEl.classList.remove("hidden");
      }}

      function clearError() {{
        errorEl.textContent = "";
        errorEl.classList.add("hidden");
      }}

      async function checkedFetch(url, options) {{
        const response = await fetch(url, options);
        if (!response.ok) {{
          throw new Error("Mailbox request failed (HTTP " + response.status + ")");
        }}
        return response;
      }}

      function el(tag, className, text) {{
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
      }}

      function normalizeTabForMessage(msg) {{
        if (!msg) return;
        if (activeTab === "html" && !msg.html && msg.text) {{
          activeTab = "text";
        }} else if (activeTab === "text" && !msg.text && msg.html) {{
          activeTab = "html";
        }}
      }}

      function renderList() {{
        countEl.textContent = String(messages.length);
        document.title = "Mail Preview (" + messages.length + ")";
        listEl.replaceChildren();
        if (messages.length === 0) {{
          listEl.appendChild(el("div", "empty-list", "No emails captured yet."));
          return;
        }}
        for (const msg of messages) {{
          const btn = el("button", "msg-item" + (msg.id === selectedId ? " active" : ""));
          btn.type = "button";
          btn.dataset.id = msg.id;
          btn.appendChild(el("div", "msg-subject", msg.subject || "(no subject)"));
          btn.appendChild(el("div", "msg-meta", (msg.to || []).join(", ")));
          listEl.appendChild(btn);
        }}
      }}

      function addMetaRow(container, label, value) {{
        if (!value) return;
        const row = el("div");
        row.appendChild(el("span", "lbl", label + ": "));
        row.appendChild(document.createTextNode(value));
        container.appendChild(row);
      }}

      function renderDetail(msg) {{
        detailEl.replaceChildren();
        if (!msg) {{
          detailEl.appendChild(el("div", "empty-detail", "Select an email from the inbox to preview it."));
          return;
        }}

        const head = el("div", "detail-head");
        const titleRow = el("div", "detail-title-row");
        titleRow.appendChild(el("h2", "", msg.subject || "(no subject)"));
        const delBtn = el("button", "btn btn-danger", "Delete");
        delBtn.type = "button";
        delBtn.addEventListener("click", async () => {{
          try {{
            await checkedFetch(API_BASE + "/api/messages/" + encodeURIComponent(msg.id), {{ method: "DELETE" }});
            clearError();
            if (selectedId === msg.id) {{
              selectedId = null;
              selectedMessage = null;
            }}
            await loadMessages();
          }} catch (error) {{
            showError(error && error.message ? error.message : "Failed to delete message.");
          }}
        }});
        titleRow.appendChild(delBtn);
        head.appendChild(titleRow);

        const meta = el("div", "detail-meta");
        addMetaRow(meta, "ID", msg.id);
        addMetaRow(meta, "From", msg.from);
        addMetaRow(meta, "To", (msg.to || []).join(", "));
        if (msg.cc && msg.cc.length) addMetaRow(meta, "CC", msg.cc.join(", "));
        if (msg.bcc && msg.bcc.length) addMetaRow(meta, "BCC", msg.bcc.join(", "));
        if (msg.replyTo && msg.replyTo.length) addMetaRow(meta, "Reply-To", msg.replyTo.join(", "));
        head.appendChild(meta);

        const tabs = el("div", "tabs");
        const tabDefs = [
          ["html", "HTML"],
          ["text", "Plain Text"],
          ["headers", "Headers & Metadata"],
        ];

        for (const [key, label] of tabDefs) {{
          const tab = el("button", "tab" + (activeTab === key ? " active" : ""), label);
          tab.type = "button";
          tab.addEventListener("click", () => {{
            activeTab = key;
            renderDetail(msg);
          }});
          tabs.appendChild(tab);
        }}
        head.appendChild(tabs);
        detailEl.appendChild(head);

        const body = el("div", "detail-body");
        if (activeTab === "html") {{
          if (msg.html) {{
            const frame = el("iframe", "preview-frame");
            frame.setAttribute("sandbox", "");
            frame.setAttribute("title", "Email HTML Preview");
            frame.setAttribute("srcdoc", msg.html);
            body.appendChild(frame);
          }} else {{
            body.appendChild(el("div", "empty-detail", "This email has no HTML body."));
          }}
        }} else if (activeTab === "text") {{
          body.appendChild(el("pre", "preview-text", msg.text || "(no plain-text body)"));
        }} else {{
          const wrap = el("div", "preview-headers");
          const table = el("table", "meta-table");
          const tbody = el("tbody");
          const addRow = (k, v) => {{
            const tr = el("tr");
            tr.appendChild(el("th", "", k));
            tr.appendChild(el("td", "", v));
            tbody.appendChild(tr);
          }};
          addRow("Message ID", msg.id);
          addRow("Received At (Unix)", String(msg.receivedAt));
          for (const [k, v] of (msg.headers || [])) addRow("Header: " + k, v);
          for (const [k, v] of (msg.tags || [])) addRow("Tag: " + k, v);
          for (const att of (msg.attachments || [])) {{
            addRow("Attachment", att.fileName + " (" + att.mimeType + ")");
          }}
          table.appendChild(tbody);
          wrap.appendChild(table);
          body.appendChild(wrap);
        }}
        detailEl.appendChild(body);
      }}

      async function selectMessage(id) {{
        selectedId = id;
        if (messages.length) {{
          renderList();
        }}
        if (!id) {{
          selectedMessage = null;
          renderDetail(null);
          return;
        }}
        const gen = ++detailGeneration;
        try {{
          const res = await checkedFetch(API_BASE + "/api/messages/" + encodeURIComponent(id), {{
            headers: {{ "Accept": "application/json" }},
          }});
          const fullMsg = await res.json();
          if (gen !== detailGeneration || selectedId !== id) return;
          clearError();
          selectedMessage = fullMsg;
          normalizeTabForMessage(fullMsg);
          renderDetail(fullMsg);
        }} catch (error) {{
          if (gen !== detailGeneration) return;
          showError(error && error.message ? error.message : "Failed to load message.");
        }}
      }}

      async function loadMessages() {{
        const generation = ++loadGeneration;
        try {{
          const res = await checkedFetch(API_BASE + "/api/messages?summary=true", {{
            headers: {{ "Accept": "application/json" }},
          }});
          const data = await res.json();
          if (generation !== loadGeneration) return;
          clearError();
          messages = data.messages || [];
          const hadSelected = messages.some((m) => m.id === selectedId);
          if (!hadSelected) {{
            selectedId = messages.length ? messages[0].id : null;
            selectedMessage = null;
          }}
          renderList();
          if (!selectedId) {{
            renderDetail(null);
          }} else if (selectedMessage && selectedMessage.id === selectedId) {{
            renderDetail(selectedMessage);
          }} else {{
            await selectMessage(selectedId);
          }}
        }} catch (error) {{
          if (generation !== loadGeneration) return;
          showError(error && error.message ? error.message : "Unable to refresh mailbox.");
        }}
      }}

      listEl.addEventListener("click", (event) => {{
        const btn = event.target.closest(".msg-item");
        if (!btn || !btn.dataset.id) return;
        selectMessage(btn.dataset.id);
      }});

      document.getElementById("btn-refresh").addEventListener("click", loadMessages);
      document.getElementById("btn-clear").addEventListener("click", async () => {{
        try {{
          await checkedFetch(API_BASE + "/api/messages", {{ method: "DELETE" }});
          clearError();
          selectedId = null;
          selectedMessage = null;
          await loadMessages();
        }} catch (error) {{
          showError(error && error.message ? error.message : "Failed to clear mailbox.");
        }}
      }});

      loadMessages();
    }})();
  </script>
</body>
</html>"#
    )
}
