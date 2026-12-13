use std::fmt::{self, Write as _};

use laravel::config::Config;
use laravel::context::Context;
use laravel::mail::{Mailable, Message};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::config::{DEFAULT_MAIL_BRAND_ACCENT_COLOR, MailKitConfig};
use crate::error::MailKitError;

/// Escapes HTML special characters (`&`, `<`, `>`, `"`, `'`) to prevent XSS and markup injection.
#[must_use]
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Validates that `raw` is a safe `http://` or `https://` URL (rejecting `javascript:`, `data:`,
/// control characters, or missing hosts).
///
/// # Errors
///
/// Returns [`MailKitError::InvalidTemplateUrl`] when the URL is empty, malformed, or uses a
/// non-HTTP(S) scheme.
pub fn validate_http_url(raw: &str, label: &str) -> Result<String, MailKitError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(MailKitError::InvalidTemplateUrl(format!(
            "{label} must not be empty."
        )));
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(MailKitError::InvalidTemplateUrl(format!(
            "{label} must not contain control characters or whitespace."
        )));
    }

    let parsed = Url::parse(trimmed)
        .map_err(|err| MailKitError::InvalidTemplateUrl(format!("Invalid {label}: {err}")))?;

    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(MailKitError::InvalidTemplateUrl(format!(
                "{label} scheme '{other}' is not allowed; only http:// and https:// URLs are permitted."
            )));
        }
    }

    if !parsed.has_host() {
        return Err(MailKitError::InvalidTemplateUrl(format!(
            "{label} must include a host."
        )));
    }

    Ok(parsed.as_str().to_owned())
}

/// Validates a CSS hex color (`#RGB`, `#RRGGBB`, or `#RRGGBBAA`) so arbitrary CSS cannot be
/// injected into inline email styles.
///
/// # Errors
///
/// Returns [`MailKitError::InvalidBrand`] if `raw` is not a valid hex color.
pub fn validate_accent_color(raw: &str) -> Result<String, MailKitError> {
    let trimmed = raw.trim();
    let Some(hex) = trimmed.strip_prefix('#') else {
        return Err(MailKitError::InvalidBrand(format!(
            "Invalid brand accent color '{trimmed}'; expected a hex color like #111827."
        )));
    };
    if !matches!(hex.len(), 3 | 6 | 8) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(MailKitError::InvalidBrand(format!(
            "Invalid brand accent color '{trimmed}'; expected #RGB, #RRGGBB, or #RRGGBBAA."
        )));
    }
    Ok(trimmed.to_owned())
}

fn validate_support_email(raw: &str) -> Result<String, MailKitError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 254
        || trimmed.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(
                    b,
                    b'<' | b'>'
                        | b'"'
                        | b'\''
                        | b':'
                        | b'?'
                        | b'#'
                        | b'&'
                        | b'%'
                        | b','
                        | b';'
                        | b'/'
                        | b'\\'
                )
        })
    {
        return Err(MailKitError::InvalidBrand(format!(
            "Invalid support email '{trimmed}'."
        )));
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return Err(MailKitError::InvalidBrand(format!(
            "Invalid support email '{trimmed}'; missing '@'."
        )));
    };
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || trimmed.parse::<lettre::Address>().is_err()
    {
        return Err(MailKitError::InvalidBrand(format!(
            "Invalid support email '{trimmed}'."
        )));
    }
    Ok(trimmed.to_owned())
}

fn sanitize_subject_line(input: &str) -> String {
    input
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Reusable brand identity applied when rendering transactional HTML and plain-text emails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MailBrand {
    pub name: String,
    pub accent_color: String,
    pub logo_url: Option<String>,
    pub support_email: Option<String>,
    pub app_url: Option<String>,
    pub footer_text: Option<String>,
}

impl Default for MailBrand {
    fn default() -> Self {
        Self {
            name: "App".to_owned(),
            accent_color: DEFAULT_MAIL_BRAND_ACCENT_COLOR.to_owned(),
            logo_url: None,
            support_email: None,
            app_url: None,
            footer_text: None,
        }
    }
}

impl MailBrand {
    /// Creates a new [`MailBrand`] with the given display name and default accent color (`#111827`).
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ..Self::default()
        }
    }

    /// Sets the brand accent hex color (e.g. `"#4f46e5"`).
    #[must_use]
    pub fn accent_color(mut self, color: impl Into<String>) -> Self {
        self.accent_color = color.into();
        self
    }

    /// Sets an optional `http://` or `https://` brand logo image URL.
    #[must_use]
    pub fn logo_url(mut self, url: impl Into<String>) -> Self {
        self.logo_url = Some(url.into());
        self
    }

    /// Sets an optional support email address shown in the email footer.
    #[must_use]
    pub fn support_email(mut self, email: impl Into<String>) -> Self {
        self.support_email = Some(email.into());
        self
    }

    /// Sets an optional `http://` or `https://` application URL shown in the header/footer.
    #[must_use]
    pub fn app_url(mut self, url: impl Into<String>) -> Self {
        self.app_url = Some(url.into());
        self
    }

    /// Sets optional custom footer copy shown at the bottom of every rendered email.
    #[must_use]
    pub fn footer_text(mut self, text: impl Into<String>) -> Self {
        self.footer_text = Some(text.into());
        self
    }

    /// Builds a [`MailBrand`] from the active Laravel [`Config`], reading [`MailKitConfig`] with
    /// fallbacks to `config.app.name`, `config.app.url`, and `config.mail.logo`.
    #[must_use]
    pub fn from_laravel_config(config: &Config) -> Self {
        let kit = config.get::<MailKitConfig>();
        let default_kit = MailKitConfig::default();
        let kit = kit.unwrap_or(&default_kit);

        let name = if !kit.brand_name.trim().is_empty() {
            kit.brand_name.trim().to_owned()
        } else if !config.app.name.trim().is_empty() {
            config.app.name.trim().to_owned()
        } else {
            "App".to_owned()
        };

        let accent_color = if !kit.brand_accent_color.trim().is_empty() {
            kit.brand_accent_color.trim().to_owned()
        } else {
            DEFAULT_MAIL_BRAND_ACCENT_COLOR.to_owned()
        };

        let logo_url = non_empty_opt(kit.brand_logo_url.as_deref())
            .or_else(|| non_empty_opt(config.mail.logo.as_deref()));
        let support_email = non_empty_opt(kit.brand_support_email.as_deref());
        let app_url = non_empty_opt(kit.brand_app_url.as_deref())
            .or_else(|| non_empty_opt(Some(config.app.url.as_str())));

        Self {
            name,
            accent_color,
            logo_url,
            support_email,
            app_url,
            footer_text: None,
        }
    }

    /// Validates all styling and URL fields on this [`MailBrand`].
    ///
    /// # Errors
    ///
    /// Returns [`MailKitError::InvalidBrand`] or [`MailKitError::InvalidTemplateUrl`] if the
    /// accent color, logo URL, app URL, or support email is unsafe or malformed.
    pub fn validate(&self) -> Result<ValidatedBrand, MailKitError> {
        let name = if self.name.trim().is_empty() {
            "App".to_owned()
        } else {
            self.name.trim().to_owned()
        };
        let accent_color = validate_accent_color(&self.accent_color)?;
        let logo_url = match self.logo_url.as_deref().map(str::trim) {
            Some(url) if !url.is_empty() => Some(validate_http_url(url, "logo_url")?),
            _ => None,
        };
        let app_url = match self.app_url.as_deref().map(str::trim) {
            Some(url) if !url.is_empty() => Some(validate_http_url(url, "app_url")?),
            _ => None,
        };
        let support_email = match self.support_email.as_deref().map(str::trim) {
            Some(email) if !email.is_empty() => Some(validate_support_email(email)?),
            _ => None,
        };
        let footer_text = self
            .footer_text
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        Ok(ValidatedBrand {
            name,
            accent_color,
            logo_url,
            support_email,
            app_url,
            footer_text,
        })
    }
}

/// Validated, normalized brand properties produced by [`MailBrand::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedBrand {
    pub name: String,
    pub accent_color: String,
    pub logo_url: Option<String>,
    pub support_email: Option<String>,
    pub app_url: Option<String>,
    pub footer_text: Option<String>,
}

fn non_empty_opt(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

/// Rendered transactional email ready to inspect or convert into a [`laravel::mail::Message`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedEmail {
    pub subject: String,
    pub html: String,
    pub text: String,
}

impl RenderedEmail {
    /// Consumes this rendered email and returns a [`Message`] with subject, HTML, and plain text.
    pub fn into_message(self) -> Message {
        Message::new()
            .subject(self.subject)
            .html(self.html)
            .text(self.text)
    }

    /// Borrows this rendered email and builds a [`Message`] with subject, HTML, and plain text.
    pub fn to_message(&self) -> Message {
        Message::new()
            .subject(&self.subject)
            .html(&self.html)
            .text(&self.text)
    }
}

impl From<RenderedEmail> for Message {
    fn from(rendered: RenderedEmail) -> Self {
        rendered.into_message()
    }
}

fn resolve_brand(override_brand: Option<&MailBrand>) -> MailBrand {
    if let Some(brand) = override_brand {
        return brand.clone();
    }
    if Context::current().is_some() {
        return MailBrand::from_laravel_config(&laravel::config());
    }
    MailBrand::default()
}

fn render_cta_button(label: &str, url: &str, accent_color: &str) -> String {
    let escaped_label = html_escape(label);
    let escaped_url = html_escape(url);
    format!(
        r#"<div style="margin:28px 0;text-align:center;"><a href="{escaped_url}" style="display:inline-block;background-color:{accent_color};color:#ffffff;font-size:14px;font-weight:600;line-height:1;padding:14px 26px;border-radius:8px;text-decoration:none;">{escaped_label}</a></div>"#
    )
}

fn render_fallback_url_block(url: &str) -> String {
    let escaped_url = html_escape(url);
    format!(
        r#"<p style="margin:20px 0 6px;font-size:13px;line-height:20px;color:#525f7f;">If you cannot click the link, please copy and paste this URL into your browser:</p><p style="margin:0 0 20px;font-size:13px;line-height:20px;color:#525f7f;word-break:break-all;"><a href="{escaped_url}" style="color:#525f7f;text-decoration:underline;">{escaped_url}</a></p>"#
    )
}

fn render_layout(
    brand: &ValidatedBrand,
    preheader: &str,
    heading_html: &str,
    body_html: &str,
    safety_note_html: Option<&str>,
) -> String {
    let escaped_brand = html_escape(&brand.name);
    let escaped_preheader = html_escape(preheader);

    let header_inner = if let Some(ref logo_url) = brand.logo_url {
        let escaped_logo = html_escape(logo_url);
        let img = format!(
            r#"<img src="{escaped_logo}" alt="{escaped_brand}" style="max-height:40px;max-width:180px;display:inline-block;border:0;" />"#
        );
        if let Some(ref app_url) = brand.app_url {
            format!(
                r#"<a href="{}" style="text-decoration:none;">{img}</a>"#,
                html_escape(app_url)
            )
        } else {
            img
        }
    } else if let Some(ref app_url) = brand.app_url {
        format!(
            r#"<a href="{}" style="color:#111827;font-size:18px;font-weight:700;text-decoration:none;">{escaped_brand}</a>"#,
            html_escape(app_url)
        )
    } else {
        format!(
            r#"<span style="color:#111827;font-size:18px;font-weight:700;">{escaped_brand}</span>"#
        )
    };

    let mut footer_parts = Vec::new();
    if let Some(note) = safety_note_html {
        footer_parts.push(format!(
            r#"<p style="margin:0 0 12px;font-size:12px;line-height:20px;color:#6b7280;">{note}</p>"#
        ));
    }
    if let Some(ref custom_footer) = brand.footer_text {
        footer_parts.push(format!(
            r#"<p style="margin:0 0 8px;font-size:12px;line-height:20px;color:#6b7280;">{}</p>"#,
            html_escape(custom_footer)
        ));
    }
    let mut contact_links = Vec::new();
    if let Some(ref support) = brand.support_email {
        let esc = html_escape(support);
        contact_links.push(format!(
            r#"Questions? Contact <a href="mailto:{esc}" style="color:#4b5563;text-decoration:underline;">{esc}</a>"#
        ));
    }
    if let Some(ref app_url) = brand.app_url {
        let esc = html_escape(app_url);
        contact_links.push(format!(
            r#"<a href="{esc}" style="color:#4b5563;text-decoration:underline;">{escaped_brand}</a>"#
        ));
    }
    if !contact_links.is_empty() {
        footer_parts.push(format!(
            r#"<p style="margin:0;font-size:12px;line-height:20px;color:#6b7280;">{}</p>"#,
            contact_links.join(" &middot; ")
        ));
    }

    let footer_html = footer_parts.join("");

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{escaped_brand}</title>
</head>
<body style="margin:0;padding:32px 12px;background-color:#f9fafb;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#111827;">
  <div style="display:none;max-height:0;overflow:hidden;opacity:0;color:transparent;">{escaped_preheader}</div>
  <div style="max-width:560px;margin:0 auto;background-color:#ffffff;border:1px solid #e5e7eb;border-radius:12px;padding:32px;">
    <div style="text-align:center;margin:0 0 24px;">{header_inner}</div>
    <h1 style="margin:0 0 20px;font-size:24px;font-weight:700;line-height:1.3;text-align:center;color:#111827;">{heading_html}</h1>
    {body_html}
    <hr style="margin:26px 0 20px;border:0;border-top:1px solid #e5e7eb;" />
    <div style="text-align:center;">{footer_html}</div>
  </div>
</body>
</html>"#
    )
}

fn append_text_footer(text: &mut String, brand: &ValidatedBrand, safety_note: Option<&str>) {
    if let Some(note) = safety_note {
        let _ = writeln!(text, "\n---\n{note}");
    }
    if let Some(ref footer) = brand.footer_text {
        let _ = writeln!(text, "\n{footer}");
    }
    if let Some(ref support) = brand.support_email {
        let _ = writeln!(text, "\nSupport: {support}");
    }
    if let Some(ref app_url) = brand.app_url {
        let _ = writeln!(text, "{}: {app_url}", brand.name);
    }
}

/// 1. Email address verification transactional template.
///
/// `Debug` redacts `verify_url` so single-use verification tokens cannot leak into logs.
#[derive(Clone, PartialEq, Eq)]
pub struct VerificationEmailTemplate {
    pub verify_url: String,
    pub user_name: Option<String>,
    pub expires_in: Option<String>,
    pub brand: Option<MailBrand>,
}

impl fmt::Debug for VerificationEmailTemplate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerificationEmailTemplate")
            .field(
                "verify_url",
                &if self.verify_url.trim().is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("user_name", &self.user_name)
            .field("expires_in", &self.expires_in)
            .field("brand", &self.brand)
            .finish()
    }
}

impl VerificationEmailTemplate {
    /// Creates a new verification email template for `verify_url`.
    #[must_use]
    pub fn new(verify_url: impl Into<String>) -> Self {
        Self {
            verify_url: verify_url.into(),
            user_name: None,
            expires_in: None,
            brand: None,
        }
    }

    /// Sets the recipient's display name for a personalized greeting.
    #[must_use]
    pub fn user_name(mut self, name: impl Into<String>) -> Self {
        self.user_name = Some(name.into());
        self
    }

    /// Sets an optional human-readable link expiration notice (e.g. `"24 hours"`).
    #[must_use]
    pub fn expires_in(mut self, expires_in: impl Into<String>) -> Self {
        self.expires_in = Some(expires_in.into());
        self
    }

    /// Overrides the brand used when converting via [`Mailable`].
    #[must_use]
    pub fn brand(mut self, brand: MailBrand) -> Self {
        self.brand = Some(brand);
        self
    }

    /// Validates URLs & brand styling and renders subject, HTML, and plain text.
    ///
    /// # Errors
    ///
    /// Returns [`MailKitError::InvalidTemplateUrl`] or [`MailKitError::InvalidBrand`] on unsafe
    /// URLs or styling.
    pub fn render(&self, brand: &MailBrand) -> Result<RenderedEmail, MailKitError> {
        let brand = brand.validate()?;
        let verify_url = validate_http_url(&self.verify_url, "verify_url")?;

        let subject = sanitize_subject_line(&format!("Verify your email address — {}", brand.name));
        let preheader = format!("Verify your email address for {}.", brand.name);

        let mut body_html = String::new();
        if let Some(name) = non_empty_opt(self.user_name.as_deref()) {
            let _ = write!(
                body_html,
                r#"<p style="margin:0 0 14px;font-size:15px;line-height:24px;color:#374151;">Hello {},</p>"#,
                html_escape(&name)
            );
        }
        let _ = write!(
            body_html,
            r#"<p style="margin:0 0 14px;font-size:15px;line-height:24px;color:#374151;">Please confirm your email address to finish setting up your {} account.</p>"#,
            html_escape(&brand.name)
        );
        if let Some(expires) = non_empty_opt(self.expires_in.as_deref()) {
            let _ = write!(
                body_html,
                r#"<p style="margin:0 0 14px;font-size:14px;line-height:22px;color:#6b7280;">This verification link will expire in {}.</p>"#,
                html_escape(&expires)
            );
        }
        body_html.push_str(&render_cta_button(
            "Verify Now",
            &verify_url,
            &brand.accent_color,
        ));
        body_html.push_str(&render_fallback_url_block(&verify_url));

        let safety_note = "If you didn't create an account, you can safely ignore this email.";
        let html = render_layout(
            &brand,
            &preheader,
            "Verify Your Email Address",
            &body_html,
            Some(&html_escape(safety_note)),
        );

        let mut text = String::new();
        if let Some(name) = non_empty_opt(self.user_name.as_deref()) {
            let _ = writeln!(text, "Hello {name},\n");
        }
        let _ = writeln!(
            text,
            "Verify your email address to finish setting up your {} account:\n\n{verify_url}",
            brand.name
        );
        if let Some(expires) = non_empty_opt(self.expires_in.as_deref()) {
            let _ = writeln!(text, "\nThis verification link will expire in {expires}.");
        }
        append_text_footer(&mut text, &brand, Some(safety_note));

        Ok(RenderedEmail {
            subject,
            html,
            text,
        })
    }
}

impl Mailable for VerificationEmailTemplate {
    fn build(&self) -> laravel::Result<Message> {
        let brand = resolve_brand(self.brand.as_ref());
        Ok(self.render(&brand)?.into_message())
    }
}

/// 2. Password reset transactional template.
///
/// `Debug` redacts `reset_url` so single-use password reset tokens cannot leak into logs.
#[derive(Clone, PartialEq, Eq)]
pub struct ResetPasswordEmailTemplate {
    pub reset_url: String,
    pub user_name: Option<String>,
    pub expires_in: Option<String>,
    pub brand: Option<MailBrand>,
}

impl fmt::Debug for ResetPasswordEmailTemplate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResetPasswordEmailTemplate")
            .field(
                "reset_url",
                &if self.reset_url.trim().is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("user_name", &self.user_name)
            .field("expires_in", &self.expires_in)
            .field("brand", &self.brand)
            .finish()
    }
}

impl ResetPasswordEmailTemplate {
    /// Creates a new password reset email template for `reset_url`.
    #[must_use]
    pub fn new(reset_url: impl Into<String>) -> Self {
        Self {
            reset_url: reset_url.into(),
            user_name: None,
            expires_in: None,
            brand: None,
        }
    }

    /// Sets the recipient's display name for a personalized greeting.
    #[must_use]
    pub fn user_name(mut self, name: impl Into<String>) -> Self {
        self.user_name = Some(name.into());
        self
    }

    /// Sets an optional human-readable link expiration notice (e.g. `"60 minutes"`).
    #[must_use]
    pub fn expires_in(mut self, expires_in: impl Into<String>) -> Self {
        self.expires_in = Some(expires_in.into());
        self
    }

    /// Overrides the brand used when converting via [`Mailable`].
    #[must_use]
    pub fn brand(mut self, brand: MailBrand) -> Self {
        self.brand = Some(brand);
        self
    }

    /// Validates URLs & brand styling and renders subject, HTML, and plain text.
    ///
    /// # Errors
    ///
    /// Returns [`MailKitError::InvalidTemplateUrl`] or [`MailKitError::InvalidBrand`] on unsafe
    /// URLs or styling.
    pub fn render(&self, brand: &MailBrand) -> Result<RenderedEmail, MailKitError> {
        let brand = brand.validate()?;
        let reset_url = validate_http_url(&self.reset_url, "reset_url")?;

        let subject = sanitize_subject_line(&format!("Reset your password — {}", brand.name));
        let preheader = format!("Reset your {} password.", brand.name);

        let mut body_html = String::new();
        if let Some(name) = non_empty_opt(self.user_name.as_deref()) {
            let _ = write!(
                body_html,
                r#"<p style="margin:0 0 14px;font-size:15px;line-height:24px;color:#374151;">Hello {},</p>"#,
                html_escape(&name)
            );
        }
        body_html.push_str(
            r#"<p style="margin:0 0 14px;font-size:15px;line-height:24px;color:#374151;">We received a request to reset the password for your account. Click the button below to set a new password:</p>"#,
        );
        if let Some(expires) = non_empty_opt(self.expires_in.as_deref()) {
            let _ = write!(
                body_html,
                r#"<p style="margin:0 0 14px;font-size:14px;line-height:22px;color:#6b7280;">This password reset link will expire in {}.</p>"#,
                html_escape(&expires)
            );
        }
        body_html.push_str(&render_cta_button(
            "Reset Password",
            &reset_url,
            &brand.accent_color,
        ));
        body_html.push_str(&render_fallback_url_block(&reset_url));

        let safety_note = "If you didn't request a password reset, you can safely ignore this email. Your password will not be changed.";
        let html = render_layout(
            &brand,
            &preheader,
            "Reset Your Password",
            &body_html,
            Some(&html_escape(safety_note)),
        );

        let mut text = String::new();
        if let Some(name) = non_empty_opt(self.user_name.as_deref()) {
            let _ = writeln!(text, "Hello {name},\n");
        }
        let _ = writeln!(
            text,
            "We received a request to reset the password for your {} account.\n\nReset your password here:\n{reset_url}",
            brand.name
        );
        if let Some(expires) = non_empty_opt(self.expires_in.as_deref()) {
            let _ = writeln!(text, "\nThis password reset link will expire in {expires}.");
        }
        append_text_footer(&mut text, &brand, Some(safety_note));

        Ok(RenderedEmail {
            subject,
            html,
            text,
        })
    }
}

impl Mailable for ResetPasswordEmailTemplate {
    fn build(&self) -> laravel::Result<Message> {
        let brand = resolve_brand(self.brand.as_ref());
        Ok(self.render(&brand)?.into_message())
    }
}

/// 3. Change email confirmation transactional template.
///
/// `Debug` redacts `confirm_url` so single-use confirmation tokens cannot leak into logs.
#[derive(Clone, PartialEq, Eq)]
pub struct ChangeEmailTemplate {
    pub confirm_url: String,
    pub new_email: Option<String>,
    pub user_name: Option<String>,
    pub brand: Option<MailBrand>,
}

impl fmt::Debug for ChangeEmailTemplate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChangeEmailTemplate")
            .field(
                "confirm_url",
                &if self.confirm_url.trim().is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("new_email", &self.new_email)
            .field("user_name", &self.user_name)
            .field("brand", &self.brand)
            .finish()
    }
}

impl ChangeEmailTemplate {
    /// Creates a new change-email confirmation template for `confirm_url`.
    #[must_use]
    pub fn new(confirm_url: impl Into<String>) -> Self {
        Self {
            confirm_url: confirm_url.into(),
            new_email: None,
            user_name: None,
            brand: None,
        }
    }

    /// Sets the target new email address being confirmed.
    #[must_use]
    pub fn new_email(mut self, email: impl Into<String>) -> Self {
        self.new_email = Some(email.into());
        self
    }

    /// Sets the recipient's display name for a personalized greeting.
    #[must_use]
    pub fn user_name(mut self, name: impl Into<String>) -> Self {
        self.user_name = Some(name.into());
        self
    }

    /// Overrides the brand used when converting via [`Mailable`].
    #[must_use]
    pub fn brand(mut self, brand: MailBrand) -> Self {
        self.brand = Some(brand);
        self
    }

    /// Validates URLs & brand styling and renders subject, HTML, and plain text.
    ///
    /// # Errors
    ///
    /// Returns [`MailKitError::InvalidTemplateUrl`] or [`MailKitError::InvalidBrand`] on unsafe
    /// URLs or styling.
    pub fn render(&self, brand: &MailBrand) -> Result<RenderedEmail, MailKitError> {
        let brand = brand.validate()?;
        let confirm_url = validate_http_url(&self.confirm_url, "confirm_url")?;

        let subject =
            sanitize_subject_line(&format!("Confirm your new email address — {}", brand.name));
        let preheader = format!("Confirm your new email address for {}.", brand.name);

        let mut body_html = String::new();
        if let Some(name) = non_empty_opt(self.user_name.as_deref()) {
            let _ = write!(
                body_html,
                r#"<p style="margin:0 0 14px;font-size:15px;line-height:24px;color:#374151;">Hello {},</p>"#,
                html_escape(&name)
            );
        }
        if let Some(new_email) = non_empty_opt(self.new_email.as_deref()) {
            let _ = write!(
                body_html,
                r#"<p style="margin:0 0 14px;font-size:15px;line-height:24px;color:#374151;">You recently requested to change the email address associated with your account to <strong>{}</strong>.</p>"#,
                html_escape(&new_email)
            );
        } else {
            body_html.push_str(
                r#"<p style="margin:0 0 14px;font-size:15px;line-height:24px;color:#374151;">You recently requested to change the email address associated with your account.</p>"#,
            );
        }
        body_html.push_str(
            r#"<p style="margin:0 0 14px;font-size:15px;line-height:24px;color:#374151;">Click the button below to confirm this change:</p>"#,
        );
        body_html.push_str(&render_cta_button(
            "Confirm New Email",
            &confirm_url,
            &brand.accent_color,
        ));
        body_html.push_str(&render_fallback_url_block(&confirm_url));

        let safety_note = "If you didn't request this change, you can safely ignore this email. Your email address will not be updated.";
        let html = render_layout(
            &brand,
            &preheader,
            "Confirm Your New Email Address",
            &body_html,
            Some(&html_escape(safety_note)),
        );

        let mut text = String::new();
        if let Some(name) = non_empty_opt(self.user_name.as_deref()) {
            let _ = writeln!(text, "Hello {name},\n");
        }
        if let Some(new_email) = non_empty_opt(self.new_email.as_deref()) {
            let _ = writeln!(
                text,
                "You recently requested to change your {} email address to {new_email}.",
                brand.name
            );
        } else {
            let _ = writeln!(
                text,
                "You recently requested to change the email address associated with your {} account.",
                brand.name
            );
        }
        let _ = writeln!(text, "\nConfirm this change here:\n{confirm_url}");
        append_text_footer(&mut text, &brand, Some(safety_note));

        Ok(RenderedEmail {
            subject,
            html,
            text,
        })
    }
}

impl Mailable for ChangeEmailTemplate {
    fn build(&self) -> laravel::Result<Message> {
        let brand = resolve_brand(self.brand.as_ref());
        Ok(self.render(&brand)?.into_message())
    }
}

/// 4. Welcome onboarding transactional template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WelcomeEmailTemplate {
    pub user_name: String,
    pub cta_text: Option<String>,
    pub cta_url: Option<String>,
    pub brand: Option<MailBrand>,
}

impl WelcomeEmailTemplate {
    /// Creates a new welcome email template addressed to `user_name`.
    #[must_use]
    pub fn new(user_name: impl Into<String>) -> Self {
        Self {
            user_name: user_name.into(),
            cta_text: None,
            cta_url: None,
            brand: None,
        }
    }

    /// Sets both CTA button label and target URL.
    #[must_use]
    pub fn cta(mut self, text: impl Into<String>, url: impl Into<String>) -> Self {
        self.cta_text = Some(text.into());
        self.cta_url = Some(url.into());
        self
    }

    /// Sets the optional CTA button label (defaults to `"Get Started"` when `cta_url` is set).
    #[must_use]
    pub fn cta_text(mut self, text: impl Into<String>) -> Self {
        self.cta_text = Some(text.into());
        self
    }

    /// Sets the optional CTA button URL (validated as `http://` or `https://`).
    #[must_use]
    pub fn cta_url(mut self, url: impl Into<String>) -> Self {
        self.cta_url = Some(url.into());
        self
    }

    /// Overrides the brand used when converting via [`Mailable`].
    #[must_use]
    pub fn brand(mut self, brand: MailBrand) -> Self {
        self.brand = Some(brand);
        self
    }

    /// Validates URLs & brand styling and renders subject, HTML, and plain text.
    ///
    /// # Errors
    ///
    /// Returns [`MailKitError::InvalidTemplateUrl`] or [`MailKitError::InvalidBrand`] on unsafe
    /// URLs or styling.
    pub fn render(&self, brand: &MailBrand) -> Result<RenderedEmail, MailKitError> {
        let brand = brand.validate()?;
        let cta_url = match self.cta_url.as_deref().map(str::trim) {
            Some(url) if !url.is_empty() => Some(validate_http_url(url, "cta_url")?),
            _ => None,
        };
        let cta_text =
            non_empty_opt(self.cta_text.as_deref()).unwrap_or_else(|| "Get Started".to_owned());

        let display_name = if self.user_name.trim().is_empty() {
            "there"
        } else {
            self.user_name.trim()
        };

        let subject = sanitize_subject_line(&format!("Welcome to {}!", brand.name));
        let preheader = format!("Welcome aboard, {display_name}!");

        let mut body_html = format!(
            r#"<p style="margin:0 0 14px;font-size:15px;line-height:24px;color:#374151;">Hello {},</p><p style="margin:0 0 14px;font-size:15px;line-height:24px;color:#374151;">We're thrilled to have you join us! Explore {} and let us know if you have any questions.</p>"#,
            html_escape(display_name),
            html_escape(&brand.name)
        );
        if let Some(ref url) = cta_url {
            body_html.push_str(&render_cta_button(&cta_text, url, &brand.accent_color));
            body_html.push_str(&render_fallback_url_block(url));
        }

        let heading_html = format!("Welcome to {}!", html_escape(&brand.name));
        let safety_note = format!(
            "You received this email because you signed up for {}.",
            brand.name
        );
        let html = render_layout(
            &brand,
            &preheader,
            &heading_html,
            &body_html,
            Some(&html_escape(&safety_note)),
        );

        let mut text = format!(
            "Hello {display_name},\n\nWelcome to {}! We're thrilled to have you join us. Explore {} and let us know if you have any questions.\n",
            brand.name, brand.name
        );
        if let Some(ref url) = cta_url {
            let _ = writeln!(text, "\n{cta_text}: {url}");
        }
        append_text_footer(&mut text, &brand, Some(&safety_note));

        Ok(RenderedEmail {
            subject,
            html,
            text,
        })
    }
}

impl Mailable for WelcomeEmailTemplate {
    fn build(&self) -> laravel::Result<Message> {
        let brand = resolve_brand(self.brand.as_ref());
        Ok(self.render(&brand)?.into_message())
    }
}

/// 5. Product changelog / release notes transactional template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangelogEmailTemplate {
    pub version_number: String,
    pub release_date: String,
    pub title: Option<String>,
    pub user_name: Option<String>,
    pub major_features: Vec<String>,
    pub bug_fixes: Vec<String>,
    pub cta_text: Option<String>,
    pub cta_url: Option<String>,
    pub show_beta_badge: bool,
    pub brand: Option<MailBrand>,
}

impl ChangelogEmailTemplate {
    /// Creates a new changelog email template for `version_number` and `release_date`.
    #[must_use]
    pub fn new(version_number: impl Into<String>, release_date: impl Into<String>) -> Self {
        Self {
            version_number: version_number.into(),
            release_date: release_date.into(),
            title: None,
            user_name: None,
            major_features: Vec::new(),
            bug_fixes: Vec::new(),
            cta_text: None,
            cta_url: None,
            show_beta_badge: false,
            brand: None,
        }
    }

    /// Sets an optional custom release title shown in the heading and subject.
    #[must_use]
    pub fn title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Sets the recipient's display name for a personalized greeting.
    #[must_use]
    pub fn user_name(mut self, name: impl Into<String>) -> Self {
        self.user_name = Some(name.into());
        self
    }

    /// Replaces the list of major feature highlights.
    #[must_use]
    pub fn major_features<I, S>(mut self, items: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.major_features = items.into_iter().map(Into::into).collect();
        self
    }

    /// Appends a single major feature highlight.
    #[must_use]
    pub fn add_feature(mut self, feature: impl Into<String>) -> Self {
        self.major_features.push(feature.into());
        self
    }

    /// Replaces the list of bug fixes.
    #[must_use]
    pub fn bug_fixes<I, S>(mut self, items: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.bug_fixes = items.into_iter().map(Into::into).collect();
        self
    }

    /// Appends a single bug fix entry.
    #[must_use]
    pub fn add_bug_fix(mut self, fix: impl Into<String>) -> Self {
        self.bug_fixes.push(fix.into());
        self
    }

    /// Sets both CTA button label and target URL.
    #[must_use]
    pub fn cta(mut self, text: impl Into<String>, url: impl Into<String>) -> Self {
        self.cta_text = Some(text.into());
        self.cta_url = Some(url.into());
        self
    }

    /// Sets the CTA button label (defaults to `"View Full Changelog"` when `cta_url` is set).
    #[must_use]
    pub fn cta_text(mut self, text: impl Into<String>) -> Self {
        self.cta_text = Some(text.into());
        self
    }

    /// Sets the optional CTA button URL (validated as `http://` or `https://`).
    #[must_use]
    pub fn cta_url(mut self, url: impl Into<String>) -> Self {
        self.cta_url = Some(url.into());
        self
    }

    /// Displays a `BETA` badge next to the release heading when `true`.
    #[must_use]
    pub const fn show_beta_badge(mut self, show: bool) -> Self {
        self.show_beta_badge = show;
        self
    }

    /// Overrides the brand used when converting via [`Mailable`].
    #[must_use]
    pub fn brand(mut self, brand: MailBrand) -> Self {
        self.brand = Some(brand);
        self
    }

    /// Validates URLs & brand styling and renders subject, HTML, and plain text.
    ///
    /// # Errors
    ///
    /// Returns [`MailKitError::InvalidTemplateUrl`] or [`MailKitError::InvalidBrand`] on unsafe
    /// URLs or styling.
    pub fn render(&self, brand: &MailBrand) -> Result<RenderedEmail, MailKitError> {
        let brand = brand.validate()?;
        let cta_url = match self.cta_url.as_deref().map(str::trim) {
            Some(url) if !url.is_empty() => Some(validate_http_url(url, "cta_url")?),
            _ => None,
        };
        let cta_text = non_empty_opt(self.cta_text.as_deref())
            .unwrap_or_else(|| "View Full Changelog".to_owned());

        let version = self.version_number.trim();
        let release_date = self.release_date.trim();
        let custom_title = non_empty_opt(self.title.as_deref());

        let subject = if let Some(ref title) = custom_title {
            sanitize_subject_line(&format!("{} v{version}: {title}", brand.name))
        } else {
            sanitize_subject_line(&format!("{} v{version} Release Notes", brand.name))
        };

        let preheader = format!(
            "{} v{version} Release — {} new features and {} bug fixes",
            brand.name,
            self.major_features.len(),
            self.bug_fixes.len()
        );

        let heading_text = custom_title
            .clone()
            .unwrap_or_else(|| format!("{} v{version}", brand.name));
        let mut heading_html = html_escape(&heading_text);
        if self.show_beta_badge {
            heading_html.push_str(
                r#" <span style="background-color:#ef4444;border-radius:9999px;color:#ffffff;font-size:11px;font-weight:700;letter-spacing:0.04em;margin-left:8px;padding:3px 9px;vertical-align:middle;">BETA</span>"#,
            );
        }

        let mut body_html = String::new();
        if let Some(name) = non_empty_opt(self.user_name.as_deref()) {
            let _ = write!(
                body_html,
                r#"<p style="margin:0 0 14px;font-size:15px;line-height:24px;color:#374151;">Hello {},</p>"#,
                html_escape(&name)
            );
        }
        let _ = write!(
            body_html,
            r#"<p style="margin:0 0 20px;font-size:15px;line-height:24px;color:#374151;">We're excited to announce the release of version <strong>{}</strong> on {}. Here's what's new:</p>"#,
            html_escape(version),
            html_escape(release_date)
        );

        if !self.major_features.is_empty() {
            body_html.push_str(
                r#"<h2 style="margin:24px 0 12px;padding:0 0 6px;border-bottom:2px solid #f3f4f6;font-size:18px;font-weight:700;color:#1f2937;">New Features</h2><ul style="margin:0 0 16px;padding:0 0 0 22px;color:#374151;">"#,
            );
            for feat in &self.major_features {
                let _ = write!(
                    body_html,
                    r#"<li style="margin:8px 0;font-size:15px;line-height:24px;">{}</li>"#,
                    html_escape(feat)
                );
            }
            body_html.push_str("</ul>");
        }

        if !self.bug_fixes.is_empty() {
            body_html.push_str(
                r#"<h2 style="margin:24px 0 12px;padding:0 0 6px;border-bottom:2px solid #f3f4f6;font-size:18px;font-weight:700;color:#1f2937;">Bug Fixes</h2><ul style="margin:0 0 16px;padding:0 0 0 22px;color:#374151;">"#,
            );
            for fix in &self.bug_fixes {
                let _ = write!(
                    body_html,
                    r#"<li style="margin:8px 0;font-size:15px;line-height:24px;">{}</li>"#,
                    html_escape(fix)
                );
            }
            body_html.push_str("</ul>");
        }

        if let Some(ref url) = cta_url {
            body_html.push_str(&render_cta_button(&cta_text, url, &brand.accent_color));
            body_html.push_str(&render_fallback_url_block(url));
        }

        let closing = format!(
            "Thank you for using {}! If you have any questions, feel free to reach out to our support team.",
            brand.name
        );
        let html = render_layout(
            &brand,
            &preheader,
            &heading_html,
            &body_html,
            Some(&html_escape(&closing)),
        );

        let mut text = String::new();
        if self.show_beta_badge {
            let _ = writeln!(text, "{heading_text} [BETA]\n");
        } else {
            let _ = writeln!(text, "{heading_text}\n");
        }
        if let Some(name) = non_empty_opt(self.user_name.as_deref()) {
            let _ = writeln!(text, "Hello {name},\n");
        }
        let _ = writeln!(
            text,
            "We're excited to announce the release of version {version} on {release_date}. Here's what's new:"
        );
        if !self.major_features.is_empty() {
            text.push_str("\nNew Features:\n");
            for feat in &self.major_features {
                let _ = writeln!(text, "- {feat}");
            }
        }
        if !self.bug_fixes.is_empty() {
            text.push_str("\nBug Fixes:\n");
            for fix in &self.bug_fixes {
                let _ = writeln!(text, "- {fix}");
            }
        }
        if let Some(ref url) = cta_url {
            let _ = writeln!(text, "\n{cta_text}: {url}");
        }
        append_text_footer(&mut text, &brand, Some(&closing));

        Ok(RenderedEmail {
            subject,
            html,
            text,
        })
    }
}

impl Mailable for ChangelogEmailTemplate {
    fn build(&self) -> laravel::Result<Message> {
        let brand = resolve_brand(self.brand.as_ref());
        Ok(self.render(&brand)?.into_message())
    }
}
