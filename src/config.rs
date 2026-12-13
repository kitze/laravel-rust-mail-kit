use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

use laravel::config::Section;
use laravel::config::app::Environment;
use url::Url;

use crate::error::MailKitError;

pub const DEFAULT_MAIL_HOST: &str = "127.0.0.1";
pub const DEFAULT_MAIL_PORT_TLS: u16 = 465;
pub const DEFAULT_MAIL_PORT_STARTTLS: u16 = 587;
pub const DEFAULT_MAIL_PORT_NONE: u16 = 25;
pub const DEFAULT_MAIL_ENCRYPTION: &str = "starttls";
pub const DEFAULT_SMTP_TIMEOUT_SECS: u64 = 15;
pub const MIN_SMTP_TIMEOUT_SECS: u64 = 1;
pub const MAX_SMTP_TIMEOUT_SECS: u64 = 120;
pub const DEFAULT_SMTP_MAILER_NAME: &str = "smtp";

pub const DEFAULT_MAIL_PREVIEW_PATH: &str = "/_mail";
pub const DEFAULT_MAIL_PREVIEW_CAPACITY: usize = 100;
pub const MIN_MAIL_PREVIEW_CAPACITY: usize = 1;
pub const MAX_MAIL_PREVIEW_CAPACITY: usize = 1000;
pub const DEFAULT_PREVIEW_MAILER_NAME: &str = "preview";

pub const DEFAULT_MAIL_BRAND_ACCENT_COLOR: &str = "#111827";

/// Transport-layer encryption mode for [`crate::SmtpTransport`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum SmtpEncryption {
    /// Implicit TLS/SMTPS wrapper (typically port 465).
    Tls,
    /// Explicit STARTTLS upgrade (typically port 587).
    #[default]
    Starttls,
    /// Plaintext SMTP without TLS (e.g. local Mailpit/MailHog on port 1025 or 25).
    None,
}

impl SmtpEncryption {
    /// Returns the conventional default SMTP port for this encryption mode.
    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Tls => DEFAULT_MAIL_PORT_TLS,
            Self::Starttls => DEFAULT_MAIL_PORT_STARTTLS,
            Self::None => DEFAULT_MAIL_PORT_NONE,
        }
    }

    /// Returns the canonical lowercase string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Starttls => "starttls",
            Self::None => "none",
        }
    }
}

impl fmt::Display for SmtpEncryption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SmtpEncryption {
    type Err = MailKitError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let normalized = raw.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "tls" | "ssl" | "smtps" => Ok(Self::Tls),
            "starttls" => Ok(Self::Starttls),
            "" | "none" | "plain" => Ok(Self::None),
            _ => Err(MailKitError::InvalidEncryption(raw.trim().to_owned())),
        }
    }
}

/// Configuration for `laravel-rust-mail-kit`, discovered automatically by
/// [`crate::MailKitServiceProvider`].
///
/// `Debug` always redacts `password` and strips credentials/query strings from brand URLs.
#[derive(Clone, Section)]
#[non_exhaustive]
pub struct MailKitConfig {
    /// SMTP server hostname or IP address (default `"127.0.0.1"`).
    #[env("MAIL_HOST", default = "127.0.0.1")]
    pub host: String,

    /// Optional SMTP port. When unset, defaults to `465` for `tls`, `587` for `starttls`, or
    /// `25` for `none`.
    #[env("MAIL_PORT")]
    pub port: Option<u16>,

    /// Optional SMTP authentication username.
    #[env("MAIL_USERNAME", default = "")]
    pub username: String,

    /// Optional SMTP authentication password. Always redacted in `Debug`.
    #[env("MAIL_PASSWORD", default = "")]
    pub password: String,

    /// SMTP encryption mode: `tls` (`ssl`/`smtps`), `starttls` (default), or `none` (`plain`/empty).
    #[env("MAIL_ENCRYPTION", default = "starttls")]
    pub encryption: String,

    /// SMTP connect/command timeout in seconds (clamped to `1..=120`, default `15`).
    #[env("MAIL_SMTP_TIMEOUT_SECS", default = 15)]
    pub smtp_timeout_secs: u64,

    /// Mailer name registered on `config.mail` for the SMTP driver (default `"smtp"`).
    #[env("MAIL_SMTP_MAILER_NAME", default = "smtp")]
    pub smtp_mailer_name: String,

    /// Toggle for the `/_mail` preview inbox routes.
    ///
    /// When unset (`None`), automatically defaults to `true` ONLY in `local`/`testing`/`dev`
    /// environments and `false` elsewhere. In `APP_ENV=production`, preview routes are ALWAYS
    /// blocked with `404 Not Found` regardless of this setting.
    #[env("MAIL_PREVIEW_ENABLED")]
    pub preview_enabled: Option<bool>,

    /// Mounted root-relative path prefix for the local preview inbox (default `"/_mail"`).
    #[env("MAIL_PREVIEW_PATH", default = "/_mail")]
    pub preview_path: String,

    /// Maximum emails kept in memory by the preview mailbox (clamped to `1..=1000`, default `100`).
    #[env("MAIL_PREVIEW_CAPACITY", default = 100)]
    pub preview_capacity: usize,

    /// Mailer name registered on `config.mail` for the preview driver (default `"preview"`).
    #[env("MAIL_PREVIEW_MAILER_NAME", default = "preview")]
    pub preview_mailer_name: String,

    /// Brand display name used in transactional templates (falls back to `APP_NAME` when empty).
    #[env("MAIL_BRAND_NAME", default = "")]
    pub brand_name: String,

    /// Brand primary button/accent hex color (default `"#111827"`).
    #[env("MAIL_BRAND_ACCENT_COLOR", default = "#111827")]
    pub brand_accent_color: String,

    /// Optional public `http://` or `https://` brand logo image URL.
    #[env("MAIL_BRAND_LOGO_URL")]
    pub brand_logo_url: Option<String>,

    /// Optional support contact email address shown in transactional email footers.
    #[env("MAIL_BRAND_SUPPORT_EMAIL")]
    pub brand_support_email: Option<String>,

    /// Optional public `http://` or `https://` application URL shown in transactional footers.
    #[env("MAIL_BRAND_APP_URL")]
    pub brand_app_url: Option<String>,
}

impl fmt::Debug for MailKitConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailKitConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field(
                "password",
                &if self.password.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("encryption", &self.encryption)
            .field("smtp_timeout_secs", &self.smtp_timeout_secs)
            .field("smtp_mailer_name", &self.smtp_mailer_name)
            .field("preview_enabled", &self.preview_enabled)
            .field("preview_path", &self.preview_path)
            .field("preview_capacity", &self.preview_capacity)
            .field("preview_mailer_name", &self.preview_mailer_name)
            .field("brand_name", &self.brand_name)
            .field("brand_accent_color", &self.brand_accent_color)
            .field(
                "brand_logo_url",
                &self.brand_logo_url.as_deref().map(sanitize_url_for_debug),
            )
            .field("brand_support_email", &self.brand_support_email)
            .field(
                "brand_app_url",
                &self.brand_app_url.as_deref().map(sanitize_url_for_debug),
            )
            .finish()
    }
}

/// Validated SMTP settings ready to construct an [`crate::SmtpTransport`].
#[derive(Clone, PartialEq, Eq)]
pub struct ValidatedSmtpConfig {
    pub host: String,
    pub port: u16,
    pub encryption: SmtpEncryption,
    pub username: String,
    pub password: String,
    pub timeout: Duration,
}

impl ValidatedSmtpConfig {
    /// Returns `true` when either username or password is non-empty.
    #[must_use]
    pub fn has_credentials(&self) -> bool {
        !self.username.is_empty() || !self.password.is_empty()
    }
}

impl fmt::Debug for ValidatedSmtpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedSmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("encryption", &self.encryption)
            .field("username", &self.username)
            .field(
                "password",
                &if self.password.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl MailKitConfig {
    /// Creates a programmatic SMTP configuration for tests or manual construction.
    #[must_use]
    pub fn smtp(host: impl Into<String>, port: u16, encryption: SmtpEncryption) -> Self {
        Self {
            host: host.into(),
            port: Some(port),
            encryption: encryption.as_str().to_owned(),
            ..Self::default()
        }
    }

    /// Parses `encryption` into [`SmtpEncryption`].
    pub fn parsed_encryption(&self) -> Result<SmtpEncryption, MailKitError> {
        SmtpEncryption::from_str(&self.encryption)
    }

    /// Returns the effective SMTP port (configured `port` or mode-aware default).
    pub fn effective_port(&self) -> Result<u16, MailKitError> {
        let encryption = self.parsed_encryption()?;
        let port = self.port.unwrap_or_else(|| encryption.default_port());
        if port == 0 {
            return Err(MailKitError::InvalidConfig(
                "MAIL_PORT must be between 1 and 65535.".into(),
            ));
        }
        Ok(port)
    }

    /// Returns the SMTP timeout clamped to `1..=120` seconds.
    #[must_use]
    pub fn smtp_timeout(&self) -> Duration {
        Duration::from_secs(
            self.smtp_timeout_secs
                .clamp(MIN_SMTP_TIMEOUT_SECS, MAX_SMTP_TIMEOUT_SECS),
        )
    }

    /// Returns the preview mailbox capacity clamped to `1..=1000`.
    #[must_use]
    pub fn effective_preview_capacity(&self) -> usize {
        self.preview_capacity
            .clamp(MIN_MAIL_PREVIEW_CAPACITY, MAX_MAIL_PREVIEW_CAPACITY)
    }

    /// Returns the validated SMTP mailer name (falls back to `"smtp"` when blank/invalid).
    #[must_use]
    pub fn normalized_smtp_mailer_name(&self) -> &str {
        normalize_mailer_name(&self.smtp_mailer_name, DEFAULT_SMTP_MAILER_NAME)
    }

    /// Returns the validated preview mailer name (falls back to `"preview"` when blank/invalid).
    #[must_use]
    pub fn normalized_preview_mailer_name(&self) -> &str {
        normalize_mailer_name(&self.preview_mailer_name, DEFAULT_PREVIEW_MAILER_NAME)
    }

    /// Validates that the normalized SMTP and preview mailer names do not collide.
    pub fn validate_mailer_names(&self) -> Result<(&str, &str), MailKitError> {
        let smtp = self.normalized_smtp_mailer_name();
        let preview = self.normalized_preview_mailer_name();
        if smtp.eq_ignore_ascii_case(preview) {
            return Err(MailKitError::InvalidConfig(format!(
                "MAIL_SMTP_MAILER_NAME and MAIL_PREVIEW_MAILER_NAME must differ (both resolved to '{smtp}')."
            )));
        }
        Ok((smtp, preview))
    }

    /// Validates and normalizes `MAIL_PREVIEW_PATH` as a clean root-relative prefix (e.g. `"/_mail"`).
    pub fn normalized_preview_path(&self) -> Result<String, MailKitError> {
        let trimmed = self.preview_path.trim().trim_end_matches('/');
        if !trimmed.starts_with('/')
            || trimmed.len() < 2
            || trimmed.contains("//")
            || trimmed.contains("..")
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(MailKitError::InvalidConfig(format!(
                "Invalid MAIL_PREVIEW_PATH '{trimmed}'; must be a clean root-relative prefix like '/_mail'."
            )));
        }
        Ok(trimmed.to_owned())
    }

    /// Validates all SMTP settings (`MAIL_HOST`, `MAIL_PORT`, `MAIL_ENCRYPTION`, credentials).
    pub fn validate_smtp_config(&self) -> Result<ValidatedSmtpConfig, MailKitError> {
        let host = self.host.trim();
        if host.is_empty() {
            return Err(MailKitError::InvalidConfig(
                "MAIL_HOST must not be empty.".into(),
            ));
        }
        if host.len() > 255
            || host.contains("://")
            || host.contains('/')
            || host.contains('?')
            || host.contains('#')
            || host.contains('@')
            || host
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(MailKitError::InvalidConfig(format!(
                "MAIL_HOST '{host}' is not a valid hostname or IP address."
            )));
        }
        if host.parse::<IpAddr>().is_err() {
            if host.contains(':') {
                return Err(MailKitError::InvalidConfig(
                    "MAIL_HOST must contain only a hostname or IP address; configure the port separately using MAIL_PORT.".into(),
                ));
            }
            let valid_dns = host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
            if !valid_dns {
                return Err(MailKitError::InvalidConfig(format!(
                    "MAIL_HOST '{host}' is not a valid hostname or IP address."
                )));
            }
        }

        let encryption = self.parsed_encryption()?;
        let port = self.effective_port()?;

        if self.username.bytes().any(|b| b.is_ascii_control()) {
            return Err(MailKitError::InvalidConfig(
                "MAIL_USERNAME must not contain control characters.".into(),
            ));
        }
        if self.password.bytes().any(|b| b.is_ascii_control()) {
            return Err(MailKitError::InvalidConfig(
                "MAIL_PASSWORD must not contain control characters.".into(),
            ));
        }

        Ok(ValidatedSmtpConfig {
            host: host.to_owned(),
            port,
            encryption,
            username: self.username.clone(),
            password: self.password.clone(),
            timeout: self.smtp_timeout(),
        })
    }

    /// Returns whether the `/_mail` preview inbox is permitted in the given application environment.
    ///
    /// Always returns `false` in production environments, regardless of `MAIL_PREVIEW_ENABLED`.
    #[must_use]
    pub fn is_preview_allowed(&self, env: &Environment) -> bool {
        is_preview_allowed(self, env)
    }
}

/// Strictly evaluates whether the `/_mail` preview inbox routes may be accessed.
///
/// - **Production hard-block:** Always returns `false` when `env.is_production()` or when
///   `APP_ENV` matches `production` / `prod` (case-insensitive), even if `MAIL_PREVIEW_ENABLED=true`.
/// - **Explicit toggle:** Respects `MAIL_PREVIEW_ENABLED=true|false` in non-production environments.
/// - **Default when unset:** Enabled automatically only in `local`, `testing`, `dev`, or
///   `development`; disabled in `staging` or custom environments unless explicitly enabled.
#[must_use]
pub fn is_preview_allowed(config: &MailKitConfig, env: &Environment) -> bool {
    if is_production_env(env) {
        return false;
    }

    match config.preview_enabled {
        Some(enabled) => enabled,
        None => {
            matches!(env, Environment::Local | Environment::Testing)
                || env.as_str().eq_ignore_ascii_case("development")
                || env.as_str().eq_ignore_ascii_case("dev")
        }
    }
}

pub(crate) fn is_production_env(env: &Environment) -> bool {
    env.is_production()
        || env.as_str().eq_ignore_ascii_case("production")
        || env.as_str().eq_ignore_ascii_case("prod")
}

fn normalize_mailer_name<'a>(raw: &'a str, fallback: &'static str) -> &'a str {
    let trimmed = raw.trim();
    if !trimmed.is_empty()
        && trimmed.len() <= 64
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        trimmed
    } else {
        fallback
    }
}

pub(crate) fn sanitize_url_for_debug(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    match Url::parse(trimmed) {
        Ok(mut parsed) => {
            if !parsed.username().is_empty() || parsed.password().is_some() {
                let _ = parsed.set_username("[REDACTED]");
                let _ = parsed.set_password(None);
            }
            if parsed.query().is_some() {
                parsed.set_query(Some("[REDACTED]"));
            }
            parsed.set_fragment(None);
            parsed.to_string()
        }
        Err(_) => "[INVALID_URL]".into(),
    }
}
