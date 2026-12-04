use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use laravel::mail::{Email, SentMessage, Transport};
use lettre::address::Envelope;
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::{Address as LettreAddress, AsyncSmtpTransport, AsyncTransport, Tokio1Executor};

use crate::config::{MailKitConfig, SmtpEncryption, ValidatedSmtpConfig};
use crate::error::MailKitError;

/// Async SMTP [`Transport`] for Laravel for Rust powered by `lettre` (`tokio1` + `rustls`/`ring`).
///
/// Supports implicit TLS (`tls`/`ssl`/`smtps`), explicit STARTTLS (`starttls`), and plaintext
/// local relays (`none`/`plain`, e.g. Mailpit or MailHog). Uses [`Email::to_mime`] to preserve
/// HTML/plain-text alternatives, attachments, inline CIDs, and custom headers.
#[derive(Clone)]
pub struct SmtpTransport {
    inner: AsyncSmtpTransport<Tokio1Executor>,
    host: String,
    port: u16,
    encryption: SmtpEncryption,
    timeout: Duration,
    has_credentials: bool,
}

impl fmt::Debug for SmtpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpTransport")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("encryption", &self.encryption)
            .field("timeout", &self.timeout)
            .field("has_credentials", &self.has_credentials)
            .finish()
    }
}

impl SmtpTransport {
    /// Validates `config` and constructs a ready-to-use [`SmtpTransport`].
    ///
    /// # Errors
    ///
    /// Returns [`MailKitError::InvalidConfig`], [`MailKitError::InvalidEncryption`], or
    /// [`MailKitError::Transport`] when SMTP settings or TLS parameters are invalid.
    pub fn from_config(config: MailKitConfig) -> Result<Self, MailKitError> {
        let validated = config.validate_smtp_config()?;
        Self::from_validated(validated)
    }

    /// Constructs an [`SmtpTransport`] from pre-validated SMTP settings.
    ///
    /// # Errors
    ///
    /// Returns [`MailKitError::Transport`] if TLS parameters cannot be initialized.
    pub fn from_validated(cfg: ValidatedSmtpConfig) -> Result<Self, MailKitError> {
        let tls = match cfg.encryption {
            SmtpEncryption::Tls => {
                let params = TlsParameters::new(cfg.host.clone()).map_err(|err| {
                    MailKitError::Transport(format!("Failed to initialize SMTP TLS: {err}"))
                })?;
                Tls::Wrapper(params)
            }
            SmtpEncryption::Starttls => {
                let params = TlsParameters::new(cfg.host.clone()).map_err(|err| {
                    MailKitError::Transport(format!("Failed to initialize SMTP STARTTLS: {err}"))
                })?;
                Tls::Required(params)
            }
            SmtpEncryption::None => Tls::None,
        };

        let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&cfg.host)
            .port(cfg.port)
            .tls(tls)
            .timeout(Some(cfg.timeout));

        let has_credentials = cfg.has_credentials();
        if has_credentials {
            builder = builder.credentials(Credentials::new(cfg.username, cfg.password));
        }

        let inner = builder.build();

        Ok(Self {
            inner,
            host: cfg.host,
            port: cfg.port,
            encryption: cfg.encryption,
            timeout: cfg.timeout,
            has_credentials,
        })
    }

    /// Returns the configured SMTP host.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the effective SMTP port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns the configured SMTP encryption mode.
    #[must_use]
    pub const fn encryption(&self) -> SmtpEncryption {
        self.encryption
    }

    /// Returns the configured SMTP timeout.
    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Returns `true` when SMTP authentication credentials are configured.
    #[must_use]
    pub const fn has_credentials(&self) -> bool {
        self.has_credentials
    }

    /// Builds the SMTP [`Envelope`] from `email`'s sender and all `to`, `cc`, and `bcc` recipients.
    ///
    /// # Errors
    ///
    /// Returns [`MailKitError::InvalidSender`] or [`MailKitError::InvalidRecipient`] if any
    /// address cannot be parsed or if there are no recipients.
    pub fn build_envelope(email: &Email) -> Result<Envelope, MailKitError> {
        let from = LettreAddress::from_str(email.from().email()).map_err(|err| {
            MailKitError::InvalidSender(format!("'{}': {err}", email.from().email()))
        })?;

        let mut recipients =
            Vec::with_capacity(email.to().len() + email.cc().len() + email.bcc().len());
        for addr in email
            .to()
            .iter()
            .chain(email.cc().iter())
            .chain(email.bcc().iter())
        {
            let parsed = LettreAddress::from_str(addr.email()).map_err(|err| {
                MailKitError::InvalidRecipient(format!("'{}': {err}", addr.email()))
            })?;
            recipients.push(parsed);
        }

        if recipients.is_empty() {
            return Err(MailKitError::InvalidRecipient(
                "Email must have at least one recipient (to, cc, or bcc).".into(),
            ));
        }

        Envelope::new(Some(from), recipients)
            .map_err(|err| MailKitError::InvalidRecipient(err.to_string()))
    }
}

impl Transport for SmtpTransport {
    async fn send(&self, email: &Email) -> laravel::Result<SentMessage> {
        let envelope = Self::build_envelope(email)?;
        let raw_mime = email
            .to_mime()
            .await
            .map_err(|err| MailKitError::MimeEncoding(err.to_string()))?;

        tracing::debug!(
            host = %self.host,
            port = self.port,
            encryption = %self.encryption,
            recipients = envelope.to().len(),
            email_id = %email.id(),
            "Sending email over SMTP"
        );

        let response = self
            .inner
            .send_raw(&envelope, &raw_mime)
            .await
            .map_err(|err| MailKitError::Transport(err.to_string()))?;

        let message_id = if !email.id().trim().is_empty() {
            email.id().to_owned()
        } else {
            response
                .message()
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("smtp")
                .to_owned()
        };

        Ok(SentMessage::new(message_id))
    }
}
