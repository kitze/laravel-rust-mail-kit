use thiserror::Error;

/// Errors returned by `laravel-rust-mail-kit` configuration, SMTP delivery, and template rendering.
#[derive(Debug, Error)]
pub enum MailKitError {
    /// SMTP or mail-kit configuration is missing or invalid.
    #[error("Invalid mail-kit configuration: {0}")]
    InvalidConfig(String),

    /// `MAIL_ENCRYPTION` contained an unsupported encryption mode.
    #[error("Invalid MAIL_ENCRYPTION value '{0}'; expected tls, starttls, or none.")]
    InvalidEncryption(String),

    /// Sender email address could not be used for the SMTP envelope.
    #[error("Invalid sender address: {0}")]
    InvalidSender(String),

    /// Recipient list was empty or contained an invalid SMTP envelope address.
    #[error("Invalid recipient address: {0}")]
    InvalidRecipient(String),

    /// A template or brand URL failed safety validation (e.g. non-HTTP(S) scheme).
    #[error("Invalid template URL: {0}")]
    InvalidTemplateUrl(String),

    /// Brand styling or metadata failed validation (e.g. invalid CSS hex color).
    #[error("Invalid mail brand configuration: {0}")]
    InvalidBrand(String),

    /// Failed to serialize or encode the email into RFC 5322 MIME bytes.
    #[error("Failed to build MIME message: {0}")]
    MimeEncoding(String),

    /// Underlying SMTP transport failed to connect, authenticate, or deliver the message.
    #[error("SMTP transport error: {0}")]
    Transport(String),
}
