#![forbid(unsafe_code)]
//! Async SMTP transport, local-dev `/_mail` preview inbox, and branded transactional HTML/text
//! email templates for Laravel for Rust.
//!
//! Register [`MailKitServiceProvider`] in `src/app.rs` to add:
//! - the `"smtp"` mail driver (`MAIL_MAILER=smtp`, supporting TLS, STARTTLS, and plaintext relays),
//! - the `"preview"` mail driver (`MAIL_MAILER=preview`) paired with a strict non-production
//!   `/_mail` browser inbox UI and JSON API, and
//! - five reusable, HTML-escaped branded transactional email templates implementing
//!   [`laravel::mail::Mailable`].

pub mod config;
pub mod error;
pub mod preview;
pub mod smtp;
pub mod templates;

use laravel::config::mail::MailerConfig;
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::http::middleware::PreventRequestForgery;

pub use crate::config::{
    DEFAULT_MAIL_BRAND_ACCENT_COLOR, DEFAULT_MAIL_ENCRYPTION, DEFAULT_MAIL_HOST,
    DEFAULT_MAIL_PORT_NONE, DEFAULT_MAIL_PORT_STARTTLS, DEFAULT_MAIL_PORT_TLS,
    DEFAULT_MAIL_PREVIEW_CAPACITY, DEFAULT_MAIL_PREVIEW_PATH, DEFAULT_PREVIEW_MAILER_NAME,
    DEFAULT_SMTP_MAILER_NAME, DEFAULT_SMTP_TIMEOUT_SECS, MailKitConfig, SmtpEncryption,
    ValidatedSmtpConfig, is_preview_allowed,
};
pub use crate::error::MailKitError;
pub use crate::preview::{
    PreviewAttachment, PreviewEmail, PreviewEmailSummary, PreviewMailbox, PreviewTransport,
    render_inbox_html,
};
pub use crate::smtp::SmtpTransport;
pub use crate::templates::{
    ChangeEmailTemplate, ChangelogEmailTemplate, MailBrand, RenderedEmail,
    ResetPasswordEmailTemplate, ValidatedBrand, VerificationEmailTemplate, WelcomeEmailTemplate,
    html_escape, validate_accent_color, validate_http_url,
};

/// Registers the `"smtp"` and `"preview"` mail drivers/mailers, [`PreviewMailbox`] and
/// [`MailBrand`] singletons, and non-production `/_mail` preview inbox routes.
#[derive(Debug, Default, Clone, Copy)]
pub struct MailKitServiceProvider;

impl ServiceProvider for MailKitServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
        let kit = config.section::<MailKitConfig>().clone();
        let (smtp_mailer, preview_mailer) = match kit.validate_mailer_names() {
            Ok((smtp, preview)) => (smtp.to_owned(), preview.to_owned()),
            Err(err) => panic!("{err}"),
        };

        config
            .mail
            .add_mailer(smtp_mailer, MailerConfig::custom("smtp"))
            .add_mailer(preview_mailer, MailerConfig::custom("preview"));
    }

    fn register(&self, app: &mut Registrar) {
        let cfg = app.config().section::<MailKitConfig>().clone();

        app.singleton(async |app| {
            let config = app.config().section::<MailKitConfig>();
            Ok(PreviewMailbox::new(config.effective_preview_capacity()))
        });

        app.singleton(async |app| Ok(MailBrand::from_laravel_config(app.config())));

        app.mail().extend("smtp", async |app, _definition| {
            let config = app.config().section::<MailKitConfig>().clone();
            SmtpTransport::from_config(config).map_err(Into::into)
        });

        app.mail().extend("preview", async |app, _definition| {
            if crate::config::is_production_env(&app.config().app.env) {
                return Err(MailKitError::InvalidConfig(
                    "The preview mail transport is unavailable in production.".into(),
                )
                .into());
            }
            let mailbox = app.resolve::<PreviewMailbox>().await?;
            Ok(PreviewTransport::new((*mailbox).clone()))
        });

        let prefix = match cfg.normalized_preview_path() {
            Ok(prefix) => prefix,
            Err(err) => {
                tracing::error!(
                    error = %err,
                    "Invalid MAIL_PREVIEW_PATH configuration; preview routes not registered"
                );
                return;
            }
        };
        let messages_path = format!("{prefix}/api/messages");
        let message_path = format!("{prefix}/api/messages/{{id}}");
        let clear_path = format!("{prefix}/api/clear");

        app.routing().routes(move |route| {
            route.get(&prefix, preview::handle_inbox_ui);
            route.get(&messages_path, preview::handle_list_messages);
            route.get(&message_path, preview::handle_get_message);
            route
                .delete(&messages_path, preview::handle_clear_messages)
                .without_middleware::<PreventRequestForgery>();
            route
                .post(&clear_path, preview::handle_clear_messages_post)
                .without_middleware::<PreventRequestForgery>();
            route
                .delete(&message_path, preview::handle_delete_message)
                .without_middleware::<PreventRequestForgery>();
        });
    }
}
