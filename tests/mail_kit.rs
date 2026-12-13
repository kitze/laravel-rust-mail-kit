use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use laravel::config::app::Environment;
use laravel::mail::{self, Attachment, Message};
use laravel::testing::prelude::*;
use laravel_rust_mail_kit::{
    ChangeEmailTemplate, ChangelogEmailTemplate, MailBrand, MailKitConfig, MailKitError,
    MailKitServiceProvider, PreviewMailbox, ResetPasswordEmailTemplate, SmtpEncryption,
    SmtpTransport, VerificationEmailTemplate, WelcomeEmailTemplate, is_preview_allowed,
};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

fn create_preview_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(MailKitServiceProvider);
        })
        .with_envs([
            ("APP_NAME", "Zero To Shipped"),
            ("APP_ENV", "local"),
            ("MAIL_MAILER", "preview"),
            ("MAIL_FROM_ADDRESS", "hello@zerotoshipped.com"),
            ("MAIL_FROM_NAME", "Zero To Shipped"),
            ("MAIL_PREVIEW_PATH", "/_mail"),
            ("MAIL_PREVIEW_CAPACITY", "50"),
            ("MAIL_BRAND_NAME", "Zero To Shipped"),
            ("MAIL_BRAND_ACCENT_COLOR", "#4f46e5"),
            ("MAIL_BRAND_LOGO_URL", "https://zerotoshipped.com/logo.png"),
            ("MAIL_BRAND_SUPPORT_EMAIL", "support@zerotoshipped.com"),
            ("MAIL_BRAND_APP_URL", "https://zerotoshipped.com"),
        ])
        .create()
}

fn create_production_app_with_preview_flag_true() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(MailKitServiceProvider);
        })
        .with_envs([
            ("APP_ENV", "production"),
            ("MAIL_MAILER", "preview"),
            ("MAIL_PREVIEW_ENABLED", "true"),
            ("MAIL_PREVIEW_PATH", "/_mail"),
        ])
        .create()
}

fn create_local_app_with_preview_disabled() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(MailKitServiceProvider);
        })
        .with_envs([
            ("APP_ENV", "local"),
            ("MAIL_MAILER", "preview"),
            ("MAIL_PREVIEW_ENABLED", "false"),
            ("MAIL_PREVIEW_PATH", "/_mail"),
        ])
        .create()
}

#[test]
fn smtp_encryption_parsing_and_port_defaults() {
    assert_eq!(
        SmtpEncryption::from_str("tls").unwrap(),
        SmtpEncryption::Tls
    );
    assert_eq!(
        SmtpEncryption::from_str("TLS").unwrap(),
        SmtpEncryption::Tls
    );
    assert_eq!(
        SmtpEncryption::from_str("ssl").unwrap(),
        SmtpEncryption::Tls
    );
    assert_eq!(
        SmtpEncryption::from_str("SMTPS").unwrap(),
        SmtpEncryption::Tls
    );
    assert_eq!(
        SmtpEncryption::from_str("starttls").unwrap(),
        SmtpEncryption::Starttls
    );
    assert_eq!(
        SmtpEncryption::from_str(" STARTTLS ").unwrap(),
        SmtpEncryption::Starttls
    );
    assert_eq!(
        SmtpEncryption::from_str("none").unwrap(),
        SmtpEncryption::None
    );
    assert_eq!(
        SmtpEncryption::from_str("plain").unwrap(),
        SmtpEncryption::None
    );
    assert_eq!(SmtpEncryption::from_str("").unwrap(), SmtpEncryption::None);
    assert!(matches!(
        SmtpEncryption::from_str("rot13"),
        Err(MailKitError::InvalidEncryption(_))
    ));

    let mut cfg = MailKitConfig::default();
    assert_eq!(cfg.effective_port().unwrap(), 587);

    cfg.encryption = "tls".into();
    assert_eq!(cfg.effective_port().unwrap(), 465);

    cfg.encryption = "none".into();
    assert_eq!(cfg.effective_port().unwrap(), 25);

    cfg.port = Some(1025);
    assert_eq!(cfg.effective_port().unwrap(), 1025);
}

#[test]
fn smtp_config_validation_redaction_and_clamping() {
    let mut cfg = MailKitConfig::smtp("smtp.example.com", 587, SmtpEncryption::Starttls);
    cfg.username = "apikey".into();
    cfg.password = "super_secret_smtp_password_999".into();

    let cfg_dbg = format!("{cfg:?}");
    assert!(!cfg_dbg.contains("super_secret_smtp_password_999"));
    assert!(cfg_dbg.contains("[REDACTED]"));

    let validated = cfg.validate_smtp_config().expect("valid smtp config");
    let val_dbg = format!("{validated:?}");
    assert!(!val_dbg.contains("super_secret_smtp_password_999"));
    assert!(val_dbg.contains("[REDACTED]"));
    assert!(validated.has_credentials());

    // Timeout and preview capacity clamping.
    cfg.smtp_timeout_secs = 0;
    assert_eq!(cfg.smtp_timeout(), Duration::from_secs(1));
    cfg.smtp_timeout_secs = 999;
    assert_eq!(cfg.smtp_timeout(), Duration::from_secs(120));

    cfg.preview_capacity = 0;
    assert_eq!(cfg.effective_preview_capacity(), 1);
    cfg.preview_capacity = 50_000;
    assert_eq!(cfg.effective_preview_capacity(), 1000);

    // Invalid hosts, port 0, invalid encryption, control characters rejected.
    let mut bad = MailKitConfig::default();
    bad.host = "".into();
    assert!(bad.validate_smtp_config().is_err());

    bad.host = "smtp://smtp.example.com".into();
    assert!(bad.validate_smtp_config().is_err());

    bad.host = "smtp.example.com".into();
    bad.port = Some(0);
    assert!(bad.validate_smtp_config().is_err());

    bad.port = Some(587);
    bad.encryption = "bogus".into();
    assert!(bad.validate_smtp_config().is_err());

    bad.encryption = "starttls".into();
    bad.password = "bad\r\npass".into();
    assert!(bad.validate_smtp_config().is_err());

    // Invalid preview paths rejected.
    bad.preview_path = "no-leading-slash".into();
    assert!(bad.normalized_preview_path().is_err());
    bad.preview_path = "/_mail/../secret".into();
    assert!(bad.normalized_preview_path().is_err());
    bad.preview_path = "/_mail/".into();
    assert_eq!(bad.normalized_preview_path().unwrap(), "/_mail");
}

#[test]
fn smtp_transport_builds_for_all_three_encryption_modes_and_redacts_debug() {
    for (mode, port) in [
        (SmtpEncryption::Tls, 465),
        (SmtpEncryption::Starttls, 587),
        (SmtpEncryption::None, 1025),
    ] {
        let mut cfg = MailKitConfig::smtp("smtp.example.com", port, mode);
        cfg.username = "mailer".into();
        cfg.password = "top_secret_pw_xyz".into();

        let transport = SmtpTransport::from_config(cfg).expect("transport should build");
        assert_eq!(transport.host(), "smtp.example.com");
        assert_eq!(transport.port(), port);
        assert_eq!(transport.encryption(), mode);
        assert!(transport.has_credentials());

        let dbg = format!("{transport:?}");
        assert!(!dbg.contains("top_secret_pw_xyz"));
    }
}

#[derive(Debug, Default)]
struct CapturedSmtpSession {
    mail_from: Option<String>,
    rcpt_to: Vec<String>,
    data: String,
}

async fn spawn_mock_smtp_server() -> (u16, Arc<Mutex<CapturedSmtpSession>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local mock smtp port");
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(CapturedSmtpSession::default()));
    let captured_clone = Arc::clone(&captured);

    tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);

        let _ = writer.write_all(b"220 localhost ESMTP mock\r\n").await;

        let mut line = String::new();
        loop {
            line.clear();
            let Ok(n) = reader.read_line(&mut line).await else {
                break;
            };
            if n == 0 {
                break;
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            let upper = trimmed.to_ascii_uppercase();

            if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                let _ = writer.write_all(b"250-localhost\r\n250 8BITMIME\r\n").await;
            } else if upper.starts_with("MAIL FROM:") {
                captured_clone.lock().unwrap().mail_from = Some(trimmed.to_owned());
                let _ = writer.write_all(b"250 OK\r\n").await;
            } else if upper.starts_with("RCPT TO:") {
                captured_clone
                    .lock()
                    .unwrap()
                    .rcpt_to
                    .push(trimmed.to_owned());
                let _ = writer.write_all(b"250 OK\r\n").await;
            } else if upper == "DATA" {
                let _ = writer
                    .write_all(b"354 Start mail input; end with <CRLF>.<CRLF>\r\n")
                    .await;
                let mut body = String::new();
                loop {
                    line.clear();
                    let Ok(dn) = reader.read_line(&mut line).await else {
                        break;
                    };
                    if dn == 0 {
                        break;
                    }
                    if line == ".\r\n" || line == ".\n" {
                        break;
                    }
                    body.push_str(&line);
                }
                captured_clone.lock().unwrap().data = body;
                let _ = writer.write_all(b"250 OK: queued as mock_123\r\n").await;
            } else if upper == "QUIT" {
                let _ = writer.write_all(b"221 Bye\r\n").await;
                break;
            } else {
                let _ = writer.write_all(b"250 OK\r\n").await;
            }
        }
    });

    (port, captured)
}

#[tokio::test]
async fn smtp_transport_delivers_mime_and_full_envelope_to_mock_server() -> laravel::Result<()> {
    let (port, captured) = spawn_mock_smtp_server().await;
    let port_str = port.to_string();

    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(MailKitServiceProvider);
        })
        .with_envs([
            ("MAIL_MAILER", "smtp"),
            ("MAIL_FROM_ADDRESS", "sender@example.com"),
            ("MAIL_FROM_NAME", "Mail Kit"),
            ("MAIL_HOST", "127.0.0.1"),
            ("MAIL_PORT", port_str.as_str()),
            ("MAIL_ENCRYPTION", "none"),
        ])
        .create();

    app.scope(async || {
        let sent = mail::to("alice@example.com")
            .cc("cc@example.com")
            .bcc("bcc@example.com")
            .send(
                Message::new()
                    .subject("SMTP Delivery Test")
                    .html("<p>Hello from <strong>SMTP</strong></p>")
                    .text("Hello from SMTP")
                    .header("X-Mail-Kit", "v0.2.0")
                    .attach(Attachment::from_bytes(
                        b"invoice-bytes".as_slice(),
                        "invoice.txt",
                    )),
            )
            .await?;

        assert!(sent.id().is_some_and(|id| !id.is_empty()));
        Ok::<_, laravel::Error>(())
    })
    .await?;

    let session = captured.lock().unwrap();
    assert_eq!(
        session.mail_from.as_deref(),
        Some("MAIL FROM:<sender@example.com>")
    );
    assert_eq!(
        session.rcpt_to,
        vec![
            "RCPT TO:<alice@example.com>",
            "RCPT TO:<cc@example.com>",
            "RCPT TO:<bcc@example.com>",
        ]
    );
    assert!(session.data.contains("Subject: SMTP Delivery Test"));
    assert!(session.data.contains("X-Mail-Kit: v0.2.0"));
    assert!(session.data.contains("Hello from SMTP"));
    assert!(session.data.contains("invoice.txt"));
    // Bcc must never appear in MIME headers.
    assert!(!session.data.contains("bcc@example.com"));

    Ok(())
}

#[test]
fn preview_mailbox_capacity_eviction_and_crud() {
    let mailbox = PreviewMailbox::new(3);
    assert_eq!(mailbox.capacity(), 3);
    assert!(mailbox.is_empty());

    for i in 1..=5 {
        mailbox.record_preview(laravel_rust_mail_kit::PreviewEmail {
            id: format!("msg-{i}"),
            from: "sender@example.com".into(),
            to: vec!["alice@example.com".into()],
            cc: vec![],
            bcc: vec![],
            reply_to: vec![],
            subject: format!("Subject {i}"),
            html: Some(format!("<p>Body {i}</p>")),
            text: Some(format!("Body {i}")),
            headers: vec![],
            tags: vec![],
            attachments: vec![],
            received_at: 1_700_000_000 + i,
        });
    }

    assert_eq!(mailbox.len(), 3);
    let ids: Vec<String> = mailbox.list().into_iter().map(|m| m.id).collect();
    // Newest first, oldest two evicted.
    assert_eq!(ids, vec!["msg-5", "msg-4", "msg-3"]);
    assert!(mailbox.get("msg-1").is_none());
    assert_eq!(mailbox.get("msg-4").unwrap().subject, "Subject 4");

    assert!(mailbox.delete("msg-4"));
    assert!(!mailbox.delete("msg-4"));
    assert_eq!(mailbox.len(), 2);

    assert_eq!(mailbox.clear(), 2);
    assert!(mailbox.is_empty());
}

#[test]
fn preview_allowed_gate_strictly_blocks_production() {
    let mut cfg = MailKitConfig::default();

    // Unset preview_enabled: allowed in local/testing, denied in staging/production.
    assert!(is_preview_allowed(&cfg, &Environment::Local));
    assert!(is_preview_allowed(&cfg, &Environment::Testing));
    assert!(!is_preview_allowed(&cfg, &Environment::Staging));
    assert!(!is_preview_allowed(&cfg, &Environment::Production));
    assert!(!is_preview_allowed(
        &cfg,
        &Environment::Other("Production".into())
    ));
    assert!(!is_preview_allowed(
        &cfg,
        &Environment::Other("prod".into())
    ));

    // Explicit true: STILL strictly denied in production!
    cfg.preview_enabled = Some(true);
    assert!(is_preview_allowed(&cfg, &Environment::Local));
    assert!(is_preview_allowed(&cfg, &Environment::Staging));
    assert!(!is_preview_allowed(&cfg, &Environment::Production));
    assert!(!is_preview_allowed(
        &cfg,
        &Environment::Other("PRODUCTION".into())
    ));
    assert!(!is_preview_allowed(
        &cfg,
        &Environment::Other("prod".into())
    ));

    // Explicit false: denied everywhere.
    cfg.preview_enabled = Some(false);
    assert!(!is_preview_allowed(&cfg, &Environment::Local));
    assert!(!is_preview_allowed(&cfg, &Environment::Testing));
    assert!(!is_preview_allowed(&cfg, &Environment::Production));
}

#[laravel::test(app = create_preview_app)]
async fn preview_transport_and_http_inbox_full_lifecycle(app: Application) -> laravel::Result<()> {
    let sent1 = mail::to("alice@example.com")
        .cc("team@example.com")
        .send(
            Message::new()
                .subject("First <script>alert(1)</script> Email")
                .html("<h1>Hello</h1><script>alert('xss')</script>")
                .text("Plain body <script>alert(2)</script>")
                .header("X-Trace", "abc-123")
                .tag("category", "transactional")
                .attach(Attachment::from_bytes(b"pdf".as_slice(), "receipt.pdf")),
        )
        .await?;
    assert!(sent1.id().is_some_and(|id| id.starts_with("preview:")));

    let sent2 = mail::to("bob@example.com")
        .send(
            Message::new()
                .subject("Second Email")
                .html("<p>Second</p>")
                .text("Second"),
        )
        .await?;
    assert!(sent2.id().is_some_and(|id| id.starts_with("preview:")));

    // GET /_mail/api/messages returns newest-first JSON.
    let list_resp = app.get("/_mail/api/messages").await;
    list_resp.assert_ok();
    let list_json: Value = list_resp.json();
    assert_eq!(list_json["count"], 2);
    assert_eq!(list_json["messages"][0]["subject"], "Second Email");
    assert_eq!(
        list_json["messages"][1]["subject"],
        "First <script>alert(1)</script> Email"
    );
    assert_eq!(
        list_json["messages"][1]["attachments"][0]["fileName"],
        "receipt.pdf"
    );

    let first_id = list_json["messages"][1]["id"]
        .as_str()
        .expect("first id")
        .to_owned();
    let second_id = list_json["messages"][0]["id"]
        .as_str()
        .expect("second id")
        .to_owned();

    // GET /_mail HTML UI escapes XSS and sandboxes HTML preview inside iframe srcdoc.
    let ui_resp = app.get("/_mail").await;
    ui_resp.assert_ok();
    let ui_html = ui_resp.text();
    assert!(ui_html.contains("Local Mail Preview"));
    assert!(ui_html.contains("sandbox=\"\""));
    assert!(ui_html.contains("srcdoc="));
    assert!(ui_html.contains("First &lt;script&gt;alert(1)&lt;/script&gt; Email"));
    assert!(!ui_html.contains("<script>alert(1)</script>"));
    assert!(!ui_html.contains("<script>alert('xss')</script>"));

    // GET /_mail/api/messages/{id}
    let single_resp = app.get(format!("/_mail/api/messages/{first_id}")).await;
    single_resp.assert_ok();
    let single_json: Value = single_resp.json();
    assert_eq!(single_json["id"], first_id);
    assert_eq!(single_json["cc"][0], "team@example.com");

    // Unknown ID returns 404.
    app.get("/_mail/api/messages/does-not-exist")
        .await
        .assert_not_found();

    // DELETE /_mail/api/messages/{id}
    let del_resp = app.delete(format!("/_mail/api/messages/{second_id}")).await;
    del_resp.assert_ok();
    let del_json: Value = del_resp.json();
    assert_eq!(del_json["deleted"], true);
    assert_eq!(del_json["id"], second_id);

    app.delete(format!("/_mail/api/messages/{second_id}"))
        .await
        .assert_not_found();

    // DELETE /_mail/api/messages clears remaining inbox.
    let clear_resp = app.delete("/_mail/api/messages").await;
    clear_resp.assert_ok();
    let clear_json: Value = clear_resp.json();
    assert_eq!(clear_json["cleared"], 1);

    // POST /_mail/api/clear also clears.
    mail::to("carol@example.com")
        .send(Message::new().subject("Third").text("Hi"))
        .await?;
    let clear_post = app.post("/_mail/api/clear").await;
    clear_post.assert_ok();
    assert_eq!(clear_post.json()["cleared"], 1);

    let final_list: Value = app.get("/_mail/api/messages").await.json();
    assert_eq!(final_list["count"], 0);

    Ok(())
}

#[laravel::test(app = create_production_app_with_preview_flag_true)]
async fn preview_routes_strictly_404_in_production_even_when_enabled(
    app: Application,
) -> laravel::Result<()> {
    // Seed a message in memory to confirm data is completely inaccessible in production.
    let mailbox = app.resolve::<PreviewMailbox>().await;
    mailbox.record_preview(laravel_rust_mail_kit::PreviewEmail {
        id: "prod-secret-1".into(),
        from: "no-reply@example.com".into(),
        to: vec!["vip@example.com".into()],
        cc: vec![],
        bcc: vec![],
        reply_to: vec![],
        subject: "Secret Reset Link".into(),
        html: Some("<p>secret</p>".into()),
        text: Some("secret".into()),
        headers: vec![],
        tags: vec![],
        attachments: vec![],
        received_at: 1_700_000_000,
    });

    app.get("/_mail").await.assert_not_found();
    app.get("/_mail/api/messages").await.assert_not_found();
    app.get("/_mail/api/messages/prod-secret-1")
        .await
        .assert_not_found();
    app.delete("/_mail/api/messages").await.assert_not_found();
    app.delete("/_mail/api/messages/prod-secret-1")
        .await
        .assert_not_found();
    app.post("/_mail/api/clear").await.assert_not_found();

    Ok(())
}

#[laravel::test(app = create_local_app_with_preview_disabled)]
async fn preview_routes_return_404_when_disabled_in_local(app: Application) -> laravel::Result<()> {
    app.get("/_mail").await.assert_not_found();
    app.get("/_mail/api/messages").await.assert_not_found();
    app.delete("/_mail/api/messages").await.assert_not_found();
    app.post("/_mail/api/clear").await.assert_not_found();

    Ok(())
}

#[test]
fn all_five_templates_render_html_and_text_with_custom_brand() {
    let brand = MailBrand::new("Zero To Shipped")
        .accent_color("#4f46e5")
        .logo_url("https://zerotoshipped.com/logo.png")
        .support_email("support@zerotoshipped.com")
        .app_url("https://zerotoshipped.com")
        .footer_text("Built with Laravel for Rust.");

    // 1. Verification
    let verify = VerificationEmailTemplate::new("https://zerotoshipped.com/verify?token=v123")
        .user_name("Alice")
        .expires_in("24 hours")
        .render(&brand)
        .expect("render verification");
    assert!(verify.subject.contains("Zero To Shipped"));
    assert!(verify.html.contains("Verify Your Email Address"));
    assert!(
        verify
            .html
            .contains("https://zerotoshipped.com/verify?token=v123")
    );
    assert!(verify.html.contains("background-color:#4f46e5"));
    assert!(verify.html.contains("https://zerotoshipped.com/logo.png"));
    assert!(verify.html.contains("mailto:support@zerotoshipped.com"));
    assert!(verify.html.contains("24 hours"));
    assert!(
        verify
            .text
            .contains("https://zerotoshipped.com/verify?token=v123")
    );
    assert!(verify.text.contains("Alice"));
    let _msg = verify.into_message();

    // 2. Reset Password
    let reset = ResetPasswordEmailTemplate::new("https://zerotoshipped.com/reset?token=r456")
        .user_name("Alice")
        .expires_in("60 minutes")
        .render(&brand)
        .expect("render reset password");
    assert!(reset.subject.contains("Reset your password"));
    assert!(reset.html.contains("Reset Your Password"));
    assert!(reset.html.contains("60 minutes"));
    assert!(
        reset
            .html
            .contains("https://zerotoshipped.com/reset?token=r456")
    );
    assert!(
        reset
            .text
            .contains("https://zerotoshipped.com/reset?token=r456")
    );

    // 3. Change Email
    let change = ChangeEmailTemplate::new("https://zerotoshipped.com/confirm-email?token=c789")
        .new_email("new-alice@example.com")
        .user_name("Alice")
        .render(&brand)
        .expect("render change email");
    assert!(change.subject.contains("Confirm your new email address"));
    assert!(change.html.contains("new-alice@example.com"));
    assert!(change.html.contains("Confirm New Email"));
    assert!(change.text.contains("new-alice@example.com"));
    assert!(
        change
            .text
            .contains("https://zerotoshipped.com/confirm-email?token=c789")
    );

    // 4. Welcome
    let welcome = WelcomeEmailTemplate::new("Alice")
        .cta("Open Dashboard", "https://zerotoshipped.com/dashboard")
        .render(&brand)
        .expect("render welcome");
    assert_eq!(welcome.subject, "Welcome to Zero To Shipped!");
    assert!(welcome.html.contains("Hello Alice,"));
    assert!(welcome.html.contains("Open Dashboard"));
    assert!(welcome.html.contains("https://zerotoshipped.com/dashboard"));
    assert!(
        welcome
            .text
            .contains("Open Dashboard: https://zerotoshipped.com/dashboard")
    );

    // 5. Changelog
    let changelog = ChangelogEmailTemplate::new("2.1.0", "December 4, 2026")
        .title("Winter Ship")
        .user_name("Alice")
        .major_features(["Async rustls SMTP", "Built-in /_mail inbox"])
        .bug_fixes(["Fixed header wrapping"])
        .cta(
            "Read Full Changelog",
            "https://zerotoshipped.com/changelog/2.1.0",
        )
        .show_beta_badge(true)
        .render(&brand)
        .expect("render changelog");
    assert!(changelog.subject.contains("2.1.0"));
    assert!(changelog.subject.contains("Winter Ship"));
    assert!(changelog.html.contains("BETA"));
    assert!(changelog.html.contains("New Features"));
    assert!(changelog.html.contains("Async rustls SMTP"));
    assert!(changelog.html.contains("Bug Fixes"));
    assert!(changelog.html.contains("Fixed header wrapping"));
    assert!(changelog.html.contains("Read Full Changelog"));
    assert!(changelog.text.contains("[BETA]"));
    assert!(changelog.text.contains("- Async rustls SMTP"));
    assert!(changelog.text.contains("- Fixed header wrapping"));
}

#[test]
fn templates_escape_xss_payloads_everywhere() {
    let xss = r#"<script>alert(1)</script><img src=x onerror="evil()">"#;
    let brand = MailBrand::new(format!("Brand {xss}"))
        .accent_color("#111827")
        .footer_text(format!("Footer {xss}"));

    let rendered_all = [
        VerificationEmailTemplate::new("https://example.com/verify")
            .user_name(xss)
            .expires_in(xss)
            .render(&brand)
            .unwrap(),
        ResetPasswordEmailTemplate::new("https://example.com/reset")
            .user_name(xss)
            .expires_in(xss)
            .render(&brand)
            .unwrap(),
        ChangeEmailTemplate::new("https://example.com/confirm")
            .new_email(xss)
            .user_name(xss)
            .render(&brand)
            .unwrap(),
        WelcomeEmailTemplate::new(xss)
            .cta(xss, "https://example.com/app")
            .render(&brand)
            .unwrap(),
        ChangelogEmailTemplate::new(xss, xss)
            .title(xss)
            .user_name(xss)
            .add_feature(xss)
            .add_bug_fix(xss)
            .cta(xss, "https://example.com/changelog")
            .render(&brand)
            .unwrap(),
    ];

    for email in rendered_all {
        assert!(!email.html.contains("<script>"));
        assert!(!email.html.contains("<img src=x"));
        assert!(email.html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }
}

#[test]
fn templates_and_brand_reject_javascript_urls_and_unsafe_styling() {
    let safe_brand = MailBrand::new("SafeApp");

    for bad_url in [
        "javascript:alert(1)",
        "JAVASCRIPT:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:msgbox(1)",
        "file:///etc/passwd",
        "",
    ] {
        assert!(matches!(
            VerificationEmailTemplate::new(bad_url).render(&safe_brand),
            Err(MailKitError::InvalidTemplateUrl(_))
        ));
        assert!(matches!(
            ResetPasswordEmailTemplate::new(bad_url).render(&safe_brand),
            Err(MailKitError::InvalidTemplateUrl(_))
        ));
        assert!(matches!(
            ChangeEmailTemplate::new(bad_url).render(&safe_brand),
            Err(MailKitError::InvalidTemplateUrl(_))
        ));
    }

    assert!(matches!(
        WelcomeEmailTemplate::new("Alice")
            .cta("Click", "javascript:alert(1)")
            .render(&safe_brand),
        Err(MailKitError::InvalidTemplateUrl(_))
    ));
    assert!(matches!(
        ChangelogEmailTemplate::new("1.0.0", "Today")
            .cta("Read", "javascript:alert(1)")
            .render(&safe_brand),
        Err(MailKitError::InvalidTemplateUrl(_))
    ));

    // Unsafe brand logo_url, app_url, accent_color, support_email.
    assert!(
        MailBrand::new("App")
            .logo_url("javascript:alert(1)")
            .validate()
            .is_err()
    );
    assert!(
        MailBrand::new("App")
            .app_url("javascript:alert(1)")
            .validate()
            .is_err()
    );
    assert!(
        MailBrand::new("App")
            .accent_color("#111827; background:url(https://evil.test)")
            .validate()
            .is_err()
    );
    assert!(
        MailBrand::new("App")
            .accent_color("red")
            .validate()
            .is_err()
    );
    assert!(
        MailBrand::new("App")
            .support_email("bad<script>@example.com")
            .validate()
            .is_err()
    );
}

#[laravel::test(app = create_preview_app)]
async fn templates_send_as_laravel_mailables_with_configured_brand(
    app: Application,
) -> laravel::Result<()> {
    let brand = app.resolve::<MailBrand>().await;
    assert_eq!(brand.name, "Zero To Shipped");
    assert_eq!(brand.accent_color, "#4f46e5");
    assert_eq!(
        brand.logo_url.as_deref(),
        Some("https://zerotoshipped.com/logo.png")
    );
    assert_eq!(
        brand.support_email.as_deref(),
        Some("support@zerotoshipped.com")
    );

    mail::to("alice@example.com")
        .send(
            VerificationEmailTemplate::new("https://zerotoshipped.com/verify?t=1")
                .user_name("Alice")
                .expires_in("24 hours"),
        )
        .await?;

    mail::to("alice@example.com")
        .send(
            ResetPasswordEmailTemplate::new("https://zerotoshipped.com/reset?t=2")
                .user_name("Alice"),
        )
        .await?;

    mail::to("alice@example.com")
        .send(
            ChangeEmailTemplate::new("https://zerotoshipped.com/confirm?t=3")
                .new_email("alice+new@example.com"),
        )
        .await?;

    mail::to("alice@example.com")
        .send(WelcomeEmailTemplate::new("Alice").cta("Go", "https://zerotoshipped.com/home"))
        .await?;

    mail::to("alice@example.com")
        .send(
            ChangelogEmailTemplate::new("1.2.0", "Dec 4, 2026")
                .add_feature("New mail kit")
                .add_bug_fix("Zero bugs")
                .cta("View", "https://zerotoshipped.com/changelog"),
        )
        .await?;

    // Reject javascript: URL even through laravel::mail::to(...).send(...)
    let err = mail::to("alice@example.com")
        .send(VerificationEmailTemplate::new("javascript:alert(1)"))
        .await
        .expect_err("javascript URL should fail mailable build");
    assert!(err.to_string().contains("scheme 'javascript'"));

    let mailbox = app.resolve::<PreviewMailbox>().await;
    assert_eq!(mailbox.len(), 5);

    for msg in mailbox.list() {
        let html = msg.html.as_deref().expect("html body");
        let text = msg.text.as_deref().expect("text body");
        assert!(html.contains("Zero To Shipped"));
        assert!(html.contains("#4f46e5"));
        assert!(html.contains("https://zerotoshipped.com/logo.png"));
        assert!(html.contains("support@zerotoshipped.com"));
        assert!(!text.is_empty());
    }

    Ok(())
}

#[laravel::test(app = create_preview_app)]
async fn smtp_build_envelope_rejects_empty_recipients(_app: Application) -> laravel::Result<()> {
    let email = mail::render(Message::new().subject("No recipients").text("Body"))?;
    let err = SmtpTransport::build_envelope(&email).expect_err("empty recipients must fail");
    assert!(matches!(err, MailKitError::InvalidRecipient(_)));
    Ok(())
}

fn create_custom_preview_path_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(MailKitServiceProvider);
        })
        .with_envs([
            ("APP_ENV", "local"),
            ("MAIL_MAILER", "preview"),
            ("MAIL_PREVIEW_PATH", "/_dev_mail"),
        ])
        .create()
}

#[laravel::test(app = create_custom_preview_path_app)]
async fn custom_preview_path_mounts_cleanly(app: Application) -> laravel::Result<()> {
    app.get("/_dev_mail").await.assert_ok();
    app.get("/_dev_mail/api/messages").await.assert_ok();
    app.get("/_mail").await.assert_not_found();
    Ok(())
}

#[test]
fn auth_templates_redact_debug_and_support_email_blocks_mailto_injection() {
    let verify = VerificationEmailTemplate::new("https://example.com/verify/secret-path-token?t=V1");
    let reset = ResetPasswordEmailTemplate::new("https://example.com/reset?token=SECRET_RESET_99");
    let change = ChangeEmailTemplate::new("https://example.com/confirm/SECRET_CHANGE_88");

    for (dbg, secret) in [
        (format!("{verify:?}"), "secret-path-token"),
        (format!("{reset:?}"), "SECRET_RESET_99"),
        (format!("{change:?}"), "SECRET_CHANGE_88"),
    ] {
        assert!(!dbg.contains(secret), "Debug leaked token: {dbg}");
        assert!(dbg.contains("[REDACTED]"), "Debug missing redaction: {dbg}");
    }

    for injected in [
        "support@example.com?bcc=attacker%40evil.test",
        "support@example.com#fragment",
        "support@example.com&subject=phish",
        "support@example.com,extra@evil.test",
        "support@localhost",
    ] {
        assert!(
            MailBrand::new("App").support_email(injected).validate().is_err(),
            "expected mailto injection '{injected}' to be rejected"
        );
    }
}

#[laravel::test(app = create_preview_app)]
async fn preview_mutations_reject_cross_origin_browser_requests(
    app: Application,
) -> laravel::Result<()> {
    mail::to("alice@example.com")
        .send(Message::new().subject("Keep me").text("Body"))
        .await?;

    let mailbox = app.resolve::<PreviewMailbox>().await;
    assert_eq!(mailbox.len(), 1);
    let msg_id = mailbox.list()[0].id.clone();

    // Cross-site simple form POST must be rejected with 403 and keep mailbox intact.
    app.post("/_mail/api/clear")
        .header("sec-fetch-site", "cross-site")
        .header("origin", "https://evil.example")
        .header("host", "localhost:8000")
        .await
        .assert_forbidden();
    assert_eq!(mailbox.len(), 1);

    // Mismatched Origin (even without Sec-Fetch-Site) must be rejected with 403.
    app.post("/_mail/api/clear")
        .header("origin", "http://localhost:9999")
        .header("host", "localhost:8000")
        .await
        .assert_forbidden();
    assert_eq!(mailbox.len(), 1);

    // Cross-site DELETE must also be rejected with 403.
    app.delete(format!("/_mail/api/messages/{msg_id}"))
        .header("sec-fetch-site", "cross-site")
        .await
        .assert_forbidden();
    assert_eq!(mailbox.len(), 1);

    // Same-origin UI request succeeds.
    app.delete("/_mail/api/messages")
        .header("sec-fetch-site", "same-origin")
        .header("origin", "http://localhost:8000")
        .header("host", "localhost:8000")
        .await
        .assert_ok();
    assert!(mailbox.is_empty());

    Ok(())
}

#[laravel::test(app = create_production_app_with_preview_flag_true)]
async fn preview_transport_refuses_delivery_in_production(
    app: Application,
) -> laravel::Result<()> {
    let err = mail::to("vip@example.com")
        .send(Message::new().subject("Receipt").text("Body"))
        .await
        .expect_err("preview mailer must fail in production instead of silently succeeding");
    assert!(
        err.to_string().contains("production"),
        "unexpected error: {err}"
    );

    let mailbox = app.resolve::<PreviewMailbox>().await;
    assert!(
        mailbox.is_empty(),
        "production send failure must leave preview mailbox empty"
    );

    Ok(())
}

#[test]
fn mailer_name_collision_smtp_host_port_and_support_email_validation() {
    // Mailer name collisions
    let mut cfg = MailKitConfig::default();
    assert!(cfg.validate_mailer_names().is_ok());

    cfg.smtp_mailer_name = "shared".into();
    cfg.preview_mailer_name = "shared".into();
    assert!(cfg.validate_mailer_names().is_err());

    cfg.smtp_mailer_name = "preview".into();
    cfg.preview_mailer_name = "preview".into();
    assert!(cfg.validate_mailer_names().is_err());

    // Invalid preview name falls back to default "preview", colliding with smtp_mailer_name="preview".
    cfg.smtp_mailer_name = "preview".into();
    cfg.preview_mailer_name = "bad name!".into();
    assert!(cfg.validate_mailer_names().is_err());

    // SMTP host validation rejects embedded ports while preserving IPv4/IPv6/hostnames.
    for valid_host in ["localhost", "smtp.example.com", "127.0.0.1", "::1"] {
        let smtp_cfg = MailKitConfig::smtp(valid_host, 587, SmtpEncryption::Starttls);
        assert!(
            smtp_cfg.validate_smtp_config().is_ok(),
            "expected valid host: {valid_host}"
        );
    }
    for bad_host in ["smtp.example.com:587", "127.0.0.1:1025", "[::1]:587", "-bad.example.com"] {
        let smtp_cfg = MailKitConfig::smtp(bad_host, 587, SmtpEncryption::Starttls);
        assert!(
            smtp_cfg.validate_smtp_config().is_err(),
            "expected invalid host: {bad_host}"
        );
    }

    // Support email validation rejects malformed local-part dots and invalid domain labels.
    assert!(
        MailBrand::new("App")
            .support_email("support+billing@example.com")
            .validate()
            .is_ok()
    );
    let overlong_label = format!("help@{}.com", "a".repeat(64));
    for bad_email in [
        "support..team@example.com",
        ".support@example.com",
        "support.@example.com",
        "help@-example.com",
        "help@example-.com",
        overlong_label.as_str(),
    ] {
        assert!(
            MailBrand::new("App")
                .support_email(bad_email)
                .validate()
                .is_err(),
            "expected invalid support email: {bad_email}"
        );
    }
}

#[test]
#[should_panic(expected = "MAIL_SMTP_MAILER_NAME and MAIL_PREVIEW_MAILER_NAME must differ")]
fn colliding_mailer_names_fail_during_provider_initialization() {
    let _app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(MailKitServiceProvider);
        })
        .with_envs([("MAIL_SMTP_MAILER_NAME", "preview")])
        .create();
}

#[test]
fn duplicate_message_ids_get_unique_mailbox_ids_and_delete_independently() {
    let mailbox = PreviewMailbox::new(10);
    let make_msg = |subject: &str| laravel_rust_mail_kit::PreviewEmail {
        id: "dup-id".into(),
        from: "sender@example.com".into(),
        to: vec!["alice@example.com".into()],
        cc: vec![],
        bcc: vec![],
        reply_to: vec![],
        subject: subject.into(),
        html: Some(format!("<p>{subject}</p>")),
        text: Some(subject.into()),
        headers: vec![],
        tags: vec![],
        attachments: vec![],
        received_at: 1_700_000_000,
    };

    mailbox.record_preview(make_msg("First"));
    mailbox.record_preview(make_msg("Second"));

    let items = mailbox.list();
    assert_eq!(items.len(), 2);
    assert_ne!(items[0].id, items[1].id, "duplicate IDs must be disambiguated");
    let first_id = items[1].id.clone();
    let second_id = items[0].id.clone();
    assert_eq!(mailbox.get(&first_id).unwrap().subject, "First");
    assert_eq!(mailbox.get(&second_id).unwrap().subject, "Second");

    // Deleting the first leaves the second intact.
    assert!(mailbox.delete(&first_id));
    assert!(mailbox.get(&first_id).is_none());
    assert_eq!(mailbox.get(&second_id).unwrap().subject, "Second");

    // Also test HTML rendering for text-only first email activates Plain Text tab.
    let text_only = laravel_rust_mail_kit::PreviewEmail {
        id: "txt-1".into(),
        from: "sender@example.com".into(),
        to: vec!["alice@example.com".into()],
        cc: vec![],
        bcc: vec![],
        reply_to: vec![],
        subject: "Text Only".into(),
        html: None,
        text: Some("Just text".into()),
        headers: vec![],
        tags: vec![],
        attachments: vec![],
        received_at: 1_700_000_001,
    };
    let rendered = laravel_rust_mail_kit::render_inbox_html("/_mail", &[text_only]);
    assert!(rendered.contains(r#"class="tab" data-tab="html""#));
    assert!(rendered.contains(r#"class="tab active" data-tab="text""#));
    assert!(rendered.contains("loadGeneration"));
    assert!(rendered.contains("checkedFetch"));
    assert!(rendered.contains("normalizeTabForMessage"));
}

#[laravel::test(app = create_preview_app)]
async fn summary_list_excludes_bodies_while_single_message_returns_full_content(
    app: Application,
) -> laravel::Result<()> {
    mail::to("alice@example.com")
        .send(
            Message::new()
                .subject("Big Email")
                .html("<h1>Huge HTML Body</h1>")
                .text("Huge Text Body"),
        )
        .await?;

    let summary_resp = app.get("/_mail/api/messages?summary=true").await;
    summary_resp.assert_ok();
    let summary_json: Value = summary_resp.json();
    assert_eq!(summary_json["count"], 1);
    let item = &summary_json["messages"][0];
    assert_eq!(item["subject"], "Big Email");
    assert_eq!(item["hasHtml"], true);
    assert_eq!(item["hasText"], true);
    assert!(item.get("html").is_none(), "summary must exclude html body");
    assert!(item.get("text").is_none(), "summary must exclude text body");

    let id = item["id"].as_str().unwrap();
    let full_resp = app.get(format!("/_mail/api/messages/{id}")).await;
    full_resp.assert_ok();
    let full_json: Value = full_resp.json();
    assert_eq!(full_json["html"], "<h1>Huge HTML Body</h1>");
    assert_eq!(full_json["text"], "Huge Text Body");

    Ok(())
}

fn create_invalid_preview_path_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(MailKitServiceProvider);
        })
        .with_envs([
            ("APP_ENV", "local"),
            ("MAIL_MAILER", "preview"),
            ("MAIL_PREVIEW_PATH", "dev/mail"),
        ])
        .create()
}

#[laravel::test(app = create_invalid_preview_path_app)]
async fn invalid_preview_path_does_not_silently_register_default_route(
    app: Application,
) -> laravel::Result<()> {
    app.get("/_mail").await.assert_not_found();
    app.get("/_mail/api/messages").await.assert_not_found();
    app.get("/dev/mail").await.assert_not_found();
    Ok(())
}
