//! Integration tests for the Laravel for Rust 0.7 adapter (`ImapServiceProvider`,
//! `ImapConfig`, `Imap` facade, `ImapEventBus` + 10 events, and `ImapIdleCommand`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use laravel::Application;
use laravel_rust_imap::{
    AccountConfig, Authentication, ClientManager, Encryption, FlagDeletedEvent, FlagNewEvent, Folder,
    FolderDeletedEvent, FolderMovedEvent, FolderNewEvent, Imap, ImapConfig, ImapEvent, ImapEventBus,
    ImapIdleCommand, ImapServiceProvider, LaravelImapEvent, Message, MessageCopiedEvent, MessageDeletedEvent,
    MessageMovedEvent, MessageNewEvent, MessageRestoredEvent, ProtocolLimits, TlsVerification,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[tokio::test]
async fn service_provider_registers_manager_and_facade_resolves_accounts() {
    let app = Application::configure()
        .with_providers(|providers| {
            providers.add(ImapServiceProvider::new());
        })
        .with_config(|config, _env| {
            let section = config.section_mut::<ImapConfig>();
            section.host = "imap.example.org".into();
            section.port = 993;
            section.encryption = "ssl".into();
            section.username = "outbox@example.org".into();
            section.password = "super-secret-password".into();
            section.add_account(
                "billing",
                AccountConfig::new("billing.example.org", 143)
                    .with_encryption(Encryption::StartTls)
                    .with_credentials("billing@example.org", "billing-secret"),
            );
        })
        .create();
    app.boot().await.expect("boot app");

    // Password is never exposed in Debug output.
    let cfg_debug = format!("{:?}", app.config().section::<ImapConfig>());
    assert!(!cfg_debug.contains("super-secret-password"));
    assert!(!cfg_debug.contains("billing-secret"));
    assert!(cfg_debug.contains("[REDACTED]"));

    // Facade resolves default, named, and ad-hoc accounts.
    let default_client = Imap::client(&app).await.expect("default client");
    assert_eq!(default_client.account_config().host, "imap.example.org");
    assert_eq!(default_client.account_config().port, 993);
    assert_eq!(
        default_client.account_config().tls_verification,
        TlsVerification::DefaultRoots
    );

    let billing = Imap::account(&app, Some("billing")).await.expect("billing");
    assert_eq!(billing.account_config().host, "billing.example.org");
    assert_eq!(billing.account_config().encryption, Encryption::StartTls);

    let adhoc = Imap::make(&app, AccountConfig::new("adhoc.example.org", 993)).await;
    assert_eq!(adhoc.account_config().host, "adhoc.example.org");
}

#[tokio::test]
async fn config_env_vars_populate_imap_config_and_map_to_core() {
    let app = Application::configure()
        .with_env("IMAP_DEFAULT_ACCOUNT", "primary")
        .with_env("IMAP_HOST", "mail.example.org")
        .with_env("IMAP_PORT", "143")
        .with_env("IMAP_PROTOCOL", "imap4rev1")
        .with_env("IMAP_ENCRYPTION", "starttls")
        .with_env("IMAP_USERNAME", "inbox@example.org")
        .with_env("IMAP_PASSWORD", "oauth-bearer-token")
        .with_env("IMAP_AUTHENTICATION", "oauth")
        .with_env("IMAP_TIMEOUT", "45")
        .with_providers(|providers| {
            providers.add(ImapServiceProvider::new());
        })
        .create();
    app.boot().await.expect("boot app");

    let imap_cfg = app.config().section::<ImapConfig>();
    assert_eq!(imap_cfg.default_account, "primary");
    assert_eq!(imap_cfg.host, "mail.example.org");
    assert_eq!(imap_cfg.port, 143);
    assert_eq!(imap_cfg.protocol, "imap4rev1");
    assert_eq!(imap_cfg.encryption, "starttls");
    assert!(!imap_cfg.unsafe_disable_tls_verification);
    assert_eq!(imap_cfg.username, "inbox@example.org");
    assert_eq!(imap_cfg.authentication.as_deref(), Some("oauth"));
    assert_eq!(imap_cfg.timeout_secs, 45);

    let core = imap_cfg.to_core_config().expect("core config");
    assert_eq!(core.default_account_name(), "primary");
    let acct = core.account_config(None).expect("primary acct");
    assert_eq!(acct.host, "mail.example.org");
    assert_eq!(acct.encryption, Encryption::StartTls);
    assert_eq!(acct.authentication, Authentication::OAuth2);
    assert_eq!(acct.tls_verification, TlsVerification::DefaultRoots);
    assert_eq!(acct.timeout, Duration::from_secs(45));
}

#[test]
fn event_bus_dispatches_all_ten_laravel_imap_events() {
    let bus = ImapEventBus::new();
    let seen = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let seen_clone = Arc::clone(&seen);
    bus.listen(move |ev| {
        let label = match ev {
            LaravelImapEvent::MessageNew(e) => {
                let _: &MessageNewEvent = e;
                "message.new"
            }
            LaravelImapEvent::MessageDeleted(e) => {
                let _: &MessageDeletedEvent = e;
                "message.deleted"
            }
            LaravelImapEvent::MessageRestored(e) => {
                let _: &MessageRestoredEvent = e;
                "message.restored"
            }
            LaravelImapEvent::MessageMoved(e) => {
                let _: &MessageMovedEvent = e;
                "message.moved"
            }
            LaravelImapEvent::MessageCopied(e) => {
                let _: &MessageCopiedEvent = e;
                "message.copied"
            }
            LaravelImapEvent::FolderNew(e) => {
                let _: &FolderNewEvent = e;
                "folder.new"
            }
            LaravelImapEvent::FolderDeleted(e) => {
                let _: &FolderDeletedEvent = e;
                "folder.deleted"
            }
            LaravelImapEvent::FolderMoved(e) => {
                let _: &FolderMovedEvent = e;
                "folder.moved"
            }
            LaravelImapEvent::FlagNew(e) => {
                let _: &FlagNewEvent = e;
                "flag.new"
            }
            LaravelImapEvent::FlagDeleted(e) => {
                let _: &FlagDeletedEvent = e;
                "flag.deleted"
            }
            _ => "other",
        };
        seen_clone.lock().unwrap().push(label);
    });

    let msg = Message::from_str(
        "From: a@example.org\r\nSubject: Event Test\r\nDate: Tue, 15 Dec 2026 10:00:00 +0000\r\n\r\nHi",
        &laravel_rust_imap::Config::new(),
        &ProtocolLimits::default(),
    )
    .expect("msg");
    let folder = Folder::from_list_entry("INBOX".into(), Some("/".into()), &[], "/");
    let core_listener = bus.as_core_listener();

    for ev in [
        ImapEvent::MessageNew {
            message: Box::new(msg.clone()),
        },
        ImapEvent::MessageDeleted {
            message: Box::new(msg.clone()),
        },
        ImapEvent::MessageRestored {
            message: Box::new(msg.clone()),
        },
        ImapEvent::MessageMoved {
            old_message: Box::new(msg.clone()),
            new_message: Some(Box::new(msg.clone())),
        },
        ImapEvent::MessageCopied {
            old_message: Box::new(msg.clone()),
            new_message: Some(Box::new(msg.clone())),
        },
        ImapEvent::FolderNew {
            folder: Box::new(folder.clone()),
        },
        ImapEvent::FolderDeleted {
            folder: Box::new(folder.clone()),
        },
        ImapEvent::FolderMoved {
            old_folder: Box::new(folder.clone()),
            new_folder: Some(Box::new(folder)),
        },
        ImapEvent::FlagNew {
            message: Box::new(msg.clone()),
            flag: "Seen".into(),
        },
        ImapEvent::FlagDeleted {
            message: Box::new(msg),
            flag: "Seen".into(),
        },
    ] {
        core_listener(ev);
    }

    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            "message.new",
            "message.deleted",
            "message.restored",
            "message.moved",
            "message.copied",
            "folder.new",
            "folder.deleted",
            "folder.moved",
            "flag.new",
            "flag.deleted",
        ]
    );
}

#[tokio::test]
async fn idle_command_receives_new_message_and_dispatches_event() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();

    tokio::spawn(async move {
        if let Ok((s, _)) = listener.accept().await {
            let (r, mut w) = s.into_split();
            let mut reader = BufReader::new(r);
            let _ = w.write_all(b"* OK [CAPABILITY IMAP4rev1 IDLE] ready\r\n").await;
            let mut line = String::new();
            while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                let trimmed = line.trim_end_matches(['\r', '\n']);
                let mut parts = trimmed.splitn(3, ' ');
                let tag = parts.next().unwrap_or("A");
                let cmd = parts.next().unwrap_or("").to_ascii_uppercase();
                match cmd.as_str() {
                    "CAPABILITY" => {
                        let _ = w
                            .write_all(format!("* CAPABILITY IMAP4rev1 IDLE\r\n{tag} OK\r\n").as_bytes())
                            .await;
                    }
                    "IDLE" => {
                        let _ = w.write_all(b"+ idling\r\n* 1 EXISTS\r\n").await;
                        let mut done = String::new();
                        let _ = reader.read_line(&mut done).await;
                        let _ = w
                            .write_all(format!("{tag} OK IDLE terminated\r\n").as_bytes())
                            .await;
                    }
                    "FETCH" => {
                        let hdr = "From: Idle Bot <bot@example.org>\r\nSubject: Idle Alert\r\nDate: Tue, 15 Dec 2026 12:00:00 +0000\r\n\r\n";
                        let body = "New message arrived.";
                        let resp = format!(
                            "* 1 FETCH (UID 10 RFC822.SIZE 99 FLAGS (\\Recent) BODY.PEEK[HEADER] {{{}}}\r\n{hdr} BODY.PEEK[TEXT] {{{}}}\r\n{body})\r\n{tag} OK FETCH\r\n",
                            hdr.len(),
                            body.len()
                        );
                        let _ = w.write_all(resp.as_bytes()).await;
                    }
                    "LOGOUT" => {
                        let _ = w
                            .write_all(format!("* BYE\r\n{tag} OK LOGOUT\r\n").as_bytes())
                            .await;
                        break;
                    }
                    _ => {
                        let _ = w.write_all(format!("{tag} OK\r\n").as_bytes()).await;
                    }
                }
                line.clear();
            }
        }
    });

    let bus = ImapEventBus::new();
    let event_subjects = Arc::new(Mutex::new(Vec::<String>::new()));
    let ev_sub = Arc::clone(&event_subjects);
    bus.listen(move |ev| {
        if let LaravelImapEvent::MessageNew(e) = ev {
            ev_sub.lock().unwrap().push(e.message.subject().to_owned());
        }
    });

    let mut cfg = laravel_rust_imap::Config::new();
    cfg.set_account(
        "default",
        AccountConfig::new("127.0.0.1", port)
            .with_encryption(Encryption::None)
            .with_unsafe_plaintext_auth(true)
            .with_credentials("inbox@example.org", "secret"),
    );
    let mut manager = ClientManager::new(cfg);
    manager.set_event_listener(bus.as_core_listener());

    let cmd = ImapIdleCommand::new()
        .with_account("default")
        .with_folder("INBOX")
        .with_timeout(Duration::from_secs(5));
    let mut received = Vec::new();
    cmd.run(&manager, |msg| {
        received.push(msg.subject().to_owned());
        false
    })
    .await
    .expect("idle run");

    assert_eq!(received, vec!["Idle Alert"]);
    assert_eq!(*event_subjects.lock().unwrap(), vec!["Idle Alert"]);
}

#[tokio::test]
async fn certificate_setting() {
    let app = Application::configure()
        .with_env("IMAP_VALIDATE_CERT", "false")
        .with_providers(|providers| {
            providers.add(ImapServiceProvider::new());
        })
        .create();
    let cfg = app.config().section::<ImapConfig>();
    assert!(
        cfg.to_core_config()
            .unwrap_err()
            .to_string()
            .contains("IMAP_UNSAFE_DISABLE_TLS_VERIFICATION")
    );
    assert!(app.boot().await.is_err());
}
