//! Compiled verification tests backing the recipes in `docs/cookbook.md` and `docs/home.toml`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use laravel::Application;
use laravel_rust_imap::{
    AccountConfig, BodyStructure, Client, ClientManager, Config, Encryption, Imap, ImapConfig, ImapError,
    ImapEventBus, ImapIdleCommand, ImapServiceProvider, LaravelImapEvent, Message, ProtocolLimits,
    SequenceType, WhereQuery,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[test]
fn cookbook_query_and_bodystructure_and_archive_attachments() -> Result<(), ImapError> {
    let query = WhereQuery::from_config(&Config::new())
        .where_unseen()
        .where_from("alice@example.test")
        .where_subject("Quarterly Report")
        .where_since("2026-12-01")
        .leave_unread()
        .fetch_order_desc()
        .limit(25, 1);
    let preview = query.compile_preview()?;
    assert!(preview.contains("UNSEEN"));
    assert!(preview.contains("SINCE \"01-Dec-2026\""));

    let raw_bs = br#"(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 42 2 NIL NIL NIL)("APPLICATION" "PDF" ("NAME" "report.pdf") NIL NIL "BASE64" 1024 NIL ("ATTACHMENT" ("FILENAME" "report.pdf")) NIL) "MIXED")"#;
    let bs = BodyStructure::parse_raw(raw_bs, &ProtocolLimits::default())?;
    let leaves = bs.leaf_parts();
    assert_eq!(leaves.len(), 2);
    assert_eq!(leaves[1].section, "2");
    assert_eq!(leaves[1].media_subtype, "pdf");

    let raw_eml = "From: Alice Example <alice@example.test>\r\n\
To: Bob Example <bob@example.test>\r\n\
Subject: Report\r\n\
Date: Tue, 15 Dec 2026 10:00:00 +0000\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"cb-1\"\r\n\r\n\
--cb-1\r\n\
Content-Type: text/plain; charset=UTF-8\r\n\r\n\
Attached.\r\n\
--cb-1\r\n\
Content-Type: text/plain; name=\"report.txt\"\r\n\
Content-Disposition: attachment; filename=\"report.txt\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\n\
SGVsbG8gY29va2Jvb2sK\r\n\
--cb-1--\r\n";
    let msg = Message::from_str(raw_eml, &Config::new(), &ProtocolLimits::default())?;
    let tmp = tempfile::tempdir().expect("tempdir");
    for att in &msg.attachments {
        att.save_to_dir(tmp.path(), None)?;
    }
    assert_eq!(msg.attachments.len(), 1);
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("report.txt")).expect("read"),
        "Hello cookbook\n"
    );
    Ok(())
}

#[tokio::test]
async fn cookbook_resolve_accounts_and_idle_and_streaming() {
    let app = Application::configure()
        .with_providers(|providers| {
            providers.add(ImapServiceProvider::new());
        })
        .with_config(|config, _env| {
            let imap = config.section_mut::<ImapConfig>();
            imap.host = "imap.example.test".to_owned();
            imap.add_account(
                "billing",
                AccountConfig::new("billing.example.test", 143)
                    .with_encryption(Encryption::StartTls)
                    .with_credentials("billing@example.test", "app-password"),
            );
        })
        .create();
    app.boot().await.expect("boot");
    let billing = Imap::account(&app, Some("billing")).await.expect("billing");
    assert_eq!(billing.account_config().host, "billing.example.test");

    // In-process mock server exercising BODYSTRUCTURE + streaming + IDLE cookbook recipes.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (r, mut w) = s.into_split();
                let mut reader = BufReader::new(r);
                let _ = w.write_all(b"* OK [CAPABILITY IMAP4rev1 IDLE] ready\r\n").await;
                let mut line = String::new();
                while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    let mut parts = trimmed.splitn(3, ' ');
                    let tag = parts.next().unwrap_or("A");
                    let cmd = parts.next().unwrap_or("").to_ascii_uppercase();
                    let rest = parts.next().unwrap_or("");
                    match cmd.as_str() {
                        "CAPABILITY" => {
                            let _ = w
                                .write_all(format!("* CAPABILITY IMAP4rev1 IDLE\r\n{tag} OK\r\n").as_bytes())
                                .await;
                        }
                        "UID" if rest.contains("BODYSTRUCTURE") => {
                            let bs = r#"* 1 FETCH (UID 1 BODYSTRUCTURE (("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 5 1)("APPLICATION" "PDF" ("NAME" "doc.pdf") NIL NIL "BASE64" 8 NIL ("ATTACHMENT" ("FILENAME" "doc.pdf")) NIL) "MIXED"))"#;
                            let _ = w
                                .write_all(format!("{bs}\r\n{tag} OK FETCH\r\n").as_bytes())
                                .await;
                        }
                        "UID" if rest.contains("BODY.PEEK[2]") => {
                            let payload = b"JVBERi0x";
                            let _ = w
                                .write_all(
                                    format!(
                                        "* 1 FETCH (UID 1 BODY[2] {{{}}}\r\n{})\r\n{tag} OK FETCH\r\n",
                                        payload.len(),
                                        std::str::from_utf8(payload).unwrap()
                                    )
                                    .as_bytes(),
                                )
                                .await;
                        }
                        "IDLE" => {
                            let _ = w.write_all(b"+ idling\r\n* 1 EXISTS\r\n").await;
                            let mut done = String::new();
                            let _ = reader.read_line(&mut done).await;
                            let _ = w.write_all(format!("{tag} OK IDLE done\r\n").as_bytes()).await;
                        }
                        "FETCH" => {
                            let hdr = "From: Notice <notice@example.test>\r\nSubject: Cookbook Idle\r\nDate: Tue, 15 Dec 2026 12:00:00 +0000\r\n\r\n";
                            let body = "Arrived.";
                            let _ = w
                                .write_all(
                                    format!(
                                        "* 1 FETCH (UID 1 RFC822.SIZE 80 FLAGS (\\Recent) BODY.PEEK[HEADER] {{{}}}\r\n{hdr} BODY.PEEK[TEXT] {{{}}}\r\n{body})\r\n{tag} OK FETCH\r\n",
                                        hdr.len(),
                                        body.len()
                                    )
                                    .as_bytes(),
                                )
                                .await;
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
            });
        }
    });

    // Recipe 2: BODYSTRUCTURE + streaming fetch_body_to_writer.
    let acct = AccountConfig::new("127.0.0.1", port)
        .with_encryption(Encryption::None)
        .with_unsafe_plaintext_auth(true)
        .with_credentials("bob@example.test", "secret");
    let mut client = Client::new(acct.clone());
    client.connect().await.expect("connect");
    let structure = client
        .fetch_bodystructure("INBOX", 1, SequenceType::Uid)
        .await
        .expect("bs");
    let pdf = structure
        .leaf_parts()
        .into_iter()
        .find(|p| p.media_type == "application" && p.media_subtype == "pdf")
        .expect("pdf part");
    let mut out = Vec::new();
    client
        .fetch_body_to_writer("INBOX", 1, &pdf.section, SequenceType::Uid, &mut out, 1024)
        .await
        .expect("stream");
    assert_eq!(out, b"JVBERi0x");
    client.disconnect().await.expect("disconnect");

    // Recipe 3: ImapIdleCommand + ImapEventBus.
    let mut cfg = Config::new();
    cfg.set_account("default", acct);
    let mut manager = ClientManager::new(cfg);
    let bus = ImapEventBus::new();
    let subjects = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&subjects);
    bus.listen(move |ev| {
        if let LaravelImapEvent::MessageNew(m) = ev {
            sink.lock().unwrap().push(m.message.subject().to_owned());
        }
    });
    manager.set_event_listener(bus.as_core_listener());
    ImapIdleCommand::new()
        .with_timeout(Duration::from_secs(5))
        .run(&manager, |_| false)
        .await
        .expect("idle");
    assert_eq!(*subjects.lock().unwrap(), vec!["Cookbook Idle"]);
}
