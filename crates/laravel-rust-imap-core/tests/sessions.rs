//! Mailbox session examples.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use laravel_rust_imap_core::*;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};

async fn server(case: &'static str) -> (Client, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut a = AccountConfig::new("127.0.0.1", l.local_addr().unwrap().port())
        .with_encryption(Encryption::None)
        .with_unsafe_plaintext_auth(true)
        .with_timeout(Duration::from_secs(2));
    if case == "nodes" {
        a.limits.max_response_lines = 2000;
    }
    let log = Arc::new(Mutex::new(Vec::new()));
    let history = log.clone();
    tokio::spawn(async move {
        for session in 0..3 {
            let Ok((sock, _)) = l.accept().await else { return };
            let log = history.clone();
            tokio::spawn(async move {
                let mut r = BufReader::new(sock);
                r.get_mut().write_all(b"* OK ready\r\n").await.unwrap();
                let mut idle = 0;
                loop {
                    let mut line = String::new();
                    if !matches!(r.read_line(&mut line).await,Ok(n) if n>0) {
                        break;
                    }
                    let (tag, cmd) = line.trim().split_once(' ').unwrap();
                    log.lock().unwrap().push(cmd.into());
                    let mut data = String::new();
                    let mut status = "OK";
                    if cmd == "CAPABILITY" {
                        data = "* CAPABILITY IMAP4rev1 IDLE\r\n".into();
                        if case == "plus" {
                            data = "* CAPABILITY IMAP4rev1 UIDPLUS\r\n".into();
                        }
                    }
                    if cmd.starts_with("SELECT") && cmd.contains("absent") {
                        status = "NO";
                    }
                    if cmd == "NOOP" && session == 0 && case == "pause" {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    if cmd == "NOOP" && case == "text" {
                        data = "* OK [UIDVALIDITY 1] it's 5\" wide (sort of\r\n".into();
                    }
                    if cmd == "NOOP" && case == "nodes" {
                        data = format!("* FLAGS ({})\r\n", "x ".repeat(1000)).repeat(1100);
                    }
                    if cmd.contains("SEARCH") {
                        data = if case == "large" {
                            format!("* SEARCH{}\r\n", " 123456".repeat(12000))
                        } else {
                            "* SEARCH 7\r\n".into()
                        };
                    }
                    if cmd.starts_with("UID MOVE") {
                        status = "BAD";
                    }
                    if cmd == "IDLE" {
                        idle += 1;
                        if r.get_mut()
                            .write_all(format!("+ ready\r\n* {idle} EXISTS\r\n").as_bytes())
                            .await
                            .is_err()
                        {
                            break;
                        }
                        if r.read_line(&mut String::new()).await.is_err() {
                            break;
                        }
                        if case == "done" {
                            data = "* 2 EXISTS\r\n".into();
                        }
                    }
                    if cmd.contains("FETCH") {
                        let h = "Subject: sample\r\nMessage-ID: <other@example.org>\r\n\r\n";
                        let n = if cmd.contains("FETCH 2 ") { 2 } else { 1 };
                        data = format!(
                            "* {n} FETCH (UID 7 BODY[HEADER] {{{}}}\r\n{h} BODY[TEXT] {{4}}\r\nmail)\r\n",
                            h.len()
                        );
                        if case == "merge" {
                            data.push_str(
                                "* 1 FETCH (UID 7 FLAGS (\\Seen))\r\n* 7 FETCH (FLAGS (\\Seen))\r\n",
                            );
                        }
                        if case == "suffix" {
                            data = "* 1 FETCH (BODY[TEXT] {4}\r\nmail UID 7)\r\n".into();
                        }
                        if case == "quoted" {
                            data = "* 1 FETCH (UID 7 BODY[TEXT] \"mail\")\r\n".into();
                        }
                        if case == "during" && n == 1 {
                            data.push_str("* 2 EXISTS\r\n");
                        }
                        if case == "writer" {
                            data = "* 1 FETCH (UID 7 BODY[TEXT] {4}\r\nmail".into();
                            r.get_mut().write_all(data.as_bytes()).await.unwrap();
                            break;
                        }
                    }
                    if r.get_mut()
                        .write_all(format!("{data}{tag} {status} done\r\n").as_bytes())
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    (Client::new(a), log)
}
#[tokio::test]
async fn next_session() {
    let (mut c, l) = server("pause").await;
    c.connect().await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(20), c.noop())
            .await
            .is_err()
    );
    c.noop().await.unwrap();
    assert_eq!(
        l.lock()
            .unwrap()
            .iter()
            .filter(|x| x.starts_with("LOGIN"))
            .count(),
        2
    );
}
#[tokio::test]
async fn selection() {
    let (mut c, _) = server("").await;
    c.select_folder("A").await.unwrap();
    c.examine_folder("B").await.unwrap();
    assert!(c.active_folder().is_none());
    c.select_folder("A").await.unwrap();
    assert!(c.select_folder("absent").await.is_err());
    assert!(c.active_folder().is_none());
}
#[tokio::test]
async fn search_page() {
    let (mut c, _) = server("large").await;
    assert_eq!(
        c.search("A", &WhereQuery::new().all()).await.unwrap().len(),
        12000
    );
}
#[tokio::test]
async fn transfer() {
    let (mut c, l) = server("").await;
    c.protocol_mut()
        .await
        .unwrap()
        .move_messages("7", "B", SequenceType::Uid)
        .await
        .unwrap();
    assert!(!l.lock().unwrap().iter().any(|x| x == "EXPUNGE"));
}
#[tokio::test]
async fn attributes() {
    let (mut c, _) = server("merge").await;
    assert_eq!(c.fetch_message_by_uid("A", 7).await.unwrap().subject(), "sample");
}
#[test]
fn transport_options() {
    let mut a = AccountConfig::new("localhost", 993);
    a.proxy.socket = Some("localhost:1001".into());
    assert!(a.validate().is_err());
}
#[test]
fn named_account() {
    assert!(Config::new().account_config(Some("absent")).is_err());
}
#[test]
fn filenames() {
    assert_eq!(sanitize_attachment_filename(".note", None), "note");
    assert_eq!(sanitize_attachment_filename("CON.txt", None), "_CON.txt");
    assert_eq!(sanitize_attachment_filename("a\u{202e}b. ", None), "ab");
}
#[tokio::test]
async fn arrivals() {
    for case in ["again", "done", "during"] {
        let (mut c, _) = server(case).await;
        let mut seen = vec![];
        c.idle_folder("A", Duration::from_secs(1), |m| {
            seen.push(m.msgn);
            seen.len() < 2
        })
        .await
        .unwrap();
        assert_eq!(seen, [1, 2]);
    }
}
#[tokio::test]
async fn writer_progress() {
    let (mut c, _) = server("writer").await;
    let mut buf = vec![];
    assert!(
        c.protocol_mut()
            .await
            .unwrap()
            .fetch_body_to_writer(7, "TEXT", SequenceType::Uid, &mut buf, 10)
            .await
            .is_err()
    );
    assert_eq!(buf, b"mail");
}
#[tokio::test]
async fn response_items() {
    let (mut c, _) = server("nodes").await;
    assert!(matches!(
        c.noop().await,
        Err(ImapError::LimitExceeded {
            limit: "max_response_nodes",
            ..
        })
    ));
}
#[tokio::test]
async fn status_text() {
    let (mut c, _) = server("text").await;
    c.noop().await.unwrap();
}
#[tokio::test]
async fn related_mail() {
    let (mut c, _) = server("").await;
    let m = Message::from_str(
        "Message-ID: <seed@example.org>\r\n\r\nbody",
        &Config::new(),
        &ProtocolLimits::new(),
    )
    .unwrap();
    assert_eq!(c.thread_messages("A", &m, None).await.unwrap().len(), 1);
}
#[test]
fn inline_images() {
    let raw = format!(
        "Content-Type: multipart/related; boundary=x\r\n\r\n--x\r\nContent-Type: text/html\r\n\r\n{}\r\n--x\r\nContent-Type: image/png\r\nContent-ID: <i>\r\nContent-Disposition: inline; filename=a.png\r\n\r\n{}\r\n--x--\r\n",
        "cid:i ".repeat(4100),
        "a".repeat(5000)
    );
    let m = Message::from_str(&raw, &Config::new(), &ProtocolLimits::new()).unwrap();
    assert!(
        m.mask()
            .html_body_with_embedded_base64_images()
            .unwrap()
            .contains("cid:i")
    );
}
#[test]
fn config_verification() {
    let cfg = Config::from_merged_json(&serde_json::json!({"accounts":{"default":{"validate_cert":false}}}))
        .unwrap();
    assert_eq!(
        cfg.account_config(Some("default")).unwrap().tls_verification,
        TlsVerification::DefaultRoots
    );
}
#[tokio::test]
async fn section_order() {
    for case in ["suffix", "quoted"] {
        let (mut c, _) = server(case).await;
        let mut buf = vec![];
        c.fetch_body_to_writer("A", 7, "TEXT", SequenceType::Uid, &mut buf, 10)
            .await
            .unwrap();
        assert_eq!(buf, b"mail");
    }
}
#[tokio::test]
async fn transfer_by_uid() {
    let (mut c, l) = server("plus").await;
    c.capabilities().await.unwrap();
    c.protocol_mut()
        .await
        .unwrap()
        .move_messages("7", "B", SequenceType::Uid)
        .await
        .unwrap();
    let log = l.lock().unwrap();
    assert!(log.iter().any(|s| s == "UID EXPUNGE 7"));
    assert!(!log.iter().any(|s| s == "EXPUNGE"));
}
