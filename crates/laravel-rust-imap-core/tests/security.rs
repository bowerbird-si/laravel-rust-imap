//! Security, TLS/STARTTLS, resource limit, injection defense, streaming, IDLE timeout,
//! attachment save safety, and deliberate-divergence regression tests.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use laravel_rust_imap_core::{
    AccountConfig, BodyStructure, Client, Config, Encryption, ImapError, ImapEvent, Message, ProtocolLimits,
    SequenceType, WhereQuery,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use rustls::ServerConfig;
use rustls::pki_types::PrivateKeyDer;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// Generates a synthetic CA certificate + server certificate for `localhost` / `127.0.0.1`.
fn generate_test_pki(server_san: &str) -> (Vec<u8>, Arc<ServerConfig>) {
    let mut ca_params = CertificateParams::new(Vec::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Synthetic Test CA");
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
    let ca_pem = ca_cert.pem().into_bytes();

    let mut srv_params = CertificateParams::new(vec![server_san.to_owned()]).expect("srv params");
    srv_params.distinguished_name.push(DnType::CommonName, server_san);
    let srv_key = KeyPair::generate().expect("srv key");
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_cert, &ca_key)
        .expect("srv cert");

    let cert_chain = vec![srv_cert.der().clone(), ca_cert.der().clone()];
    let priv_key = PrivateKeyDer::try_from(srv_key.serialize_der()).expect("priv key");

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(cert_chain, priv_key)
        .expect("server cert");

    (ca_pem, Arc::new(server_cfg))
}

async fn spawn_implicit_tls_imap(server_cfg: Arc<ServerConfig>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let acceptor = TlsAcceptor::from(server_cfg);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let (r, mut w) = tokio::io::split(tls);
                let mut reader = BufReader::new(r);
                let _ = w
                    .write_all(b"* OK [CAPABILITY IMAP4rev1] tls-imapd ready\r\n")
                    .await;
                let mut line = String::new();
                while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    let mut parts = trimmed.splitn(3, ' ');
                    let tag = parts.next().unwrap_or("A");
                    let cmd = parts.next().unwrap_or("").to_ascii_uppercase();
                    match cmd.as_str() {
                        "LOGIN" => {
                            let _ = w
                                .write_all(format!("{tag} OK LOGIN completed\r\n").as_bytes())
                                .await;
                        }
                        "NOOP" => {
                            let _ = w
                                .write_all(format!("{tag} OK NOOP completed\r\n").as_bytes())
                                .await;
                        }
                        "LOGOUT" => {
                            let _ = w
                                .write_all(format!("* BYE\r\n{tag} OK LOGOUT\r\n").as_bytes())
                                .await;
                            break;
                        }
                        _ => {
                            let _ = w.write_all(format!("{tag} BAD unsupported\r\n").as_bytes()).await;
                        }
                    }
                    line.clear();
                }
            });
        }
    });

    port
}

async fn spawn_starttls_imap(
    server_cfg: Arc<ServerConfig>,
    reject_starttls: bool,
    inject_pre_tls: bool,
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let acceptor = TlsAcceptor::from(server_cfg);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(tcp);
                let _ = reader
                    .get_mut()
                    .write_all(b"* OK [CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED] starttls-imapd ready\r\n")
                    .await;
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let tag = line.split_whitespace().next().unwrap_or("A0001").to_owned();
                if reject_starttls {
                    let _ = reader
                        .get_mut()
                        .write_all(format!("{tag} NO STARTTLS unavailable\r\n").as_bytes())
                        .await;
                    return;
                }
                if inject_pre_tls {
                    // Simulate CVE-2011-0411 plaintext injection bundled with STARTTLS OK
                    let _ = reader
                        .get_mut()
                        .write_all(format!("{tag} OK Begin TLS\r\n* OK injected-plaintext\r\n").as_bytes())
                        .await;
                    return;
                }
                let _ = reader
                    .get_mut()
                    .write_all(format!("{tag} OK Begin TLS negotiation\r\n").as_bytes())
                    .await;
                let tcp = reader.into_inner();
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let (r, mut w) = tokio::io::split(tls);
                let mut tls_reader = BufReader::new(r);
                let mut cmd_line = String::new();
                while tls_reader.read_line(&mut cmd_line).await.unwrap_or(0) > 0 {
                    let trimmed = cmd_line.trim_end_matches(['\r', '\n']);
                    let mut parts = trimmed.splitn(3, ' ');
                    let t = parts.next().unwrap_or("A");
                    let c = parts.next().unwrap_or("").to_ascii_uppercase();
                    match c.as_str() {
                        "LOGIN" | "NOOP" => {
                            let _ = w.write_all(format!("{t} OK {c} completed\r\n").as_bytes()).await;
                        }
                        "LOGOUT" => {
                            let _ = w
                                .write_all(format!("* BYE\r\n{t} OK LOGOUT\r\n").as_bytes())
                                .await;
                            break;
                        }
                        _ => {
                            let _ = w.write_all(format!("{t} BAD unknown\r\n").as_bytes()).await;
                        }
                    }
                    cmd_line.clear();
                }
            });
        }
    });

    port
}

#[tokio::test]
async fn implicit_tls_verifies_cert_and_rejects_untrusted_by_default() {
    let (ca_pem, server_cfg) = generate_test_pki("localhost");
    let port = spawn_implicit_tls_imap(server_cfg).await;

    // 1. DefaultRoots MUST reject the self-signed synthetic CA certificate.
    let untrusted = AccountConfig::new("localhost", port)
        .with_encryption(Encryption::Ssl)
        .with_credentials("inbox@example.org", "secret-pass")
        .with_timeout(Duration::from_secs(5));
    let mut client_default = Client::new(untrusted);
    assert!(matches!(
        client_default.connect().await,
        Err(ImapError::TlsError(_))
    ));

    // 2. Hostname mismatch MUST be rejected even with the trusted CA.
    let wrong_host = AccountConfig::new("127.0.0.1", port)
        .with_encryption(Encryption::Ssl)
        .with_custom_ca_roots(vec![ca_pem.clone()])
        .with_credentials("inbox@example.org", "secret-pass")
        .with_timeout(Duration::from_secs(5));
    let mut client_mismatch = Client::new(wrong_host);
    assert!(matches!(
        client_mismatch.connect().await,
        Err(ImapError::TlsError(_))
    ));

    // 3. Matching hostname + trusted CA succeeds cleanly over TLS 1.3/1.2.
    let trusted = AccountConfig::new("localhost", port)
        .with_encryption(Encryption::Ssl)
        .with_custom_ca_roots(vec![ca_pem])
        .with_credentials("inbox@example.org", "secret-pass")
        .with_timeout(Duration::from_secs(5));
    let mut client_ok = Client::new(trusted);
    client_ok.connect().await.expect("trusted TLS connect");
    assert!(client_ok.is_connected().await);
    client_ok.disconnect().await.expect("disconnect");

    // 4. Explicit unsafe opt-out succeeds against self-signed cert.
    let unsafe_opt_out = AccountConfig::new("127.0.0.1", port)
        .with_encryption(Encryption::Ssl)
        .with_unsafe_skip_cert_verification()
        .with_credentials("inbox@example.org", "secret-pass")
        .with_timeout(Duration::from_secs(5));
    let mut client_unsafe = Client::new(unsafe_opt_out);
    client_unsafe.connect().await.expect("unsafe opt-out connect");
    client_unsafe.disconnect().await.expect("disconnect");
}

#[tokio::test]
async fn starttls_upgrades_and_fails_closed_on_downgrade_or_injection() {
    let (ca_pem, server_cfg) = generate_test_pki("localhost");

    // 1. Valid STARTTLS upgrade succeeds and sends LOGIN only after TLS is active.
    let port_ok = spawn_starttls_imap(Arc::clone(&server_cfg), false, false).await;
    let acct_ok = AccountConfig::new("localhost", port_ok)
        .with_encryption(Encryption::StartTls)
        .with_custom_ca_roots(vec![ca_pem.clone()])
        .with_credentials("inbox@example.org", "secret-pass")
        .with_timeout(Duration::from_secs(5));
    let mut client = Client::new(acct_ok);
    client.connect().await.expect("starttls connect");
    assert!(client.is_connected().await);
    client.disconnect().await.expect("disconnect");

    // 2. Server rejecting STARTTLS fails closed (never downgrades to plaintext).
    let port_reject = spawn_starttls_imap(Arc::clone(&server_cfg), true, false).await;
    let acct_reject = AccountConfig::new("localhost", port_reject)
        .with_encryption(Encryption::StartTls)
        .with_custom_ca_roots(vec![ca_pem.clone()])
        .with_credentials("inbox@example.org", "secret-pass")
        .with_timeout(Duration::from_secs(5));
    let mut client_rej = Client::new(acct_reject);
    assert!(matches!(client_rej.connect().await, Err(ImapError::TlsError(_))));

    // 3. Server injecting trailing plaintext bytes after STARTTLS OK is rejected.
    let port_inj = spawn_starttls_imap(server_cfg, false, true).await;
    let acct_inj = AccountConfig::new("localhost", port_inj)
        .with_encryption(Encryption::StartTls)
        .with_custom_ca_roots(vec![ca_pem])
        .with_credentials("inbox@example.org", "secret-pass")
        .with_timeout(Duration::from_secs(5));
    let mut client_inj = Client::new(acct_inj);
    assert!(matches!(client_inj.connect().await, Err(ImapError::TlsError(_))));
}

#[tokio::test]
async fn plaintext_login_and_xoauth2_refused_without_explicit_opt_in() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let _ = s
                .write_all(b"* OK [CAPABILITY IMAP4rev1 LOGINDISABLED] plain ready\r\n")
                .await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });

    // Default Encryption::None refuses LOGIN.
    let acct_login = AccountConfig::new("127.0.0.1", port)
        .with_encryption(Encryption::None)
        .with_credentials("inbox@example.org", "secret-pass");
    let mut c1 = Client::new(acct_login);
    assert!(matches!(c1.connect().await, Err(ImapError::PlaintextAuthRefused)));

    // Default Encryption::None refuses XOAUTH2 too.
    let acct_oauth = AccountConfig::new("127.0.0.1", port)
        .with_encryption(Encryption::None)
        .with_oauth2("inbox@example.org", "token");
    let mut c2 = Client::new(acct_oauth);
    assert!(matches!(c2.connect().await, Err(ImapError::PlaintextAuthRefused)));

    // Even with opt-in, LOGINDISABLED advertised over plaintext blocks LOGIN.
    let acct_disabled = AccountConfig::new("127.0.0.1", port)
        .with_encryption(Encryption::None)
        .with_unsafe_plaintext_auth(true)
        .with_credentials("inbox@example.org", "secret-pass");
    let mut c3 = Client::new(acct_disabled);
    assert!(matches!(c3.connect().await, Err(ImapError::AuthFailed(_))));
}

#[tokio::test]
async fn enforces_streaming_line_and_literal_caps_and_idle_timeout() {
    // 1. Oversized line rejected immediately without OOM.
    let listener1 = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port1 = listener1.local_addr().expect("addr").port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener1.accept().await {
            let huge = format!("* OK {}\r\n", "A".repeat(4096));
            let _ = s.write_all(huge.as_bytes()).await;
        }
    });
    let acct1 = AccountConfig::new("127.0.0.1", port1)
        .with_encryption(Encryption::None)
        .with_unsafe_plaintext_auth(true)
        .with_limits(ProtocolLimits::default().with_max_line_bytes(256));
    let mut c1 = Client::new(acct1);
    assert!(matches!(
        c1.connect().await,
        Err(ImapError::LimitExceeded {
            limit: "max_line_bytes",
            ..
        })
    ));

    // 2. Oversized literal rejected before allocating.
    let listener2 = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port2 = listener2.local_addr().expect("addr").port();
    tokio::spawn(async move {
        if let Ok((s, _)) = listener2.accept().await {
            let (r, mut w) = s.into_split();
            let mut reader = BufReader::new(r);
            let _ = w.write_all(b"* OK ready\r\n").await;
            let mut l = String::new();
            while reader.read_line(&mut l).await.unwrap_or(0) > 0 {
                let tag = l.split_whitespace().next().unwrap_or("A").to_owned();
                let cmd = l.split_whitespace().nth(1).unwrap_or("").to_ascii_uppercase();
                match cmd.as_str() {
                    "LOGIN" | "SELECT" => {
                        let _ = w.write_all(format!("{tag} OK done\r\n").as_bytes()).await;
                    }
                    "UID" | "FETCH" => {
                        let _ = w
                            .write_all(b"* 1 FETCH (UID 1 BODY.PEEK[TEXT] {99999999}\r\n")
                            .await;
                        break;
                    }
                    _ => {
                        let _ = w.write_all(format!("{tag} OK\r\n").as_bytes()).await;
                    }
                }
                l.clear();
            }
        }
    });
    let acct2 = AccountConfig::new("127.0.0.1", port2)
        .with_encryption(Encryption::None)
        .with_unsafe_plaintext_auth(true)
        .with_limits(ProtocolLimits::default().with_max_literal_bytes(1024));
    let mut c2 = Client::new(acct2);
    c2.connect().await.expect("connect");
    assert!(matches!(
        c2.peek_message_body("INBOX", 1, SequenceType::Uid).await,
        Err(ImapError::LimitExceeded {
            limit: "max_literal_bytes",
            ..
        })
    ));

    // 3. IDLE timeout sends DONE cleanly when no new message arrives.
    let listener3 = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port3 = listener3.local_addr().expect("addr").port();
    let saw_done = Arc::new(Mutex::new(false));
    let saw_done_srv = Arc::clone(&saw_done);
    tokio::spawn(async move {
        if let Ok((s, _)) = listener3.accept().await {
            let (r, mut w) = s.into_split();
            let mut reader = BufReader::new(r);
            let _ = w.write_all(b"* OK [CAPABILITY IMAP4rev1 IDLE] ready\r\n").await;
            let mut l = String::new();
            while reader.read_line(&mut l).await.unwrap_or(0) > 0 {
                let tag = l.split_whitespace().next().unwrap_or("A").to_owned();
                let cmd = l.split_whitespace().nth(1).unwrap_or("").to_ascii_uppercase();
                match cmd.as_str() {
                    "CAPABILITY" => {
                        let _ = w
                            .write_all(format!("* CAPABILITY IMAP4rev1 IDLE\r\n{tag} OK\r\n").as_bytes())
                            .await;
                    }
                    "IDLE" => {
                        let _ = w.write_all(b"+ idling\r\n").await;
                        let mut done = String::new();
                        if reader.read_line(&mut done).await.unwrap_or(0) > 0
                            && done.trim().eq_ignore_ascii_case("DONE")
                        {
                            *saw_done_srv.lock().expect("lock") = true;
                            let _ = w.write_all(format!("{tag} OK IDLE done\r\n").as_bytes()).await;
                        }
                    }
                    _ => {
                        let _ = w.write_all(format!("{tag} OK\r\n").as_bytes()).await;
                    }
                }
                l.clear();
            }
        }
    });
    let acct3 = AccountConfig::new("127.0.0.1", port3)
        .with_encryption(Encryption::None)
        .with_unsafe_plaintext_auth(true);
    let mut c3 = Client::new(acct3);
    c3.connect().await.expect("connect");
    c3.idle_folder("INBOX", Duration::from_millis(150), |_| true)
        .await
        .expect("idle exits cleanly on timeout");
    assert!(*saw_done.lock().expect("lock"));
}

#[tokio::test]
async fn peek_uses_body_peek_and_move_falls_back_when_move_unsupported() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let commands = Arc::new(Mutex::new(Vec::<String>::new()));
    let cmds_srv = Arc::clone(&commands);

    tokio::spawn(async move {
        if let Ok((s, _)) = listener.accept().await {
            let (r, mut w) = s.into_split();
            let mut reader = BufReader::new(r);
            let _ = w.write_all(b"* OK [CAPABILITY IMAP4rev1] ready\r\n").await;
            let mut l = String::new();
            while reader.read_line(&mut l).await.unwrap_or(0) > 0 {
                let trimmed = l.trim_end_matches(['\r', '\n']).to_owned();
                cmds_srv.lock().expect("lock").push(trimmed.clone());
                let mut parts = trimmed.splitn(3, ' ');
                let tag = parts.next().unwrap_or("A");
                let cmd = parts.next().unwrap_or("").to_ascii_uppercase();
                let rest = parts.next().unwrap_or("");
                if cmd == "UID" && rest.to_ascii_uppercase().starts_with("MOVE ") {
                    let _ = w
                        .write_all(format!("{tag} BAD MOVE unsupported\r\n").as_bytes())
                        .await;
                } else if cmd == "UID" && rest.to_ascii_uppercase().starts_with("FETCH ") {
                    let body = "Body text untouched";
                    let resp = format!(
                        "* 1 FETCH (UID 1 BODY.PEEK[TEXT] {{{}}}\r\n{body})\r\n{tag} OK FETCH\r\n",
                        body.len()
                    );
                    let _ = w.write_all(resp.as_bytes()).await;
                } else if cmd == "EXAMINE" {
                    let _ = w
                        .write_all(format!("* OK [UIDNEXT 0] none\r\n{tag} OK EXAMINE\r\n").as_bytes())
                        .await;
                } else {
                    let _ = w.write_all(format!("{tag} OK {cmd}\r\n").as_bytes()).await;
                }
                l.clear();
            }
        }
    });

    let acct = AccountConfig::new("127.0.0.1", port)
        .with_encryption(Encryption::None)
        .with_unsafe_plaintext_auth(true);
    let mut client = Client::new(acct);
    let recorded_events = Arc::new(Mutex::new(Vec::<String>::new()));
    let ev_clone = Arc::clone(&recorded_events);
    client.set_event_listener(Arc::new(move |ev| {
        let name = match ev {
            ImapEvent::MessageMoved { .. } => "message.moved",
            _ => "other",
        };
        ev_clone.lock().expect("lock").push(name.to_owned());
    }));
    client.connect().await.expect("connect");

    // 1. peek_message_body sends BODY.PEEK[TEXT] and never STORE -FLAGS \Seen.
    let body = client
        .peek_message_body("INBOX", 1, SequenceType::Uid)
        .await
        .expect("peek");
    assert_eq!(body, b"Body text untouched");

    // 2. Streaming fetch_body_to_writer enforces max_bytes cap.
    let mut sink = Vec::new();
    let written = client
        .fetch_body_to_writer("INBOX", 1, "TEXT", SequenceType::Uid, &mut sink, 1024)
        .await
        .expect("stream");
    assert_eq!(written, b"Body text untouched".len());
    assert_eq!(sink, b"Body text untouched");

    let mut tiny_sink = Vec::new();
    assert!(matches!(
        client
            .fetch_body_to_writer("INBOX", 1, "TEXT", SequenceType::Uid, &mut tiny_sink, 5)
            .await,
        Err(ImapError::LimitExceeded {
            limit: "max_attachment_bytes",
            ..
        })
    ));

    // 3. move_message falls back to COPY + STORE +FLAGS.SILENT (\Deleted) + EXPUNGE.
    let raw = "From: a@example.org\r\nSubject: Hi\r\nDate: Tue, 15 Dec 2026 10:00:00 +0000\r\n\r\nHi";
    let mut msg = Message::from_str(raw, &Config::new(), &ProtocolLimits::default()).expect("msg");
    msg.uid = 1;
    client
        .move_message("INBOX", &msg, "INBOX/Archive", false)
        .await
        .expect("move fallback");

    let log = commands.lock().expect("lock");
    assert!(log.iter().any(|c| c.contains("BODY.PEEK[TEXT]")));
    assert!(!log.iter().any(|c| c.contains("-FLAGS")));
    assert!(log.iter().any(|c| c.contains("UID MOVE")));
    assert!(log.iter().any(|c| c.contains("UID COPY")));
    assert!(log.iter().any(|c| c.contains("+FLAGS.SILENT (\\Deleted)")));
    assert!(log.iter().any(|c| c.ends_with("EXPUNGE")));
    assert!(
        recorded_events
            .lock()
            .expect("lock")
            .contains(&"message.moved".to_owned())
    );
}

#[test]
fn attachment_save_prevents_traversal_and_symlink_overwrite_and_bounds_streaming() {
    let raw = "From: Outbox <outbox@example.org>\r\n\
To: Inbox <inbox@example.org>\r\n\
Subject: Traversal Test\r\n\
Date: Tue, 15 Dec 2026 10:00:00 +0000\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"b-sec\"\r\n\r\n\
--b-sec\r\n\
Content-Type: text/plain\r\n\r\n\
Hello\r\n\
--b-sec\r\n\
Content-Type: application/octet-stream\r\n\
Content-Disposition: attachment; filename=\"../../../etc/evil.txt\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\n\
c2FmZS1wYXlsb2Fk\r\n\
--b-sec--\r\n";

    let msg = Message::from_str(raw, &Config::new(), &ProtocolLimits::default()).expect("parse");
    assert_eq!(msg.attachments.len(), 1);
    let att = &msg.attachments[0];
    assert_eq!(att.filename, "evil.txt");

    let tmp = tempfile::tempdir().expect("tempdir");
    let saved = att
        .save_to_dir(tmp.path(), Some("../../escape.txt"))
        .expect("save sanitized");
    assert_eq!(saved.parent(), Some(tmp.path()));
    assert_eq!(saved.file_name().and_then(|s| s.to_str()), Some("escape.txt"));
    assert_eq!(std::fs::read(&saved).expect("read"), b"safe-payload");

    // Symlink target must be refused.
    #[cfg(unix)]
    {
        let victim = tmp.path().join("victim.txt");
        std::fs::write(&victim, b"untouched").expect("victim");
        let link = tmp.path().join("link.txt");
        std::os::unix::fs::symlink(&victim, &link).expect("symlink");
        assert!(matches!(
            att.save_to_dir(tmp.path(), Some("link.txt")),
            Err(ImapError::UnsafeFilename(_))
        ));
        assert_eq!(std::fs::read(&victim).expect("read"), b"untouched");
    }

    // write_to enforces max_bytes cap.
    let mut buf = Vec::new();
    assert!(matches!(
        att.write_to(&mut buf, 4),
        Err(ImapError::LimitExceeded {
            limit: "max_attachment_bytes",
            ..
        })
    ));
}

#[test]
fn credentials_redacted_in_debug_and_unsupported_protocols_rejected() {
    let mut acct = AccountConfig::new("imap.example.org", 993)
        .with_credentials("inbox@example.org", "super-secret-password-999");
    acct.proxy.socket = Some("tcp://proxy.example.org:3128".into());
    acct.proxy.request_fulluri = false;
    acct.proxy.username = Some("proxy-user".into());
    acct.proxy.password = Some("proxy-secret-888".into());
    let debug_str = format!("{acct:?}");
    assert!(!debug_str.contains("super-secret-password-999"));
    assert!(!debug_str.contains("proxy-secret-888"));
    assert!(debug_str.contains("[REDACTED]"));

    for legacy in ["pop3", "nntp", "legacy-imap"] {
        let mut legacy_acct = AccountConfig::new("imap.example.org", 993);
        legacy_acct.protocol = legacy.into();
        assert!(matches!(
            legacy_acct.validate(),
            Err(ImapError::UnsupportedProtocol(_))
        ));
    }
}

#[test]
fn query_language_flagged_and_bodystructure_and_injection_guards() {
    let q = WhereQuery::new().where_flagged().where_language("en-US");
    assert_eq!(
        q.compile_preview().expect("preview"),
        r#"FLAGGED HEADER Content-Language "en-US""#
    );

    // Custom injection rejected.
    assert!(matches!(
        WhereQuery::new().try_where_custom("ALL\r\nA9 LOGOUT"),
        Err(ImapError::CommandInjection(_))
    ));

    // BODYSTRUCTURE bounds enforced.
    let raw_bs = br#"("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 10 1)"#;
    let bs = BodyStructure::parse_raw(raw_bs, &ProtocolLimits::default()).expect("bs");
    assert_eq!(bs.leaf_parts().len(), 1);
}

#[tokio::test]
async fn account_presentation() {
    use laravel_rust_imap_core::ImapProtocol;
    const MARKER: &str = "synthetic-credential";
    for oauth in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
        let account = AccountConfig::new("127.0.0.1", listener.local_addr().expect("address").port())
            .with_encryption(Encryption::None)
            .with_unsafe_plaintext_auth(true)
            .with_credentials("inbox@example.org", MARKER);
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            stream.write_all(b"* OK ready\r\n").await.expect("greeting");
            let mut reader = BufReader::new(stream);
            let mut request = String::new();
            reader.read_line(&mut request).await.expect("request");
            let tag = request.split_whitespace().next().expect("tag");
            reader
                .get_mut()
                .write_all(format!("{tag} NO [{MARKER}] {MARKER}\r\n").as_bytes())
                .await
                .expect("reply");
        });
        let mut protocol = ImapProtocol::connect(&account, false, true)
            .await
            .expect("connect");
        let result = if oauth {
            protocol.authenticate_xoauth2(&account.username, MARKER).await
        } else {
            protocol.login(&account.username, MARKER).await
        };
        let err = result.expect_err("rejected");
        assert!(matches!(err, ImapError::AuthFailed(_)));
        assert!(!format!("{account:?} {protocol:?} {err:?} {err}").contains(MARKER));
        server.await.expect("server");
    }
}

#[test]
fn merged_account_summary() {
    let c = Config::from_merged_json(&serde_json::json!({
        "accounts": {"default": {"password": "synthetic-credential",
            "proxy": {"password": "synthetic-credential"}}}
    }))
    .expect("configuration");
    assert!(!format!("{c:#?}").contains("synthetic-credential"));
}

#[test]
fn multipart_options() {
    let raw = "Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nbody\r\n--x\r\nContent-Type: text/html\r\n\r\nhtml\r\n--x--\r\n";
    let config = Config::new();
    let limits = ProtocolLimits::new().with_max_bodystructure_parts(1);
    assert!(Message::from_str(raw, &config, &limits).is_err());
    let limits = ProtocolLimits::new().with_max_body_bytes(usize::MAX);
    assert_eq!(
        Message::from_str(raw, &config, &limits)
            .expect("message")
            .text_body(),
        "body"
    );
}
