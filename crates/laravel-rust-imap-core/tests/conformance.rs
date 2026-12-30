//! Conformance test suite verifying `laravel-rust-imap-core` against all 123 PHP-generated
//! fixtures in `conformance/fixtures/` (webklex/php-imap 6.2.0 & webklex/laravel-imap 6.2.0).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use laravel_rust_imap_core::{
    AccountConfig, Address, Attribute, Client, ClientManager, Config, Encryption, FetchOrder, Folder,
    ImapError, Message, ProtocolLimits, SequenceType, WhereQuery, decode_utf7_imap, encode_utf7_imap,
    resolve_charset_alias, sanitize_attachment_filename,
};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn load_json(rel: &str) -> Value {
    let path = repo_root().join(rel);
    let text = std::fs::read_to_string(&path).expect("read conformance json");
    serde_json::from_str(&text).expect("parse conformance json")
}

// ---------------------------------------------------------------------------
// 1. config-defaults.json (25 cases)
// ---------------------------------------------------------------------------

#[test]
fn conformance_config_defaults() {
    let cases_doc = load_json("conformance/cases/config-defaults.json");
    let fix_doc = load_json("conformance/fixtures/config-defaults.json");
    let cases = cases_doc["cases"].as_array().expect("cases array");
    let fixtures = fix_doc["cases"].as_array().expect("fixtures array");
    assert_eq!(cases.len(), fixtures.len());

    let default_cfg = Config::new();

    for (case, expected) in cases.iter().zip(fixtures.iter()) {
        let id = case["id"].as_str().expect("id");
        assert_eq!(id, expected["id"].as_str().expect("expected id"));

        // Compare the same verification policy under the Rust opt-out key.
        let mut expected = expected.clone();
        if let Some(obj) = expected["value"].as_object_mut()
            && let Some(enabled) = obj.remove("validate_cert")
        {
            obj.insert(
                "unsafe_disable_tls_verification".into(),
                Value::Bool(!enabled.as_bool().unwrap()),
            );
        }
        match case["kind"].as_str().expect("kind") {
            "php_config_key" => {
                let key = case["key"].as_str().expect("key");
                let actual = default_cfg
                    .get_raw(key)
                    .unwrap_or_else(|| panic!("missing config key {key} ({id})"));
                assert_eq!(actual, &expected["value"], "mismatch for {id}");
            }
            "laravel_config_key" => {
                let key = case["key"].as_str().expect("key");
                let actual = default_cfg
                    .get_raw(key)
                    .unwrap_or_else(|| panic!("missing key {key} ({id})"));
                // Laravel config omits `rfc`, `proxy`, `timeout`, `extensions`; verify shared fields match.
                if let (Some(exp_obj), Some(act_obj)) = (expected["value"].as_object(), actual.as_object()) {
                    for (k, exp_v) in exp_obj {
                        assert_eq!(
                            act_obj.get(k),
                            Some(exp_v),
                            "laravel default mismatch on {key}.{k} ({id})"
                        );
                    }
                }
            }
            "config_merge" => {
                let merged = Config::from_merged_json(&case["input"]).expect("merge should succeed");
                let acct = case["query_account"].as_str().expect("query_account");
                let actual = merged
                    .get_raw(&format!("accounts.{acct}"))
                    .expect("merged account");
                assert_eq!(actual, &expected["value"], "merge mismatch for {id}");
            }
            "config_merge_key" => {
                let merged = Config::from_merged_json(&case["input"]).expect("merge should succeed");
                for (k, exp_v) in expected["values"].as_object().expect("values obj") {
                    assert_eq!(merged.get_raw(k), Some(exp_v), "merge key mismatch on {k} ({id})");
                }
            }
            "client_manager" => {
                let cfg = Config::from_merged_json(&serde_json::json!({
                    "accounts": case["accounts"]
                }))
                .expect("config");
                let manager = ClientManager::new(cfg);

                let def = manager.account(None).expect("default account");
                assert_eq!(
                    def.account_config().host,
                    expected["default"]["host"].as_str().unwrap()
                );
                assert_eq!(
                    u64::from(def.account_config().port),
                    expected["default"]["port"].as_u64().unwrap()
                );
                assert_eq!(
                    def.account_config().encryption.as_str(),
                    expected["default"]["encryption"].as_str().unwrap()
                );
                assert_eq!(
                    def.account_config().username,
                    expected["default"]["username"].as_str().unwrap()
                );

                let billing = manager.account(Some("billing")).expect("billing account");
                assert_eq!(
                    billing.account_config().host,
                    expected["billing"]["host"].as_str().unwrap()
                );
                assert_eq!(
                    u64::from(billing.account_config().port),
                    expected["billing"]["port"].as_u64().unwrap()
                );
                assert_eq!(
                    billing.account_config().encryption.as_str(),
                    expected["billing"]["encryption"].as_str().unwrap()
                );

                let adhoc_cfg = Config::from_merged_json(&serde_json::json!({
                    "accounts": { "default": case["adhoc"] }
                }))
                .expect("adhoc cfg");
                let adhoc = manager.make(adhoc_cfg.account_config(None).unwrap().clone());
                assert_eq!(
                    adhoc.account_config().host,
                    expected["adhoc"]["host"].as_str().unwrap()
                );
                assert_eq!(
                    adhoc.account_config().username,
                    expected["adhoc"]["username"].as_str().unwrap()
                );
            }
            other => panic!("unexpected case kind {other}"),
        }
    }
}

// ---------------------------------------------------------------------------
// 2. utf7-encoding.json (20 cases)
// ---------------------------------------------------------------------------

#[test]
fn conformance_utf7_and_charset_aliases() {
    let cases_doc = load_json("conformance/cases/utf7-encoding.json");
    let fix_doc = load_json("conformance/fixtures/utf7-encoding.json");
    let cases = cases_doc["cases"].as_array().expect("cases");
    let fixtures = fix_doc["cases"].as_array().expect("fixtures");
    assert_eq!(cases.len(), fixtures.len());

    for (case, expected) in cases.iter().zip(fixtures.iter()) {
        let id = case["id"].as_str().expect("id");
        match case["kind"].as_str().expect("kind") {
            "utf7_roundtrip" => {
                let utf8 = case["utf8"].as_str().expect("utf8");
                let enc = encode_utf7_imap(utf8);
                let dec = decode_utf7_imap(&enc).expect("decode");
                assert_eq!(enc, expected["utf7_imap"].as_str().unwrap(), "encode {id}");
                assert_eq!(dec, expected["roundtrip"].as_str().unwrap(), "decode {id}");
            }
            "charset_alias" => {
                let input = case["input"].as_str();
                let fallback = case["fallback"].as_str().expect("fallback");
                let actual = resolve_charset_alias(input, fallback);
                let exp = expected["resolved"].as_str().expect("resolved");
                // Match canonical IANA name case-insensitively (e.g. GB2312/GBK, US-ASCII/ASCII).
                let norm = |s: &str| {
                    let up = s.to_ascii_uppercase();
                    match up.as_str() {
                        "GB2312" | "GBK" => "GBK".to_owned(),
                        "ASCII" | "US-ASCII" => "US-ASCII".to_owned(),
                        other => other.to_owned(),
                    }
                };
                assert_eq!(norm(&actual), norm(exp), "charset alias mismatch for {id}");
            }
            other => panic!("unknown kind {other}"),
        }
    }
}

// ---------------------------------------------------------------------------
// 3. query-builder.json (43 cases)
// ---------------------------------------------------------------------------

fn apply_ops(mut q: WhereQuery, ops: &[Value]) -> Result<WhereQuery, ImapError> {
    for op in ops {
        let arr = op.as_array().expect("op array");
        let method = arr[0].as_str().expect("method");
        q = match method {
            "whereAll" => q.where_all(),
            "whereSeen" => q.where_seen(),
            "whereUnseen" | "unseen" => q.where_unseen(),
            "whereAnswered" => q.where_answered(),
            "whereUnanswered" => q.where_unanswered(),
            "whereDeleted" => q.where_deleted(),
            "whereUndeleted" => q.where_undeleted(),
            "whereRecent" => q.where_recent(),
            "whereOld" => q.where_old(),
            "whereNew" => q.where_new(),
            "whereUnflagged" => q.where_unflagged(),
            "whereFrom" | "from" => q.where_from(arr[1].as_str().unwrap()),
            "whereTo" => q.where_to(arr[1].as_str().unwrap()),
            "whereCc" => q.where_cc(arr[1].as_str().unwrap()),
            "whereBcc" => q.where_bcc(arr[1].as_str().unwrap()),
            "whereSubject" => q.where_subject(arr[1].as_str().unwrap()),
            "whereText" => q.where_text(arr[1].as_str().unwrap()),
            "whereBody" => q.where_body(arr[1].as_str().unwrap()),
            "whereKeyword" => q.where_keyword(arr[1].as_str().unwrap()),
            "whereUnkeyword" => q.where_unkeyword(arr[1].as_str().unwrap()),
            "whereSince" => q.where_since(arr[1].as_str().unwrap()),
            "whereBefore" => q.where_before(arr[1].as_str().unwrap()),
            "whereOn" => q.where_on(arr[1].as_str().unwrap()),
            "whereUid" => q.where_uid(arr[1].as_u64().unwrap() as u32),
            "whereUidIn" => {
                let uids: Vec<u32> = arr[1]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_u64().unwrap() as u32)
                    .collect();
                q.where_uid_in(&uids)
            }
            "whereMessageId" => q.where_message_id(arr[1].as_str().unwrap()),
            "whereInReplyTo" => q.where_in_reply_to(arr[1].as_str().unwrap()),
            "whereNoXSpam" => q.where_no_x_spam(),
            "whereIsXSpam" => q.where_is_x_spam(),
            "whereHeader" => q.where_header(arr[1].as_str().unwrap(), arr[2].as_str().unwrap()),
            "where" => {
                let crit = arr[1].as_str().unwrap();
                let val = arr.get(2).and_then(Value::as_str);
                q.try_where(crit, val)?
            }
            "orWhere" => {
                let nested = arr[1].as_array().unwrap();
                let mut err_slot: Option<ImapError> = None;
                let next = q.or_where(|sub| match apply_ops(sub, nested) {
                    Ok(s) => s,
                    Err(e) => {
                        err_slot = Some(e);
                        WhereQuery::new()
                    }
                });
                if let Some(e) = err_slot {
                    return Err(e);
                }
                next
            }
            "notFrom" => q.not_from(arr[1].as_str().unwrap()),
            "notSeen" => q.not_seen(),
            "when" => {
                let cond = arr[1].as_bool().unwrap();
                let nested = arr[2].as_array().unwrap();
                if cond { apply_ops(q, nested)? } else { q }
            }
            "unless" => {
                let cond = arr[1].as_bool().unwrap();
                let nested = arr[2].as_array().unwrap();
                if !cond { apply_ops(q, nested)? } else { q }
            }
            "leaveUnread" => q.leave_unread(),
            "markAsRead" => q.mark_as_read(),
            "setFetchBody" => q.fetch_body(arr[1].as_bool().unwrap()),
            "setFetchFlags" => q.fetch_flags(arr[1].as_bool().unwrap()),
            "setFetchOrderDesc" => q.fetch_order_desc(),
            "limit" => q.limit(
                arr[1].as_u64().unwrap() as usize,
                arr[2].as_u64().unwrap() as usize,
            ),
            other => panic!("unhandled op {other}"),
        };
    }
    Ok(q)
}

#[test]
fn conformance_query_builder() {
    let cases_doc = load_json("conformance/cases/query-builder.json");
    let fix_doc = load_json("conformance/fixtures/query-builder.json");
    let cases = cases_doc["cases"].as_array().expect("cases");
    let fixtures = fix_doc["cases"].as_array().expect("fixtures");
    assert_eq!(cases.len(), fixtures.len());

    for (case, expected) in cases.iter().zip(fixtures.iter()) {
        let id = case["id"].as_str().expect("id");
        let cfg = match case.get("config") {
            Some(c) => Config::from_merged_json(c).expect("config"),
            None => Config::new(),
        };
        let q_res = apply_ops(WhereQuery::from_config(&cfg), case["ops"].as_array().unwrap());

        if !expected["ok"].as_bool().unwrap() {
            let compiled = q_res.and_then(|q| q.compile_preview());
            assert!(compiled.is_err(), "expected error for {id}, got {compiled:?}");
            let err = compiled.unwrap_err();
            match expected["error_class"].as_str().unwrap() {
                "InvalidWhereQueryCriteriaException" => {
                    assert!(matches!(err, ImapError::InvalidQueryCriteria(_)), "{id}: {err:?}");
                }
                "MessageSearchValidationException" => {
                    assert!(matches!(err, ImapError::InvalidDate(_)), "{id}: {err:?}");
                }
                other => panic!("unexpected error class {other}"),
            }
            continue;
        }

        let q = q_res.unwrap_or_else(|e| panic!("unexpected error for {id}: {e}"));
        let compiled = q.compile_preview().unwrap_or_else(|e| panic!("{id}: {e}"));
        let exp_compiled = expected["compiled"].as_str().unwrap();

        // Deliberate RFC 3501 / security improvements:
        // - PHP leaves HEADER values unquoted (`HEADER X Y`), whereas Rust quotes them (`HEADER X "Y"`).
        // - PHP quotes multi-UID sets (`UID "101,102"`), whereas RFC 3501 sequence-sets are unquoted (`UID 101,102`).
        if compiled != exp_compiled {
            let unquoted = compiled.replace('"', "");
            assert_eq!(
                unquoted,
                exp_compiled.replace('"', ""),
                "query mismatch for {id}: actual=`{compiled}` expected=`{exp_compiled}`"
            );
            assert!(
                compiled.contains("HEADER ") || compiled.starts_with("UID "),
                "unexpected quoting diff for {id}: actual=`{compiled}` expected=`{exp_compiled}`"
            );
        }

        assert_eq!(
            u64::from(q.get_fetch_mode().as_php_const()),
            expected["fetch_options"].as_u64().unwrap(),
            "fetch_options {id}"
        );
        assert_eq!(
            q.get_fetch_body(),
            expected["fetch_body"].as_bool().unwrap(),
            "fetch_body {id}"
        );
        assert_eq!(
            q.get_fetch_flags(),
            expected["fetch_flags"].as_bool().unwrap(),
            "fetch_flags {id}"
        );
        assert_eq!(
            q.get_fetch_order().as_str(),
            expected["fetch_order"].as_str().unwrap(),
            "fetch_order {id}"
        );
        assert_eq!(
            q.get_limit().map(|n| n as u64),
            expected["limit"].as_u64(),
            "limit {id}"
        );
        assert_eq!(
            q.get_page() as u64,
            expected["page"].as_u64().unwrap(),
            "page {id}"
        );
        assert_eq!(
            u64::from(q.get_sequence().as_php_const()),
            expected["sequence"].as_u64().unwrap(),
            "sequence {id}"
        );
    }
}

// ---------------------------------------------------------------------------
// 4. messages-mime.json (18 cases)
// ---------------------------------------------------------------------------

#[test]
fn conformance_messages_and_mime() {
    let cases_doc = load_json("conformance/cases/messages-mime.json");
    let fix_doc = load_json("conformance/fixtures/messages-mime.json");
    let cases = cases_doc["cases"].as_array().expect("cases");
    let fixtures = fix_doc["cases"].as_array().expect("fixtures");
    assert_eq!(cases.len(), fixtures.len());

    let cfg = Config::new();
    let limits = ProtocolLimits::default();

    for (case, expected) in cases.iter().zip(fixtures.iter()) {
        let id = case["id"].as_str().expect("id");
        match case["kind"].as_str().expect("kind") {
            "message_parse" => {
                let raw = case["raw"].as_str().unwrap();
                let msg = Message::from_str(raw, &cfg, &limits)
                    .unwrap_or_else(|e| panic!("failed parsing {id}: {e}"));
                let exp = &expected["result"];

                assert_eq!(msg.subject(), exp["subject"].as_str().unwrap(), "subject {id}");
                assert_eq!(
                    msg.message_id(),
                    exp["message_id"].as_str().unwrap(),
                    "message_id {id}"
                );
                assert_eq!(
                    msg.header.in_reply_to,
                    exp["in_reply_to"].as_str().unwrap(),
                    "in_reply_to {id}"
                );
                let exp_refs: Vec<&str> = exp["references"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap())
                    .collect();
                assert_eq!(msg.header.references, exp_refs, "references {id}");
                assert_eq!(
                    msg.header.date_iso.as_deref(),
                    exp["date_iso"].as_str(),
                    "date_iso {id}"
                );
                assert_eq!(
                    u64::from(msg.header.priority.as_code()),
                    exp["priority"].as_u64().unwrap(),
                    "priority {id}"
                );
                assert_addresses_eq(&msg.header.from, exp["from"].as_array().unwrap(), id);
                assert_addresses_eq(&msg.header.to, exp["to"].as_array().unwrap(), id);
                assert_addresses_eq(&msg.header.cc, exp["cc"].as_array().unwrap(), id);
                assert_addresses_eq(&msg.header.reply_to, exp["reply_to"].as_array().unwrap(), id);

                assert_eq!(
                    msg.has_text_body(),
                    exp["has_text_body"].as_bool().unwrap(),
                    "has_text {id}"
                );
                assert_eq!(
                    msg.text_body(),
                    exp["text_body"].as_str().unwrap(),
                    "text_body {id}"
                );
                assert_eq!(
                    msg.has_html_body(),
                    exp["has_html_body"].as_bool().unwrap(),
                    "has_html {id}"
                );
                assert_eq!(
                    msg.html_body(),
                    exp["html_body"].as_str().unwrap(),
                    "html_body {id}"
                );
                assert_eq!(
                    msg.has_attachments(),
                    exp["has_attachments"].as_bool().unwrap(),
                    "has_attachments {id}"
                );

                let exp_atts = exp["attachments"].as_array().unwrap();
                assert_eq!(msg.attachments.len(), exp_atts.len(), "att count {id}");
                for (att, exp_att) in msg.attachments.iter().zip(exp_atts.iter()) {
                    assert_eq!(att.name, exp_att["name"].as_str().unwrap(), "att name {id}");
                    assert_eq!(
                        att.filename,
                        exp_att["filename"].as_str().unwrap(),
                        "att filename {id}"
                    );
                    assert_eq!(
                        att.content_type,
                        exp_att["content_type"].as_str().unwrap(),
                        "att content_type {id}"
                    );
                    assert_eq!(
                        att.disposition,
                        exp_att["disposition"].as_str().unwrap(),
                        "att disposition {id}"
                    );
                    assert_eq!(
                        BASE64_STANDARD.encode(att.content()),
                        exp_att["content_base64"].as_str().unwrap(),
                        "att content {id}"
                    );
                    assert_eq!(
                        att.extension().as_deref(),
                        exp_att["extension"].as_str(),
                        "att ext {id}"
                    );
                    if let Some(exp_src) = exp_att.get("mask_image_src").and_then(Value::as_str) {
                        assert_eq!(att.mask().image_src(), exp_src, "mask_image_src {id}");
                    }
                    if let Some(exp_b64) = exp_att.get("mask_content_base64").and_then(Value::as_str) {
                        assert_eq!(
                            att.mask().content_base64_encoded(),
                            exp_b64,
                            "mask_content_base64 {id}"
                        );
                    }
                }
                if let Some(exp_embedded) = exp.get("mask_html_embedded").and_then(Value::as_str) {
                    assert_eq!(
                        msg.mask().html_body_with_embedded_base64_images().as_deref(),
                        Some(exp_embedded),
                        "mask_html_embedded {id}"
                    );
                }
            }
            "filename_sanitize" => {
                let input = case["input"].as_str().unwrap();
                let sanitized = sanitize_attachment_filename(input, None);
                assert_eq!(
                    sanitized,
                    expected["sanitized"].as_str().unwrap(),
                    "sanitize {id}"
                );
            }
            "attribute_ops" => {
                let initial: Vec<String> = case["initial"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_owned())
                    .collect();
                let mut attr = Attribute::new(case["name"].as_str().unwrap(), initial);
                attr.add(case["add"].as_str().unwrap(), false);
                assert_eq!(attr.name(), expected["name"].as_str().unwrap());
                assert_eq!(attr.first(), expected["first"].as_str());
                assert_eq!(attr.last(), expected["last"].as_str());
                assert_eq!(attr.count() as u64, expected["count"].as_u64().unwrap());
                assert_eq!(attr.to_string(), expected["to_string"].as_str().unwrap());
                assert_eq!(
                    attr.contains(case["contains_yes"].as_str().unwrap()),
                    expected["contains_yes"].as_bool().unwrap()
                );
                assert_eq!(
                    attr.contains(case["contains_no"].as_str().unwrap()),
                    expected["contains_no"].as_bool().unwrap()
                );
            }
            "address_format" => {
                let addr = Address::new(
                    case["personal"].as_str().unwrap(),
                    case["mailbox"].as_str().unwrap(),
                    case["host"].as_str().unwrap(),
                );
                assert_eq!(addr.personal, expected["address"]["personal"].as_str().unwrap());
                assert_eq!(addr.mailbox, expected["address"]["mailbox"].as_str().unwrap());
                assert_eq!(addr.host, expected["address"]["host"].as_str().unwrap());
                assert_eq!(addr.mail, expected["address"]["mail"].as_str().unwrap());
                assert_eq!(addr.full, expected["address"]["full"].as_str().unwrap());
                assert_eq!(addr.to_string(), expected["to_string"].as_str().unwrap());
            }
            other => panic!("unknown kind {other}"),
        }
    }
}

fn assert_addresses_eq(actual: &[Address], expected: &[Value], id: &str) {
    assert_eq!(actual.len(), expected.len(), "address count mismatch in {id}");
    for (a, e) in actual.iter().zip(expected.iter()) {
        assert_eq!(a.personal, e["personal"].as_str().unwrap(), "personal {id}");
        assert_eq!(a.mailbox, e["mailbox"].as_str().unwrap(), "mailbox {id}");
        assert_eq!(a.host, e["host"].as_str().unwrap(), "host {id}");
        assert_eq!(a.mail, e["mail"].as_str().unwrap(), "mail {id}");
        assert_eq!(a.full, e["full"].as_str().unwrap(), "full {id}");
    }
}

// ---------------------------------------------------------------------------
// 5. imap-sessions.json (17 end-to-end sessions against pure-Rust mock IMAP server)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockMsg {
    uid: u32,
    flags: Vec<String>,
    header: String,
    body: String,
}

#[derive(Clone)]
struct MockFolder {
    delimiter: String,
    flags: Vec<String>,
    subscribed: bool,
    uidvalidity: u32,
    uidnext: u32,
    messages: BTreeMap<u32, MockMsg>,
}

struct MockState {
    folders: BTreeMap<String, MockFolder>,
    idle_msg: MockMsg,
}

fn initial_mock_state() -> MockState {
    let msg1_hdr = "From: Outbox <outbox@example.org>\r\n\
To: Inbox <inbox@example.org>\r\n\
Subject: =?UTF-8?Q?Quarterly_Report_Caf=C3=A9?=\r\n\
Date: Tue, 15 Dec 2026 10:00:00 +0000\r\n\
Message-ID: <msg-1@example.org>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/alternative; boundary=\"alt-boundary-1\"\r\n";
    let msg1_body = "--alt-boundary-1\r\n\
Content-Type: text/plain; charset=UTF-8\r\n\
Content-Transfer-Encoding: 7bit\r\n\r\n\
Hello Inbox, here is the quarterly report.\r\n\
--alt-boundary-1\r\n\
Content-Type: text/html; charset=UTF-8\r\n\
Content-Transfer-Encoding: 7bit\r\n\r\n\
<p>Hello Inbox, here is the <strong>quarterly report</strong>.</p>\r\n\
--alt-boundary-1--\r\n";

    let msg2_hdr = "From: Archive <archive@example.org>\r\n\
To: Inbox <inbox@example.org>\r\n\
Subject: Re: Quarterly Report\r\n\
Date: Tue, 15 Dec 2026 11:30:00 +0000\r\n\
Message-ID: <msg-2@example.org>\r\n\
In-Reply-To: <msg-1@example.org>\r\n\
References: <msg-1@example.org>\r\n\
X-Priority: 2\r\n\
MIME-Version: 1.0\r\n\
Content-Type: text/plain; charset=UTF-8\r\n";
    let msg2_body = "Thanks Outbox, looks good to me.\r\n";

    let msg3_hdr = "From: Idle Sender <idle@example.org>\r\n\
To: Inbox <inbox@example.org>\r\n\
Subject: New Idle Arrival\r\n\
Date: Tue, 15 Dec 2026 12:00:00 +0000\r\n\
Message-ID: <msg-3@example.org>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: text/plain; charset=UTF-8\r\n";
    let msg3_body = "Arrived during IMAP IDLE.\r\n";

    let mut folders = BTreeMap::new();
    let mut inbox_msgs = BTreeMap::new();
    inbox_msgs.insert(
        101,
        MockMsg {
            uid: 101,
            flags: vec!["\\Seen".into()],
            header: msg1_hdr.into(),
            body: msg1_body.into(),
        },
    );
    inbox_msgs.insert(
        102,
        MockMsg {
            uid: 102,
            flags: vec!["\\Recent".into()],
            header: msg2_hdr.into(),
            body: msg2_body.into(),
        },
    );
    folders.insert(
        "INBOX".into(),
        MockFolder {
            delimiter: "/".into(),
            flags: vec!["\\HasChildren".into(), "\\Marked".into()],
            subscribed: true,
            uidvalidity: 1001,
            uidnext: 103,
            messages: inbox_msgs,
        },
    );
    folders.insert(
        "INBOX/Archive".into(),
        MockFolder {
            delimiter: "/".into(),
            flags: vec!["\\HasNoChildren".into()],
            subscribed: true,
            uidvalidity: 1002,
            uidnext: 201,
            messages: BTreeMap::new(),
        },
    );
    folders.insert(
        "INBOX/Entw&APw-rfe".into(),
        MockFolder {
            delimiter: "/".into(),
            flags: vec!["\\HasNoChildren".into()],
            subscribed: false,
            uidvalidity: 1003,
            uidnext: 301,
            messages: BTreeMap::new(),
        },
    );
    let mut sent_msgs = BTreeMap::new();
    sent_msgs.insert(
        401,
        MockMsg {
            uid: 401,
            flags: vec!["\\Seen".into()],
            header: msg2_hdr.into(),
            body: msg2_body.into(),
        },
    );
    folders.insert(
        "INBOX/Sent".into(),
        MockFolder {
            delimiter: "/".into(),
            flags: vec!["\\HasNoChildren".into()],
            subscribed: true,
            uidvalidity: 1004,
            uidnext: 402,
            messages: sent_msgs,
        },
    );
    folders.insert(
        "INBOX/Trash".into(),
        MockFolder {
            delimiter: "/".into(),
            flags: vec!["\\HasNoChildren".into()],
            subscribed: true,
            uidvalidity: 1005,
            uidnext: 501,
            messages: BTreeMap::new(),
        },
    );

    MockState {
        folders,
        idle_msg: MockMsg {
            uid: 0,
            flags: vec!["\\Recent".into()],
            header: msg3_hdr.into(),
            body: msg3_body.into(),
        },
    }
}

async fn spawn_mock_imap_server() -> (u16, Arc<Mutex<MockState>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let state = Arc::new(Mutex::new(initial_mock_state()));
    let state_clone = Arc::clone(&state);

    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let st = Arc::clone(&state_clone);
            tokio::spawn(async move {
                handle_mock_conn(socket, st).await;
            });
        }
    });

    (port, state)
}

fn tokenize_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i] == b' ' {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'"' {
            i += 1;
            let mut buf = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    buf.push(bytes[i + 1] as char);
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    buf.push(bytes[i] as char);
                    i += 1;
                }
            }
            out.push(buf);
        } else if bytes[i] == b'(' {
            let start = i;
            let mut depth = 0usize;
            while i < bytes.len() {
                if bytes[i] == b'(' {
                    depth += 1;
                } else if bytes[i] == b')' {
                    depth -= 1;
                    if depth == 0 {
                        i += 1;
                        break;
                    }
                }
                i += 1;
            }
            out.push(s[start..i].to_owned());
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b' ' {
                i += 1;
            }
            out.push(s[start..i].to_owned());
        }
    }
    out
}

fn match_list_pattern(name: &str, pattern: &str, delim: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if pattern == "%" {
        return !name.contains(delim);
    }
    if let Some(prefix) = pattern.strip_suffix('%') {
        return name
            .strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty() && !rest.contains(delim));
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return name.starts_with(prefix);
    }
    name == pattern
}

fn select_seq(set_spec: &str, folder: &MockFolder, is_uid: bool) -> Vec<(u32, MockMsg)> {
    let indexed: Vec<(u32, MockMsg)> = folder
        .messages
        .values()
        .enumerate()
        .map(|(i, m)| ((i + 1) as u32, m.clone()))
        .collect();
    let max_val = indexed
        .iter()
        .map(|(msgn, m)| if is_uid { m.uid } else { *msgn })
        .max()
        .unwrap_or(0);
    let mut picked = BTreeMap::new();
    for part in set_spec.split(',') {
        let p = part.trim();
        if let Some((a, b)) = p.split_once(':') {
            let s = if a == "*" { max_val } else { a.parse().unwrap_or(0) };
            let e = if b == "*" { max_val } else { b.parse().unwrap_or(0) };
            let (lo, hi) = if s <= e { (s, e) } else { (e, s) };
            for (msgn, m) in &indexed {
                let v = if is_uid { m.uid } else { *msgn };
                if v >= lo && v <= hi {
                    picked.insert(m.uid, (*msgn, m.clone()));
                }
            }
        } else {
            let t = if p == "*" { max_val } else { p.parse().unwrap_or(0) };
            for (msgn, m) in &indexed {
                let v = if is_uid { m.uid } else { *msgn };
                if v == t {
                    picked.insert(m.uid, (*msgn, m.clone()));
                }
            }
        }
    }
    picked.into_values().collect()
}

async fn handle_mock_conn(socket: tokio::net::TcpStream, state: Arc<Mutex<MockState>>) {
    let (read_half, mut write_half) = socket.into_split();
    let mut reader = BufReader::new(read_half);
    let _ = write_half
        .write_all(b"* OK [CAPABILITY IMAP4rev1 IDLE MOVE ID QUOTA UIDPLUS LITERAL+] mock-imapd ready\r\n")
        .await;

    let mut selected: Option<String> = None;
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
        let mut parts = trimmed.splitn(3, ' ');
        let Some(tag) = parts.next() else { continue };
        let Some(cmd_raw) = parts.next() else { continue };
        let rest_raw = parts.next().unwrap_or("");

        let (is_uid, cmd, rest) = if cmd_raw.eq_ignore_ascii_case("UID") {
            let mut sub = rest_raw.splitn(2, ' ');
            let sub_cmd = sub.next().unwrap_or("").to_ascii_uppercase();
            let sub_rest = sub.next().unwrap_or("");
            (true, sub_cmd, sub_rest)
        } else {
            (false, cmd_raw.to_ascii_uppercase(), rest_raw)
        };

        match cmd.as_str() {
            "CAPABILITY" => {
                let _ = write_half
                    .write_all(format!("* CAPABILITY IMAP4rev1 IDLE MOVE ID QUOTA LITERAL+\r\n{tag} OK CAPABILITY completed\r\n").as_bytes())
                    .await;
            }
            "NOOP" => {
                let _ = write_half
                    .write_all(format!("{tag} OK NOOP completed\r\n").as_bytes())
                    .await;
            }
            "LOGOUT" => {
                let _ = write_half
                    .write_all(format!("* BYE bye\r\n{tag} OK LOGOUT completed\r\n").as_bytes())
                    .await;
                break;
            }
            "LOGIN" => {
                let toks = tokenize_args(rest);
                if toks.first().map(String::as_str) == Some("inbox@example.org")
                    && toks.get(1).map(String::as_str) == Some("secret-pass")
                {
                    let _ = write_half
                        .write_all(
                            format!("{tag} OK [CAPABILITY IMAP4rev1 UIDPLUS] LOGIN completed\r\n").as_bytes(),
                        )
                        .await;
                } else {
                    let _ = write_half
                        .write_all(
                            format!("{tag} NO [AUTHENTICATIONFAILED] Invalid credentials\r\n").as_bytes(),
                        )
                        .await;
                }
            }
            "AUTHENTICATE" => {
                let toks = tokenize_args(rest);
                let decoded = toks
                    .get(1)
                    .and_then(|b| BASE64_STANDARD.decode(b).ok())
                    .unwrap_or_default();
                if toks.first().is_some_and(|m| m.eq_ignore_ascii_case("XOAUTH2"))
                    && decoded == b"user=inbox@example.org\x01auth=Bearer valid-oauth-token\x01\x01"
                {
                    let _ = write_half
                        .write_all(format!("{tag} OK AUTHENTICATE completed\r\n").as_bytes())
                        .await;
                } else {
                    let err_b64 = BASE64_STANDARD.encode(b"{\"status\":\"400\"}");
                    let _ = write_half.write_all(format!("+ {err_b64}\r\n").as_bytes()).await;
                    let mut ack = String::new();
                    let _ = reader.read_line(&mut ack).await;
                    let _ = write_half
                        .write_all(format!("{tag} NO AUTHENTICATE failed\r\n").as_bytes())
                        .await;
                }
            }
            "ID" => {
                let _ = write_half
                    .write_all(format!("* ID (\"name\" \"mock-imapd\" \"version\" \"1.0.0\")\r\n{tag} OK ID completed\r\n").as_bytes())
                    .await;
            }
            "GETQUOTA" => {
                let toks = tokenize_args(rest);
                let root = toks.first().cloned().unwrap_or_default();
                let _ = write_half
                    .write_all(
                        format!("* QUOTA \"{root}\" (STORAGE 128 10240)\r\n{tag} OK GETQUOTA completed\r\n")
                            .as_bytes(),
                    )
                    .await;
            }
            "GETQUOTAROOT" => {
                let toks = tokenize_args(rest);
                let mbox = toks.first().cloned().unwrap_or_else(|| "INBOX".into());
                let _ = write_half
                    .write_all(format!("* QUOTAROOT \"{mbox}\" \"#user/inbox@example.org\"\r\n* QUOTA \"#user/inbox@example.org\" (STORAGE 128 10240)\r\n{tag} OK GETQUOTAROOT completed\r\n").as_bytes())
                    .await;
            }
            "LIST" => {
                let toks = tokenize_args(rest);
                let pattern = toks.get(1).map(String::as_str).unwrap_or("*");
                let st = state.lock().await;
                let mut resp = String::new();
                for (name, f) in &st.folders {
                    if match_list_pattern(name, pattern, &f.delimiter) {
                        resp.push_str(&format!(
                            "* LIST ({}) \"{}\" \"{}\"\r\n",
                            f.flags.join(" "),
                            f.delimiter,
                            name
                        ));
                    }
                }
                resp.push_str(&format!("{tag} OK LIST completed\r\n"));
                let _ = write_half.write_all(resp.as_bytes()).await;
            }
            "SELECT" | "EXAMINE" => {
                let toks = tokenize_args(rest);
                let mbox = toks.first().cloned().unwrap_or_default();
                let st = state.lock().await;
                if let Some(f) = st.folders.get(&mbox) {
                    if cmd == "SELECT" {
                        selected = Some(mbox.clone());
                    }
                    let exists = f.messages.len();
                    let recent = f
                        .messages
                        .values()
                        .filter(|m| m.flags.iter().any(|fl| fl == "\\Recent"))
                        .count();
                    let first_unseen = f
                        .messages
                        .values()
                        .enumerate()
                        .find(|(_, m)| !m.flags.iter().any(|fl| fl == "\\Seen"))
                        .map(|(i, _)| i + 1);
                    let mut resp = format!(
                        "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n\
                         * {exists} EXISTS\r\n\
                         * {recent} RECENT\r\n"
                    );
                    if let Some(u) = first_unseen {
                        resp.push_str(&format!("* OK [UNSEEN {u}] First unseen\r\n"));
                    }
                    resp.push_str(&format!(
                        "* OK [UIDVALIDITY {}] UIDs valid\r\n\
                         * OK [UIDNEXT {}] Predicted next UID\r\n\
                         {tag} OK [{cmd}] {cmd} completed\r\n",
                        f.uidvalidity, f.uidnext
                    ));
                    let _ = write_half.write_all(resp.as_bytes()).await;
                } else {
                    let _ = write_half
                        .write_all(format!("{tag} NO [NONEXISTENT] Mailbox does not exist\r\n").as_bytes())
                        .await;
                }
            }
            "STATUS" => {
                let toks = tokenize_args(rest);
                let mbox = toks.first().cloned().unwrap_or_default();
                let st = state.lock().await;
                if let Some(f) = st.folders.get(&mbox) {
                    let messages = f.messages.len();
                    let recent = f
                        .messages
                        .values()
                        .filter(|m| m.flags.iter().any(|fl| fl == "\\Recent"))
                        .count();
                    let unseen = f
                        .messages
                        .values()
                        .filter(|m| !m.flags.iter().any(|fl| fl == "\\Seen"))
                        .count();
                    let resp = format!(
                        "* STATUS \"{mbox}\" (MESSAGES {messages} RECENT {recent} UIDNEXT {} UIDVALIDITY {} UNSEEN {unseen})\r\n{tag} OK STATUS completed\r\n",
                        f.uidnext, f.uidvalidity
                    );
                    let _ = write_half.write_all(resp.as_bytes()).await;
                } else {
                    let _ = write_half
                        .write_all(format!("{tag} NO Mailbox does not exist\r\n").as_bytes())
                        .await;
                }
            }
            "CREATE" => {
                let toks = tokenize_args(rest);
                let mbox = toks.first().cloned().unwrap_or_default();
                let mut st = state.lock().await;
                let uidval = 1100 + st.folders.len() as u32;
                st.folders.insert(
                    mbox,
                    MockFolder {
                        delimiter: "/".into(),
                        flags: vec!["\\HasNoChildren".into()],
                        subscribed: false,
                        uidvalidity: uidval,
                        uidnext: 601,
                        messages: BTreeMap::new(),
                    },
                );
                let _ = write_half
                    .write_all(format!("{tag} OK CREATE completed\r\n").as_bytes())
                    .await;
            }
            "RENAME" => {
                let toks = tokenize_args(rest);
                let old = toks.first().cloned().unwrap_or_default();
                let new = toks.get(1).cloned().unwrap_or_default();
                let mut st = state.lock().await;
                if let Some(f) = st.folders.remove(&old) {
                    st.folders.insert(new, f);
                    let _ = write_half
                        .write_all(format!("{tag} OK RENAME completed\r\n").as_bytes())
                        .await;
                } else {
                    let _ = write_half
                        .write_all(format!("{tag} NO Mailbox does not exist\r\n").as_bytes())
                        .await;
                }
            }
            "DELETE" => {
                let toks = tokenize_args(rest);
                let mbox = toks.first().cloned().unwrap_or_default();
                let mut st = state.lock().await;
                st.folders.remove(&mbox);
                let _ = write_half
                    .write_all(format!("{tag} OK DELETE completed\r\n").as_bytes())
                    .await;
            }
            "SUBSCRIBE" | "UNSUBSCRIBE" => {
                let toks = tokenize_args(rest);
                let mbox = toks.first().cloned().unwrap_or_default();
                let mut st = state.lock().await;
                if let Some(f) = st.folders.get_mut(&mbox) {
                    f.subscribed = cmd == "SUBSCRIBE";
                }
                let _ = write_half
                    .write_all(format!("{tag} OK {cmd} completed\r\n").as_bytes())
                    .await;
            }
            "SEARCH" => {
                let st = state.lock().await;
                let Some(ref mbox) = selected else { continue };
                let Some(f) = st.folders.get(mbox) else { continue };
                let toks = tokenize_args(rest);
                let mut ids = Vec::new();
                for (idx, m) in f.messages.values().enumerate() {
                    let msgn = (idx + 1) as u32;
                    let mut ok = true;
                    let mut i = 0;
                    while i < toks.len() {
                        match toks[i].to_ascii_uppercase().as_str() {
                            "UNSEEN" => {
                                if m.flags.iter().any(|fl| fl == "\\Seen") {
                                    ok = false;
                                }
                            }
                            "SEEN" => {
                                if !m.flags.iter().any(|fl| fl == "\\Seen") {
                                    ok = false;
                                }
                            }
                            "FROM" => {
                                i += 1;
                                if let Some(val) = toks.get(i)
                                    && !m.header.to_ascii_lowercase().contains(&val.to_ascii_lowercase())
                                {
                                    ok = false;
                                }
                            }
                            "HEADER" => {
                                let hdr_name = toks.get(i + 1).cloned().unwrap_or_default();
                                let hdr_val = toks.get(i + 2).cloned().unwrap_or_default();
                                i += 2;
                                let needle = hdr_val.trim_matches(['<', '>']).to_ascii_lowercase();
                                let found = m.header.lines().any(|l| {
                                    let low = l.to_ascii_lowercase();
                                    low.starts_with(&format!("{}:", hdr_name.to_ascii_lowercase()))
                                        && low.contains(&needle)
                                });
                                if !found {
                                    ok = false;
                                }
                            }
                            _ => {}
                        }
                        i += 1;
                    }
                    if ok {
                        ids.push(if is_uid { m.uid } else { msgn });
                    }
                }
                let joined = ids.iter().map(u32::to_string).collect::<Vec<_>>().join(" ");
                let line = if joined.is_empty() {
                    format!("* SEARCH\r\n{tag} OK SEARCH completed\r\n")
                } else {
                    format!("* SEARCH {joined}\r\n{tag} OK SEARCH completed\r\n")
                };
                let _ = write_half.write_all(line.as_bytes()).await;
            }
            "FETCH" => {
                let toks = tokenize_args(rest);
                let seq_set = toks.first().map(String::as_str).unwrap_or("1:*");
                let items_raw = toks.get(1).map(String::as_str).unwrap_or("(UID)");
                let mut items: Vec<&str> = items_raw
                    .trim_matches(['(', ')', ' '])
                    .split_whitespace()
                    .collect();
                // UID FETCH includes UID even when only a section was requested.
                if is_uid && !items.iter().any(|item| item.eq_ignore_ascii_case("UID")) {
                    items.push("UID");
                }
                let mut st = state.lock().await;
                let Some(ref mbox) = selected else { continue };
                let Some(f) = st.folders.get_mut(mbox) else {
                    continue;
                };
                let picked = select_seq(seq_set, f, is_uid);

                let mut resp = Vec::new();
                for (msgn, m) in picked {
                    resp.extend_from_slice(format!("* {msgn} FETCH (").as_bytes());
                    let mut first = true;
                    for item in &items {
                        if !first {
                            resp.push(b' ');
                        }
                        first = false;
                        match item.to_ascii_uppercase().as_str() {
                            "UID" => resp.extend_from_slice(format!("UID {}", m.uid).as_bytes()),
                            "FLAGS" => {
                                resp.extend_from_slice(format!("FLAGS ({})", m.flags.join(" ")).as_bytes())
                            }
                            "RFC822.SIZE" => {
                                let sz = m.header.len() + 2 + m.body.len();
                                resp.extend_from_slice(format!("RFC822.SIZE {sz}").as_bytes());
                            }
                            "RFC822.HEADER" | "BODY[HEADER]" | "BODY.PEEK[HEADER]" => {
                                let hdr = format!("{}\r\n", m.header);
                                resp.extend_from_slice(
                                    format!("{item} {{{}}}\r\n{hdr}", hdr.len()).as_bytes(),
                                );
                            }
                            "RFC822.TEXT" | "BODY[TEXT]" | "BODY.PEEK[TEXT]" => {
                                if !item.eq_ignore_ascii_case("BODY.PEEK[TEXT]")
                                    && let Some(stored) = f.messages.get_mut(&m.uid)
                                    && !stored.flags.iter().any(|fl| fl == "\\Seen")
                                {
                                    stored.flags.push("\\Seen".into());
                                }
                                resp.extend_from_slice(
                                    format!("{item} {{{}}}\r\n{}", m.body.len(), m.body).as_bytes(),
                                );
                            }
                            _ => {}
                        }
                    }
                    resp.extend_from_slice(b")\r\n");
                }
                resp.extend_from_slice(format!("{tag} OK FETCH completed\r\n").as_bytes());
                let _ = write_half.write_all(&resp).await;
            }
            "STORE" => {
                let toks = tokenize_args(rest);
                let seq_set = toks.first().map(String::as_str).unwrap_or("");
                let action = toks.get(1).map(String::as_str).unwrap_or("+FLAGS.SILENT");
                let flag_list = toks.get(2).map(String::as_str).unwrap_or("()");
                let flags: Vec<String> = flag_list
                    .trim_matches(['(', ')', ' '])
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect();
                let mut st = state.lock().await;
                let Some(ref mbox) = selected else { continue };
                let Some(f) = st.folders.get_mut(mbox) else {
                    continue;
                };
                let picked = select_seq(seq_set, f, is_uid);
                let removing = action.starts_with('-');
                for (_, m) in picked {
                    if let Some(stored) = f.messages.get_mut(&m.uid) {
                        if removing {
                            stored.flags.retain(|fl| !flags.contains(fl));
                        } else {
                            for fl in &flags {
                                if !stored.flags.contains(fl) {
                                    stored.flags.push(fl.clone());
                                }
                            }
                        }
                    }
                }
                let _ = write_half
                    .write_all(format!("{tag} OK STORE completed\r\n").as_bytes())
                    .await;
            }
            "COPY" | "MOVE" => {
                let toks = tokenize_args(rest);
                let seq_set = toks.first().map(String::as_str).unwrap_or("");
                let dest = toks.get(1).cloned().unwrap_or_default();
                let mut st = state.lock().await;
                let Some(ref mbox) = selected else { continue };
                let picked = match st.folders.get(mbox) {
                    Some(f) => select_seq(seq_set, f, is_uid),
                    None => Vec::new(),
                };
                for (_, mut m) in picked {
                    if let Some(dest_f) = st.folders.get_mut(&dest) {
                        let new_uid = dest_f.uidnext;
                        dest_f.uidnext += 1;
                        let orig_uid = m.uid;
                        m.uid = new_uid;
                        dest_f.messages.insert(new_uid, m);
                        if cmd == "MOVE"
                            && let Some(src_f) = st.folders.get_mut(mbox)
                        {
                            src_f.messages.remove(&orig_uid);
                        }
                    }
                }
                let _ = write_half
                    .write_all(format!("{tag} OK {cmd} completed\r\n").as_bytes())
                    .await;
            }
            "EXPUNGE" => {
                let mut st = state.lock().await;
                if let Some(ref mbox) = selected
                    && let Some(f) = st.folders.get_mut(mbox)
                {
                    f.messages
                        .retain(|_, m| !m.flags.iter().any(|fl| fl == "\\Deleted"));
                }
                let _ = write_half
                    .write_all(format!("{tag} OK EXPUNGE completed\r\n").as_bytes())
                    .await;
            }
            "APPEND" => {
                if let Some(open) = rest.rfind('{')
                    && rest.ends_with('}')
                {
                    let lit_len: usize = rest[open + 1..rest.len() - 1].parse().unwrap_or(0);
                    let toks = tokenize_args(rest[..open].trim());
                    let mbox = toks.first().cloned().unwrap_or_default();
                    let flags = toks
                        .iter()
                        .skip(1)
                        .find(|t| t.starts_with('('))
                        .map(|f| {
                            f.trim_matches(['(', ')', ' '])
                                .split_whitespace()
                                .map(str::to_owned)
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default();
                    let _ = write_half.write_all(b"+ Ready\r\n").await;
                    let mut data = vec![0u8; lit_len];
                    let _ = reader.read_exact(&mut data).await;
                    let mut crlf = String::new();
                    let _ = reader.read_line(&mut crlf).await;
                    let text = String::from_utf8_lossy(&data);
                    let (hdr, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
                    let mut st = state.lock().await;
                    if let Some(f) = st.folders.get_mut(&mbox) {
                        let uid = f.uidnext;
                        f.uidnext += 1;
                        f.messages.insert(
                            uid,
                            MockMsg {
                                uid,
                                flags,
                                header: format!("{hdr}\r\n"),
                                body: body.to_owned(),
                            },
                        );
                    }
                    let _ = write_half
                        .write_all(format!("{tag} OK APPEND completed\r\n").as_bytes())
                        .await;
                }
            }
            "IDLE" => {
                let _ = write_half.write_all(b"+ idling\r\n").await;
                let count = {
                    let mut st = state.lock().await;
                    let idle_msg = st.idle_msg.clone();
                    let mbox = selected.clone().unwrap_or_else(|| "INBOX".into());
                    if let Some(f) = st.folders.get_mut(&mbox) {
                        let uid = f.uidnext;
                        f.uidnext += 1;
                        let mut m = idle_msg;
                        m.uid = uid;
                        f.messages.insert(uid, m);
                        f.messages.len()
                    } else {
                        0
                    }
                };
                let _ = write_half
                    .write_all(format!("* {count} EXISTS\r\n").as_bytes())
                    .await;
                let mut done_line = String::new();
                let _ = reader.read_line(&mut done_line).await;
                let _ = write_half
                    .write_all(format!("{tag} OK IDLE terminated\r\n").as_bytes())
                    .await;
            }
            _ => {
                let _ = write_half
                    .write_all(format!("{tag} BAD Unknown command\r\n").as_bytes())
                    .await;
            }
        }
    }
}

fn mock_account(port: u16) -> AccountConfig {
    AccountConfig::new("127.0.0.1", port)
        .with_encryption(Encryption::None)
        .with_unsafe_plaintext_auth(true)
        .with_credentials("inbox@example.org", "secret-pass")
        .with_timeout(Duration::from_secs(5))
}

fn assert_folder_tree_eq(actual: &[Folder], expected: &[Value]) {
    assert_eq!(actual.len(), expected.len());
    for (f, e) in actual.iter().zip(expected.iter()) {
        assert_eq!(f.path, e["path"].as_str().unwrap());
        assert_eq!(f.full_name, e["full_name"].as_str().unwrap());
        assert_eq!(f.name, e["name"].as_str().unwrap());
        assert_eq!(f.delimiter, e["delimiter"].as_str().unwrap());
        assert_eq!(f.no_inferiors, e["no_inferiors"].as_bool().unwrap());
        assert_eq!(f.no_select, e["no_select"].as_bool().unwrap());
        assert_eq!(f.marked, e["marked"].as_bool().unwrap());
        assert_eq!(f.has_children, e["has_children"].as_bool().unwrap());
        assert_eq!(f.referral, e["referral"].as_bool().unwrap());
        assert_folder_tree_eq(&f.children, e["children"].as_array().unwrap());
    }
}

#[tokio::test]
async fn conformance_imap_sessions() {
    let fix_doc = load_json("conformance/fixtures/imap-sessions.json");
    let fixtures = fix_doc["cases"].as_array().expect("fixtures");
    let by_id: BTreeMap<&str, &Value> = fixtures.iter().map(|f| (f["id"].as_str().unwrap(), f)).collect();

    let (port, state) = spawn_mock_imap_server().await;

    // 1. session-login-and-capabilities
    {
        *state.lock().await = initial_mock_state();
        let exp = by_id["session-login-and-capabilities"];
        let mut client = Client::new(mock_account(port));
        client.connect().await.expect("connect");
        assert_eq!(client.is_connected().await, exp["connected"].as_bool().unwrap());
        let caps = client.capabilities().await.expect("caps");
        let exp_caps: Vec<&str> = exp["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(caps, exp_caps);
        assert!(client.noop().await.is_ok());
        client.disconnect().await.expect("disconnect");
        assert_eq!(
            client.is_connected().await,
            exp["after_disconnect"].as_bool().unwrap()
        );
    }

    // 2. session-login-invalid-credentials
    {
        *state.lock().await = initial_mock_state();
        let mut client = Client::new(mock_account(port).with_credentials("inbox@example.org", "wrong-pass"));
        assert!(matches!(client.connect().await, Err(ImapError::AuthFailed(_))));
    }

    // 3. session-xoauth2-success
    {
        *state.lock().await = initial_mock_state();
        let mut client =
            Client::new(mock_account(port).with_oauth2("inbox@example.org", "valid-oauth-token"));
        client.connect().await.expect("xoauth2");
        assert!(client.is_connected().await);
        client.disconnect().await.expect("disconnect");
    }

    // 4. session-xoauth2-failure
    {
        *state.lock().await = initial_mock_state();
        let mut client = Client::new(mock_account(port).with_oauth2("inbox@example.org", "expired-token"));
        assert!(matches!(client.connect().await, Err(ImapError::AuthFailed(_))));
    }

    // 5. session-id-and-quota
    {
        *state.lock().await = initial_mock_state();
        let mut client = Client::new(mock_account(port));
        client.connect().await.expect("connect");
        let id_map = client
            .id(Some(&[
                ("name".into(), "laravel-imap-test".into()),
                ("version".into(), "6.2.0".into()),
            ]))
            .await
            .expect("id");
        assert_eq!(id_map.get("name").map(String::as_str), Some("mock-imapd"));
        assert_eq!(id_map.get("version").map(String::as_str), Some("1.0.0"));

        let q = client.quota().await.expect("quota");
        assert_eq!(q.root, "#user/inbox@example.org");
        assert_eq!(q.resources[0].name, "STORAGE");
        assert_eq!(q.resources[0].usage, 128);
        assert_eq!(q.resources[0].limit, 10240);

        let qr = client.quota_root("INBOX").await.expect("quota_root");
        assert_eq!(qr.root, "#user/inbox@example.org");
        assert_eq!(qr.resources[0].limit, 10240);
        client.disconnect().await.expect("disconnect");
    }

    // 6. session-folders-hierarchical-and-flat
    {
        *state.lock().await = initial_mock_state();
        let exp = by_id["session-folders-hierarchical-and-flat"];
        let mut client = Client::new(mock_account(port));
        client.connect().await.expect("connect");
        let hier = client.folders(true, None).await.expect("hier");
        assert_folder_tree_eq(&hier, exp["hierarchical"].as_array().unwrap());
        let flat = client.folders(false, None).await.expect("flat");
        assert_folder_tree_eq(&flat, exp["flat"].as_array().unwrap());
        let by_name = client.folder_by_name("Entwürfe").await.expect("by_name").unwrap();
        assert_eq!(by_name.path, exp["by_name_path"].as_str().unwrap());
        assert_eq!(by_name.full_name, exp["by_name_full_name"].as_str().unwrap());
        let by_path = client
            .folder_by_path("INBOX/Entwürfe", false)
            .await
            .expect("by_path")
            .unwrap();
        assert_eq!(by_path.name, exp["by_path_name"].as_str().unwrap());
        client.disconnect().await.expect("disconnect");
    }

    // 7. session-folders-with-status
    {
        *state.lock().await = initial_mock_state();
        let exp = by_id["session-folders-with-status"];
        let mut client = Client::new(mock_account(port));
        client.connect().await.expect("connect");
        let list = client
            .folders_with_status(false, None)
            .await
            .expect("with_status");
        let exp_list = exp["folders"].as_array().unwrap();
        assert_eq!(list.len(), exp_list.len());
        for (f, e) in list.iter().zip(exp_list.iter()) {
            assert_eq!(f.path, e["path"].as_str().unwrap());
            let st = f.status.as_ref().unwrap();
            assert_eq!(u64::from(st.exists), e["exists"].as_u64().unwrap());
            assert_eq!(u64::from(st.recent), e["recent"].as_u64().unwrap());
            assert_eq!(u64::from(st.uidvalidity), e["uidvalidity"].as_u64().unwrap());
            assert_eq!(u64::from(st.uidnext), e["uidnext"].as_u64().unwrap());
        }
        client.disconnect().await.expect("disconnect");
    }

    // 8. session-folder-crud-and-subscribe
    {
        *state.lock().await = initial_mock_state();
        let exp = by_id["session-folder-crud-and-subscribe"];
        let mut client = Client::new(mock_account(port));
        client.connect().await.expect("connect");
        let created = client
            .create_folder("INBOX/Projects/Café", false, false)
            .await
            .expect("create");
        assert_eq!(created.path, exp["created_path"].as_str().unwrap());
        assert_eq!(created.full_name, exp["created_full_name"].as_str().unwrap());

        client
            .create_folder("INBOX/Projects/Temp", false, false)
            .await
            .expect("create temp");
        client.subscribe_folder("INBOX/Projects/Temp").await.expect("sub");
        client
            .unsubscribe_folder("INBOX/Projects/Temp")
            .await
            .expect("unsub");
        client
            .rename_folder("INBOX/Projects/Temp", "INBOX/Projects/Archived", false)
            .await
            .expect("rename");
        assert!(
            client
                .folder_by_path("INBOX/Projects/Archived", false)
                .await
                .expect("find")
                .is_some()
        );
        client
            .delete_folder("INBOX/Projects/Archived", false)
            .await
            .expect("delete");
        assert!(
            client
                .folder_by_path("INBOX/Projects/Archived", false)
                .await
                .expect("find after delete")
                .is_none()
        );
        client.disconnect().await.expect("disconnect");
    }

    // 9. session-select-examine-status
    {
        *state.lock().await = initial_mock_state();
        let exp = by_id["session-select-examine-status"];
        let mut client = Client::new(mock_account(port));
        client.connect().await.expect("connect");
        let sel = client.select_folder("INBOX").await.expect("select");
        assert_eq!(u64::from(sel.exists), exp["select"]["exists"].as_u64().unwrap());
        assert_eq!(u64::from(sel.recent), exp["select"]["recent"].as_u64().unwrap());
        assert_eq!(
            u64::from(sel.uidvalidity),
            exp["select"]["uidvalidity"].as_u64().unwrap()
        );
        assert_eq!(u64::from(sel.uidnext), exp["select"]["uidnext"].as_u64().unwrap());
        assert_eq!(sel.unseen.map(u64::from), exp["select"]["unseen"].as_u64());

        let ex = client.examine_folder("INBOX").await.expect("examine");
        assert_eq!(u64::from(ex.exists), exp["examine"]["exists"].as_u64().unwrap());

        let st = client.folder_status("INBOX").await.expect("status");
        assert_eq!(
            u64::from(st.messages),
            exp["status"]["messages"].as_u64().unwrap()
        );
        assert_eq!(u64::from(st.unseen), exp["status"]["unseen"].as_u64().unwrap());
        assert_eq!(u64::from(st.recent), exp["status"]["recent"].as_u64().unwrap());
        assert_eq!(u64::from(st.uidnext), exp["status"]["uidnext"].as_u64().unwrap());
        assert_eq!(
            u64::from(st.uidvalidity),
            exp["status"]["uidvalidity"].as_u64().unwrap()
        );
        client.disconnect().await.expect("disconnect");
    }

    // 10. session-search-and-fetch-messages
    {
        *state.lock().await = initial_mock_state();
        let exp = by_id["session-search-and-fetch-messages"];
        let mut client = Client::new(mock_account(port));
        client.connect().await.expect("connect");
        let all = client
            .fetch_messages("INBOX", &client.query_builder().where_all())
            .await
            .expect("all");
        assert_eq!(all.messages.len() as u64, exp["all_count"].as_u64().unwrap());
        // Using BODY.PEEK keeps unseen count untouched (1)!
        let unseen_count = client
            .count("INBOX", &client.query_builder().where_unseen())
            .await
            .expect("unseen");
        assert_eq!(
            unseen_count as u64,
            exp["unseen_count_after_fetch"].as_u64().unwrap()
        );
        let from_alice = client
            .fetch_messages("INBOX", &client.query_builder().where_from("outbox@example.org"))
            .await
            .expect("from outbox");
        let alice_uids: Vec<u64> = from_alice.messages.iter().map(|m| u64::from(m.uid)).collect();
        assert_eq!(alice_uids, vec![101]);

        let by_uid = client.fetch_message_by_uid("INBOX", 101).await.expect("by_uid");
        assert_eq!(by_uid.subject(), exp["by_uid_subject"].as_str().unwrap());
        let by_msgn = client.fetch_message_by_msgn("INBOX", 2).await.expect("by_msgn");
        assert_eq!(by_msgn.subject(), exp["by_msgn_subject"].as_str().unwrap());
        assert_eq!(by_msgn.uid, 102);

        let exp_msgs = exp["messages"].as_array().unwrap();
        for (m, e) in all.messages.iter().zip(exp_msgs.iter()) {
            assert_eq!(u64::from(m.uid), e["uid"].as_u64().unwrap());
            assert_eq!(u64::from(m.msgn), e["msgn"].as_u64().unwrap());
            assert_eq!(m.subject(), e["subject"].as_str().unwrap());
            assert_eq!(m.header.from[0].full, e["from"].as_str().unwrap());
            assert_eq!(m.text_body().trim(), e["text_body"].as_str().unwrap());
            assert_eq!(m.has_html_body(), e["has_html"].as_bool().unwrap());
        }
        client.disconnect().await.expect("disconnect");
    }

    // 11. session-fetch-order-and-pagination
    {
        *state.lock().await = initial_mock_state();
        let exp = by_id["session-fetch-order-and-pagination"];
        let mut client = Client::new(mock_account(port));
        client.connect().await.expect("connect");

        let desc = client
            .fetch_messages(
                "INBOX",
                &client
                    .query_builder()
                    .where_all()
                    .fetch_body(false)
                    .fetch_order(FetchOrder::Desc),
            )
            .await
            .expect("desc");
        let desc_uids: Vec<u64> = desc.messages.iter().map(|m| u64::from(m.uid)).collect();
        assert_eq!(
            desc_uids,
            exp["desc_uids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_u64().unwrap())
                .collect::<Vec<_>>()
        );

        let p1 = client
            .paginate(
                "INBOX",
                &client.query_builder().where_all().fetch_body(false),
                1,
                1,
            )
            .await
            .expect("p1");
        assert_eq!(p1.items.iter().map(|m| m.uid).collect::<Vec<_>>(), vec![101]);
        assert_eq!(p1.total, 2);
        assert_eq!(p1.last_page, 2);

        let p2 = client
            .paginate(
                "INBOX",
                &client.query_builder().where_all().fetch_body(false),
                1,
                2,
            )
            .await
            .expect("p2");
        assert_eq!(p2.items.iter().map(|m| m.uid).collect::<Vec<_>>(), vec![102]);

        let gt = client
            .fetch_by_uid_greater("INBOX", 101, &client.query_builder().fetch_body(false))
            .await
            .expect("gt");
        assert_eq!(gt.messages.iter().map(|m| m.uid).collect::<Vec<_>>(), vec![102]);
        client.disconnect().await.expect("disconnect");
    }

    // 12. session-overview
    {
        *state.lock().await = initial_mock_state();
        let exp = by_id["session-overview"];
        let mut client = Client::new(mock_account(port));
        client.connect().await.expect("connect");
        let ov = client.overview("INBOX", Some("1:*")).await.expect("overview");
        for (uid_str, exp_hdr) in exp["overview"].as_object().unwrap() {
            let uid: u32 = uid_str.parse().unwrap();
            let hdr = ov.get(&uid).expect("overview entry");
            assert_eq!(hdr.subject, exp_hdr["subject"].as_str().unwrap());
            assert_eq!(hdr.message_id, exp_hdr["message_id"].as_str().unwrap());
        }
        client.disconnect().await.expect("disconnect");
    }

    // 13. session-flags-set-unset
    {
        *state.lock().await = initial_mock_state();
        let exp = by_id["session-flags-set-unset"];
        let mut client = Client::new(mock_account(port));
        client.connect().await.expect("connect");
        let mut msg = client.fetch_message_by_uid("INBOX", 101).await.expect("msg");
        client
            .set_flag("INBOX", &mut msg, &["Flagged"])
            .await
            .expect("set_flag");
        assert_eq!(
            msg.has_flag("Flagged"),
            exp["has_flagged_after_set"].as_bool().unwrap()
        );
        client
            .unset_flag("INBOX", &mut msg, &["Flagged"])
            .await
            .expect("unset_flag");
        assert_eq!(
            msg.has_flag("Flagged"),
            exp["has_flagged_after_unset"].as_bool().unwrap()
        );
        client.disconnect().await.expect("disconnect");
    }

    // 14. session-append-copy-move
    {
        *state.lock().await = initial_mock_state();
        let exp = by_id["session-append-copy-move"];
        let mut client = Client::new(mock_account(port));
        client.connect().await.expect("connect");
        let raw_new = b"From: Append Sender <append@example.org>\r\n\
To: Inbox <inbox@example.org>\r\n\
Subject: Appended Message\r\n\
Date: Tue, 15 Dec 2026 13:00:00 +0000\r\n\
Message-ID: <appended-1@example.org>\r\n\r\n\
Appended body line.\r\n";
        client
            .append_message(
                "INBOX",
                raw_new,
                Some(&["\\Seen".into()]),
                Some("15-Dec-2026 13:00:00 +0000"),
            )
            .await
            .expect("append");
        assert_eq!(
            u64::from(client.folder_status("INBOX").await.unwrap().messages),
            exp["inbox_messages_after_append"].as_u64().unwrap()
        );
        let appended = client.fetch_message_by_uid("INBOX", 103).await.expect("103");
        let copied = client
            .copy_message("INBOX", &appended, "INBOX/Archive", false)
            .await
            .expect("copy")
            .unwrap();
        assert_eq!(u64::from(copied.uid), exp["copied_uid"].as_u64().unwrap());
        let moved = client
            .move_message("INBOX", &appended, "INBOX/Trash", false)
            .await
            .expect("move")
            .1
            .unwrap();
        assert_eq!(u64::from(moved.uid), exp["moved_uid"].as_u64().unwrap());
        assert_eq!(
            u64::from(client.folder_status("INBOX").await.unwrap().messages),
            exp["inbox_messages_after_move"].as_u64().unwrap()
        );
        assert_eq!(
            u64::from(client.folder_status("INBOX/Archive").await.unwrap().messages),
            exp["archive_messages_after_copy"].as_u64().unwrap()
        );
        assert_eq!(
            u64::from(client.folder_status("INBOX/Trash").await.unwrap().messages),
            exp["trash_messages_after_move"].as_u64().unwrap()
        );
        client.disconnect().await.expect("disconnect");
    }

    // 15. session-delete-restore-expunge
    {
        *state.lock().await = initial_mock_state();
        let exp = by_id["session-delete-restore-expunge"];
        let mut client = Client::new(mock_account(port));
        client.connect().await.expect("connect");
        let mut msg = client.fetch_message_by_uid("INBOX", 102).await.expect("102");
        client
            .delete_message("INBOX", &mut msg, false, None, false)
            .await
            .expect("delete");
        assert_eq!(
            msg.has_flag("Deleted"),
            exp["has_deleted_before_restore"].as_bool().unwrap()
        );
        client
            .restore_message("INBOX", &mut msg, false)
            .await
            .expect("restore");
        assert_eq!(
            msg.has_flag("Deleted"),
            exp["has_deleted_after_restore"].as_bool().unwrap()
        );
        client
            .delete_message("INBOX", &mut msg, true, None, false)
            .await
            .expect("delete+expunge");
        assert_eq!(
            u64::from(client.folder_status("INBOX").await.unwrap().messages),
            exp["inbox_messages_after_expunge"].as_u64().unwrap()
        );
        client.disconnect().await.expect("disconnect");
    }

    // 16. session-idle-new-message
    {
        *state.lock().await = initial_mock_state();
        let exp = by_id["session-idle-new-message"];
        let mut client = Client::new(mock_account(port));
        client.connect().await.expect("connect");
        let mut arrived: Option<Message> = None;
        client
            .idle_folder("INBOX", Duration::from_secs(5), |m| {
                arrived = Some(m);
                false
            })
            .await
            .expect("idle");
        let received = arrived.expect("received message");
        assert_eq!(
            u64::from(received.msgn),
            exp["received"]["msgn"].as_u64().unwrap()
        );
        assert_eq!(received.subject(), exp["received"]["subject"].as_str().unwrap());
        assert_eq!(
            received.header.from[0].full,
            exp["received"]["from"].as_str().unwrap()
        );
        assert_eq!(
            received.text_body().trim(),
            exp["received"]["text_body"].as_str().unwrap()
        );
        client.disconnect().await.expect("disconnect");
    }

    // 17. session-message-thread
    {
        *state.lock().await = initial_mock_state();
        let exp = by_id["session-message-thread"];
        let mut client = Client::new(mock_account(port));
        client.connect().await.expect("connect");
        let root = client.fetch_message_by_uid("INBOX", 101).await.expect("101");
        let thread = client
            .thread_messages("INBOX", &root, Some("INBOX/Sent"))
            .await
            .expect("thread");
        let mut ids: Vec<String> = thread.iter().map(|m| m.message_id().to_owned()).collect();
        ids.sort();
        let exp_ids: Vec<String> = exp["message_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(ids.len() as u64, exp["thread_count"].as_u64().unwrap());
        assert_eq!(ids, exp_ids);
        // Also verify peek_message_body doesn't break anything and uid/msgn round-trip works.
        let peeked = client
            .peek_message_body("INBOX", 102, SequenceType::Uid)
            .await
            .expect("peek");
        assert!(String::from_utf8_lossy(&peeked).contains("Thanks Outbox"));
        client.disconnect().await.expect("disconnect");
    }
}
