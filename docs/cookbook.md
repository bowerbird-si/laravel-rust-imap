# Cookbook

End-to-end recipes for common IMAP workflows in Laravel for Rust, each backed by a compiled test in `crates/laravel-rust-imap/tests/cookbook.rs`.

## 1. Sync unread mail with OAuth2 and STARTTLS

**Goal:** Connect to an IMAP server with `STARTTLS` and `XOAUTH2`, fetch unseen messages since a cutoff date without marking them read, and save their attachments safely to a directory.

**Setup:** Configure `IMAP_ENCRYPTION=starttls` and `IMAP_AUTHENTICATION=oauth`, or pass an `AccountConfig` built with `.with_encryption(Encryption::StartTls)` and `.with_oauth2(username, bearer_token)`.

```rust
use std::path::Path;
use laravel_rust_imap::{AccountConfig, Client, Encryption, ImapError};

async fn sync_unread_attachments(
    host: &str,
    port: u16,
    user: &str,
    oauth_token: &str,
    since_iso: &str,
    output_dir: &Path,
) -> Result<usize, ImapError> {
    let account = AccountConfig::new(host, port)
        .with_encryption(Encryption::StartTls)
        .with_oauth2(user, oauth_token);

    let mut client = Client::new(account);
    client.connect().await?;

    let query = client
        .query_builder()
        .where_unseen()
        .where_since(since_iso)
        .leave_unread()
        .fetch_order_asc();

    let result = client.fetch_messages("INBOX", &query).await?;
    let mut saved = 0usize;
    for msg in &result.messages {
        for att in &msg.attachments {
            att.save_to_dir(output_dir, None)?;
            saved += 1;
        }
    }
    client.disconnect().await?;
    Ok(saved)
}
```

**How it works and pitfalls:** `Encryption::StartTls` fails closed if the server refuses `STARTTLS` or buffers plaintext bytes after `STARTTLS OK`. Because `.leave_unread()` uses `BODY.PEEK`, messages remain `\Seen`-untouched until you explicitly call `client.set_flag(...)`.

## 2. Stream a single attachment part under a byte cap

**Goal:** Inspect a message's `BODYSTRUCTURE` first and stream only a selected part into a writer without loading large unrelated attachments into memory.

**Setup:** Uses `Client::fetch_bodystructure` and `Client::fetch_body_to_writer` from `laravel-rust-imap`.

```rust
use laravel_rust_imap::{Client, ImapError, SequenceType};

async fn stream_pdf_section(
    client: &mut Client,
    folder: &str,
    uid: u32,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, ImapError> {
    let structure = client
        .fetch_bodystructure(folder, uid, SequenceType::Uid)
        .await?;
    let Some(pdf) = structure
        .leaf_parts()
        .into_iter()
        .find(|p| p.media_type == "application" && p.media_subtype == "pdf")
    else {
        return Ok(None);
    };

    let mut out = Vec::new();
    client
        .fetch_body_to_writer(folder, uid, &pdf.section, SequenceType::Uid, &mut out, max_bytes)
        .await?;
    Ok(Some(out))
}
```

**How it works and pitfalls:** If the server's literal exceeds `max_bytes` or `ProtocolLimits::max_literal_bytes`, `fetch_body_to_writer` returns `ImapError::LimitExceeded` before writing oversized data. Remember that raw MIME parts may be Base64-encoded; decode them with bounded limits before parsing as PDF.

## 3. Monitor a folder with `ImapIdleCommand` and `ImapEventBus`

**Goal:** Run a bounded RFC 2177 `IDLE` loop and react to arriving messages through both the command callback and `ImapEventBus` subscribers.

**Setup:** Register `ImapServiceProvider` on your `Application` and resolve `ImapEventBus` and `ClientManager`.

```rust
use std::sync::{Arc, Mutex};
use std::time::Duration;
use laravel_rust_imap::{ClientManager, ImapError, ImapEventBus, ImapIdleCommand, LaravelImapEvent};

async fn watch_inbox_once(
    mut manager: ClientManager,
    timeout: Duration,
) -> Result<Vec<String>, ImapError> {
    let bus = ImapEventBus::new();
    let subjects = Arc::new(Mutex::new(Vec::new()));
    let subjects_sink = Arc::clone(&subjects);
    bus.listen(move |event| {
        if let LaravelImapEvent::MessageNew(ev) = event
            && let Ok(mut list) = subjects_sink.lock()
        {
            list.push(ev.message.subject().to_owned());
        }
    });
    manager.set_event_listener(bus.as_core_listener());

    let cmd = ImapIdleCommand::new()
        .with_account("default")
        .with_folder("INBOX")
        .with_timeout(timeout);
    cmd.run(&manager, |_message| false).await?;

    Ok(subjects.lock().map(|g| g.clone()).unwrap_or_default())
}
```

**How it works and pitfalls:** `ImapIdleCommand` checks that the server advertises `IDLE`, returns `ImapError::CapabilityNotSupported` if absent, and enforces a finite timeout (at most 29 minutes per RFC 2177) plus a separate `done_timeout` when closing `IDLE`.

## 4. Incremental UID sync with pagination and `soft_fail`

**Goal:** Sync messages arriving after a stored `last_seen_uid` in descending pages while capturing individual parse failures instead of halting the job.

```rust
use laravel_rust_imap::{Client, ImapError, QueryResult};

async fn sync_since_uid(
    client: &mut Client,
    folder: &str,
    last_seen_uid: u32,
) -> Result<QueryResult, ImapError> {
    let query = client
        .query_builder()
        .leave_unread()
        .fetch_order_asc()
        .soft_fail(true);
    client
        .fetch_by_uid_greater(folder, last_seen_uid, &query)
        .await
}
```

**How it works and pitfalls:** Check `result.errors` after `fetch_by_uid_greater` to log or dead-letter any malformed message UIDs, and persist the highest processed UID only after durable storage succeeds.

## 5. Archive processed mail and restore on rollback

**Goal:** Move processed messages to an archive folder (falling back automatically to `COPY` + `\Deleted` and, with UIDPLUS, `UID EXPUNGE` on servers without RFC 6851 `MOVE`), or flag and restore messages safely.

```rust
use laravel_rust_imap::{Client, ImapError, Message};

async fn archive_or_restore(
    client: &mut Client,
    message: &mut Message,
    archive_folder: &str,
    should_archive: bool,
) -> Result<(), ImapError> {
    if should_archive {
        client.set_flag("INBOX", message, &["Seen"]).await?;
        let _moved = client
            .move_message("INBOX", message, archive_folder, false)
            .await?;
    } else {
        client
            .delete_message("INBOX", message, false, None, false)
            .await?;
        client.restore_message("INBOX", message, false).await?;
    }
    Ok(())
}
```

**How it works and pitfalls:** `Client::move_message` inspects `UIDNEXT` on the destination folder first so it can return the newly assigned message in `archive_folder` and emit `ImapEvent::MessageMoved`.
