# Migrating from PHP

Side-by-side mapping from `webklex/laravel-imap` and `webklex/php-imap` 6.2.0 to `laravel-rust-imap`, plus every deliberate difference and what to do instead.

## Side-by-side example

PHP (`webklex/laravel-imap`):

```php
use Webklex\IMAP\Facades\Client;

$client = Client::account('default');
$client->connect();
$folder = $client->getFolder('INBOX');
$messages = $folder->messages()
    ->unseen()
    ->from('example.org')
    ->since('2026-12-01')
    ->leaveUnread()
    ->limit(25, 1)
    ->get();
```

Rust (`laravel-rust-imap`):

```rust
use laravel::Application;
use laravel_rust_imap::{Imap, ImapError};

async fn fetch_unseen(app: &Application) -> Result<(), ImapError> {
    let mut client = Imap::account(app, Some("default"))
        .await
        .map_err(|e| ImapError::InvalidConfig(e.to_string()))?;
    client.connect().await?;

    let query = client
        .query_builder()
        .unseen()
        .from("example.org")
        .where_since("2026-12-01")
        .leave_unread()
        .limit(25, 1);

    let result = client.fetch_messages("INBOX", &query).await?;
    println!("Fetched {} messages", result.messages.len());
    client.disconnect().await?;
    Ok(())
}
```

## API mapping

| PHP (`webklex/laravel-imap` & `php-imap`) | Rust (`laravel-rust-imap`) |
| --- | --- |
| `LaravelServiceProvider` | `ImapServiceProvider` |
| `config/imap.php` + `IMAP_*` env vars | `ImapConfig` (`#[derive(Section)]`) |
| `Client::account('name')` | `Imap::account(&app, Some("name")).await` |
| `Client::make($options)` | `Imap::make(&app, account_config).await` |
| `$client->connect()` / `disconnect()` / `reconnect()` | `client.connect().await` / `disconnect().await` / `reconnect().await` |
| `$client->getFolders($hier, $parent)` | `client.folders(hier, parent).await` |
| `$client->getFoldersWithStatus()` | `client.folders_with_status(hier, parent).await` |
| `$client->getFolder($name)` / `getFolderByPath()` / `getFolderByName()` | `client.folder(name)` / `folder_by_path(path, utf7)` / `folder_by_name(name)` |
| `$client->createFolder()` / `deleteFolder()` / `$folder->rename()` | `client.create_folder()` / `delete_folder()` / `rename_folder()` |
| `$folder->select()` / `examine()` / `status()` | `client.select_folder()` / `examine_folder()` / `folder_status()` |
| `$folder->appendMessage($raw, $flags, $date)` | `client.append_message(path, raw, flags, date)` |
| `$folder->overview('1:*')` | `client.overview(path, Some("1:*"))` |
| `$folder->idle($cb, $timeout)` | `client.idle_folder(path, timeout, cb)` |
| `ImapIdleCommand` (`imap:idle`) | `ImapIdleCommand::new().run(&manager, cb)` |
| `$folder->messages()->...->get()` | `client.fetch_messages(path, &query)` |
| `$query->paginate($perPage, $page)` | `client.paginate(path, &query, per_page, page)` |
| `$query->chunked($cb, $size, $start)` | `client.chunked(path, &query, size, start, cb)` |
| `$query->getMessageByUid($uid)` / `getMessageByMsgn($n)` | `client.fetch_message_by_uid()` / `fetch_message_by_msgn()` |
| `$message->setFlag()` / `unsetFlag()` / `hasFlag()` | `client.set_flag()` / `unset_flag()` / `message.has_flag()` |
| `$message->copy()` / `move()` / `delete()` / `restore()` | `client.copy_message()` / `move_message()` / `delete_message()` / `restore_message()` |
| `$message->thread($sent)` | `client.thread_messages(folder, &msg, Some(sent))` |
| `$message->mask()->getHTMLBodyWithEmbeddedBase64Images()` | `message.mask().html_body_with_embedded_base64_images()` |
| `$attachment->save($dir, $name)` | `attachment.save_to_dir(dir, name)` |
| `EncodingAliases::convert($s, 'UTF-8', 'UTF7-IMAP')` | `encode_utf7_imap(s)` / `decode_utf7_imap(s)` |
| `Webklex\IMAP\Events\*` (10 event classes) | `ImapEventBus` + `LaravelImapEvent` (10 structs) |

## Deliberate differences from PHP

Every `diverged` row in [`parity.toml`](../parity.toml) is intentional:

1. **Pure RFC 3501 IMAP4rev1 only (`protocol.legacy_ext_imap`):** PHP's `LegacyProtocol` wraps PHP's C `ext-imap` for `pop3`, `nntp`, and `legacy-imap`. `laravel-rust-imap` implements RFC 3501 IMAP4rev1 natively and rejects non-IMAP protocols with `ImapError::UnsupportedProtocol`.
2. **Plaintext authentication guard (`security.plaintext_auth_guard`):** Sending `LOGIN` or `AUTHENTICATE XOAUTH2` over `Encryption::None` is refused by default (`ImapError::PlaintextAuthRefused`). Use TLS/STARTTLS, or explicitly enable `allow_unsafe_plaintext_auth` (`IMAP_ALLOW_UNSAFE_PLAINTEXT_AUTH=true`) for isolated local test servers.
3. **TLS 1.3 / 1.2 and explicit unsafe cert opt-out (`security.tls_verification_and_version`):** `rustls` negotiates TLS 1.3 and TLS 1.2 with WebPKI certificate verification on by default. Disabling verification requires `TlsVerification::UnsafeSkipVerification` (`with_unsafe_skip_cert_verification()`).
4. **Injection-safe search encoding (`security.query_escaping`):** All `WhereQuery` strings are quoted or literal-encoded, header names are validated against RFC 5322 `ftext`, UID sets are emitted as RFC 3501 unquoted sequence sets, and CR/LF/NUL injection is rejected.
5. **Valid `where_language` and zero-arg `where_flagged` (`query.where_language_and_flagged`):** `where_language("en-US")` emits `HEADER Content-Language "en-US"` and `where_flagged()` emits `FLAGGED` without an extraneous argument.
6. **True non-mutating `peek_message_body` (`message.peek_uses_body_peek`):** Uses RFC 3501 `BODY.PEEK[TEXT]` so `\Seen` is never set on the server.
7. **Deduplicated spoofing detection (`header.spoofing_detection`):** Normalizes and deduplicates sender addresses across `From`, `Reply-To`, `Return-Path`, `Sender`, and `Envelope-From` so matching addresses do not trigger false positives.

## Interpreting messages and searches

- Use CRLF or LF between message lines. A bare CR does not separate headers from
  the body. The client leaves the body empty when it cannot find the separator.
  PHP may return part of the header block as body text in that case.
- A search preview shows escaped quotes and backslashes. Non-ASCII and multiline
  strings appear as a byte count in braces. The client sends the value as an IMAP
  literal after the server asks for it. PHP shows the original value in quotes.
- During APPEND, an unsolicited mailbox update can arrive before the continuation.
  The client waits for the continuation before sending the message.
- Choose a fresh file name for each attachment. Saving to an existing path returns
  an error so two attachments with the same name can both be retained.
- Rust text bodies use the Unicode replacement character for invalid UTF-8.
  PHP strings can retain those bytes. Use the raw message when exact bytes matter.

## Sessions and message processing

Each account lookup returns a separate client. An unknown name returns an error.
Proxy settings return a configuration error because the transport connects directly.
Use `IMAP_UNSAFE_DISABLE_TLS_VERIFICATION` for the explicit certificate check
opt-out. Startup rejects `IMAP_VALIDATE_CERT=false` without that explicit opt-out.
In JSON, use `unsafe_disable_tls_verification` for the same option.
Discard streamed output if the download returns an error.
After EXAMINE or a failed SELECT, select the folder again. Folder queries do
this automatically. After an incomplete response, the next operation reconnects.
Check the mailbox before repeating a write whose result is unknown.

A MOVE fallback copies and marks the original as deleted. Single-message cleanup
uses UID EXPUNGE when UIDPLUS is available. Otherwise the original stays flagged.
Explicit EXPUNGE removes **all** messages marked for deletion in the mailbox.

- `max_response_nodes` defaults to 1,048,576 parsed values per command. SEARCH
  reads numeric results incrementally under the 50 MiB response budget so a
  result can span more than the ordinary 64 KiB line limit.
- `max_embedded_bytes` defaults to 25 MiB. If replacing all references to an
  inline image would exceed that size, those references remain unchanged.
- Thread lookup checks exact message IDs across up to 32 searches and 100
  candidates. Query individual headers to continue a larger conversation.
- Attachment names lose leading dots, trailing dots and spaces, and directional
  controls. Reserved device names receive a prefix. Use a directory you control.

## Working with fetched messages

Use decoded UTF-8 folder names with the client. The protocol works with modified
UTF-7. Pass a folder's `full_name` to client operations.

A fetched message belongs to its folder and UIDVALIDITY generation. After a
reconnect, fetch it again if the server omitted UIDVALIDITY. Message actions
use the fetched UID. A different generation returns `ImapError::MailboxChanged`.

`delete_message` returns `Removal::Flagged` or `Removal::Removed`.
`move_message` returns that result alongside the optional destination message.
`append_message` returns an optional (UIDVALIDITY, UID) pair from APPENDUID.
A move to trash requires a destination. The fallback copies before marking the
source. When COPYUID is unavailable, the client only returns a UIDNEXT candidate
with a matching, nonempty Message-ID. An absent destination result alone is no
reason to repeat the write.

IDLE delivers each new message in a count increase once. Announced messages
can finish processing after the listening deadline. SEARCH returns the IDs
and skips the optional MODSEQ suffix.
