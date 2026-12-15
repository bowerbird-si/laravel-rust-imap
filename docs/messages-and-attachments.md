# Messages and attachments

Parse RFC 5322 headers, MIME multipart bodies, and RFC 3501 `BODYSTRUCTURE` trees with bounded memory limits, embed inline CID images with masks, and save attachments without path traversal.

## Parsing messages and headers

`Message` values come either from `Client` fetch methods or directly from raw RFC 5322 bytes (`Message::from_str`, `Message::from_bytes`, `Message::from_file`). MIME decoding is backed by [laravel-rust-mail-mime](https://oss.bowerbird.si/mail-mime/) under `ProtocolLimits` budgets.

- `message.subject()` returns the RFC 2047 decoded subject line.
- `message.message_id()`, `message.header.in_reply_to`, and `message.header.references` have outer `<` and `>` stripped.
- `message.header.from`, `to`, `cc`, `bcc`, `reply_to`, `sender`, and `return_path` hold typed `Address` values (`personal`, `mailbox`, `host`, `mail`, `full`).
- `message.header.priority` maps `X-Priority` (`1..=5`) to `MessagePriority`.
- `message.header.spoofed` flags mismatched sender addresses across sender headers when `security.detect_spoofing` is enabled.
- `message.text_body()` and `message.html_body()` return decoded UTF-8 bodies (`has_text_body()`, `has_html_body()`, `bodies()`).

## Inspecting BODYSTRUCTURE

Before downloading large payloads, fetch only the server's `BODYSTRUCTURE` tree:

```rust
use laravel_rust_imap::{BodyStructure, ImapError, ProtocolLimits};

fn inspect_structure() -> Result<(), ImapError> {
    let raw = br#"(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 42 2 NIL NIL NIL)("APPLICATION" "PDF" ("NAME" "report.pdf") NIL NIL "BASE64" 1024 NIL ("ATTACHMENT" ("FILENAME" "report.pdf")) NIL) "MIXED")"#;
    let structure = BodyStructure::parse_raw(raw, &ProtocolLimits::default())?;
    for part in structure.leaf_parts() {
        println!(
            "section={} {}/{} size={}",
            part.section, part.media_type, part.media_subtype, part.size
        );
    }
    Ok(())
}
```

`BodyStructure::parse_raw` and `Client::fetch_bodystructure` enforce `max_bodystructure_depth` (default `32`) and `max_bodystructure_parts` (default `512`). You can then download a single section into a writer with a hard byte cap using `client.fetch_body_to_writer("INBOX", uid, "2", SequenceType::Uid, &mut writer, max_bytes).await?`.

## Attachments, masks, and safe saving

Every attachment exposes `id`, `name`, `filename`, `content_type`, `disposition`, `size`, `hash` (Castagnoli CRC32C), `extension()`, and decoded `content()`.

When saving attachments to disk, use `Attachment::save_to_dir`:

```rust
use std::path::Path;
use laravel_rust_imap::{Attachment, ImapError};

fn save_safely(attachment: &Attachment, dir: &Path) -> Result<std::path::PathBuf, ImapError> {
    attachment.save_to_dir(dir, None)
}
```

`save_to_dir` sanitizes the filename (stripping `/`, `\`, NUL, `:`, control bytes, and `..` sequences, capping at 255 UTF-8 bytes), verifies the target name is a single normal path component, and refuses to follow or overwrite symlinks. For streaming writes to any `std::io::Write` sink with a hard cap, use `attachment.write_to(&mut sink, max_bytes)`.

To replace `cid:` references in HTML with inline base64 data URIs (matching PHP's `MessageMask`), call `message.mask().html_body_with_embedded_base64_images()`, and for individual attachments call `attachment.mask().image_src()` or `attachment.mask().content_base64_encoded()`. Sanitize email HTML before rendering it in a browser.
