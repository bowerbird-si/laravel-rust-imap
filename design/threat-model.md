# Threat model

This document identifies the trust boundaries, attacker capabilities, mitigations, and residual
responsibilities for `laravel-rust-imap` and `laravel-rust-imap-core`.

## Assets and trust boundaries

`laravel-rust-imap` acts as an RFC 3501 IMAP4rev1 client that connects to remote mail servers,
sends authenticated commands, parses untrusted server responses and RFC 5322/MIME email content,
and optionally saves attachments to local storage.

Trust boundaries:

1. **Application caller -> IMAP command encoder**: folder names, search terms, header names,
   flags, usernames, passwords, OAuth tokens, and quota roots may originate from HTTP requests or
   untrusted user input.
2. **Network / IMAP server -> Protocol parser**: every byte received over TCP/TLS (greetings,
   untagged responses, tagged status lines, S-expression lists, `BODYSTRUCTURE`, synchronizing
   literals, and `IDLE` notifications) is untrusted input. Even a legitimate mail server serves
   untrusted third-party emails.
3. **Raw email bytes -> MIME parser & decoders**: headers, RFC 2047 encoded words, RFC 2231
   parameters, multipart boundaries, transfer encodings (base64, quoted-printable), charsets, and
   attachment filenames are attacker-controlled.
4. **Attachment writer -> Local filesystem**: saving attachments touches disk paths derived from
   attacker-supplied MIME headers.
5. **Credentials & diagnostics**: passwords, OAuth2 bearer tokens, and proxy credentials must not
   leak in logs, `Debug` output, or error messages.

## Threats and mitigations

| Threat | Mitigation in `laravel-rust-imap` |
| --- | --- |
| **IMAP command injection (CRLF / quote break-out / NUL)** | Every tag is generated monotonically inside the protocol layer. Atoms (flags, header names, search keywords, sequence sets) are strictly validated against RFC 3501 `atom-char` and reject CR, LF, NUL, spaces, quotes, and delimiters. Every user string is encoded as a properly escaped quoted string (ASCII printable without CR/LF/NUL) or a synchronizing literal `{len}\r\n` after waiting for server continuation `+ `. Strings containing NUL (`\0`) are rejected outright. |
| **Credential exposure over plaintext TCP** | `LOGIN` and `AUTHENTICATE XOAUTH2` are refused over unencrypted connections (`Encryption::None`) unless the caller explicitly enables `allow_unsafe_plaintext_auth(true)`. If the server advertises `LOGINDISABLED` before TLS, `LOGIN` is refused. |
| **TLS downgrade or MITM** | `rustls` negotiates TLS 1.3 and TLS 1.2 (never SSLv3/TLS 1.0/1.1). Certificate and hostname verification (`webpki-roots` or explicit custom CA roots) is enabled by default. Disabling verification requires an explicit `unsafe`-named API (`TlsVerification::UnsafeSkipVerification`). `Encryption::StartTls` fails closed if `STARTTLS` is rejected or unadvertised. |
| **Unbounded memory consumption (line / literal / response DoS)** | `ProtocolLimits` enforces hard streaming caps while reading from the socket: `max_line_bytes` (default 64 KiB), `max_literal_bytes` (default 25 MiB), `max_response_bytes` (default 50 MiB), `max_response_lines` (default 100,000), and `max_paren_depth` (default 64). Oversized responses fail immediately with `ImapError::LimitExceeded` before allocating unbounded memory. |
| **Stack overflow / CPU DoS via nested `BODYSTRUCTURE` or MIME** | `BODYSTRUCTURE` parsing enforces `max_bodystructure_depth` (default 32) and `max_bodystructure_parts` (default 512). MIME body parsing delegates to `laravel-rust-mail-mime-core` with bounded depth, part count, header budgets, and transfer/charset decode budgets (`max_body_bytes`, `max_attachment_bytes`, `max_attachments`). |
| **Slowloris / hung server / infinite IDLE** | Connect, per-command read/write, `IDLE` wait (default 300s, capped at 29 minutes per RFC 2177), and `DONE` acknowledgment timeouts are all enforced via `tokio::time::timeout`. |
| **Path traversal & symlink overwrite on attachment save** | Attachment filenames are sanitized (stripping `/`, `\`, NUL, control characters, `..`, leading dots, and truncating to 255 bytes; falling back to `attachment-<hash>`). `save_to_dir` verifies the target name is a single normal path component and uses exclusive creation (0600 on Unix). It checks the destination directory itself. The caller controls its ancestors. |
| **Large attachment OOM** | Streaming APIs (`fetch_body_to_writer`, `Attachment::write_to`, `Attachment::save_to_dir`) bound in-memory buffers and enforce `max_attachment_bytes`. |
| **Credential leakage in logs/errors** | `Debug` implementations on `AccountConfig`, `ProxyConfig`, `ImapConfig`, and `Client` redact passwords and tokens (`[REDACTED]`). Protocol wire tracing redacts `LOGIN` and `AUTHENTICATE` command arguments. |
| **Header spoofing** | Optional `detect_spoofing` compares normalized unique sender addresses across `From`, `Reply-To`, `Return-Path`, `Sender`, and `Envelope-From`, flagging mismatches without false positives on identical addresses. |

## Fuzz targets

Every parser of untrusted server or email input has a libFuzzer target under `fuzz/` with a
committed seed corpus:

- `fuzz/fuzz_targets/parse_response.rs`: IMAP response lines, tagged/untagged replies, quoted
  strings, literals, and nested parenthesized S-expressions.
- `fuzz/fuzz_targets/parse_bodystructure.rs`: RFC 3501 `BODYSTRUCTURE` / `BODY` nested trees.
- `fuzz/fuzz_targets/decode_utf7.rs`: RFC 3501 modified UTF-7 mailbox name decoder and round-trip.
- `fuzz/fuzz_targets/parse_message.rs`: RFC 5322/MIME message, header, attachment, and filename
  sanitization pipeline.

## Application responsibilities

`laravel-rust-imap` does not replace application-level controls:

- **Account isolation and authorization**: verify that the authenticated user is allowed to access
  the selected account, folder, or message UID.
- **HTML rendering**: email HTML bodies (`html_body()`, `html_body_with_embedded_images()`) are
  untrusted attacker HTML; sanitize before rendering in a browser and serve under a strict CSP.
- **Attachment scanning**: scan untrusted attachments (for example with `laravel-rust-clamav`)
  before executing, previewing, or redistributing them.
- **Secret management**: load `IMAP_PASSWORD` and OAuth2 tokens from secret storage and rotate
  them regularly.
