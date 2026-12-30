# Security

Security guarantees enforced by `laravel-rust-imap` for TLS, authentication, command encoding, response parsing, attachment saving, and credential redaction, plus application responsibilities.

See the full [threat model](../design/threat-model.md) and our [security policy](../SECURITY.md) for private vulnerability reporting.

## Transport and authentication defaults

- **TLS verification on by default:** `AccountConfig` defaults to `Encryption::Ssl` and `TlsVerification::DefaultRoots` (Mozilla WebPKI roots via `rustls` TLS 1.3 and TLS 1.2). Private CAs can be pinned via `AccountConfig::with_custom_ca_roots`. Disabling certificate validation requires the explicitly unsafe `AccountConfig::with_unsafe_skip_cert_verification()` (`TlsVerification::UnsafeSkipVerification`).
- **Fail-closed `STARTTLS`:** `Encryption::StartTls` refuses to continue if the server rejects `STARTTLS` or if trailing plaintext bytes are buffered after `STARTTLS OK` (mitigating pre-TLS command injection).
- **Plaintext authentication guard:** `LOGIN` and `AUTHENTICATE XOAUTH2` over `Encryption::None` fail with `ImapError::PlaintextAuthRefused` unless `AccountConfig::with_unsafe_plaintext_auth(true)` is explicitly set. If the server advertises `LOGINDISABLED` over plaintext, `LOGIN` is still refused.

## Command injection prevention

- Command tags (`A0001`, `A0002`, ...) are generated monotonically inside `ImapProtocol` and cannot be influenced by callers.
- Atoms, flags, sequence sets, and header names (`WhereQuery::where_header`) are validated strictly against RFC 3501 / RFC 5322 character sets, rejecting CR (`\r`), LF (`\n`), NUL (`\0`), spaces, quotes, and delimiters with `ImapError::CommandInjection`.
- All user strings (credentials, folder names, search terms, header values, quota roots) are encoded as escaped quoted strings when printable ASCII, or as synchronizing literals `{len}\r\n` after waiting for server continuation `+ `. NUL bytes are always rejected.

## Memory, nesting, and timeout bounds

`ProtocolLimits` enforces hard streaming bounds before allocating unbounded buffers:

| Limit | Default | Protects against |
| --- | --- | --- |
| `max_line_bytes` | 64 KiB | Unbounded line OOM from malicious servers |
| `max_literal_bytes` | 25 MiB | Single giant literal OOM |
| `max_response_bytes` | 50 MiB | Cumulative multi-line response flood |
| `max_response_lines` | 100,000 | Infinite untagged response loops |
| `max_paren_depth` | 64 | Deeply nested S-expression abuse |
| `max_bodystructure_depth` | 32 | Recursive `BODYSTRUCTURE` stack exhaustion |
| `max_bodystructure_parts` | 512 | Multipart part-count amplification |
| `max_body_bytes` / `max_attachment_bytes` | 25 MiB | Base64, quoted-printable, or charset expansion bombs |
| `max_attachments` | 256 | Excessive attachment extraction |
| `connect_timeout` / `command_timeout` | 30s | Hung sockets and slowloris servers |
| `idle_timeout` / `done_timeout` | 300s / 10s | Indefinite `IDLE` or hung `DONE` acknowledgements |

## Attachment safety and credential redaction

- `Attachment::save_to_dir` sanitizes filenames (stripping `/`, `\`, NUL, `:`, control characters, and `..`, capping to 255 bytes), verifies the target is a single normal path component, and refuses to write through symlinks.
- `Debug` implementations on `AccountConfig`, `ProxyConfig`, `ImapConfig`, and `Client` redact passwords and OAuth tokens as `[REDACTED]`. Wire debug logs redact `LOGIN` and `AUTHENTICATE XOAUTH2` payloads.
- All library crates enforce `#![forbid(unsafe_code)]`, and four libFuzzer targets under `fuzz/` exercise response parsing, `BODYSTRUCTURE`, modified UTF-7, and MIME message/filename decoding.

## What your application must still do

- **Sanitize HTML bodies:** `message.html_body()` and `message.mask().html_body_with_embedded_base64_images()` contain untrusted sender HTML. Sanitize before rendering in a browser and serve with a strict Content-Security-Policy.
- **Scan attachments:** Scan untrusted attachment bytes (for example with [laravel-rust-clamav](https://oss.bowerbird.si/clamav/)) before opening, serving, or executing them.
- **Authorize account access:** Verify that the current user or tenant is permitted to query the target account, folder, or message UID.

The raw message limit is the sum of `max_headers_bytes` (1 MiB) and
`max_body_bytes` (25 MiB). Each section must also fit its own limit.
A folder listing shares `max_response_lines` across the hierarchy.
Its depth follows `max_bodystructure_depth` up to 64.
Saving an attachment requires a new file name. Choose a different name if the file exists.

The maximum configurable nesting is 128 for IMAP lists and 64 for MIME parts.
A response frame can include up to 1,024 literals, or fewer if
`max_response_lines` is lower. A MIME parsing error ends the fetch even when
the query allows missing messages.
