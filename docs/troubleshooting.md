# Troubleshooting

Diagnose common connection, TLS, authentication, query, limit, and attachment errors returned by `laravel-rust-imap` and `laravel-rust-imap-core`.

## Common errors

### `ImapError::PlaintextAuthRefused`

- **Symptom:** `client.connect().await` fails immediately with `plaintext authentication refused over unencrypted connection`.
- **Cause:** `encryption` is set to `Encryption::None` (`notls` / `false`) while `allow_unsafe_plaintext_auth` is `false` (the default).
- **Fix:** Switch to `Encryption::Ssl` (port 993) or `Encryption::StartTls` (port 143). Only for isolated local test servers, opt in explicitly with `.with_unsafe_plaintext_auth(true)` or `IMAP_ALLOW_UNSAFE_PLAINTEXT_AUTH=true`.

### `ImapError::TlsError`

- **Symptom:** Handshake fails with certificate unknown, hostname mismatch, or `STARTTLS rejected by server`.
- **Cause:** The server uses a private or self-signed CA, the certificate SAN does not match `account.host`, or the server rejected `STARTTLS`.
- **Fix:** Pin your internal CA certificate with `AccountConfig::with_custom_ca_roots(vec![ca_pem])` and connect using a hostname covered by the certificate SAN. Reserve `with_unsafe_skip_cert_verification()` strictly for disposable test fixtures.

### `ImapError::LimitExceeded`

- **Symptom:** Fetching a large mailbox or attachment fails with `IMAP safety limit '<name>' exceeded (max <n>)`.
- **Cause:** A response line, literal, total response size, or attachment exceeded the default `ProtocolLimits`.
- **Fix:** Raise the specific bound on `AccountConfig::with_limits(...)`, or prefer `Client::fetch_bodystructure` + `Client::fetch_body_to_writer` to stream large parts individually instead of loading an entire folder into memory.

### `ImapError::CommandInjection`

- **Symptom:** A query, folder call, or flag mutation fails with `rejected unsafe IMAP command argument`.
- **Cause:** An input contained a NUL byte (`\0`), or an atom / flag / header name / custom expression contained CR, LF, spaces, or illegal RFC 3501 characters.
- **Fix:** Pass user-supplied search values through typed methods (`where_from`, `where_subject`, `where_header`) rather than raw `try_where_custom`, and strip NUL bytes from untrusted input.

### `ImapError::CapabilityNotSupported("IDLE")`

- **Symptom:** `client.idle_folder` or `ImapIdleCommand::run` fails before waiting.
- **Cause:** The server did not advertise `IDLE` in `CAPABILITY`.
- **Fix:** Fall back to periodic polling with `client.fetch_by_uid_greater(folder, last_uid, &query)` on a schedule.

### `ImapError::UnsafeFilename`

- **Symptom:** `Attachment::save_to_dir` refuses to write a file.
- **Cause:** The destination directory is a symlink, or a symlink already exists at the target filename.
- **Fix:** Pass a real destination directory and store each message's attachments in a dedicated subdirectory (for example keyed by UID).

## FAQ

**Why does `client.folders()` return both `path` and `full_name`?**
IMAP servers store non-ASCII mailbox names in RFC 3501 modified UTF-7 (`INBOX/Entw&APw-rfe`). `folder.path` keeps the raw wire name, while `folder.full_name` and `folder.name` hold decoded UTF-8 (`INBOX/Entwürfe` and `Entwürfe`).

**Does `fetch_messages` mark messages as read?**
No. `WhereQuery` defaults to `FetchMode::Peek` (`leave_unread()`), which issues `BODY.PEEK` commands. Call `.mark_as_read()` on the query if you want the server to set `\Seen`.

## Legacy certificate settings at startup

Remove `IMAP_VALIDATE_CERT=false` or the JSON account key `validate_cert=false`
to use certificate verification. For an isolated test environment, the explicit
opt-out is `IMAP_UNSAFE_DISABLE_TLS_VERIFICATION=true` or the JSON account key
`unsafe_disable_tls_verification=true`.
