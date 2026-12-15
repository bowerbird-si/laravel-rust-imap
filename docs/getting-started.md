# Getting started

Install `laravel-rust-imap`, register `ImapServiceProvider` on your Laravel for Rust application, configure an account with `IMAP_*` environment variables, and run your first query.

## Installation

Add `laravel-rust-imap` to your `Cargo.toml` (or `laravel-rust-imap-core` if you want the framework-free IMAP client without Laravel):

```shellscript
cargo add --git https://github.com/bowerbird-si/laravel-rust-imap laravel-rust-imap
```

Or add the git dependency directly in `Cargo.toml`:

```toml
[dependencies]
laravel-rust-imap = { git = "https://github.com/bowerbird-si/laravel-rust-imap" }
```

## Quick start

This standalone example matches `crates/laravel-rust-imap/examples/quickstart.rs` and runs in CI:

```rust
use laravel::Application;
use laravel_rust_imap::{
    Config, ImapError, ImapServiceProvider, Message, ProtocolLimits, WhereQuery,
};

fn main() -> Result<(), ImapError> {
    // Register the service provider on a Laravel for Rust application.
    let _builder = Application::configure().with_providers(|providers| {
        providers.add(ImapServiceProvider::new());
    });

    // Build an injection-safe IMAP SEARCH query.
    let query = WhereQuery::from_config(&Config::new())
        .where_unseen()
        .where_from("example.test")
        .where_since("2026-12-01");
    println!("IMAP query: {}", query.compile_preview()?);

    // Parse an RFC 5322 / MIME message with bounded decoding.
    let raw = "Subject: =?UTF-8?Q?Quarterly_Report_Caf=C3=A9?=\r\n\
               Date: Tue, 15 Dec 2026 10:00:00 +0000\r\n\
               Content-Type: text/plain; charset=UTF-8\r\n\r\n\
               Hello, the report is ready.\r\n";
    let message = Message::from_str(raw, &Config::new(), &ProtocolLimits::default())?;
    println!("Subject: {}", message.subject());
    println!("Body: {}", message.text_body());
    Ok(())
}
```

## Laravel configuration

Register `ImapServiceProvider` once on `Application::configure()`. The provider discovers `ImapConfig` from `IMAP_*` environment variables and registers both `ImapEventBus` and `ClientManager` as container singletons:

```rust
use laravel::Application;
use laravel_rust_imap::{AccountConfig, Encryption, Imap, ImapConfig, ImapServiceProvider};

async fn resolve_clients() -> laravel::Result<()> {
    let app = Application::configure()
        .with_providers(|providers| {
            providers.add(ImapServiceProvider::new());
        })
        .with_config(|config, _env| {
            let imap = config.section_mut::<ImapConfig>();
            imap.host = "imap.example.test".to_owned();
            imap.port = 993;
            imap.encryption = "ssl".to_owned();
            imap.username = "imap-user".to_owned();
            imap.add_account(
                "billing",
                AccountConfig::new("billing.example.test", 143)
                    .with_encryption(Encryption::StartTls)
                    .with_credentials("billing-user", "app-password"),
            );
        })
        .create();
    app.boot().await?;

    let _default_client = Imap::client(&app).await?;
    let _billing_client = Imap::account(&app, Some("billing")).await?;
    Ok(())
}
```

### Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `IMAP_DEFAULT_ACCOUNT` | `default` | Account name returned by `Imap::client()` |
| `IMAP_HOST` | `localhost` | IMAP server hostname or IP address |
| `IMAP_PORT` | `993` | TCP port (`993` for implicit TLS, `143` for `STARTTLS`) |
| `IMAP_PROTOCOL` | `imap` | Accepted values: `imap`, `imap4`, `imap4rev1` |
| `IMAP_ENCRYPTION` | `ssl` | `ssl`, `tls`, `starttls`, or `notls` / `false` |
| `IMAP_VALIDATE_CERT` | `true` | Verify TLS server certificates and hostnames |
| `IMAP_ALLOW_UNSAFE_PLAINTEXT_AUTH` | `false` | Explicit opt-in to send credentials over unencrypted TCP |
| `IMAP_USERNAME` | upstream default | Login username or OAuth2 account identity |
| `IMAP_PASSWORD` | `""` | Account password or OAuth2 bearer token |
| `IMAP_AUTHENTICATION` | unset | Leave unset for `LOGIN`, or set `oauth` for `XOAUTH2` |
| `IMAP_TIMEOUT` | `30` | Connect and per-command timeout in seconds |

## Next steps

- Learn the search builder and pagination helpers in [Querying mailboxes](querying.md).
- Inspect MIME bodies, `BODYSTRUCTURE`, and safe attachment saving in [Messages and attachments](messages-and-attachments.md).
- Review TLS and injection protections in [Security](security.md).
