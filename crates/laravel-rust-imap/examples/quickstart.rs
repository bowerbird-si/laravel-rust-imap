//! Quick start: registers `ImapServiceProvider`, builds a safe IMAP search query, and parses a
//! synthetic RFC 5322 email message with `laravel-rust-imap`.

use laravel::Application;
use laravel_rust_imap::{Config, ImapError, ImapServiceProvider, Message, ProtocolLimits, WhereQuery};

fn main() -> Result<(), ImapError> {
    // Register the service provider on a Laravel for Rust application.
    let _builder = Application::configure().with_providers(|providers| {
        providers.add(ImapServiceProvider::new());
    });

    // Build an injection-safe IMAP SEARCH query.
    let query = WhereQuery::from_config(&Config::new())
        .where_unseen()
        .where_from("alice@example.test")
        .where_since("2026-12-01");
    println!("IMAP query: {}", query.compile_preview()?);

    // Parse an RFC 5322 / MIME message with bounded decoding.
    let raw = "From: Alice Example <alice@example.test>\r\n\
               To: Bob Example <bob@example.test>\r\n\
               Subject: =?UTF-8?Q?Quarterly_Report_Caf=C3=A9?=\r\n\
               Date: Tue, 15 Dec 2026 10:00:00 +0000\r\n\
               Content-Type: text/plain; charset=UTF-8\r\n\r\n\
               Hello Bob, the report is ready.\r\n";
    let message = Message::from_str(raw, &Config::new(), &ProtocolLimits::default())?;
    println!("Subject: {}", message.subject());
    println!("Body: {}", message.text_body());
    Ok(())
}
