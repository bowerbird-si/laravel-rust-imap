//! Rust port of [`webklex/laravel-imap`](https://github.com/Webklex/laravel-imap) 6.2.0 and
//! [`webklex/php-imap`](https://github.com/Webklex/php-imap) 6.2.0 for
//! [Laravel for Rust](https://github.com/laravel/rust-framework): RFC 3501 IMAP4rev1 mailbox
//! client, search query builder, MIME attachments, IDLE support, service provider, and typed
//! events. Community package, not affiliated with Laravel.
//!
//! # Quick start
//!
//! ```
//! use laravel::Application;
//! use laravel_rust_imap::{Config, ImapServiceProvider, WhereQuery};
//!
//! let _builder = Application::configure().with_providers(|providers| {
//!     providers.add(ImapServiceProvider::new());
//! });
//!
//! let query = WhereQuery::from_config(&Config::new())
//!     .where_unseen()
//!     .where_from("alice@example.test")
//!     .where_since("2026-12-01");
//! assert_eq!(
//!     query.compile_preview()?,
//!     r#"UNSEEN FROM "alice@example.test" SINCE "01-Dec-2026""#
//! );
//! # Ok::<(), laravel_rust_imap::ImapError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod config;
pub mod events;
pub mod facade;
pub mod idle;
pub mod provider;

pub use crate::config::{ConfigError, ImapConfig};
pub use crate::events::{
    FlagDeletedEvent, FlagNewEvent, FolderDeletedEvent, FolderMovedEvent, FolderNewEvent, ImapEventBus,
    LaravelImapEvent, MessageCopiedEvent, MessageDeletedEvent, MessageMovedEvent, MessageNewEvent,
    MessageRestoredEvent,
};
pub use crate::facade::Imap;
pub use crate::idle::ImapIdleCommand;
pub use crate::provider::ImapServiceProvider;
pub use laravel_rust_imap_core::*;

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_imap::version().is_empty());
/// ```
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
