//! Rust port of webklex/laravel-imap: RFC 3501 IMAP4rev1 mailbox client, search builder, MIME attachments, and IDLE support.
//!
//! Upstream: <https://github.com/Webklex/laravel-imap>
//!
//! ```
//! assert_eq!(laravel_rust_imap::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_imap::version().is_empty());
/// ```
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
