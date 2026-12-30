//! Framework-free Rust port of [`webklex/php-imap`](https://github.com/Webklex/php-imap) 6.2.0
//! and [`webklex/laravel-imap`](https://github.com/Webklex/laravel-imap) 6.2.0: async RFC 3501
//! IMAP4rev1 client, search query builder, bounded `BODYSTRUCTURE` and MIME attachment parser,
//! and RFC 2177 `IDLE` support. Community package, not affiliated with Laravel.
//!
//! # Security defaults
//!
//! - TLS 1.2 / 1.3 certificate and hostname verification is enabled by default
//!   ([`TlsVerification::DefaultRoots`]). Opting out requires the explicitly unsafe
//!   [`TlsVerification::UnsafeSkipVerification`].
//! - Plaintext `LOGIN` and `AUTHENTICATE XOAUTH2` over [`Encryption::None`] are refused by
//!   default unless [`AccountConfig::allow_unsafe_plaintext_auth`] is explicitly enabled.
//! - Every caller string is quoted or literal-encoded, atoms and header names are strictly
//!   validated, and command tags are generated internally to prevent IMAP command injection.
//! - Line lengths, literals, response sizes, parenthesis depth, `BODYSTRUCTURE` depth/parts,
//!   decoded bodies, attachments, and `IDLE` waits are bounded by [`ProtocolLimits`].
//!
//! # Example
//!
//! ```
//! use laravel_rust_imap_core::{Config, WhereQuery};
//!
//! let query = WhereQuery::from_config(&Config::new())
//!     .where_unseen()
//!     .where_from("outbox@example.org")
//!     .where_since("2026-12-01");
//!
//! assert_eq!(
//!     query.compile_preview()?,
//!     r#"UNSEEN FROM "outbox@example.org" SINCE "01-Dec-2026""#
//! );
//! # Ok::<(), laravel_rust_imap_core::ImapError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod bodystructure;
pub mod client;
pub mod config;
pub mod encoding;
pub mod error;
pub mod events;
pub mod folder;
pub mod limits;
pub mod manager;
pub mod message;
pub mod protocol;
pub mod query;
pub mod wire;

pub use crate::bodystructure::{BodyDisposition, BodyPartFields, BodyStructure};
pub use crate::client::{Client, PaginatedMessages, QueryResult};
pub use crate::config::{
    AccountConfig, Authentication, ClientOptions, CommonFolders, Config, DecodingOptions, Encryption,
    FetchMode, FetchOrder, MessageKey, ProxyConfig, RfcMode, SecurityOptions, SequenceType, TlsVerification,
};
pub use crate::encoding::{
    convert_to_utf8_bounded, crc32c_hex, decode_utf7_imap, encode_utf7_imap, is_utf7_imap,
    resolve_charset_alias,
};
pub use crate::error::{ImapError, ResponseStatus, Result};
pub use crate::events::{EventListener, ImapEvent};
pub use crate::folder::{Folder, FolderStatus, MailboxSelectInfo};
pub use crate::limits::{MAX_IDLE_TIMEOUT, ProtocolLimits};
pub use crate::manager::ClientManager;
pub use crate::message::{
    Address, Attachment, AttachmentMask, Attribute, Header, Message, MessageMask, MessagePriority,
    sanitize_attachment_filename,
};
pub use crate::protocol::{
    FetchedItem, IdleNotification, ImapProtocol, ListEntry, QuotaInfo, QuotaResource, Removal,
};
pub use crate::query::{AVAILABLE_CRITERIA, SearchClause, WhereQuery, format_imap_date};
pub use crate::wire::{
    EncodedArg, ImapValue, RawFrame, ResponseLine, build_command_chunks, encode_imap_literal,
    encode_imap_string, parse_frame, parse_raw_response_bytes, validate_atom, validate_flag,
    validate_header_name, validate_sequence_set,
};
