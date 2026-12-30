//! Typed errors for `laravel-rust-imap-core`.

use thiserror::Error;

/// RFC 3501 response status code returned by an IMAP server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ResponseStatus {
    /// Positive completion (`OK`).
    Ok,
    /// Operational failure (`NO`).
    No,
    /// Protocol or syntax error (`BAD`).
    Bad,
    /// Server disconnecting (`BYE`).
    Bye,
    /// Pre-authenticated greeting (`PREAUTH`).
    Preauth,
}

/// Errors produced by the IMAP protocol engine, parsers, query builder, and client.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ImapError {
    /// The fetched message no longer belongs to the selected mailbox generation.
    #[error("mailbox changed")]
    MailboxChanged,
    /// Configuration key or account setting is invalid.
    #[error("invalid IMAP configuration: {0}")]
    InvalidConfig(String),

    /// Requested protocol (such as `pop3`, `nntp`, or `legacy-imap`) is not supported.
    #[error("unsupported protocol `{0}`: only RFC 3501 IMAP4rev1 is supported")]
    UnsupportedProtocol(String),

    /// TCP connection or network establishment failed.
    #[error("IMAP connection failed: {0}")]
    ConnectionFailed(String),

    /// TLS handshake, certificate verification, or STARTTLS upgrade failed.
    #[error("TLS error: {0}")]
    TlsError(String),

    /// Plaintext authentication (`LOGIN` or `XOAUTH2`) was refused over an unencrypted connection.
    #[error(
        "plaintext authentication refused over unencrypted connection; enable TLS/STARTTLS or opt in explicitly"
    )]
    PlaintextAuthRefused,

    /// Server rejected credentials or OAuth2 bearer token.
    #[error("authentication failed: {0}")]
    AuthFailed(String),

    /// Caller input contained disallowed characters (CR, LF, NUL, or invalid atom tokens).
    #[error("rejected unsafe IMAP command argument: {0}")]
    CommandInjection(String),

    /// Server replied with a negative status (`NO`, `BAD`, or `BYE`).
    #[error("IMAP server error ({status:?}): {message}")]
    ServerError {
        /// Status returned by the server.
        status: ResponseStatus,
        /// Server diagnostic text.
        message: String,
    },

    /// Server response violated RFC 3501 framing or grammar.
    #[error("malformed IMAP response: {0}")]
    BadResponse(String),

    /// Configured memory, line, literal, nesting, or part limit was exceeded.
    #[error("IMAP safety limit `{limit}` exceeded (max {max})")]
    LimitExceeded {
        /// Name of the limit that was hit.
        limit: &'static str,
        /// Maximum permitted value.
        max: usize,
    },

    /// A connect, command, IDLE, or DONE operation exceeded its timeout.
    #[error("IMAP operation timed out: {0}")]
    Timeout(&'static str),

    /// Required IMAP server capability (such as `IDLE` or `STARTTLS`) is not supported.
    #[error("server does not support required capability: {0}")]
    CapabilityNotSupported(String),

    /// Unknown or invalid search query criterion.
    #[error("invalid search query criteria: {0}")]
    InvalidQueryCriteria(String),

    /// Invalid date value passed to a search query or header parser.
    #[error("invalid date value: {0}")]
    InvalidDate(String),

    /// Requested folder was not found on the server.
    #[error("folder not found: {0}")]
    FolderNotFound(String),

    /// Requested message UID or sequence number was not found.
    #[error("message not found: {0}")]
    MessageNotFound(String),

    /// Header spoofing was detected and `detect_spoofing_exception` is enabled.
    #[error("header spoofing detected across sender addresses: {}", .0.join(", "))]
    SpoofingDetected(Vec<String>),

    /// Attachment filename or destination path was unsafe (traversal or symlink).
    #[error("unsafe attachment path: {0}")]
    UnsafeFilename(String),

    /// MIME parsing or charset decoding failed.
    #[error("MIME parse error: {0}")]
    MimeError(String),

    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Result alias for `laravel-rust-imap-core`.
pub type Result<T> = std::result::Result<T, ImapError>;
