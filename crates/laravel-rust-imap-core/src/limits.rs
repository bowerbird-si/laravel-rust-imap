//! Protocol, parser, memory, and timeout bounds for untrusted IMAP responses and emails.

use std::time::Duration;

use crate::error::{ImapError, Result};

/// Maximum RFC 2177 recommended IDLE timeout (29 minutes).
pub const MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(1_740);

/// Resource limits and timeouts enforced across the IMAP wire reader, `BODYSTRUCTURE` parser,
/// MIME decoder, and attachment saver.
///
/// Every bound is finite by default so untrusted servers or crafted messages cannot exhaust
/// memory, overflow the stack, or hang a connection indefinitely.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProtocolLimits {
    /// Maximum parsed values per command, excluding numeric SEARCH results.
    pub max_response_nodes: usize,
    /// Maximum HTML bytes after inserting inline images.
    pub max_embedded_bytes: usize,
    /// Maximum length in bytes of a single IMAP response line (default: 64 KiB).
    pub max_line_bytes: usize,
    /// Maximum length in bytes of a single IMAP literal `{N}` (default: 25 MiB).
    pub max_literal_bytes: usize,
    /// Maximum cumulative bytes accepted in one command response (default: 50 MiB).
    pub max_response_bytes: usize,
    /// Maximum number of lines accepted in one command response (default: 100,000).
    pub max_response_lines: usize,
    /// Maximum nested parenthesis depth in an IMAP S-expression (default: 64).
    pub max_paren_depth: usize,
    /// Maximum nesting depth in an RFC 3501 `BODYSTRUCTURE` tree (default: 32).
    pub max_bodystructure_depth: usize,
    /// Maximum total parts in an RFC 3501 `BODYSTRUCTURE` tree (default: 512).
    pub max_bodystructure_parts: usize,
    /// Maximum in-memory decoded message body size in bytes (default: 25 MiB).
    pub max_body_bytes: usize,
    /// Maximum size in bytes of a single attachment (default: 25 MiB).
    pub max_attachment_bytes: usize,
    /// Maximum number of attachments decoded per message (default: 256).
    pub max_attachments: usize,
    /// Maximum raw header block size in bytes (default: 1 MiB).
    pub max_headers_bytes: usize,
    /// TCP and TLS connect timeout (default: 30s).
    pub connect_timeout: Duration,
    /// Per-command read/write timeout (default: 30s).
    pub command_timeout: Duration,
    /// IDLE wait timeout (default: 300s, capped at [`MAX_IDLE_TIMEOUT`]).
    pub idle_timeout: Duration,
    /// Timeout waiting for tagged `OK` after sending `DONE` (default: 10s).
    pub done_timeout: Duration,
}

impl Default for ProtocolLimits {
    fn default() -> Self {
        Self {
            max_response_nodes: 1 << 20,
            max_embedded_bytes: 25 << 20,
            max_line_bytes: 64 * 1024,
            max_literal_bytes: 25 * 1024 * 1024,
            max_response_bytes: 50 * 1024 * 1024,
            max_response_lines: 100_000,
            max_paren_depth: 64,
            max_bodystructure_depth: 32,
            max_bodystructure_parts: 512,
            max_body_bytes: 25 * 1024 * 1024,
            max_attachment_bytes: 25 * 1024 * 1024,
            max_attachments: 256,
            max_headers_bytes: 1024 * 1024,
            connect_timeout: Duration::from_secs(30),
            command_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(300),
            done_timeout: Duration::from_secs(10),
        }
    }
}

impl ProtocolLimits {
    /// Creates default limits.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Validates that every configured bound is positive and within safe caps.
    pub fn validate(&self) -> Result<()> {
        if self.max_response_nodes == 0 || self.max_embedded_bytes == 0 {
            return Err(ImapError::InvalidConfig(
                "max_response_nodes and max_embedded_bytes must be positive".into(),
            ));
        }
        if self.max_line_bytes == 0 {
            return Err(ImapError::InvalidConfig("max_line_bytes must be > 0".into()));
        }
        if self.max_literal_bytes == 0 {
            return Err(ImapError::InvalidConfig("max_literal_bytes must be > 0".into()));
        }
        if self.max_response_bytes == 0 {
            return Err(ImapError::InvalidConfig("max_response_bytes must be > 0".into()));
        }
        if self.max_response_lines == 0 {
            return Err(ImapError::InvalidConfig("max_response_lines must be > 0".into()));
        }
        if self.max_paren_depth == 0 {
            return Err(ImapError::InvalidConfig("max_paren_depth must be > 0".into()));
        }
        if self.max_bodystructure_depth == 0 {
            return Err(ImapError::InvalidConfig(
                "max_bodystructure_depth must be > 0".into(),
            ));
        }
        if self.max_bodystructure_parts == 0 {
            return Err(ImapError::InvalidConfig(
                "max_bodystructure_parts must be > 0".into(),
            ));
        }
        if self.connect_timeout.is_zero() || self.command_timeout.is_zero() {
            return Err(ImapError::InvalidConfig("timeouts must be non-zero".into()));
        }
        if self.idle_timeout.is_zero() || self.idle_timeout > MAX_IDLE_TIMEOUT {
            return Err(ImapError::InvalidConfig(format!(
                "idle_timeout must be between 1s and {}s",
                MAX_IDLE_TIMEOUT.as_secs()
            )));
        }
        if self.done_timeout.is_zero() {
            return Err(ImapError::InvalidConfig("done_timeout must be non-zero".into()));
        }
        Ok(())
    }

    /// Sets the maximum line size in bytes.
    #[must_use]
    pub const fn with_max_line_bytes(mut self, bytes: usize) -> Self {
        self.max_line_bytes = bytes;
        self
    }

    /// Sets the maximum literal size in bytes.
    #[must_use]
    pub const fn with_max_literal_bytes(mut self, bytes: usize) -> Self {
        self.max_literal_bytes = bytes;
        self
    }

    /// Sets the maximum cumulative bytes per command response.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, bytes: usize) -> Self {
        self.max_response_bytes = bytes;
        self
    }

    /// Sets the maximum nested parenthesis depth for S-expression parsing.
    #[must_use]
    pub const fn with_max_paren_depth(mut self, depth: usize) -> Self {
        self.max_paren_depth = depth;
        self
    }

    /// Sets the maximum `BODYSTRUCTURE` nesting depth.
    #[must_use]
    pub const fn with_max_bodystructure_depth(mut self, depth: usize) -> Self {
        self.max_bodystructure_depth = depth;
        self
    }

    /// Sets the maximum `BODYSTRUCTURE` total part count.
    #[must_use]
    pub const fn with_max_bodystructure_parts(mut self, parts: usize) -> Self {
        self.max_bodystructure_parts = parts;
        self
    }

    /// Sets the maximum attachment size in bytes.
    #[must_use]
    pub const fn with_max_attachment_bytes(mut self, bytes: usize) -> Self {
        self.max_attachment_bytes = bytes;
        self
    }

    /// Sets the maximum in-memory body size in bytes.
    #[must_use]
    pub const fn with_max_body_bytes(mut self, bytes: usize) -> Self {
        self.max_body_bytes = bytes;
        self
    }

    /// Sets the connect and command timeouts.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self.command_timeout = timeout;
        self
    }

    /// Sets the IDLE wait timeout.
    #[must_use]
    pub const fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }
}
