//! RFC 3501 wire command encoding (command-injection defense) and bounded response parsing.

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

use crate::error::{ImapError, ResponseStatus, Result};
use crate::limits::ProtocolLimits;

/// A single IMAP command argument encoded safely for wire transmission.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodedArg {
    /// A validated RFC 3501 atom (e.g., `ALL`, `UNSEEN`, `1:10`, `(\Seen)`).
    Atom(String),
    /// A quoted string already enclosed in `"` with `\` and `"` escaped.
    Quoted(String),
    /// A synchronizing literal payload sent as `{len}\r\n` followed by raw bytes after `+ `.
    Literal(Vec<u8>),
}

/// Validates that `s` is a safe RFC 3501 `atom` (non-empty printable ASCII without CR, LF, NUL,
/// spaces, quotes, parens, `{`, `%`, `*`, or `\`).
pub fn validate_atom(s: &str) -> Result<&str> {
    if s.is_empty() {
        return Err(ImapError::CommandInjection("empty IMAP atom".into()));
    }
    for b in s.bytes() {
        if !(0x21..=0x7E).contains(&b) || matches!(b, b'(' | b')' | b'{' | b'"' | b'\\' | b'%' | b'*' | b']')
        {
            return Err(ImapError::CommandInjection(format!(
                "invalid byte 0x{b:02x} in IMAP atom"
            )));
        }
    }
    Ok(s)
}

/// Validates an IMAP flag name (optional leading `\` for system flags, followed by safe `atom-char`).
pub fn validate_flag(flag: &str) -> Result<String> {
    let trimmed = flag.trim();
    if trimmed.is_empty() {
        return Err(ImapError::CommandInjection("empty IMAP flag".into()));
    }
    let (prefix, rest) = if let Some(stripped) = trimmed.strip_prefix('\\') {
        ("\\", stripped)
    } else {
        ("", trimmed)
    };
    validate_atom(rest)?;
    Ok(format!("{prefix}{rest}"))
}

/// Validates an RFC 5322 header field name (`ftext`: printable ASCII 33..=126 excluding `:`).
pub fn validate_header_name(name: &str) -> Result<&str> {
    if name.is_empty() {
        return Err(ImapError::CommandInjection("empty header name".into()));
    }
    for b in name.bytes() {
        if !(0x21..=0x7E).contains(&b) || b == b':' {
            return Err(ImapError::CommandInjection(format!(
                "invalid byte 0x{b:02x} in header name"
            )));
        }
    }
    Ok(name)
}

/// Validates an IMAP sequence set (digits, `,`, `:`, `*` only).
pub fn validate_sequence_set(seq: &str) -> Result<&str> {
    if seq.is_empty() {
        return Err(ImapError::CommandInjection("empty sequence set".into()));
    }
    for b in seq.bytes() {
        if !(b.is_ascii_digit() || matches!(b, b',' | b':' | b'*')) {
            return Err(ImapError::CommandInjection(format!(
                "invalid byte 0x{b:02x} in sequence set"
            )));
        }
    }
    Ok(seq)
}

/// Encodes an arbitrary caller string safely as an IMAP quoted string or synchronizing literal.
///
/// - Rejects NUL (`\0`) bytes outright (RFC 3501 forbids NUL in both quoted strings and literals).
/// - Uses a properly escaped `"..."` quoted string when all bytes are printable ASCII (`0x20..=0x7E`).
/// - Uses a synchronizing literal `{len}\r\n` + bytes when the string contains CR, LF, non-ASCII
///   UTF-8, or control characters (`0x01..=0x1F`, `0x7F`).
pub fn encode_imap_string(value: &str) -> Result<EncodedArg> {
    if value.as_bytes().contains(&0) {
        return Err(ImapError::CommandInjection(
            "NUL byte is forbidden in IMAP strings".into(),
        ));
    }
    let can_quote = value.bytes().all(|b| (0x20..=0x7E).contains(&b));
    if can_quote {
        let mut quoted = String::with_capacity(value.len() + 2);
        quoted.push('"');
        for ch in value.chars() {
            if ch == '\\' || ch == '"' {
                quoted.push('\\');
            }
            quoted.push(ch);
        }
        quoted.push('"');
        Ok(EncodedArg::Quoted(quoted))
    } else {
        Ok(EncodedArg::Literal(value.as_bytes().to_vec()))
    }
}

/// Encodes a raw byte payload as a synchronizing IMAP literal (e.g. for `APPEND`), rejecting NUL
/// bytes per RFC 3501.
pub fn encode_imap_literal(bytes: &[u8]) -> Result<EncodedArg> {
    if bytes.contains(&0) {
        return Err(ImapError::CommandInjection(
            "NUL byte is forbidden in IMAP literals".into(),
        ));
    }
    Ok(EncodedArg::Literal(bytes.to_vec()))
}

/// Formats a command into wire transmission chunks split at synchronizing literal boundaries.
///
/// If a command has no literals, returns a single `Vec<u8>` ending in `\r\n`.
/// If it has `k` literals, returns `k + 1` chunks: after sending each chunk except the last, the
/// caller must read a server continuation response (`+ ...`) before writing the next chunk.
pub fn build_command_chunks(tag: &str, command: &str, args: &[EncodedArg]) -> Result<Vec<Vec<u8>>> {
    validate_atom(tag)?;
    let has_break = |s: &str| s.contains(['\0', '\r', '\n']);
    if has_break(command)
        || args.iter().any(|arg| match arg {
            EncodedArg::Atom(value) | EncodedArg::Quoted(value) => has_break(value),
            EncodedArg::Literal(_) => false,
        })
    {
        return Err(ImapError::CommandInjection("invalid command framing".into()));
    }
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    current.extend_from_slice(tag.as_bytes());
    current.push(b' ');
    current.extend_from_slice(command.as_bytes());

    for arg in args {
        current.push(b' ');
        match arg {
            EncodedArg::Atom(a) => current.extend_from_slice(a.as_bytes()),
            EncodedArg::Quoted(q) => current.extend_from_slice(q.as_bytes()),
            EncodedArg::Literal(bytes) => {
                current.extend_from_slice(format!("{{{}}}\r\n", bytes.len()).as_bytes());
                chunks.push(current);
                current = bytes.clone();
            }
        }
    }
    current.extend_from_slice(b"\r\n");
    chunks.push(current);
    Ok(chunks)
}

/// A parsed token in an IMAP S-expression response.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImapValue {
    /// Unquoted atom (e.g., `FETCH`, `UID`, `101`, `\Seen`).
    Atom(String),
    /// Quoted string or literal payload bytes.
    String(Vec<u8>),
    /// The RFC 3501 `NIL` value.
    Nil,
    /// Parenthesized nested list `(...)`.
    List(Vec<ImapValue>),
}

impl ImapValue {
    /// Returns the string representation if this value is an atom or valid UTF-8 string.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Atom(s) => Some(s.as_str()),
            Self::String(bytes) => std::str::from_utf8(bytes).ok(),
            Self::Nil | Self::List(_) => None,
        }
    }

    /// Returns the raw byte slice if this value is a string or atom.
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Atom(s) => Some(s.as_bytes()),
            Self::String(bytes) => Some(bytes.as_slice()),
            Self::Nil | Self::List(_) => None,
        }
    }

    /// Returns lossy UTF-8 text if this value is an atom or string.
    #[must_use]
    pub fn to_string_lossy(&self) -> Option<String> {
        match self {
            Self::Atom(s) => Some(s.clone()),
            Self::String(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
            Self::Nil | Self::List(_) => None,
        }
    }

    /// Returns the inner slice if this value is a [`ImapValue::List`].
    #[must_use]
    pub fn as_list(&self) -> Option<&[ImapValue]> {
        match self {
            Self::List(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Parses this atom/string as a `u32`.
    #[must_use]
    pub fn as_u32(&self) -> Option<u32> {
        self.as_str()?.parse().ok()
    }

    /// Parses this atom/string as a `u64`.
    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        self.as_str()?.parse().ok()
    }
}

/// A parsed single logical IMAP response (which may span multiple lines if literals were embedded).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResponseLine {
    /// Tagged completion line (`<tag> OK|NO|BAD [code] text`).
    Tagged {
        /// Command tag echoed by the server.
        tag: String,
        /// Completion status.
        status: ResponseStatus,
        /// Optional bracketed response code (without `[` `]`).
        code: Option<String>,
        /// Human-readable status text.
        text: String,
    },
    /// Server continuation request (`+ <text>`).
    Continuation(String),
    /// Untagged server data or status line (`* ...`).
    Untagged {
        /// Parsed top-level IMAP tokens after the leading `*`.
        tokens: Vec<ImapValue>,
        /// Raw first-line text (for status/code extraction).
        raw_text: String,
    },
}

/// A raw logical response frame read from the socket: one or more line segments interleaved with
/// literal byte payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFrame {
    /// Text line segments (without trailing CRLF). Length is `literals.len() + 1`.
    pub segments: Vec<Vec<u8>>,
    /// Literal byte payloads that followed `{N}\r\n` at the end of each preceding segment.
    pub literals: Vec<Vec<u8>>,
}

impl RawFrame {
    /// Total byte length across all segments and literals.
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        let seg_sum: usize = self.segments.iter().map(Vec::len).sum();
        let lit_sum: usize = self.literals.iter().map(Vec::len).sum();
        seg_sum.saturating_add(lit_sum)
    }

    /// Reconstructs the first text line as lossy UTF-8 (without trailing CRLF).
    #[must_use]
    pub fn first_line_lossy(&self) -> String {
        self.segments
            .first()
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .unwrap_or_default()
    }
}

/// Reads a single `\n`-terminated line with a hard streaming cap of `max_line_bytes`.
///
/// Returns `Ok(None)` on clean EOF before any bytes are read. Never buffers more than
/// `max_line_bytes + 1` bytes.
pub async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_line_bytes: usize,
) -> Result<Option<Vec<u8>>> {
    read_line_tail(reader, max_line_bytes, Vec::new()).await
}

async fn read_line_tail<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_line_bytes: usize,
    mut line: Vec<u8>,
) -> Result<Option<Vec<u8>>> {
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            return Err(ImapError::BadResponse(
                "unexpected EOF mid-line from IMAP server".into(),
            ));
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if line.len().saturating_add(take) > max_line_bytes {
                return Err(ImapError::LimitExceeded {
                    limit: "max_line_bytes",
                    max: max_line_bytes,
                });
            }
            line.extend_from_slice(&buf[..take]);
            reader.consume(take);
            if line.ends_with(b"\n") {
                line.pop();
            }
            if line.ends_with(b"\r") {
                line.pop();
            }
            return Ok(Some(line));
        }
        let len = buf.len();
        if line.len().saturating_add(len) > max_line_bytes {
            return Err(ImapError::LimitExceeded {
                limit: "max_line_bytes",
                max: max_line_bytes,
            });
        }
        line.extend_from_slice(buf);
        reader.consume(len);
    }
}

/// Checks if a line ends with an RFC 3501 literal length marker `{N}` (or `{N+}`).
fn trailing_literal_len(line: &[u8]) -> Result<Option<usize>> {
    if !line.ends_with(b"}") {
        return Ok(None);
    }
    let Some(open) = line.iter().rposition(|&b| b == b'{') else {
        return Ok(None);
    };
    let inner = &line[open + 1..line.len() - 1];
    let digits = inner.strip_suffix(b"+").unwrap_or(inner);
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Ok(None);
    }
    let s = std::str::from_utf8(digits)
        .map_err(|_| ImapError::BadResponse("invalid literal length digits".into()))?;
    let n = s.parse::<usize>().map_err(|_| ImapError::LimitExceeded {
        limit: "max_literal_bytes",
        max: usize::MAX,
    })?;
    Ok(Some(n))
}

/// Reads one complete logical IMAP response frame (handling any trailing `{N}` literals) while
/// enforcing `limits.max_line_bytes`, `limits.max_literal_bytes`, and `remaining_response_bytes`.
pub async fn read_raw_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    limits: &ProtocolLimits,
    remaining_response_bytes: &mut usize,
) -> Result<Option<RawFrame>> {
    read_command_frame(
        reader,
        limits,
        remaining_response_bytes,
        None,
        None::<&mut Download<'_, tokio::io::Sink>>,
    )
    .await
}

pub(crate) struct Download<'a, W> {
    pub writer: &'a mut W,
    pub limit: usize,
    pub written: Option<usize>,
    pub section: String,
}

pub(crate) async fn read_command_frame<R: AsyncBufRead + Unpin, W: tokio::io::AsyncWrite + Unpin>(
    reader: &mut R,
    limits: &ProtocolLimits,
    remaining_response_bytes: &mut usize,
    ids: Option<&mut Vec<u32>>,
    mut download: Option<&mut Download<'_, W>>,
) -> Result<Option<RawFrame>> {
    let mut prefix = Vec::new();
    if let Some(ids) = ids {
        for &expected in b"* SEARCH " {
            let Some(&next) = reader.fill_buf().await?.first() else {
                break;
            };
            if !next.eq_ignore_ascii_case(&expected) {
                break;
            }
            reader.consume(1);
            prefix.push(next);
        }
        if prefix.len() == 9 {
            consume_budget(remaining_response_bytes, 9, limits.max_response_bytes)?;
            let mut id = 0u32;
            let mut cr = false;
            loop {
                let byte = reader.read_u8().await?;
                consume_budget(remaining_response_bytes, 1, limits.max_response_bytes)?;
                if cr && byte != b'\n' {
                    return Err(ImapError::BadResponse("invalid SEARCH ending".into()));
                }
                if byte == b'(' && id == 0 {
                    let mut suffix = Vec::new();
                    loop {
                        let b = reader.read_u8().await?;
                        consume_budget(remaining_response_bytes, 1, limits.max_response_bytes)?;
                        if b == b'\n' {
                            break;
                        }
                        if suffix.len() >= 32 {
                            return Err(ImapError::BadResponse("invalid MODSEQ".into()));
                        }
                        suffix.push(b);
                    }
                    let value = String::from_utf8_lossy(&suffix).to_ascii_uppercase();
                    if value
                        .trim_end()
                        .strip_prefix("MODSEQ ")
                        .and_then(|v| v.strip_suffix(')'))
                        .and_then(|v| v.parse::<u64>().ok())
                        .is_none()
                    {
                        return Err(ImapError::BadResponse("invalid MODSEQ".into()));
                    }
                    break;
                }
                match byte {
                    b'0'..=b'9' => {
                        id = id
                            .checked_mul(10)
                            .and_then(|v| v.checked_add(u32::from(byte - b'0')))
                            .ok_or_else(|| ImapError::BadResponse("invalid SEARCH number".into()))?
                    }
                    b'\r' => cr = true,
                    b' ' | b'\n' => {
                        if id != 0 {
                            ids.push(id);
                            id = 0
                        }
                        if byte == b'\n' {
                            break;
                        }
                    }
                    _ => return Err(ImapError::BadResponse("invalid SEARCH response".into())),
                }
            }
            return Ok(Some(RawFrame {
                segments: vec![b"* SEARCH".to_vec()],
                literals: Vec::new(),
            }));
        }
    }
    let Some(first) = read_line_tail(reader, limits.max_line_bytes, prefix).await? else {
        return Ok(None);
    };
    consume_budget(remaining_response_bytes, first.len(), limits.max_response_bytes)?;

    let status = first
        .split(|b| *b == b' ')
        .nth(1)
        .and_then(|s| std::str::from_utf8(s).ok())
        .and_then(parse_status);
    if status.is_some() || first.starts_with(b"+") {
        return Ok(Some(RawFrame {
            segments: vec![first],
            literals: vec![],
        }));
    }
    let mut segments = vec![first];
    let mut literals = Vec::new();
    let mut literal_count = 0usize;

    while let Some(last) = segments.last() {
        let Some(lit_len) = trailing_literal_len(last)? else {
            break;
        };
        literal_count += 1;
        if literal_count > limits.max_response_lines.min(1024) {
            return Err(ImapError::LimitExceeded {
                limit: "max_response_lines",
                max: limits.max_response_lines.min(1024),
            });
        }
        if lit_len > limits.max_literal_bytes {
            return Err(ImapError::LimitExceeded {
                limit: "max_literal_bytes",
                max: limits.max_literal_bytes,
            });
        }
        consume_budget(remaining_response_bytes, lit_len, limits.max_response_bytes)?;

        let mut data = Vec::new();
        if let Some(target) = download.as_mut() {
            let line = String::from_utf8_lossy(last).to_ascii_uppercase();
            let fields: Vec<_> = line.split([' ', '(', ')']).filter(|s| !s.is_empty()).collect();
            let section = fields.iter().rev().nth(1).copied().unwrap_or("");
            if fields.get(2) != Some(&"FETCH")
                || section.replace("BODY.PEEK[", "BODY[") != target.section
                || target.written.is_some()
            {
                return Err(ImapError::BadResponse("unexpected FETCH section".into()));
            }
            if lit_len > target.limit {
                return Err(ImapError::LimitExceeded {
                    limit: "max_attachment_bytes",
                    max: target.limit,
                });
            }
            let mut left = lit_len;
            while left > 0 {
                let buf = reader.fill_buf().await?;
                if buf.is_empty() {
                    return Err(ImapError::BadResponse("incomplete body".into()));
                }
                let n = buf.len().min(left);
                tokio::io::AsyncWriteExt::write_all(target.writer, &buf[..n]).await?;
                reader.consume(n);
                left -= n;
            }
            target.written = Some(lit_len);
        } else {
            reader
                .take(lit_len as u64)
                .read_to_end(&mut data)
                .await
                .map_err(|e| {
                    if e.kind() == std::io::ErrorKind::UnexpectedEof {
                        ImapError::BadResponse("unexpected EOF while reading IMAP literal".into())
                    } else {
                        ImapError::Io(e)
                    }
                })?;
            if data.len() != lit_len {
                return Err(ImapError::BadResponse(
                    "unexpected EOF while reading IMAP literal".into(),
                ));
            }
        }
        literals.push(data);

        let next_seg = read_bounded_line(reader, limits.max_line_bytes)
            .await?
            .ok_or_else(|| ImapError::BadResponse("unexpected EOF after IMAP literal payload".into()))?;
        consume_budget(
            remaining_response_bytes,
            next_seg.len(),
            limits.max_response_bytes,
        )?;
        segments.push(next_seg);
    }

    Ok(Some(RawFrame { segments, literals }))
}

fn consume_budget(remaining: &mut usize, amount: usize, max: usize) -> Result<()> {
    if amount > *remaining {
        return Err(ImapError::LimitExceeded {
            limit: "max_response_bytes",
            max,
        });
    }
    *remaining -= amount;
    Ok(())
}

pub(crate) struct NodeBudget {
    max: usize,
    left: usize,
}

impl NodeBudget {
    pub(crate) const fn new(max: usize) -> Self {
        Self { max, left: max }
    }

    fn consume(&mut self) -> Result<()> {
        self.left = self.left.checked_sub(1).ok_or(ImapError::LimitExceeded {
            limit: "max_response_nodes",
            max: self.max,
        })?;
        Ok(())
    }
}

/// Parses a [`RawFrame`] into a typed [`ResponseLine`], enforcing `max_paren_depth`.
pub fn parse_frame(frame: &RawFrame, max_paren_depth: usize) -> Result<ResponseLine> {
    let mut nodes = NodeBudget::new(usize::MAX);
    parse_command_frame(frame, max_paren_depth, &mut nodes)
}
pub(crate) fn parse_command_frame(
    frame: &RawFrame,
    max_paren_depth: usize,
    nodes: &mut NodeBudget,
) -> Result<ResponseLine> {
    let first = frame.segments.first().map(Vec::as_slice).unwrap_or(&[]);
    if first.starts_with(b"+") {
        let rest = first.strip_prefix(b"+").unwrap_or(&[]);
        let text = String::from_utf8_lossy(rest).trim().to_owned();
        return Ok(ResponseLine::Continuation(text));
    }

    if first.starts_with(b"* ") || first == b"*" {
        let tokens = if let Some(status) = first
            .split(|b| *b == b' ')
            .nth(1)
            .and_then(|s| std::str::from_utf8(s).ok())
            .filter(|s| parse_status(s).is_some())
        {
            vec![ImapValue::Atom(status.to_ascii_uppercase())]
        } else {
            parse_tokens(frame, 1, max_paren_depth, nodes)?
        };
        let raw_text = String::from_utf8_lossy(first.strip_prefix(b"* ").unwrap_or(&[])).into_owned();
        return Ok(ResponseLine::Untagged { tokens, raw_text });
    }

    // Tagged line: <tag> <OK|NO|BAD|BYE|PREAUTH> [[code]] <text>
    let line_str = String::from_utf8_lossy(first);
    let mut parts = line_str.splitn(3, ' ');
    let tag = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ImapError::BadResponse("empty response line".into()))?
        .to_owned();
    let status_str = parts
        .next()
        .ok_or_else(|| ImapError::BadResponse(format!("missing status on tagged line: {line_str}")))?;
    let status = parse_status(status_str)
        .ok_or_else(|| ImapError::BadResponse(format!("unknown status `{status_str}` on tagged line")))?;
    let rest = parts.next().unwrap_or("").trim();
    let (code, text) = split_response_code(rest);
    Ok(ResponseLine::Tagged {
        tag,
        status,
        code,
        text,
    })
}

/// Parses raw bytes (representing a single untagged/tagged IMAP line with optional embedded
/// `{N}\r\n<bytes>` literals) into a [`ResponseLine`]. Useful for fuzzing and unit tests.
pub fn parse_raw_response_bytes(bytes: &[u8], limits: &ProtocolLimits) -> Result<ResponseLine> {
    if bytes.len() > limits.max_response_bytes {
        return Err(ImapError::LimitExceeded {
            limit: "max_response_bytes",
            max: limits.max_response_bytes,
        });
    }
    let mut pos = 0;
    let mut segments = Vec::new();
    let mut literals = Vec::new();

    loop {
        let rem = &bytes[pos..];
        let nl = rem.iter().position(|&b| b == b'\n');
        let line_slice = match nl {
            Some(idx) => {
                pos += idx + 1;
                rem[..idx].strip_suffix(b"\r").unwrap_or(&rem[..idx])
            }
            None => {
                pos = bytes.len();
                rem.strip_suffix(b"\r").unwrap_or(rem)
            }
        };
        if line_slice.len() > limits.max_line_bytes {
            return Err(ImapError::LimitExceeded {
                limit: "max_line_bytes",
                max: limits.max_line_bytes,
            });
        }
        segments.push(line_slice.to_vec());

        if let Some(lit_len) = trailing_literal_len(line_slice)? {
            if literals.len() >= limits.max_response_lines.min(1024) {
                return Err(ImapError::LimitExceeded {
                    limit: "max_response_lines",
                    max: limits.max_response_lines.min(1024),
                });
            }
            if lit_len > limits.max_literal_bytes {
                return Err(ImapError::LimitExceeded {
                    limit: "max_literal_bytes",
                    max: limits.max_literal_bytes,
                });
            }
            if bytes.len().saturating_sub(pos) < lit_len {
                return Err(ImapError::BadResponse("truncated literal in raw response".into()));
            }
            literals.push(bytes[pos..pos + lit_len].to_vec());
            pos += lit_len;
            continue;
        }
        break;
    }

    parse_frame(&RawFrame { segments, literals }, limits.max_paren_depth)
}

/// Parses an IMAP status keyword (`OK`, `NO`, `BAD`, `BYE`, `PREAUTH`).
#[must_use]
pub fn parse_status(token: &str) -> Option<ResponseStatus> {
    match token.to_ascii_uppercase().as_str() {
        "OK" => Some(ResponseStatus::Ok),
        "NO" => Some(ResponseStatus::No),
        "BAD" => Some(ResponseStatus::Bad),
        "BYE" => Some(ResponseStatus::Bye),
        "PREAUTH" => Some(ResponseStatus::Preauth),
        _ => None,
    }
}

/// Splits an optional leading `[CODE ...]` from status text.
#[must_use]
pub fn split_response_code(text: &str) -> (Option<String>, String) {
    if let Some(after_open) = text.strip_prefix('[')
        && let Some(close) = after_open.find(']')
    {
        let code = after_open[..close].trim().to_owned();
        let rest = after_open[close + 1..].trim().to_owned();
        return (Some(code), rest);
    }
    (None, text.to_owned())
}

/// Iterative (non-recursive) S-expression token parser over a [`RawFrame`].
///
/// Enforces `max_paren_depth` to prevent stack or memory abuse on deeply nested parentheses.
pub fn parse_frame_tokens(
    frame: &RawFrame,
    start_offset: usize,
    max_paren_depth: usize,
) -> Result<Vec<ImapValue>> {
    let mut nodes = NodeBudget::new(usize::MAX);
    parse_tokens(frame, start_offset, max_paren_depth, &mut nodes)
}
fn parse_tokens(
    frame: &RawFrame,
    start_offset: usize,
    max_paren_depth: usize,
    nodes: &mut NodeBudget,
) -> Result<Vec<ImapValue>> {
    let max_paren_depth = max_paren_depth.min(128);
    let mut stack: Vec<Vec<ImapValue>> = vec![Vec::new()];

    for (seg_idx, seg) in frame.segments.iter().enumerate() {
        // Strip trailing `{N}` marker when this segment precedes a literal.
        let effective = if seg_idx < frame.literals.len() {
            if let Some(open) = seg.iter().rposition(|&b| b == b'{') {
                &seg[..open]
            } else {
                seg.as_slice()
            }
        } else {
            seg.as_slice()
        };

        let mut i = if seg_idx == 0 {
            start_offset.min(effective.len())
        } else {
            0
        };

        while i < effective.len() {
            let b = effective[i];
            if b == b' ' || b == b'\t' {
                i += 1;
                continue;
            }
            if b != b')' {
                nodes.consume()?;
            }
            if b == b'(' {
                if stack.len() > max_paren_depth {
                    return Err(ImapError::LimitExceeded {
                        limit: "max_paren_depth",
                        max: max_paren_depth,
                    });
                }
                stack.push(Vec::new());
                i += 1;
                continue;
            }
            if b == b')' {
                if stack.len() <= 1 {
                    return Err(ImapError::BadResponse(
                        "unexpected closing parenthesis in IMAP response".into(),
                    ));
                }
                if let Some(completed) = stack.pop()
                    && let Some(parent) = stack.last_mut()
                {
                    parent.push(ImapValue::List(completed));
                }
                i += 1;
                continue;
            }
            if b == b'"' {
                i += 1;
                let mut out = Vec::new();
                let mut closed = false;
                while i < effective.len() {
                    let ch = effective[i];
                    if ch == b'\\' && i + 1 < effective.len() {
                        out.push(effective[i + 1]);
                        i += 2;
                    } else if ch == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    } else {
                        out.push(ch);
                        i += 1;
                    }
                }
                if !closed {
                    return Err(ImapError::BadResponse(
                        "unterminated quoted string in IMAP response".into(),
                    ));
                }
                if let Some(cur) = stack.last_mut() {
                    cur.push(ImapValue::String(out));
                }
                continue;
            }

            // Atom (including bracketed items like BODY[TEXT] or BODY.PEEK[HEADER.FIELDS (FROM)])
            let start = i;
            let mut bracket_depth = 0usize;
            while i < effective.len() {
                let ch = effective[i];
                if ch == b'[' {
                    bracket_depth += 1;
                    i += 1;
                } else if ch == b']' && bracket_depth > 0 {
                    bracket_depth -= 1;
                    i += 1;
                } else if bracket_depth == 0 && matches!(ch, b' ' | b'\t' | b'(' | b')' | b'"') {
                    break;
                } else {
                    i += 1;
                }
            }
            let atom = String::from_utf8_lossy(&effective[start..i]).into_owned();
            if let Some(cur) = stack.last_mut() {
                if atom.eq_ignore_ascii_case("NIL") {
                    cur.push(ImapValue::Nil);
                } else {
                    cur.push(ImapValue::Atom(atom));
                }
            }
        }

        // Attach the literal that followed this segment.
        if let Some(lit) = frame.literals.get(seg_idx)
            && let Some(cur) = stack.last_mut()
        {
            nodes.consume()?;
            cur.push(ImapValue::String(lit.clone()));
        }
    }

    if stack.len() != 1 {
        return Err(ImapError::BadResponse(
            "unclosed parenthesis in IMAP response".into(),
        ));
    }
    Ok(stack.pop().unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_crlf_and_nul_injection() {
        assert!(validate_atom("INBOX\r\nLOGOUT").is_err());
        assert!(validate_flag("\\Seen)\r\nA2 LOGOUT").is_err());
        assert!(validate_header_name("X-Bad: Name").is_err());
        assert!(validate_header_name("X-Bad\r\nName").is_err());
        assert!(encode_imap_string("hello\0world").is_err());
    }

    #[test]
    fn encodes_quoted_and_literal_safely() {
        assert_eq!(
            encode_imap_string("hello \"world\" \\ test").expect("quote"),
            EncodedArg::Quoted("\"hello \\\"world\\\" \\\\ test\"".into())
        );
        assert_eq!(
            encode_imap_string("line1\r\nLOGOUT").expect("literal"),
            EncodedArg::Literal(b"line1\r\nLOGOUT".to_vec())
        );
        let chunks = build_command_chunks(
            "A0001",
            "LOGIN",
            &[
                encode_imap_string("user@example.org").expect("u"),
                encode_imap_string("pass\r\nA2 LOGOUT").expect("p"),
            ],
        )
        .expect("chunks");
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0], b"A0001 LOGIN \"user@example.org\" {15}\r\n".to_vec());
        assert_eq!(chunks[1], b"pass\r\nA2 LOGOUT\r\n".to_vec());
    }

    #[test]
    fn enforces_paren_depth_and_literal_caps() {
        let deep = format!("* FETCH {}", "(".repeat(80));
        let limits = ProtocolLimits::default().with_max_paren_depth(32);
        assert!(matches!(
            parse_raw_response_bytes(deep.as_bytes(), &limits),
            Err(ImapError::LimitExceeded {
                limit: "max_paren_depth",
                ..
            })
        ));

        let big_lit = b"* 1 FETCH (BODY[TEXT] {999999999}\r\n";
        let small = ProtocolLimits::default().with_max_literal_bytes(1024);
        assert!(matches!(
            parse_raw_response_bytes(big_lit, &small),
            Err(ImapError::LimitExceeded {
                limit: "max_literal_bytes",
                ..
            })
        ));
    }
}

#[cfg(test)]
mod command_tests {
    use super::*;

    #[test]
    fn command_arguments() {
        for arg in [
            EncodedArg::Atom("ALL\r\nB NOOP".into()),
            EncodedArg::Quoted("\"x\ny\"".into()),
        ] {
            assert!(matches!(
                build_command_chunks("A", "SEARCH", &[arg]),
                Err(ImapError::CommandInjection(_))
            ));
        }
    }
}
