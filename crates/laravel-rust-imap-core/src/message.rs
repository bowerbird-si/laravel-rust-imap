//! Message, header, address, attribute, attachment, and mask models powered by
//! `laravel-rust-mail-mime-core`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use laravel_rust_mail_mime_core::{HeaderConsts, MailMimeParser, ParserConfig, ParserLimits};
use time::OffsetDateTime;
use time::format_description::well_known::{Iso8601, Rfc2822};

use crate::config::Config;
use crate::encoding::crc32c_hex;
use crate::error::{ImapError, Result};
use crate::limits::ProtocolLimits;

/// Email priority levels (`IMAP::MESSAGE_PRIORITY_*` in PHP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum MessagePriority {
    /// Unknown or unset priority (`0`).
    #[default]
    Unknown = 0,
    /// Highest priority (`1`).
    Highest = 1,
    /// High priority (`2`).
    High = 2,
    /// Normal priority (`3`).
    Normal = 3,
    /// Low priority (`4`).
    Low = 4,
    /// Lowest priority (`5`).
    Lowest = 5,
}

impl MessagePriority {
    /// Maps an `X-Priority` numeric value (`1..=5`) to [`MessagePriority`].
    #[must_use]
    pub const fn from_code(code: u8) -> Self {
        match code {
            1 => Self::Highest,
            2 => Self::High,
            3 => Self::Normal,
            4 => Self::Low,
            5 => Self::Lowest,
            _ => Self::Unknown,
        }
    }

    /// Returns the numeric PHP constant (`0..=5`).
    #[must_use]
    pub const fn as_code(self) -> u8 {
        self as u8
    }
}

/// A parsed email address matching `Webklex\PHPIMAP\Address`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Address {
    /// Display name (decoded RFC 2047).
    pub personal: String,
    /// Local part before `@`.
    pub mailbox: String,
    /// Domain part after `@`.
    pub host: String,
    /// Canonical `mailbox@host` (or `mailbox` if `host` is empty).
    pub mail: String,
    /// Formatted `Personal <mailbox@host>` (or `mail` if `personal` is empty).
    pub full: String,
}

impl Address {
    /// Constructs an [`Address`] from personal name, mailbox, and host, computing `mail` and `full`.
    #[must_use]
    pub fn new(personal: impl Into<String>, mailbox: impl Into<String>, host: impl Into<String>) -> Self {
        let personal = personal.into().trim().to_owned();
        let mailbox = mailbox.into().trim().to_owned();
        let host = host.into().trim().to_owned();
        let mail = if host.is_empty() {
            mailbox.clone()
        } else {
            format!("{mailbox}@{host}")
        };
        let full = if personal.is_empty() {
            mail.clone()
        } else {
            format!("{personal} <{mail}>")
        };
        Self {
            personal,
            mailbox,
            host,
            mail,
            full,
        }
    }

    /// Constructs an [`Address`] from a combined email string and optional personal display name.
    #[must_use]
    pub fn from_email(personal: Option<&str>, email: &str) -> Self {
        let trimmed = email.trim();
        let (mailbox, host) = match trimmed.split_once('@') {
            Some((m, h)) => (m, h),
            None => (trimmed, ""),
        };
        Self::new(personal.unwrap_or(""), mailbox, host)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.full)
    }
}

/// Multi-value header attribute wrapper matching `Webklex\PHPIMAP\Attribute`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Attribute {
    name: String,
    values: Vec<String>,
}

impl Attribute {
    /// Creates an attribute with a name and initial values.
    #[must_use]
    pub fn new(name: impl Into<String>, values: Vec<String>) -> Self {
        Self {
            name: name.into(),
            values,
        }
    }

    /// Returns the attribute name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns all values. PHP: `all()`.
    #[must_use]
    pub fn all(&self) -> &[String] {
        &self.values
    }

    /// Returns the first value, if any. PHP: `first()`.
    #[must_use]
    pub fn first(&self) -> Option<&str> {
        self.values.first().map(String::as_str)
    }

    /// Returns the last value, if any. PHP: `last()`.
    #[must_use]
    pub fn last(&self) -> Option<&str> {
        self.values.last().map(String::as_str)
    }

    /// Returns the number of values. PHP: `count()`.
    #[must_use]
    pub fn count(&self) -> usize {
        self.values.len()
    }

    /// Returns `true` if there are no values.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Returns `true` if `needle` is present among the values. PHP: `contains()`.
    #[must_use]
    pub fn contains(&self, needle: &str) -> bool {
        self.values.iter().any(|v| v == needle)
    }

    /// Appends a value (deduplicating if `strict` is `true`). PHP: `add()`.
    pub fn add(&mut self, value: impl Into<String>, strict: bool) -> &mut Self {
        let v = value.into();
        if !strict || !self.values.contains(&v) {
            self.values.push(v);
        }
        self
    }

    /// Merges multiple values into the attribute. PHP: `merge()`.
    pub fn merge<I>(&mut self, values: I, strict: bool) -> &mut Self
    where
        I: IntoIterator<Item = String>,
    {
        for v in values {
            self.add(v, strict);
        }
        self
    }

    /// Replaces the value at `index`, pushing if `index >= len`. PHP: `set()`.
    pub fn set(&mut self, index: usize, value: impl Into<String>) -> &mut Self {
        let v = value.into();
        if index < self.values.len() {
            self.values[index] = v;
        } else {
            self.values.push(v);
        }
        self
    }

    /// Removes the value at `index` if present. PHP: `remove()`.
    pub fn remove(&mut self, index: usize) -> Option<String> {
        if index < self.values.len() {
            Some(self.values.remove(index))
        } else {
            None
        }
    }
}

impl fmt::Display for Attribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.values.join(", "))
    }
}

/// Parsed RFC 5322 email headers matching `Webklex\PHPIMAP\Header`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Header {
    /// Raw header text.
    pub raw: String,
    /// Decoded `Subject` header.
    pub subject: String,
    /// `Message-ID` with outer `<` `>` stripped.
    pub message_id: String,
    /// `In-Reply-To` with outer `<` `>` stripped.
    pub in_reply_to: String,
    /// `References` message IDs with outer `<` `>` stripped.
    pub references: Vec<String>,
    /// Parsed `Date` header in ISO-8601 format (`YYYY-MM-DDTHH:MM:SS+HH:MM`), if valid.
    pub date_iso: Option<String>,
    /// Parsed `Date` timestamp, if valid.
    pub date: Option<OffsetDateTime>,
    /// Parsed `X-Priority` value (`0..=5`).
    pub priority: MessagePriority,
    /// `From` addresses.
    pub from: Vec<Address>,
    /// `To` addresses.
    pub to: Vec<Address>,
    /// `Cc` addresses.
    pub cc: Vec<Address>,
    /// `Bcc` addresses.
    pub bcc: Vec<Address>,
    /// `Reply-To` addresses.
    pub reply_to: Vec<Address>,
    /// `Sender` addresses.
    pub sender: Vec<Address>,
    /// `Return-Path` addresses.
    pub return_path: Vec<Address>,
    /// `Envelope-From` addresses.
    pub envelope_from: Vec<Address>,
    /// `true` if [`crate::config::SecurityOptions::detect_spoofing`] flagged mismatched sender addresses.
    pub spoofed: bool,
    /// Normalized map of all headers (`lowercase_underscore` -> [`Attribute`]).
    pub attributes: BTreeMap<String, Attribute>,
}

impl Header {
    /// Parses raw RFC 5322 headers using `laravel-rust-mail-mime-core` with configured limits.
    pub fn parse(raw_headers: &str, config: &Config, limits: &ProtocolLimits) -> Result<Self> {
        if raw_headers.len() > limits.max_headers_bytes {
            return Err(ImapError::LimitExceeded {
                limit: "max_headers_bytes",
                max: limits.max_headers_bytes,
            });
        }
        let synthetic_msg = format!("{raw_headers}\r\n\r\n");
        let parsed = build_mime_parser(limits)
            .parse_str(&synthetic_msg)
            .map_err(|e| ImapError::MimeError(e.to_string()))?;
        Self::from_mime_message(raw_headers, &parsed, config)
    }

    pub(crate) fn from_mime_message(
        raw_headers: &str,
        mime: &laravel_rust_mail_mime_core::Message,
        config: &Config,
    ) -> Result<Self> {
        let mut attributes: BTreeMap<String, Attribute> = BTreeMap::new();
        for hdr in mime.all_headers() {
            let key = normalize_attr_name(hdr.name());
            let val = hdr.value().unwrap_or("").to_owned();
            attributes
                .entry(key.clone())
                .and_modify(|a| {
                    a.add(val.clone(), false);
                })
                .or_insert_with(|| Attribute::new(key, vec![val]));
        }

        let subject = mime.subject().unwrap_or_default();
        let message_id = strip_angle_brackets(
            mime.header_value(HeaderConsts::MESSAGE_ID)
                .as_deref()
                .unwrap_or(""),
        );
        let in_reply_to = mime
            .all_headers_by_name(HeaderConsts::IN_REPLY_TO)
            .into_iter()
            .flat_map(|h| {
                h.raw_value()
                    .split_whitespace()
                    .map(strip_angle_brackets)
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
            .join(" ");
        let references = mime
            .all_headers_by_name(HeaderConsts::REFERENCES)
            .into_iter()
            .flat_map(|h| {
                if !h.ids().is_empty() {
                    h.ids()
                        .iter()
                        .map(|s| strip_angle_brackets(s))
                        .collect::<Vec<_>>()
                } else {
                    h.raw_value()
                        .split_whitespace()
                        .map(strip_angle_brackets)
                        .collect::<Vec<_>>()
                }
            })
            .filter(|s| !s.is_empty())
            .collect();

        let raw_date = mime.header_value(HeaderConsts::DATE);
        let date = raw_date
            .as_deref()
            .and_then(parse_email_date)
            .or_else(|| config.options.fallback_date.as_deref().and_then(parse_email_date));
        let date_iso = date.and_then(format_offset_iso);

        let priority = mime
            .header_value("X-Priority")
            .and_then(|v| {
                v.trim()
                    .chars()
                    .next()
                    .and_then(|c| c.to_digit(10))
                    .map(|d| MessagePriority::from_code(d as u8))
            })
            .unwrap_or(MessagePriority::Unknown);

        let from = extract_addresses(mime, HeaderConsts::FROM);
        let to = extract_addresses(mime, HeaderConsts::TO);
        let cc = extract_addresses(mime, HeaderConsts::CC);
        let bcc = extract_addresses(mime, HeaderConsts::BCC);
        let reply_to = extract_addresses(mime, HeaderConsts::REPLY_TO);
        let sender = extract_addresses(mime, HeaderConsts::SENDER);
        let return_path = extract_addresses(mime, HeaderConsts::RETURN_PATH);
        let envelope_from = extract_addresses(mime, "Envelope-From");

        let mut header = Self {
            raw: raw_headers.to_owned(),
            subject,
            message_id,
            in_reply_to,
            references,
            date_iso,
            date,
            priority,
            from,
            to,
            cc,
            bcc,
            reply_to,
            sender,
            return_path,
            envelope_from,
            spoofed: false,
            attributes,
        };

        if config.security.detect_spoofing {
            let unique_senders = header.unique_sender_emails();
            if unique_senders.len() > 1 {
                header.spoofed = true;
                if config.security.detect_spoofing_exception {
                    return Err(ImapError::SpoofingDetected(unique_senders));
                }
            }
        }

        Ok(header)
    }

    /// Returns deduplicated, lowercased sender addresses across `From`, `Reply-To`, `Return-Path`,
    /// `Sender`, and `Envelope-From`.
    #[must_use]
    pub fn unique_sender_emails(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for list in [
            &self.from,
            &self.reply_to,
            &self.return_path,
            &self.sender,
            &self.envelope_from,
        ] {
            for addr in list {
                let norm = addr.mail.trim().to_ascii_lowercase();
                if !norm.is_empty() {
                    set.insert(norm);
                }
            }
        }
        set.into_iter().collect()
    }

    /// Looks up a header attribute by name (normalizing `-` and spaces to `_`, case-insensitive).
    /// PHP: `Header::get($name)`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Attribute> {
        self.attributes.get(&normalize_attr_name(name))
    }

    /// Returns `true` if the named header attribute exists. PHP: `Header::has($name)`.
    #[must_use]
    pub fn has(&self, name: &str) -> bool {
        self.attributes.contains_key(&normalize_attr_name(name))
    }
}

/// An email attachment matching `Webklex\PHPIMAP\Attachment`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Attachment {
    /// Attachment ID (`Content-ID` without `<`/`>`, or fallback `hash`).
    pub id: String,
    /// Decoded and sanitized display name.
    pub name: String,
    /// Decoded and sanitized filename (fallback `hash`).
    pub filename: String,
    /// Lowercased MIME content type (e.g., `"image/png"`, `"text/plain"`).
    pub content_type: String,
    /// Lowercased content disposition (`"attachment"`, `"inline"`, or `""`).
    pub disposition: String,
    /// Raw encoded byte size (matching PHP's `Part::$bytes`).
    pub size: usize,
    /// Castagnoli CRC32C hex hash of the raw MIME part.
    pub hash: String,
    /// 1-based part number within the message.
    pub part_number: usize,
    /// Optional `Content-Description`.
    pub description: Option<String>,
    /// Decoded binary payload.
    content: Vec<u8>,
}

impl Attachment {
    /// Returns the decoded attachment bytes. PHP: `Attachment::getContent()`.
    #[must_use]
    pub fn content(&self) -> &[u8] {
        &self.content
    }

    /// Returns the decoded payload size in bytes.
    #[must_use]
    pub fn decoded_size(&self) -> usize {
        self.content.len()
    }

    /// Infers the file extension from the MIME type or filename. PHP: `Attachment::getExtension()`.
    #[must_use]
    pub fn extension(&self) -> Option<String> {
        let from_mime = match self.content_type.as_str() {
            "text/plain" => Some("txt"),
            "text/html" => Some("html"),
            "text/csv" => Some("csv"),
            "image/png" => Some("png"),
            "image/jpeg" => Some("jpg"),
            "image/gif" => Some("gif"),
            "image/webp" => Some("webp"),
            "image/svg+xml" => Some("svg"),
            "application/pdf" => Some("pdf"),
            "application/zip" => Some("zip"),
            "application/json" => Some("json"),
            "application/xml" | "text/xml" => Some("xml"),
            _ => None,
        };
        if let Some(ext) = from_mime {
            return Some(ext.to_owned());
        }
        for candidate in [&self.filename, &self.name] {
            if let Some(ext) = Path::new(candidate)
                .extension()
                .and_then(|e| e.to_str())
                .filter(|e| !e.is_empty())
            {
                return Some(ext.to_ascii_lowercase());
            }
        }
        None
    }

    /// Returns the [`AttachmentMask`] view for base64 / data-URI helpers. PHP: `Attachment::mask()`.
    #[must_use]
    pub fn mask(&self) -> AttachmentMask<'_> {
        AttachmentMask { attachment: self }
    }

    /// Streams the decoded attachment bytes into any [`std::io::Write`] sink, enforcing
    /// `max_bytes`.
    pub fn write_to<W: Write>(&self, writer: &mut W, max_bytes: usize) -> Result<usize> {
        if self.content.len() > max_bytes {
            return Err(ImapError::LimitExceeded {
                limit: "max_attachment_bytes",
                max: max_bytes,
            });
        }
        writer.write_all(&self.content)?;
        Ok(self.content.len())
    }

    /// Saves the decoded attachment safely inside `dir`, preventing path traversal and symlink
    /// overwrites.
    ///
    /// PHP equivalent: `Attachment::save($path, $filename)`.
    pub fn save_to_dir(&self, dir: &Path, filename_override: Option<&str>) -> Result<PathBuf> {
        let dir_meta = std::fs::symlink_metadata(dir)?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(ImapError::UnsafeFilename(
                "destination directory must be a real directory, not a symlink".into(),
            ));
        }

        let raw_name = filename_override.unwrap_or(&self.filename);
        let safe_name = sanitize_attachment_filename(raw_name, Some(&self.hash));
        validate_single_normal_filename(&safe_name)?;

        let dest = dir.join(&safe_name);
        if let Ok(meta) = std::fs::symlink_metadata(&dest)
            && meta.file_type().is_symlink()
        {
            return Err(ImapError::UnsafeFilename(
                "refusing to overwrite a symlink target".into(),
            ));
        }

        let mut options = std::fs::OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.write(true).create_new(true).open(&dest)?;
        file.write_all(&self.content)?;
        file.flush()?;
        Ok(dest)
    }
}

/// Mask helper matching `Webklex\PHPIMAP\Support\Masks\AttachmentMask`.
#[derive(Debug, Clone, Copy)]
pub struct AttachmentMask<'a> {
    attachment: &'a Attachment,
}

impl<'a> AttachmentMask<'a> {
    /// Returns the attachment content encoded as standard Base64.
    /// PHP: `AttachmentMask::getContentBase64Encoded()`.
    #[must_use]
    pub fn content_base64_encoded(&self) -> String {
        BASE64_STANDARD.encode(&self.attachment.content)
    }

    /// Returns a `data:<content_type>;base64,<b64>` URI.
    /// PHP: `AttachmentMask::getImageSrc()`.
    #[must_use]
    pub fn image_src(&self) -> String {
        format!(
            "data:{};base64,{}",
            self.attachment.content_type,
            self.content_base64_encoded()
        )
    }
}

/// A parsed email message matching `Webklex\PHPIMAP\Message`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Message {
    /// Server UID (`0` when parsed offline via `from_str` / `from_file`).
    pub uid: u32,
    /// Server message sequence number (`0` when unknown/offline).
    pub msgn: u32,
    /// Reported `RFC822.SIZE` in bytes (or raw byte length when parsed offline).
    pub size: usize,
    /// Folder path this message was fetched from, if any.
    pub folder_path: Option<String>,
    pub(crate) origin: Option<(String, u32, u32, u64)>,
    /// Parsed RFC 5322 headers.
    pub header: Header,
    /// Normalized message flags (without leading `\`, e.g., `"Seen"`, `"Flagged"`).
    pub flags: Vec<String>,
    /// Decoded plain text body (`""` if absent).
    pub text_body: String,
    /// Decoded HTML body (`""` if absent).
    pub html_body: String,
    /// Raw MIME body bytes.
    pub raw_body: Vec<u8>,
    /// Decoded attachments.
    pub attachments: Vec<Attachment>,
    max_embedded_bytes: usize,
}

impl Message {
    /// Parses a raw RFC 5322 / MIME email string with default configuration and limits.
    ///
    /// PHP equivalent: `Message::fromString($blob, $config)`.
    pub fn from_str(raw: &str, config: &Config, limits: &ProtocolLimits) -> Result<Self> {
        Self::from_bytes(raw.as_bytes(), config, limits)
    }

    /// Parses a raw RFC 5322 / MIME email byte slice with configured limits.
    pub fn from_bytes(raw: &[u8], config: &Config, limits: &ProtocolLimits) -> Result<Self> {
        let max_total = limits.max_headers_bytes.saturating_add(limits.max_body_bytes);
        if raw.len() > max_total {
            return Err(ImapError::LimitExceeded {
                limit: "max_body_bytes",
                max: max_total,
            });
        }
        let normalized = normalize_crlf(raw);
        let (raw_hdr_bytes, raw_body_bytes) = split_header_and_body(&normalized);
        let raw_hdr = String::from_utf8_lossy(raw_hdr_bytes).into_owned();
        Self::from_raw_parts(0, 0, raw_hdr, raw_body_bytes.to_vec(), Vec::new(), config, limits)
    }

    /// Parses a `.eml` file from disk, enforcing size bounds before reading.
    ///
    /// PHP equivalent: `Message::fromFile($filename, $config)`.
    pub fn from_file(path: &Path, config: &Config, limits: &ProtocolLimits) -> Result<Self> {
        let meta = std::fs::metadata(path)?;
        let max_total = limits.max_headers_bytes.saturating_add(limits.max_body_bytes);
        if usize::try_from(meta.len()).unwrap_or(usize::MAX) > max_total {
            return Err(ImapError::LimitExceeded {
                limit: "max_body_bytes",
                max: max_total,
            });
        }
        use std::io::Read;
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(max_total.saturating_add(1) as u64)
            .read_to_end(&mut bytes)?;
        Self::from_bytes(&bytes, config, limits)
    }

    /// Constructs a [`Message`] from fetched raw header text, raw body bytes, and server flags.
    ///
    /// PHP equivalent: `Message::make(...)`.
    pub fn from_raw_parts(
        uid: u32,
        msgn: u32,
        raw_header: String,
        raw_body: Vec<u8>,
        raw_flags: Vec<String>,
        config: &Config,
        limits: &ProtocolLimits,
    ) -> Result<Self> {
        if raw_header.len() > limits.max_headers_bytes {
            return Err(ImapError::LimitExceeded {
                limit: "max_headers_bytes",
                max: limits.max_headers_bytes,
            });
        }
        if raw_body.len() > limits.max_body_bytes {
            return Err(ImapError::LimitExceeded {
                limit: "max_body_bytes",
                max: limits.max_body_bytes,
            });
        }

        let mut combined = Vec::with_capacity(raw_header.len() + 4 + raw_body.len());
        let trimmed_hdr = raw_header.trim_end_matches(['\r', '\n']);
        combined.extend_from_slice(trimmed_hdr.as_bytes());
        combined.extend_from_slice(b"\r\n\r\n");
        combined.extend_from_slice(&raw_body);

        let mime = build_mime_parser(limits)
            .parse_bytes(&combined)
            .map_err(|e| ImapError::MimeError(e.to_string()))?;

        let header = Header::from_mime_message(&raw_header, &mime, config)?;

        let mut text_parts: Vec<String> = Vec::new();
        let mut html_parts: Vec<String> = Vec::new();
        let mut attachments: Vec<Attachment> = Vec::new();

        let dispositions_lower: Vec<String> = config
            .options
            .dispositions
            .iter()
            .map(|d| d.to_ascii_lowercase())
            .collect();

        // Traverse MIME leaf parts to classify text/HTML bodies vs attachments matching PHP Part::isAttachment().
        let mut part_number = 0usize;
        for part in mime.all_parts() {
            if part.is_multipart() {
                continue;
            }
            part_number += 1;
            let content_type = part.content_type().to_ascii_lowercase();
            let disposition = part
                .content_disposition()
                .map(|d| d.to_ascii_lowercase())
                .unwrap_or_default();
            let cid = part.content_id().map(|c| strip_angle_brackets(&c));
            let raw_filename = part.filename();
            let raw_name = part.header_parameter(HeaderConsts::CONTENT_TYPE, "name");

            let is_text_or_html = content_type == "text/plain" || content_type == "text/html";
            let has_name = raw_filename.is_some() || raw_name.is_some();
            let has_valid_disp = !disposition.is_empty() && dispositions_lower.contains(&disposition);

            let is_attachment = if (is_text_or_html && !has_valid_disp && !has_name)
                || (disposition == "inline" && !has_name && cid.is_none())
            {
                false
            } else {
                !is_text_or_html || has_name || has_valid_disp
            };

            if is_attachment {
                if attachments.len() >= limits.max_attachments {
                    return Err(ImapError::LimitExceeded {
                        limit: "max_attachments",
                        max: limits.max_attachments,
                    });
                }
                let decoded = part
                    .binary_content_with_limit(limits.max_attachment_bytes)
                    .map_err(|e| ImapError::MimeError(e.to_string()))?
                    .unwrap_or_default();
                if decoded.len() > limits.max_attachment_bytes {
                    return Err(ImapError::LimitExceeded {
                        limit: "max_attachment_bytes",
                        max: limits.max_attachment_bytes,
                    });
                }
                if decoded.is_empty() {
                    continue;
                }
                let raw_part_bytes = part.original_bytes().unwrap_or(&decoded);
                let hash = crc32c_hex(raw_part_bytes);
                let raw_size = raw_part_bytes.trim_ascii().len();

                let raw_display_name = raw_filename.or(raw_name).unwrap_or_else(|| hash.clone());
                let sanitized = if config.security.sanitize_filenames {
                    sanitize_attachment_filename(&raw_display_name, Some(&hash))
                } else {
                    raw_display_name
                };
                let id = cid.filter(|c| !c.is_empty()).unwrap_or_else(|| hash.clone());
                let description = part.header_value(HeaderConsts::CONTENT_DESCRIPTION);

                attachments.push(Attachment {
                    id,
                    name: sanitized.clone(),
                    filename: sanitized,
                    content_type,
                    disposition,
                    size: raw_size,
                    hash,
                    part_number,
                    description,
                    content: decoded,
                });
            } else if content_type == "text/plain" {
                if let Some(text) = part
                    .content_with_limit(limits.max_body_bytes)
                    .map_err(|e| ImapError::MimeError(e.to_string()))?
                {
                    text_parts.push(text.trim_end_matches(['\r', '\n']).to_owned());
                }
            } else if content_type == "text/html"
                && let Some(html) = part
                    .content_with_limit(limits.max_body_bytes)
                    .map_err(|e| ImapError::MimeError(e.to_string()))?
            {
                html_parts.push(html.trim_end_matches(['\r', '\n']).to_owned());
            }
        }

        let flags = normalize_flags(&raw_flags, config.flags.as_deref());
        let size = raw_header.len().saturating_add(raw_body.len());

        Ok(Self {
            uid,
            msgn,
            size,
            folder_path: None,
            origin: None,
            header,
            flags,
            text_body: text_parts.join("\n"),
            html_body: html_parts.join("\n"),
            raw_body,
            attachments,
            max_embedded_bytes: limits.max_embedded_bytes,
        })
    }

    /// Returns the decoded subject line. PHP: `Message::getSubject()`.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.header.subject
    }

    /// Returns the `Message-ID` without angle brackets. PHP: `Message::getMessageId()`.
    #[must_use]
    pub fn message_id(&self) -> &str {
        &self.header.message_id
    }

    /// Returns `true` if a non-empty plain text body is present. PHP: `Message::hasTextBody()`.
    #[must_use]
    pub fn has_text_body(&self) -> bool {
        !self.text_body.is_empty()
    }

    /// Returns the plain text body (`""` if absent). PHP: `Message::getTextBody()`.
    #[must_use]
    pub fn text_body(&self) -> &str {
        &self.text_body
    }

    /// Returns `true` if a non-empty HTML body is present. PHP: `Message::hasHTMLBody()`.
    #[must_use]
    pub fn has_html_body(&self) -> bool {
        !self.html_body.is_empty()
    }

    /// Returns the HTML body (`""` if absent). PHP: `Message::getHTMLBody()`.
    #[must_use]
    pub fn html_body(&self) -> &str {
        &self.html_body
    }

    /// Returns a map of present bodies (`"text"`, `"html"`). PHP: `Message::getBodies()`.
    #[must_use]
    pub fn bodies(&self) -> BTreeMap<&'static str, &str> {
        let mut map = BTreeMap::new();
        if self.has_text_body() {
            map.insert("text", self.text_body.as_str());
        }
        if self.has_html_body() {
            map.insert("html", self.html_body.as_str());
        }
        map
    }

    /// Returns `true` if the message has one or more attachments. PHP: `Message::hasAttachments()`.
    #[must_use]
    pub fn has_attachments(&self) -> bool {
        !self.attachments.is_empty()
    }

    /// Returns `true` if the message carries `flag` (case-insensitive, leading `\` ignored).
    /// PHP: `Message::hasFlag()`.
    #[must_use]
    pub fn has_flag(&self, flag: &str) -> bool {
        let needle = flag.trim().trim_start_matches('\\').to_ascii_lowercase();
        self.flags.iter().any(|f| f.to_ascii_lowercase() == needle)
    }

    /// Returns a [`MessageMask`] helper for inline image embedding. PHP: `Message::mask()`.
    #[must_use]
    pub fn mask(&self) -> MessageMask<'_> {
        MessageMask { message: self }
    }

    /// Compares message identity by UID, message ID, subject, and date. PHP: `Message::is()`.
    #[must_use]
    pub fn is_same(&self, other: &Self) -> bool {
        self.uid == other.uid
            && self.header.message_id == other.header.message_id
            && self.header.subject == other.header.subject
            && self.header.date_iso == other.header.date_iso
    }

    /// Writes the raw RFC 5322 message (`raw_header + "\r\n\r\n" + raw_body`) to `path`.
    /// PHP: `Message::save($filename)`.
    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(ImapError::UnsafeFilename(
                "refusing to overwrite a symlink when saving message".into(),
            ));
        }
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        file.write_all(self.header.raw.trim_end_matches(['\r', '\n']).as_bytes())?;
        file.write_all(b"\r\n\r\n")?;
        file.write_all(&self.raw_body)?;
        file.flush()?;
        Ok(())
    }
}

/// Mask helper matching `Webklex\PHPIMAP\Support\Masks\MessageMask`.
#[derive(Debug, Clone, Copy)]
pub struct MessageMask<'a> {
    message: &'a Message,
}

impl<'a> MessageMask<'a> {
    /// Returns the HTML body, if present. PHP: `MessageMask::getHtmlBody()`.
    #[must_use]
    pub fn html_body(&self) -> Option<&'a str> {
        if self.message.has_html_body() {
            Some(&self.message.html_body)
        } else {
            None
        }
    }

    /// Transforms the HTML body by invoking `callback` for each attachment.
    /// PHP: `MessageMask::getCustomHTMLBody(?callable)`.
    #[must_use]
    pub fn custom_html_body<F>(&self, mut callback: F) -> Option<String>
    where
        F: FnMut(String, &Attachment) -> String,
    {
        let mut html = self.html_body()?.to_owned();
        for att in &self.message.attachments {
            html = callback(html, att);
        }
        Some(html)
    }

    /// Replaces `cid:<id>` references in the HTML body with inline `data:<mime>;base64, <b64>`
    /// URIs matching PHP's `MessageMask::getHTMLBodyWithEmbeddedBase64Images()`.
    #[must_use]
    pub fn html_body_with_embedded_base64_images(&self) -> Option<String> {
        self.custom_html_body(|html, att| {
            if att.id.is_empty() {
                return html;
            }
            let needle = format!("cid:{}", att.id);
            let count = html.matches(&needle).count();
            let limit = self.message.max_embedded_bytes;
            let size = att
                .content
                .len()
                .div_ceil(3)
                .saturating_mul(4)
                .saturating_add(att.content_type.len())
                .saturating_add("data:;base64, ".len());
            if count == 0
                || html.len() > limit
                || size > needle.len().saturating_add((limit - html.len()) / count)
            {
                return html;
            }
            let replacement = format!(
                "data:{};base64, {}",
                att.content_type,
                BASE64_STANDARD.encode(&att.content)
            );
            html.replace(&needle, &replacement)
        })
    }
}

/// Decodes RFC 2047 / RFC 2231 filenames and strips path-traversal characters matching
/// `webklex/php-imap` CVE-2023-35169 sanitization plus single-component safety.
#[must_use]
pub fn sanitize_attachment_filename(raw: &str, fallback_hash: Option<&str>) -> String {
    // Decode RFC 2231 `charset'lang'percent-encoded` or RFC 2047 `=?charset?Q|B?...?=` if present.
    let decoded = decode_filename_value(raw);

    // Strip path separators, NUL, colon, and ASCII control characters.
    let mut cleaned = String::with_capacity(decoded.len());
    for ch in decoded.chars() {
        if matches!(ch, '/' | '\\' | '\0' | ':')
            || ch.is_control()
            || matches!(ch,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
        {
            continue;
        }
        cleaned.push(ch);
    }

    // Collapse runs of two or more dots into a single dot.
    let mut collapsed = String::with_capacity(cleaned.len());
    let mut prev_dot = false;
    for ch in cleaned.chars() {
        if ch == '.' {
            if !prev_dot {
                collapsed.push('.');
            }
            prev_dot = true;
        } else {
            collapsed.push(ch);
            prev_dot = false;
        }
    }

    let trimmed = collapsed.trim_matches(|c: char| c == '.' || c.is_whitespace());
    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    let reserved = matches!(
        stem.as_str(),
        "CON" | "AUX" | "NUL" | "PRN" | "CONIN$" | "CONOUT$"
    ) || stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|s| {
            matches!(
                s,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        });
    // Truncate cleanly to <= 255 UTF-8 bytes.
    let mut bounded = if reserved {
        String::from("_")
    } else {
        String::new()
    };
    for ch in trimmed.chars() {
        if bounded.len() + ch.len_utf8() > 255 {
            break;
        }
        bounded.push(ch);
    }

    bounded.truncate(bounded.trim_end_matches([' ', '.']).len());
    if bounded.is_empty() || bounded == "." || bounded == ".." {
        match fallback_hash {
            Some(h) if !h.is_empty() => format!("attachment-{h}"),
            _ => "attachment".to_owned(),
        }
    } else {
        bounded
    }
}

fn validate_single_normal_filename(name: &str) -> Result<()> {
    let path = Path::new(name);
    let mut comps = path.components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(ImapError::UnsafeFilename(format!(
            "filename `{name}` is not a single normal path component"
        ))),
    }
}

fn decode_filename_value(raw: &str) -> String {
    // Handle RFC 2047 encoded words via laravel-rust-mail-mime-core header parser.
    if raw.contains("=?") {
        let probe = format!("Subject: {raw}\r\n\r\n");
        if let Ok(msg) = MailMimeParser::new().parse_str(&probe)
            && let Some(subj) = msg.subject()
            && !subj.is_empty()
        {
            return subj;
        }
    }
    // Handle RFC 2231 `charset'lang'percent-encoded`.
    if let Some((charset, rest)) = raw.split_once('\'')
        && let Some((_lang, encoded)) = rest.split_once('\'')
        && !charset.is_empty()
    {
        let bytes = percent_decode(encoded);
        if let Ok(s) = crate::encoding::convert_to_utf8_bounded(&bytes, charset, 1024) {
            return s;
        }
    }
    raw.to_owned()
}

fn percent_decode(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn build_mime_parser(limits: &ProtocolLimits) -> MailMimeParser {
    let mut mime_limits = ParserLimits::default();
    mime_limits.max_input_bytes = limits.max_headers_bytes.saturating_add(limits.max_body_bytes);
    mime_limits.max_part_depth = limits.max_bodystructure_depth.min(64);
    mime_limits.max_part_count = limits.max_bodystructure_parts;
    mime_limits.max_decoded_part_bytes = limits.max_body_bytes.max(limits.max_attachment_bytes);
    mime_limits.max_total_decoded_bytes = limits.max_body_bytes.saturating_add(limits.max_attachment_bytes);
    let mut cfg = ParserConfig::default();
    cfg.strict_limits = true;
    cfg.limits = mime_limits;
    MailMimeParser::with_config(cfg)
}

fn normalize_crlf(raw: &[u8]) -> Vec<u8> {
    if raw.windows(2).any(|w| w == b"\r\n") {
        return raw.to_vec();
    }
    let mut out = Vec::with_capacity(raw.len() + raw.len() / 32);
    for &b in raw {
        if b == b'\n' {
            out.extend_from_slice(b"\r\n");
        } else {
            out.push(b);
        }
    }
    out
}

fn split_header_and_body(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else {
        (raw, &[])
    }
}

fn normalize_attr_name(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace(['-', ' '], "_")
}

fn strip_angle_brackets(s: &str) -> String {
    s.trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim()
        .to_owned()
}

fn extract_addresses(mime: &laravel_rust_mail_mime_core::Message, header_name: &str) -> Vec<Address> {
    let mut out = Vec::new();
    for hdr in mime.all_headers_by_name(header_name) {
        for addr in hdr.addresses() {
            let clean = addr.email.trim();
            if !clean.is_empty() {
                let personal = if addr.name.is_empty() {
                    None
                } else {
                    Some(addr.name.as_str())
                };
                out.push(Address::from_email(personal, clean));
            }
        }
    }
    out
}

fn parse_email_date(raw: &str) -> Option<OffsetDateTime> {
    let mut cleaned = raw.trim().to_owned();
    // Strip trailing parenthesized timezone comments like "(UTC)" or "(CEST)".
    if let Some(idx) = cleaned.rfind('(')
        && cleaned.ends_with(')')
    {
        cleaned = cleaned[..idx].trim().to_owned();
    }
    // Normalize RFC 822 "UT" timezone to "+0000".
    if cleaned.ends_with(" UT") {
        cleaned.truncate(cleaned.len() - 3);
        cleaned.push_str(" +0000");
    } else if cleaned.ends_with(" GMT") || cleaned.ends_with(" UTC") {
        cleaned.truncate(cleaned.len() - 4);
        cleaned.push_str(" +0000");
    }
    // PHP quirk normalization: "+0580" -> "+0530"
    if cleaned.ends_with("+0580") {
        cleaned.truncate(cleaned.len() - 5);
        cleaned.push_str("+0530");
    }

    if let Ok(dt) = OffsetDateTime::parse(&cleaned, &Rfc2822) {
        return Some(dt);
    }
    if let Ok(dt) = OffsetDateTime::parse(&cleaned, &Iso8601::DEFAULT) {
        return Some(dt);
    }
    None
}

fn format_offset_iso(dt: OffsetDateTime) -> Option<String> {
    let offset = dt.offset();
    let total_mins = offset.whole_minutes();
    let sign = if total_mins < 0 { '-' } else { '+' };
    let abs_mins = total_mins.unsigned_abs();
    let hours = abs_mins / 60;
    let mins = abs_mins % 60;
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}{:02}:{:02}",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        sign,
        hours,
        mins,
    ))
}

fn normalize_flags(raw_flags: &[String], allowed: Option<&[String]>) -> Vec<String> {
    let mut out = Vec::new();
    for raw in raw_flags {
        let stripped = raw.trim().trim_start_matches('\\');
        if stripped.is_empty() {
            continue;
        }
        if let Some(allow_list) = allowed
            && !allow_list.iter().any(|a| a.eq_ignore_ascii_case(stripped))
        {
            continue;
        }
        if !out
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(stripped))
        {
            out.push(stripped.to_owned());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_traversal_filenames() {
        assert_eq!(
            sanitize_attachment_filename("../../../etc/passwd", None),
            "etcpasswd"
        );
        assert_eq!(
            sanitize_attachment_filename("..\\..\\windows\\system32\\cmd.exe", None),
            "windowssystem32cmd.exe"
        );
        assert_eq!(
            sanitize_attachment_filename("C:\\Users\\demo\\report.pdf", None),
            "CUsersdemoreport.pdf"
        );
        assert_eq!(sanitize_attachment_filename("test..xml", None), "test.xml");
        assert_eq!(
            sanitize_attachment_filename("invoice.pdf\0.sh", None),
            "invoice.pdf.sh"
        );
        assert_eq!(
            sanitize_attachment_filename("=?UTF-8?Q?r=C3=A9sum=C3=A9_2026.pdf?=", None),
            "résumé 2026.pdf"
        );
    }

    #[test]
    fn spoofing_dedup_does_not_false_positive_on_matching_addresses() {
        let raw = "From: Outbox <outbox@example.org>\r\n\
                   Return-Path: <outbox@example.org>\r\n\
                   Subject: Hello\r\n\
                   Date: Tue, 15 Dec 2026 10:00:00 +0000\r\n\r\nHi";
        let cfg = Config::default();
        let msg = Message::from_str(raw, &cfg, &ProtocolLimits::default()).expect("parse");
        assert!(!msg.header.spoofed);

        let spoofed_raw = "From: Outbox <outbox@example.org>\r\n\
                           Return-Path: <other@example.org>\r\n\
                           Subject: Hello\r\n\
                           Date: Tue, 15 Dec 2026 10:00:00 +0000\r\n\r\nHi";
        let msg2 = Message::from_str(spoofed_raw, &cfg, &ProtocolLimits::default()).expect("parse");
        assert!(msg2.header.spoofed);
    }
}
