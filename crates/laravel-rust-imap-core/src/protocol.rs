//! Async RFC 3501 IMAP4rev1 wire protocol client with TLS/STARTTLS, plaintext auth guard,
//! command-injection protection, streaming body downloads, and bounded response parsing.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::bodystructure::BodyStructure;
use crate::config::{AccountConfig, Authentication, Encryption, SequenceType, TlsVerification};
use crate::error::{ImapError, ResponseStatus, Result};
use crate::folder::{FolderStatus, MailboxSelectInfo};
use crate::limits::ProtocolLimits;
use crate::wire::{
    Download, EncodedArg, ImapValue, NodeBudget, ResponseLine, build_command_chunks, encode_imap_literal,
    encode_imap_string, parse_command_frame, read_command_frame, split_response_code, validate_flag,
    validate_sequence_set,
};

/// A single raw `LIST` response entry returned by [`ImapProtocol::list`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ListEntry {
    /// Raw mailbox name (modified UTF-7 `UTF7-IMAP`).
    pub path: String,
    /// Hierarchy delimiter (`None` if server returned `NIL`).
    pub delimiter: Option<String>,
    /// Mailbox flags (e.g., `\HasChildren`, `\Marked`).
    pub flags: Vec<String>,
}

/// Quota resource entry returned by RFC 2087 `GETQUOTA` / `GETQUOTAROOT`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct QuotaResource {
    /// Resource name (e.g., `"STORAGE"`, `"MESSAGE"`).
    pub name: String,
    /// Current usage.
    pub usage: u64,
    /// Configured limit.
    pub limit: u64,
}

/// Quota response returned by RFC 2087 `GETQUOTA` / `GETQUOTAROOT`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct QuotaInfo {
    /// Quota root name (e.g., `"#user/inbox@example.org"`).
    pub root: String,
    /// Quota resources reported for this root.
    pub resources: Vec<QuotaResource>,
}

/// Parsed fields from one untagged `* <msgn> FETCH (...)` response.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct FetchedItem {
    /// Message sequence number.
    pub msgn: u32,
    /// Unique identifier (`UID`), if returned.
    pub uid: Option<u32>,
    /// Raw IMAP flags (`\Seen`, `\Flagged`, etc.), if returned.
    pub flags: Option<Vec<String>>,
    /// Message size (`RFC822.SIZE`), if returned.
    pub size: Option<usize>,
    /// Raw header bytes (`RFC822.HEADER` / `BODY[HEADER]`), if returned.
    pub header: Option<Vec<u8>>,
    /// Raw body bytes (`RFC822.TEXT` / `BODY[TEXT]`), if returned.
    pub body: Option<Vec<u8>>,
    /// Parsed `BODYSTRUCTURE` / `BODY`, if returned.
    pub bodystructure: Option<BodyStructure>,
    /// Any additional raw fetch items keyed by uppercase item name.
    pub extra: BTreeMap<String, ImapValue>,
}

/// Untagged event observed during RFC 2177 `IDLE`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdleNotification {
    /// New mailbox message count (`* <n> EXISTS`).
    Exists(u32),
    /// Recent count update (`* <n> RECENT`).
    Recent(u32),
    /// Expunged message sequence number (`* <n> EXPUNGE`).
    Expunge(u32),
    /// Any other untagged line received during IDLE.
    Other(String),
}

/// Internal transport stream: either plaintext TCP, `rustls` TLS over TCP, or closed.
enum ImapStream {
    Plain(BufReader<TcpStream>),
    Tls(Box<BufReader<TlsStream<TcpStream>>>),
    Closed,
}

impl ImapStream {
    const fn is_encrypted(&self) -> bool {
        matches!(self, Self::Tls(_))
    }

    async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.get_mut().write_all(buf).await,
            Self::Tls(s) => s.get_mut().write_all(buf).await,
            Self::Closed => Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "IMAP stream closed",
            )),
        }
    }

    async fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.get_mut().flush().await,
            Self::Tls(s) => s.get_mut().flush().await,
            Self::Closed => Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "IMAP stream closed",
            )),
        }
    }

    async fn read_frame<W: AsyncWrite + Unpin>(
        &mut self,
        limits: &ProtocolLimits,
        budget: &mut usize,
        ids: &mut Vec<u32>,
        target: Option<&mut Download<'_, W>>,
    ) -> Result<Option<crate::wire::RawFrame>> {
        match self {
            Self::Plain(s) => read_command_frame(s, limits, budget, Some(ids), target).await,
            Self::Tls(s) => read_command_frame(s, limits, budget, Some(ids), target).await,
            Self::Closed => Err(ImapError::ConnectionFailed("IMAP stream is closed".into())),
        }
    }
}

/// Low-level RFC 3501 IMAP4rev1 protocol connection.
pub struct ImapProtocol {
    pub(crate) latest_exists: Option<u32>,
    broken: bool,
    pub(crate) prefix: u64,
    pub(crate) selected: Option<(String, u32)>,
    pub(crate) destination: Option<(u32, u32, u32)>,
    authenticated_caps: bool,
    nodes: NodeBudget,
    search_ids: Vec<u32>,
    stream: ImapStream,
    tag_counter: u64,
    limits: ProtocolLimits,
    capabilities: Vec<String>,
    uid_cache: Option<BTreeMap<u32, u32>>,
    uid_cache_enabled: bool,
    allow_unsafe_plaintext_auth: bool,
    debug: bool,
}

impl std::fmt::Debug for ImapProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImapProtocol")
            .field("encrypted", &self.stream.is_encrypted())
            .field("tag_counter", &self.tag_counter)
            .field("capabilities", &self.capabilities)
            .field("uid_cache_enabled", &self.uid_cache_enabled)
            .finish()
    }
}

impl ImapProtocol {
    /// Connects to an IMAP4rev1 server, negotiates TLS or `STARTTLS`, reads the greeting, and
    /// authenticates using `LOGIN` or `AUTHENTICATE XOAUTH2`.
    pub async fn connect_and_authenticate(
        account: &AccountConfig,
        uid_cache_enabled: bool,
        debug: bool,
    ) -> Result<Self> {
        let mut proto = Self::connect(account, uid_cache_enabled, debug).await?;
        match account.authentication {
            Authentication::Login => proto.login(&account.username, &account.password).await?,
            Authentication::OAuth2 => {
                proto
                    .authenticate_xoauth2(&account.username, &account.password)
                    .await?
            }
        }
        Ok(proto)
    }

    /// Connects to an IMAP4rev1 server and negotiates TLS or `STARTTLS` without authenticating.
    pub async fn connect(account: &AccountConfig, uid_cache_enabled: bool, debug: bool) -> Result<Self> {
        account.validate()?;
        let limits = account.limits.clone();

        let addr = format!("{}:{}", account.host, account.port);
        let tcp = tokio::time::timeout(limits.connect_timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| ImapError::Timeout("connect"))?
            .map_err(|e| ImapError::ConnectionFailed(format!("{addr}: {e}")))?;

        let stream = match account.encryption {
            Encryption::Ssl | Encryption::Tls => {
                let tls_stream = upgrade_tls(
                    tcp,
                    &account.host,
                    &account.tls_verification,
                    limits.connect_timeout,
                )
                .await?;
                ImapStream::Tls(Box::new(BufReader::new(tls_stream)))
            }
            Encryption::StartTls | Encryption::None => ImapStream::Plain(BufReader::new(tcp)),
        };

        let mut proto = Self {
            stream,
            tag_counter: 0,
            latest_exists: None,
            broken: false,
            nodes: NodeBudget::new(limits.max_response_nodes),
            search_ids: Vec::new(),
            prefix: std::hash::BuildHasher::hash_one(&std::collections::hash_map::RandomState::new(), 0u64),
            limits,
            selected: None,
            destination: None,
            authenticated_caps: false,
            capabilities: Vec::new(),
            uid_cache: None,
            uid_cache_enabled,
            allow_unsafe_plaintext_auth: account.allow_unsafe_plaintext_auth,
            debug,
        };

        // Read initial untagged server greeting (* OK / * PREAUTH / * BYE).
        let greeting = proto
            .read_one_line_with_timeout(proto.limits.connect_timeout)
            .await?;
        match greeting {
            ResponseLine::Untagged { tokens, raw_text } => {
                let first_atom = tokens
                    .first()
                    .and_then(ImapValue::as_str)
                    .unwrap_or("")
                    .to_ascii_uppercase();
                if first_atom == "BYE" {
                    return Err(ImapError::ConnectionFailed(format!(
                        "server rejected connection: {raw_text}"
                    )));
                }
                if first_atom != "OK" && first_atom != "PREAUTH" {
                    return Err(ImapError::BadResponse(format!(
                        "unexpected IMAP greeting: {raw_text}"
                    )));
                }
                if let Some(caps) = extract_capability_from_greeting(&raw_text) {
                    proto.capabilities = caps;
                }
            }
            other => {
                return Err(ImapError::BadResponse(format!(
                    "expected untagged IMAP greeting, got {other:?}"
                )));
            }
        }

        // Fail-closed STARTTLS upgrade before any credentials can ever be sent.
        if account.encryption == Encryption::StartTls {
            proto.starttls(&account.host, &account.tls_verification).await?;
            // Re-fetch capabilities after TLS upgrade (RFC 3501 §6.2.1).
            proto.capabilities.clear();
        }

        Ok(proto)
    }

    /// Returns `true` if the underlying connection is encrypted with TLS.
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        self.stream.is_encrypted()
    }

    /// Returns the active [`ProtocolLimits`].
    #[must_use]
    pub const fn limits(&self) -> &ProtocolLimits {
        &self.limits
    }

    /// Updates the per-command timeout.
    pub fn set_command_timeout(&mut self, timeout: Duration) {
        self.limits.command_timeout = timeout;
        self.limits.connect_timeout = timeout;
    }

    /// Clears the `msgn -> uid` cache for the current mailbox.
    pub fn clear_uid_cache(&mut self) {
        self.uid_cache = None;
    }

    async fn starttls(&mut self, host: &str, verification: &TlsVerification) -> Result<()> {
        self.execute("STARTTLS", &[], false).await.map_err(|e| {
            ImapError::TlsError(format!("STARTTLS rejected by server (refusing downgrade): {e}"))
        })?;

        let old = std::mem::replace(&mut self.stream, ImapStream::Closed);
        match old {
            ImapStream::Tls(tls) => {
                self.stream = ImapStream::Tls(tls);
                Ok(())
            }
            ImapStream::Plain(reader) => {
                // Reject any buffered plaintext bytes injected before TLS handshake (CVE-2011-0411).
                if !reader.buffer().is_empty() {
                    return Err(ImapError::TlsError(
                        "unexpected trailing plaintext bytes buffered after STARTTLS OK".into(),
                    ));
                }
                let tcp = reader.into_inner();
                let tls_stream = upgrade_tls(tcp, host, verification, self.limits.connect_timeout).await?;
                self.stream = ImapStream::Tls(Box::new(BufReader::new(tls_stream)));
                Ok(())
            }
            ImapStream::Closed => Err(ImapError::ConnectionFailed(
                "cannot upgrade closed stream with STARTTLS".into(),
            )),
        }
    }

    pub(crate) fn is_broken(&self) -> bool {
        self.broken
    }
    fn begin(&mut self) -> Result<()> {
        if self.broken {
            self.stream = ImapStream::Closed;
            return Err(ImapError::ConnectionFailed("session closed".into()));
        }
        self.broken = true;
        self.nodes = NodeBudget::new(self.limits.max_response_nodes);
        self.search_ids.clear();
        self.latest_exists = None;
        Ok(())
    }
    fn finish<T>(&mut self, result: Result<T>) -> Result<T> {
        self.broken = !matches!(
            result,
            Ok(_)
                | Err(ImapError::ServerError {
                    status: ResponseStatus::No | ResponseStatus::Bad,
                    ..
                })
        );
        if self.broken {
            self.stream = ImapStream::Closed;
        }
        result
    }
    fn next_tag(&mut self) -> String {
        self.tag_counter += 1;
        format!("A{:016x}{:04}", self.prefix, self.tag_counter)
    }

    /// Authenticates with RFC 3501 `LOGIN <username> <password>`.
    ///
    /// Refuses plaintext transmission over an unencrypted connection unless
    /// `allow_unsafe_plaintext_auth` was explicitly opted into, and refuses `LOGIN` if the
    /// server advertised `LOGINDISABLED`.
    pub async fn login(&mut self, username: &str, password: &str) -> Result<()> {
        if !self.stream.is_encrypted() && !self.allow_unsafe_plaintext_auth {
            return Err(ImapError::PlaintextAuthRefused);
        }
        if !self.stream.is_encrypted()
            && self
                .capabilities
                .iter()
                .any(|c| c.eq_ignore_ascii_case("LOGINDISABLED"))
        {
            return Err(ImapError::AuthFailed(
                "server advertised LOGINDISABLED over plaintext connection".into(),
            ));
        }

        let user_arg = encode_imap_string(username)?;
        let pass_arg = encode_imap_string(password)?;
        self.authenticated_caps = false;
        self.execute("LOGIN", &[user_arg, pass_arg], true)
            .await
            .map_err(|e| match e {
                ImapError::Timeout(_) | ImapError::LimitExceeded { .. } | ImapError::Io(_) => e,
                _ => ImapError::AuthFailed("LOGIN failed".into()),
            })?;
        Ok(())
    }

    /// Authenticates with SASL `AUTHENTICATE XOAUTH2` (RFC 7628 / Google XOAUTH2 format).
    ///
    /// Refuses plaintext transmission over an unencrypted connection unless
    /// `allow_unsafe_plaintext_auth` was explicitly enabled.
    pub async fn authenticate_xoauth2(&mut self, username: &str, token: &str) -> Result<()> {
        self.begin()?;
        let result = tokio::time::timeout(
            self.limits.command_timeout,
            self.authenticate_inner(username, token),
        )
        .await
        .unwrap_or(Err(ImapError::Timeout("authenticate_xoauth2")));
        self.finish(result).map_err(|e| match e {
            ImapError::Timeout(_)
            | ImapError::LimitExceeded { .. }
            | ImapError::Io(_)
            | ImapError::PlaintextAuthRefused
            | ImapError::CommandInjection(_) => e,
            _ => ImapError::AuthFailed("AUTHENTICATE failed".into()),
        })
    }

    async fn authenticate_inner(&mut self, username: &str, token: &str) -> Result<()> {
        if !self.stream.is_encrypted() && !self.allow_unsafe_plaintext_auth {
            return Err(ImapError::PlaintextAuthRefused);
        }
        if username.bytes().any(|b| matches!(b, 0 | 1 | b'\r' | b'\n'))
            || token.bytes().any(|b| matches!(b, 0 | 1 | b'\r' | b'\n'))
        {
            return Err(ImapError::CommandInjection(
                "control characters are forbidden in XOAUTH2 credentials".into(),
            ));
        }
        self.authenticated_caps = false;
        let raw_sasl = format!("user={username}\x01auth=Bearer {token}\x01\x01");
        let encoded = BASE64_STANDARD.encode(raw_sasl.as_bytes());
        let tag = self.next_tag();
        let line = format!("{tag} AUTHENTICATE XOAUTH2 {encoded}\r\n");

        if self.debug {
            tracing::debug!(tag = %tag, "IMAP >> {tag} AUTHENTICATE XOAUTH2 [REDACTED]");
        }

        let timeout = self.limits.command_timeout;
        tokio::time::timeout(timeout, async {
            self.stream.write_all(line.as_bytes()).await?;
            self.stream.flush().await?;
            Ok::<(), std::io::Error>(())
        })
        .await
        .map_err(|_| ImapError::Timeout("authenticate_xoauth2"))??;

        let mut budget = self.limits.max_response_bytes;
        let mut lines_read = 0usize;
        loop {
            lines_read += 1;
            if lines_read > self.limits.max_response_lines {
                return Err(ImapError::LimitExceeded {
                    limit: "max_response_lines",
                    max: self.limits.max_response_lines,
                });
            }
            let resp = self.read_one_line_with_budget(timeout, &mut budget).await?;
            self.observe(&resp);
            match resp {
                ResponseLine::Continuation(_challenge) => {
                    // Per XOAUTH2 spec, acknowledge server error challenge with empty line so
                    // server sends the tagged NO response.
                    tokio::time::timeout(timeout, async {
                        self.stream.write_all(b"\r\n").await?;
                        self.stream.flush().await?;
                        Ok::<(), std::io::Error>(())
                    })
                    .await
                    .map_err(|_| ImapError::Timeout("authenticate_xoauth2"))??;
                }
                ResponseLine::Untagged { .. } => continue,
                ResponseLine::Tagged {
                    tag: resp_tag,
                    status,
                    text,
                    ..
                } if resp_tag == tag => {
                    return match status {
                        ResponseStatus::Ok => Ok(()),
                        _ => Err(ImapError::AuthFailed(text)),
                    };
                }
                ResponseLine::Tagged { .. } => {
                    return Err(ImapError::BadResponse(
                        "mismatched tag during AUTHENTICATE XOAUTH2".into(),
                    ));
                }
            }
        }
    }

    /// Sends `CAPABILITY` and returns the list of capability tokens.
    pub async fn capability(&mut self) -> Result<Vec<String>> {
        let untagged = self.execute("CAPABILITY", &[], false).await?;
        let mut caps = Vec::new();
        for line in untagged {
            if let ResponseLine::Untagged { tokens, .. } = line
                && tokens
                    .first()
                    .and_then(ImapValue::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("CAPABILITY"))
            {
                for tok in &tokens {
                    if let Some(s) = tok.as_str() {
                        caps.push(s.to_owned());
                    }
                }
            }
        }
        self.authenticated_caps = true;
        self.capabilities = caps.clone();
        Ok(caps)
    }

    fn response_metadata(&mut self, code: &str) {
        let mut words = code.split_whitespace();
        match words.next().unwrap_or_default().to_ascii_uppercase().as_str() {
            "CAPABILITY" => {
                self.capabilities = words.map(str::to_owned).collect();
                self.authenticated_caps = true;
            }
            "COPYUID" | "APPENDUID" => {
                let nums: Vec<_> = words.take(4).map(str::parse::<u32>).collect();
                self.destination = match nums.as_slice() {
                    [Ok(v), Ok(src), Ok(dst)] => Some((*v, *src, *dst)),
                    [Ok(v), Ok(dst)] => Some((*v, 0, *dst)),
                    _ => None,
                };
            }
            _ => {}
        }
    }

    fn observe(&mut self, line: &ResponseLine) {
        match line {
            ResponseLine::Tagged { code: Some(code), .. } => self.response_metadata(code),
            ResponseLine::Untagged { raw_text, .. } => {
                if raw_text
                    .split_whitespace()
                    .next()
                    .is_some_and(|s| s.eq_ignore_ascii_case("CAPABILITY"))
                {
                    self.response_metadata(raw_text);
                } else if let Some((_, rest)) = raw_text.split_once(' ')
                    && let (Some(code), _) = split_response_code(rest.trim())
                {
                    self.response_metadata(&code);
                }
            }
            _ => {}
        }
    }

    /// Sends `NOOP` to check liveness.
    pub async fn noop(&mut self) -> Result<()> {
        self.execute("NOOP", &[], false).await?;
        Ok(())
    }

    /// Sends `LOGOUT` to close the IMAP session gracefully.
    pub async fn logout(&mut self) -> Result<()> {
        let _ = self.execute("LOGOUT", &[], false).await;
        self.uid_cache = None;
        Ok(())
    }

    /// Sends RFC 2971 `ID` with optional key/value pairs and returns the server's ID pairs.
    pub async fn id(&mut self, pairs: Option<&[(String, String)]>) -> Result<BTreeMap<String, String>> {
        let args = match pairs {
            None | Some([]) => vec![EncodedArg::Atom("NIL".into())],
            Some(list) => {
                let mut inner = Vec::with_capacity(list.len() * 2 + 2);
                let mut rendered = String::from("(");
                for (idx, (k, v)) in list.iter().enumerate() {
                    if idx > 0 {
                        rendered.push(' ');
                    }
                    let ek = encode_imap_string(k)?;
                    let ev = encode_imap_string(v)?;
                    match (ek, ev) {
                        (EncodedArg::Quoted(qk), EncodedArg::Quoted(qv)) => {
                            rendered.push_str(&qk);
                            rendered.push(' ');
                            rendered.push_str(&qv);
                        }
                        _ => {
                            return Err(ImapError::CommandInjection(
                                "ID keys and values must be printable ASCII".into(),
                            ));
                        }
                    }
                }
                rendered.push(')');
                inner.push(EncodedArg::Atom(rendered));
                inner
            }
        };

        let untagged = self.execute("ID", &args, false).await?;
        let mut out = BTreeMap::new();
        for line in untagged {
            if let ResponseLine::Untagged { tokens, .. } = line
                && tokens
                    .first()
                    .and_then(ImapValue::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("ID"))
                && let Some(list) = tokens.get(1).and_then(ImapValue::as_list)
            {
                let mut i = 0;
                while i + 1 < list.len() {
                    if let (Some(k), Some(v)) = (list[i].to_string_lossy(), list[i + 1].to_string_lossy()) {
                        out.insert(k, v);
                    }
                    i += 2;
                }
            }
        }
        Ok(out)
    }

    /// Sends RFC 2087 `GETQUOTA <quota_root>`.
    pub async fn get_quota(&mut self, quota_root: &str) -> Result<QuotaInfo> {
        let arg = encode_imap_string(quota_root)?;
        let untagged = self.execute("GETQUOTA", &[arg], false).await?;
        Ok(parse_quota_responses(&untagged))
    }

    /// Sends RFC 2087 `GETQUOTAROOT <mailbox>`.
    pub async fn get_quota_root(&mut self, mailbox: &str) -> Result<QuotaInfo> {
        let arg = encode_imap_string(mailbox)?;
        let untagged = self.execute("GETQUOTAROOT", &[arg], false).await?;
        Ok(parse_quota_responses(&untagged))
    }

    /// Sends RFC 3501 `LIST <reference> <pattern>`.
    pub async fn list(&mut self, reference: &str, pattern: &str) -> Result<Vec<ListEntry>> {
        let ref_arg = encode_imap_string(reference)?;
        let pat_arg = encode_imap_string(pattern)?;
        let untagged = self.execute("LIST", &[ref_arg, pat_arg], false).await?;
        let mut entries = Vec::new();
        for line in untagged {
            if let ResponseLine::Untagged { tokens, .. } = line
                && tokens
                    .first()
                    .and_then(ImapValue::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("LIST"))
                && tokens.len() >= 4
            {
                let flags = tokens[1]
                    .as_list()
                    .map(|l| {
                        l.iter()
                            .filter_map(ImapValue::to_string_lossy)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let delimiter = match &tokens[2] {
                    ImapValue::Nil => None,
                    other => other.to_string_lossy(),
                };
                if let Some(path) = tokens[3].to_string_lossy() {
                    entries.push(ListEntry {
                        path,
                        delimiter,
                        flags,
                    });
                }
            }
        }
        Ok(entries)
    }

    /// Sends `SELECT <folder>` (read-write) and clears the UID cache.
    pub async fn select(&mut self, folder: &str) -> Result<MailboxSelectInfo> {
        self.selected = None;
        self.uid_cache = None;
        self.select_or_examine("SELECT", folder, false).await
    }

    /// Sends `EXAMINE <folder>` (read-only).
    pub async fn examine(&mut self, folder: &str) -> Result<MailboxSelectInfo> {
        self.selected = None;
        self.uid_cache = None;
        self.select_or_examine("EXAMINE", folder, true).await
    }

    async fn select_or_examine(
        &mut self,
        cmd: &str,
        folder: &str,
        read_only: bool,
    ) -> Result<MailboxSelectInfo> {
        let arg = encode_imap_string(folder)?;
        let untagged = self.execute(cmd, &[arg], false).await?;
        let mut info = MailboxSelectInfo {
            read_only,
            ..MailboxSelectInfo::default()
        };
        for line in untagged {
            if let ResponseLine::Untagged { tokens, raw_text } = line {
                if tokens
                    .first()
                    .and_then(ImapValue::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("FLAGS"))
                    && let Some(list) = tokens.get(1).and_then(ImapValue::as_list)
                {
                    info.flags = list.iter().filter_map(ImapValue::to_string_lossy).collect();
                } else if tokens.len() >= 2
                    && let Some(num) = tokens[0].as_u32()
                    && let Some(kw) = tokens[1].as_str()
                {
                    match kw.to_ascii_uppercase().as_str() {
                        "EXISTS" => info.exists = num,
                        "RECENT" => info.recent = num,
                        _ => {}
                    }
                } else if tokens
                    .first()
                    .and_then(ImapValue::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("OK"))
                {
                    let after_ok = raw_text.trim_start_matches("OK").trim();
                    let (code, _) = split_response_code(after_ok);
                    if let Some(code_str) = code {
                        let mut parts = code_str.split_whitespace();
                        if let (Some(k), Some(v)) = (parts.next(), parts.next())
                            && let Ok(n) = v.parse::<u32>()
                        {
                            match k.to_ascii_uppercase().as_str() {
                                "UIDVALIDITY" => info.uidvalidity = n,
                                "UIDNEXT" => info.uidnext = n,
                                "UNSEEN" => info.unseen = Some(n),
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
        if !read_only {
            self.selected = Some((folder.to_owned(), info.uidvalidity));
        }
        Ok(info)
    }

    /// Sends `STATUS <folder> (MESSAGES UNSEEN RECENT UIDNEXT UIDVALIDITY)`.
    pub async fn status(&mut self, folder: &str) -> Result<FolderStatus> {
        let arg = encode_imap_string(folder)?;
        let items = EncodedArg::Atom("(MESSAGES UNSEEN RECENT UIDNEXT UIDVALIDITY)".into());
        let untagged = self.execute("STATUS", &[arg, items], false).await?;
        let mut st = FolderStatus::default();
        for line in untagged {
            if let ResponseLine::Untagged { tokens, .. } = line
                && tokens
                    .first()
                    .and_then(ImapValue::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("STATUS"))
                && let Some(list) = tokens.get(2).and_then(ImapValue::as_list)
            {
                let mut i = 0;
                while i + 1 < list.len() {
                    if let (Some(k), Some(v)) = (list[i].as_str(), list[i + 1].as_u32()) {
                        match k.to_ascii_uppercase().as_str() {
                            "MESSAGES" => st.messages = v,
                            "RECENT" => st.recent = v,
                            "UNSEEN" => st.unseen = v,
                            "UIDNEXT" => st.uidnext = v,
                            "UIDVALIDITY" => st.uidvalidity = v,
                            _ => {}
                        }
                    }
                    i += 2;
                }
            }
        }
        Ok(st)
    }

    /// Sends `CREATE <folder>`.
    pub async fn create_folder(&mut self, folder: &str) -> Result<()> {
        let arg = encode_imap_string(folder)?;
        self.execute("CREATE", &[arg], false).await?;
        Ok(())
    }

    /// Sends `RENAME <old_folder> <new_folder>`.
    pub async fn rename_folder(&mut self, old_folder: &str, new_folder: &str) -> Result<()> {
        let a1 = encode_imap_string(old_folder)?;
        let a2 = encode_imap_string(new_folder)?;
        self.execute("RENAME", &[a1, a2], false).await?;
        Ok(())
    }

    /// Sends `DELETE <folder>`.
    pub async fn delete_folder(&mut self, folder: &str) -> Result<()> {
        let arg = encode_imap_string(folder)?;
        self.execute("DELETE", &[arg], false).await?;
        Ok(())
    }

    /// Sends `SUBSCRIBE <folder>`.
    pub async fn subscribe_folder(&mut self, folder: &str) -> Result<()> {
        let arg = encode_imap_string(folder)?;
        self.execute("SUBSCRIBE", &[arg], false).await?;
        Ok(())
    }

    /// Sends `UNSUBSCRIBE <folder>`.
    pub async fn unsubscribe_folder(&mut self, folder: &str) -> Result<()> {
        let arg = encode_imap_string(folder)?;
        self.execute("UNSUBSCRIBE", &[arg], false).await?;
        Ok(())
    }

    /// Sends `[UID ]SEARCH <args...>` and returns matching message IDs.
    pub async fn search(&mut self, args: &[EncodedArg], sequence: SequenceType) -> Result<Vec<u32>> {
        let cmd = match sequence {
            SequenceType::Uid => "UID SEARCH",
            SequenceType::Msgn => "SEARCH",
        };
        self.execute(cmd, args, false).await?;
        Ok(std::mem::take(&mut self.search_ids))
    }

    /// Sends `[UID ]FETCH <seq_set> (<items...>)` and parses every returned `* <msgn> FETCH (...)`.
    pub async fn fetch(
        &mut self,
        seq_set: &str,
        items: &[&str],
        sequence: SequenceType,
    ) -> Result<Vec<FetchedItem>> {
        validate_sequence_set(seq_set)?;
        if items.is_empty() {
            return Ok(Vec::new());
        }
        for item in items {
            validate_fetch_item(item)?;
        }
        let item_list = format!("({})", items.join(" "));
        let cmd = match sequence {
            SequenceType::Uid => "UID FETCH",
            SequenceType::Msgn => "FETCH",
        };
        let untagged = self
            .execute(
                cmd,
                &[EncodedArg::Atom(seq_set.to_owned()), EncodedArg::Atom(item_list)],
                false,
            )
            .await?;

        let mut out: Vec<FetchedItem> = Vec::new();
        let mut positions = BTreeMap::new();
        for line in untagged {
            if let ResponseLine::Untagged { tokens, .. } = line
                && tokens.len() >= 3
                && let Some(msgn) = tokens[0].as_u32()
                && tokens[1]
                    .as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("FETCH"))
                && let Some(kv_list) = tokens[2].as_list()
            {
                let item = parse_fetch_item(msgn, kv_list, &self.limits)?;
                let key = match sequence {
                    SequenceType::Uid => {
                        let Some(uid) = item.uid else { continue };
                        uid
                    }
                    SequenceType::Msgn => msgn,
                };
                let idx = *positions.entry(key).or_insert_with(|| {
                    out.push(FetchedItem::default());
                    out.len() - 1
                });
                let prev = &mut out[idx];
                prev.msgn = msgn;
                prev.uid = item.uid.or(prev.uid);
                prev.size = item.size.or(prev.size);
                if item.flags.is_some() {
                    prev.flags = item.flags;
                }
                if item.header.is_some() {
                    prev.header = item.header;
                }
                if item.body.is_some() {
                    prev.body = item.body;
                }
                if item.bodystructure.is_some() {
                    prev.bodystructure = item.bodystructure;
                }
                prev.extra.extend(item.extra);
            }
        }
        Ok(out)
    }

    /// Fetches and parses a message's bounded RFC 3501 `BODYSTRUCTURE`.
    pub async fn fetch_bodystructure(&mut self, id: u32, sequence: SequenceType) -> Result<BodyStructure> {
        let seq = id.to_string();
        let items = self.fetch(&seq, &["BODYSTRUCTURE"], sequence).await?;
        items
            .into_iter()
            .find_map(|item| item.bodystructure)
            .ok_or_else(|| ImapError::MessageNotFound(format!("BODYSTRUCTURE not found for {id}")))
    }

    /// Streams a fetched body section (e.g., `"TEXT"` or `"1.2"`) into `writer` with a hard
    /// `max_bytes` cap using `BODY.PEEK[<section>]` so `\Seen` is not mutated.
    /// Discard any partial output if the server does not complete the requested FETCH.
    pub async fn fetch_body_to_writer<W: AsyncWrite + Unpin>(
        &mut self,
        id: u32,
        section: &str,
        sequence: SequenceType,
        writer: &mut W,
        max_bytes: usize,
    ) -> Result<usize> {
        if !section
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return Err(ImapError::CommandInjection(format!(
                "invalid BODY section specifier `{section}`"
            )));
        }
        self.begin()?;
        let tag = self.next_tag();
        let prefix = if sequence == SequenceType::Uid { "UID " } else { "" };
        let command = format!("{tag} {prefix}FETCH {id} (UID BODY.PEEK[{section}])\r\n");
        let mut target = Download {
            writer,
            limit: max_bytes,
            written: None,
            section: format!("BODY[{}]", section.to_ascii_uppercase()),
        };
        let result = tokio::time::timeout(self.limits.command_timeout, async {
            self.stream.write_all(command.as_bytes()).await?;
            self.stream.flush().await?;
            let mut budget = self.limits.max_response_bytes;
            for _ in 0..self.limits.max_response_lines {
                let frame = self
                    .stream
                    .read_frame(&self.limits, &mut budget, &mut self.search_ids, Some(&mut target))
                    .await?
                    .ok_or_else(|| ImapError::BadResponse("incomplete FETCH".into()))?;
                match parse_command_frame(&frame, self.limits.max_paren_depth, &mut self.nodes)? {
                    ResponseLine::Untagged { tokens, .. } => {
                        // The UID may follow the literal. Validate the complete
                        // envelope before accepting the streamed section.
                        let streamed = !frame.literals.is_empty();
                        let fields = tokens.get(2).and_then(ImapValue::as_list).unwrap_or_default();
                        let mut number = match sequence {
                            SequenceType::Uid => None,
                            SequenceType::Msgn => tokens.first().and_then(ImapValue::as_u32),
                        };
                        let mut body = None;
                        for pair in fields.as_chunks::<2>().0 {
                            let key = pair[0].as_str().unwrap_or_default().to_ascii_uppercase();
                            if key == "UID" && sequence == SequenceType::Uid {
                                number = pair[1].as_u32();
                            }
                            if key.replace("BODY.PEEK[", "BODY[") == target.section {
                                body = pair[1].as_bytes();
                            }
                        }
                        if body.is_none() && !streamed {
                            continue;
                        }
                        if number != Some(id)
                            || body.is_none()
                            || !tokens
                                .get(1)
                                .and_then(ImapValue::as_str)
                                .is_some_and(|s| s.eq_ignore_ascii_case("FETCH"))
                        {
                            return Err(ImapError::BadResponse("unexpected FETCH item".into()));
                        }
                        if !streamed && let Some(data) = body {
                            if target.written.is_some() {
                                return Err(ImapError::BadResponse("duplicate FETCH item".into()));
                            }
                            if data.len() > target.limit {
                                return Err(ImapError::LimitExceeded {
                                    limit: "max_attachment_bytes",
                                    max: target.limit,
                                });
                            }
                            target.writer.write_all(data).await?;
                            target.written = Some(data.len());
                        }
                    }
                    ResponseLine::Tagged {
                        tag: got,
                        status,
                        text,
                        ..
                    } if got == tag => {
                        if status != ResponseStatus::Ok {
                            return Err(ImapError::ServerError {
                                status,
                                message: text,
                            });
                        }
                        target.writer.flush().await?;
                        return target
                            .written
                            .ok_or_else(|| ImapError::MessageNotFound("section missing".into()));
                    }
                    _ => return Err(ImapError::BadResponse("unexpected FETCH response".into())),
                }
            }
            Err(ImapError::LimitExceeded {
                limit: "max_response_lines",
                max: self.limits.max_response_lines,
            })
        })
        .await
        .unwrap_or(Err(ImapError::Timeout("fetch_body_to_writer")));
        self.finish(result)
    }

    /// Returns the `msgn -> uid` mapping for the selected folder (cached when `uid_cache` is
    /// enabled).
    ///
    /// Uses RFC 3501 `FETCH 1:* (UID)` so sequence numbers map cleanly to UIDs even when
    /// `msgn != uid`.
    pub async fn uid_map(&mut self) -> Result<BTreeMap<u32, u32>> {
        if self.uid_cache_enabled
            && let Some(ref cached) = self.uid_cache
        {
            return Ok(cached.clone());
        }
        let fetched = self.fetch("1:*", &["UID"], SequenceType::Msgn).await?;
        let mut map = BTreeMap::new();
        for item in fetched {
            if let Some(uid) = item.uid {
                map.insert(item.msgn, uid);
            }
        }
        if self.uid_cache_enabled {
            self.uid_cache = Some(map.clone());
        }
        Ok(map)
    }

    /// Resolves a message sequence number to its UID.
    pub async fn get_uid(&mut self, msgn: u32) -> Result<u32> {
        let map = self.uid_map().await?;
        if let Some(&uid) = map.get(&msgn) {
            return Ok(uid);
        }
        if self.uid_cache_enabled {
            self.uid_cache = None;
            let fresh = self.uid_map().await?;
            if let Some(&uid) = fresh.get(&msgn) {
                return Ok(uid);
            }
        }
        Err(ImapError::MessageNotFound(format!(
            "UID not found for message number {msgn}"
        )))
    }

    /// Resolves a UID to its message sequence number.
    pub async fn get_msgn(&mut self, uid: u32) -> Result<u32> {
        let map = self.uid_map().await?;
        if let Some((&msgn, _)) = map.iter().find(|&(_, &u)| u == uid) {
            return Ok(msgn);
        }
        if self.uid_cache_enabled {
            self.uid_cache = None;
            let fresh = self.uid_map().await?;
            if let Some((&msgn, _)) = fresh.iter().find(|&(_, &u)| u == uid) {
                return Ok(msgn);
            }
        }
        Err(ImapError::MessageNotFound(format!(
            "message number not found for UID {uid}"
        )))
    }

    /// Sends `[UID ]STORE <seq_set> (+|-)FLAGS[.SILENT] (<flags...>)`.
    pub async fn store(
        &mut self,
        seq_set: &str,
        flags: &[String],
        add: bool,
        silent: bool,
        sequence: SequenceType,
    ) -> Result<()> {
        validate_sequence_set(seq_set)?;
        let mut validated = Vec::with_capacity(flags.len());
        for flag in flags {
            validated.push(validate_flag(flag)?);
        }
        let op = match (add, silent) {
            (true, true) => "+FLAGS.SILENT",
            (true, false) => "+FLAGS",
            (false, true) => "-FLAGS.SILENT",
            (false, false) => "-FLAGS",
        };
        let flag_list = format!("({})", validated.join(" "));
        let cmd = match sequence {
            SequenceType::Uid => "UID STORE",
            SequenceType::Msgn => "STORE",
        };
        self.execute(
            cmd,
            &[
                EncodedArg::Atom(seq_set.to_owned()),
                EncodedArg::Atom(op.to_owned()),
                EncodedArg::Atom(flag_list),
            ],
            false,
        )
        .await?;
        Ok(())
    }

    /// Sends `[UID ]COPY <seq_set> <destination>`.
    pub async fn copy(&mut self, seq_set: &str, destination: &str, sequence: SequenceType) -> Result<()> {
        validate_sequence_set(seq_set)?;
        self.destination = None;
        let dest_arg = encode_imap_string(destination)?;
        let cmd = match sequence {
            SequenceType::Uid => "UID COPY",
            SequenceType::Msgn => "COPY",
        };
        self.execute(cmd, &[EncodedArg::Atom(seq_set.to_owned()), dest_arg], false)
            .await?;
        Ok(())
    }

    /// Moves messages using RFC 6851 `[UID ]MOVE`, falling back to `COPY` + `STORE \Deleted` +
    /// scoped `UID EXPUNGE` for UIDs on UIDPLUS servers if the server rejects `MOVE` with `NO`/`BAD`.
    pub async fn move_messages(
        &mut self,
        seq_set: &str,
        destination: &str,
        sequence: SequenceType,
    ) -> Result<Removal> {
        validate_sequence_set(seq_set)?;
        self.destination = None;
        let dest_arg = encode_imap_string(destination)?;
        let cmd = match sequence {
            SequenceType::Uid => "UID MOVE",
            SequenceType::Msgn => "MOVE",
        };
        match self
            .execute(cmd, &[EncodedArg::Atom(seq_set.to_owned()), dest_arg], false)
            .await
        {
            Ok(_) => {
                self.uid_cache = None;
                Ok(Removal::Removed)
            }
            Err(ImapError::ServerError {
                status: ResponseStatus::Bad | ResponseStatus::No,
                ..
            }) => {
                self.copy(seq_set, destination, sequence).await?;
                self.store(seq_set, &["\\Deleted".into()], true, true, sequence)
                    .await?;
                if sequence == SequenceType::Uid {
                    return self.expunge_uid(seq_set).await;
                }
                Ok(Removal::Flagged)
            }
            Err(other) => Err(other),
        }
    }

    pub(crate) async fn expunge_uid(&mut self, set: &str) -> Result<Removal> {
        if !self.authenticated_caps {
            self.capability().await?;
        }
        if self
            .capabilities
            .iter()
            .any(|c| c.eq_ignore_ascii_case("UIDPLUS"))
        {
            self.execute("UID EXPUNGE", &[EncodedArg::Atom(set.to_owned())], false)
                .await?;
            self.uid_cache = None;
            return Ok(Removal::Removed);
        }
        self.uid_cache = None;
        Ok(Removal::Flagged)
    }
    /// Sends `EXPUNGE` and clears the UID cache.
    pub async fn expunge(&mut self) -> Result<()> {
        self.execute("EXPUNGE", &[], false).await?;
        self.uid_cache = None;
        Ok(())
    }

    /// Sends `APPEND <folder> [(<flags>)] ["<internal_date>"] {<len>}\r\n<raw_message>`.
    pub async fn append(
        &mut self,
        folder: &str,
        raw_message: &[u8],
        flags: Option<&[String]>,
        internal_date: Option<&str>,
    ) -> Result<Option<(u32, u32)>> {
        self.destination = None;
        if raw_message.len() > self.limits.max_literal_bytes {
            return Err(ImapError::LimitExceeded {
                limit: "max_literal_bytes",
                max: self.limits.max_literal_bytes,
            });
        }
        let mut args = vec![encode_imap_string(folder)?];
        if let Some(flag_list) = flags
            && !flag_list.is_empty()
        {
            let mut validated = Vec::with_capacity(flag_list.len());
            for f in flag_list {
                validated.push(validate_flag(f)?);
            }
            args.push(EncodedArg::Atom(format!("({})", validated.join(" "))));
        }
        if let Some(date) = internal_date
            && !date.trim().is_empty()
        {
            args.push(encode_imap_string(date)?);
        }
        args.push(encode_imap_literal(raw_message)?);
        self.execute("APPEND", &args, false).await?;
        Ok(self.destination.map(|(v, _, u)| (v, u)))
    }

    /// Enters RFC 2177 `IDLE`, waits up to `timeout` for untagged server notifications (calling
    /// `on_event` for each notification until it returns `false` or the timeout expires), then
    /// cleanly sends `DONE` and waits for the server's tagged `OK` within `limits.done_timeout`.
    pub async fn idle<F>(&mut self, timeout: Duration, mut on_event: F) -> Result<()>
    where
        F: FnMut(IdleNotification) -> bool,
    {
        if timeout.is_zero() || timeout > crate::limits::MAX_IDLE_TIMEOUT {
            return Err(ImapError::InvalidConfig(format!(
                "IDLE timeout must be between 1s and {}s",
                crate::limits::MAX_IDLE_TIMEOUT.as_secs()
            )));
        }

        self.begin()?;
        let result = self.idle_inner(timeout, &mut on_event).await;
        self.finish(result)
    }
    async fn idle_inner<F: FnMut(IdleNotification) -> bool>(
        &mut self,
        timeout: Duration,
        on_event: &mut F,
    ) -> Result<()> {
        let tag = self.next_tag();
        let cmd_line = format!("{tag} IDLE\r\n");
        let cmd_timeout = self.limits.command_timeout;
        tokio::time::timeout(cmd_timeout, async {
            self.stream.write_all(cmd_line.as_bytes()).await?;
            self.stream.flush().await?;
            Ok::<(), std::io::Error>(())
        })
        .await
        .map_err(|_| ImapError::Timeout("idle_start"))??;

        // Wait for `+ idling` continuation (buffering any untagged lines that arrive before `+`).
        let mut early_events = Vec::new();
        let mut lines_left = self.limits.max_response_lines;
        let start = tokio::time::Instant::now();
        let mut budget = self.limits.max_response_bytes;
        loop {
            lines_left = lines_left.checked_sub(1).ok_or(ImapError::LimitExceeded {
                limit: "max_response_lines",
                max: self.limits.max_response_lines,
            })?;
            let wait = cmd_timeout
                .checked_sub(start.elapsed())
                .ok_or(ImapError::Timeout("idle_start"))?;
            let line = self.read_one_line_with_budget(wait, &mut budget).await?;
            match line {
                ResponseLine::Continuation(_) => break,
                ResponseLine::Untagged { tokens, raw_text } => {
                    early_events.push(parse_idle_notification(&tokens, &raw_text));
                }
                ResponseLine::Tagged {
                    tag: got,
                    status,
                    text,
                    ..
                } => {
                    if got != tag {
                        return Err(ImapError::BadResponse("unexpected IDLE tag".into()));
                    }
                    return Err(ImapError::ServerError {
                        status,
                        message: text,
                    });
                }
            }
        }

        let mut keep_idling = true;
        for ev in early_events {
            if !on_event(ev) {
                keep_idling = false;
            }
        }

        if keep_idling {
            let deadline = tokio::time::Instant::now() + timeout;
            loop {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    break;
                }
                let remaining = deadline - now;
                lines_left = lines_left.checked_sub(1).ok_or(ImapError::LimitExceeded {
                    limit: "max_response_lines",
                    max: self.limits.max_response_lines,
                })?;
                // Only an empty socket can end the wait normally. Once a frame
                // starts, its entire contents must arrive before the deadline.
                let ready = tokio::time::timeout(remaining, async {
                    match &mut self.stream {
                        ImapStream::Plain(s) => s.fill_buf().await.map(|_| ()),
                        ImapStream::Tls(s) => s.fill_buf().await.map(|_| ()),
                        ImapStream::Closed => Err(std::io::ErrorKind::NotConnected.into()),
                    }
                })
                .await;
                let Ok(ready) = ready else { break };
                ready?;
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                match self.read_one_line_with_budget(remaining, &mut budget).await {
                    Ok(ResponseLine::Untagged { tokens, raw_text }) => {
                        let ev = parse_idle_notification(&tokens, &raw_text);
                        if !on_event(ev) {
                            break;
                        }
                    }
                    Ok(ResponseLine::Tagged {
                        tag: resp_tag,
                        status,
                        text,
                        ..
                    }) if resp_tag == tag => {
                        // Server terminated IDLE unilaterally.
                        return match status {
                            ResponseStatus::Ok => Ok(()),
                            _ => Err(ImapError::ServerError {
                                status,
                                message: text,
                            }),
                        };
                    }
                    Ok(_) => return Err(ImapError::BadResponse("unexpected IDLE response".into())),
                    Err(err) => return Err(err),
                }
            }
        }

        // Send DONE and wait for tagged OK within done_timeout.
        let done_timeout = self.limits.done_timeout;
        tokio::time::timeout(done_timeout, async {
            self.stream.write_all(b"DONE\r\n").await?;
            self.stream.flush().await?;
            Ok::<(), std::io::Error>(())
        })
        .await
        .map_err(|_| ImapError::Timeout("idle_done"))??;

        let done = tokio::time::Instant::now();
        loop {
            lines_left = lines_left.checked_sub(1).ok_or(ImapError::LimitExceeded {
                limit: "max_response_lines",
                max: self.limits.max_response_lines,
            })?;
            let wait = done_timeout
                .checked_sub(done.elapsed())
                .ok_or(ImapError::Timeout("idle_done"))?;
            let resp = self.read_one_line_with_budget(wait, &mut budget).await?;
            match resp {
                ResponseLine::Untagged { tokens, raw_text } => {
                    on_event(parse_idle_notification(&tokens, &raw_text));
                    continue;
                }
                ResponseLine::Continuation(_) => continue,
                ResponseLine::Tagged {
                    tag: resp_tag,
                    status,
                    text,
                    ..
                } if resp_tag == tag => {
                    return match status {
                        ResponseStatus::Ok => Ok(()),
                        _ => Err(ImapError::ServerError {
                            status,
                            message: text,
                        }),
                    };
                }
                ResponseLine::Tagged { .. } => {
                    return Err(ImapError::BadResponse(
                        "unexpected tag while waiting for IDLE DONE completion".into(),
                    ));
                }
            }
        }
    }

    async fn execute(
        &mut self,
        command: &str,
        args: &[EncodedArg],
        redact_log: bool,
    ) -> Result<Vec<ResponseLine>> {
        self.begin()?;
        let result = tokio::time::timeout(
            self.limits.command_timeout,
            self.execute_inner(command, args, redact_log),
        )
        .await
        .unwrap_or(Err(ImapError::Timeout("command")));
        self.finish(result)
    }

    async fn execute_inner(
        &mut self,
        command: &str,
        args: &[EncodedArg],
        redact_log: bool,
    ) -> Result<Vec<ResponseLine>> {
        let tag = self.next_tag();
        let chunks = build_command_chunks(&tag, command, args)?;
        let timeout = self.limits.command_timeout;

        if self.debug {
            if redact_log {
                tracing::debug!(tag = %tag, command = %command, "IMAP >> {tag} {command} [REDACTED]");
            } else {
                tracing::debug!(tag = %tag, command = %command, "IMAP >> {tag} {command}");
            }
        }

        let mut budget = self.limits.max_response_bytes;
        let mut untagged = Vec::new();
        let mut lines_read = 0usize;

        for (idx, chunk) in chunks.iter().enumerate() {
            tokio::time::timeout(timeout, async {
                self.stream.write_all(chunk).await?;
                self.stream.flush().await?;
                Ok::<(), std::io::Error>(())
            })
            .await
            .map_err(|_| ImapError::Timeout("command_write"))??;

            // If more literal chunks remain, wait for server `+ ` continuation.
            if idx + 1 < chunks.len() {
                loop {
                    lines_read += 1;
                    if lines_read > self.limits.max_response_lines {
                        return Err(ImapError::LimitExceeded {
                            limit: "max_response_lines",
                            max: self.limits.max_response_lines,
                        });
                    }
                    let resp = self.read_one_line_with_budget(timeout, &mut budget).await?;
                    if matches!(
                        command,
                        "LOGIN" | "UID COPY" | "COPY" | "UID MOVE" | "MOVE" | "APPEND"
                    ) {
                        self.observe(&resp);
                    }
                    match resp {
                        ResponseLine::Continuation(_) => break,
                        ResponseLine::Untagged { ref tokens, .. } => {
                            if tokens
                                .get(1)
                                .and_then(ImapValue::as_str)
                                .is_some_and(|v| v.eq_ignore_ascii_case("EXISTS"))
                            {
                                self.latest_exists = tokens[0].as_u32();
                            }
                            untagged.push(resp);
                        }
                        ResponseLine::Tagged {
                            tag: resp_tag,
                            status,
                            text,
                            ..
                        } if resp_tag == tag => {
                            return Err(ImapError::ServerError {
                                status,
                                message: text,
                            });
                        }
                        ResponseLine::Tagged { .. } => {
                            return Err(ImapError::BadResponse(
                                "unexpected tagged line while waiting for literal continuation".into(),
                            ));
                        }
                    }
                }
            }
        }

        loop {
            lines_read += 1;
            if lines_read > self.limits.max_response_lines {
                return Err(ImapError::LimitExceeded {
                    limit: "max_response_lines",
                    max: self.limits.max_response_lines,
                });
            }
            let resp = self.read_one_line_with_budget(timeout, &mut budget).await?;
            if matches!(
                command,
                "LOGIN" | "UID COPY" | "COPY" | "UID MOVE" | "MOVE" | "APPEND"
            ) {
                self.observe(&resp);
            }
            match resp {
                ResponseLine::Untagged { ref tokens, .. } => {
                    if tokens
                        .get(1)
                        .and_then(ImapValue::as_str)
                        .is_some_and(|v| v.eq_ignore_ascii_case("EXISTS"))
                    {
                        self.latest_exists = tokens[0].as_u32();
                    }
                    untagged.push(resp);
                }
                ResponseLine::Continuation(_) => {
                    return Err(ImapError::BadResponse(
                        "unexpected continuation response from IMAP server".into(),
                    ));
                }
                ResponseLine::Tagged {
                    tag: resp_tag,
                    status,
                    text,
                    ..
                } if resp_tag == tag => {
                    return match status {
                        ResponseStatus::Ok => Ok(untagged),
                        _ => Err(ImapError::ServerError {
                            status,
                            message: text,
                        }),
                    };
                }
                ResponseLine::Tagged { .. } => {
                    return Err(ImapError::BadResponse(
                        "mismatched tag in IMAP server response".into(),
                    ));
                }
            }
        }
    }

    async fn read_one_line_with_timeout(&mut self, timeout: Duration) -> Result<ResponseLine> {
        let mut budget = self.limits.max_response_bytes;
        self.read_one_line_with_budget(timeout, &mut budget).await
    }

    async fn read_one_line_with_budget(
        &mut self,
        timeout: Duration,
        budget: &mut usize,
    ) -> Result<ResponseLine> {
        let frame = tokio::time::timeout(
            timeout,
            self.stream.read_frame(
                &self.limits,
                budget,
                &mut self.search_ids,
                None::<&mut Download<'_, tokio::io::Sink>>,
            ),
        )
        .await
        .map_err(|_| ImapError::Timeout("command_read"))??
        .ok_or_else(|| ImapError::ConnectionFailed("connection closed by IMAP server".into()))?;
        parse_command_frame(&frame, self.limits.max_paren_depth, &mut self.nodes)
    }
}

fn parse_idle_notification(tokens: &[ImapValue], raw_text: &str) -> IdleNotification {
    if tokens.len() >= 2
        && let Some(num) = tokens[0].as_u32()
        && let Some(kw) = tokens[1].as_str()
    {
        match kw.to_ascii_uppercase().as_str() {
            "EXISTS" => return IdleNotification::Exists(num),
            "RECENT" => return IdleNotification::Recent(num),
            "EXPUNGE" => return IdleNotification::Expunge(num),
            _ => {}
        }
    }
    IdleNotification::Other(raw_text.to_owned())
}

fn parse_fetch_item(msgn: u32, kv_list: &[ImapValue], limits: &ProtocolLimits) -> Result<FetchedItem> {
    let mut item = FetchedItem {
        msgn,
        ..FetchedItem::default()
    };
    let mut i = 0;
    while i + 1 < kv_list.len() {
        if let Some(key) = kv_list[i].as_str() {
            let upper = key.to_ascii_uppercase();
            let val = &kv_list[i + 1];
            match upper.as_str() {
                "UID" => item.uid = val.as_u32(),
                "RFC822.SIZE" => item.size = val.as_u64().and_then(|n| usize::try_from(n).ok()),
                "FLAGS" => {
                    if let Some(list) = val.as_list() {
                        item.flags = Some(list.iter().filter_map(ImapValue::to_string_lossy).collect());
                    }
                }
                "RFC822.HEADER" | "BODY[HEADER]" | "BODY.PEEK[HEADER]" => {
                    item.header = val.as_bytes().map(<[u8]>::to_vec);
                }
                "RFC822.TEXT" | "BODY[TEXT]" | "BODY.PEEK[TEXT]" => {
                    item.body = val.as_bytes().map(<[u8]>::to_vec);
                }
                "BODYSTRUCTURE" | "BODY" => {
                    item.bodystructure = Some(BodyStructure::parse_value(val, limits)?);
                }
                _ => {
                    item.extra.insert(upper, val.clone());
                }
            }
        }
        i += 2;
    }
    Ok(item)
}

fn parse_quota_responses(untagged: &[ResponseLine]) -> QuotaInfo {
    let mut info = QuotaInfo::default();
    for line in untagged {
        if let ResponseLine::Untagged { tokens, .. } = line
            && tokens
                .first()
                .and_then(ImapValue::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case("QUOTA"))
            && tokens.len() >= 3
        {
            if let Some(root) = tokens[1].to_string_lossy() {
                info.root = root;
            }
            if let Some(list) = tokens[2].as_list() {
                let mut i = 0;
                while i + 2 < list.len() {
                    if let (Some(name), Some(usage), Some(limit)) = (
                        list[i].to_string_lossy(),
                        list[i + 1].as_u64(),
                        list[i + 2].as_u64(),
                    ) {
                        info.resources.push(QuotaResource { name, usage, limit });
                    }
                    i += 3;
                }
            }
        }
    }
    info
}

fn extract_capability_from_greeting(raw_text: &str) -> Option<Vec<String>> {
    let after_status = raw_text
        .trim_start_matches("OK")
        .trim_start_matches("PREAUTH")
        .trim();
    let (code, _) = split_response_code(after_status);
    let code_str = code?;
    let mut parts = code_str.split_whitespace();
    if parts.next()?.eq_ignore_ascii_case("CAPABILITY") {
        let mut caps = vec!["CAPABILITY".to_owned()];
        caps.extend(parts.map(str::to_owned));
        return Some(caps);
    }
    None
}

fn validate_fetch_item(item: &str) -> Result<()> {
    if item.is_empty() {
        return Err(ImapError::CommandInjection("empty FETCH item".into()));
    }
    for b in item.bytes() {
        if !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'[' | b']' | b'<' | b'>' | b'-')) {
            return Err(ImapError::CommandInjection(format!(
                "invalid byte 0x{b:02x} in FETCH item"
            )));
        }
    }
    Ok(())
}

/// Upgrades a TCP connection to TLS 1.2 / 1.3 using `rustls`.
async fn upgrade_tls<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    host: &str,
    verification: &TlsVerification,
    timeout: Duration,
) -> Result<TlsStream<S>> {
    let tls_cfg = build_tls_client_config(verification)?;
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|_| ImapError::TlsError(format!("invalid TLS server name `{host}`")))?;
    tokio::time::timeout(timeout, connector.connect(server_name, stream))
        .await
        .map_err(|_| ImapError::Timeout("tls_handshake"))?
        .map_err(|e| ImapError::TlsError(e.to_string()))
}

#[allow(deprecated)]
fn build_tls_client_config(verification: &TlsVerification) -> Result<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| ImapError::TlsError(e.to_string()))?;

    match verification {
        TlsVerification::DefaultRoots => {
            let roots = RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            Ok(builder.with_root_certificates(roots).with_no_client_auth())
        }
        TlsVerification::CustomPemRoots(pem_blobs) => {
            let mut roots = RootCertStore::empty();
            for pem in pem_blobs {
                for cert_res in CertificateDer::pem_slice_iter(pem.as_slice()) {
                    let cert = cert_res
                        .map_err(|e| ImapError::TlsError(format!("invalid PEM root certificate: {e}")))?;
                    roots
                        .add(cert)
                        .map_err(|e| ImapError::TlsError(format!("failed to add root certificate: {e}")))?;
                }
            }
            if roots.is_empty() {
                return Err(ImapError::InvalidConfig(
                    "CustomPemRoots contained no valid certificates".into(),
                ));
            }
            Ok(builder.with_root_certificates(roots).with_no_client_auth())
        }
        TlsVerification::UnsafeSkipVerification => Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(UnsafeNoCertificateVerification))
            .with_no_client_auth()),
    }
}

/// Explicitly opt-in verifier used ONLY when the caller selects
/// [`TlsVerification::UnsafeSkipVerification`].
#[derive(Debug)]
struct UnsafeNoCertificateVerification;

impl ServerCertVerifier for UnsafeNoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Result for the original message after a move or delete.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Removal {
    /// The server completed MOVE or UID EXPUNGE.
    Removed,
    /// The source remains marked for deletion.
    Flagged,
}
