//! Fluent RFC 3501 IMAP search query builder matching `Webklex\PHPIMAP\Query\WhereQuery`.
//!
//! Every criterion is stored in a structured representation and encoded via [`crate::wire`]
//! (quoted strings or synchronizing literals, with atom and header-name validation), making
//! IMAP command injection impossible.

use time::Date;
use time::macros::format_description;

use crate::config::{Config, FetchMode, FetchOrder, SequenceType};
use crate::error::{ImapError, Result};
use crate::wire::{
    EncodedArg, encode_imap_string, validate_atom, validate_header_name, validate_sequence_set,
};

/// Allowed RFC 3501 search criteria keywords (matching PHP's `WhereQuery::$available_criteria`).
pub const AVAILABLE_CRITERIA: &[&str] = &[
    "OR",
    "AND",
    "ALL",
    "ANSWERED",
    "BCC",
    "BEFORE",
    "BODY",
    "CC",
    "DELETED",
    "FLAGGED",
    "FROM",
    "KEYWORD",
    "NEW",
    "NOT",
    "OLD",
    "ON",
    "RECENT",
    "SEEN",
    "SINCE",
    "SUBJECT",
    "TEXT",
    "TO",
    "UNANSWERED",
    "UNDELETED",
    "UNFLAGGED",
    "UNKEYWORD",
    "UNSEEN",
    "UID",
];

/// A single structured IMAP search clause.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SearchClause {
    /// Zero-argument criterion (`ALL`, `SEEN`, `UNSEEN`, `OR`, `AND`, `NOT`, etc.).
    Flag(String),
    /// String-valued criterion (`FROM`, `TO`, `CC`, `BCC`, `SUBJECT`, `TEXT`, `BODY`, `KEYWORD`, `UNKEYWORD`).
    String {
        /// Uppercase criterion keyword.
        keyword: String,
        /// Caller-provided match value (quoted or literal-encoded on the wire).
        value: String,
    },
    /// Date-valued criterion (`SINCE`, `BEFORE`, `ON`).
    Date {
        /// Uppercase criterion keyword (`SINCE`, `BEFORE`, `ON`).
        keyword: String,
        /// Formatted IMAP date string (default `d-M-Y`, e.g., `15-Dec-2026`).
        formatted: String,
        /// Whether to emit unquoted (`options.unescaped_search_dates` for `SINCE`/`BEFORE`).
        unescaped: bool,
    },
    /// UID single or comma-separated set (`UID 101` or `UID 101,102`).
    Uid(String),
    /// RFC 3501 `HEADER <field> <value>`.
    Header {
        /// Validated RFC 5322 header field name.
        name: String,
        /// Header search value.
        value: String,
    },
    /// Custom search tokens (validated against CR/LF/NUL injection).
    Custom(Vec<EncodedArg>),
}

/// Fluent IMAP search query builder matching `Webklex\PHPIMAP\Query\WhereQuery` and `Query`.
#[derive(Debug, Clone)]
pub struct WhereQuery {
    clauses: Vec<SearchClause>,
    date_format: String,
    unescaped_search_dates: bool,
    fetch_mode: FetchMode,
    fetch_body: bool,
    fetch_flags: bool,
    fetch_order: FetchOrder,
    sequence: SequenceType,
    limit: Option<usize>,
    page: usize,
    soft_fail: bool,
    extensions: Vec<String>,
    pending_error: Option<String>,
}

impl Default for WhereQuery {
    fn default() -> Self {
        Self::from_config(&Config::default())
    }
}

impl WhereQuery {
    /// Creates an empty query with default options.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a query initialized from [`Config`] defaults (`date_format`, `options.*`).
    #[must_use]
    pub fn from_config(config: &Config) -> Self {
        Self {
            clauses: Vec::new(),
            date_format: config.date_format.clone(),
            unescaped_search_dates: config.options.unescaped_search_dates,
            fetch_mode: config.options.fetch,
            fetch_body: config.options.fetch_body,
            fetch_flags: config.options.fetch_flags,
            fetch_order: config.options.fetch_order,
            sequence: config.options.sequence,
            limit: None,
            page: 1,
            soft_fail: config.options.soft_fail,
            extensions: Vec::new(),
            pending_error: None,
        }
    }

    /// Returns the accumulated structured clauses.
    #[must_use]
    pub fn clauses(&self) -> &[SearchClause] {
        &self.clauses
    }

    /// Adds a generic criterion matching PHP's `WhereQuery::where($criteria, $value)`.
    ///
    /// Supports any keyword in [`AVAILABLE_CRITERIA`] or a `"CUSTOM ..."` expression.
    pub fn try_where(mut self, criteria: &str, value: Option<&str>) -> Result<Self> {
        let trimmed = criteria.trim();
        if let Some(custom) = trimmed
            .strip_prefix("CUSTOM ")
            .or_else(|| trimmed.strip_prefix("custom "))
        {
            return self.try_where_custom(custom);
        }

        let upper = trimmed.to_ascii_uppercase();
        if !AVAILABLE_CRITERIA.contains(&upper.as_str()) {
            return Err(ImapError::InvalidQueryCriteria(format!(
                "unknown search criterion `{criteria}`"
            )));
        }

        match upper.as_str() {
            "SINCE" | "BEFORE" | "ON" => {
                let raw =
                    value.ok_or_else(|| ImapError::InvalidDate(format!("{upper} requires a date value")))?;
                let formatted = format_imap_date(raw, &self.date_format)?;
                let unescaped = self.unescaped_search_dates && matches!(upper.as_str(), "SINCE" | "BEFORE");
                self.clauses.push(SearchClause::Date {
                    keyword: upper,
                    formatted,
                    unescaped,
                });
            }
            "UID" => {
                let raw = value
                    .ok_or_else(|| ImapError::InvalidQueryCriteria("UID requires a sequence value".into()))?;
                validate_sequence_set(raw)?;
                self.clauses.push(SearchClause::Uid(raw.to_owned()));
            }
            "FROM" | "TO" | "CC" | "BCC" | "SUBJECT" | "TEXT" | "BODY" | "KEYWORD" | "UNKEYWORD" => {
                let raw = value.ok_or_else(|| {
                    ImapError::InvalidQueryCriteria(format!("{upper} requires a string value"))
                })?;
                // Validate no NUL bytes eagerly.
                let _ = encode_imap_string(raw)?;
                self.clauses.push(SearchClause::String {
                    keyword: upper,
                    value: raw.to_owned(),
                });
            }
            _ => {
                if let Some(v) = value {
                    let _ = encode_imap_string(v)?;
                    self.clauses.push(SearchClause::String {
                        keyword: upper,
                        value: v.to_owned(),
                    });
                } else {
                    self.clauses.push(SearchClause::Flag(upper));
                }
            }
        }
        Ok(self)
    }

    /// Adds a custom search clause, validating each whitespace-separated token so CR/LF/NUL
    /// cannot be injected onto the wire.
    ///
    /// PHP equivalent: `WhereQuery::where("CUSTOM ...")`.
    pub fn try_where_custom(mut self, expression: &str) -> Result<Self> {
        if expression.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
            return Err(ImapError::CommandInjection(
                "CR, LF, and NUL are forbidden in custom search expressions".into(),
            ));
        }
        let tokens: Vec<&str> = expression.split_whitespace().collect();
        if tokens.is_empty() {
            return Err(ImapError::InvalidQueryCriteria(
                "empty custom search expression".into(),
            ));
        }
        // Handle `HEADER <name> <value...>` cleanly as a structured Header clause.
        if tokens[0].eq_ignore_ascii_case("HEADER") && tokens.len() >= 3 {
            let hdr_name = validate_header_name(tokens[1])?;
            let hdr_val = tokens[2..].join(" ");
            let _ = encode_imap_string(&hdr_val)?;
            self.clauses.push(SearchClause::Header {
                name: hdr_name.to_owned(),
                value: hdr_val,
            });
            return Ok(self);
        }

        let mut encoded = Vec::with_capacity(tokens.len());
        for (idx, tok) in tokens.iter().enumerate() {
            if idx == 0 {
                validate_atom(tok)?;
                encoded.push(EncodedArg::Atom((*tok).to_owned()));
            } else if tok.bytes().all(|b| b.is_ascii_digit()) || validate_atom(tok).is_ok() {
                encoded.push(EncodedArg::Atom((*tok).to_owned()));
            } else {
                encoded.push(encode_imap_string(tok)?);
            }
        }
        self.clauses.push(SearchClause::Custom(encoded));
        Ok(self)
    }

    // -----------------------------------------------------------------------
    // Zero-argument flag criteria (and PHP short aliases)
    // -----------------------------------------------------------------------

    /// Matches all messages. PHP: `whereAll()` / `all()`.
    #[must_use]
    pub fn where_all(mut self) -> Self {
        self.clauses.push(SearchClause::Flag("ALL".into()));
        self
    }

    /// Short alias for [`Self::where_all`]. PHP: `all()`.
    #[must_use]
    pub fn all(self) -> Self {
        self.where_all()
    }

    /// Matches messages with `\Seen`. PHP: `whereSeen()` / `seen()`.
    #[must_use]
    pub fn where_seen(mut self) -> Self {
        self.clauses.push(SearchClause::Flag("SEEN".into()));
        self
    }

    /// Short alias for [`Self::where_seen`].
    #[must_use]
    pub fn seen(self) -> Self {
        self.where_seen()
    }

    /// Matches messages without `\Seen`. PHP: `whereUnseen()` / `unseen()`.
    #[must_use]
    pub fn where_unseen(mut self) -> Self {
        self.clauses.push(SearchClause::Flag("UNSEEN".into()));
        self
    }

    /// Short alias for [`Self::where_unseen`]. PHP: `unseen()`.
    #[must_use]
    pub fn unseen(self) -> Self {
        self.where_unseen()
    }

    /// Matches messages with `\Answered`. PHP: `whereAnswered()`.
    #[must_use]
    pub fn where_answered(mut self) -> Self {
        self.clauses.push(SearchClause::Flag("ANSWERED".into()));
        self
    }

    /// Matches messages without `\Answered`. PHP: `whereUnanswered()`.
    #[must_use]
    pub fn where_unanswered(mut self) -> Self {
        self.clauses.push(SearchClause::Flag("UNANSWERED".into()));
        self
    }

    /// Matches messages with `\Deleted`. PHP: `whereDeleted()`.
    #[must_use]
    pub fn where_deleted(mut self) -> Self {
        self.clauses.push(SearchClause::Flag("DELETED".into()));
        self
    }

    /// Matches messages without `\Deleted`. PHP: `whereUndeleted()`.
    #[must_use]
    pub fn where_undeleted(mut self) -> Self {
        self.clauses.push(SearchClause::Flag("UNDELETED".into()));
        self
    }

    /// Matches messages with `\Recent`. PHP: `whereRecent()`.
    #[must_use]
    pub fn where_recent(mut self) -> Self {
        self.clauses.push(SearchClause::Flag("RECENT".into()));
        self
    }

    /// Matches messages without `\Recent`. PHP: `whereOld()`.
    #[must_use]
    pub fn where_old(mut self) -> Self {
        self.clauses.push(SearchClause::Flag("OLD".into()));
        self
    }

    /// Matches messages with `\Recent` and without `\Seen`. PHP: `whereNew()`.
    #[must_use]
    pub fn where_new(mut self) -> Self {
        self.clauses.push(SearchClause::Flag("NEW".into()));
        self
    }

    /// Matches messages with `\Flagged`. PHP: `where('FLAGGED')` / `whereFlagged()`.
    #[must_use]
    pub fn where_flagged(mut self) -> Self {
        self.clauses.push(SearchClause::Flag("FLAGGED".into()));
        self
    }

    /// Matches messages without `\Flagged`. PHP: `whereUnflagged()`.
    #[must_use]
    pub fn where_unflagged(mut self) -> Self {
        self.clauses.push(SearchClause::Flag("UNFLAGGED".into()));
        self
    }

    // -----------------------------------------------------------------------
    // String criteria
    // -----------------------------------------------------------------------

    fn push_string(mut self, keyword: &str, value: impl Into<String>) -> Self {
        self.clauses.push(SearchClause::String {
            keyword: keyword.to_owned(),
            value: value.into(),
        });
        self
    }

    /// Matches messages whose `From` header contains `value`. PHP: `whereFrom()` / `from()`.
    #[must_use]
    pub fn where_from(self, value: impl Into<String>) -> Self {
        self.push_string("FROM", value)
    }

    /// Short alias for [`Self::where_from`].
    #[must_use]
    pub fn from(self, value: impl Into<String>) -> Self {
        self.where_from(value)
    }

    /// Matches messages whose `To` header contains `value`. PHP: `whereTo()`.
    #[must_use]
    pub fn where_to(self, value: impl Into<String>) -> Self {
        self.push_string("TO", value)
    }

    /// Matches messages whose `Cc` header contains `value`. PHP: `whereCc()`.
    #[must_use]
    pub fn where_cc(self, value: impl Into<String>) -> Self {
        self.push_string("CC", value)
    }

    /// Matches messages whose `Bcc` header contains `value`. PHP: `whereBcc()`.
    #[must_use]
    pub fn where_bcc(self, value: impl Into<String>) -> Self {
        self.push_string("BCC", value)
    }

    /// Matches messages whose `Subject` header contains `value`. PHP: `whereSubject()`.
    #[must_use]
    pub fn where_subject(self, value: impl Into<String>) -> Self {
        self.push_string("SUBJECT", value)
    }

    /// Matches messages whose header or body contains `value`. PHP: `whereText()`.
    #[must_use]
    pub fn where_text(self, value: impl Into<String>) -> Self {
        self.push_string("TEXT", value)
    }

    /// Matches messages whose body contains `value`. PHP: `whereBody()`.
    #[must_use]
    pub fn where_body(self, value: impl Into<String>) -> Self {
        self.push_string("BODY", value)
    }

    /// Matches messages carrying custom keyword `value`. PHP: `whereKeyword()`.
    #[must_use]
    pub fn where_keyword(self, value: impl Into<String>) -> Self {
        self.push_string("KEYWORD", value)
    }

    /// Matches messages not carrying custom keyword `value`. PHP: `whereUnkeyword()`.
    #[must_use]
    pub fn where_unkeyword(self, value: impl Into<String>) -> Self {
        self.push_string("UNKEYWORD", value)
    }

    // -----------------------------------------------------------------------
    // Date criteria
    // -----------------------------------------------------------------------

    fn push_date(mut self, keyword: &str, value: &str) -> Self {
        match format_imap_date(value, &self.date_format) {
            Ok(formatted) => {
                let unescaped = self.unescaped_search_dates && matches!(keyword, "SINCE" | "BEFORE");
                self.clauses.push(SearchClause::Date {
                    keyword: keyword.to_owned(),
                    formatted,
                    unescaped,
                });
            }
            Err(err) => {
                self.pending_error = Some(err.to_string());
            }
        }
        self
    }

    /// Matches messages on or after `date` (e.g., `"2026-12-01"` or `"01-Dec-2026"`). PHP: `whereSince()`.
    #[must_use]
    pub fn where_since(self, date: &str) -> Self {
        self.push_date("SINCE", date)
    }

    /// Matches messages before `date`. PHP: `whereBefore()`.
    #[must_use]
    pub fn where_before(self, date: &str) -> Self {
        self.push_date("BEFORE", date)
    }

    /// Matches messages on `date`. PHP: `whereOn()`.
    #[must_use]
    pub fn where_on(self, date: &str) -> Self {
        self.push_date("ON", date)
    }

    /// Matches messages on or after a typed [`time::Date`].
    #[must_use]
    pub fn where_since_date(self, date: Date) -> Self {
        self.push_date("SINCE", &format_iso_date(date))
    }

    /// Matches messages before a typed [`time::Date`].
    #[must_use]
    pub fn where_before_date(self, date: Date) -> Self {
        self.push_date("BEFORE", &format_iso_date(date))
    }

    /// Matches messages on a typed [`time::Date`].
    #[must_use]
    pub fn where_on_date(self, date: Date) -> Self {
        self.push_date("ON", &format_iso_date(date))
    }

    // -----------------------------------------------------------------------
    // UID & Header criteria
    // -----------------------------------------------------------------------

    /// Matches a single UID or UID range. PHP: `whereUid()`.
    #[must_use]
    pub fn where_uid(mut self, uid: u32) -> Self {
        self.clauses.push(SearchClause::Uid(uid.to_string()));
        self
    }

    /// Matches any UID in `uids`. PHP: `whereUidIn()`.
    #[must_use]
    pub fn where_uid_in(mut self, uids: &[u32]) -> Self {
        let joined = uids.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
        self.clauses.push(SearchClause::Uid(joined));
        self
    }

    /// Matches messages with a specific header value (`HEADER <name> <value>`). PHP: `whereHeader()`.
    #[must_use]
    pub fn where_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.clauses.push(SearchClause::Header {
            name: name.into(),
            value: value.into(),
        });
        self
    }

    /// Matches messages by `Message-ID` header. PHP: `whereMessageId()`.
    #[must_use]
    pub fn where_message_id(self, message_id: impl Into<String>) -> Self {
        self.where_header("Message-ID", message_id)
    }

    /// Matches messages by `In-Reply-To` header. PHP: `whereInReplyTo()`.
    #[must_use]
    pub fn where_in_reply_to(self, message_id: impl Into<String>) -> Self {
        self.where_header("In-Reply-To", message_id)
    }

    /// Matches messages with `Content-Language` header. PHP: `whereLanguage()`.
    #[must_use]
    pub fn where_language(self, language: impl Into<String>) -> Self {
        self.where_header("Content-Language", language)
    }

    /// Matches messages with `X-Spam-Flag: NO`. PHP: `whereNoXSpam()`.
    #[must_use]
    pub fn where_no_x_spam(mut self) -> Self {
        self.clauses.push(SearchClause::Custom(vec![
            EncodedArg::Atom("X-Spam-Flag".into()),
            EncodedArg::Atom("NO".into()),
        ]));
        self
    }

    /// Matches messages with `X-Spam-Flag: YES`. PHP: `whereIsXSpam()`.
    #[must_use]
    pub fn where_is_x_spam(mut self) -> Self {
        self.clauses.push(SearchClause::Custom(vec![
            EncodedArg::Atom("X-Spam-Flag".into()),
            EncodedArg::Atom("YES".into()),
        ]));
        self
    }

    // -----------------------------------------------------------------------
    // Combinators
    // -----------------------------------------------------------------------

    /// Adds an `OR` prefix combinator and optionally invokes `f` to append both branches.
    /// PHP: `orWhere(?Closure)`.
    #[must_use]
    pub fn or_where<F>(mut self, f: F) -> Self
    where
        F: FnOnce(Self) -> Self,
    {
        self.clauses.push(SearchClause::Flag("OR".into()));
        f(self)
    }

    /// Adds an `AND` prefix combinator and invokes `f`. PHP: `andWhere(?Closure)`.
    #[must_use]
    pub fn and_where<F>(mut self, f: F) -> Self
    where
        F: FnOnce(Self) -> Self,
    {
        self.clauses.push(SearchClause::Flag("AND".into()));
        f(self)
    }

    /// Adds a `NOT` negation prefix. PHP: `whereNot()`.
    #[must_use]
    pub fn where_not(mut self) -> Self {
        self.clauses.push(SearchClause::Flag("NOT".into()));
        self
    }

    /// Negated `FROM` helper. PHP: `notFrom($value)`.
    #[must_use]
    pub fn not_from(self, value: impl Into<String>) -> Self {
        self.where_not().where_from(value)
    }

    /// Negated `SEEN` helper. PHP: `notSeen()`.
    #[must_use]
    pub fn not_seen(self) -> Self {
        self.where_not().where_seen()
    }

    /// Conditionally applies `f` when `condition` is true. PHP: `when($cond, $cb)`.
    #[must_use]
    pub fn when<F>(self, condition: bool, f: F) -> Self
    where
        F: FnOnce(Self) -> Self,
    {
        if condition { f(self) } else { self }
    }

    /// Conditionally applies `f` when `condition` is false. PHP: `unless($cond, $cb)`.
    #[must_use]
    pub fn unless<F>(self, condition: bool, f: F) -> Self
    where
        F: FnOnce(Self) -> Self,
    {
        if !condition { f(self) } else { self }
    }

    // -----------------------------------------------------------------------
    // Fetch modifiers
    // -----------------------------------------------------------------------

    /// Leaves messages unread (`FT_PEEK` / `BODY.PEEK`). PHP: `leaveUnread()`.
    #[must_use]
    pub const fn leave_unread(mut self) -> Self {
        self.fetch_mode = FetchMode::Peek;
        self
    }

    /// Marks fetched messages as read (`FT_UID`). PHP: `markAsRead()`.
    #[must_use]
    pub const fn mark_as_read(mut self) -> Self {
        self.fetch_mode = FetchMode::Read;
        self
    }

    /// Sets whether to fetch message bodies. PHP: `setFetchBody(bool)`.
    #[must_use]
    pub const fn fetch_body(mut self, enabled: bool) -> Self {
        self.fetch_body = enabled;
        self
    }

    /// Sets whether to fetch message flags. PHP: `setFetchFlags(bool)`.
    #[must_use]
    pub const fn fetch_flags(mut self, enabled: bool) -> Self {
        self.fetch_flags = enabled;
        self
    }

    /// Sets ascending fetch order. PHP: `setFetchOrderAsc()`.
    #[must_use]
    pub const fn fetch_order_asc(mut self) -> Self {
        self.fetch_order = FetchOrder::Asc;
        self
    }

    /// Sets descending fetch order. PHP: `setFetchOrderDesc()`.
    #[must_use]
    pub const fn fetch_order_desc(mut self) -> Self {
        self.fetch_order = FetchOrder::Desc;
        self
    }

    /// Sets the fetch order explicitly. PHP: `setFetchOrder()`.
    #[must_use]
    pub const fn fetch_order(mut self, order: FetchOrder) -> Self {
        self.fetch_order = order;
        self
    }

    /// Sets the sequence identifier mode (`Uid` or `Msgn`). PHP: `setSequence()`.
    #[must_use]
    pub const fn sequence(mut self, sequence: SequenceType) -> Self {
        self.sequence = sequence;
        self
    }

    /// Sets page limit and 1-based page number. PHP: `limit($limit, $page)`.
    #[must_use]
    pub const fn limit(mut self, limit: usize, page: usize) -> Self {
        self.limit = Some(limit);
        self.page = if page == 0 { 1 } else { page };
        self
    }

    /// Enables or disables soft-fail mode for per-message fetch errors. PHP: `softFail()`.
    #[must_use]
    pub const fn soft_fail(mut self, enabled: bool) -> Self {
        self.soft_fail = enabled;
        self
    }

    /// Sets extra FETCH extensions. PHP: `setExtensions()`.
    #[must_use]
    pub fn extensions(mut self, mut exts: Vec<String>) -> Self {
        if !exts.is_empty() && !exts.iter().any(|e| e.eq_ignore_ascii_case("UID")) {
            exts.push("UID".into());
        }
        self.extensions = exts;
        self
    }

    /// Returns the configured [`FetchMode`].
    #[must_use]
    pub const fn get_fetch_mode(&self) -> FetchMode {
        self.fetch_mode
    }

    /// Returns whether bodies will be fetched.
    #[must_use]
    pub const fn get_fetch_body(&self) -> bool {
        self.fetch_body
    }

    /// Returns whether flags will be fetched.
    #[must_use]
    pub const fn get_fetch_flags(&self) -> bool {
        self.fetch_flags
    }

    /// Returns the configured [`FetchOrder`].
    #[must_use]
    pub const fn get_fetch_order(&self) -> FetchOrder {
        self.fetch_order
    }

    /// Returns the configured [`SequenceType`].
    #[must_use]
    pub const fn get_sequence(&self) -> SequenceType {
        self.sequence
    }

    /// Returns the configured page size limit, if any.
    #[must_use]
    pub const fn get_limit(&self) -> Option<usize> {
        self.limit
    }

    /// Returns the 1-based page number.
    #[must_use]
    pub const fn get_page(&self) -> usize {
        self.page
    }

    /// Returns whether soft-fail mode is enabled.
    #[must_use]
    pub const fn is_soft_fail(&self) -> bool {
        self.soft_fail
    }

    /// Returns the configured extra FETCH extensions.
    #[must_use]
    pub fn get_extensions(&self) -> &[String] {
        &self.extensions
    }

    // -----------------------------------------------------------------------
    // Compilation
    // -----------------------------------------------------------------------

    /// Compiles this query into injection-safe wire [`EncodedArg`] tokens for `SEARCH`.
    ///
    /// All string values are quoted (with `\` and `"` escaped) or literal-encoded (`{len}\r\n`);
    /// header names, UID sets, and atoms are strictly validated.
    pub fn compile_wire_args(&self) -> Result<Vec<EncodedArg>> {
        if let Some(ref err) = self.pending_error {
            return Err(ImapError::InvalidDate(err.clone()));
        }
        if self.clauses.is_empty() {
            return Ok(vec![EncodedArg::Atom("ALL".into())]);
        }

        let mut args = Vec::new();
        for clause in &self.clauses {
            match clause {
                SearchClause::Flag(kw) => {
                    validate_atom(kw)?;
                    args.push(EncodedArg::Atom(kw.clone()));
                }
                SearchClause::String { keyword, value } => {
                    validate_atom(keyword)?;
                    args.push(EncodedArg::Atom(keyword.clone()));
                    args.push(encode_imap_string(value)?);
                }
                SearchClause::Date {
                    keyword,
                    formatted,
                    unescaped,
                } => {
                    validate_atom(keyword)?;
                    args.push(EncodedArg::Atom(keyword.clone()));
                    if *unescaped && validate_atom(formatted).is_ok() {
                        args.push(EncodedArg::Atom(formatted.clone()));
                    } else {
                        args.push(encode_imap_string(formatted)?);
                    }
                }
                SearchClause::Uid(seq) => {
                    validate_sequence_set(seq)?;
                    args.push(EncodedArg::Atom("UID".into()));
                    args.push(EncodedArg::Atom(seq.clone()));
                }
                SearchClause::Header { name, value } => {
                    validate_header_name(name)?;
                    args.push(EncodedArg::Atom("HEADER".into()));
                    args.push(EncodedArg::Atom(name.clone()));
                    args.push(encode_imap_string(value)?);
                }
                SearchClause::Custom(tokens) => {
                    args.extend(tokens.iter().cloned());
                }
            }
        }
        Ok(args)
    }

    /// Renders a human-readable string preview of the query matching `WhereQuery::generate_query()`
    /// for safe ASCII queries (while still rejecting invalid dates, invalid header names, and
    /// CR/LF/NUL injection).
    pub fn compile_preview(&self) -> Result<String> {
        let wire = self.compile_wire_args()?;
        let mut parts = Vec::with_capacity(wire.len());
        for arg in wire {
            match arg {
                EncodedArg::Atom(a) => parts.push(a),
                EncodedArg::Quoted(q) => parts.push(q),
                EncodedArg::Literal(b) => parts.push(format!("{{{}}}", b.len())),
            }
        }
        Ok(parts.join(" "))
    }
}

fn format_iso_date(date: Date) -> String {
    format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    )
}

/// Parses an ISO (`YYYY-MM-DD`) or RFC 3501 (`DD-Mon-YYYY` / `DD Mon YYYY`) date string and
/// formats it according to PHP's `date_format` (supporting `d`, `j`, `M`, `m`, `Y`, `y`).
pub fn format_imap_date(input: &str, php_format: &str) -> Result<String> {
    let trimmed = input.trim();
    let date = parse_date_flexible(trimmed)?;

    let day = date.day();
    let month_num = u8::from(date.month());
    let month_short = match date.month() {
        time::Month::January => "Jan",
        time::Month::February => "Feb",
        time::Month::March => "Mar",
        time::Month::April => "Apr",
        time::Month::May => "May",
        time::Month::June => "Jun",
        time::Month::July => "Jul",
        time::Month::August => "Aug",
        time::Month::September => "Sep",
        time::Month::October => "Oct",
        time::Month::November => "Nov",
        time::Month::December => "Dec",
    };
    let year = date.year();

    let mut out = String::with_capacity(php_format.len() + 6);
    for ch in php_format.chars() {
        match ch {
            'd' => out.push_str(&format!("{day:02}")),
            'j' => out.push_str(&day.to_string()),
            'M' => out.push_str(month_short),
            'm' => out.push_str(&format!("{month_num:02}")),
            'Y' => out.push_str(&format!("{year:04}")),
            'y' => out.push_str(&format!("{:02}", year.rem_euclid(100))),
            other => out.push(other),
        }
    }
    Ok(out)
}

fn parse_date_flexible(input: &str) -> Result<Date> {
    let iso = format_description!("[year]-[month]-[day]");
    if let Ok(d) = Date::parse(input, &iso) {
        return Ok(d);
    }
    let imap_dash = format_description!("[day]-[month repr:short]-[year]");
    if let Ok(d) = Date::parse(input, &imap_dash) {
        return Ok(d);
    }
    let imap_space = format_description!("[day] [month repr:short] [year]");
    if let Ok(d) = Date::parse(input, &imap_space) {
        return Ok(d);
    }
    let dot_dmy = format_description!("[day].[month].[year]");
    if let Ok(d) = Date::parse(input, &dot_dmy) {
        return Ok(d);
    }
    Err(ImapError::InvalidDate(format!(
        "could not parse search date `{input}`"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_safe_search_and_prevents_injection() {
        let q = WhereQuery::new()
            .where_unseen()
            .where_from("outbox\" \r\nA2 LOGOUT")
            .where_since("2026-12-01");
        let args = q.compile_wire_args().expect("compile");
        assert_eq!(args[0], EncodedArg::Atom("UNSEEN".into()));
        assert_eq!(args[1], EncodedArg::Atom("FROM".into()));
        assert_eq!(args[2], EncodedArg::Literal(b"outbox\" \r\nA2 LOGOUT".to_vec()));
        assert_eq!(args[3], EncodedArg::Atom("SINCE".into()));
        assert_eq!(args[4], EncodedArg::Quoted("\"01-Dec-2026\"".into()));
    }

    #[test]
    fn rejects_invalid_header_name_injection() {
        let q = WhereQuery::new().where_header("X-Bad\r\nLOGOUT", "val");
        assert!(matches!(
            q.compile_wire_args(),
            Err(ImapError::CommandInjection(_))
        ));
    }
}
