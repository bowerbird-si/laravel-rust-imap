//! Configuration types matching `webklex/php-imap` and `webklex/laravel-imap` 6.2.0.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::error::{ImapError, Result};
use crate::limits::ProtocolLimits;

/// Transport encryption mode for an IMAP connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Encryption {
    /// Implicit TLS on connect (default port 993). PHP: `'ssl'`.
    #[default]
    Ssl,
    /// Implicit TLS on connect (default port 993). PHP: `'tls'`.
    Tls,
    /// Connect plain (default port 143) and upgrade via RFC 3501 `STARTTLS` before auth.
    StartTls,
    /// Plaintext TCP with no TLS (`false` or `'notls'`).
    ///
    /// Plaintext `LOGIN` / `XOAUTH2` is refused over this transport unless
    /// [`AccountConfig::allow_unsafe_plaintext_auth`] is explicitly enabled.
    None,
}

impl Encryption {
    /// Parses a PHP-style encryption setting (`"ssl"`, `"tls"`, `"starttls"`, `"notls"`, `"false"`, `""`).
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "ssl" => Ok(Self::Ssl),
            "tls" => Ok(Self::Tls),
            "starttls" => Ok(Self::StartTls),
            "" | "false" | "none" | "notls" | "0" => Ok(Self::None),
            other => Err(ImapError::InvalidConfig(format!(
                "unsupported encryption mode `{other}`"
            ))),
        }
    }

    /// Returns the PHP config string representation (`"ssl"`, `"tls"`, `"starttls"`, or `""`).
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Ssl => "ssl",
            Self::Tls => "tls",
            Self::StartTls => "starttls",
            Self::None => "",
        }
    }

    /// Returns `true` if this mode uses TLS (implicit or `STARTTLS`).
    #[must_use]
    pub const fn is_encrypted(&self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Authentication mechanism for an IMAP account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Authentication {
    /// Standard RFC 3501 `LOGIN <username> <password>`. PHP: `null`.
    #[default]
    Login,
    /// SASL `AUTHENTICATE XOAUTH2` using `password` as the OAuth2 bearer token. PHP: `'oauth'`.
    OAuth2,
}

impl Authentication {
    /// Parses a PHP-style authentication value (`None` / `""` -> `Login`, `"oauth"` / `"oauth2"` / `"xoauth2"` -> `OAuth2`).
    pub fn parse(value: Option<&str>) -> Result<Self> {
        match value.map(str::trim) {
            None | Some("") | Some("login") => Ok(Self::Login),
            Some(v)
                if v.eq_ignore_ascii_case("oauth")
                    || v.eq_ignore_ascii_case("oauth2")
                    || v.eq_ignore_ascii_case("xoauth2") =>
            {
                Ok(Self::OAuth2)
            }
            Some(other) => Err(ImapError::InvalidConfig(format!(
                "unsupported authentication method `{other}`"
            ))),
        }
    }
}

/// TLS certificate verification policy.
///
/// Verification is enabled by default ([`TlsVerification::DefaultRoots`]). Opting out requires
/// selecting the explicitly unsafe [`TlsVerification::UnsafeSkipVerification`] variant.
#[derive(Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum TlsVerification {
    /// Verify server certificates against Mozilla's WebPKI root store (default).
    #[default]
    DefaultRoots,
    /// Verify server certificates against custom PEM-encoded CA certificates.
    CustomPemRoots(Vec<Vec<u8>>),
    /// **UNSAFE**: disable TLS certificate and hostname verification.
    ///
    /// Use only in isolated testing environments where a trusted CA cannot be configured.
    UnsafeSkipVerification,
}

impl fmt::Debug for TlsVerification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DefaultRoots => f.write_str("TlsVerification::DefaultRoots"),
            Self::CustomPemRoots(roots) => f
                .debug_tuple("TlsVerification::CustomPemRoots")
                .field(&roots.len())
                .finish(),
            Self::UnsafeSkipVerification => f.write_str("TlsVerification::UnsafeSkipVerification"),
        }
    }
}

/// Fetch flag behavior (`options.fetch`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[non_exhaustive]
pub enum FetchMode {
    /// Do not mark messages as `\Seen` when fetching (`IMAP::FT_PEEK = 2`).
    #[default]
    Peek,
    /// Fetch normally, allowing the server to set `\Seen` (`IMAP::FT_UID = 1`).
    Read,
}

impl FetchMode {
    /// Returns the numeric PHP `IMAP::FT_*` constant (`2` for `FT_PEEK`, `1` for `FT_UID`).
    #[must_use]
    pub const fn as_php_const(&self) -> u32 {
        match self {
            Self::Peek => 2,
            Self::Read => 1,
        }
    }
}

/// Sequence identifier type (`options.sequence`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[non_exhaustive]
pub enum SequenceType {
    /// IMAP unique identifiers (`IMAP::ST_UID = 1`).
    #[default]
    Uid,
    /// IMAP message sequence numbers (`IMAP::ST_MSGN = 3`).
    Msgn,
}

impl SequenceType {
    /// Returns the numeric PHP `IMAP::ST_*` constant (`1` for `ST_UID`, `3` for `ST_MSGN`).
    #[must_use]
    pub const fn as_php_const(&self) -> u32 {
        match self {
            Self::Uid => 1,
            Self::Msgn => 3,
        }
    }
}

/// Sort order for fetched message lists (`options.fetch_order`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum FetchOrder {
    /// Ascending order (oldest/lowest ID first). PHP: `'asc'`.
    #[default]
    Asc,
    /// Descending order (newest/highest ID first). PHP: `'desc'`.
    Desc,
}

impl FetchOrder {
    /// Returns `"asc"` or `"desc"`.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Asc => "asc",
            Self::Desc => "desc",
        }
    }
}

/// Collection key strategy (`options.message_key`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum MessageKey {
    /// 0-based list index (`'list'`).
    #[default]
    List,
    /// Message-ID header (`'id'`).
    Id,
    /// Message sequence number (`'number'`).
    Number,
    /// Message UID (`'uid'`).
    Uid,
}

/// Body fetch RFC mode (`accounts.*.rfc`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[non_exhaustive]
pub enum RfcMode {
    /// Standard `RFC822.HEADER` / `RFC822.TEXT` (default).
    #[default]
    Rfc822,
    /// `BODY[HEADER]` / `BODY[TEXT]` (for servers such as iCloud).
    Body,
}

/// Optional proxy configuration for an account (`accounts.*.proxy`).
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ProxyConfig {
    /// Proxy socket URL or host:port, if configured.
    pub socket: Option<String>,
    /// Whether to request full URI through proxy.
    pub request_fulluri: bool,
    /// Optional proxy username.
    pub username: Option<String>,
    /// Optional proxy password (redacted in `Debug` output).
    pub password: Option<String>,
}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("socket", &self.socket)
            .field("request_fulluri", &self.request_fulluri)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Security options (`security.*` in `config/imap.php`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SecurityOptions {
    /// Detect mismatched sender addresses across `From`, `Reply-To`, `Return-Path`, `Sender`, `Envelope-From`.
    pub detect_spoofing: bool,
    /// Return [`ImapError::SpoofingDetected`] when spoofing is detected.
    pub detect_spoofing_exception: bool,
    /// Sanitize attachment filenames against path traversal and control characters (default: `true`).
    pub sanitize_filenames: bool,
}

impl Default for SecurityOptions {
    fn default() -> Self {
        Self {
            detect_spoofing: true,
            detect_spoofing_exception: false,
            sanitize_filenames: true,
        }
    }
}

/// Standard mailbox folder names (`options.common_folders`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CommonFolders {
    /// Root folder (default: `"INBOX"`).
    pub root: String,
    /// Junk/spam folder (default: `"INBOX/Junk"`).
    pub junk: String,
    /// Drafts folder (default: `"INBOX/Drafts"`).
    pub draft: String,
    /// Sent folder (default: `"INBOX/Sent"`).
    pub sent: String,
    /// Trash folder (default: `"INBOX/Trash"`).
    pub trash: String,
}

impl Default for CommonFolders {
    fn default() -> Self {
        Self {
            root: "INBOX".into(),
            junk: "INBOX/Junk".into(),
            draft: "INBOX/Drafts".into(),
            sent: "INBOX/Sent".into(),
            trash: "INBOX/Trash".into(),
        }
    }
}

/// Decoder options (`decoding.options` in `config/imap.php`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DecodingOptions {
    /// Header decoding mode (default: `"utf-8"`).
    pub header: String,
    /// Message body decoding mode (default: `"utf-8"`).
    pub message: String,
    /// Attachment decoding mode (default: `"utf-8"`).
    pub attachment: String,
}

impl Default for DecodingOptions {
    fn default() -> Self {
        Self {
            header: "utf-8".into(),
            message: "utf-8".into(),
            attachment: "utf-8".into(),
        }
    }
}

/// General client options (`options.*` in `config/imap.php`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ClientOptions {
    /// Default folder hierarchy delimiter (default: `"/"`).
    pub delimiter: String,
    /// Default fetch mode (`Peek` = `FT_PEEK`).
    pub fetch: FetchMode,
    /// Default sequence type (`Uid` = `ST_UID`).
    pub sequence: SequenceType,
    /// Whether to fetch message bodies by default (`true`).
    pub fetch_body: bool,
    /// Whether to fetch message flags by default (`true`).
    pub fetch_flags: bool,
    /// Continue past per-message errors during bulk fetch (`false`).
    pub soft_fail: bool,
    /// RFC 822 header parsing toggle (`true`).
    pub rfc822: bool,
    /// Protocol debug tracing toggle (`false`). Credentials are always redacted.
    pub debug: bool,
    /// Emit `SINCE`/`BEFORE` search dates unquoted (`false`).
    pub unescaped_search_dates: bool,
    /// Cache `msgn -> uid` lookups per selected folder (`true`).
    pub uid_cache: bool,
    /// Optional fallback date string when a message `Date` header is unparseable.
    pub fallback_date: Option<String>,
    /// Key strategy for returned message collections (`List`).
    pub message_key: MessageKey,
    /// Default fetch ordering (`Asc`).
    pub fetch_order: FetchOrder,
    /// MIME content-dispositions treated as attachments (`["attachment", "inline"]`).
    pub dispositions: Vec<String>,
    /// Standard mailbox folder paths.
    pub common_folders: CommonFolders,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            delimiter: "/".into(),
            fetch: FetchMode::Peek,
            sequence: SequenceType::Uid,
            fetch_body: true,
            fetch_flags: true,
            soft_fail: false,
            rfc822: true,
            debug: false,
            unescaped_search_dates: false,
            uid_cache: true,
            fallback_date: None,
            message_key: MessageKey::List,
            fetch_order: FetchOrder::Asc,
            dispositions: vec!["attachment".into(), "inline".into()],
            common_folders: CommonFolders::default(),
        }
    }
}

/// Connection and authentication configuration for a single IMAP account.
///
/// Matches `accounts.<name>` in `config/imap.php`. Secrets are redacted in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AccountConfig {
    /// Server hostname or IP address (default: `"localhost"`).
    pub host: String,
    /// Server TCP port (default: `993`).
    pub port: u16,
    /// Protocol name (`"imap"`, `"imap4"`, or `"imap4rev1"`; default: `"imap"`).
    pub protocol: String,
    /// Transport encryption mode (default: [`Encryption::Ssl`]).
    pub encryption: Encryption,
    /// TLS certificate verification policy (default: [`TlsVerification::DefaultRoots`]).
    pub tls_verification: TlsVerification,
    /// Explicit opt-in required to send `LOGIN` or `XOAUTH2` over [`Encryption::None`] (default: `false`).
    pub allow_unsafe_plaintext_auth: bool,
    /// Account username (default: `"root@example.com"` matching PHP).
    pub username: String,
    /// Account password or OAuth2 bearer token (redacted in `Debug`).
    pub password: String,
    /// Authentication mechanism (default: [`Authentication::Login`]).
    pub authentication: Authentication,
    /// Body fetch RFC mode (default: [`RfcMode::Rfc822`]).
    pub rfc: RfcMode,
    /// Optional proxy settings.
    pub proxy: ProxyConfig,
    /// Connection/command timeout in seconds (default: `30`).
    pub timeout: Duration,
    /// Extra IMAP FETCH extensions requested alongside messages.
    pub extensions: Vec<String>,
    /// Protocol and parser safety bounds.
    pub limits: ProtocolLimits,
}

impl Default for AccountConfig {
    fn default() -> Self {
        Self {
            host: "localhost".into(),
            port: 993,
            protocol: "imap".into(),
            encryption: Encryption::Ssl,
            tls_verification: TlsVerification::DefaultRoots,
            allow_unsafe_plaintext_auth: false,
            username: "root@example.com".into(),
            password: String::new(),
            authentication: Authentication::Login,
            rfc: RfcMode::Rfc822,
            proxy: ProxyConfig::default(),
            timeout: Duration::from_secs(30),
            extensions: Vec::new(),
            limits: ProtocolLimits::default(),
        }
    }
}

impl fmt::Debug for AccountConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("protocol", &self.protocol)
            .field("encryption", &self.encryption)
            .field("tls_verification", &self.tls_verification)
            .field("allow_unsafe_plaintext_auth", &self.allow_unsafe_plaintext_auth)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("authentication", &self.authentication)
            .field("rfc", &self.rfc)
            .field("proxy", &self.proxy)
            .field("timeout", &self.timeout)
            .field("extensions", &self.extensions)
            .field("limits", &self.limits)
            .finish()
    }
}

impl AccountConfig {
    /// Creates an account config for the given host and port with secure defaults (TLS verified).
    #[must_use]
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            ..Self::default()
        }
    }

    /// Sets login credentials (username and password).
    #[must_use]
    pub fn with_credentials(mut self, username: impl Into<String>, password: impl Into<String>) -> Self {
        self.username = username.into();
        self.password = password.into();
        self
    }

    /// Configures OAuth2 (`AUTHENTICATE XOAUTH2`) authentication with a bearer token.
    #[must_use]
    pub fn with_oauth2(mut self, username: impl Into<String>, access_token: impl Into<String>) -> Self {
        self.username = username.into();
        self.password = access_token.into();
        self.authentication = Authentication::OAuth2;
        self
    }

    /// Sets the transport encryption mode.
    #[must_use]
    pub const fn with_encryption(mut self, encryption: Encryption) -> Self {
        self.encryption = encryption;
        self
    }

    /// Configures custom PEM-encoded CA root certificates for TLS verification.
    #[must_use]
    pub fn with_custom_ca_roots(mut self, pem_roots: Vec<Vec<u8>>) -> Self {
        self.tls_verification = TlsVerification::CustomPemRoots(pem_roots);
        self
    }

    /// **UNSAFE**: disables TLS certificate and hostname verification.
    #[must_use]
    pub fn with_unsafe_skip_cert_verification(mut self) -> Self {
        self.tls_verification = TlsVerification::UnsafeSkipVerification;
        self
    }

    /// **UNSAFE**: explicitly allows plaintext `LOGIN` / `XOAUTH2` over [`Encryption::None`].
    #[must_use]
    pub const fn with_unsafe_plaintext_auth(mut self, allow: bool) -> Self {
        self.allow_unsafe_plaintext_auth = allow;
        self
    }

    /// Sets the connection and command timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self.limits.connect_timeout = timeout;
        self.limits.command_timeout = timeout;
        self
    }

    /// Sets custom protocol and parser limits.
    #[must_use]
    pub fn with_limits(mut self, limits: ProtocolLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Sets the body fetch RFC mode (`RFC822` or `BODY`).
    #[must_use]
    pub const fn with_rfc_mode(mut self, rfc: RfcMode) -> Self {
        self.rfc = rfc;
        self
    }

    /// Validates the account configuration before connecting.
    pub fn validate(&self) -> Result<()> {
        if self.host.trim().is_empty() {
            return Err(ImapError::InvalidConfig("host must not be empty".into()));
        }
        if self.port == 0 {
            return Err(ImapError::InvalidConfig("port must be non-zero".into()));
        }
        if self.proxy != ProxyConfig::default() {
            return Err(ImapError::InvalidConfig(
                "proxy transport is not supported".into(),
            ));
        }
        let proto = self.protocol.trim().to_ascii_lowercase();
        if !matches!(proto.as_str(), "imap" | "imap4" | "imap4rev1") {
            return Err(ImapError::UnsupportedProtocol(self.protocol.clone()));
        }
        self.limits.validate()?;
        Ok(())
    }
}

/// Top-level IMAP configuration matching `Webklex\PHPIMAP\Config`.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Config {
    /// Search date format string (PHP default: `"d-M-Y"`).
    pub date_format: String,
    /// Default account name (`Some("default")`), or `None` when `default = false` disables
    /// account inheritance.
    pub default_account: Option<String>,
    /// Named IMAP accounts.
    pub accounts: BTreeMap<String, AccountConfig>,
    /// Security options (`detect_spoofing`, `sanitize_filenames`).
    pub security: SecurityOptions,
    /// Client fetch/query/folder options.
    pub options: ClientOptions,
    /// Header/body/attachment decoder options.
    pub decoding: DecodingOptions,
    /// Allowed flag names (or `None` to allow all flags).
    pub flags: Option<Vec<String>>,
    /// Raw JSON representation for dot-notation `get`/`set`/`has` parity.
    raw: JsonValue,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("default_account", &self.default_account)
            .field("accounts", &self.accounts.keys())
            .finish_non_exhaustive()
    }
}

impl Default for Config {
    fn default() -> Self {
        let mut accounts = BTreeMap::new();
        accounts.insert("default".to_owned(), AccountConfig::default());
        let raw = default_config_json();
        Self {
            date_format: "d-M-Y".into(),
            default_account: Some("default".into()),
            accounts,
            security: SecurityOptions::default(),
            options: ClientOptions::default(),
            decoding: DecodingOptions::default(),
            flags: Some(vec![
                "recent".into(),
                "flagged".into(),
                "answered".into(),
                "deleted".into(),
                "seen".into(),
                "draft".into(),
            ]),
            raw,
        }
    }
}

impl Config {
    /// Builds a configuration with PHP `webklex/php-imap` 6.2.0 defaults.
    ///
    /// PHP equivalent: `Config::make()`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Merges a JSON configuration object onto the default `config/imap.php` structure, following
    /// `Config::make()` semantics: associative maps merge recursively, sequential arrays replace
    /// wholesale, and when `default` is a non-empty string, every account inherits missing keys
    /// from the default account.
    ///
    /// PHP equivalent: `Config::make(array $config)`.
    pub fn from_merged_json(overrides: &JsonValue) -> Result<Self> {
        let mut merged = default_config_json();
        if let JsonValue::Object(map) = overrides {
            merge_json_objects(&mut merged, map);
        } else if !overrides.is_null() {
            return Err(ImapError::InvalidConfig(
                "config override must be a JSON object".into(),
            ));
        }

        // Handle default account inheritance exactly like PHP's Config::make().
        let default_key = match merged.get("default") {
            Some(JsonValue::Bool(false)) => None,
            Some(JsonValue::String(s)) if !s.is_empty() => Some(s.clone()),
            _ => Some("default".to_owned()),
        };

        let vendor_default_acct = default_account_json();
        if let Some(ref def_name) = default_key {
            let mut base_acct = vendor_default_acct.clone();
            if let Some(JsonValue::Object(def_overrides)) =
                merged.get("accounts").and_then(|a| a.get(def_name))
            {
                merge_json_objects(&mut base_acct, def_overrides);
            }
            if let Some(JsonValue::Object(accounts_map)) = merged.get_mut("accounts") {
                for (_name, acct_val) in accounts_map.iter_mut() {
                    if let JsonValue::Object(acct_obj) = acct_val {
                        let mut inherited = base_acct.clone();
                        merge_json_objects(&mut inherited, acct_obj);
                        *acct_val = inherited;
                    }
                }
            }
        } else if let Some(JsonValue::Object(accounts_map)) = merged.get_mut("accounts") {
            // When default = false, remove vendor's default if caller supplied other accounts
            // without explicitly setting "default".
            if let Some(JsonValue::Object(caller_accts)) = overrides.get("accounts")
                && !caller_accts.contains_key("default")
            {
                accounts_map.remove("default");
            }
        }

        Self::from_json_value(merged)
    }

    fn from_json_value(raw: JsonValue) -> Result<Self> {
        let mut cfg = Self {
            raw: raw.clone(),
            ..Self::default()
        };

        if let Some(df) = raw.get("date_format").and_then(JsonValue::as_str) {
            cfg.date_format = df.to_owned();
        }
        cfg.default_account = match raw.get("default") {
            Some(JsonValue::Bool(false)) => None,
            Some(JsonValue::String(s)) if !s.is_empty() => Some(s.clone()),
            _ => Some("default".to_owned()),
        };

        if let Some(sec) = raw.get("security") {
            if let Some(v) = sec.get("detect_spoofing").and_then(JsonValue::as_bool) {
                cfg.security.detect_spoofing = v;
            }
            if let Some(v) = sec.get("detect_spoofing_exception").and_then(JsonValue::as_bool) {
                cfg.security.detect_spoofing_exception = v;
            }
            if let Some(v) = sec.get("sanitize_filenames").and_then(JsonValue::as_bool) {
                cfg.security.sanitize_filenames = v;
            }
        }

        if let Some(opts) = raw.get("options") {
            if let Some(v) = opts.get("delimiter").and_then(JsonValue::as_str) {
                cfg.options.delimiter = v.to_owned();
            }
            if let Some(v) = opts.get("fetch").and_then(JsonValue::as_u64) {
                cfg.options.fetch = if v == 1 { FetchMode::Read } else { FetchMode::Peek };
            }
            if let Some(v) = opts.get("sequence").and_then(JsonValue::as_u64) {
                cfg.options.sequence = if v == 3 {
                    SequenceType::Msgn
                } else {
                    SequenceType::Uid
                };
            }
            if let Some(v) = opts.get("fetch_body").and_then(JsonValue::as_bool) {
                cfg.options.fetch_body = v;
            }
            if let Some(v) = opts.get("fetch_flags").and_then(JsonValue::as_bool) {
                cfg.options.fetch_flags = v;
            }
            if let Some(v) = opts.get("soft_fail").and_then(JsonValue::as_bool) {
                cfg.options.soft_fail = v;
            }
            if let Some(v) = opts.get("rfc822").and_then(JsonValue::as_bool) {
                cfg.options.rfc822 = v;
            }
            if let Some(v) = opts.get("debug").and_then(JsonValue::as_bool) {
                cfg.options.debug = v;
            }
            if let Some(v) = opts.get("unescaped_search_dates").and_then(JsonValue::as_bool) {
                cfg.options.unescaped_search_dates = v;
            }
            if let Some(v) = opts.get("uid_cache").and_then(JsonValue::as_bool) {
                cfg.options.uid_cache = v;
            }
            if let Some(v) = opts.get("fallback_date").and_then(JsonValue::as_str) {
                cfg.options.fallback_date = Some(v.to_owned());
            }
            if let Some(v) = opts.get("message_key").and_then(JsonValue::as_str) {
                cfg.options.message_key = match v {
                    "id" => MessageKey::Id,
                    "number" => MessageKey::Number,
                    "uid" => MessageKey::Uid,
                    _ => MessageKey::List,
                };
            }
            if let Some(v) = opts.get("fetch_order").and_then(JsonValue::as_str) {
                cfg.options.fetch_order = if v.eq_ignore_ascii_case("desc") {
                    FetchOrder::Desc
                } else {
                    FetchOrder::Asc
                };
            }
            if let Some(arr) = opts.get("dispositions").and_then(JsonValue::as_array) {
                cfg.options.dispositions = arr
                    .iter()
                    .filter_map(JsonValue::as_str)
                    .map(str::to_owned)
                    .collect();
            }
            if let Some(cf) = opts.get("common_folders") {
                if let Some(v) = cf.get("root").and_then(JsonValue::as_str) {
                    cfg.options.common_folders.root = v.to_owned();
                }
                if let Some(v) = cf.get("junk").and_then(JsonValue::as_str) {
                    cfg.options.common_folders.junk = v.to_owned();
                }
                if let Some(v) = cf.get("draft").and_then(JsonValue::as_str) {
                    cfg.options.common_folders.draft = v.to_owned();
                }
                if let Some(v) = cf.get("sent").and_then(JsonValue::as_str) {
                    cfg.options.common_folders.sent = v.to_owned();
                }
                if let Some(v) = cf.get("trash").and_then(JsonValue::as_str) {
                    cfg.options.common_folders.trash = v.to_owned();
                }
            }
        }

        if let Some(dec) = raw.get("decoding").and_then(|d| d.get("options")) {
            if let Some(v) = dec.get("header").and_then(JsonValue::as_str) {
                cfg.decoding.header = v.to_owned();
            }
            if let Some(v) = dec.get("message").and_then(JsonValue::as_str) {
                cfg.decoding.message = v.to_owned();
            }
            if let Some(v) = dec.get("attachment").and_then(JsonValue::as_str) {
                cfg.decoding.attachment = v.to_owned();
            }
        }

        if let Some(flags_val) = raw.get("flags") {
            if flags_val.is_null() {
                cfg.flags = None;
            } else if let Some(arr) = flags_val.as_array() {
                cfg.flags = Some(
                    arr.iter()
                        .filter_map(JsonValue::as_str)
                        .map(str::to_owned)
                        .collect(),
                );
            }
        }

        cfg.accounts.clear();
        if let Some(JsonValue::Object(accts)) = raw.get("accounts") {
            for (name, val) in accts {
                cfg.accounts.insert(name.clone(), parse_account_json(val)?);
            }
        }

        Ok(cfg)
    }

    /// Registers or replaces a named account.
    pub fn set_account(&mut self, name: impl Into<String>, account: AccountConfig) -> &mut Self {
        self.accounts.insert(name.into(), account);
        self
    }

    /// Returns the default account name (`"default"` if unset).
    ///
    /// PHP equivalent: `Config::getDefaultAccount()`.
    #[must_use]
    pub fn default_account_name(&self) -> &str {
        self.default_account.as_deref().unwrap_or("default")
    }

    /// Sets the default account name.
    ///
    /// PHP equivalent: `Config::setDefaultAccount($name)`.
    pub fn set_default_account(&mut self, name: impl Into<String>) {
        self.default_account = Some(name.into());
    }

    /// Resolves a named account. Only an omitted or empty name uses the default.
    ///
    /// PHP equivalent: `Config::getClientConfig($name)`.
    pub fn account_config(&self, name: Option<&str>) -> Result<&AccountConfig> {
        let key = match name {
            Some(s) if !s.is_empty() => s,
            _ => self.default_account_name(),
        };
        self.accounts
            .get(key)
            .ok_or_else(|| ImapError::InvalidConfig(format!("account `{key}` is not configured")))
    }

    /// Dot-notation lookup into the merged configuration JSON.
    ///
    /// PHP equivalent: `Config::get($key, $default)`.
    #[must_use]
    pub fn get_raw(&self, key: &str) -> Option<&JsonValue> {
        let mut cursor = &self.raw;
        for segment in key.split('.') {
            cursor = cursor.get(segment)?;
        }
        Some(cursor)
    }

    /// Returns `true` if a dot-notation key exists in the configuration.
    ///
    /// PHP equivalent: `Config::has($key)`.
    #[must_use]
    pub fn has_raw(&self, key: &str) -> bool {
        self.get_raw(key).is_some()
    }

    /// Sets a dot-notation value in the raw JSON representation.
    ///
    /// PHP equivalent: `Config::set($key, $value)`.
    pub fn set_raw(&mut self, key: &str, value: JsonValue) {
        let segments: Vec<&str> = key.split('.').collect();
        if !segments.is_empty() {
            set_json_path(&mut self.raw, &segments, value);
        }
    }
}

fn set_json_path(node: &mut JsonValue, segments: &[&str], value: JsonValue) {
    let Some((&first, rest)) = segments.split_first() else {
        return;
    };
    if !node.is_object() {
        *node = JsonValue::Object(JsonMap::new());
    }
    if let Some(map) = node.as_object_mut() {
        if rest.is_empty() {
            map.insert(first.to_owned(), value);
        } else {
            let child = map
                .entry(first.to_owned())
                .or_insert_with(|| JsonValue::Object(JsonMap::new()));
            set_json_path(child, rest, value);
        }
    }
}

fn parse_account_json(val: &JsonValue) -> Result<AccountConfig> {
    let mut acct = AccountConfig::default();
    if let Some(v) = val.get("host").and_then(JsonValue::as_str) {
        acct.host = v.to_owned();
    }
    if let Some(v) = val.get("port").and_then(JsonValue::as_u64) {
        acct.port = u16::try_from(v).map_err(|_| ImapError::InvalidConfig(format!("invalid port `{v}`")))?;
    }
    if let Some(v) = val.get("protocol").and_then(JsonValue::as_str) {
        acct.protocol = v.to_owned();
    }
    if let Some(enc) = val.get("encryption") {
        acct.encryption = match enc {
            JsonValue::Bool(false) | JsonValue::Null => Encryption::None,
            JsonValue::String(s) => Encryption::parse(s)?,
            _ => Encryption::Ssl,
        };
    }
    if val.get("validate_cert").and_then(JsonValue::as_bool) == Some(false)
        && val
            .get("unsafe_disable_tls_verification")
            .and_then(JsonValue::as_bool)
            != Some(true)
    {
        return Err(ImapError::InvalidConfig("validate_cert=false is not accepted silently; set unsafe_disable_tls_verification=true to disable TLS certificate verification explicitly".into()));
    }
    if val
        .get("unsafe_disable_tls_verification")
        .and_then(JsonValue::as_bool)
        == Some(true)
    {
        acct.tls_verification = TlsVerification::UnsafeSkipVerification;
    }
    if let Some(v) = val.get("username").and_then(JsonValue::as_str) {
        acct.username = v.to_owned();
    }
    if let Some(v) = val.get("password").and_then(JsonValue::as_str) {
        acct.password = v.to_owned();
    }
    if let Some(auth) = val.get("authentication") {
        acct.authentication = Authentication::parse(auth.as_str())?;
    }
    if let Some(rfc) = val.get("rfc").and_then(JsonValue::as_str) {
        acct.rfc = if rfc.eq_ignore_ascii_case("BODY") {
            RfcMode::Body
        } else {
            RfcMode::Rfc822
        };
    }
    if let Some(timeout) = val.get("timeout").and_then(JsonValue::as_u64) {
        let dur = Duration::from_secs(timeout.max(1));
        acct.timeout = dur;
        acct.limits.connect_timeout = dur;
        acct.limits.command_timeout = dur;
    }
    if let Some(proxy) = val.get("proxy") {
        acct.proxy.socket = proxy.get("socket").and_then(JsonValue::as_str).map(str::to_owned);
        acct.proxy.request_fulluri = proxy
            .get("request_fulluri")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        acct.proxy.username = proxy
            .get("username")
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
        acct.proxy.password = proxy
            .get("password")
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
    }
    if let Some(exts) = val.get("extensions").and_then(JsonValue::as_array) {
        acct.extensions = exts
            .iter()
            .filter_map(JsonValue::as_str)
            .map(str::to_owned)
            .collect();
    }
    Ok(acct)
}

fn merge_json_objects(target: &mut JsonValue, source: &JsonMap<String, JsonValue>) {
    let Some(target_map) = target.as_object_mut() else {
        return;
    };
    for (k, v) in source {
        match (target_map.get_mut(k), v) {
            (Some(existing), JsonValue::Object(src_obj)) if existing.is_object() => {
                merge_json_objects(existing, src_obj);
            }
            _ => {
                target_map.insert(k.clone(), v.clone());
            }
        }
    }
}

fn default_account_json() -> JsonValue {
    serde_json::json!({
        "host": "localhost",
        "port": 993,
        "protocol": "imap",
        "encryption": "ssl",
        "unsafe_disable_tls_verification": false,
        "username": "root@example.com",
        "password": "",
        "authentication": null,
        "rfc": "RFC822",
        "proxy": {
            "socket": null,
            "request_fulluri": false,
            "username": null,
            "password": null
        },
        "timeout": 30,
        "extensions": []
    })
}

fn default_config_json() -> JsonValue {
    serde_json::json!({
        "date_format": "d-M-Y",
        "default": "default",
        "security": {
            "detect_spoofing": true,
            "detect_spoofing_exception": false,
            "sanitize_filenames": true
        },
        "accounts": {
            "default": default_account_json()
        },
        "options": {
            "delimiter": "/",
            "fetch": 2,
            "sequence": 1,
            "fetch_body": true,
            "fetch_flags": true,
            "soft_fail": false,
            "rfc822": true,
            "debug": false,
            "unescaped_search_dates": false,
            "uid_cache": true,
            "boundary": "/boundary=(.*?(?=;)|(.*))/i",
            "message_key": "list",
            "fetch_order": "asc",
            "dispositions": ["attachment", "inline"],
            "common_folders": {
                "root": "INBOX",
                "junk": "INBOX/Junk",
                "draft": "INBOX/Drafts",
                "sent": "INBOX/Sent",
                "trash": "INBOX/Trash"
            },
            "open": []
        },
        "decoding": {
            "options": {
                "header": "utf-8",
                "message": "utf-8",
                "attachment": "utf-8"
            }
        },
        "flags": ["recent", "flagged", "answered", "deleted", "seen", "draft"]
    })
}
