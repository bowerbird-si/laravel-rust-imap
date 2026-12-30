//! Application IMAP configuration section matching `webklex/laravel-imap`'s `config/imap.php`.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use laravel::config::{Env, Section};
use laravel_rust_imap_core::{
    AccountConfig, Authentication, Config, Encryption, ProtocolLimits, TlsVerification,
};

/// Invalid `imap` configuration value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
#[error("{message}")]
pub struct ConfigError {
    message: String,
}

impl ConfigError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

fn parse_bool_env(env: &Env, name: &str) -> Option<bool> {
    let raw: String = env.get(name)?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" | "" => Some(false),
        _ => None,
    }
}

fn read_legacy_cert(env: &Env) -> Option<bool> {
    parse_bool_env(env, "IMAP_VALIDATE_CERT")
}

fn read_unsafe_disable_tls_verification(env: &Env) -> Option<bool> {
    parse_bool_env(env, "IMAP_UNSAFE_DISABLE_TLS_VERIFICATION")
}

fn read_allow_unsafe_plaintext(env: &Env) -> Option<bool> {
    parse_bool_env(env, "IMAP_ALLOW_UNSAFE_PLAINTEXT_AUTH")
}

fn read_port(env: &Env) -> Option<u16> {
    let raw: String = env.get("IMAP_PORT")?;
    raw.trim().parse().ok()
}

fn read_timeout_secs(env: &Env) -> Option<u64> {
    let raw: String = env.get("IMAP_TIMEOUT")?;
    raw.trim().parse().ok()
}

fn read_authentication(env: &Env) -> Option<String> {
    let raw: String = env.get("IMAP_AUTHENTICATION")?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Laravel for Rust configuration section populated from `IMAP_*` environment variables.
///
/// Mirrors `config/imap.php` from `webklex/laravel-imap` 6.2.0. Secrets (`password`) are
/// redacted in [`fmt::Debug`].
///
/// ```
/// use laravel::Application;
/// use laravel_rust_imap::ImapConfig;
///
/// let _builder = Application::configure().with_config(|config, _env| {
///     config.section_mut::<ImapConfig>().host = "imap.example.org".to_owned();
/// });
/// ```
#[derive(Clone, Section)]
#[non_exhaustive]
pub struct ImapConfig {
    /// Default account name (`IMAP_DEFAULT_ACCOUNT`, default `"default"`).
    #[env("IMAP_DEFAULT_ACCOUNT", default = "default".to_owned())]
    pub default_account: String,

    /// Default account IMAP server host (`IMAP_HOST`, default `"localhost"`).
    #[env("IMAP_HOST", default = "localhost".to_owned())]
    pub host: String,

    /// Default account IMAP server port (`IMAP_PORT`, default `993`).
    #[env(with = read_port, default = 993u16)]
    pub port: u16,

    /// Default account protocol (`IMAP_PROTOCOL`, default `"imap"`).
    #[env("IMAP_PROTOCOL", default = "imap".to_owned())]
    pub protocol: String,

    /// Default account encryption mode (`IMAP_ENCRYPTION`, default `"ssl"`).
    #[env("IMAP_ENCRYPTION", default = "ssl".to_owned())]
    pub encryption: String,
    /// Legacy verification setting, retained for configuration diagnostics.
    #[env(with = read_legacy_cert, default = true)]
    pub validate_cert: bool,

    /// Disable TLS certificate verification (`IMAP_UNSAFE_DISABLE_TLS_VERIFICATION`, default `false`).
    ///
    /// Setting this to `true` maps to [`TlsVerification::UnsafeSkipVerification`].
    #[env(with = read_unsafe_disable_tls_verification, default = false)]
    pub unsafe_disable_tls_verification: bool,

    /// Explicit opt-in allowing plaintext `LOGIN`/`XOAUTH2` when `encryption` is unencrypted
    /// (`IMAP_ALLOW_UNSAFE_PLAINTEXT_AUTH`, default `false`).
    #[env(with = read_allow_unsafe_plaintext, default = false)]
    pub allow_unsafe_plaintext_auth: bool,

    /// Default account username (`IMAP_USERNAME`, default `"root@example.com"`).
    #[env("IMAP_USERNAME", default = "root@example.com".to_owned())]
    pub username: String,

    /// Default account password or OAuth2 bearer token (`IMAP_PASSWORD`, default `""`).
    #[env("IMAP_PASSWORD", default = String::new())]
    pub password: String,

    /// Optional authentication mechanism (`IMAP_AUTHENTICATION`, default `None` for `LOGIN`, or
    /// `Some("oauth")` for `XOAUTH2`).
    #[env(with = read_authentication)]
    pub authentication: Option<String>,

    /// Default connection/command timeout in seconds (`IMAP_TIMEOUT`, default `30`).
    #[env(with = read_timeout_secs, default = 30u64)]
    pub timeout_secs: u64,

    /// Additional named accounts configured programmatically in `Application::with_config`.
    pub accounts: BTreeMap<String, AccountConfig>,

    /// Protocol and parser safety bounds applied to the default account.
    pub limits: ProtocolLimits,
}

impl fmt::Debug for ImapConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImapConfig")
            .field("default_account", &self.default_account)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("protocol", &self.protocol)
            .field("encryption", &self.encryption)
            .field(
                "unsafe_disable_tls_verification",
                &self.unsafe_disable_tls_verification,
            )
            .field("allow_unsafe_plaintext_auth", &self.allow_unsafe_plaintext_auth)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("authentication", &self.authentication)
            .field("timeout_secs", &self.timeout_secs)
            .field("accounts", &self.accounts)
            .field("limits", &self.limits)
            .finish()
    }
}

impl ImapConfig {
    /// Registers an additional named account.
    pub fn add_account(&mut self, name: impl Into<String>, account: AccountConfig) -> &mut Self {
        self.accounts.insert(name.into(), account);
        self
    }

    /// Converts this Laravel configuration section into a core [`Config`] and validates all
    /// configured accounts.
    pub fn to_core_config(&self) -> Result<Config, ConfigError> {
        if !self.validate_cert && !self.unsafe_disable_tls_verification {
            return Err(ConfigError::new(
                "IMAP_VALIDATE_CERT=false is not accepted silently; set IMAP_UNSAFE_DISABLE_TLS_VERIFICATION=true to disable TLS certificate verification explicitly",
            ));
        }
        let encryption = Encryption::parse(&self.encryption).map_err(|e| ConfigError::new(e.to_string()))?;
        let authentication = Authentication::parse(self.authentication.as_deref())
            .map_err(|e| ConfigError::new(e.to_string()))?;

        let timeout = Duration::from_secs(self.timeout_secs.max(1));
        let mut limits = self.limits.clone();
        limits.connect_timeout = timeout;
        limits.command_timeout = timeout;

        let mut default_acct = AccountConfig::new(&self.host, self.port)
            .with_encryption(encryption)
            .with_credentials(&self.username, &self.password)
            .with_unsafe_plaintext_auth(self.allow_unsafe_plaintext_auth)
            .with_limits(limits)
            .with_timeout(timeout);
        default_acct.protocol = self.protocol.clone();
        default_acct.authentication = authentication;
        if self.unsafe_disable_tls_verification {
            default_acct.tls_verification = TlsVerification::UnsafeSkipVerification;
        } else {
            default_acct.tls_verification = TlsVerification::DefaultRoots;
        }
        default_acct
            .validate()
            .map_err(|e| ConfigError::new(e.to_string()))?;

        let mut cfg = Config::new();
        let def_name = if self.default_account.trim().is_empty() {
            "default".to_owned()
        } else {
            self.default_account.clone()
        };
        cfg.set_default_account(def_name.clone());
        cfg.set_account(def_name, default_acct);

        for (name, acct) in &self.accounts {
            acct.validate()
                .map_err(|e| ConfigError::new(format!("account `{name}`: {e}")))?;
            cfg.set_account(name.clone(), acct.clone());
        }

        Ok(cfg)
    }

    /// Validates this configuration section.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let _ = self.to_core_config()?;
        Ok(())
    }
}
