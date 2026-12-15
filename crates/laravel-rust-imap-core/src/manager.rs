//! Multi-account IMAP client manager matching `Webklex\PHPIMAP\ClientManager`.

use std::collections::BTreeMap;

use crate::client::Client;
use crate::config::{AccountConfig, Config};
use crate::error::Result;
use crate::events::EventListener;

/// Manages named IMAP accounts and constructs [`Client`] instances.
///
/// PHP equivalent: `Webklex\PHPIMAP\ClientManager`.
#[derive(Clone)]
pub struct ClientManager {
    config: Config,
    cached_accounts: BTreeMap<String, AccountConfig>,
    listener: Option<EventListener>,
}

impl std::fmt::Debug for ClientManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientManager")
            .field("default_account", &self.config.default_account)
            .field("accounts", &self.cached_accounts.keys().collect::<Vec<_>>())
            .field("has_listener", &self.listener.is_some())
            .finish()
    }
}

impl Default for ClientManager {
    fn default() -> Self {
        Self::new(Config::default())
    }
}

impl ClientManager {
    /// Creates a manager from a [`Config`]. PHP: `new ClientManager($config)`.
    #[must_use]
    pub fn new(config: Config) -> Self {
        let cached_accounts = config.accounts.clone();
        Self {
            config,
            cached_accounts,
            listener: None,
        }
    }

    /// Returns the underlying [`Config`]. PHP: `ClientManager::getConfig()`.
    #[must_use]
    pub const fn config(&self) -> &Config {
        &self.config
    }

    /// Replaces the configuration. PHP: `ClientManager::setConfig()`.
    pub fn set_config(&mut self, config: Config) -> &mut Self {
        self.cached_accounts = config.accounts.clone();
        self.config = config;
        self
    }

    /// Sets the default account name. PHP: `Config::setDefaultAccount()`.
    pub fn set_default_account(&mut self, name: impl Into<String>) -> &mut Self {
        self.config.set_default_account(name);
        self
    }

    /// Sets an [`EventListener`] attached to every [`Client`] produced by this manager.
    pub fn set_event_listener(&mut self, listener: EventListener) -> &mut Self {
        self.listener = Some(listener);
        self
    }

    /// Resolves a named account (or the default account when `name` is `None`) into a [`Client`].
    ///
    /// PHP equivalent: `ClientManager::account($name = null)`.
    pub fn account(&self, name: Option<&str>) -> Result<Client> {
        let key = match name {
            Some(s) if !s.is_empty() && s != "null" => s,
            _ => self.config.default_account_name(),
        };
        let acct = self
            .cached_accounts
            .get(key)
            .or_else(|| self.config.account_config(Some(key)).ok())
            .cloned()
            .ok_or_else(|| {
                crate::error::ImapError::InvalidConfig(format!("IMAP account `{key}` is not configured"))
            })?;
        let mut client = Client::with_config(acct, self.config.clone());
        if let Some(ref listener) = self.listener {
            client.set_event_listener(listener.clone());
        }
        Ok(client)
    }

    /// Builds an ad-hoc [`Client`] from an explicit [`AccountConfig`] without modifying the
    /// configured accounts map.
    ///
    /// PHP equivalent: `ClientManager::make($options)`.
    #[must_use]
    pub fn make(&self, account: AccountConfig) -> Client {
        let mut client = Client::with_config(account, self.config.clone());
        if let Some(ref listener) = self.listener {
            client.set_event_listener(listener.clone());
        }
        client
    }
}
