//! Facade-style container helpers matching `Webklex\IMAP\Facades\Client`.

use std::sync::Arc;

use laravel::container::Container;
use laravel_rust_imap_core::{AccountConfig, Client, ClientManager};

/// Facade entry point for resolving IMAP clients from the Laravel for Rust [`Container`].
///
/// PHP equivalent: `Webklex\IMAP\Facades\Client`.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Imap;

impl Imap {
    /// Resolves the singleton [`ClientManager`] registered by [`crate::ImapServiceProvider`].
    pub async fn manager(app: &Container) -> laravel::Result<Arc<ClientManager>> {
        app.resolve::<ClientManager>().await
    }

    /// Resolves a named account (or the default account when `name` is `None`).
    ///
    /// PHP equivalent: `Client::account($name = null)`.
    pub async fn account(app: &Container, name: Option<&str>) -> laravel::Result<Client> {
        let manager = Self::manager(app).await?;
        manager
            .account(name)
            .map_err(|err| laravel::abort_with(500, err.to_string()))
    }

    /// Resolves the default IMAP [`Client`].
    ///
    /// PHP equivalent: `Client::account()` (or `Client::connect()` via `__call`).
    pub async fn client(app: &Container) -> laravel::Result<Client> {
        Self::account(app, None).await
    }

    /// Creates an ad-hoc [`Client`] using `account` without altering registered accounts.
    ///
    /// PHP equivalent: `Client::make($options)`.
    pub async fn make(app: &Container, account: AccountConfig) -> laravel::Result<Client> {
        let manager = Self::manager(app).await?;
        Ok(manager.make(account))
    }
}
