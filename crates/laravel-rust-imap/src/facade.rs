//! Facade-style helpers matching `Webklex\IMAP\Facades\Client`.

use std::sync::Arc;

use laravel::Application;
use laravel::container::{Container, Inject};
use laravel_rust_imap_core::{AccountConfig, Client, ClientManager};

/// Facade entry point for resolving IMAP clients from a Laravel for Rust [`Application`] or
/// [`Container`].
///
/// PHP equivalent: `Webklex\IMAP\Facades\Client`.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Imap;

impl Imap {
    /// Resolves the singleton [`ClientManager`] from an [`Application`].
    pub async fn manager(app: &Application) -> Inject<ClientManager> {
        app.resolve::<ClientManager>().await
    }

    /// Resolves a named account (or the default account when `name` is `None`) from an
    /// [`Application`].
    ///
    /// PHP equivalent: `Client::account($name = null)`.
    pub async fn account(app: &Application, name: Option<&str>) -> laravel::Result<Client> {
        let manager = Self::manager(app).await;
        manager
            .account(name)
            .map_err(|err| laravel::abort_with(500, err.to_string()))
    }

    /// Resolves the default IMAP [`Client`] from an [`Application`].
    ///
    /// PHP equivalent: `Client::account()`.
    pub async fn client(app: &Application) -> laravel::Result<Client> {
        Self::account(app, None).await
    }

    /// Creates an ad-hoc [`Client`] using `account` without altering registered accounts.
    ///
    /// PHP equivalent: `Client::make($options)`.
    pub async fn make(app: &Application, account: AccountConfig) -> Client {
        let manager = Self::manager(app).await;
        manager.make(account)
    }

    /// Resolves the singleton [`ClientManager`] from a [`Container`] (e.g., inside a service
    /// provider or request handler).
    pub async fn manager_in(container: &Container) -> laravel::Result<Arc<ClientManager>> {
        container.resolve::<ClientManager>().await
    }

    /// Resolves a named or default account [`Client`] from a [`Container`].
    pub async fn account_in(container: &Container, name: Option<&str>) -> laravel::Result<Client> {
        let manager = Self::manager_in(container).await?;
        manager
            .account(name)
            .map_err(|err| laravel::abort_with(500, err.to_string()))
    }

    /// Creates an ad-hoc [`Client`] from a [`Container`].
    pub async fn make_in(container: &Container, account: AccountConfig) -> laravel::Result<Client> {
        let manager = Self::manager_in(container).await?;
        Ok(manager.make(account))
    }
}
