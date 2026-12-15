//! Laravel for Rust service provider matching `Webklex\IMAP\Providers\LaravelServiceProvider`.

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel_rust_imap_core::ClientManager;

use crate::config::ImapConfig;
use crate::events::ImapEventBus;

/// Registers [`ImapConfig`], [`ImapEventBus`], and the [`ClientManager`] singleton.
///
/// PHP equivalent: `Webklex\IMAP\Providers\LaravelServiceProvider`.
///
/// ```
/// use laravel::Application;
/// use laravel_rust_imap::ImapServiceProvider;
///
/// let _builder = Application::configure().with_providers(|providers| {
///     providers.add(ImapServiceProvider::new());
/// });
/// ```
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct ImapServiceProvider;

impl ImapServiceProvider {
    /// Creates the service provider.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl ServiceProvider for ImapServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.singleton(|_app: Container| async move { Ok(ImapEventBus::new()) });

        app.singleton(|app: Container| async move {
            let section = app.config().section::<ImapConfig>().clone();
            let core_cfg = section
                .to_core_config()
                .map_err(|err| laravel::abort_with(500, err.to_string()))?;
            let bus = app.resolve::<ImapEventBus>().await?;
            let mut manager = ClientManager::new(core_cfg);
            manager.set_event_listener(bus.as_core_listener());
            Ok(manager)
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let section = app.config().section::<ImapConfig>();
        section
            .validate()
            .map_err(|err| laravel::abort_with(500, err.to_string()))?;
        app.resolve::<ClientManager>().await?;
        Ok(())
    }
}
