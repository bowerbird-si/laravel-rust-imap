//! Bounded IMAP IDLE command runner matching `Webklex\IMAP\Commands\ImapIdleCommand` (`imap:idle`).

use std::time::Duration;

use laravel_rust_imap_core::{Client, ClientManager, Message, Result};

/// Command runner for monitoring an IMAP folder via RFC 2177 `IDLE`.
///
/// PHP equivalent: `Webklex\IMAP\Commands\ImapIdleCommand` (`php artisan imap:idle`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ImapIdleCommand {
    /// Account name in [`ClientManager`] (default `"default"`).
    pub account: String,
    /// Folder path to monitor (default `"INBOX"`).
    pub folder_name: String,
    /// IDLE wait timeout (default 300 seconds, capped at RFC 2177's 29 minutes).
    pub timeout: Duration,
}

impl Default for ImapIdleCommand {
    fn default() -> Self {
        Self {
            account: "default".into(),
            folder_name: "INBOX".into(),
            timeout: Duration::from_secs(300),
        }
    }
}

impl ImapIdleCommand {
    /// Creates an `imap:idle` runner with default account `"default"` and folder `"INBOX"`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the account name to connect to.
    #[must_use]
    pub fn with_account(mut self, account: impl Into<String>) -> Self {
        self.account = account.into();
        self
    }

    /// Sets the folder path to monitor.
    #[must_use]
    pub fn with_folder(mut self, folder: impl Into<String>) -> Self {
        self.folder_name = folder.into();
        self
    }

    /// Sets the IDLE wait timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Connects the configured account from `manager`, monitors `folder_name`, invokes
    /// `on_new_message` for each arriving [`Message`] (stopping when it returns `false`), and
    /// disconnects cleanly.
    pub async fn run<F>(&self, manager: &ClientManager, on_new_message: F) -> Result<()>
    where
        F: FnMut(Message) -> bool,
    {
        let mut client = manager.account(Some(&self.account))?;
        client.connect().await?;
        let res = self.run_with_client(&mut client, on_new_message).await;
        let _ = client.disconnect().await;
        res
    }

    /// Runs the IDLE handler on an already-connected [`Client`].
    pub async fn run_with_client<F>(&self, client: &mut Client, on_new_message: F) -> Result<()>
    where
        F: FnMut(Message) -> bool,
    {
        client
            .idle_folder(&self.folder_name, self.timeout, on_new_message)
            .await
    }
}
