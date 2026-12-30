//! High-level async IMAP client matching `Webklex\PHPIMAP\Client`, `Folder`, `Query`, and
//! `Message` server operations.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use tokio::io::AsyncWrite;

use crate::bodystructure::BodyStructure;
use crate::config::{AccountConfig, Config, FetchMode, FetchOrder, RfcMode, SequenceType};
use crate::encoding::encode_utf7_imap;
use crate::error::{ImapError, Result};
use crate::events::{EventListener, ImapEvent};
use crate::folder::{Folder, FolderStatus, MailboxSelectInfo};
use crate::message::{Header, Message};
use crate::protocol::{IdleNotification, ImapProtocol, QuotaInfo};
use crate::query::WhereQuery;

/// Paginated message result returned by [`Client::paginate`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PaginatedMessages {
    /// Messages on the current page.
    pub items: Vec<Message>,
    /// Total matching messages across all pages.
    pub total: usize,
    /// Items requested per page.
    pub per_page: usize,
    /// Current 1-based page number.
    pub current_page: usize,
    /// Last 1-based page number.
    pub last_page: usize,
}

/// Result of a query fetch, including any per-message errors recorded when `soft_fail` is enabled.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct QueryResult {
    /// Fetched messages in requested order.
    pub messages: Vec<Message>,
    /// Per-UID/MSGN errors captured when `soft_fail` was enabled.
    pub errors: BTreeMap<u32, ImapError>,
}

/// High-level async IMAP4rev1 client matching `Webklex\PHPIMAP\Client`.
pub struct Client {
    account: AccountConfig,
    config: Config,
    protocol: Option<ImapProtocol>,
    active_folder: Option<String>,
    listener: Option<EventListener>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("account", &self.account)
            .field("connected", &self.protocol.is_some())
            .field("active_folder", &self.active_folder)
            .finish()
    }
}

impl Client {
    /// Creates a disconnected client for `account` with default [`Config`] options.
    #[must_use]
    pub fn new(account: AccountConfig) -> Self {
        Self::with_config(account, Config::default())
    }

    /// Creates a disconnected client with explicit [`AccountConfig`] and [`Config`].
    #[must_use]
    pub fn with_config(account: AccountConfig, config: Config) -> Self {
        Self {
            account,
            config,
            protocol: None,
            active_folder: None,
            listener: None,
        }
    }

    /// Clones account, options, and event listener into a fresh disconnected client.
    ///
    /// PHP equivalent: `Client::clone()`.
    #[must_use]
    pub fn clone_disconnected(&self) -> Self {
        Self {
            account: self.account.clone(),
            config: self.config.clone(),
            protocol: None,
            active_folder: self.active_folder.clone(),
            listener: self.listener.clone(),
        }
    }

    /// Attaches an event listener receiving [`ImapEvent`] notifications.
    pub fn set_event_listener(&mut self, listener: EventListener) {
        self.listener = Some(listener);
    }

    fn emit(&self, event: ImapEvent) {
        if let Some(ref listener) = self.listener {
            listener(event);
        }
    }

    /// Returns the account configuration.
    #[must_use]
    pub const fn account_config(&self) -> &AccountConfig {
        &self.account
    }

    /// Returns the full [`Config`].
    #[must_use]
    pub const fn config(&self) -> &Config {
        &self.config
    }

    /// Returns the currently selected folder path (raw UTF7-IMAP), if any.
    #[must_use]
    pub fn active_folder(&self) -> Option<&str> {
        self.protocol.as_ref().filter(|p| !p.is_broken())?;
        self.active_folder.as_deref()
    }

    /// Returns the configured command timeout. PHP: `Client::getTimeout()`.
    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.account.timeout
    }

    /// Updates the connection/command timeout (and updates the active protocol if connected).
    /// PHP: `Client::setTimeout()`.
    pub fn set_timeout(&mut self, timeout: Duration) {
        self.account.timeout = timeout;
        self.account.limits.connect_timeout = timeout;
        self.account.limits.command_timeout = timeout;
        if let Some(ref mut proto) = self.protocol {
            proto.set_command_timeout(timeout);
        }
    }

    /// Connects and authenticates with the configured IMAP server.
    ///
    /// PHP equivalent: `Client::connect()`.
    pub async fn connect(&mut self) -> Result<()> {
        self.active_folder = None;
        if self.protocol.as_ref().is_some_and(ImapProtocol::is_broken) {
            self.protocol = None;
        }
        if self.protocol.is_some() {
            let _ = self.disconnect().await;
        }
        let proto = ImapProtocol::connect_and_authenticate(
            &self.account,
            self.config.options.uid_cache,
            self.config.options.debug,
        )
        .await?;
        self.protocol = Some(proto);
        Ok(())
    }

    /// Sends `LOGOUT` and drops the underlying connection.
    ///
    /// PHP equivalent: `Client::disconnect()`.
    pub async fn disconnect(&mut self) -> Result<()> {
        if let Some(mut proto) = self.protocol.take() {
            let _ = proto.logout().await;
        }
        self.active_folder = None;
        Ok(())
    }

    /// Disconnects (if connected) and reconnects cleanly.
    ///
    /// PHP equivalent: `Client::reconnect()`.
    pub async fn reconnect(&mut self) -> Result<()> {
        let _ = self.disconnect().await;
        self.connect().await
    }

    /// Checks whether the client is currently connected and responsive (`NOOP`).
    ///
    /// PHP equivalent: `Client::isConnected()`.
    pub async fn is_connected(&mut self) -> bool {
        let Some(ref mut proto) = self.protocol else {
            return false;
        };
        if proto.noop().await.is_ok() {
            true
        } else {
            self.protocol = None;
            self.active_folder = None;
            false
        }
    }

    /// Ensures the client is connected, reconnecting if needed. Returns `true` if a new
    /// connection was opened.
    ///
    /// PHP equivalent: `Client::checkConnection()`.
    pub async fn check_connection(&mut self) -> Result<bool> {
        if self.is_connected().await {
            Ok(false)
        } else {
            self.connect().await?;
            Ok(true)
        }
    }

    /// Returns a mutable reference to the underlying [`ImapProtocol`], connecting if necessary.
    pub async fn protocol_mut(&mut self) -> Result<&mut ImapProtocol> {
        if self.protocol.as_ref().is_none_or(ImapProtocol::is_broken) {
            self.connect().await?;
        }
        self.protocol
            .as_mut()
            .ok_or_else(|| ImapError::ConnectionFailed("not connected".into()))
    }

    // -----------------------------------------------------------------------
    // Server commands
    // -----------------------------------------------------------------------

    /// Returns the server's `CAPABILITY` tokens. PHP: `ImapProtocol::getCapabilities()`.
    pub async fn capabilities(&mut self) -> Result<Vec<String>> {
        self.protocol_mut().await?.capability().await
    }

    /// Sends `NOOP`. PHP: `ImapProtocol::noop()`.
    pub async fn noop(&mut self) -> Result<()> {
        self.protocol_mut().await?.noop().await
    }

    /// Sends RFC 2971 `ID`. PHP: `Client::Id()`.
    pub async fn id(&mut self, pairs: Option<&[(String, String)]>) -> Result<BTreeMap<String, String>> {
        self.protocol_mut().await?.id(pairs).await
    }

    /// Sends RFC 2087 `GETQUOTA "#user/<username>"`. PHP: `Client::getQuota()`.
    pub async fn quota(&mut self) -> Result<QuotaInfo> {
        let root = format!("#user/{}", self.account.username);
        self.protocol_mut().await?.get_quota(&root).await
    }

    /// Sends RFC 2087 `GETQUOTAROOT <mailbox>`. PHP: `Client::getQuotaRoot()`.
    pub async fn quota_root(&mut self, mailbox: &str) -> Result<QuotaInfo> {
        self.protocol_mut()
            .await?
            .get_quota_root(&encode_utf7_imap(mailbox))
            .await
    }

    /// Sends `EXPUNGE`. PHP: `Client::expunge()`.
    pub async fn expunge(&mut self) -> Result<()> {
        self.protocol_mut().await?.expunge().await
    }

    // -----------------------------------------------------------------------
    // Folder operations
    // -----------------------------------------------------------------------

    /// Lists folders, either hierarchically (`hierarchical = true`) or flat (`false`).
    ///
    /// PHP equivalent: `Client::getFolders($hierarchical, $parent_folder, $soft_fail)`.
    pub async fn folders(&mut self, hierarchical: bool, parent_folder: Option<&str>) -> Result<Vec<Folder>> {
        let mut remaining = self.account.limits.max_response_lines;
        self.list_level(
            hierarchical,
            parent_folder.map(encode_utf7_imap).as_deref(),
            0,
            &mut remaining,
        )
        .await
    }

    async fn list_level(
        &mut self,
        hierarchical: bool,
        parent_folder: Option<&str>,
        depth: usize,
        remaining: &mut usize,
    ) -> Result<Vec<Folder>> {
        let max_depth = self.account.limits.max_bodystructure_depth.min(64);
        if depth > max_depth {
            return Err(ImapError::LimitExceeded {
                limit: "max_bodystructure_depth",
                max: max_depth,
            });
        }
        let delim = self.config.options.delimiter.clone();
        let pattern = match (parent_folder, hierarchical) {
            (Some(parent), true) => format!("{parent}%"),
            (Some(parent), false) => format!("{parent}*"),
            (None, true) => "%".to_owned(),
            (None, false) => "*".to_owned(),
        };
        let raw_entries = self.protocol_mut().await?.list("", &pattern).await?;
        *remaining = remaining
            .checked_sub(raw_entries.len())
            .ok_or(ImapError::LimitExceeded {
                limit: "max_response_lines",
                max: self.account.limits.max_response_lines,
            })?;
        let mut out = Vec::with_capacity(raw_entries.len());
        for entry in raw_entries {
            let mut folder = Folder::from_list_entry(entry.path, entry.delimiter, &entry.flags, &delim);
            if hierarchical && folder.has_children {
                let child_prefix = format!("{}{}", folder.path, folder.delimiter);
                let children =
                    Box::pin(self.list_level(true, Some(&child_prefix), depth + 1, remaining)).await?;
                folder.children = children;
            }
            out.push(folder);
        }
        Ok(out)
    }

    /// Lists folders and populates each folder's `status` via `EXAMINE`.
    ///
    /// PHP equivalent: `Client::getFoldersWithStatus()`.
    pub async fn folders_with_status(
        &mut self,
        hierarchical: bool,
        parent_folder: Option<&str>,
    ) -> Result<Vec<Folder>> {
        let mut list = self.folders(hierarchical, parent_folder).await?;
        self.populate_folder_statuses(&mut list).await?;
        Ok(list)
    }

    async fn populate_folder_statuses(&mut self, folders: &mut [Folder]) -> Result<()> {
        for folder in folders.iter_mut() {
            if !folder.no_select {
                self.active_folder = None;
                let info = self.protocol_mut().await?.examine(&folder.path).await?;
                folder.status = Some(info);
            }
            if !folder.children.is_empty() {
                Box::pin(self.populate_folder_statuses(&mut folder.children)).await?;
            }
        }
        Ok(())
    }

    /// Finds a folder by path (if `name` contains the delimiter) or by leaf name.
    ///
    /// PHP equivalent: `Client::getFolder($folder_name, $delimiter, $utf7)`.
    pub async fn folder(&mut self, name_or_path: &str) -> Result<Option<Folder>> {
        let delim = self.config.options.delimiter.clone();
        if !delim.is_empty() && name_or_path.contains(&delim) {
            self.folder_by_path(name_or_path, false).await
        } else {
            self.folder_by_name(name_or_path).await
        }
    }

    /// Finds a folder by its decoded leaf name. PHP: `Client::getFolderByName()`.
    pub async fn folder_by_name(&mut self, name: &str) -> Result<Option<Folder>> {
        let all = self.folders(false, None).await?;
        Ok(all.into_iter().find(|f| f.name == name))
    }

    /// Finds a folder by its full path (UTF-8 unless `already_utf7` is `true`).
    ///
    /// PHP equivalent: `Client::getFolderByPath($folder_path, $utf7)`.
    pub async fn folder_by_path(&mut self, path: &str, already_utf7: bool) -> Result<Option<Folder>> {
        let wire_path = if already_utf7 {
            path.to_owned()
        } else {
            encode_utf7_imap(path)
        };
        let all = self.folders(false, None).await?;
        Ok(all.into_iter().find(|f| f.path == wire_path))
    }

    /// Opens (selects) a folder in read-write mode. Skips redundant `SELECT` if already active
    /// unless `force_select` is `true`.
    ///
    /// PHP equivalent: `Client::openFolder($folder_path, $force_select)`.
    pub async fn open_folder(
        &mut self,
        folder_path: &str,
        force_select: bool,
    ) -> Result<Option<MailboxSelectInfo>> {
        let wire_path = encode_utf7_imap(folder_path);
        if !force_select
            && self.active_folder.as_deref() == Some(wire_path.as_str())
            && self.protocol.as_ref().is_some_and(|p| {
                !p.is_broken() && p.selected.as_ref().is_some_and(|(path, _)| path == &wire_path)
            })
        {
            return Ok(None);
        }
        self.active_folder = None;
        let info = self.protocol_mut().await?.select(&wire_path).await?;
        self.active_folder = Some(wire_path);
        Ok(Some(info))
    }

    /// Selects a folder (always issuing `SELECT`). PHP: `Folder::select()`.
    pub async fn select_folder(&mut self, folder_path: &str) -> Result<MailboxSelectInfo> {
        let wire_path = encode_utf7_imap(folder_path);
        self.active_folder = None;
        let info = self.protocol_mut().await?.select(&wire_path).await?;
        self.active_folder = Some(wire_path);
        Ok(info)
    }

    /// Examines a folder read-only (`EXAMINE`). PHP: `Client::checkFolder()` / `Folder::examine()`.
    pub async fn examine_folder(&mut self, folder_path: &str) -> Result<MailboxSelectInfo> {
        let wire_path = encode_utf7_imap(folder_path);
        self.active_folder = None;
        self.protocol_mut().await?.examine(&wire_path).await
    }

    /// Queries folder counters (`STATUS`). PHP: `Folder::status()`.
    pub async fn folder_status(&mut self, folder_path: &str) -> Result<FolderStatus> {
        let wire_path = encode_utf7_imap(folder_path);
        self.protocol_mut().await?.status(&wire_path).await
    }

    /// Creates a new folder (encoding UTF-8 to `UTF7-IMAP` unless `already_utf7` is `true`),
    /// optionally runs `EXPUNGE`, fetches the created folder, and emits [`ImapEvent::FolderNew`].
    ///
    /// PHP equivalent: `Client::createFolder($folder_path, $expunge, $utf7)`.
    pub async fn create_folder(
        &mut self,
        folder_path: &str,
        expunge: bool,
        already_utf7: bool,
    ) -> Result<Folder> {
        let wire_path = if already_utf7 {
            folder_path.to_owned()
        } else {
            encode_utf7_imap(folder_path)
        };
        self.protocol_mut().await?.create_folder(&wire_path).await?;
        if expunge {
            self.expunge().await?;
        }
        let folder = self.folder_by_path(&wire_path, true).await?.unwrap_or_else(|| {
            Folder::from_list_entry(
                wire_path.clone(),
                Some(self.config.options.delimiter.clone()),
                &[],
                &self.config.options.delimiter,
            )
        });
        self.emit(ImapEvent::FolderNew {
            folder: Box::new(folder.clone()),
        });
        Ok(folder)
    }

    /// Renames (moves) a folder and emits [`ImapEvent::FolderMoved`].
    ///
    /// PHP equivalent: `Folder::rename()` / `Folder::move()`.
    pub async fn rename_folder(
        &mut self,
        old_path: &str,
        new_path: &str,
        expunge: bool,
    ) -> Result<Option<Folder>> {
        let old_wire = encode_utf7_imap(old_path);
        let new_wire = encode_utf7_imap(new_path);
        let old_folder = self.folder_by_path(&old_wire, true).await?.unwrap_or_else(|| {
            Folder::from_list_entry(
                old_wire.clone(),
                Some(self.config.options.delimiter.clone()),
                &[],
                &self.config.options.delimiter,
            )
        });
        self.protocol_mut()
            .await?
            .rename_folder(&old_wire, &new_wire)
            .await?;
        if self.active_folder.as_deref() == Some(old_wire.as_str()) {
            self.active_folder = Some(new_wire.clone());
        }
        if expunge {
            self.expunge().await?;
        }
        let new_folder = self.folder_by_path(&new_wire, true).await?;
        self.emit(ImapEvent::FolderMoved {
            old_folder: Box::new(old_folder),
            new_folder: new_folder.clone().map(Box::new),
        });
        Ok(new_folder)
    }

    /// Deletes a folder and emits [`ImapEvent::FolderDeleted`].
    ///
    /// PHP equivalent: `Client::deleteFolder()` / `Folder::delete()`.
    pub async fn delete_folder(&mut self, folder_path: &str, expunge: bool) -> Result<()> {
        let wire_path = encode_utf7_imap(folder_path);
        let existing = self.folder_by_path(&wire_path, true).await?;
        if self.active_folder.as_deref() == Some(wire_path.as_str()) {
            self.active_folder = None;
        }
        self.protocol_mut().await?.delete_folder(&wire_path).await?;
        if expunge {
            self.expunge().await?;
        }
        if let Some(folder) = existing {
            self.emit(ImapEvent::FolderDeleted {
                folder: Box::new(folder),
            });
        }
        Ok(())
    }

    /// Subscribes to a folder. PHP: `Folder::subscribe()`.
    pub async fn subscribe_folder(&mut self, folder_path: &str) -> Result<()> {
        let wire_path = encode_utf7_imap(folder_path);
        self.protocol_mut().await?.subscribe_folder(&wire_path).await
    }

    /// Unsubscribes from a folder. PHP: `Folder::unsubscribe()`.
    pub async fn unsubscribe_folder(&mut self, folder_path: &str) -> Result<()> {
        let wire_path = encode_utf7_imap(folder_path);
        self.protocol_mut().await?.unsubscribe_folder(&wire_path).await
    }

    /// Appends a raw RFC 5322 message and returns (UIDVALIDITY, UID) when available. PHP: `Folder::appendMessage()`.
    pub async fn append_message(
        &mut self,
        folder_path: &str,
        raw_message: &[u8],
        flags: Option<&[String]>,
        internal_date: Option<&str>,
    ) -> Result<Option<(u32, u32)>> {
        let wire_path = encode_utf7_imap(folder_path);
        self.protocol_mut()
            .await?
            .append(&wire_path, raw_message, flags, internal_date)
            .await
    }

    /// Fetches header overviews for a sequence range (default `"1:*"`) in `folder_path`.
    ///
    /// PHP equivalent: `Folder::overview($sequence)`.
    pub async fn overview(
        &mut self,
        folder_path: &str,
        sequence_range: Option<&str>,
    ) -> Result<BTreeMap<u32, Header>> {
        self.open_folder(folder_path, false).await?;
        let seq = sequence_range.unwrap_or("1:*");
        let seq_type = self.config.options.sequence;
        let fetched = self
            .protocol_mut()
            .await?
            .fetch(seq, &["UID", "RFC822.HEADER"], seq_type)
            .await?;

        let mut out = BTreeMap::new();
        for item in fetched {
            if let Some(raw_hdr_bytes) = item.header {
                let id = match seq_type {
                    SequenceType::Uid => match item.uid {
                        Some(uid) => uid,
                        None => continue,
                    },
                    SequenceType::Msgn => item.msgn,
                };
                let raw_hdr = String::from_utf8_lossy(&raw_hdr_bytes);
                let parsed = Header::parse(&raw_hdr, &self.config, &self.account.limits)?;
                out.insert(id, parsed);
            }
        }
        Ok(out)
    }

    // -----------------------------------------------------------------------
    // Query & Message retrieval
    // -----------------------------------------------------------------------

    /// Creates a [`WhereQuery`] preconfigured from this client's [`Config`].
    #[must_use]
    pub fn query_builder(&self) -> WhereQuery {
        WhereQuery::from_config(&self.config)
    }

    /// Executes a [`WhereQuery`] `SEARCH` in `folder_path` and returns matching IDs.
    ///
    /// PHP equivalent: `Query::search()`.
    pub async fn search(&mut self, folder_path: &str, query: &WhereQuery) -> Result<Vec<u32>> {
        self.open_folder(folder_path, false).await?;
        let args = query.compile_wire_args()?;
        self.protocol_mut()
            .await?
            .search(&args, query.get_sequence())
            .await
    }

    /// Counts messages matching `query` in `folder_path`. PHP: `Query::count()`.
    pub async fn count(&mut self, folder_path: &str, query: &WhereQuery) -> Result<usize> {
        Ok(self.search(folder_path, query).await?.len())
    }

    /// Executes `query` in `folder_path`, applying ordering, limit/page slicing, and fetching
    /// headers, flags, and bodies as configured.
    ///
    /// PHP equivalent: `Query::get()`.
    pub async fn fetch_messages(&mut self, folder_path: &str, query: &WhereQuery) -> Result<QueryResult> {
        let mut ids = self.search(folder_path, query).await?;
        if query.get_fetch_order() == FetchOrder::Desc {
            ids.reverse();
        }
        if let Some(limit) = query.get_limit() {
            let page = query.get_page().max(1);
            let start = (page - 1).saturating_mul(limit);
            ids = ids.into_iter().skip(start).take(limit).collect();
        }
        self.curate_messages(folder_path, &ids, query).await
    }

    /// Paginates `query` results in `folder_path`. PHP: `Query::paginate()`.
    pub async fn paginate(
        &mut self,
        folder_path: &str,
        query: &WhereQuery,
        per_page: usize,
        page: usize,
    ) -> Result<PaginatedMessages> {
        let per_page = per_page.max(1);
        let current_page = page.max(1);
        let mut all_ids = self.search(folder_path, query).await?;
        if query.get_fetch_order() == FetchOrder::Desc {
            all_ids.reverse();
        }
        let total = all_ids.len();
        let last_page = total.div_ceil(per_page).max(1);
        let start = (current_page - 1).saturating_mul(per_page);
        let page_ids: Vec<u32> = all_ids.into_iter().skip(start).take(per_page).collect();
        let res = self.curate_messages(folder_path, &page_ids, query).await?;
        Ok(PaginatedMessages {
            items: res.messages,
            total,
            per_page,
            current_page,
            last_page,
        })
    }

    /// Fetches messages matching `query` in chunks, invoking `callback(messages, page)`.
    ///
    /// PHP equivalent: `Query::chunked($callback, $chunk_size, $start_chunk)`.
    pub async fn chunked<F>(
        &mut self,
        folder_path: &str,
        query: &WhereQuery,
        chunk_size: usize,
        start_chunk: usize,
        mut callback: F,
    ) -> Result<()>
    where
        F: FnMut(Vec<Message>, usize) -> bool,
    {
        let chunk_size = chunk_size.max(1);
        let mut page = start_chunk.max(1);
        let mut all_ids = self.search(folder_path, query).await?;
        if query.get_fetch_order() == FetchOrder::Desc {
            all_ids.reverse();
        }
        let total = all_ids.len();
        loop {
            let start = (page - 1).saturating_mul(chunk_size);
            if start >= total {
                break;
            }
            let slice: Vec<u32> = all_ids.iter().skip(start).take(chunk_size).copied().collect();
            let res = self.curate_messages(folder_path, &slice, query).await?;
            if !callback(res.messages, page) {
                break;
            }
            page += 1;
        }
        Ok(())
    }

    /// Filters all UIDs in `folder_path` with `predicate` and fetches the matching messages.
    ///
    /// PHP equivalent: `Query::filter($closure)`.
    pub async fn filter_uids<F>(
        &mut self,
        folder_path: &str,
        query: &WhereQuery,
        mut predicate: F,
    ) -> Result<QueryResult>
    where
        F: FnMut(u32) -> bool,
    {
        self.open_folder(folder_path, false).await?;
        let map = self.protocol_mut().await?.uid_map().await?;
        let mut ids: Vec<u32> = map.values().copied().filter(|&uid| predicate(uid)).collect();
        if query.get_fetch_order() == FetchOrder::Desc {
            ids.reverse();
        }
        let mut uid_query = query.clone();
        uid_query = uid_query.sequence(SequenceType::Uid);
        self.curate_messages(folder_path, &ids, &uid_query).await
    }

    /// Fetches messages with `uid > threshold`. PHP: `Query::getByUidGreater()`.
    pub async fn fetch_by_uid_greater(
        &mut self,
        folder_path: &str,
        threshold: u32,
        query: &WhereQuery,
    ) -> Result<QueryResult> {
        self.filter_uids(folder_path, query, |uid| uid > threshold).await
    }

    /// Fetches messages with `uid >= threshold`. PHP: `Query::getByUidGreaterOrEqual()`.
    pub async fn fetch_by_uid_greater_or_equal(
        &mut self,
        folder_path: &str,
        threshold: u32,
        query: &WhereQuery,
    ) -> Result<QueryResult> {
        self.filter_uids(folder_path, query, |uid| uid >= threshold).await
    }

    /// Fetches messages with `uid < threshold`. PHP: `Query::getByUidLower()`.
    pub async fn fetch_by_uid_lower(
        &mut self,
        folder_path: &str,
        threshold: u32,
        query: &WhereQuery,
    ) -> Result<QueryResult> {
        self.filter_uids(folder_path, query, |uid| uid < threshold).await
    }

    /// Fetches messages with `uid <= threshold`. PHP: `Query::getByUidLowerOrEqual()`.
    pub async fn fetch_by_uid_lower_or_equal(
        &mut self,
        folder_path: &str,
        threshold: u32,
        query: &WhereQuery,
    ) -> Result<QueryResult> {
        self.filter_uids(folder_path, query, |uid| uid <= threshold).await
    }

    /// Fetches a single message by UID. PHP: `Query::getMessageByUid()`.
    pub async fn fetch_message_by_uid(&mut self, folder_path: &str, uid: u32) -> Result<Message> {
        let query = self.query_builder().sequence(SequenceType::Uid);
        let res = self.curate_messages(folder_path, &[uid], &query).await?;
        res.messages
            .into_iter()
            .next()
            .ok_or_else(|| ImapError::MessageNotFound(format!("UID {uid} in {folder_path}")))
    }

    /// Fetches a single message by message sequence number. PHP: `Query::getMessageByMsgn()`.
    pub async fn fetch_message_by_msgn(&mut self, folder_path: &str, msgn: u32) -> Result<Message> {
        let query = self.query_builder().sequence(SequenceType::Msgn);
        let res = self.curate_messages(folder_path, &[msgn], &query).await?;
        res.messages
            .into_iter()
            .next()
            .ok_or_else(|| ImapError::MessageNotFound(format!("MSGN {msgn} in {folder_path}")))
    }

    /// Fetches a message's raw body bytes using RFC 3501 `BODY.PEEK[TEXT]` so the `\Seen` flag is
    /// never mutated on the server.
    ///
    /// PHP equivalent: `Message::peek()` (improved to use `BODY.PEEK[TEXT]`).
    pub async fn peek_message_body(
        &mut self,
        folder_path: &str,
        id: u32,
        sequence: SequenceType,
    ) -> Result<Vec<u8>> {
        self.open_folder(folder_path, false).await?;
        let seq = id.to_string();
        let fetched = self
            .protocol_mut()
            .await?
            .fetch(&seq, &["BODY.PEEK[TEXT]"], sequence)
            .await?;
        fetched
            .into_iter()
            .find_map(|item| item.body)
            .ok_or_else(|| ImapError::MessageNotFound(format!("body for {id}")))
    }

    /// Fetches and parses a message's RFC 3501 `BODYSTRUCTURE`.
    pub async fn fetch_bodystructure(
        &mut self,
        folder_path: &str,
        id: u32,
        sequence: SequenceType,
    ) -> Result<BodyStructure> {
        self.open_folder(folder_path, false).await?;
        self.protocol_mut().await?.fetch_bodystructure(id, sequence).await
    }

    /// Streams a message body section (e.g., `"TEXT"` or `"1.2"`) to `writer` with a hard byte
    /// limit using `BODY.PEEK[<section>]`.
    pub async fn fetch_body_to_writer<W: AsyncWrite + Unpin>(
        &mut self,
        folder_path: &str,
        id: u32,
        section: &str,
        sequence: SequenceType,
        writer: &mut W,
        max_bytes: usize,
    ) -> Result<usize> {
        self.open_folder(folder_path, false).await?;
        self.protocol_mut()
            .await?
            .fetch_body_to_writer(id, section, sequence, writer, max_bytes)
            .await
    }

    async fn curate_messages(
        &mut self,
        folder_path: &str,
        ids: &[u32],
        query: &WhereQuery,
    ) -> Result<QueryResult> {
        let mut result = QueryResult::default();
        if ids.is_empty() {
            return Ok(result);
        }
        self.open_folder(folder_path, false).await?;

        let seq_set = ids.iter().map(u32::to_string).collect::<Vec<_>>().join(",");

        let mut fetch_items: Vec<&str> = vec!["UID", "RFC822.SIZE"];
        if query.get_fetch_flags() {
            fetch_items.push("FLAGS");
        }
        let header_item = match (self.account.rfc, query.get_fetch_mode()) {
            (_, FetchMode::Peek) => "BODY.PEEK[HEADER]",
            (RfcMode::Body, FetchMode::Read) => "BODY[HEADER]",
            (RfcMode::Rfc822, FetchMode::Read) => "RFC822.HEADER",
        };
        fetch_items.push(header_item);

        if query.get_fetch_body() {
            let body_item = match (self.account.rfc, query.get_fetch_mode()) {
                (_, FetchMode::Peek) => "BODY.PEEK[TEXT]",
                (RfcMode::Body, FetchMode::Read) => "BODY[TEXT]",
                (RfcMode::Rfc822, FetchMode::Read) => "RFC822.TEXT",
            };
            fetch_items.push(body_item);
        }

        let fetched = self
            .protocol_mut()
            .await?
            .fetch(&seq_set, &fetch_items, query.get_sequence())
            .await?;

        let mut by_id: BTreeMap<u32, crate::protocol::FetchedItem> = BTreeMap::new();
        for item in fetched {
            let key = match query.get_sequence() {
                SequenceType::Uid => match item.uid {
                    Some(uid) => uid,
                    None => continue,
                },
                SequenceType::Msgn => item.msgn,
            };
            by_id.insert(key, item);
        }

        for &id in ids {
            let Some(item) = by_id.remove(&id) else {
                let err = ImapError::MessageNotFound(format!("message {id} missing in FETCH"));
                if query.is_soft_fail() {
                    result.errors.insert(id, err);
                    continue;
                }
                return Err(err);
            };
            let raw_header = item
                .header
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            let raw_body = item.body.unwrap_or_default();
            let raw_flags = item.flags.unwrap_or_default();
            let uid = item.uid.unwrap_or_default();

            match Message::from_raw_parts(
                uid,
                item.msgn,
                raw_header,
                raw_body,
                raw_flags,
                &self.config,
                &self.account.limits,
            ) {
                Ok(mut msg) => {
                    if let Some(sz) = item.size {
                        msg.size = sz;
                    }
                    if let Some(proto) = &self.protocol
                        && let Some((path, validity)) = &proto.selected
                    {
                        msg.origin = Some((path.clone(), uid, *validity, proto.prefix));
                    }
                    msg.folder_path = Some(folder_path.to_owned());
                    result.messages.push(msg);
                }
                Err(err) => {
                    if query.is_soft_fail()
                        && !matches!(err, ImapError::LimitExceeded { .. } | ImapError::MimeError(_))
                    {
                        result.errors.insert(id, err);
                    } else {
                        return Err(err);
                    }
                }
            }
        }

        Ok(result)
    }

    // -----------------------------------------------------------------------
    // Message mutations (flags, copy, move, delete, restore, thread)
    // -----------------------------------------------------------------------

    async fn select_message(&mut self, folder: &str, msg: &Message) -> Result<()> {
        let Some((path, uid, validity, session)) = &msg.origin else {
            return Err(ImapError::MailboxChanged);
        };
        if *uid == 0
            || *uid != msg.uid
            || *path != encode_utf7_imap(folder)
            || msg.folder_path.as_deref() != Some(folder)
        {
            return Err(ImapError::MailboxChanged);
        }
        self.open_folder(folder, false).await?;
        let p = self.protocol_mut().await?;
        if p.selected.as_ref() != Some(&(path.clone(), *validity)) || (*validity == 0 && p.prefix != *session)
        {
            return Err(ImapError::MailboxChanged);
        }
        Ok(())
    }

    async fn destination_message(
        &mut self,
        folder: &str,
        source: &Message,
        status: &MailboxSelectInfo,
    ) -> Option<Message> {
        let assigned = self.protocol.as_ref()?.destination;
        let (validity, uid) = match assigned {
            Some((v, src, dst)) if src == 0 || src == source.uid => (v, dst),
            Some(_) => return None,
            None if !source.message_id().is_empty() => (status.uidvalidity, status.uidnext),
            None => return None,
        };
        if uid == 0 {
            return None;
        }
        let selected = self.select_folder(folder).await.ok()?;
        if validity != 0 && selected.uidvalidity != validity {
            return None;
        }
        let msg = self.fetch_message_by_uid(folder, uid).await.ok()?;
        (assigned.is_some() || msg.message_id() == source.message_id()).then_some(msg)
    }

    /// Adds one or more flags to a message and emits [`ImapEvent::FlagNew`].
    ///
    /// PHP equivalent: `Message::setFlag()` / `Message::addFlag()`.
    pub async fn set_flag(&mut self, folder_path: &str, message: &mut Message, flags: &[&str]) -> Result<()> {
        self.select_message(folder_path, message).await?;
        let wire_flags: Vec<String> = flags
            .iter()
            .map(|f| {
                let trimmed = f.trim();
                if trimmed.starts_with('\\') {
                    trimmed.to_owned()
                } else {
                    format!("\\{trimmed}")
                }
            })
            .collect();
        let seq = message.uid.to_string();
        self.protocol_mut()
            .await?
            .store(&seq, &wire_flags, true, true, SequenceType::Uid)
            .await?;

        for f in flags {
            let clean = f.trim().trim_start_matches('\\');
            if !message.has_flag(clean) {
                message.flags.push(clean.to_owned());
            }
            self.emit(ImapEvent::FlagNew {
                message: Box::new(message.clone()),
                flag: clean.to_owned(),
            });
        }
        Ok(())
    }

    /// Removes one or more flags from a message and emits [`ImapEvent::FlagDeleted`].
    ///
    /// PHP equivalent: `Message::unsetFlag()` / `Message::removeFlag()`.
    pub async fn unset_flag(
        &mut self,
        folder_path: &str,
        message: &mut Message,
        flags: &[&str],
    ) -> Result<()> {
        self.select_message(folder_path, message).await?;
        let wire_flags: Vec<String> = flags
            .iter()
            .map(|f| {
                let trimmed = f.trim();
                if trimmed.starts_with('\\') {
                    trimmed.to_owned()
                } else {
                    format!("\\{trimmed}")
                }
            })
            .collect();
        let seq = message.uid.to_string();
        self.protocol_mut()
            .await?
            .store(&seq, &wire_flags, false, true, SequenceType::Uid)
            .await?;

        for f in flags {
            let clean = f.trim().trim_start_matches('\\');
            message
                .flags
                .retain(|existing| !existing.eq_ignore_ascii_case(clean));
            self.emit(ImapEvent::FlagDeleted {
                message: Box::new(message.clone()),
                flag: clean.to_owned(),
            });
        }
        Ok(())
    }

    /// Copies a message to `target_folder`, returns the new message if its identity is confirmed,
    /// and emits [`ImapEvent::MessageCopied`].
    ///
    /// PHP equivalent: `Message::copy()`.
    pub async fn copy_message(
        &mut self,
        source_folder: &str,
        message: &Message,
        target_folder: &str,
        _expunge: bool,
    ) -> Result<Option<Message>> {
        let target_wire = encode_utf7_imap(target_folder);
        let target_status = self.examine_folder(target_folder).await?;

        self.select_message(source_folder, message).await?;
        let seq = message.uid.to_string();
        self.protocol_mut()
            .await?
            .copy(&seq, &target_wire, SequenceType::Uid)
            .await?;

        let new_msg = self
            .destination_message(target_folder, message, &target_status)
            .await;
        self.emit(ImapEvent::MessageCopied {
            old_message: Box::new(message.clone()),
            new_message: new_msg.clone().map(Box::new),
        });
        Ok(new_msg)
    }

    /// Moves a message to `target_folder` (using RFC 6851 `MOVE` with RFC 4315 fallback),
    /// returns the source disposition and the identified message in `target_folder`, and emits [`ImapEvent::MessageMoved`].
    ///
    /// PHP equivalent: `Message::move()`.
    pub async fn move_message(
        &mut self,
        source_folder: &str,
        message: &Message,
        target_folder: &str,
        _expunge: bool,
    ) -> Result<(crate::Removal, Option<Message>)> {
        let target_wire = encode_utf7_imap(target_folder);
        let target_status = self.examine_folder(target_folder).await?;

        self.select_message(source_folder, message).await?;
        let seq = message.uid.to_string();
        let removal = self
            .protocol_mut()
            .await?
            .move_messages(&seq, &target_wire, SequenceType::Uid)
            .await?;

        let new_msg = self
            .destination_message(target_folder, message, &target_status)
            .await;
        self.emit(ImapEvent::MessageMoved {
            old_message: Box::new(message.clone()),
            new_message: new_msg.clone().map(Box::new),
        });
        Ok((removal, new_msg))
    }

    /// Marks a message `\Deleted`, optionally moves it to trash (`force_move`), optionally
    /// runs `UID EXPUNGE` with UIDPLUS, and emits [`ImapEvent::MessageDeleted`].
    ///
    /// PHP equivalent: `Message::delete($expunge, $trash_path, $force_move)`.
    pub async fn delete_message(
        &mut self,
        folder_path: &str,
        message: &mut Message,
        expunge: bool,
        trash_path: Option<&str>,
        force_move: bool,
    ) -> Result<crate::Removal> {
        let removal = if force_move {
            let trash = trash_path
                .filter(|s| !s.is_empty())
                .unwrap_or(&self.config.options.common_folders.trash)
                .to_owned();
            if trash.is_empty() {
                return Err(ImapError::InvalidConfig("trash folder required".into()));
            }
            self.move_message(folder_path, message, &trash, false).await?.0
        } else {
            self.set_flag(folder_path, message, &["Deleted"]).await?;
            if expunge {
                self.protocol_mut()
                    .await?
                    .expunge_uid(&message.uid.to_string())
                    .await?
            } else {
                crate::Removal::Flagged
            }
        };
        self.emit(ImapEvent::MessageDeleted {
            message: Box::new(message.clone()),
        });
        Ok(removal)
    }

    /// Unsets `\Deleted` on a message and emits
    /// [`ImapEvent::MessageRestored`].
    ///
    /// PHP equivalent: `Message::restore($expunge)`.
    pub async fn restore_message(
        &mut self,
        folder_path: &str,
        message: &mut Message,
        _expunge: bool,
    ) -> Result<()> {
        self.unset_flag(folder_path, message, &["Deleted"]).await?;

        self.emit(ImapEvent::MessageRestored {
            message: Box::new(message.clone()),
        });
        Ok(())
    }

    /// Collects related messages in the same thread across `folder_path` and optional
    /// `sent_folder` by matching `Message-ID` and `In-Reply-To`.
    ///
    /// PHP equivalent: `Message::thread($sent_folder)`.
    pub async fn thread_messages(
        &mut self,
        folder_path: &str,
        seed: &Message,
        sent_folder: Option<&str>,
    ) -> Result<Vec<Message>> {
        let mut seen_ids: BTreeSet<String> = BTreeSet::new();
        let mut collected: Vec<Message> = Vec::new();
        let mut frontier: Vec<String> = Vec::new();

        if !seed.header.message_id.is_empty() {
            seen_ids.insert(seed.header.message_id.clone());
            frontier.push(seed.header.message_id.clone());
        }
        if !seed.header.in_reply_to.is_empty() {
            frontier.extend(
                seed.header
                    .in_reply_to
                    .split_whitespace()
                    .take(32)
                    .map(str::to_owned),
            );
        }
        collected.push(seed.clone());

        let mut folders_to_search = vec![folder_path.to_owned()];
        if let Some(sent) = sent_folder
            && sent != folder_path
        {
            folders_to_search.push(sent.to_owned());
        }

        let mut searched_keys: BTreeSet<String> = BTreeSet::new();
        let mut remaining = 100usize;
        let mut searches = 32usize;
        while let Some(mid) = frontier.pop() {
            if mid.is_empty() || !searched_keys.insert(mid.clone()) {
                continue;
            }
            for folder in &folders_to_search {
                let q_replies = self.query_builder().where_in_reply_to(&mid);
                if remaining == 0 || searches == 0 || collected.len() >= 100 {
                    return Ok(collected);
                }
                searches -= 1;
                if let Ok(res) = self.fetch_messages(folder, &q_replies.limit(remaining, 1)).await {
                    remaining = remaining.saturating_sub(res.messages.len());
                    for msg in res.messages {
                        if collected.len() >= 100 {
                            return Ok(collected);
                        }
                        if !msg.header.in_reply_to.split_whitespace().any(|id| id == mid) {
                            continue;
                        }
                        if !msg.header.message_id.is_empty() && seen_ids.insert(msg.header.message_id.clone())
                        {
                            frontier.push(msg.header.message_id.clone());
                            collected.push(msg);
                        }
                    }
                }
                let q_id = self.query_builder().where_message_id(&mid);
                if remaining == 0 || searches == 0 || collected.len() >= 100 {
                    return Ok(collected);
                }
                searches -= 1;
                if let Ok(res) = self.fetch_messages(folder, &q_id.limit(remaining, 1)).await {
                    remaining = remaining.saturating_sub(res.messages.len());
                    for msg in res.messages {
                        if collected.len() >= 100 {
                            return Ok(collected);
                        }
                        if msg.header.message_id != mid {
                            continue;
                        }
                        if !msg.header.message_id.is_empty() && seen_ids.insert(msg.header.message_id.clone())
                        {
                            if !msg.header.in_reply_to.is_empty() {
                                frontier.extend(
                                    msg.header
                                        .in_reply_to
                                        .split_whitespace()
                                        .take(searches)
                                        .map(str::to_owned),
                                );
                            }
                            collected.push(msg);
                        }
                    }
                }
            }
        }

        Ok(collected)
    }

    // -----------------------------------------------------------------------
    // RFC 2177 IDLE
    // -----------------------------------------------------------------------

    /// Monitors `folder_path` using RFC 2177 `IDLE` up to `timeout` (bounded by
    /// [`crate::limits::MAX_IDLE_TIMEOUT`]).
    ///
    /// When `* <n> EXISTS` arrives, exits `IDLE` cleanly via `DONE`, fetches the newly arrived
    /// message, invokes `on_message`, and emits [`ImapEvent::MessageNew`]. Returning `false` from
    /// `on_message` ends the IDLE loop cleanly.
    ///
    /// PHP equivalent: `Folder::idle($callback, $timeout)`.
    pub async fn idle_folder<F>(
        &mut self,
        folder_path: &str,
        timeout: Duration,
        mut on_message: F,
    ) -> Result<()>
    where
        F: FnMut(Message) -> bool,
    {
        let caps = self.capabilities().await?;
        if !caps.iter().any(|c| c.eq_ignore_ascii_case("IDLE")) {
            return Err(ImapError::CapabilityNotSupported("IDLE".into()));
        }

        let mut count = self.select_folder(folder_path).await?.exists;
        if timeout.is_zero() || timeout > crate::limits::MAX_IDLE_TIMEOUT {
            return Err(ImapError::InvalidConfig("invalid IDLE timeout".into()));
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let wait = deadline.saturating_duration_since(tokio::time::Instant::now());
            if wait.is_zero() {
                break;
            }
            let mut next = count;
            self.protocol_mut()
                .await?
                .idle(wait, |event| match event {
                    IdleNotification::Exists(n) => {
                        next = n;
                        n <= count
                    }
                    IdleNotification::Expunge(_) => {
                        count = count.saturating_sub(1);
                        next = next.saturating_sub(1);
                        true
                    }
                    _ => true,
                })
                .await?;
            if next <= count {
                break;
            }
            while count < next {
                count += 1;
                let msg = self.fetch_message_by_msgn(folder_path, count).await?;
                if tokio::time::Instant::now() < deadline
                    && let Some(n) = self.protocol.as_ref().and_then(|p| p.latest_exists)
                {
                    next = n;
                }
                self.emit(ImapEvent::MessageNew {
                    message: Box::new(msg.clone()),
                });
                if !on_message(msg) {
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}
