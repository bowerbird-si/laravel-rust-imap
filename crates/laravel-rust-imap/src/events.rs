//! Laravel IMAP events matching `Webklex\IMAP\Events\*` and an in-process [`ImapEventBus`].

use std::sync::{Arc, RwLock};

use laravel_rust_imap_core::{EventListener, Folder, ImapEvent, Message};

/// Dispatched when a new message arrives (e.g., during `IDLE`).
/// PHP equivalent: `Webklex\IMAP\Events\MessageNewEvent`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MessageNewEvent {
    /// The newly arrived message.
    pub message: Message,
}

/// Dispatched when a message is deleted.
/// PHP equivalent: `Webklex\IMAP\Events\MessageDeletedEvent`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MessageDeletedEvent {
    /// The deleted message.
    pub message: Message,
}

/// Dispatched when a message is restored (unsetting `\Deleted`).
/// PHP equivalent: `Webklex\IMAP\Events\MessageRestoredEvent`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MessageRestoredEvent {
    /// The restored message.
    pub message: Message,
}

/// Dispatched when a message is moved to another folder.
/// PHP equivalent: `Webklex\IMAP\Events\MessageMovedEvent`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MessageMovedEvent {
    /// The original message.
    pub old_message: Message,
    /// The moved message in the destination folder, if resolved.
    pub new_message: Option<Message>,
}

/// Dispatched when a message is copied to another folder.
/// PHP equivalent: `Webklex\IMAP\Events\MessageCopiedEvent`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MessageCopiedEvent {
    /// The original message.
    pub old_message: Message,
    /// The copied message in the destination folder, if resolved.
    pub new_message: Option<Message>,
}

/// Dispatched when a folder is created.
/// PHP equivalent: `Webklex\IMAP\Events\FolderNewEvent`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FolderNewEvent {
    /// The newly created folder.
    pub folder: Folder,
}

/// Dispatched when a folder is deleted.
/// PHP equivalent: `Webklex\IMAP\Events\FolderDeletedEvent`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FolderDeletedEvent {
    /// The deleted folder.
    pub folder: Folder,
}

/// Dispatched when a folder is renamed or moved.
/// PHP equivalent: `Webklex\IMAP\Events\FolderMovedEvent`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FolderMovedEvent {
    /// The previous folder state.
    pub old_folder: Folder,
    /// The renamed folder state, if fetched.
    pub new_folder: Option<Folder>,
}

/// Dispatched when a flag is added to a message.
/// PHP equivalent: `Webklex\IMAP\Events\FlagNewEvent`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FlagNewEvent {
    /// The affected message.
    pub message: Message,
    /// The flag added.
    pub flag: String,
}

/// Dispatched when a flag is removed from a message.
/// PHP equivalent: `Webklex\IMAP\Events\FlagDeletedEvent`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FlagDeletedEvent {
    /// The affected message.
    pub message: Message,
    /// The flag removed.
    pub flag: String,
}

/// Typed wrapper combining all 10 Laravel IMAP event structs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LaravelImapEvent {
    /// [`MessageNewEvent`].
    MessageNew(Box<MessageNewEvent>),
    /// [`MessageDeletedEvent`].
    MessageDeleted(Box<MessageDeletedEvent>),
    /// [`MessageRestoredEvent`].
    MessageRestored(Box<MessageRestoredEvent>),
    /// [`MessageMovedEvent`].
    MessageMoved(Box<MessageMovedEvent>),
    /// [`MessageCopiedEvent`].
    MessageCopied(Box<MessageCopiedEvent>),
    /// [`FolderNewEvent`].
    FolderNew(Box<FolderNewEvent>),
    /// [`FolderDeletedEvent`].
    FolderDeleted(Box<FolderDeletedEvent>),
    /// [`FolderMovedEvent`].
    FolderMoved(Box<FolderMovedEvent>),
    /// [`FlagNewEvent`].
    FlagNew(Box<FlagNewEvent>),
    /// [`FlagDeletedEvent`].
    FlagDeleted(Box<FlagDeletedEvent>),
}

impl From<ImapEvent> for LaravelImapEvent {
    fn from(event: ImapEvent) -> Self {
        match event {
            ImapEvent::MessageNew { message } => {
                Self::MessageNew(Box::new(MessageNewEvent { message: *message }))
            }
            ImapEvent::MessageDeleted { message } => {
                Self::MessageDeleted(Box::new(MessageDeletedEvent { message: *message }))
            }
            ImapEvent::MessageRestored { message } => {
                Self::MessageRestored(Box::new(MessageRestoredEvent { message: *message }))
            }
            ImapEvent::MessageMoved {
                old_message,
                new_message,
            } => Self::MessageMoved(Box::new(MessageMovedEvent {
                old_message: *old_message,
                new_message: new_message.map(|m| *m),
            })),
            ImapEvent::MessageCopied {
                old_message,
                new_message,
            } => Self::MessageCopied(Box::new(MessageCopiedEvent {
                old_message: *old_message,
                new_message: new_message.map(|m| *m),
            })),
            ImapEvent::FolderNew { folder } => Self::FolderNew(Box::new(FolderNewEvent { folder: *folder })),
            ImapEvent::FolderDeleted { folder } => {
                Self::FolderDeleted(Box::new(FolderDeletedEvent { folder: *folder }))
            }
            ImapEvent::FolderMoved {
                old_folder,
                new_folder,
            } => Self::FolderMoved(Box::new(FolderMovedEvent {
                old_folder: *old_folder,
                new_folder: new_folder.map(|f| *f),
            })),
            ImapEvent::FlagNew { message, flag } => Self::FlagNew(Box::new(FlagNewEvent {
                message: *message,
                flag,
            })),
            ImapEvent::FlagDeleted { message, flag } => Self::FlagDeleted(Box::new(FlagDeletedEvent {
                message: *message,
                flag,
            })),
            _ => Self::FolderDeleted(Box::new(FolderDeletedEvent {
                folder: Folder::from_list_entry(String::new(), None, &[], "/"),
            })),
        }
    }
}

type Subscriber = Arc<dyn Fn(&LaravelImapEvent) + Send + Sync>;

/// In-process event dispatcher registered as a singleton by [`crate::ImapServiceProvider`].
///
/// Bridges core [`ImapEvent`] callbacks to typed [`LaravelImapEvent`] subscribers.
#[derive(Clone, Default)]
pub struct ImapEventBus {
    subscribers: Arc<RwLock<Vec<Subscriber>>>,
}

impl std::fmt::Debug for ImapEventBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.subscribers.read().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("ImapEventBus")
            .field("subscribers", &count)
            .finish()
    }
}

impl ImapEventBus {
    /// Creates an empty event bus.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a listener invoked whenever an IMAP event is dispatched.
    pub fn listen<F>(&self, callback: F)
    where
        F: Fn(&LaravelImapEvent) + Send + Sync + 'static,
    {
        if let Ok(mut guard) = self.subscribers.write() {
            guard.push(Arc::new(callback));
        }
    }

    /// Dispatches a typed [`LaravelImapEvent`] to every registered subscriber.
    pub fn dispatch(&self, event: LaravelImapEvent) {
        let snapshot: Vec<Subscriber> = self.subscribers.read().map(|g| g.clone()).unwrap_or_default();
        for sub in snapshot {
            sub(&event);
        }
    }

    /// Returns a core [`EventListener`] bridging into this bus.
    #[must_use]
    pub fn as_core_listener(&self) -> EventListener {
        let bus = self.clone();
        Arc::new(move |ev: ImapEvent| {
            bus.dispatch(LaravelImapEvent::from(ev));
        })
    }
}
