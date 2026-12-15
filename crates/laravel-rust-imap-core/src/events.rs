//! Domain events emitted during IMAP mailbox mutations matching `Webklex\IMAP\Events\*`.

use std::sync::Arc;

use crate::folder::Folder;
use crate::message::Message;

/// IMAP domain events corresponding to the 10 event classes in `webklex/laravel-imap`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImapEvent {
    /// A new message arrived (for example during `IDLE`). PHP: `MessageNewEvent`.
    MessageNew {
        /// The newly arrived message.
        message: Box<Message>,
    },
    /// A message was marked deleted / expunged. PHP: `MessageDeletedEvent`.
    MessageDeleted {
        /// The deleted message.
        message: Box<Message>,
    },
    /// A message was restored (unsetting `\Deleted`). PHP: `MessageRestoredEvent`.
    MessageRestored {
        /// The restored message.
        message: Box<Message>,
    },
    /// A message was moved to another folder. PHP: `MessageMovedEvent`.
    MessageMoved {
        /// The original message.
        old_message: Box<Message>,
        /// The newly created message in the target folder, if resolved.
        new_message: Option<Box<Message>>,
    },
    /// A message was copied to another folder. PHP: `MessageCopiedEvent`.
    MessageCopied {
        /// The original message.
        old_message: Box<Message>,
        /// The newly created message in the target folder, if resolved.
        new_message: Option<Box<Message>>,
    },
    /// A folder was created. PHP: `FolderNewEvent`.
    FolderNew {
        /// The created folder.
        folder: Box<Folder>,
    },
    /// A folder was deleted. PHP: `FolderDeletedEvent`.
    FolderDeleted {
        /// The deleted folder.
        folder: Box<Folder>,
    },
    /// A folder was renamed/moved. PHP: `FolderMovedEvent`.
    FolderMoved {
        /// The previous folder state.
        old_folder: Box<Folder>,
        /// The renamed folder state, if fetched.
        new_folder: Option<Box<Folder>>,
    },
    /// A flag was added to a message. PHP: `FlagNewEvent`.
    FlagNew {
        /// The affected message.
        message: Box<Message>,
        /// The flag added.
        flag: String,
    },
    /// A flag was removed from a message. PHP: `FlagDeletedEvent`.
    FlagDeleted {
        /// The affected message.
        message: Box<Message>,
        /// The flag removed.
        flag: String,
    },
}

/// Callback listener receiving [`ImapEvent`] notifications from a [`crate::Client`].
pub type EventListener = Arc<dyn Fn(ImapEvent) + Send + Sync>;
