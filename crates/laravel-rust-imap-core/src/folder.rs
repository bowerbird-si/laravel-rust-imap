//! Folder metadata, `SELECT`/`EXAMINE` responses, and `STATUS` summaries matching
//! `Webklex\PHPIMAP\Folder`.

use crate::encoding::decode_utf7_imap;

/// Mailbox metadata returned by RFC 3501 `SELECT` or `EXAMINE`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct MailboxSelectInfo {
    /// Mailbox flags advertised by `* FLAGS (...)`.
    pub flags: Vec<String>,
    /// Number of messages (`* N EXISTS`).
    pub exists: u32,
    /// Number of recent messages (`* N RECENT`).
    pub recent: u32,
    /// First unseen sequence number (`* OK [UNSEEN N]`), if reported.
    pub unseen: Option<u32>,
    /// Mailbox `UIDVALIDITY`.
    pub uidvalidity: u32,
    /// Predicted next `UIDNEXT`.
    pub uidnext: u32,
    /// Whether the folder was opened read-only (`EXAMINE`).
    pub read_only: bool,
}

/// Mailbox counters returned by RFC 3501 `STATUS`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct FolderStatus {
    /// Total message count (`MESSAGES`).
    pub messages: u32,
    /// Recent message count (`RECENT`).
    pub recent: u32,
    /// Unseen message count (`UNSEEN`).
    pub unseen: u32,
    /// Predicted next UID (`UIDNEXT`).
    pub uidnext: u32,
    /// Mailbox `UIDVALIDITY`.
    pub uidvalidity: u32,
}

/// An IMAP folder matching `Webklex\PHPIMAP\Folder`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Folder {
    /// Raw server mailbox path (modified UTF-7 `UTF7-IMAP`).
    pub path: String,
    /// Decoded UTF-8 full folder path.
    pub full_name: String,
    /// Leaf folder name after the last delimiter.
    pub name: String,
    /// Hierarchy delimiter (default `"/"`).
    pub delimiter: String,
    /// `\NoInferiors` attribute.
    pub no_inferiors: bool,
    /// `\NoSelect` attribute.
    pub no_select: bool,
    /// `\Marked` attribute.
    pub marked: bool,
    /// `\HasChildren` attribute.
    pub has_children: bool,
    /// `\Referral` attribute.
    pub referral: bool,
    /// Nested child folders (populated by hierarchical listing).
    pub children: Vec<Folder>,
    /// Optional status populated by `get_folders_with_status` / `load_status`.
    pub status: Option<MailboxSelectInfo>,
}

impl Folder {
    /// Builds a [`Folder`] from an IMAP `LIST` entry (`path`, `delimiter`, `flags`).
    #[must_use]
    pub fn from_list_entry(
        raw_path: String,
        delimiter: Option<String>,
        flags: &[String],
        default_delimiter: &str,
    ) -> Self {
        let delim = delimiter
            .filter(|d| !d.is_empty() && d != " ")
            .unwrap_or_else(|| default_delimiter.to_owned());
        let full_name = decode_utf7_imap(&raw_path).unwrap_or_else(|_| raw_path.clone());
        let name = if delim.is_empty() {
            full_name.clone()
        } else {
            full_name.rsplit(&delim).next().unwrap_or(&full_name).to_owned()
        };

        let mut no_inferiors = false;
        let mut no_select = false;
        let mut marked = false;
        let mut has_children = false;
        let mut referral = false;

        for flag in flags {
            let lower = flag.to_ascii_lowercase();
            match lower.as_str() {
                "\\noinferiors" => no_inferiors = true,
                "\\noselect" => no_select = true,
                "\\marked" => marked = true,
                "\\haschildren" => has_children = true,
                "\\referral" => referral = true,
                _ => {}
            }
        }

        Self {
            path: raw_path,
            full_name,
            name,
            delimiter: delim,
            no_inferiors,
            no_select,
            marked,
            has_children,
            referral,
            children: Vec::new(),
            status: None,
        }
    }

    /// Returns `true` if the server reported `\HasChildren` or child folders were populated.
    #[must_use]
    pub fn has_children(&self) -> bool {
        self.has_children || !self.children.is_empty()
    }
}
