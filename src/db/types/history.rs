use crate::db::Entry;

/// An entry's history: its earlier versions, oldest first.
///
/// This is the order KeePass and KeePassXC write to the file, and the order they assume when
/// they trim history to `HistoryMaxItems`: they drop versions from the front.
#[derive(Debug, Default, Eq, PartialEq, Clone)]
#[cfg_attr(feature = "serialization", derive(serde::Serialize))]
pub struct History {
    pub(crate) entries: Vec<Entry>,
}

impl History {
    /// Add a version to the end of the history, as the newest one
    pub fn add_entry(&mut self, mut entry: Entry) {
        // DISCUSS: should we make sure that the last modification time is not the same
        // or older than the newest entry in the history (the last one)?

        // Remove the history from the new history entry to avoid having
        // an exponential number of history entries.
        entry.history.take();

        self.entries.push(entry);
    }

    /// Get the history entries, oldest first
    pub fn get_entries(&self) -> &Vec<Entry> {
        &self.entries
    }
}
