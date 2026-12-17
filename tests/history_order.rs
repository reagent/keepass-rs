//! History is kept oldest first, the order KeePass and KeePassXC write and trim it in.
#![cfg(feature = "save_kdbx4")]
#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::io::Write as _;
use std::process::{Command, Stdio};

use keepass::{
    db::{fields, Database, EntryId, Times},
    DatabaseKey,
};

fn key() -> DatabaseKey {
    DatabaseKey::new().with_password(common::DEMO_PASSWORD)
}

/// An entry titled "v1", edited with tracking to "v2" and then "v3", each version a minute
/// newer than the last.
fn entry_edited_twice() -> (Database, EntryId) {
    let mut db = Database::new();
    db.config.kdf_config = common::fast_aes_kdf();
    let start = Times::now() - chrono::Duration::hours(1);

    let id = db
        .root_mut()
        .add_entry()
        .edit(|e| e.set_unprotected(fields::TITLE, "v1"))
        .id();
    db.entry_mut(id).unwrap().times.last_modification = Some(start);

    for (minutes, title) in [(1, "v2"), (2, "v3")] {
        db.entry_mut(id)
            .unwrap()
            .edit_tracking(|e| e.set_unprotected(fields::TITLE, title));
        db.entry_mut(id).unwrap().times.last_modification = Some(start + chrono::Duration::minutes(minutes));
    }
    (db, id)
}

fn history_titles(db: &Database, id: EntryId) -> Vec<String> {
    let entry = db.entry(id).unwrap();
    entry
        .history
        .as_ref()
        .map(|h| {
            h.get_entries()
                .iter()
                .map(|v| v.get_title().unwrap().to_string())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn tracked_edits_add_the_newest_version_last() {
    let (db, id) = entry_edited_twice();
    assert_eq!(db.entry(id).unwrap().get_title(), Some("v3"));
    assert_eq!(history_titles(&db, id), ["v1", "v2"]);
}

#[test]
fn history_order_survives_saving_and_reopening() {
    let (db, id) = entry_edited_twice();
    let db = common::save_then_open(&db, key());
    assert_eq!(history_titles(&db, id), ["v1", "v2"]);

    let entry = db.entry(id).unwrap();
    let times: Vec<_> = entry
        .history
        .as_ref()
        .unwrap()
        .get_entries()
        .iter()
        .map(|v| v.times.last_modification.unwrap())
        .collect();
    assert_eq!(times.len(), 2);
    assert!(times.is_sorted(), "history is not oldest first: {:?}", times);
}

/// KeePassXC trims history from the front when an entry has more versions than
/// `HistoryMaxItems`. With history saved newest first, its next edit would delete the newest
/// version and keep the oldest.
#[test_with::executable(keepassxc-cli)]
fn keepassxc_cli_trims_the_oldest_version_of_our_history() {
    let (mut db, id) = entry_edited_twice();
    db.meta.history_max_items = Some(2);

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("history.kdbx");
    std::fs::write(&path, common::save_to_vec(&db, key())).expect("write vault");

    // KeePassXC edits the entry once more: v3 joins the history, and the limit of 2 drops one.
    let mut child = Command::new("keepassxc-cli")
        .args(["edit", "--title", "v4"])
        .arg(&path)
        .arg("/v3")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn keepassxc-cli");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(format!("{}\n", common::DEMO_PASSWORD).as_bytes())
        .expect("write password");
    let out = child.wait_with_output().expect("wait keepassxc-cli");
    assert!(
        out.status.success(),
        "keepassxc-cli edit failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let db = Database::open(&mut std::fs::File::open(&path).unwrap(), key()).unwrap();
    assert_eq!(db.entry(id).unwrap().get_title(), Some("v4"));
    assert_eq!(history_titles(&db, id), ["v2", "v3"]);
}
