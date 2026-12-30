//! Regression tests for save integrity: stale-save detection via `Document::edit_epoch`,
//! in-place saves after the path was replaced, saves after the open file was modified, the
//! modes and owners of saved and exported files, flushing the directory after a save, and
//! saving through symbolic links and to files with other hard links.

use std::fs::File;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime};

use nybble_core::document::ExternalChange;
use nybble_core::{ByteSource, CoreError, Document, MatchRuns, SaveStrategy, SearchMatch};
use tempfile::tempdir;

/// Returns the permission bits (including set-ID bits) of `path`.
#[cfg(unix)]
fn file_mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Runs the test `test_name` again in a child process whose umask is `umask`, so that mode
/// expectations do not depend on the umask of whoever runs the tests. Returns `true` in the
/// child, which should run the test body, and `false` in the parent once the child passed.
#[cfg(unix)]
fn rerun_with_umask(test_name: &str, umask: &str) -> bool {
    const CHILD: &str = "NYBBLE_TEST_UMASK_CHILD";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let output = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("umask {umask} && exec \"$0\" --exact {test_name}"))
        .arg(std::env::current_exe().unwrap())
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{test_name} failed under umask {umask}:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

/// Runs the test `test_name` again as an ordinary user without capabilities, in a user
/// namespace that `unshare` creates, with its temporary files in `temp_dir` if given;
/// skipped, with a note, where that is not possible.
#[cfg(target_os = "linux")]
fn rerun_unprivileged(test_name: &str, temp_dir: Option<&Path>) {
    let mut command = std::process::Command::new("unshare");
    command
        .args(["--user", "--map-user=4321", "--map-group=4321"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", test_name]);
    if let Some(temp_dir) = temp_dir {
        command.env("TMPDIR", temp_dir);
    }
    let Ok(output) = command.output() else {
        eprintln!("{test_name}: unprivileged run skipped, unshare is not installed");
        return;
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !stdout.contains("running 1 test") {
        eprintln!(
            "{test_name}: unprivileged run skipped, no user namespace:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{test_name} failed without privileges:\n{stdout}"
    );
}

/// Modification times (seconds since the epoch) given to test files explicitly, so change
/// detection never depends on how coarse the filesystem's timestamps are.
const ORIGINAL_MTIME: u64 = 1_500_000_000;
const REPLACEMENT_MTIME: u64 = 1_600_000_000;

fn set_mtime(path: &Path, secs: u64) {
    File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
        .unwrap();
}

fn write_with_mtime(path: &Path, contents: &[u8], secs: u64) {
    std::fs::write(path, contents).unwrap();
    set_mtime(path, secs);
}

/// Replaces `path` the way build tools and editors do: write a sibling, then rename it over.
fn replace_via_rename(path: &Path, contents: &[u8]) {
    let tmp = path.with_extension("replacement");
    write_with_mtime(&tmp, contents, REPLACEMENT_MTIME);
    std::fs::rename(&tmp, path).unwrap();
}

/// Rewrites the file at `path` in place (truncate and write the same inode), the way `cp`,
/// `dd` or `open(path, "wb")` do. Files written with [`write_with_mtime`] have a modification
/// time in the past, so this rewrite always changes it.
fn rewrite_in_place(path: &Path, contents: &[u8]) {
    std::fs::write(path, contents).unwrap();
}

/// Waits until files changed from now on get a later status-change time (ctime) than
/// `path` has, which can take a moment where the kernel keeps coarse timestamps.
#[cfg(unix)]
fn wait_for_ctime_to_advance(path: &Path) {
    use std::os::unix::fs::MetadataExt;
    let ctime = |p: &Path| {
        let meta = std::fs::metadata(p).unwrap();
        (meta.ctime(), meta.ctime_nsec())
    };
    let before = ctime(path);
    let probe = path.with_extension("ctime-probe");
    for _ in 0..5000 {
        std::fs::write(&probe, b"").unwrap();
        if ctime(&probe) > before {
            std::fs::remove_file(&probe).unwrap();
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    panic!("status-change times did not advance");
}

const PAGED_LEN: usize = 256 * 1024;
const PAGED_EDIT_AT: usize = 200 * 1024;

/// Opens a 256 KiB file of 0xAA, reads its first page (caching it) and edits a later page.
fn open_with_cached_page_and_edit(path: &Path) -> Document {
    write_with_mtime(path, &vec![0xAA; PAGED_LEN], ORIGINAL_MTIME);
    let mut doc = Document::open(path, false).unwrap();
    assert_eq!(doc.read_vec(0, 16).unwrap(), vec![0xAA; 16]);
    doc.overwrite(PAGED_EDIT_AT as u64, b"EDIT!").unwrap();
    doc
}

#[test]
fn edit_epoch_changes_on_every_mutation_and_is_never_reused() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("epoch.bin");
    std::fs::write(&path, b"0123456789").unwrap();

    let mut doc = Document::open(&path, false).unwrap();
    let mut seen = vec![doc.edit_epoch()];
    let mut record = |doc: &Document| {
        let epoch = doc.edit_epoch();
        assert!(!seen.contains(&epoch), "epoch {epoch} reused");
        seen.push(epoch);
    };

    doc.overwrite(0, b"A").unwrap();
    record(&doc);
    doc.undo().unwrap();
    record(&doc);
    doc.redo().unwrap();
    record(&doc);
    doc.insert(3, b"B").unwrap();
    record(&doc);
    doc.revert_in_memory();
    record(&doc);
    doc.overwrite(1, b"C").unwrap();
    record(&doc);
    doc.save(SaveStrategy::Smart, |_| {}).unwrap();
    record(&doc);

    // Other documents never hand out an epoch this one used.
    let other = Document::from_bytes(b"x".to_vec(), false);
    record(&other);
    record(&doc.read_only_clone());
}

#[test]
fn undo_and_new_edit_during_background_save_is_not_finalized() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("collide.bin");
    std::fs::write(&path, vec![0u8; 32]).unwrap();
    let mut doc = Document::open(&path, false).unwrap();

    // Ctrl+S after an insert: the GUI snapshots the document and records its epoch.
    doc.insert(0, b"I").unwrap();
    let snap = doc.snapshot();
    let saved_epoch = doc.edit_epoch();
    let saved_revision = doc.revision();

    // While the save runs, undo and a different edit bring the undo-aware revision back to
    // the value the snapshot was taken at.
    doc.undo().unwrap();
    doc.overwrite(10, b"NEW").unwrap();
    assert_eq!(doc.revision(), saved_revision);

    snap.write_atomic_to_path(&path, &AtomicBool::new(false), |_| {})
        .unwrap();
    assert!(!doc.finalize_saved_file(path.clone(), saved_epoch).unwrap());

    let mut expected = vec![0u8; 32];
    expected[10..13].copy_from_slice(b"NEW");
    assert!(doc.is_dirty());
    assert!(doc.can_undo());
    assert_eq!(doc.read_vec(0, 64).unwrap(), expected);

    // The next save writes the newer buffer.
    doc.save(SaveStrategy::Smart, |_| {}).unwrap();
    assert!(!doc.is_dirty());
    assert_eq!(std::fs::read(&path).unwrap(), expected);
}

#[test]
fn undo_during_background_save_keeps_document_dirty() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("undo_only.bin");
    std::fs::write(&path, b"original").unwrap();
    let mut doc = Document::open(&path, false).unwrap();

    doc.overwrite(0, b"EDITED").unwrap();
    let snap = doc.snapshot();
    let saved_epoch = doc.edit_epoch();
    doc.undo().unwrap();
    assert!(!doc.is_dirty());

    snap.write_atomic_to_path(&path, &AtomicBool::new(false), |_| {})
        .unwrap();
    assert!(!doc.finalize_saved_file(path.clone(), saved_epoch).unwrap());

    // The file now holds the undone edit, so the document must not claim to be saved.
    assert_eq!(std::fs::read(&path).unwrap(), b"EDITEDal");
    assert_eq!(doc.read_vec(0, 16).unwrap(), b"original");
    assert!(doc.is_dirty());
    // Its own save replacing the file is not reported as an external change.
    assert_eq!(doc.external_change().unwrap(), ExternalChange::None);

    doc.save(SaveStrategy::Smart, |_| {}).unwrap();
    assert!(!doc.is_dirty());
    assert_eq!(std::fs::read(&path).unwrap(), b"original");
}

#[test]
fn reverting_after_a_stale_background_save_reports_the_path_as_changed() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("revert.bin");
    std::fs::write(&path, b"original").unwrap();
    let mut doc = Document::open(&path, false).unwrap();

    doc.overwrite(0, b"EDITED").unwrap();
    let snap = doc.snapshot();
    let saved_epoch = doc.edit_epoch();
    doc.overwrite(0, b"Z").unwrap();
    snap.write_atomic_to_path(&path, &AtomicBool::new(false), |_| {})
        .unwrap();
    assert!(!doc.finalize_saved_file(path.clone(), saved_epoch).unwrap());
    assert_eq!(doc.external_change().unwrap(), ExternalChange::None);

    // Reverting goes back to the file as it was opened, which the path no longer holds:
    // the document has no edits left, but it must not claim to match the path either.
    doc.revert_in_memory();
    assert_eq!(doc.read_vec(0, 16).unwrap(), b"original");
    assert_eq!(std::fs::read(&path).unwrap(), b"EDITEDal");
    assert!(!doc.can_undo());
    assert!(!doc.is_dirty());
    assert_eq!(doc.external_change().unwrap(), ExternalChange::PathChanged);

    // Keeping the reverted contents and saving them writes them to the path.
    doc.acknowledge_external_modification();
    assert_eq!(doc.external_change().unwrap(), ExternalChange::None);
    doc.save(SaveStrategy::Smart, |_| {}).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"original");
    assert_eq!(doc.external_change().unwrap(), ExternalChange::None);

    // A save resolves the change as well.
    let mut doc = Document::open(&path, false).unwrap();
    doc.overwrite(0, b"EDITED").unwrap();
    let snap = doc.snapshot();
    let saved_epoch = doc.edit_epoch();
    doc.overwrite(0, b"Z").unwrap();
    snap.write_atomic_to_path(&path, &AtomicBool::new(false), |_| {})
        .unwrap();
    assert!(!doc.finalize_saved_file(path.clone(), saved_epoch).unwrap());
    doc.revert_in_memory();
    doc.save(SaveStrategy::Smart, |_| {}).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"original");
    assert_eq!(doc.external_change().unwrap(), ExternalChange::None);
    doc.revert_in_memory();
    assert_eq!(doc.external_change().unwrap(), ExternalChange::None);
}

#[test]
fn background_save_to_another_path_does_not_dirty_document() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("own.bin");
    let copy = dir.path().join("copy.bin");
    std::fs::write(&path, b"original").unwrap();
    let mut doc = Document::open(&path, false).unwrap();

    doc.overwrite(0, b"E").unwrap();
    let snap = doc.snapshot();
    let saved_epoch = doc.edit_epoch();
    doc.undo().unwrap();

    snap.write_atomic_to_path(&copy, &AtomicBool::new(false), |_| {})
        .unwrap();
    assert!(!doc.finalize_saved_file(copy.clone(), saved_epoch).unwrap());
    assert_eq!(doc.path(), Some(path.as_path()));
    assert!(!doc.is_dirty());
    assert_eq!(std::fs::read(&path).unwrap(), b"original");
}

#[test]
fn rename_replaced_file_is_saved_in_full_never_patched_in_place() {
    const LEN: usize = 256 * 1024;
    const EDIT_AT: usize = 200 * 1024;
    let dir = tempdir().unwrap();
    let path = dir.path().join("fw.bin");
    write_with_mtime(&path, &vec![0xAA; LEN], ORIGINAL_MTIME);

    let mut doc = Document::open(&path, false).unwrap();
    doc.set_in_place_threshold_for_tests(0);
    doc.overwrite(EDIT_AT as u64, b"EDIT!").unwrap();
    assert_eq!(
        doc.resolve_save_strategy(SaveStrategy::Smart).unwrap(),
        SaveStrategy::InPlaceOverwrite
    );
    let mut expected = vec![0xAA; LEN];
    expected[EDIT_AT..EDIT_AT + 5].copy_from_slice(b"EDIT!");

    // A build tool replaces the file with a shorter one via rename.
    let replacement = vec![0xBB; 64 * 1024];
    replace_via_rename(&path, &replacement);

    // An explicit in-place save refuses and leaves the new file alone.
    assert!(matches!(
        doc.save(SaveStrategy::InPlaceOverwrite, |_| {}),
        Err(CoreError::ExternalModification { .. })
    ));
    assert_eq!(std::fs::read(&path).unwrap(), replacement);
    assert!(doc.is_dirty());

    // Smart streams the whole buffer from the still-open original instead of patching the
    // replacement (which would leave its bytes, a zero-filled hole and the edit).
    assert_eq!(
        doc.resolve_save_strategy(SaveStrategy::Smart).unwrap(),
        SaveStrategy::AtomicSibling
    );
    assert_eq!(
        doc.save(SaveStrategy::Smart, |_| {}).unwrap(),
        SaveStrategy::AtomicSibling
    );
    assert_eq!(std::fs::read(&path).unwrap(), expected);
    assert!(!doc.is_dirty());
    assert_eq!(doc.read_vec(0, LEN + 1).unwrap(), expected);
}

#[test]
fn same_length_replacement_is_never_patched_in_place() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("fixed.bin");
    write_with_mtime(&path, &[0xAA; 4096], ORIGINAL_MTIME);

    let mut doc = Document::open(&path, false).unwrap();
    doc.set_in_place_threshold_for_tests(0);
    doc.overwrite(1000, b"EDIT!").unwrap();
    replace_via_rename(&path, &[0xBB; 4096]);

    assert_eq!(
        doc.resolve_save_strategy(SaveStrategy::Smart).unwrap(),
        SaveStrategy::AtomicSibling
    );
    assert!(matches!(
        doc.resolve_save_strategy(SaveStrategy::InPlaceOverwrite),
        Err(CoreError::ExternalModification {
            expected_len: 4096,
            actual_len: 4096
        })
    ));
    assert!(matches!(
        doc.save(SaveStrategy::InPlaceOverwrite, |_| {}),
        Err(CoreError::ExternalModification { .. })
    ));
    assert_eq!(std::fs::read(&path).unwrap(), vec![0xBB; 4096]);

    let mut expected = vec![0xAA; 4096];
    expected[1000..1005].copy_from_slice(b"EDIT!");
    assert_eq!(
        doc.save(SaveStrategy::Smart, |_| {}).unwrap(),
        SaveStrategy::AtomicSibling
    );
    assert_eq!(std::fs::read(&path).unwrap(), expected);
    assert_eq!(doc.read_vec(0, 8192).unwrap(), expected);
}

#[test]
fn smart_save_still_patches_unchanged_file_in_place() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("same.bin");
    write_with_mtime(&path, &[0xAA; 4096], ORIGINAL_MTIME);

    let mut doc = Document::open(&path, false).unwrap();
    doc.set_in_place_threshold_for_tests(0);
    doc.overwrite(10, b"EDIT").unwrap();
    assert_eq!(
        doc.save(SaveStrategy::Smart, |_| {}).unwrap(),
        SaveStrategy::InPlaceOverwrite
    );
    let mut expected = vec![0xAA; 4096];
    expected[10..14].copy_from_slice(b"EDIT");
    assert_eq!(std::fs::read(&path).unwrap(), expected);
    assert!(!doc.is_dirty());
}

#[test]
fn in_place_save_writes_close_edits_together_if_there_are_very_many() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("many.bin");
    let mut bytes: Vec<u8> = (0..1_300_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&path, &bytes).unwrap();
    let mut doc = Document::open(&path, false).unwrap();

    // 9,999 edits close together, one that starts a block after them, and one a byte closer.
    let edits: Vec<u64> = (0..9_999)
        .map(|i| i * 125)
        .chain([1_253_848, 1_257_945])
        .collect();
    let mut save = |edits: &[u64], replacement: &[u8; 2]| {
        let slice = doc.slice_document(0, 10, true).unwrap();
        let mut matches = MatchRuns::default();
        for &offset in edits {
            matches.push(SearchMatch { offset, len: 2 });
            bytes[offset as usize..][..2].copy_from_slice(replacement);
        }
        doc.replace_occurrences(&matches, replacement).unwrap();
        let mut steps = Vec::new();
        doc.save(SaveStrategy::InPlaceOverwrite, |progress| {
            steps.push(progress.bytes_written);
        })
        .unwrap();
        assert!(std::fs::read(&path).unwrap() == bytes);
        assert_eq!(slice.read_vec(0, 10).unwrap(), bytes[..10]);
        steps
    };

    // Each on its own, since another program may be changing the bytes between them.
    let steps = save(&edits[..10_000], b"##");
    assert!(steps.into_iter().eq((1..=10_000).map(|i| i * 2)));
    // The first 1,249,752 bytes take two steps because one writes at most 1 MiB.
    assert_eq!(save(&edits, b"++"), [1_048_576, 1_249_752, 1_253_851]);
}

#[test]
fn document_shows_what_the_file_holds_after_an_in_place_save_failed() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("cut.bin");
    std::fs::write(&path, vec![b'a'; 1_100_000]).unwrap();
    let mut doc = Document::open(&path, false).unwrap();
    let mut matches = MatchRuns::default();
    for offset in (0..11_000).map(|i| i * 100) {
        matches.push(SearchMatch { offset, len: 1 });
    }
    doc.replace_occurrences(&matches, b"b").unwrap();

    // Once the first MiB is written, the file is cut off there, so the next cannot be read.
    let file = File::options().write(true).open(&path).unwrap();
    let cut_off = |_| file.set_len(1 << 20).unwrap();
    assert!(doc.save(SaveStrategy::InPlaceOverwrite, cut_off).is_err());
    assert!(doc.undo().is_some());
    assert_eq!(doc.read_vec(0, 2).unwrap(), b"ba");
}

#[cfg(unix)]
#[test]
fn deleted_path_is_recreated_by_smart_save_but_not_patched() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("gone.bin");
    std::fs::write(&path, [0xAA; 4096]).unwrap();

    let mut doc = Document::open(&path, false).unwrap();
    doc.set_in_place_threshold_for_tests(0);
    doc.overwrite(0, b"EDIT").unwrap();
    std::fs::remove_file(&path).unwrap();

    assert!(doc.save(SaveStrategy::InPlaceOverwrite, |_| {}).is_err());
    assert!(!path.exists());

    let mut expected = vec![0xAA; 4096];
    expected[..4].copy_from_slice(b"EDIT");
    assert_eq!(
        doc.save(SaveStrategy::Smart, |_| {}).unwrap(),
        SaveStrategy::AtomicSibling
    );
    assert_eq!(std::fs::read(&path).unwrap(), expected);
}

#[cfg(unix)]
#[test]
fn symlink_swap_never_redirects_a_save_into_the_link_target() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("data.bin");
    let victim = dir.path().join("victim.txt");
    std::fs::write(&path, b"DATA-FILE-CONTENTS-0123456789").unwrap();
    std::fs::write(&victim, b"VICTIM-DATA-THAT-MUST-NOT-CHANGE").unwrap();

    let mut doc = Document::open(&path, false).unwrap();
    doc.set_in_place_threshold_for_tests(0);
    doc.overwrite(3, b"ZZZZZZ").unwrap();

    // Someone with write access to the directory swaps the path for a symlink.
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&victim, &path).unwrap();

    assert!(matches!(
        doc.save(SaveStrategy::InPlaceOverwrite, |_| {}),
        Err(CoreError::ExternalModification { .. })
    ));
    assert_eq!(
        std::fs::read(&victim).unwrap(),
        b"VICTIM-DATA-THAT-MUST-NOT-CHANGE"
    );

    assert_eq!(
        doc.save(SaveStrategy::Smart, |_| {}).unwrap(),
        SaveStrategy::AtomicSibling
    );
    assert_eq!(
        std::fs::read(&victim).unwrap(),
        b"VICTIM-DATA-THAT-MUST-NOT-CHANGE"
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"DATZZZZZZ-CONTENTS-0123456789"
    );
}

#[cfg(unix)]
#[test]
fn file_opened_through_a_symlink_is_still_patched_in_place() {
    let dir = tempdir().unwrap();
    let target = dir.path().join("real.bin");
    let link = dir.path().join("link.bin");
    std::fs::write(&target, [0xAA; 4096]).unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let mut doc = Document::open(&link, false).unwrap();
    doc.set_in_place_threshold_for_tests(0);
    doc.overwrite(0, b"EDIT").unwrap();
    assert_eq!(
        doc.save(SaveStrategy::Smart, |_| {}).unwrap(),
        SaveStrategy::InPlaceOverwrite
    );
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(&std::fs::read(&target).unwrap()[..4], b"EDIT");
}

#[test]
fn rename_replace_is_a_path_change_that_keep_can_accept() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("kept.bin");
    let mut doc = open_with_cached_page_and_edit(&path);
    replace_via_rename(&path, &[0xBB; 1000]);

    // The open file is intact, so "Keep current buffer" is valid and saves all of it.
    assert_eq!(doc.external_change().unwrap(), ExternalChange::PathChanged);
    doc.acknowledge_external_modification();
    assert_eq!(doc.external_change().unwrap(), ExternalChange::None);

    let mut expected = vec![0xAA; PAGED_LEN];
    expected[PAGED_EDIT_AT..PAGED_EDIT_AT + 5].copy_from_slice(b"EDIT!");
    doc.save(SaveStrategy::Smart, |_| {}).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), expected);
}

#[test]
fn in_place_rewrite_after_a_page_was_cached_blocks_every_save() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("inode.bin");
    let copy = dir.path().join("copy.bin");
    let mut doc = open_with_cached_page_and_edit(&path);
    doc.set_in_place_threshold_for_tests(0);

    // An external tool rewrites the same inode while page 0 of the old contents is cached.
    let new_contents = vec![0xBB; PAGED_LEN];
    rewrite_in_place(&path, &new_contents);
    assert_eq!(
        doc.external_change().unwrap(),
        ExternalChange::FileModified { same_len: true }
    );

    // Saving would mix the cached old page with new bytes, whichever strategy is used.
    for strategy in [
        SaveStrategy::Smart,
        SaveStrategy::AtomicSibling,
        SaveStrategy::InPlaceOverwrite,
    ] {
        assert!(
            matches!(
                doc.save(strategy, |_| {}),
                Err(CoreError::ExternalModification { .. })
            ),
            "{strategy:?}"
        );
    }
    assert!(matches!(
        doc.save_as(&copy, |_| {}),
        Err(CoreError::ExternalModification { .. })
    ));
    let cancel = AtomicBool::new(false);
    assert!(matches!(
        doc.snapshot().write_atomic_to_path(&path, &cancel, |_| {}),
        Err(CoreError::ExternalModification { .. })
    ));
    assert!(matches!(
        doc.snapshot()
            .write_range_atomic_to_path(0, 15, &copy, &cancel, |_| {}),
        Err(CoreError::ExternalModification { .. })
    ));
    assert_eq!(std::fs::read(&path).unwrap(), new_contents);
    assert!(!copy.exists());
    assert!(doc.is_dirty());

    // Acknowledging a path change does not accept an in-place rewrite.
    doc.acknowledge_external_modification();
    assert!(doc.check_external_modification().unwrap());
    let err = doc.save(SaveStrategy::Smart, |_| {}).unwrap_err();
    assert_eq!(std::fs::read(&path).unwrap(), new_contents);
    // The length did not change, so the message does not claim it did.
    assert_eq!(
        err.to_string(),
        "backing file modified externally (still 262144 bytes, but changed since it was \
         opened or saved)"
    );
}

#[cfg(unix)]
#[test]
fn in_place_rewrite_that_restores_the_modification_time_still_blocks_saves() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("inode.bin");
    let mut doc = open_with_cached_page_and_edit(&path);
    doc.set_in_place_threshold_for_tests(0);
    wait_for_ctime_to_advance(&path);

    // rsync --inplace -t: rewrite the same inode, then restore the modification time.
    let new_contents = vec![0xBB; PAGED_LEN];
    rewrite_in_place(&path, &new_contents);
    set_mtime(&path, ORIGINAL_MTIME);
    assert_eq!(
        doc.external_change().unwrap(),
        ExternalChange::FileModified { same_len: true }
    );
    for strategy in [
        SaveStrategy::Smart,
        SaveStrategy::AtomicSibling,
        SaveStrategy::InPlaceOverwrite,
    ] {
        assert!(
            matches!(
                doc.save(strategy, |_| {}),
                Err(CoreError::ExternalModification { .. })
            ),
            "{strategy:?}"
        );
    }
    assert_eq!(std::fs::read(&path).unwrap(), new_contents);

    // Keeping the edits over the new contents saves no stale page either.
    doc.rebase_onto_modified_file().unwrap();
    assert_eq!(doc.external_change().unwrap(), ExternalChange::None);
    doc.save(SaveStrategy::Smart, |_| {}).unwrap();
    let mut expected = new_contents;
    expected[PAGED_EDIT_AT..PAGED_EDIT_AT + 5].copy_from_slice(b"EDIT!");
    assert_eq!(std::fs::read(&path).unwrap(), expected);
}

#[cfg(unix)]
#[test]
fn metadata_changes_to_the_open_file_do_not_block_saves() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("meta.bin");
    let mut doc = open_with_cached_page_and_edit(&path);
    wait_for_ctime_to_advance(&path);

    // chmod and `touch -r` with the time the file already has change only its status.
    set_mode(&path, 0o640);
    set_mtime(&path, ORIGINAL_MTIME);
    assert_eq!(doc.external_change().unwrap(), ExternalChange::None);
    assert!(!doc.check_external_modification().unwrap());
    assert_eq!(
        doc.save(SaveStrategy::Smart, |_| {}).unwrap(),
        SaveStrategy::AtomicSibling
    );
    let mut expected = vec![0xAA; PAGED_LEN];
    expected[PAGED_EDIT_AT..PAGED_EDIT_AT + 5].copy_from_slice(b"EDIT!");
    assert_eq!(std::fs::read(&path).unwrap(), expected);
    assert_eq!(file_mode(&path), 0o640);
}

#[test]
fn external_modification_message_gives_both_lengths_when_they_differ() {
    let err = CoreError::ExternalModification {
        expected_len: 4096,
        actual_len: 4100,
    };
    assert_eq!(
        err.to_string(),
        "backing file modified externally (expected 4096 bytes, found 4100 bytes)"
    );
}

#[test]
fn rebase_after_in_place_rewrite_saves_new_contents_plus_edits() {
    for strategy in [SaveStrategy::AtomicSibling, SaveStrategy::InPlaceOverwrite] {
        let dir = tempdir().unwrap();
        let path = dir.path().join("rebase.bin");
        let mut doc = open_with_cached_page_and_edit(&path);
        let epoch = doc.edit_epoch();
        let new_contents: Vec<u8> = (0..PAGED_LEN).map(|i| (i % 251) as u8).collect();
        rewrite_in_place(&path, &new_contents);

        doc.rebase_onto_modified_file().unwrap();
        assert_eq!(doc.external_change().unwrap(), ExternalChange::None);
        assert_ne!(doc.edit_epoch(), epoch);
        assert!(doc.is_dirty());

        // Unedited bytes, including the page cached before the rewrite, are the new ones.
        let mut expected = new_contents.clone();
        expected[PAGED_EDIT_AT..PAGED_EDIT_AT + 5].copy_from_slice(b"EDIT!");
        assert_eq!(doc.read_vec(0, PAGED_LEN + 1).unwrap(), expected);

        assert_eq!(doc.save(strategy, |_| {}).unwrap(), strategy);
        assert_eq!(std::fs::read(&path).unwrap(), expected, "{strategy:?}");
        assert!(!doc.is_dirty());
    }
}

#[test]
fn rebase_refuses_an_in_place_rewrite_that_changed_the_length() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("shrunk.bin");
    let mut doc = open_with_cached_page_and_edit(&path);
    let shorter = vec![0xBB; 100 * 1024];
    rewrite_in_place(&path, &shorter);

    assert_eq!(
        doc.external_change().unwrap(),
        ExternalChange::FileModified { same_len: false }
    );
    assert!(matches!(
        doc.rebase_onto_modified_file(),
        Err(CoreError::ExternalModification {
            expected_len,
            actual_len,
        }) if expected_len == PAGED_LEN as u64 && actual_len == shorter.len() as u64
    ));
    assert!(doc.save(SaveStrategy::Smart, |_| {}).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), shorter);
}

#[test]
fn stale_background_save_never_lands_after_a_newer_in_place_save() {
    const LEN: usize = 64 * 1024;
    let dir = tempdir().unwrap();
    let path = dir.path().join("race.bin");
    write_with_mtime(&path, &[0u8; LEN], ORIGINAL_MTIME);
    let mut doc = Document::open(&path, false).unwrap();
    doc.set_in_place_threshold_for_tests(0);

    // A background save of the document with an insert is running...
    doc.insert(0, b"I").unwrap();
    let snap = doc.snapshot();
    let mut saved_in_place = false;
    let result = snap.write_atomic_to_path(&path, &AtomicBool::new(false), |_| {
        if saved_in_place {
            return;
        }
        // ...when the insert is undone, two overwrites follow, and they are saved in place.
        doc.undo().unwrap();
        doc.overwrite(10, b"NEW").unwrap();
        doc.overwrite(20, b"TWO").unwrap();
        assert_eq!(
            doc.save(SaveStrategy::Smart, |_| {}).unwrap(),
            SaveStrategy::InPlaceOverwrite
        );
        saved_in_place = true;
    });
    assert!(saved_in_place);

    // The older snapshot must not be renamed over the newer save.
    assert!(matches!(
        result,
        Err(CoreError::ExternalModification { .. })
    ));
    let mut expected = vec![0u8; LEN];
    expected[10..13].copy_from_slice(b"NEW");
    expected[20..23].copy_from_slice(b"TWO");
    assert_eq!(std::fs::read(&path).unwrap(), expected);
    assert!(!doc.is_dirty());
}

/// Returns the names of the entries in `dir`, sorted.
fn dir_entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn stale_background_save_never_lands_after_a_newer_atomic_save() {
    const LEN: usize = 256 * 1024;
    let dir = tempdir().unwrap();
    let path = dir.path().join("race.bin");
    write_with_mtime(&path, &vec![0u8; LEN], ORIGINAL_MTIME);
    let mut doc = Document::open(&path, false).unwrap();

    // A background save of the document with an insert is running...
    doc.insert(0, b"OLD").unwrap();
    let snap = doc.snapshot();
    let mut saved_again = false;
    let result = snap.write_atomic_to_path(&path, &AtomicBool::new(false), |_| {
        if saved_again {
            return;
        }
        // ...when the insert is undone, another edit follows, and that is saved by replacing
        // the file, which leaves the file the older save read from unchanged.
        doc.undo().unwrap();
        doc.overwrite(0, b"NEWER").unwrap();
        assert_eq!(
            doc.save(SaveStrategy::Smart, |_| {}).unwrap(),
            SaveStrategy::AtomicSibling
        );
        saved_again = true;
    });
    assert!(saved_again);

    // The older snapshot must not be renamed over the newer save.
    assert!(
        matches!(result, Err(CoreError::ExternalModification { .. })),
        "{result:?}"
    );
    let mut expected = vec![0u8; LEN];
    expected[..5].copy_from_slice(b"NEWER");
    assert_eq!(std::fs::read(&path).unwrap(), expected);
    assert!(!doc.is_dirty());
    assert_eq!(doc.external_change().unwrap(), ExternalChange::None);
    assert_eq!(dir_entries(dir.path()), ["race.bin"]);
}

/// A snapshot streamed only after a newer save was made replaces that save like any other
/// contents of the file (the GUI never starts a save while another runs), and the document
/// then stays dirty, so its newer edits are not taken for saved.
#[test]
fn snapshot_streamed_after_a_newer_save_leaves_the_document_dirty() {
    const LEN: usize = 4096;
    let dir = tempdir().unwrap();
    let path = dir.path().join("race.bin");
    write_with_mtime(&path, &[0u8; LEN], ORIGINAL_MTIME);
    let mut doc = Document::open(&path, false).unwrap();
    doc.insert(0, b"OLD").unwrap();
    let older = doc.snapshot();
    let older_epoch = doc.edit_epoch();
    doc.undo().unwrap();
    doc.overwrite(0, b"NEWER").unwrap();
    doc.save(SaveStrategy::AtomicSibling, |_| {}).unwrap();

    older
        .write_atomic_to_path(&path, &AtomicBool::new(false), |_| {})
        .unwrap();
    let mut old = b"OLD".to_vec();
    old.extend_from_slice(&[0u8; LEN]);
    assert_eq!(std::fs::read(&path).unwrap(), old);
    assert!(!doc.finalize_saved_file(path.clone(), older_epoch).unwrap());
    assert!(doc.is_dirty());

    doc.save(SaveStrategy::Smart, |_| {}).unwrap();
    let mut newer = vec![0u8; LEN];
    newer[..5].copy_from_slice(b"NEWER");
    assert_eq!(std::fs::read(&path).unwrap(), newer);
    assert!(!doc.is_dirty());
}

#[test]
fn stale_save_under_another_name_never_lands_after_a_newer_atomic_save() {
    const LEN: usize = 256 * 1024;
    let dir = tempdir().unwrap();
    let path = dir.path().join("race.bin");
    write_with_mtime(&path, &vec![0u8; LEN], ORIGINAL_MTIME);
    std::fs::create_dir(dir.path().join("sub")).unwrap();
    // The document's own file under another name, as Save As through a linked directory
    // can name it.
    let other_name = dir.path().join("sub").join("..").join("race.bin");
    let mut doc = Document::open(&path, false).unwrap();

    doc.insert(0, b"OLD").unwrap();
    let snap = doc.snapshot();
    let mut saved_again = false;
    let result = snap.write_atomic_to_path(&other_name, &AtomicBool::new(false), |_| {
        if !saved_again {
            doc.undo().unwrap();
            doc.overwrite(0, b"NEWER").unwrap();
            assert_eq!(
                doc.save(SaveStrategy::Smart, |_| {}).unwrap(),
                SaveStrategy::AtomicSibling
            );
            saved_again = true;
        }
    });
    assert!(saved_again);

    assert!(
        matches!(result, Err(CoreError::ExternalModification { .. })),
        "{result:?}"
    );
    let mut expected = vec![0u8; LEN];
    expected[..5].copy_from_slice(b"NEWER");
    assert_eq!(std::fs::read(&path).unwrap(), expected);
    assert_eq!(dir_entries(dir.path()), ["race.bin", "sub"]);
}

#[test]
fn save_after_a_rename_replace_still_lands_when_nothing_else_changes() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("replaced.bin");
    write_with_mtime(&path, &[0xAA; 4096], ORIGINAL_MTIME);
    let mut doc = Document::open(&path, false).unwrap();
    doc.overwrite(0, b"EDIT").unwrap();
    replace_via_rename(&path, &[0xBB; 100]);

    // The path names the replacement when the background save starts and when it ends, so
    // the save replaces it with the whole buffer, as the user chose by keeping the buffer.
    doc.acknowledge_external_modification();
    let epoch = doc.edit_epoch();
    doc.snapshot()
        .write_atomic_to_path(&path, &AtomicBool::new(false), |_| {})
        .unwrap();
    assert!(doc.finalize_saved_file(path.clone(), epoch).unwrap());
    let mut expected = vec![0xAA; 4096];
    expected[..4].copy_from_slice(b"EDIT");
    assert_eq!(std::fs::read(&path).unwrap(), expected);
    assert!(!doc.is_dirty());

    // But if the path is replaced again while the save runs, the save leaves it alone.
    doc.overwrite(0, b"MORE").unwrap();
    let mut replaced_again = false;
    let result = doc
        .snapshot()
        .write_atomic_to_path(&path, &AtomicBool::new(false), |_| {
            if !replaced_again {
                replace_via_rename(&path, &[0xCC; 100]);
                replaced_again = true;
            }
        });
    assert!(
        matches!(
            result,
            Err(CoreError::ExternalModification {
                expected_len: 4096,
                actual_len: 100
            })
        ),
        "{result:?}"
    );
    assert_eq!(std::fs::read(&path).unwrap(), [0xCC; 100]);
    assert_eq!(dir_entries(dir.path()), ["replaced.bin"]);
}

/// An in-memory source that sets `cancel` whenever it is verified after the first time, as if
/// the user cancelled while an output written from it was being flushed to disk.
struct CancelWhenVerifiedAgain<'a> {
    bytes: Vec<u8>,
    cancel: &'a AtomicBool,
    verified: std::sync::atomic::AtomicUsize,
}

impl ByteSource for CancelWhenVerifiedAgain<'_> {
    fn len(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
        self.bytes.read_at(offset, buf)
    }

    fn verify_consistent(&self) -> Result<(), CoreError> {
        use std::sync::atomic::Ordering;
        if self.verified.fetch_add(1, Ordering::SeqCst) > 0 {
            self.cancel.store(true, Ordering::SeqCst);
        }
        Ok(())
    }
}

#[test]
fn cancelling_while_an_output_is_flushed_leaves_its_destination_alone() {
    use nybble_core::split_file_chunks;

    let dir = tempdir().unwrap();
    let cancel = AtomicBool::new(false);
    let source = CancelWhenVerifiedAgain {
        bytes: b"0123456789".to_vec(),
        cancel: &cancel,
        verified: Default::default(),
    };
    let parts_dir = dir.path().join("parts");
    let result = split_file_chunks(&source, &parts_dir, "p", 4, 16, &cancel, |_| {});
    assert!(matches!(result, Err(CoreError::Cancelled)), "{result:?}");
    assert!(dir_entries(&parts_dir).is_empty());
}

/// Appends `bytes` to the file at `path`, the way a program writing a log or a capture does.
fn append(path: &Path, bytes: &[u8]) {
    use std::io::Write as _;
    File::options()
        .append(true)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

/// Reads the parts written by `split_file_chunks` back into one buffer.
fn join_parts(parts: &[std::path::PathBuf]) -> Vec<u8> {
    parts
        .iter()
        .flat_map(|part| std::fs::read(part).unwrap())
        .collect()
}

#[test]
fn unedited_exports_of_a_file_being_appended_to_succeed() {
    use nybble_core::split_file_chunks;

    let dir = tempdir().unwrap();
    let path = dir.path().join("app.log");
    let original: Vec<u8> = (0..PAGED_LEN).map(|i| (i % 251) as u8).collect();
    write_with_mtime(&path, &original, ORIGINAL_MTIME);
    let cancel = AtomicBool::new(false);
    // Another program keeps appending lines while the file is open and being exported.
    let appending = |_| append(&path, b"another log line\n");

    // A document freshly opened to extract a range, as the CLI does.
    let doc = Document::open(&path, true).unwrap();
    append(&path, b"line written after the file was opened\n");
    let head = dir.path().join("head.bin");
    assert_eq!(
        doc.snapshot()
            .write_range_atomic_to_path(0, 99_999, &head, &cancel, appending)
            .unwrap(),
        100_000
    );
    assert_eq!(std::fs::read(&head).unwrap(), original[..100_000]);
    let copy = dir.path().join("copy.bin");
    doc.snapshot()
        .write_atomic_to_path(&copy, &cancel, appending)
        .unwrap();
    assert_eq!(std::fs::read(&copy).unwrap(), original);
    let parts = split_file_chunks(
        &doc,
        &dir.path().join("parts"),
        "log",
        64 * 1024,
        16,
        &cancel,
        appending,
    )
    .unwrap();
    assert_eq!(join_parts(&parts), original);

    // An unedited document whose pages were cached before the appends (as in the GUI) also
    // exports, since the cached pages still match the file.
    let viewed = Document::open(&path, true).unwrap();
    assert_eq!(viewed.read_vec(0, 16).unwrap(), original[..16]);
    let grown_len = viewed.len() as usize;
    append(&path, b"one more line\n");
    let selection = dir.path().join("selection.bin");
    viewed
        .snapshot()
        .write_range_atomic_to_path(0, 15, &selection, &cancel, appending)
        .unwrap();
    assert_eq!(std::fs::read(&selection).unwrap(), original[..16]);
    assert_eq!(
        split_file_chunks(
            &viewed.snapshot(),
            &dir.path().join("viewed_parts"),
            "log",
            64 * 1024,
            16,
            &cancel,
            |_| {}
        )
        .unwrap()
        .len(),
        grown_len.div_ceil(64 * 1024)
    );
}

#[test]
fn exports_and_splits_never_mix_stale_cached_pages_with_new_contents() {
    use nybble_core::split_file_chunks;

    let cancel = AtomicBool::new(false);
    // An unedited document whose first page is cached, then rewritten in place; and an edited
    // one, whose edits were made against the old contents, after a rewrite in place that also
    // made the file longer (unlike an append, which keeps the cached page current).
    for edited in [false, true] {
        let dir = tempdir().unwrap();
        let path = dir.path().join("inode.bin");
        write_with_mtime(&path, &vec![0xAA; PAGED_LEN], ORIGINAL_MTIME);
        let mut doc = Document::open(&path, false).unwrap();
        assert_eq!(doc.read_vec(0, 16).unwrap(), vec![0xAA; 16]);
        if edited {
            doc.overwrite(PAGED_EDIT_AT as u64, b"EDIT!").unwrap();
            rewrite_in_place(&path, &vec![0xBB; PAGED_LEN + 8]);
        } else {
            rewrite_in_place(&path, &vec![0xBB; PAGED_LEN]);
        }

        let out = dir.path().join("out.bin");
        let snapshot = doc.snapshot();
        let results = [
            snapshot
                .write_range_atomic_to_path(0, PAGED_LEN as u64 - 1, &out, &cancel, |_| {})
                .map(|_| ()),
            snapshot.write_atomic_to_path(&out, &cancel, |_| {}),
            split_file_chunks(&snapshot, dir.path(), "gui", 64 * 1024, 16, &cancel, |_| {})
                .map(|_| ()),
            split_file_chunks(&doc, dir.path(), "cli", 64 * 1024, 16, &cancel, |_| {}).map(|_| ()),
        ];
        for (i, result) in results.into_iter().enumerate() {
            assert!(
                matches!(result, Err(CoreError::ExternalModification { .. })),
                "edited={edited} output {i}: {result:?}"
            );
        }
        let written: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(written, ["inode.bin"], "edited={edited}");
    }
}

#[test]
fn edits_to_a_file_that_grew_can_be_saved_to_another_file_but_not_over_it() {
    use nybble_core::{PatchFormat, SliceSource, apply_patch, export_patch, split_file_chunks};

    let dir = tempdir().unwrap();
    let path = dir.path().join("growing.log");
    let original: Vec<u8> = (0..PAGED_LEN).map(|i| (i % 251) as u8).collect();
    write_with_mtime(&path, &original, ORIGINAL_MTIME);
    let mut doc = Document::open(&path, false).unwrap();
    // The first page is cached, as the rows the GUI shows are.
    assert_eq!(doc.read_vec(0, 16).unwrap(), original[..16]);
    doc.overwrite(0, b"head:").unwrap();
    doc.overwrite(PAGED_EDIT_AT as u64, b"EDIT!").unwrap();
    let mut expected = original.clone();
    expected[..5].copy_from_slice(b"head:");
    expected[PAGED_EDIT_AT..][..5].copy_from_slice(b"EDIT!");

    // Another program appends to the file while it is open.
    append(&path, b"a line appended while the file was open\n");
    let grown = std::fs::read(&path).unwrap();
    assert_eq!(doc.external_change().unwrap(), ExternalChange::Appended);

    // Saving over the file would discard the appended line, whichever way it is saved...
    let cancel = AtomicBool::new(false);
    for strategy in [
        SaveStrategy::Smart,
        SaveStrategy::InPlaceOverwrite,
        SaveStrategy::AtomicSibling,
    ] {
        let result = doc.save(strategy, |_| {});
        assert!(
            matches!(result, Err(CoreError::ExternalModification { .. })),
            "{strategy:?}: {result:?}"
        );
    }
    let own_path = doc.snapshot().write_atomic_to_path(&path, &cancel, |_| {});
    // ...and under whichever name.
    let sub = dir.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    let other_name = sub.join("..").join("growing.log");
    assert_ne!(other_name, path);
    let other_name_result = doc
        .snapshot()
        .write_atomic_to_path(&other_name, &cancel, |_| {});
    for result in [own_path, other_name_result] {
        assert!(
            matches!(result, Err(CoreError::ExternalModification { .. })),
            "{result:?}"
        );
    }
    #[cfg(unix)]
    {
        let link = dir.path().join("link-to-growing.log");
        std::os::unix::fs::symlink("growing.log", &link).unwrap();
        let result = doc.save_as(&link, |_| {});
        assert!(
            matches!(result, Err(CoreError::ExternalModification { .. })),
            "{result:?}"
        );
        std::fs::remove_file(&link).unwrap();
    }
    assert_eq!(std::fs::read(&path).unwrap(), grown);
    assert!(doc.is_dirty());

    // The edits can still be exported, as a patch or in parts...
    let patch = export_patch(
        &doc.original_snapshot(),
        &doc.snapshot(),
        PatchFormat::Bps,
        &cancel,
    )
    .unwrap();
    assert_eq!(
        apply_patch(
            &SliceSource::new(original.clone()),
            &patch,
            PatchFormat::Bps
        )
        .unwrap(),
        expected
    );
    let parts = split_file_chunks(
        &doc,
        &dir.path().join("parts"),
        "log",
        64 * 1024,
        16,
        &cancel,
        |_| {},
    )
    .unwrap();
    assert_eq!(join_parts(&parts), expected);
    let selection = dir.path().join("selection.bin");
    doc.snapshot()
        .write_range_atomic_to_path(0, 15, &selection, &cancel, |_| {})
        .unwrap();
    assert_eq!(std::fs::read(&selection).unwrap(), expected[..16]);

    // ...and saved to another file, which the document then edits.
    let copy = dir.path().join("copy.bin");
    doc.save_as(&copy, |_| {}).unwrap();
    assert_eq!(std::fs::read(&copy).unwrap(), expected);
    assert_eq!(doc.path(), Some(copy.as_path()));
    assert!(!doc.is_dirty());
    assert_eq!(doc.external_change().unwrap(), ExternalChange::None);
    assert_eq!(std::fs::read(&path).unwrap(), grown);
}

#[test]
fn edits_to_a_file_that_shrank_or_was_rewritten_cannot_be_saved_to_another_file() {
    // A file that got shorter, or longer with what was cached rewritten, no longer has the
    // contents the edits were made against.
    for (name, contents) in [
        ("shrunk", vec![0xBB; 1000]),
        ("rewritten", vec![0xBB; PAGED_LEN + 8]),
    ] {
        let dir = tempdir().unwrap();
        let path = dir.path().join("changed.bin");
        let mut doc = open_with_cached_page_and_edit(&path);
        rewrite_in_place(&path, &contents);
        assert_eq!(
            doc.external_change().unwrap(),
            ExternalChange::FileModified { same_len: false },
            "{name}"
        );

        let copy = dir.path().join("copy.bin");
        let result = doc.save_as(&copy, |_| {});
        assert!(
            matches!(result, Err(CoreError::ExternalModification { .. })),
            "{name}: {result:?}"
        );
        assert_eq!(dir_entries(dir.path()), ["changed.bin"], "{name}");
        assert!(doc.is_dirty(), "{name}");
    }
}

/// Overwrites the bytes at `offset` in the file at `path` in place, keeping its length.
fn write_in_place_at(path: &Path, offset: u64, bytes: &[u8]) {
    use std::io::{Seek as _, SeekFrom, Write as _};
    let mut file = File::options().write(true).open(path).unwrap();
    file.seek(SeekFrom::Start(offset)).unwrap();
    file.write_all(bytes).unwrap();
}

#[test]
fn a_log_rotated_by_truncation_is_not_taken_for_one_that_was_appended_to() {
    // A log rotated by truncating it in place (copytruncate) and written past its old length
    // since holds other contents than the ones the edits were made against, whether or not
    // the document was checked while the file was shorter.
    for checked_while_shorter in [false, true] {
        let dir = tempdir().unwrap();
        let path = dir.path().join("app.log");
        write_with_mtime(&path, &vec![b'a'; 100_000], ORIGINAL_MTIME);
        let mut doc = Document::open(&path, false).unwrap();
        // The rows the GUI shows are cached, and a byte in them is edited.
        assert_eq!(doc.read_vec(0, 16).unwrap(), [b'a'; 16]);
        doc.overwrite(10, b"EDIT").unwrap();

        // The logger appends to the file, and the GUI checks it twice, redrawing its rows.
        append(&path, b"more of the old log\n");
        assert_eq!(doc.external_change().unwrap(), ExternalChange::Appended);
        assert_eq!(doc.read_vec(0, 16).unwrap(), b"aaaaaaaaaaEDITaa");
        assert_eq!(doc.external_change().unwrap(), ExternalChange::Appended);

        // Then the log is rotated, and the logger writes new lines.
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(0)
            .unwrap();
        append(&path, &vec![b'B'; 50_000]);
        if checked_while_shorter {
            assert_eq!(
                doc.external_change().unwrap(),
                ExternalChange::FileModified { same_len: false }
            );
        }
        append(&path, &vec![b'B'; 150_000]);
        assert_eq!(
            doc.external_change().unwrap(),
            ExternalChange::FileModified { same_len: false },
            "checked_while_shorter={checked_while_shorter}"
        );

        // Save As would write the new lines with the edits on top of them.
        let copy = dir.path().join("copy.bin");
        let result = doc.save_as(&copy, |_| {});
        assert!(
            matches!(result, Err(CoreError::ExternalModification { .. })),
            "checked_while_shorter={checked_while_shorter}: {result:?}"
        );
        assert_eq!(dir_entries(dir.path()), ["app.log"]);
        assert!(doc.is_dirty());
    }
}

#[test]
fn a_log_rotated_by_truncation_after_its_edits_were_exported_is_found_rewritten() {
    use nybble_core::split_file_chunks;

    let cancel = AtomicBool::new(false);
    let mut edited = vec![b'a'; 100_000];
    edited[10..14].copy_from_slice(b"EDIT");
    for output in ["export", "split"] {
        let dir = tempdir().unwrap();
        let path = dir.path().join("app.log");
        write_with_mtime(&path, &vec![b'a'; 100_000], ORIGINAL_MTIME);
        let mut doc = Document::open(&path, false).unwrap();
        // The rows the GUI shows are cached, and a byte in them is edited.
        assert_eq!(doc.read_vec(0, 16).unwrap(), [b'a'; 16]);
        doc.overwrite(10, b"EDIT").unwrap();

        // The logger appends to the file, and the edits are exported, which a file that was
        // only appended to allows.
        append(&path, b"more of the old log\n");
        assert_eq!(doc.external_change().unwrap(), ExternalChange::Appended);
        let exported = if output == "export" {
            let export = dir.path().join("export.bin");
            doc.snapshot()
                .write_atomic_to_path(&export, &cancel, |_| {})
                .unwrap();
            std::fs::read(&export).unwrap()
        } else {
            let parts = split_file_chunks(
                &doc,
                &dir.path().join("parts"),
                "log",
                64 * 1024,
                16,
                &cancel,
                |_| {},
            )
            .unwrap();
            join_parts(&parts)
        };
        assert_eq!(exported, edited, "{output}");

        // Then the log is rotated by truncating it, and the logger writes past its old length
        // before the document is checked or read again.
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(0)
            .unwrap();
        append(&path, &vec![b'B'; 200_000]);
        assert_eq!(
            doc.external_change().unwrap(),
            ExternalChange::FileModified { same_len: false },
            "{output}"
        );

        // Save As would write the new lines with the edits on top of them.
        let copy = dir.path().join("copy.bin");
        let result = doc.save_as(&copy, |_| {});
        assert!(
            matches!(result, Err(CoreError::ExternalModification { .. })),
            "{output}: {result:?}"
        );
        assert!(!copy.exists(), "{output}");
        assert!(doc.is_dirty(), "{output}");
    }
}

#[test]
fn a_file_is_read_into_memory_as_it_was_opened_or_not_at_all() {
    // Longer than the parts in which a file that grew is compared again.
    const LEN: u64 = 2_500_000;
    let original: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
    let dir = tempdir().unwrap();
    type Change = fn(&Path);
    let cases: [(&str, bool, Change); 6] = [
        ("unchanged", true, |_| {}),
        ("appended to", true, |path| append(path, b"more")),
        ("replaced", true, |path| replace_via_rename(path, b"next")),
        ("overwritten", false, |path| {
            write_in_place_at(path, LEN - 1, b"!");
        }),
        ("cut short", false, |path| rewrite_in_place(path, b"next")),
        ("overwritten and appended to", false, |path| {
            write_in_place_at(path, 0, b"!");
            append(path, b"more");
        }),
    ];
    for (name, readable, change) in cases {
        let path = dir.path().join(name);
        write_with_mtime(&path, &original, ORIGINAL_MTIME);
        let mut doc = Document::open(&path, false).unwrap();
        assert_eq!(doc.read_vec(0, 4).unwrap(), original[..4]);
        doc.overwrite(4, b"EDIT").unwrap();
        change(&path);
        match doc.read_original_into_memory() {
            Ok(bytes) => assert!(readable && bytes[..] == original[..], "{name}"),
            Err(CoreError::ExternalModification { .. }) => assert!(!readable, "{name}"),
            Err(e) => panic!("{name}: {e}"),
        }
    }

    let untitled = Document::from_bytes(b"untitled".to_vec(), false);
    assert!(matches!(
        untitled.read_original_into_memory(),
        Err(CoreError::NoBackingFile)
    ));
}

#[test]
fn a_file_once_found_rewritten_is_not_taken_for_one_that_was_appended_to_later() {
    let original: Vec<u8> = (0..PAGED_LEN).map(|i| (i % 251) as u8).collect();
    let first_page = &original[..64 * 1024];
    let open_edited = |path: &Path| {
        write_with_mtime(path, &original, ORIGINAL_MTIME);
        let mut doc = Document::open(path, false).unwrap();
        assert_eq!(doc.read_vec(0, 16).unwrap(), original[..16]);
        doc.overwrite(PAGED_EDIT_AT as u64, b"EDIT!").unwrap();
        doc
    };
    let assert_rewritten = |doc: &mut Document, name: &str| {
        assert_eq!(
            doc.external_change().unwrap(),
            ExternalChange::FileModified { same_len: false },
            "{name}"
        );
        let copy = doc.path().unwrap().with_extension("copy");
        let result = doc.save_as(&copy, |_| {});
        assert!(
            matches!(result, Err(CoreError::ExternalModification { .. })),
            "{name}: {result:?}"
        );
        assert!(!copy.exists(), "{name}");
    };
    let dir = tempdir().unwrap();

    // A file found shorter than it was when it was opened lost bytes the edits were made
    // against, even once it is longer again with the cached page as it was.
    let path = dir.path().join("truncated.bin");
    let mut doc = open_edited(&path);
    rewrite_in_place(&path, first_page);
    assert_rewritten(&mut doc, "shorter");
    append(&path, &vec![0xBB; PAGED_LEN]);
    assert_rewritten(&mut doc, "longer again");

    // Likewise a file that grew with a cached page rewritten, even once that page is as it was.
    let path = dir.path().join("restored.bin");
    let mut doc = open_edited(&path);
    append(&path, b"appended");
    assert_eq!(doc.external_change().unwrap(), ExternalChange::Appended);
    write_in_place_at(&path, 0, b"REWRITTEN");
    assert_rewritten(&mut doc, "page rewritten");
    write_in_place_at(&path, 0, &first_page[..9]);
    assert_rewritten(&mut doc, "page restored");

    // Reloading the document accepts the file as it is now.
    let reloaded = Document::open(&path, false).unwrap();
    append(&path, b"more");
    assert_eq!(
        reloaded.external_change().unwrap(),
        ExternalChange::Appended
    );
}

#[test]
fn consistency_checks_reread_only_pages_cached_since_the_file_last_changed() {
    use nybble_core::PagedFile;

    let dir = tempdir().unwrap();
    let path = dir.path().join("paged.bin");
    let original: Vec<u8> = (0..PAGED_LEN).map(|i| (i % 251) as u8).collect();
    write_with_mtime(&path, &original, ORIGINAL_MTIME);
    let paged = PagedFile::open(&path).unwrap();
    assert_eq!(
        paged.read_vec(0, 3 * 64 * 1024).unwrap(),
        original[..3 * 64 * 1024]
    );
    assert_eq!(paged.cached_page_count(), 3);

    // Unchanged: nothing is compared, and the cache is kept.
    paged.verify_consistent().unwrap();
    assert_eq!(paged.cached_page_count(), 3);
    // Appended to: the cached pages still match the file, and once compared they are
    // dropped, so checking again (as a split does for every part) does not reread them.
    append(&path, b"appended");
    paged.verify_consistent().unwrap();
    assert_eq!(paged.cached_page_count(), 0);
    assert_eq!(
        paged.read_vec(64 * 1024, 16).unwrap(),
        original[64 * 1024..][..16]
    );
    assert_eq!(paged.cached_page_count(), 1);

    // A page cached since, which a rewrite in place then leaves stale, fails the check and
    // stays cached, so every later check fails too.
    rewrite_in_place(&path, &vec![0xBB; PAGED_LEN]);
    for _ in 0..2 {
        assert!(matches!(
            paged.verify_consistent(),
            Err(CoreError::ExternalModification { .. })
        ));
        assert_eq!(paged.cached_page_count(), 1);
    }
    // So does a page that no longer has as many bytes as were cached (after a truncation).
    let truncated = PagedFile::open(&path).unwrap();
    assert_eq!(truncated.read_vec(0, 16).unwrap(), vec![0xBB; 16]);
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(16)
        .unwrap();
    assert!(matches!(
        truncated.verify_consistent(),
        Err(CoreError::ExternalModification { .. })
    ));
}

#[cfg(unix)]
#[test]
fn new_outputs_follow_the_umask_and_replaced_files_keep_their_mode() {
    use nybble_core::document::{AtomicFile, NewFileMode, write_file_atomic};
    use nybble_core::{SliceSource, concatenate_files, split_file_chunks};

    if !rerun_with_umask(
        "new_outputs_follow_the_umask_and_replaced_files_keep_their_mode",
        "027",
    ) {
        return;
    }
    const UMASKED: u32 = 0o666 & !0o027;
    let dir = tempdir().unwrap();
    let cancel = AtomicBool::new(false);

    // New files: Save As, slice, split, concat and the shared writer use 0o666 & !umask.
    let mut doc = Document::from_bytes(b"0123456789".to_vec(), false);
    let saved_as = dir.path().join("saved_as.bin");
    doc.save_as(&saved_as, |_| {}).unwrap();
    let slice = dir.path().join("slice.bin");
    doc.snapshot()
        .write_range_atomic_to_path(0, 3, &slice, &cancel, |_| {})
        .unwrap();
    let source = SliceSource::from(b"0123456789".to_vec());
    let parts = split_file_chunks(
        &source,
        &dir.path().join("parts"),
        "p",
        4,
        16,
        &cancel,
        |_| {},
    )
    .unwrap();
    let joined = dir.path().join("joined.bin");
    concatenate_files(&parts, &joined, &cancel, |_| {}).unwrap();
    let shared = dir.path().join("shared.txt");
    write_file_atomic(&shared, b"shared", NewFileMode::Shared).unwrap();
    let mut streamed =
        AtomicFile::create(&dir.path().join("streamed.txt"), NewFileMode::Shared).unwrap();
    std::io::Write::write_all(streamed.as_file_mut(), b"streamed").unwrap();
    let streamed_path = streamed.target().to_path_buf();
    streamed.commit().unwrap();
    for path in [&saved_as, &slice, &joined, &shared, &streamed_path]
        .into_iter()
        .chain(&parts)
    {
        assert_eq!(file_mode(path), UMASKED, "{}", path.display());
    }
    assert_eq!(std::fs::read(&streamed_path).unwrap(), b"streamed");

    // Files kept private (the configuration directory) are created owner-only.
    let private = dir.path().join("private.toml");
    write_file_atomic(&private, b"private", NewFileMode::Private).unwrap();
    assert_eq!(file_mode(&private), 0o600);

    // Replaced files keep their mode, whichever mode new files would get.
    for (name, mode) in [("tool.sh", 0o755), ("key.bin", 0o600), ("group.bin", 0o664)] {
        let path = dir.path().join(name);
        std::fs::write(&path, b"old").unwrap();
        set_mode(&path, mode);
        write_file_atomic(&path, b"new", NewFileMode::Private).unwrap();
        assert_eq!(file_mode(&path), mode, "{name} (shared writer)");
        concatenate_files(std::slice::from_ref(&shared), &path, &cancel, |_| {}).unwrap();
        assert_eq!(file_mode(&path), mode, "{name} (concat)");
        doc.save_as(&path, |_| {}).unwrap();
        assert_eq!(file_mode(&path), mode, "{name} (save as)");
        doc.insert(0, b"+").unwrap();
        assert_eq!(
            doc.save(SaveStrategy::Smart, |_| {}).unwrap(),
            SaveStrategy::AtomicSibling
        );
        assert_eq!(file_mode(&path), mode, "{name} (save)");
        assert_eq!(std::fs::read(&path).unwrap(), b"+0123456789");
        doc.delete(0, 1).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn atomic_save_keeps_the_owner_group_and_mode() {
    use std::os::unix::fs::MetadataExt;

    let dir = tempdir().unwrap();
    let path = dir.path().join("owned.bin");
    std::fs::write(&path, b"ORIGINAL-CONTENT").unwrap();
    // Only root can give a file away; other users only check the mode.
    let as_root = std::fs::metadata(&path).unwrap().uid() == 0;
    if as_root {
        std::os::unix::fs::chown(&path, Some(4321), Some(4322)).unwrap();
    }
    // Set after chown, which clears the set-ID bits.
    set_mode(&path, 0o6754);
    let before = std::fs::metadata(&path).unwrap();
    assert_eq!(before.mode() & 0o755, 0o754);

    let mut doc = Document::open(&path, false).unwrap();
    doc.insert(0, b">").unwrap();
    assert_eq!(
        doc.save(SaveStrategy::Smart, |_| {}).unwrap(),
        SaveStrategy::AtomicSibling
    );
    let after = std::fs::metadata(&path).unwrap();
    assert_ne!(after.ino(), before.ino(), "the file was replaced");
    assert_eq!(std::fs::read(&path).unwrap(), b">ORIGINAL-CONTENT");
    assert_eq!(after.mode() & 0o7777, before.mode() & 0o7777);
    if as_root {
        assert_eq!((after.uid(), after.gid()), (4321, 4322));
    } else {
        assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
    }

    // Writing to a file clears its set-ID bits unless the writer is privileged, which root
    // is; so as root, also check the save of an ordinary user.
    #[cfg(target_os = "linux")]
    {
        if as_root {
            rerun_unprivileged("atomic_save_keeps_the_owner_group_and_mode", None);
        }
    }
}

/// After the rename that completes an atomic save, the directory that holds the file is
/// flushed to disk, so the saved file keeps its name after a crash or power loss. The system
/// calls are watched with strace; the test skips itself where strace cannot run.
#[cfg(target_os = "linux")]
#[test]
fn atomic_save_flushes_the_directory_after_the_rename() {
    const TEST_NAME: &str = "atomic_save_flushes_the_directory_after_the_rename";
    const CHILD: &str = "NYBBLE_TEST_STRACE_CHILD";
    if let Some(path) = std::env::var_os(CHILD) {
        let mut doc = Document::open(Path::new(&path), false).unwrap();
        doc.insert(0, b">").unwrap();
        assert_eq!(
            doc.save(SaveStrategy::Smart, |_| {}).unwrap(),
            SaveStrategy::AtomicSibling
        );
        return;
    }

    let dir = tempdir().unwrap();
    let dir_path = dir.path().canonicalize().unwrap();
    let path = dir_path.join("data.bin");
    std::fs::write(&path, b"payload").unwrap();
    let log = dir_path.join("strace.log");
    let Ok(output) = std::process::Command::new("strace")
        .args(["-f", "-y", "-s", "4096", "-o"])
        .arg(&log)
        .args(["-e", "trace=rename,renameat,renameat2,fsync,fdatasync"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", TEST_NAME])
        .env(CHILD, &path)
        .output()
    else {
        eprintln!("{TEST_NAME}: skipped, strace is not installed");
        return;
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !stdout.contains("running 1 test") {
        eprintln!(
            "{TEST_NAME}: skipped, strace could not run the test:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "the save failed under strace:\n{stdout}"
    );
    assert_eq!(std::fs::read(&path).unwrap(), b">payload");

    let trace = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = trace.lines().collect();
    let renamed_to = format!("\"{}\")", path.display());
    let rename = lines
        .iter()
        .position(|line| line.contains("rename") && line.contains(&renamed_to))
        .unwrap_or_else(|| panic!("no rename onto {}:\n{trace}", path.display()));
    let dir_fd = format!("<{}>)", dir_path.display());
    assert!(
        lines[rename + 1..]
            .iter()
            .any(|line| line.contains("fsync(") && line.contains(&dir_fd)),
        "the directory was not flushed after the rename:\n{trace}"
    );
}

#[cfg(unix)]
fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .unwrap()
        .file_type()
        .is_symlink()
}

#[cfg(unix)]
#[test]
fn saving_through_a_symlink_updates_the_target_and_keeps_the_link() {
    let dir = tempdir().unwrap();
    let real = dir.path().join("real.bin");
    let link = dir.path().join("link.bin");
    std::fs::write(&real, b"ORIGINAL-CONTENT").unwrap();
    set_mode(&real, 0o640);
    // A relative link, as dotfile managers create them.
    std::os::unix::fs::symlink("real.bin", &link).unwrap();

    let mut doc = Document::open(&link, false).unwrap();
    doc.overwrite(0, b"EDITED").unwrap();
    assert_eq!(
        doc.save(SaveStrategy::Smart, |_| {}).unwrap(),
        SaveStrategy::AtomicSibling
    );
    assert_eq!(std::fs::read_link(&link).unwrap(), Path::new("real.bin"));
    assert_eq!(std::fs::read(&real).unwrap(), b"EDITEDAL-CONTENT");
    assert_eq!(file_mode(&real), 0o640);
    assert_eq!(doc.path(), Some(link.as_path()));
    assert!(!doc.is_dirty());
    assert_eq!(doc.external_change().unwrap(), ExternalChange::None);

    // Saving again, and saving the way the GUI does (a background write of a snapshot to the
    // document's path, then finalize_saved_file), still goes through the link.
    doc.insert(0, b">").unwrap();
    assert_eq!(
        doc.save(SaveStrategy::Smart, |_| {}).unwrap(),
        SaveStrategy::AtomicSibling
    );
    doc.insert(0, b">").unwrap();
    let epoch = doc.edit_epoch();
    doc.snapshot()
        .write_atomic_to_path(&link, &AtomicBool::new(false), |_| {})
        .unwrap();
    assert!(doc.finalize_saved_file(link.clone(), epoch).unwrap());
    assert_eq!(std::fs::read_link(&link).unwrap(), Path::new("real.bin"));
    assert_eq!(std::fs::read(&real).unwrap(), b">>EDITEDAL-CONTENT");
    assert_eq!(file_mode(&real), 0o640);
    assert_eq!(doc.external_change().unwrap(), ExternalChange::None);

    // Save As to another symbolic link writes through that link, which the document then
    // keeps saving through.
    let other_real = dir.path().join("other_real.bin");
    let other_link = dir.path().join("other_link.bin");
    std::fs::write(&other_real, b"OTHER").unwrap();
    std::os::unix::fs::symlink(&other_real, &other_link).unwrap();
    doc.save_as(&other_link, |_| {}).unwrap();
    assert!(is_symlink(&other_link));
    assert_eq!(std::fs::read(&other_real).unwrap(), b">>EDITEDAL-CONTENT");
    assert_eq!(doc.path(), Some(other_link.as_path()));
    doc.overwrite(0, b"#").unwrap();
    doc.save(SaveStrategy::Smart, |_| {}).unwrap();
    assert!(is_symlink(&other_link));
    assert_eq!(std::fs::read(&other_real).unwrap(), b"#>EDITEDAL-CONTENT");
    assert_eq!(std::fs::read(&real).unwrap(), b">>EDITEDAL-CONTENT");
}

#[cfg(unix)]
#[test]
fn repointing_a_symlink_after_open_never_redirects_the_save() {
    let dir = tempdir().unwrap();
    let real = dir.path().join("real.bin");
    let link = dir.path().join("link.bin");
    let victim = dir.path().join("victim.txt");
    std::fs::write(&real, b"REAL-FILE-CONTENTS").unwrap();
    std::fs::write(&victim, b"VICTIM-DATA-THAT-MUST-NOT-CHANGE").unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();

    let mut doc = Document::open(&link, false).unwrap();
    doc.overwrite(0, b"EDIT").unwrap();
    // Someone repoints the link the document was opened through.
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&victim, &link).unwrap();
    assert_eq!(doc.external_change().unwrap(), ExternalChange::PathChanged);

    // The edits go to the file they were made to, in place or by replacing it.
    assert_eq!(
        doc.save(SaveStrategy::InPlaceOverwrite, |_| {}).unwrap(),
        SaveStrategy::InPlaceOverwrite
    );
    assert_eq!(std::fs::read(&real).unwrap(), b"EDIT-FILE-CONTENTS");
    doc.insert(0, b">").unwrap();
    assert_eq!(
        doc.save(SaveStrategy::Smart, |_| {}).unwrap(),
        SaveStrategy::AtomicSibling
    );
    assert_eq!(std::fs::read(&real).unwrap(), b">EDIT-FILE-CONTENTS");
    assert_eq!(
        std::fs::read(&victim).unwrap(),
        b"VICTIM-DATA-THAT-MUST-NOT-CHANGE"
    );
    assert_eq!(std::fs::read_link(&link).unwrap(), victim);
    // The link no longer leads to the saved file, which is still reported.
    assert_eq!(doc.external_change().unwrap(), ExternalChange::PathChanged);
}

#[cfg(unix)]
#[test]
fn swapping_the_linked_file_for_another_link_never_redirects_the_save() {
    let dir = tempdir().unwrap();
    let real = dir.path().join("real.bin");
    let link = dir.path().join("link.bin");
    let victim = dir.path().join("victim.txt");
    std::fs::write(&real, b"REAL-FILE-CONTENTS").unwrap();
    std::fs::write(&victim, b"VICTIM-DATA-THAT-MUST-NOT-CHANGE").unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();

    let mut doc = Document::open(&link, false).unwrap();
    doc.overwrite(0, b"EDIT").unwrap();
    // The file the link leads to is swapped for a link to another file.
    std::fs::remove_file(&real).unwrap();
    std::os::unix::fs::symlink(&victim, &real).unwrap();

    assert!(matches!(
        doc.save(SaveStrategy::InPlaceOverwrite, |_| {}),
        Err(CoreError::ExternalModification { .. })
    ));
    // A save replaces the planted link instead of following it.
    assert_eq!(
        doc.save(SaveStrategy::Smart, |_| {}).unwrap(),
        SaveStrategy::AtomicSibling
    );
    assert_eq!(
        std::fs::read(&victim).unwrap(),
        b"VICTIM-DATA-THAT-MUST-NOT-CHANGE"
    );
    assert!(std::fs::symlink_metadata(&real).unwrap().is_file());
    assert_eq!(std::fs::read(&real).unwrap(), b"EDIT-FILE-CONTENTS");
    assert!(is_symlink(&link));
}

#[cfg(unix)]
#[test]
fn file_moved_behind_a_symlink_after_open_is_saved_through_the_link() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("config.bin");
    let store = dir.path().join("store");
    std::fs::create_dir(&store).unwrap();
    let moved = store.join("config.bin");
    std::fs::write(&path, b"CONFIG-CONTENTS").unwrap();

    let mut doc = Document::open(&path, false).unwrap();
    doc.insert(0, b">").unwrap();
    // A dotfile manager moves the file into its store and links it back (`stow --adopt`).
    std::fs::rename(&path, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &path).unwrap();
    assert_eq!(doc.external_change().unwrap(), ExternalChange::None);

    assert_eq!(
        doc.save(SaveStrategy::Smart, |_| {}).unwrap(),
        SaveStrategy::AtomicSibling
    );
    assert!(is_symlink(&path));
    assert_eq!(std::fs::read(&moved).unwrap(), b">CONFIG-CONTENTS");
    assert_eq!(doc.external_change().unwrap(), ExternalChange::None);
}

#[cfg(unix)]
#[test]
fn outputs_write_through_symlinks_but_not_dangling_ones() {
    use nybble_core::document::{NewFileMode, write_file_atomic};

    let dir = tempdir().unwrap();
    let real = dir.path().join("real.txt");
    let link = dir.path().join("link.txt");
    std::fs::write(&real, b"old").unwrap();
    set_mode(&real, 0o640);
    std::os::unix::fs::symlink("real.txt", &link).unwrap();

    write_file_atomic(&link, b"new", NewFileMode::Shared).unwrap();
    assert_eq!(std::fs::read_link(&link).unwrap(), Path::new("real.txt"));
    assert_eq!(std::fs::read(&real).unwrap(), b"new");
    assert_eq!(file_mode(&real), 0o640);

    // Streamed exports use the same rules.
    let doc = Document::from_bytes(b"0123456789".to_vec(), false);
    doc.snapshot()
        .write_range_atomic_to_path(2, 5, &link, &AtomicBool::new(false), |_| {})
        .unwrap();
    assert!(is_symlink(&link));
    assert_eq!(std::fs::read(&real).unwrap(), b"2345");

    // A link to nothing is not silently replaced by a file, and its target is not created.
    let missing = dir.path().join("missing.txt");
    let dangling = dir.path().join("dangling.txt");
    std::os::unix::fs::symlink(&missing, &dangling).unwrap();
    let err = write_file_atomic(&dangling, b"new", NewFileMode::Shared).unwrap_err();
    assert!(err.to_string().contains("symbolic link"), "{err}");
    assert!(is_symlink(&dangling));
    assert!(!missing.exists());

    let err = write_file_atomic(dir.path(), b"new", NewFileMode::Shared).unwrap_err();
    assert!(err.to_string().contains("not a regular file"), "{err}");
}

/// On Windows an output replaces a symbolic link at its destination rather than writing
/// through it, so Save As to a link to the document's own file must not fail as if the path
/// had come to name another file while the document was written.
#[cfg(windows)]
#[test]
fn save_as_to_a_link_to_the_open_file_succeeds_on_windows() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("doc.bin");
    std::fs::write(&path, b"ORIGINAL").unwrap();
    let link = dir.path().join("link.bin");
    if let Err(e) = std::os::windows::fs::symlink_file(&path, &link) {
        eprintln!("save_as_to_a_link_to_the_open_file_succeeds_on_windows skipped: {e}");
        return;
    }
    let mut doc = Document::open(&path, false).unwrap();
    doc.overwrite(0, b"EDITED").unwrap();

    doc.save_as(&link, |_| {}).unwrap();
    assert!(!doc.is_dirty());
    assert_eq!(std::fs::read(&link).unwrap(), b"EDITEDAL");
}

/// Asserts that `result` is the refusal to write through a symbolic link that another user
/// could have placed.
#[cfg(unix)]
fn assert_link_refused<T: std::fmt::Debug, E: std::fmt::Display>(what: &str, result: Result<T, E>) {
    match result {
        Ok(value) => panic!("{what} wrote through the link: {value:?}"),
        Err(err) => assert!(
            err.to_string().contains("another user could have placed"),
            "{what}: {err}"
        ),
    }
}

/// Outputs are never written through a symbolic link that another user could have placed,
/// such as a link in a world-writable directory like /tmp: that would let them redirect the
/// output into any file the user (or root) can write. Followed only in userspace, such links
/// even bypass the kernel's fs.protected_symlinks protection.
#[cfg(unix)]
#[test]
fn outputs_never_follow_a_link_another_user_could_have_placed() {
    use nybble_core::document::{AtomicFile, NewFileMode, write_file_atomic};
    use nybble_core::{SliceSource, concatenate_files, split_file_chunks};
    use std::os::unix::fs::{MetadataExt, symlink};

    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let victim = home.join("important.txt");
    std::fs::write(&victim, b"IMPORTANT").unwrap();
    set_mode(&victim, 0o644);
    let input = dir.path().join("input.bin");
    std::fs::write(&input, b"AAAABBBB").unwrap();
    let as_root = std::fs::metadata(&victim).unwrap().uid() == 0;

    // A sticky, world-writable directory like /tmp, where anyone can place a link at a
    // predictable output name.
    let shared = dir.path().join("shared");
    std::fs::create_dir(&shared).unwrap();
    set_mode(&shared, 0o1777);
    let link = shared.join("out.bin");
    let part_link = shared.join("p.part001");
    for planted in [&link, &part_link] {
        symlink("../home/important.txt", planted).unwrap();
        if as_root {
            // Owned by another user, who placed it to redirect the output into the file.
            std::os::unix::fs::lchown(planted, Some(4321), Some(4321)).unwrap();
        }
    }
    if as_root {
        std::os::unix::fs::chown(&shared, Some(4320), Some(4320)).unwrap();
    }

    let cancel = AtomicBool::new(false);
    let mut doc = Document::from_bytes(b"0123456789".to_vec(), false);
    assert_link_refused(
        "write_file_atomic",
        write_file_atomic(&link, b"new", NewFileMode::Shared),
    );
    assert_link_refused(
        "AtomicFile::create",
        AtomicFile::create(&link, NewFileMode::Shared),
    );
    assert_link_refused(
        "concatenate_files",
        concatenate_files(std::slice::from_ref(&input), &link, &cancel, |_| {}),
    );
    assert_link_refused(
        "write_range_atomic_to_path",
        doc.snapshot()
            .write_range_atomic_to_path(0, 3, &link, &cancel, |_| {}),
    );
    assert_link_refused(
        "write_atomic_to_path",
        doc.snapshot().write_atomic_to_path(&link, &cancel, |_| {}),
    );
    assert_link_refused("save_as", doc.save_as(&link, |_| {}));
    assert_link_refused(
        "split_file_chunks",
        split_file_chunks(
            &SliceSource::from(b"0123456789".to_vec()),
            &shared,
            "p",
            4,
            16,
            &cancel,
            |_| {},
        ),
    );
    // The user's own link is not followed there either: no one can tell it from a planted one.
    let own_link = shared.join("own.bin");
    symlink("../home/important.txt", &own_link).unwrap();
    assert_link_refused(
        "write_file_atomic (own link)",
        write_file_atomic(&own_link, b"new", NewFileMode::Shared),
    );

    // A link followed from a safe directory into the shared one is refused as well.
    let mine = dir.path().join("mine");
    std::fs::create_dir(&mine).unwrap();
    set_mode(&mine, 0o755);
    let hop = mine.join("hop.bin");
    symlink(&link, &hop).unwrap();
    assert_link_refused(
        "write_file_atomic (link to a planted link)",
        write_file_atomic(&hop, b"new", NewFileMode::Shared),
    );

    // As root: another user's link in that user's own directory, leading to a file that user
    // does not own (as if aimed at /etc/shadow), is not followed either.
    if as_root {
        let alice = dir.path().join("alice");
        std::fs::create_dir(&alice).unwrap();
        set_mode(&alice, 0o755);
        std::os::unix::fs::chown(&alice, Some(4321), Some(4321)).unwrap();
        let dump = alice.join("dump.bin");
        symlink("../home/important.txt", &dump).unwrap();
        std::os::unix::fs::lchown(&dump, Some(4321), Some(4321)).unwrap();
        assert_link_refused(
            "write_file_atomic (another user's directory)",
            write_file_atomic(&dump, b"new", NewFileMode::Shared),
        );
        assert_link_refused(
            "write_range_atomic_to_path (another user's directory)",
            doc.snapshot()
                .write_range_atomic_to_path(0, 3, &dump, &cancel, |_| {}),
        );
        assert!(is_symlink(&dump));

        // Nor is a group member's link in a group-writable directory that root owns, such as
        // a 2775 project share: any member of the group can place links there.
        let team = dir.path().join("team");
        std::fs::create_dir(&team).unwrap();
        std::os::unix::fs::chown(&team, Some(0), Some(4321)).unwrap();
        set_mode(&team, 0o2775);
        let fw = team.join("fw.bin");
        symlink("../home/important.txt", &fw).unwrap();
        std::os::unix::fs::lchown(&fw, Some(4321), Some(4321)).unwrap();
        assert_link_refused(
            "write_file_atomic (group-writable directory)",
            write_file_atomic(&fw, b"new", NewFileMode::Shared),
        );
        assert_link_refused(
            "concatenate_files (group-writable directory)",
            concatenate_files(std::slice::from_ref(&input), &fw, &cancel, |_| {}),
        );
        // A link that the group member placed in a directory of root's, with a link of root's
        // on the way, is refused as well.
        let hop_to_fw = mine.join("hop-to-fw.bin");
        symlink(&fw, &hop_to_fw).unwrap();
        assert_link_refused(
            "write_file_atomic (link to a group member's link)",
            write_file_atomic(&hop_to_fw, b"new", NewFileMode::Shared),
        );
        assert!(is_symlink(&fw) && is_symlink(&hop_to_fw));

        // Nor is a hard link to a link of root's elsewhere on the filesystem, which a member
        // of the group can put there where fs.protected_hardlinks is off: it is owned by
        // root, but root did not place it.
        let alternatives = dir.path().join("alternatives");
        std::fs::create_dir(&alternatives).unwrap();
        set_mode(&alternatives, 0o755);
        let roots_link = alternatives.join("tool");
        symlink(&victim, &roots_link).unwrap();
        let tool = team.join("tool.bin");
        std::fs::hard_link(&roots_link, &tool).unwrap();
        let tool_meta = std::fs::symlink_metadata(&tool).unwrap();
        assert!(tool_meta.file_type().is_symlink());
        assert_eq!((tool_meta.uid(), tool_meta.nlink()), (0, 2));
        assert_link_refused(
            "write_file_atomic (hard link to root's link)",
            write_file_atomic(&tool, b"new", NewFileMode::Shared),
        );
        assert_link_refused(
            "concatenate_files (hard link to root's link)",
            concatenate_files(std::slice::from_ref(&input), &tool, &cancel, |_| {}),
        );
        assert!(is_symlink(&tool));

        // Root's own link there still leads to root's file.
        let root_file = team.join("root-owned.bin");
        std::fs::write(&root_file, b"old").unwrap();
        let root_link = team.join("root-link.bin");
        symlink("root-owned.bin", &root_link).unwrap();
        write_file_atomic(&root_link, b"new", NewFileMode::Shared).unwrap();
        assert_eq!(std::fs::read(&root_file).unwrap(), b"new");
        assert!(is_symlink(&root_link));
    }

    assert_eq!(std::fs::read(&victim).unwrap(), b"IMPORTANT");
    assert_eq!(file_mode(&victim), 0o644);
    for planted in [&link, &part_link, &own_link, &hop] {
        assert!(is_symlink(planted), "{}", planted.display());
    }
    assert_eq!(doc.path(), None);

    // A chain of links that only the file's owner could have placed is followed as before.
    let real = mine.join("real.bin");
    std::fs::write(&real, b"old").unwrap();
    let first = mine.join("first.bin");
    let second = mine.join("second.bin");
    symlink("real.bin", &second).unwrap();
    symlink("second.bin", &first).unwrap();
    write_file_atomic(&first, b"new", NewFileMode::Shared).unwrap();
    assert_eq!(std::fs::read(&real).unwrap(), b"new");
    assert!(is_symlink(&first) && is_symlink(&second));

    // So is the user's own link in a group-writable directory of their own, as users with a
    // private group and umask 002 create them.
    let private_group = dir.path().join("private-group");
    std::fs::create_dir(&private_group).unwrap();
    set_mode(&private_group, 0o2775);
    let own_file = private_group.join("data.bin");
    std::fs::write(&own_file, b"old").unwrap();
    let own_group_link = private_group.join("data-link.bin");
    symlink("data.bin", &own_group_link).unwrap();
    write_file_atomic(&own_group_link, b"new", NewFileMode::Shared).unwrap();
    assert_eq!(std::fs::read(&own_file).unwrap(), b"new");
    assert!(is_symlink(&own_group_link));
}

/// Outputs are never written into a directory through a symbolic link that another user could
/// have placed, such as a link put in place of a directory of a group-writable project share:
/// it would let them redirect the output into any directory the user (or root) can write to,
/// and replace a file there.
#[cfg(unix)]
#[test]
fn outputs_never_go_through_a_directory_link_another_user_could_have_placed() {
    use nybble_core::document::{NewFileMode, write_file_atomic};
    use nybble_core::{SliceSource, concatenate_files, split_file_chunks};
    use std::os::unix::fs::{MetadataExt, chown, lchown, symlink};

    let dir = tempdir().unwrap();
    // A directory of the user's that outputs must not be redirected into (as if /etc/cron.d
    // or ~/.ssh), with a file that an output there would replace.
    let protected = dir.path().join("protected");
    std::fs::create_dir(&protected).unwrap();
    let victim = protected.join("fw.bin");
    std::fs::write(&victim, b"IMPORTANT").unwrap();
    let input = dir.path().join("input.bin");
    std::fs::write(&input, b"AAAABBBB").unwrap();
    let as_root = std::fs::metadata(&protected).unwrap().uid() == 0;
    let cancel = AtomicBool::new(false);
    let write = |path: &Path| write_file_atomic(path, b"new", NewFileMode::Shared);

    // The user's own links to directories are followed wherever they lead: to the temporary
    // directory (which root owns on Linux, and another user in the rerun below)...
    let mine = dir.path().join("mine");
    std::fs::create_dir(&mine).unwrap();
    set_mode(&mine, 0o755);
    let temp_link = mine.join("temp");
    symlink(std::env::temp_dir(), &temp_link).unwrap();
    let temp_name = format!("{}.bin", dir.path().file_name().unwrap().to_string_lossy());
    write(&temp_link.join(&temp_name)).unwrap();
    std::fs::remove_file(std::env::temp_dir().join(&temp_name)).unwrap();
    // ...or through a chain of links, also in a sticky world-writable directory like /tmp.
    let outputs = dir.path().join("outputs");
    std::fs::create_dir(&outputs).unwrap();
    let sticky = dir.path().join("sticky");
    std::fs::create_dir(&sticky).unwrap();
    set_mode(&sticky, 0o1777);
    symlink("../outputs", sticky.join("out")).unwrap();
    symlink("../sticky/out", mine.join("out")).unwrap();
    write(&mine.join("out").join("a.bin")).unwrap();
    assert_eq!(std::fs::read(outputs.join("a.bin")).unwrap(), b"new");

    // But not a link in a world-writable directory without the sticky bit, where anyone can
    // replace it, nor a link with another name, which anyone who can write to a directory
    // can make there (where fs.protected_hardlinks is off).
    let open = dir.path().join("open");
    std::fs::create_dir(&open).unwrap();
    set_mode(&open, 0o777);
    symlink("../protected", open.join("out")).unwrap();
    assert_link_refused(
        "write_file_atomic (world-writable directory)",
        write(&open.join("out").join("fw.bin")),
    );
    let second_name = mine.join("second-name");
    std::fs::hard_link(open.join("out"), &second_name).unwrap();
    assert_link_refused(
        "write_file_atomic (link with two names)",
        write(&second_name.join("fw.bin")),
    );

    if as_root {
        // A group member's link in place of a directory of a group-writable share that root
        // owns (a 2775 project share), leading into a directory of root's.
        let team = dir.path().join("team");
        std::fs::create_dir(&team).unwrap();
        chown(&team, Some(0), Some(4321)).unwrap();
        set_mode(&team, 0o2775);
        let planted = team.join("out");
        symlink("../protected", &planted).unwrap();
        lchown(&planted, Some(4321), Some(4321)).unwrap();
        let fw = planted.join("fw.bin");
        assert_link_refused("write_file_atomic", write(&fw));
        assert_link_refused(
            "concatenate_files",
            concatenate_files(std::slice::from_ref(&input), &fw, &cancel, |_| {}),
        );
        let mut doc = Document::from_bytes(b"0123456789".to_vec(), false);
        assert_link_refused(
            "write_atomic_to_path",
            doc.snapshot().write_atomic_to_path(&fw, &cancel, |_| {}),
        );
        assert_link_refused("save_as", doc.save_as(&fw, |_| {}));
        assert_link_refused(
            "split_file_chunks",
            split_file_chunks(
                &SliceSource::from(b"0123456789".to_vec()),
                &planted,
                "fw",
                4,
                16,
                &cancel,
                |_| {},
            ),
        );
        // Nor is it followed on the way to where a link of root's leads, a directory or a
        // file.
        let roots_dir_link = mine.join("via");
        symlink("../team/out", &roots_dir_link).unwrap();
        assert_link_refused(
            "write_file_atomic (root's link to the planted one)",
            write(&roots_dir_link.join("fw.bin")),
        );
        let roots_file_link = mine.join("via.bin");
        symlink("../team/out/fw.bin", &roots_file_link).unwrap();
        assert_link_refused(
            "write_file_atomic (root's link through the planted one)",
            write(&roots_file_link),
        );

        // The group member's link to a directory of their own is followed, as is root's own.
        let members = dir.path().join("members");
        std::fs::create_dir(&members).unwrap();
        chown(&members, Some(4321), Some(4321)).unwrap();
        let theirs = team.join("theirs");
        symlink("../members", &theirs).unwrap();
        lchown(&theirs, Some(4321), Some(4321)).unwrap();
        write(&theirs.join("b.bin")).unwrap();
        assert_eq!(std::fs::read(members.join("b.bin")).unwrap(), b"new");
        let roots = team.join("roots");
        symlink("../outputs", &roots).unwrap();
        write(&roots.join("c.bin")).unwrap();
        assert_eq!(std::fs::read(outputs.join("c.bin")).unwrap(), b"new");

        // And as an ordinary user, whose own link to the temporary directory then leads to a
        // directory of another user's.
        #[cfg(target_os = "linux")]
        {
            let others = dir.path().join("others");
            std::fs::create_dir(&others).unwrap();
            chown(&others, Some(1234), Some(1234)).unwrap();
            set_mode(&others, 0o1777);
            rerun_unprivileged(
                "outputs_never_go_through_a_directory_link_another_user_could_have_placed",
                Some(&others),
            );
        }
    }

    assert_eq!(std::fs::read(&victim).unwrap(), b"IMPORTANT");
    assert_eq!(dir_entries(&protected), ["fw.bin"]);
}

/// Outputs into a directory that does not exist yet create it, but not behind a symbolic link
/// that another user could have placed: the links on the way are checked before any
/// directory is created.
#[cfg(unix)]
#[test]
fn outputs_create_no_directory_behind_a_link_another_user_could_have_placed() {
    use nybble_core::document::{NewFileMode, write_file_atomic};
    use nybble_core::{SliceSource, concatenate_files, split_file_chunks};
    use std::os::unix::fs::{MetadataExt, chown, lchown, symlink};

    let dir = tempdir().unwrap();
    let input = dir.path().join("input.bin");
    std::fs::write(&input, b"AAAABBBB").unwrap();
    let source = SliceSource::from(b"0123456789".to_vec());
    let cancel = AtomicBool::new(false);
    let write = |path: &Path| write_file_atomic(path, b"new", NewFileMode::Shared);
    let split = |out_dir: &Path| split_file_chunks(&source, out_dir, "p", 4, 16, &cancel, |_| {});

    // Elsewhere, the missing directories are created.
    let outputs = dir.path().join("outputs");
    write(&outputs.join("a").join("new.bin")).unwrap();
    assert_eq!(split(&outputs.join("b").join("parts")).unwrap().len(), 3);
    assert_eq!(dir_entries(&outputs), ["a", "b"]);

    // A directory of the user's that outputs must not be redirected into.
    let protected = dir.path().join("protected");
    std::fs::create_dir(&protected).unwrap();
    let assert_nothing_created = |planted: &Path| {
        let new_dir = planted.join("newdir");
        assert_link_refused("write_file_atomic", write(&new_dir.join("fw.bin")));
        assert_link_refused(
            "concatenate_files",
            concatenate_files(
                std::slice::from_ref(&input),
                &new_dir.join("joined.bin"),
                &cancel,
                |_| {},
            ),
        );
        let doc = Document::from_bytes(b"0123456789".to_vec(), false);
        assert_link_refused(
            "write_atomic_to_path",
            doc.snapshot()
                .write_atomic_to_path(new_dir.join("export.bin"), &cancel, |_| {}),
        );
        assert_link_refused("split_file_chunks", split(&new_dir));
        assert!(
            dir_entries(&protected).is_empty(),
            "{}: {:?}",
            planted.display(),
            dir_entries(&protected)
        );
    };

    // A link in a world-writable directory without the sticky bit, where anyone can put or
    // replace it.
    let open = dir.path().join("open");
    std::fs::create_dir(&open).unwrap();
    set_mode(&open, 0o777);
    symlink("../protected", open.join("out")).unwrap();
    assert_nothing_created(&open.join("out"));

    // A group member's link in place of a directory of a group-writable share of root's.
    if std::fs::metadata(&protected).unwrap().uid() != 0 {
        eprintln!(
            "outputs_create_no_directory_behind_a_link_another_user_could_have_placed: the part \
             with another user's link skipped, as only root can make one"
        );
        return;
    }
    let team = dir.path().join("team");
    std::fs::create_dir(&team).unwrap();
    chown(&team, Some(0), Some(4321)).unwrap();
    set_mode(&team, 0o2775);
    let planted = team.join("out");
    symlink("../protected", &planted).unwrap();
    lchown(&planted, Some(4321), Some(4321)).unwrap();
    assert_nothing_created(&planted);
}

/// Makes `count` nested directories in a new directory `root`, each reached from the one
/// before through a relative symbolic link, every other link by way of the directory that
/// holds it (`../realN/realN+1`). Returns the deepest directory, and the path to it through
/// the links: `root/L1/L2/...`.
#[cfg(unix)]
fn nested_dir_links(root: &Path, count: usize) -> (std::path::PathBuf, std::path::PathBuf) {
    std::fs::create_dir(root).unwrap();
    let (mut real, mut via) = (root.to_path_buf(), root.to_path_buf());
    for i in 1..=count {
        let name = format!("real{i}");
        std::fs::create_dir(real.join(&name)).unwrap();
        let target = if i % 2 == 0 {
            format!("../real{}/{name}", i - 1)
        } else {
            name.clone()
        };
        std::os::unix::fs::symlink(target, real.join(format!("L{i}"))).unwrap();
        real.push(name);
        via.push(format!("L{i}"));
    }
    (real, via)
}

/// The symbolic links on the way to an output are counted as the kernel counts them, once each
/// time it follows one, so outputs go wherever the kernel reaches: through nested links to
/// directories, as build trees and dotfile managers make them, and a chain of links to a file
/// there, but not through more links than the kernel follows in one path, nor through a loop
/// of links.
#[cfg(unix)]
#[test]
fn outputs_go_through_as_many_links_as_the_kernel_follows() {
    use nybble_core::document::{NewFileMode, write_file_atomic};
    use nybble_core::{SliceSource, split_file_chunks};
    use std::os::unix::fs::symlink;

    let dir = tempdir().unwrap();
    let write = |path: &Path| write_file_atomic(path, b"new", NewFileMode::Shared);
    let assert_too_many_links = |what: &str, result: std::io::Result<()>| match result {
        Ok(()) => panic!("{what}: written"),
        Err(err) => assert!(
            err.to_string()
                .to_lowercase()
                .contains("too many levels of symbolic links"),
            "{what}: {err}"
        ),
    };

    // Eight nested links to directories, then a chain of three links to a file.
    let (real, via) = nested_dir_links(&dir.path().join("nested"), 8);
    let file = real.join("target.bin");
    std::fs::write(&file, b"old").unwrap();
    symlink("target.bin", real.join("h3")).unwrap();
    symlink("../real8/h3", real.join("h2")).unwrap();
    symlink("h2", real.join("h1")).unwrap();
    write(&via.join("h1")).unwrap();
    assert_eq!(std::fs::read(&file).unwrap(), b"new");
    assert!(is_symlink(&real.join("h1")) && is_symlink(&real.join("h2")));
    write(&via.join("new.bin")).unwrap();
    let mut doc = Document::from_bytes(b"0123456789".to_vec(), false);
    doc.save_as(via.join("saved.bin"), |_| {}).unwrap();
    let parts = split_file_chunks(
        &SliceSource::from(b"0123456789".to_vec()),
        &via.join("parts"),
        "p",
        4,
        16,
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(parts.len(), 3);
    assert_eq!(
        dir_entries(&real),
        [
            "h1",
            "h2",
            "h3",
            "new.bin",
            "parts",
            "saved.bin",
            "target.bin"
        ]
    );

    // As many links as the kernel follows in one path (40 on Linux), and no more: an output
    // is written where the kernel reaches the directory it goes to, and only there.
    for count in [40, 41] {
        let (real, via) = nested_dir_links(&dir.path().join(format!("deep{count}")), count);
        let result = write(&via.join("out.bin"));
        if std::fs::metadata(&via).is_ok() {
            result.unwrap_or_else(|err| panic!("{count} links: {err}"));
            assert_eq!(dir_entries(&real), ["out.bin"]);
        } else {
            assert_too_many_links(&format!("{count} links"), result);
            assert!(dir_entries(&real).is_empty());
        }
    }

    // Nested links to directories and then a chain of three links to a file, as many links in
    // all as the kernel follows in one path, and one more: each link is counted once, however
    // many links come before it.
    for count in [37, 38] {
        let links = count + 3;
        let (real, via) = nested_dir_links(&dir.path().join(format!("chain{count}")), count);
        let file = real.join("target.bin");
        std::fs::write(&file, b"old").unwrap();
        symlink("target.bin", real.join("h3")).unwrap();
        symlink(format!("../real{count}/h3"), real.join("h2")).unwrap();
        symlink("h2", real.join("h1")).unwrap();
        let result = write(&via.join("h1"));
        if std::fs::metadata(via.join("h1")).is_ok() {
            result.unwrap_or_else(|err| panic!("{links} links: {err}"));
            assert_eq!(std::fs::read(&file).unwrap(), b"new");
        } else {
            assert_too_many_links(&format!("{links} links"), result);
            assert_eq!(std::fs::read(&file).unwrap(), b"old");
        }
        assert!(
            ["h1", "h2", "h3"]
                .iter()
                .all(|link| is_symlink(&real.join(link)))
        );
        assert_eq!(dir_entries(&real), ["h1", "h2", "h3", "target.bin"]);
    }

    // A loop of links, to a directory or to a file, is refused.
    let looped = dir.path().join("loop");
    symlink("loop", &looped).unwrap();
    assert_too_many_links("directory loop", write(&looped.join("out.bin")));
    symlink("b.bin", dir.path().join("a.bin")).unwrap();
    symlink("a.bin", dir.path().join("b.bin")).unwrap();
    assert_too_many_links("file loop", write(&dir.path().join("a.bin")));
}

#[cfg(unix)]
#[test]
fn file_with_other_hard_links_is_saved_in_place_or_not_at_all() {
    use nybble_core::document::{NewFileMode, write_file_atomic};
    use std::os::unix::fs::MetadataExt;

    let dir = tempdir().unwrap();
    let path = dir.path().join("shared.bin");
    let other = dir.path().join("other-name.bin");
    std::fs::write(&path, b"SHARED-CONTENTS").unwrap();
    std::fs::hard_link(&path, &other).unwrap();
    let ino = std::fs::metadata(&path).unwrap().ino();

    // A small file is normally replaced, but this one is patched in place, so that both of
    // its names show the edit.
    let mut doc = Document::open(&path, false).unwrap();
    doc.overwrite(0, b"EDITED").unwrap();
    assert_eq!(
        doc.resolve_save_strategy(SaveStrategy::Smart).unwrap(),
        SaveStrategy::InPlaceOverwrite
    );
    assert_eq!(
        doc.save(SaveStrategy::Smart, |_| {}).unwrap(),
        SaveStrategy::InPlaceOverwrite
    );
    assert_eq!(std::fs::read(&other).unwrap(), b"EDITED-CONTENTS");
    let meta = std::fs::metadata(&path).unwrap();
    assert_eq!((meta.ino(), meta.nlink()), (ino, 2));
    assert!(!doc.is_dirty());

    // Edits that change the length would need the file to be replaced, which is refused.
    doc.insert(0, b">").unwrap();
    for strategy in [SaveStrategy::Smart, SaveStrategy::AtomicSibling] {
        let err = doc.save(strategy, |_| {}).unwrap_err();
        assert!(err.to_string().contains("2 hard links"), "{err}");
    }
    let err = doc
        .snapshot()
        .write_atomic_to_path(&path, &AtomicBool::new(false), |_| {})
        .unwrap_err();
    assert!(err.to_string().contains("2 hard links"), "{err}");
    assert!(doc.is_dirty());

    // Other outputs do not replace a file with other hard links either.
    let err = write_file_atomic(&other, b"new", NewFileMode::Shared).unwrap_err();
    assert!(err.to_string().contains("2 hard links"), "{err}");
    assert!(doc.save_as(&other, |_| {}).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"EDITED-CONTENTS");
    assert_eq!(std::fs::read(&other).unwrap(), b"EDITED-CONTENTS");
    let meta = std::fs::metadata(&path).unwrap();
    assert_eq!((meta.ino(), meta.nlink()), (ino, 2));

    // Save As to a file of its own works as usual.
    let copy = dir.path().join("copy.bin");
    doc.save_as(&copy, |_| {}).unwrap();
    assert_eq!(std::fs::read(&copy).unwrap(), b">EDITED-CONTENTS");
    assert!(!doc.is_dirty());
}

#[cfg(unix)]
#[test]
fn smart_save_writes_in_place_where_no_temporary_file_can_be_created() {
    let dir = tempdir().unwrap();
    let locked = dir.path().join("locked");
    std::fs::create_dir(&locked).unwrap();
    let path = locked.join("small.bin");
    std::fs::write(&path, b"0123456789").unwrap();
    let mut doc = Document::open(&path, false).unwrap();
    doc.overwrite(2, b"AB").unwrap();

    // A writable file in a directory the user may not write to, where an atomic save cannot
    // create its temporary file. A user who may write there anyway (root) cannot test this,
    // so the test is run again as an ordinary user where possible.
    set_mode(&locked, 0o555);
    if File::create(locked.join("probe")).is_ok() {
        set_mode(&locked, 0o755);
        eprintln!(
            "smart_save_writes_in_place_where_no_temporary_file_can_be_created: skipped for \
             this user, who may write to a read-only directory"
        );
        #[cfg(target_os = "linux")]
        rerun_unprivileged(
            "smart_save_writes_in_place_where_no_temporary_file_can_be_created",
            None,
        );
        return;
    }

    // Edits that only overwrite bytes are saved in place instead...
    assert_eq!(
        doc.resolve_save_strategy(SaveStrategy::Smart).unwrap(),
        SaveStrategy::InPlaceOverwrite
    );
    assert_eq!(
        doc.save(SaveStrategy::Smart, |_| {}).unwrap(),
        SaveStrategy::InPlaceOverwrite
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"01AB456789");
    assert!(!doc.is_dirty());

    // ...while other edits, which need the file replaced, still fail.
    doc.insert(0, b">").unwrap();
    let result = doc.save(SaveStrategy::Smart, |_| {});
    assert!(
        matches!(&result, Err(CoreError::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied),
        "{result:?}"
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"01AB456789");
    assert_eq!(dir_entries(&locked), ["small.bin"]);
    set_mode(&locked, 0o755);
}
