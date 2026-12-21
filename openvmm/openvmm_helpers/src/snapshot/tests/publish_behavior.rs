// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Snapshot publication rollback, symlink, and corrupt-manifest tests.

use super::*;
use test_with_tracing::test;

// Test: Read a malformed manifest, then a valid manifest with missing state.
// Expected: Decode and state-read errors stay distinct and keep input bytes.
#[test]
fn read_snapshot_distinguishes_corrupt_manifest_and_missing_state() {
    let directory = tempfile::tempdir().unwrap();
    let manifest_path = directory.path().join("manifest.bin");
    // A length-delimited field declares five bytes but contains only one.
    let truncated = [0x1a, 5, b'x'];
    std::fs::write(&manifest_path, truncated).unwrap();
    let err = read_snapshot(directory.path()).err().unwrap();
    assert_eq!(err.to_string(), "failed to decode snapshot manifest");
    assert_eq!(std::fs::read(&manifest_path).unwrap(), truncated);

    let bytes = mesh::payload::encode(test_manifest());
    std::fs::write(&manifest_path, &bytes).unwrap();
    let err = read_snapshot(directory.path()).err().unwrap();
    assert_eq!(err.to_string(), "failed to read state.bin");
    let kind = err
        .root_cause()
        .downcast_ref::<std::io::Error>()
        .unwrap()
        .kind();
    assert_eq!(kind, std::io::ErrorKind::NotFound);
    assert_eq!(std::fs::read(&manifest_path).unwrap(), bytes);
    assert!(!directory.path().join("state.bin").exists());
}

// Test: Check a snapshot destination that is a dangling symlink.
// Expected: Rejected as existing without following or replacing the link.
#[cfg(unix)]
#[test]
fn dangling_destination_link_is_preserved() {
    let directory = tempfile::tempdir().unwrap();
    let destination = directory.path().join("snapshot");
    let target = directory.path().join("absent-target");
    std::os::unix::fs::symlink(&target, &destination).unwrap();
    let error = check_snapshot_destination(&destination).unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(
            "snapshot destination {} already exists",
            destination.display()
        )
    );
    assert_eq!(std::fs::read_link(&destination).unwrap(), target);
    assert!(!target.exists());
}

// Test: Publish a snapshot with a directory as its memory backing file.
// Expected: Hard-link failure removes partial files and keeps the source.
#[cfg(unix)]
#[test]
fn memory_link_failure_rolls_back_partial_snapshot() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("memory");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("sentinel"), b"keep source").unwrap();
    let destination = directory.path().join("nested").join("snapshot");
    let error = write_snapshot(&destination, &test_manifest(), b"state", &source).unwrap_err();
    let canonical = fs_err::canonicalize(&source).unwrap();
    assert_eq!(
        error.to_string(),
        format!(
            "failed to hard-link {} -> {}",
            canonical.display(),
            destination.join("memory.bin").display()
        )
    );
    assert!(!destination.exists());
    assert_eq!(
        std::fs::read(source.join("sentinel")).unwrap(),
        b"keep source"
    );
    assert!(destination.parent().unwrap().is_dir());
}

#[cfg(unix)]
fn publish_open_ram_snapshot(
    directory: &std::path::Path,
    state: &[u8],
) -> (
    std::path::PathBuf,
    std::path::PathBuf,
    std::fs::File,
    Vec<u8>,
    SnapshotManifest,
) {
    use std::io::Write;
    let source = directory.join("memory");
    let mut memory =
        std::fs::File::from(crate::shared_memory::open_memory_backing_file(&source, 8192).unwrap());
    let expected: Vec<u8> = (0..8192).map(|i| i as u8).collect();
    memory.write_all(&expected).unwrap();
    let destination = directory.join("snapshot");
    let mut manifest = test_manifest();
    manifest.memory_size_bytes = 8192;
    write_snapshot(&destination, &manifest, state, &source).unwrap();
    (source, destination, memory, expected, manifest)
}

// Test: Publish RAM, unlink its original name, and reuse that path for data.
// Expected: Snapshot retains original RAM and handle writes; replacement stays.
#[cfg(unix)]
#[test]
fn published_memory_survives_backing_path_reuse() {
    use std::io::Seek;
    use std::io::SeekFrom;
    use std::io::Write;
    let directory = tempfile::tempdir().unwrap();
    let state = b"device state\0\xff";
    let (source, dest, mut memory, mut expected, manifest) =
        publish_open_ram_snapshot(directory.path(), state);
    // Reusing the name must not retarget the published memory link.
    std::fs::remove_file(&source).unwrap();
    std::fs::write(&source, b"replacement RAM").unwrap();
    memory.seek(SeekFrom::Start(4093)).unwrap();
    memory.write_all(b"\0\xffupdated").unwrap();
    expected[4093..4102].copy_from_slice(b"\0\xffupdated");
    drop(memory);
    assert_eq!(std::fs::read(dest.join("memory.bin")).unwrap(), expected);
    assert_eq!(std::fs::read(&source).unwrap(), b"replacement RAM");
    let (restored, restored_state) = read_snapshot(&dest).unwrap();
    assert_eq!(restored.snapshot_id, manifest.snapshot_id);
    assert_eq!(restored.memory_size_bytes, 8192);
    assert_eq!(restored_state, state);
}
