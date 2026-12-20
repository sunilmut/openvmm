// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::LxVolume;
use super::LxVolumeOptions;
use super::SetTime;
use std::fs;
use std::time::Duration;
use test_with_tracing::test;

const GUARD_BYTE_A: u8 = 0xa5;
const GUARD_BYTE_B: u8 = 0xcc;
const UNCHANGED_BYTES: &[u8] = b"unchanged";
const BINARY_XATTR_VALUE: &[u8; 5] = b"\0\xffA=Z";
const ATIME_INITIAL: (u64, u32) = (111_111, 200_000);
const MTIME_INITIAL: (u64, u32) = (222_222, 400_000);
const MTIME_UPDATED: (u64, u32) = (333_333, 600_000);
const ATIME_UPDATED: (u64, u32) = (444_444, 800_000);

const MALFORMED_MOUNT_OPTIONS: &[&str] = &[
    "metadata=yes",
    "case",
    "case=unknown",
    "uid",
    "uid=-1",
    "uid=4294967296",
    "gid",
    "gid=invalid",
    "mode",
    "mode=invalid",
    "mode=512",
    "default_uid",
    "default_uid=-1",
    "default_gid",
    "default_gid=4294967296",
    "umask",
    "umask=888",
    "umask=1000",
    "dmask",
    "dmask=888",
    "dmask=1000",
    "fmask",
    "fmask=888",
    "fmask=1000",
    "symlinkroot",
    "xattr",
    "sandbox=yes",
    "sandbox_disallowed_extensions",
    "ro=yes",
    "unknown=option",
];

fn setup_volume_files(entries: &[(&str, &[u8])]) -> (tempfile::TempDir, LxVolume) {
    let root = tempfile::tempdir().unwrap();
    for &(name, data) in entries {
        fs::write(root.path().join(name), data).unwrap();
    }
    let volume = LxVolume::new(root.path()).unwrap();
    (root, volume)
}

fn assert_guarded_xattr(
    volume: &LxVolume,
    path: &str,
    attr: &str,
    slice_end: usize,
    expected_value: &[u8],
) {
    let mut buffer = [GUARD_BYTE_A; 9];
    assert_eq!(
        volume
            .get_xattr(path, attr, Some(&mut buffer[2..slice_end]))
            .unwrap(),
        expected_value.len()
    );
    let mut expected = [GUARD_BYTE_A; 9];
    expected[2..2 + expected_value.len()].copy_from_slice(expected_value);
    assert_eq!(buffer, expected);
}

fn duration_from((secs, nanos): (u64, u32)) -> Duration {
    Duration::new(secs, nanos)
}

fn assert_times(stat: impl Into<lx::Stat>, expected_atime: (u64, u32), expected_mtime: (u64, u32)) {
    let stat = stat.into();
    assert_eq!(
        (
            stat.access_time.seconds as u64,
            stat.access_time.nanoseconds as u32
        ),
        expected_atime
    );
    assert_eq!(
        (
            stat.write_time.seconds as u64,
            stat.write_time.nanoseconds as u32
        ),
        expected_mtime
    );
}

// Test: Parse malformed and unknown mount options alone and on either side of
//       a valid read-only flag.
// Expected: Invalid tokens neither enable read-only mode nor clear or hide a
//       neighboring valid `ro` option.
#[test]
fn malformed_mount_options_do_not_change_or_hide_the_readonly_policy() {
    for &token in MALFORMED_MOUNT_OPTIONS {
        assert!(
            !LxVolumeOptions::from_option_string(token).is_readonly(),
            "{token}"
        );
        for options in [format!("ro;{token}"), format!("{token};ro")] {
            assert!(
                LxVolumeOptions::from_option_string(&options).is_readonly(),
                "{options}"
            );
        }
    }
}

// Test: Set file timestamps through path and handle APIs while omitting one
//       timestamp at a time.
// Expected: Explicit timestamps stay exact, Omit preserves the peer field,
//       and file bytes remain unchanged.
#[test]
fn timestamp_convenience_apis_preserve_omitted_values_and_file_contents() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("file"), UNCHANGED_BYTES).unwrap();
    let volume = LxVolume::new(root.path()).unwrap();
    volume
        .set_times(
            "file",
            SetTime::Set(duration_from(ATIME_INITIAL)),
            SetTime::Set(duration_from(MTIME_INITIAL)),
        )
        .unwrap();
    let file = volume.open("file", lx::O_RDWR, None).unwrap();
    file.set_times(SetTime::Omit, SetTime::Set(duration_from(MTIME_UPDATED)))
        .unwrap();
    assert_times(file.fstat().unwrap(), ATIME_INITIAL, MTIME_UPDATED);

    volume
        .set_times(
            "file",
            SetTime::Set(duration_from(ATIME_UPDATED)),
            SetTime::Omit,
        )
        .unwrap();
    assert_times(volume.lstat("file").unwrap(), ATIME_UPDATED, MTIME_UPDATED);
    assert_eq!(fs::read(root.path().join("file")).unwrap(), UNCHANGED_BYTES);
}

// Test: Change only the owner and only the group to the file's existing IDs
//       via path and handle APIs without elevated privileges.
// Expected: Omitted IDs stay unchanged, existing owner/group are preserved,
//       and file contents survive both calls.
#[cfg(unix)]
#[test]
fn same_owner_chown_preserves_the_omitted_identity_and_contents() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("file"), UNCHANGED_BYTES).unwrap();
    let volume = LxVolume::new(root.path()).unwrap();
    let original = volume.lstat("file").unwrap();
    volume.chown("file", Some(original.uid), None).unwrap();
    let stat = volume.lstat("file").unwrap();
    assert_eq!((stat.uid, stat.gid), (original.uid, original.gid));

    let file = volume.open("file", lx::O_RDONLY, None).unwrap();
    file.chown(None, Some(original.gid)).unwrap();
    let stat = file.fstat().unwrap();
    assert_eq!((stat.uid, stat.gid), (original.uid, original.gid));
    assert_eq!(fs::read(root.path().join("file")).unwrap(), UNCHANGED_BYTES);
}

// Test: Rename an open file on a Unix volume configured with the Windows-only
//       sandbox option.
// Expected: Unix reports native stable-file-id capability without sandbox
//       mode, and path/handle inodes remain stable across rename.
#[cfg(unix)]
#[test]
fn native_volume_capabilities_match_stable_identity_across_rename() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("before"), UNCHANGED_BYTES).unwrap();
    let volume = LxVolumeOptions::new()
        .sandbox(true)
        .new_volume(root.path())
        .unwrap();
    assert!(volume.supports_stable_file_id());
    assert!(!volume.is_sandbox());

    let original = volume.lstat("before").unwrap();
    let file = volume.open("before", lx::O_RDONLY, None).unwrap();
    fs::rename(root.path().join("before"), root.path().join("after")).unwrap();
    assert_eq!(volume.lstat("before").unwrap_err(), lx::Error::ENOENT);
    let renamed = volume.lstat("after").unwrap();
    let opened: lx::Stat = file.fstat().unwrap().into();
    assert_eq!(renamed.inode_nr, original.inode_nr);
    assert_eq!(opened.inode_nr, original.inode_nr);
    assert_eq!(renamed.file_size, UNCHANGED_BYTES.len() as u64);
    assert_eq!(opened.file_size, UNCHANGED_BYTES.len() as u64);
    assert_eq!(
        fs::read(root.path().join("after")).unwrap(),
        UNCHANGED_BYTES
    );
}

#[cfg(unix)]
fn assert_handle_stat(file: &super::LxFile, inode: lx::ino_t, links: usize) {
    let stat: lx::Stat = file.fstat().unwrap().into();
    assert_eq!((stat.inode_nr, stat.link_count), (inode, links));
}

// Test: Replace an open destination via LxVolume::rename and inspect handle
//       metadata plus guarded partial and EOF positioned reads.
// Expected: Source inode replaces destination with link count 1, displaced
//       handle drops to link count 0, and pread never crosses buffer guards.
#[cfg(unix)]
#[test]
fn rename_replacement_moves_identity_and_preserves_pread_guards() {
    let (_root, volume) =
        setup_volume_files(&[("source", b"new-data"), ("destination", b"old-data")]);
    let source = volume.open("source", lx::O_RDWR, None).unwrap();
    let displaced = volume.open("destination", lx::O_RDWR, None).unwrap();
    let source_inode = volume.lstat("source").unwrap().inode_nr;
    let old_inode = volume.lstat("destination").unwrap().inode_nr;
    assert_ne!(source_inode, old_inode);
    volume.rename("source", "destination", 0).unwrap();
    assert_eq!(volume.lstat("source").unwrap_err(), lx::Error::ENOENT);
    assert_eq!(volume.lstat("destination").unwrap().inode_nr, source_inode);
    assert_handle_stat(&source, source_inode, 1);
    assert_handle_stat(&displaced, old_inode, 0);
    let reopened = volume.open("destination", lx::O_RDONLY, None).unwrap();
    assert_eq!(reopened.fstat().unwrap().inode_id, source_inode);
    let mut guarded = [GUARD_BYTE_A; 12];
    assert_eq!(reopened.pread(&mut guarded[2..10], 2).unwrap(), 6);
    assert_eq!(&guarded, b"\xa5\xa5w-data\xa5\xa5\xa5\xa5");
    assert_eq!(reopened.pread(&mut guarded[3..9], 8).unwrap(), 0);
    assert_eq!(&guarded, b"\xa5\xa5w-data\xa5\xa5\xa5\xa5");
}

#[cfg(unix)]
fn assert_pread_guarded(file: &super::LxFile, expected: &[u8; 12]) {
    let mut bytes = [GUARD_BYTE_B; 12];
    assert_eq!(file.pread(&mut bytes, 0).unwrap(), 8);
    assert_eq!(&bytes, expected);
}

// Test: Write through a displaced handle after rename replacement, drop it,
//       then write through the surviving source handle.
// Expected: Displaced writes stay isolated from the replacement and peer, and
//       source writes remain visible through the reopened destination handle.
#[cfg(unix)]
#[test]
fn rename_replacement_isolates_displaced_io_from_new_file() {
    let (root, volume) = setup_volume_files(&[
        ("source", b"new-data"),
        ("destination", b"old-data"),
        ("peer", b"peer"),
    ]);
    let source = volume.open("source", lx::O_RDWR, None).unwrap();
    let displaced = volume.open("destination", lx::O_RDWR, None).unwrap();
    volume.rename("source", "destination", 0).unwrap();

    assert_pread_guarded(&displaced, b"old-data\xcc\xcc\xcc\xcc");
    assert_eq!(displaced.pwrite(b"OLD", 0, 0).unwrap(), 3);
    assert_pread_guarded(&displaced, b"OLD-data\xcc\xcc\xcc\xcc");
    assert_pread_guarded(&source, b"new-data\xcc\xcc\xcc\xcc");
    drop(displaced);

    let reopened = volume.open("destination", lx::O_RDONLY, None).unwrap();
    assert_eq!(source.pwrite(b"NEW", 0, 0).unwrap(), 3);
    let mut replacement = [0; 8];
    assert_eq!(reopened.pread(&mut replacement, 0).unwrap(), 8);
    assert_eq!(&replacement, b"NEW-data");
    assert_eq!(
        fs::read(root.path().join("destination")).unwrap(),
        b"NEW-data"
    );
    assert_eq!(fs::read(root.path().join("peer")).unwrap(), b"peer");
}

// Test: Read a binary xattr into short, exact, and oversized guarded slices.
// Expected: Size query returns 5, short slice fails with ERANGE without
//       touching guards, and exact/oversized reads write only the value bytes.
#[test]
fn xattr_buffers_preserve_short_exact_and_oversized_guards() {
    let (_root, volume) = setup_volume_files(&[("file", b"file-bytes")]);
    volume
        .set_xattr("file", "user.binary", BINARY_XATTR_VALUE, lx::XATTR_CREATE)
        .unwrap();
    assert_eq!(
        volume.get_xattr("file", "user.binary", None).unwrap(),
        BINARY_XATTR_VALUE.len()
    );
    let mut buffer = [GUARD_BYTE_A; 9];
    assert_eq!(
        volume
            .get_xattr("file", "user.binary", Some(&mut buffer[2..6]))
            .unwrap_err(),
        lx::Error::ERANGE
    );
    assert_eq!(&buffer[..2], &[GUARD_BYTE_A; 2]);
    assert_eq!(&buffer[6..], &[GUARD_BYTE_A; 3]);
    for end in [7, 8] {
        assert_guarded_xattr(&volume, "file", "user.binary", end, BINARY_XATTR_VALUE);
    }
}

// Test: Reuse a caller buffer across peer files' xattrs and attempt a
//       duplicate XATTR_CREATE update.
// Expected: Peer reads write only their length, duplicate XATTR_CREATE fails
//       with EEXIST leaving the original value and both file bodies intact.
#[test]
fn xattr_buffer_reuse_and_create_collision_preserve_peers() {
    let (root, volume) = setup_volume_files(&[("file", b"file-bytes"), ("peer", b"peer-bytes")]);
    volume
        .set_xattr("file", "user.binary", BINARY_XATTR_VALUE, lx::XATTR_CREATE)
        .unwrap();
    volume
        .set_xattr("peer", "user.binary", b"peer", lx::XATTR_CREATE)
        .unwrap();
    assert_guarded_xattr(&volume, "peer", "user.binary", 7, b"peer");
    assert_eq!(
        volume
            .set_xattr("file", "user.binary", b"wrong", lx::XATTR_CREATE)
            .unwrap_err(),
        lx::Error::EEXIST
    );
    assert_guarded_xattr(&volume, "file", "user.binary", 7, BINARY_XATTR_VALUE);
    assert_eq!(fs::read(root.path().join("file")).unwrap(), b"file-bytes");
    assert_eq!(fs::read(root.path().join("peer")).unwrap(), b"peer-bytes");
}

// Test: Truncate an append-only handle and attempt to truncate a read-only
//       handle, inspecting the on-disk file bytes after each step.
// Expected: O_APPEND truncate keeps the exact prefix then empties the file,
//       while O_RDONLY truncate returns EINVAL without altering file bytes.
#[test]
fn append_and_readonly_truncate_preserve_expected_bytes() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("testfile"), b"hello").unwrap();
    let volume = LxVolume::new(root.path()).unwrap();

    let ro = volume.open("testfile", lx::O_RDONLY, None).unwrap();
    assert_eq!(ro.truncate(1, 0).unwrap_err().value(), lx::EINVAL);
    assert_eq!(fs::read(root.path().join("testfile")).unwrap(), b"hello");
    drop(ro);

    let app = volume
        .open("testfile", lx::O_WRONLY | lx::O_APPEND, None)
        .unwrap();
    app.truncate(1, 0).unwrap();
    assert_eq!(fs::read(root.path().join("testfile")).unwrap(), b"h");
    app.truncate(0, 0).unwrap();
    assert!(fs::read(root.path().join("testfile")).unwrap().is_empty());
}
