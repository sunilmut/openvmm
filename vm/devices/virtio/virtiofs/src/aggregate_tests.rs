// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::SYNTHETIC_ROOT_FH;
use crate::VirtioFs;
use crate::inode;
use crate::inode::VirtioFsVolume;
use crate::test_helpers::decode_dir_entries;
use fuse::Fuse;
use fuse::protocol::FUSE_ROOT_ID;
use lxutil::LxVolumeOptions;
use std::sync::Arc;
use test_with_tracing::test;

fn request(node_id: u64) -> fuse::Request {
    use fuse::protocol::fuse_in_header;
    use zerocopy::FromZeros;
    use zerocopy::IntoBytes;

    let header = fuse_in_header {
        len: (size_of::<fuse_in_header>() + 2) as u32,
        opcode: fuse::protocol::FUSE_LOOKUP,
        nodeid: node_id,
        ..fuse_in_header::new_zeroed()
    };
    let mut bytes = header.as_bytes().to_vec();
    bytes.extend_from_slice(b".\0");
    fuse::Request::new(bytes.as_slice()).unwrap()
}

fn assert_root_links(fs: &VirtioFs, root: &fuse::Request, expected: u32) {
    assert_eq!(fs.get_attr(root, 0, 0).unwrap().attr.nlink, expected);
    assert_eq!(
        fs.get_statx(
            root,
            0,
            0,
            fuse::protocol::StatxFlags::new(),
            lx::StatExMask::new(),
        )
        .unwrap()
        .statx
        .nlink,
        expected
    );
}

fn assert_config_errno(error: crate::CreateError, expected: lx::Error) {
    match error {
        crate::CreateError::Filesystem(actual) => assert_eq!(actual, expected),
        other => panic!("expected configuration errno {expected}, got {other}"),
    }
}

// Test: Construct a direct share or aggregate child from a missing fixture path.
// Expected: Both errors preserve the underlying ENOENT volume error.
#[test]
fn setup_failures_preserve_error_sources() {
    let tmp = tempfile::tempdir().unwrap();
    let missing_root = tmp.path().join("missing");
    let aggregate = VirtioFs::new_aggregate();
    for error in [
        VirtioFs::new(&missing_root, None).err().unwrap(),
        aggregate
            .add_child("share", &missing_root, None)
            .unwrap_err(),
    ] {
        assert!(matches!(error, crate::CreateError::Volume(_)));
        assert!(
            error
                .to_string()
                .contains("failed to initialize filesystem volume")
        );
        let cause = std::error::Error::source(&error)
            .unwrap()
            .downcast_ref::<lx::Error>()
            .expect("filesystem setup must preserve the OS error");
        assert_eq!(*cause, lx::Error::ENOENT);
    }
}

// Test: Add distinct read-only/writable children, reject a duplicate and remove one.
// Expected: Guest link counts, node identities, open permissions and remaining
//       names reflect only the named child changes.
#[test]
fn aggregate_child_registry() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let mut readonly = LxVolumeOptions::default();
    readonly.readonly(true);
    let fs = VirtioFs::new_aggregate();
    let root = request(FUSE_ROOT_ID);
    for directory in [&a, &b] {
        std::fs::write(directory.path().join("file"), b"data").unwrap();
    }

    assert_root_links(&fs, &root, 2);

    fs.add_child("share_a", a.path(), Some(&readonly)).unwrap();
    fs.add_child("share_b", b.path(), None).unwrap();

    // Duplicate names are rejected.
    assert_config_errno(
        fs.add_child("share_a", a.path(), None).unwrap_err(),
        lx::Error::EEXIST,
    );

    let first = fs.lookup(&root, "share_a".as_ref()).unwrap();
    let second = fs.lookup(&root, "share_b".as_ref()).unwrap();
    assert_ne!(first.nodeid, second.nodeid);
    assert_ne!(first.attr.ino, second.attr.ino);
    for (node, expected) in [(first.nodeid, true), (second.nodeid, false)] {
        let file = fs.lookup(&request(node), "file".as_ref()).unwrap();
        let opened = fs.open(&request(file.nodeid), lx::O_RDWR as u32);
        if expected {
            assert_eq!(opened.unwrap_err(), lx::Error::EROFS);
        } else {
            use zerocopy::FromZeros;
            let opened = opened.unwrap();
            fs.release(
                &request(file.nodeid),
                &fuse::protocol::fuse_release_in {
                    fh: opened.fh,
                    ..fuse::protocol::fuse_release_in::new_zeroed()
                },
            )
            .unwrap();
        }
    }
    assert_root_links(&fs, &root, 4);

    // Removal drops only the named child.
    fs.remove_child("share_a").unwrap();
    assert_eq!(fs.remove_child("share_a").unwrap_err(), lx::Error::ENOENT);
    assert_eq!(
        fs.lookup(&root, "share_a".as_ref()).unwrap_err(),
        lx::Error::ENOENT
    );
    assert_eq!(
        fs.lookup(&root, "share_b".as_ref()).unwrap().nodeid,
        second.nodeid
    );
    assert_root_links(&fs, &root, 3);
}

// Test: Apply aggregate configuration operations to a direct share.
// Expected: Direct-mode operations return EINVAL and synthetic handle detection is scoped.
#[test]
fn aggregate_operations_are_scoped_to_aggregate_mode() {
    let aggregate = VirtioFs::new_aggregate();
    assert!(aggregate.is_synthetic_root_handle(FUSE_ROOT_ID, SYNTHETIC_ROOT_FH));
    assert!(!aggregate.is_synthetic_root_handle(FUSE_ROOT_ID + 1, SYNTHETIC_ROOT_FH));

    let a = tempfile::tempdir().unwrap();
    let fs = VirtioFs::new(a.path(), None).unwrap();
    assert!(!fs.is_synthetic_root_handle(FUSE_ROOT_ID, SYNTHETIC_ROOT_FH));
    assert_config_errno(
        fs.add_child("x", a.path(), None).unwrap_err(),
        lx::Error::EINVAL,
    );
    assert_eq!(fs.remove_child("x").unwrap_err(), lx::Error::EINVAL);
}

// Test: Add empty, special, path-containing, NUL and maximum-length child names.
// Expected: Invalid names return EINVAL, 255 bytes succeeds, and 256 bytes is too long.
#[test]
fn add_child_validates_name() {
    let root = tempfile::tempdir().unwrap();
    let fs = VirtioFs::new_aggregate();

    for name in ["", ".", "..", "a/b", "a\0b"] {
        assert_config_errno(
            fs.add_child(name, root.path(), None).unwrap_err(),
            lx::Error::EINVAL,
        );
    }

    fs.add_child(&"a".repeat(255), root.path(), None).unwrap();
    assert_config_errno(
        fs.add_child(&"b".repeat(256), root.path(), None)
            .unwrap_err(),
        lx::Error::ENAMETOOLONG,
    );
}

// Test: LOOKUP the first child of a synthetic aggregate root.
// Expected: Its node ID is distinct from the reserved root.
#[test]
fn synthetic_root_node_ids_start_after_root() {
    // In aggregate mode the synthetic root occupies FUSE_ROOT_ID, so the
    // first real inode inserted must be allocated a higher id.
    let a = tempfile::tempdir().unwrap();
    let fs = VirtioFs::new_aggregate();
    fs.add_child("share", a.path(), None).unwrap();
    let entry = fs
        .lookup_synthetic_root(lx::LxStr::from_bytes(b"share"))
        .unwrap();
    assert!(entry.nodeid > FUSE_ROOT_ID);
}

// Test: Map the largest host inode through an aggregated child's volume.
// Expected: The mapping is namespaced rather than the direct-mode identity transform.
#[test]
fn aggregate_children_namespace_inodes() {
    // Under the single shared superblock, each aggregated child namespaces its
    // inode numbers so that even the largest host inode maps to a value other
    // than the identity transform reserved for direct mode (volume id 0).
    let root = tempfile::tempdir().unwrap();
    let fs = VirtioFs::new_aggregate();
    fs.add_child("child", root.path(), None).unwrap();
    let volume = {
        let children = fs.inner.aggregate().unwrap().registry.read();
        Arc::clone(&children.entries[0].volume)
    };
    assert_ne!(volume.map_inode(u64::MAX), u64::MAX);
}

// Test: Map boundary and distinct inode values within/across volumes.
// Expected: Direct mapping is identity; per-volume mapping keeps distinct inputs distinct.
#[test]
fn inode_namespacing_avoids_cross_volume_collisions() {
    // Direct mode (volume id 0) is the identity transform.
    assert_eq!(inode::namespace_ino(0, 42), 42);
    assert_eq!(inode::namespace_ino(0, u64::MAX), u64::MAX);

    // Namespacing uses the full 64-bit inode space, so even the largest host
    // inode numbers map without overflowing or being rejected, and there is no
    // limit on the number of volumes.
    assert_ne!(
        inode::namespace_ino(1, u64::MAX),
        inode::namespace_ino(1, u64::MAX - 1)
    );
    assert_ne!(
        inode::namespace_ino(1000, u64::MAX),
        inode::namespace_ino(1000, u64::MAX - 1)
    );

    // The transform is a bijection within a volume: distinct host inode numbers
    // stay distinct.
    assert_ne!(inode::namespace_ino(1, 10), inode::namespace_ino(1, 11));

    // The same host inode number maps to different values in different volumes,
    // reducing cross-volume st_ino collisions under the shared superblock.
    assert_ne!(inode::namespace_ino(1, 42), inode::namespace_ino(2, 42));
}

// Test: Hard-link a file from one aggregate volume into another.
// Expected: EXDEV is returned and the destination namespace remains untouched.
#[test]
fn hard_link_rejects_cross_volume_target() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    std::fs::write(first.path().join("target"), b"data").unwrap();

    let fs = VirtioFs::new_aggregate();
    fs.add_child("first", first.path(), None).unwrap();
    fs.add_child("second", second.path(), None).unwrap();

    let first_root = fs
        .lookup_synthetic_root(lx::LxStr::from_bytes(b"first"))
        .unwrap();
    let second_root = fs
        .lookup_synthetic_root(lx::LxStr::from_bytes(b"second"))
        .unwrap();
    let target = fs
        .lookup_helper(
            &fs.get_inode(first_root.nodeid).unwrap(),
            lx::LxStr::from_bytes(b"target"),
        )
        .unwrap();

    assert_eq!(
        fs.get_inode(second_root.nodeid)
            .unwrap()
            .link(
                lx::LxStr::from_bytes(b"link"),
                &fs.get_inode(target.nodeid).unwrap()
            )
            .unwrap_err(),
        lx::Error::EXDEV
    );
    assert!(!second.path().join("link").exists());
}

// Test: Add a child, begin teardown, then attempt to add another.
// Expected: The new child is rejected with EAGAIN; the original remains visible.
#[test]
fn add_child_rejected_after_teardown() {
    let a = tempfile::tempdir().unwrap();
    let fs = VirtioFs::new_aggregate();
    fs.add_child("before", a.path(), None).unwrap();

    fs.begin_teardown();

    // Once tearing down, no further children can be added.
    assert_config_errno(
        fs.add_child("after", a.path(), None).unwrap_err(),
        lx::Error::EAGAIN,
    );
    let root = request(FUSE_ROOT_ID);
    assert!(fs.lookup(&root, "before".as_ref()).unwrap().nodeid > FUSE_ROOT_ID);
    assert_eq!(
        fs.lookup(&root, "after".as_ref()).unwrap_err(),
        lx::Error::ENOENT
    );
}

// Test: Inject a second-child lookup error during aggregate READDIRPLUS.
// Expected: The first entry is returned, continuation reports EIO and FORGET reclaims it.
#[test]
fn failed_synthetic_root_readdirplus_returns_entries_holding_references() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    let fs = VirtioFs::new_aggregate();
    fs.add_child("first", first.path(), None).unwrap();
    fs.add_child("second", second.path(), None).unwrap();
    let second_volume_id = fs.inner.aggregate().unwrap().registry.read().entries[1]
        .volume
        .id();

    // Look up the first child's root, and fail the second's with a host error.
    let mut lookup = |volume: Arc<VirtioFsVolume>| {
        if volume.id() == second_volume_id {
            Err(lx::Error::EIO)
        } else {
            fs.insert_child_root_entry(volume)
        }
    };

    // The read stops at the second child, but still returns the first child,
    // whose entry holds the reference its lookup took.
    let reply = fs
        .read_synthetic_root_dir_with(0, 4096, true, &mut lookup)
        .unwrap();
    let entries = decode_dir_entries(&reply);
    let names: Vec<_> = entries.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(names, [".", "..", "first"]);
    let node_id = FUSE_ROOT_ID + 1;
    assert_eq!(entries[2].node_id, node_id);

    // The next read starts at the second child, so the guest gets the error.
    assert_eq!(
        fs.read_synthetic_root_dir_with(entries[2].offset, 4096, true, &mut lookup)
            .unwrap_err(),
        lx::Error::EIO
    );

    // The guest's forget for the entry it received releases the first child's
    // root.
    fs.forget(node_id, 1);
    assert_eq!(
        fs.get_attr(&request(node_id), 0, 0).unwrap_err(),
        lx::Error::EINVAL
    );
}
