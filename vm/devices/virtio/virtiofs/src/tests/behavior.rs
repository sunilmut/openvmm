// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! FUSE filesystem, xattr, read-only share, rename, and config register tests.

use crate::LxVolumeOptions;
use crate::VirtioFs;
use crate::test_helpers::decode_dir_entries;
use fuse::CreateOut;
use fuse::Fuse;
use fuse::Request;
use fuse::protocol::*;
use pal_async::DefaultDriver;
use pal_async::async_test;
use std::os::unix::fs::MetadataExt;
use test_with_tracing::test;
use virtio::VirtioDevice;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;

fn request(node_id: u64) -> Request {
    let header = fuse_in_header {
        len: (size_of::<fuse_in_header>() + 6) as u32,
        opcode: FUSE_LOOKUP,
        unique: 1,
        nodeid: node_id,
        ..fuse_in_header::new_zeroed()
    };
    let mut bytes = header.as_bytes().to_vec();
    bytes.extend_from_slice(b"entry\0");
    Request::new(bytes.as_slice()).unwrap()
}

fn create(fs: &VirtioFs, parent: u64, name: &str) -> CreateOut {
    fs.create(
        &request(parent),
        name.as_ref(),
        &fuse_create_in {
            flags: (lx::O_CREAT | lx::O_EXCL | lx::O_RDWR) as u32,
            mode: 0o600,
            ..fuse_create_in::new_zeroed()
        },
    )
    .unwrap()
}

fn release(fs: &VirtioFs, node: u64, fh: u64) {
    fs.release(
        &request(node),
        &fuse_release_in {
            fh,
            ..fuse_release_in::new_zeroed()
        },
    )
    .unwrap();
}

fn write_at(fs: &VirtioFs, node: u64, fh: u64, offset: u64, data: &[u8]) -> lx::Result<usize> {
    fs.write(
        &request(node),
        &fuse_write_in {
            fh,
            offset,
            size: data.len() as u32,
            ..fuse_write_in::new_zeroed()
        },
        data,
    )
}

fn read_at(fs: &VirtioFs, node: u64, fh: u64, offset: u64, size: u32) -> lx::Result<Vec<u8>> {
    fs.read(
        &request(node),
        &fuse_read_in {
            fh,
            offset,
            size,
            ..fuse_read_in::new_zeroed()
        },
    )
}

async fn read_config_u32(device: &mut crate::virtio::VirtioFsDevice, offset: u16) -> u32 {
    let mut bytes = [0u8; 4];
    device.read_config(offset, &mut bytes).await;
    u32::from_le_bytes(bytes)
}

// Test: Create a file, write at an offset, read past EOF, sync, and release.
// Expected: Guest and host bytes match; release invalidates only that handle.
#[test]
fn file_io_preserves_offsets_and_released_handles_are_rejected() {
    let root = tempfile::tempdir().unwrap();
    let fs = VirtioFs::new(root.path(), None).unwrap();
    let created = create(&fs, FUSE_ROOT_ID, "data");
    let (node, fh) = (created.entry.nodeid, created.open.fh);
    let req = request(node);
    assert_eq!(write_at(&fs, node, fh, 3, b"data").unwrap(), 4);
    assert_eq!(read_at(&fs, node, fh, 0, 30).unwrap(), b"\0\0\0data");
    assert_eq!(
        std::fs::read(root.path().join("data")).unwrap(),
        b"\0\0\0data"
    );
    assert!(read_at(&fs, node, fh, 100, 30).unwrap().is_empty());
    for flags in [0, FUSE_FSYNC_FDATASYNC] {
        fs.fsync(&req, fh, flags).unwrap();
    }
    release(&fs, node, fh);
    assert_eq!(read_at(&fs, node, fh, 0, 30).unwrap_err(), lx::Error::EBADF);
    assert_eq!(fs.fsync(&req, fh, 0).unwrap_err(), lx::Error::EBADF);
}

fn assert_unlinked_handle_metadata(fs: &VirtioFs, node: u64, fh: u64) {
    let req = request(node);
    fs.unlink(&request(FUSE_ROOT_ID), "data".as_ref()).unwrap();
    assert_eq!(fs.get_attr(&req, 0, 0).unwrap_err(), lx::Error::ENOENT);
    assert_eq!(fs.get_attr(&req, FUSE_GETATTR_FH, fh).unwrap().attr.size, 9);
    let attr = fs
        .set_attr(
            &req,
            &fuse_setattr_in {
                valid: FATTR_FH | FATTR_SIZE,
                fh,
                size: 2,
                ..fuse_setattr_in::new_zeroed()
            },
        )
        .unwrap()
        .attr;
    assert_eq!(attr.size, 2);
    let sx = fs
        .get_statx(
            &req,
            fh,
            FUSE_GETATTR_FH,
            StatxFlags::new(),
            lx::StatExMask::new(),
        )
        .unwrap()
        .statx;
    assert_eq!(sx.size, 2);
}

fn setattr_mode_size_times(uid: u32, gid: u32) -> fuse_setattr_in {
    fuse_setattr_in {
        valid: FATTR_MODE | FATTR_SIZE | FATTR_UID | FATTR_GID | FATTR_ATIME | FATTR_MTIME,
        mode: 0o640,
        size: 9,
        uid,
        gid,
        atime: 1_600_000_000,
        atimensec: 123_456_789,
        mtime: 1_600_000_001,
        mtimensec: 234_567_890,
        ..fuse_setattr_in::new_zeroed()
    }
}

// Test: Update inode metadata, unlink the file, then use its live handle.
// Expected: Mode, times, and size match host; handle metadata survives unlink.
#[test]
fn metadata_routes_by_inode_or_live_handle_after_unlink() {
    let root = tempfile::tempdir().unwrap();
    let fs = VirtioFs::new(root.path(), None).unwrap();
    let created = create(&fs, FUSE_ROOT_ID, "data");
    let req = request(created.entry.nodeid);
    let host = std::fs::metadata(root.path().join("data")).unwrap();
    let attr = fs
        .set_attr(&req, &setattr_mode_size_times(host.uid(), host.gid()))
        .unwrap()
        .attr;
    assert_eq!((attr.mode & 0o777, attr.size), (0o640, 9));
    assert_eq!((attr.atime, attr.atimensec), (1_600_000_000, 123_456_789));
    assert_eq!((attr.mtime, attr.mtimensec), (1_600_000_001, 234_567_890));
    let sx = fs
        .get_statx(&req, 0, 0, StatxFlags::new(), lx::StatExMask::new())
        .unwrap()
        .statx;
    assert_eq!(
        (sx.ino, sx.size, sx.mode as u32 & 0o777),
        (attr.ino, 9, 0o640)
    );
    let host = std::fs::metadata(root.path().join("data")).unwrap();
    assert_eq!(
        (host.len(), host.mtime(), host.mtime_nsec()),
        (9, 1_600_000_001, 234_567_890)
    );
    assert_unlinked_handle_metadata(&fs, created.entry.nodeid, created.open.fh);
    release(&fs, created.entry.nodeid, created.open.fh);
}

fn assert_dir_enum_and_removal(fs: &VirtioFs, root: &std::path::Path, file_node: u64) {
    let req = request(FUSE_ROOT_ID);
    let dir = fs.lookup(&req, "after".as_ref()).unwrap();
    let dir_req = request(dir.nodeid);
    let opened = fs.open_dir(&dir_req, lx::O_RDONLY as u32).unwrap();
    let read = fuse_read_in {
        fh: opened.fh,
        size: 4096,
        ..fuse_read_in::new_zeroed()
    };
    let entries = decode_dir_entries(&fs.read_dir_plus(&dir_req, &read).unwrap());
    assert!(
        entries
            .iter()
            .any(|e| e.name == "child" && e.node_id == file_node)
    );
    assert!(!fs.read_dir(&dir_req, &read).unwrap().is_empty());
    fs.fsync_dir(&dir_req, opened.fh, 0).unwrap();
    let rel = fuse_release_in {
        fh: opened.fh,
        ..fuse_release_in::new_zeroed()
    };
    fs.release_dir(&dir_req, &rel).unwrap();
    assert_eq!(fs.read_dir(&dir_req, &read).unwrap_err(), lx::Error::EBADF);
    assert_eq!(
        fs.rmdir(&req, "after".as_ref()).unwrap_err(),
        lx::Error::ENOTEMPTY
    );
    fs.unlink(&dir_req, "child".as_ref()).unwrap();
    fs.rmdir(&req, "after".as_ref()).unwrap();
    assert!(!root.join("after").exists());
}

// Test: Create and rename a directory, enumerate via FUSE, then remove it.
// Expected: Host paths and guest entries match; released handles fail EBADF.
#[test]
fn directory_mutations_and_enumeration_follow_host_namespace() {
    let root = tempfile::tempdir().unwrap();
    let fs = VirtioFs::new(root.path(), None).unwrap();
    let req = request(FUSE_ROOT_ID);
    let mkdir = fuse_mkdir_in {
        mode: 0o700,
        ..fuse_mkdir_in::new_zeroed()
    };
    let dir = fs.mkdir(&req, "before".as_ref(), &mkdir).unwrap();
    let file = create(&fs, dir.nodeid, "child");
    release(&fs, file.entry.nodeid, file.open.fh);
    fs.rename(&req, "before".as_ref(), FUSE_ROOT_ID, "after".as_ref(), 0)
        .unwrap();
    assert!(!root.path().join("before").exists());
    assert!(root.path().join("after").join("child").exists());
    assert_dir_enum_and_removal(&fs, root.path(), file.entry.nodeid);
}

fn assert_fifo_node(fs: &VirtioFs, root: &std::path::Path, req: &Request) {
    let mknod = fuse_mknod_in {
        mode: lx::S_IFIFO | 0o600,
        ..fuse_mknod_in::new_zeroed()
    };
    let fifo = fs.mknod(req, "fifo".as_ref(), &mknod).unwrap();
    assert_eq!(fifo.attr.mode & lx::S_IFMT, lx::S_IFIFO);
    let mode = std::fs::symlink_metadata(root.join("fifo")).unwrap().mode();
    assert_eq!(mode & lx::S_IFMT, lx::S_IFIFO);
}

// Test: Create hard links, symbolic links, and an unprivileged FIFO via FUSE.
// Expected: Hard links share inode, symlink stays verbatim, FIFO type matches.
#[test]
fn links_and_fifo_nodes_preserve_identity_and_type() {
    let root = tempfile::tempdir().unwrap();
    let fs = VirtioFs::new(root.path(), None).unwrap();
    let req = request(FUSE_ROOT_ID);
    let orig = create(&fs, FUSE_ROOT_ID, "original");
    let hard = fs.link(&req, "hard".as_ref(), orig.entry.nodeid).unwrap();
    assert_eq!(
        (hard.nodeid, hard.attr.ino, hard.attr.nlink),
        (orig.entry.nodeid, orig.entry.attr.ino, 2)
    );
    let hard_ino = std::fs::metadata(root.path().join("hard")).unwrap().ino();
    let orig_ino = std::fs::metadata(root.path().join("original"))
        .unwrap()
        .ino();
    assert_eq!(hard_ino, orig_ino);
    let sym = fs
        .symlink(&req, "symbolic".as_ref(), "../outside".as_ref())
        .unwrap();
    assert_eq!(fs.read_link(&request(sym.nodeid)).unwrap(), "../outside");
    assert_eq!(
        std::fs::read_link(root.path().join("symbolic")).unwrap(),
        std::path::Path::new("../outside")
    );
    assert_fifo_node(&fs, root.path(), &req);
    release(&fs, orig.entry.nodeid, orig.open.fh);
}

// Test: Set, size, list, replace, and remove user xattrs with short buffers.
// Expected: Binary values round-trip, lists are NUL-terminated, errnos match.
#[test]
fn xattr_round_trips_and_size_errors_are_preserved() {
    let root = tempfile::tempdir().unwrap();
    let fs = VirtioFs::new(root.path(), None).unwrap();
    let created = create(&fs, FUSE_ROOT_ID, "data");
    let req = request(created.entry.nodeid);
    let name = "user.binary".as_ref();
    fs.set_xattr(&req, name, b"a\0b\xff", 1).unwrap();
    assert_eq!(fs.get_xattr_size(&req, name).unwrap(), 4);
    assert_eq!(fs.get_xattr(&req, name, 32).unwrap(), b"a\0b\xff");
    assert_eq!(fs.get_xattr(&req, name, 2).unwrap_err(), lx::Error::ERANGE);
    assert_eq!(
        fs.set_xattr(&req, name, b"no", 1).unwrap_err(),
        lx::Error::EEXIST
    );
    let size = fs.list_xattr_size(&req).unwrap();
    let names = fs.list_xattr(&req, size).unwrap();
    assert_eq!((names.len(), names.last()), (size as usize, Some(&0)));
    assert!(names.split(|&b| b == 0).any(|n| n == b"user.binary"));
    assert_eq!(fs.list_xattr(&req, 1).unwrap_err(), lx::Error::ERANGE);
    fs.set_xattr(&req, name, b"replacement", 2).unwrap();
    assert_eq!(fs.get_xattr(&req, name, 32).unwrap(), b"replacement");
    fs.remove_xattr(&req, name).unwrap();
    assert_eq!(
        fs.get_xattr_size(&req, name).unwrap_err(),
        lx::Error::ENODATA
    );
    assert_eq!(fs.remove_xattr(&req, name).unwrap_err(), lx::Error::ENODATA);
    release(&fs, created.entry.nodeid, created.open.fh);
}

fn assert_readonly_mutations_fail(fs: &VirtioFs, node: u64, fh: u64) {
    let req = request(FUSE_ROOT_ID);
    let file_req = request(node);
    for flags in [lx::O_WRONLY, lx::O_RDWR, lx::O_RDONLY | lx::O_TRUNC] {
        assert_eq!(
            fs.open(&file_req, flags as u32).unwrap_err(),
            lx::Error::EROFS
        );
    }
    assert_eq!(
        write_at(fs, node, fh, 0, b"changed").unwrap_err(),
        lx::Error::EROFS
    );
    for valid in [FATTR_SIZE, FATTR_SIZE | FATTR_FH] {
        let arg = fuse_setattr_in {
            valid,
            fh,
            size: 0,
            ..fuse_setattr_in::new_zeroed()
        };
        assert_eq!(fs.set_attr(&file_req, &arg).unwrap_err(), lx::Error::EROFS);
    }
    for error in [
        fs.unlink(&req, "data".as_ref()).err(),
        fs.rename(&req, "data".as_ref(), FUSE_ROOT_ID, "renamed".as_ref(), 0)
            .err(),
        fs.link(&req, "linked".as_ref(), node).err(),
        fs.symlink(&req, "sym".as_ref(), "data".as_ref()).err(),
        fs.set_xattr(&file_req, "user.a".as_ref(), b"value", 0)
            .err(),
        fs.remove_xattr(&file_req, "user.a".as_ref()).err(),
    ] {
        assert_eq!(error, Some(lx::Error::EROFS));
    }
}

// Test: Read from a read-only share, then attempt file and namespace writes.
// Expected: Reads succeed; all mutations return EROFS and leave host intact.
#[test]
fn readonly_share_rejects_mutations_but_allows_reads() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("data"), b"original").unwrap();
    let mut options = LxVolumeOptions::default();
    options.readonly(true);
    let fs = VirtioFs::new(root.path(), Some(&options)).unwrap();
    let entry = fs.lookup(&request(FUSE_ROOT_ID), "data".as_ref()).unwrap();
    let opened = fs
        .open(&request(entry.nodeid), lx::O_RDONLY as u32)
        .unwrap();
    assert_eq!(
        read_at(&fs, entry.nodeid, opened.fh, 0, 32).unwrap(),
        b"original"
    );
    assert_readonly_mutations_fail(&fs, entry.nodeid, opened.fh);
    assert_eq!(
        std::fs::read(root.path().join("data")).unwrap(),
        b"original"
    );
    assert!(!root.path().join("renamed").exists());
    release(&fs, entry.nodeid, opened.fh);
}

fn assert_synthetic_root_mutations_erofs(fs: &VirtioFs, req: &Request) {
    for error in [
        fs.set_attr(req, &fuse_setattr_in::new_zeroed()).err(),
        fs.unlink(req, "a".as_ref()).err(),
        fs.rmdir(req, "a".as_ref()).err(),
        fs.rename(req, "a".as_ref(), FUSE_ROOT_ID, "b".as_ref(), 0)
            .err(),
        fs.link(req, "a".as_ref(), FUSE_ROOT_ID).err(),
        fs.symlink(req, "a".as_ref(), "b".as_ref()).err(),
        fs.mkdir(req, "a".as_ref(), &fuse_mkdir_in::new_zeroed())
            .err(),
        fs.mknod(req, "a".as_ref(), &fuse_mknod_in::new_zeroed())
            .err(),
        fs.create(req, "a".as_ref(), &fuse_create_in::new_zeroed())
            .err(),
        fs.set_xattr(req, "user.a".as_ref(), b"value", 0).err(),
        fs.remove_xattr(req, "user.a".as_ref()).err(),
    ] {
        assert_eq!(error, Some(lx::Error::EROFS));
    }
}

fn assert_synthetic_root_xattrs_and_dir(fs: &VirtioFs, req: &Request, fh: u64) {
    let read = fuse_read_in {
        fh,
        size: 4096,
        ..fuse_read_in::new_zeroed()
    };
    let entries = decode_dir_entries(&fs.read_dir_plus(req, &read).unwrap());
    let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, [".", ".."]);
    assert!(!fs.read_dir(req, &read).unwrap().is_empty());
    assert_eq!(fs.list_xattr_size(req).unwrap(), 0);
    assert!(fs.list_xattr(req, 16).unwrap().is_empty());
    assert_eq!(
        fs.get_xattr_size(req, "user.a".as_ref()).unwrap_err(),
        lx::Error::ENODATA
    );
    assert_eq!(
        fs.get_xattr(req, "user.a".as_ref(), 16).unwrap_err(),
        lx::Error::ENODATA
    );
    assert_eq!(fs.statfs(req).unwrap().namelen, 255);
}

// Test: Exercise the synthetic aggregate root through public FUSE callbacks.
// Expected: Read-only directory exposes dot entries, no xattrs, and EROFS.
#[test]
fn synthetic_root_public_callbacks_preserve_readonly_directory_contract() {
    let fs = VirtioFs::new_aggregate();
    let req = request(FUSE_ROOT_ID);
    let opened = fs.open_dir(&req, lx::O_RDONLY as u32).unwrap();
    let attr = fs.get_attr(&req, FUSE_GETATTR_FH, opened.fh).unwrap().attr;
    assert_eq!(
        (attr.ino, attr.mode & lx::S_IFMT),
        (FUSE_ROOT_ID, lx::S_IFDIR)
    );
    let sx = fs
        .get_statx(
            &req,
            opened.fh,
            FUSE_GETATTR_FH,
            StatxFlags::new(),
            lx::StatExMask::new(),
        )
        .unwrap()
        .statx;
    assert_eq!(sx.ino, FUSE_ROOT_ID);
    assert_synthetic_root_xattrs_and_dir(&fs, &req, opened.fh);
    assert_synthetic_root_mutations_erofs(&fs, &req);
    let rel = fuse_release_in {
        fh: opened.fh,
        ..fuse_release_in::new_zeroed()
    };
    fs.release_dir(&req, &rel).unwrap();
}

// Test: Query host filesystem capacity through the direct-share FUSE callback.
// Expected: Geometry is nonzero and free/available blocks stay within total.
#[test]
fn statfs_reports_consistent_host_capacity() {
    let root = tempfile::tempdir().unwrap();
    let fs = VirtioFs::new(root.path(), None).unwrap();
    let stats = fs.statfs(&request(FUSE_ROOT_ID)).unwrap();
    assert!(stats.blocks > 0);
    assert!(stats.bsize > 0);
    assert!(stats.frsize > 0);
    assert!(stats.bfree <= stats.blocks);
    assert!(stats.bavail <= stats.bfree);
    assert!(stats.namelen >= 255);
}

fn new_config_device(
    source: &VmTaskDriverSource,
    root: &std::path::Path,
) -> crate::virtio::VirtioFsDevice {
    let fs = VirtioFs::new(root, None).unwrap();
    let opts = crate::virtio::VirtioFsDeviceOptions {
        num_request_queues: Some(3),
        ..Default::default()
    };
    crate::virtio::VirtioFsDevice::new(
        source,
        "abcdefghijklmnopqrstuvwxyz0123456789extra",
        fs,
        opts,
    )
}

// Test: Read a truncated mount tag and queue count through config registers.
// Expected: Byte order and layout match; writes do not alter read-only config.
#[async_test]
async fn config_registers_expose_exact_tag_and_queue_layout(driver: DefaultDriver) {
    let root = tempfile::tempdir().unwrap();
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let mut dev = new_config_device(&source, root.path());
    let mut expected = b"abcdefghijklmnopqrstuvwxyz0123456789".to_vec();
    expected.extend_from_slice(&3u32.to_le_bytes());
    for (i, word) in expected.chunks_exact(4).enumerate() {
        let got = read_config_u32(&mut dev, (i * 4) as u16).await;
        assert_eq!(got.to_le_bytes(), word);
    }
    let traits = dev.traits();
    assert_eq!((traits.device_register_length, traits.max_queues), (40, 4));
    assert_eq!(read_config_u32(&mut dev, 40).await, 0);
    assert_eq!(read_config_u32(&mut dev, u16::MAX - 3).await, 0);
    dev.write_registers_u32(0, !0).await;
    dev.write_registers_u32(36, 0).await;
    assert_eq!(read_config_u32(&mut dev, 0).await.to_le_bytes(), *b"abcd");
    assert_eq!(read_config_u32(&mut dev, 36).await, 3);
}

// IGNORED: Guest timestamp overflow currently panics in Duration::new.
//
// Test: Set an access timestamp whose nanosecond carry overflows its seconds.
// Expected: Unrepresentable guest timestamp returns an error, never a panic.
#[test]
#[ignore = "product bug: overflowing guest timestamps panic in Duration::new"]
fn overflowing_guest_timestamp_is_rejected() {
    let root = tempfile::tempdir().unwrap();
    let fs = VirtioFs::new(root.path(), None).unwrap();
    let created = create(&fs, FUSE_ROOT_ID, "data");
    let result = fs.set_attr(
        &request(created.entry.nodeid),
        &fuse_setattr_in {
            valid: FATTR_ATIME,
            atime: u64::MAX,
            atimensec: 1_000_000_000,
            ..fuse_setattr_in::new_zeroed()
        },
    );
    assert!(
        result.is_err(),
        "unrepresentable timestamps must be rejected"
    );
}

fn assert_renamed_handles(
    fs: &VirtioFs,
    root: &std::path::Path,
    source: &CreateOut,
    target: &CreateOut,
) {
    let parent = request(FUSE_ROOT_ID);
    assert_eq!(
        fs.lookup(&parent, "source".as_ref()).unwrap_err(),
        lx::Error::ENOENT
    );
    let renamed = fs.lookup(&parent, "target".as_ref()).unwrap();
    assert_eq!(
        (renamed.nodeid, renamed.attr.ino),
        (source.entry.nodeid, source.entry.attr.ino)
    );
    assert_ne!(renamed.attr.ino, target.entry.attr.ino);
    let reopened = fs
        .open(&request(renamed.nodeid), lx::O_RDONLY as u32)
        .unwrap();
    assert_eq!(
        read_at(fs, source.entry.nodeid, source.open.fh, 0, 64).unwrap(),
        b"replacement"
    );
    assert_eq!(
        read_at(fs, target.entry.nodeid, target.open.fh, 0, 64).unwrap(),
        b"original target"
    );
    assert_eq!(
        read_at(fs, renamed.nodeid, reopened.fh, 0, 64).unwrap(),
        b"replacement"
    );
    let attr = fs
        .get_attr(
            &request(target.entry.nodeid),
            FUSE_GETATTR_FH,
            target.open.fh,
        )
        .unwrap()
        .attr;
    assert_eq!(attr.nlink, 0);
    assert_eq!(std::fs::read(root.join("target")).unwrap(), b"replacement");
    release(fs, renamed.nodeid, reopened.fh);
}

// Test: Rename one open file over another, then look up and reopen the target.
// Expected: Target name keeps source inode/data; replaced handle reads old
//       bytes with zero links and never aliases the replacement.
#[test]
fn rename_over_open_target_preserves_both_handle_identities() {
    let root = tempfile::tempdir().unwrap();
    let fs = VirtioFs::new(root.path(), None).unwrap();
    let src = create(&fs, FUSE_ROOT_ID, "source");
    let dst = create(&fs, FUSE_ROOT_ID, "target");
    let n1 = write_at(&fs, src.entry.nodeid, src.open.fh, 0, b"replacement");
    let n2 = write_at(&fs, dst.entry.nodeid, dst.open.fh, 0, b"original target");
    assert_eq!((n1.unwrap(), n2.unwrap()), (11, 15));
    let root_req = request(FUSE_ROOT_ID);
    fs.rename(
        &root_req,
        "source".as_ref(),
        FUSE_ROOT_ID,
        "target".as_ref(),
        0,
    )
    .unwrap();
    assert_renamed_handles(&fs, root.path(), &src, &dst);
    release(&fs, src.entry.nodeid, src.open.fh);
    release(&fs, dst.entry.nodeid, dst.open.fh);
}
