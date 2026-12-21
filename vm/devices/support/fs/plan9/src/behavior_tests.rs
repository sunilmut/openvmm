// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! End-to-end 9P wire protocol behavior tests against a temporary export.

use super::*;
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use test_with_tracing::test;

const TAG: u16 = 0x1234;

fn filesystem() -> (tempfile::TempDir, Plan9FileSystem) {
    let root = tempfile::tempdir().unwrap();
    let fs = Plan9FileSystem::new(root.path(), true).unwrap();
    (root, fs)
}

fn request(message_type: u8, fields: impl FnOnce(&mut SliceWriter<'_>)) -> Vec<u8> {
    let mut buf = vec![0; 128];
    let mut writer = SliceWriter::new(&mut buf).unwrap();
    fields(&mut writer);
    writer.header(message_type, TAG).unwrap();
    let size = writer.size();
    buf.truncate(size);
    buf
}

fn assert_error_reply(fs: &Plan9FileSystem, req: &[u8], error: Error) {
    let mut response = [0; 128];
    let size = fs.process_message(req, &mut response).unwrap();
    assert_eq!(size, 11);
    let mut reader = SliceReader::new(&response[..size]);
    let header = reader.header().unwrap();
    assert_eq!(header.size as usize, size);
    assert_eq!(header.message_type, MESSAGE_RLERROR);
    assert_eq!(header.tag, TAG);
    assert_eq!(reader.u32().unwrap(), error.value() as u32);
}

fn reply(fs: &Plan9FileSystem, kind: u8, fields: impl FnOnce(&mut SliceWriter<'_>)) -> Vec<u8> {
    let mut response = [0; 8192];
    let size = fs
        .process_message(&request(kind, fields), &mut response)
        .unwrap();
    assert_eq!(
        u32::from_le_bytes(response[..4].try_into().unwrap()) as usize,
        size
    );
    assert_eq!(
        response[4],
        kind + 1,
        "unexpected response: {:?}",
        &response[..size]
    );
    assert_eq!(u16::from_le_bytes(response[5..7].try_into().unwrap()), TAG);
    response[7..size].to_vec()
}

fn attach(fs: &Plan9FileSystem, fid: u32) -> Vec<u8> {
    reply(fs, 104, |w| {
        w.u32(fid).unwrap();
        w.u32(u32::MAX).unwrap();
        w.string("guest".as_ref()).unwrap();
        w.string("".as_ref()).unwrap();
        w.u32(0).unwrap();
    })
}

fn walk(fs: &Plan9FileSystem, from: u32, to: u32, names: &[&str]) -> Vec<Qid> {
    let bytes = reply(fs, 110, |w| {
        w.u32(from).unwrap();
        w.u32(to).unwrap();
        w.u16(names.len() as u16).unwrap();
        for name in names {
            w.string((*name).as_ref()).unwrap();
        }
    });
    let qids: Vec<_> = SliceReader::new(&bytes)
        .qids()
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(qids.len(), names.len());
    qids
}

fn open_fid(fs: &Plan9FileSystem, fid: u32, flags: u32) -> Vec<u8> {
    reply(fs, 12, |w| {
        w.u32(fid).unwrap();
        w.u32(flags).unwrap();
    })
}

fn read_req(fid: u32, offset: u64, count: u32) -> Vec<u8> {
    request(116, |w| {
        w.u32(fid).unwrap();
        w.u64(offset).unwrap();
        w.u32(count).unwrap();
    })
}

fn read_fid(fs: &Plan9FileSystem, fid: u32, offset: u64, count: u32) -> Vec<u8> {
    reply(fs, 116, |w| {
        w.u32(fid).unwrap();
        w.u64(offset).unwrap();
        w.u32(count).unwrap();
    })
}

fn write_req(fid: u32, offset: u64, data: &[u8]) -> Vec<u8> {
    request(118, |w| {
        w.u32(fid).unwrap();
        w.u64(offset).unwrap();
        w.u32(data.len() as u32).unwrap();
        w.write(data).unwrap();
    })
}

fn readdir_fid(fs: &Plan9FileSystem, fid: u32, offset: u64, count: u32) -> Vec<u8> {
    reply(fs, 40, |w| {
        w.u32(fid).unwrap();
        w.u64(offset).unwrap();
        w.u32(count).unwrap();
    })
}

fn walk_req(from: u32, to: u32, names: &[&str]) -> Vec<u8> {
    request(110, |w| {
        w.u32(from).unwrap();
        w.u32(to).unwrap();
        w.u16(names.len() as u16).unwrap();
        for name in names {
            w.string((*name).as_ref()).unwrap();
        }
    })
}

fn clunk_fid(fs: &Plan9FileSystem, fid: u32) {
    assert!(reply(fs, 120, |w| w.u32(fid).unwrap()).is_empty());
}

fn getattr_fid(fs: &Plan9FileSystem, fid: u32) -> Vec<u8> {
    reply(fs, 24, |w| {
        w.u32(fid).unwrap();
        w.u64(u64::MAX).unwrap();
    })
}

fn assert_getattr_matches_stat(bytes: &[u8], stat: &std::fs::Metadata) {
    let mut r = SliceReader::new(bytes);
    assert_eq!(r.u64().unwrap(), u64::MAX);
    let qid = r.qid().unwrap();
    assert_eq!((qid.qid_type, qid.version, qid.path), (0, 0, stat.ino()));
    for expected in [stat.mode(), stat.uid(), stat.gid()] {
        assert_eq!(r.u32().unwrap(), expected);
    }
    for expected in [
        stat.nlink(),
        stat.rdev(),
        stat.len(),
        stat.blksize(),
        stat.blocks(),
    ] {
        assert_eq!(r.u64().unwrap(), expected);
    }
    for expected in [
        stat.atime(),
        stat.atime_nsec(),
        stat.mtime(),
        stat.mtime_nsec(),
        stat.ctime(),
        stat.ctime_nsec(),
    ] {
        assert_eq!(r.u64().unwrap(), expected as u64);
    }
    for _ in 0..4 {
        assert_eq!(r.u64().unwrap(), 0);
    }
    assert_eq!(r.u8(), Err(Error::EINVAL));
}

fn parse_readdir_entries(bytes: &[u8]) -> (BTreeMap<String, (u8, u8)>, (u64, usize), u64) {
    assert_eq!(
        u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize,
        bytes.len() - 4
    );
    let mut entries = BTreeMap::new();
    let mut data = &bytes[4..];
    let mut cookie = 0;
    let mut first_entry = None;
    while !data.is_empty() {
        assert!(data.len() >= 24);
        assert_eq!(&data[1..5], &[0; 4]);
        cookie = u64::from_le_bytes(data[13..21].try_into().unwrap());
        let name_len = u16::from_le_bytes(data[22..24].try_into().unwrap()) as usize;
        let name = str::from_utf8(&data[24..24 + name_len]).unwrap();
        entries.insert(name.to_owned(), (data[0], data[21]));
        first_entry.get_or_insert((cookie, 24 + name_len));
        data = &data[24 + name_len..];
    }
    (entries, first_entry.unwrap(), cookie)
}

// Test: Negotiate minimum/capped msize and reject unsupported versions.
// Expected: Valid versions clamp msize to 256 KiB; invalid ones return ENOTSUP.
#[test]
fn version_negotiation_enforces_size_and_protocol_bounds() {
    let (_root, fs) = filesystem();
    for (size, version) in [(4095, "9P2000.L"), (4096, "9P2000")] {
        let req = request(100, |w| {
            w.u32(size).unwrap();
            w.string(version.as_ref()).unwrap();
        });
        assert_error_reply(&fs, &req, Error::ENOTSUP);
    }
    for (requested, expected) in [(4096, 4096u32), (u32::MAX, 256 * 1024)] {
        let payload = reply(&fs, 100, |w| {
            w.u32(requested).unwrap();
            w.string("9P2000.L".as_ref()).unwrap();
        });
        let mut want = expected.to_le_bytes().to_vec();
        want.extend_from_slice(b"\x08\x009P2000.L");
        assert_eq!(payload, want);
    }
}

// Test: Attach a fid, reject duplicate attach, clone it, then reset live fids.
// Expected: Duplicate attach fails with EINVAL; reset invalidates live fids
//       and permits reusing fid 1.
#[test]
fn attach_and_reset_enforce_fid_lifecycle() {
    let (_root, fs) = filesystem();
    let root_qid = attach(&fs, 1);
    assert_eq!((root_qid.len(), root_qid[0]), (13, 0x80));
    let dup = request(104, |w| {
        w.u32(1).unwrap();
        w.u32(u32::MAX).unwrap();
        w.string("guest".as_ref()).unwrap();
        w.string("".as_ref()).unwrap();
        w.u32(0).unwrap();
    });
    assert_error_reply(&fs, &dup, Error::EINVAL);
    walk(&fs, 1, 2, &[]);
    fs.reset();
    for fid in [1, 2] {
        assert_error_reply(&fs, &request(120, |w| w.u32(fid).unwrap()), Error::EINVAL);
    }
    assert_eq!(attach(&fs, 1), root_qid);
}

// Test: Create a file, write at an offset, and clone its fid before opening.
// Expected: Offset writes pad leading zeros; a cloned fid does not inherit
//       open state and rejects reads until opened independently.
#[test]
fn created_files_preserve_offset_writes_and_clone_isolation() {
    let (root, fs) = filesystem();
    attach(&fs, 1);
    walk(&fs, 1, 2, &[]);
    let created = reply(&fs, 14, |w| {
        w.u32(2).unwrap();
        w.string("disk.bin".as_ref()).unwrap();
        w.u32(OPEN_FLAG_RDWR).unwrap();
        w.u32(lx::S_IFREG | 0o600).unwrap();
        w.u32(0).unwrap();
    });
    assert_eq!((created.len(), created[0]), (17, 0));
    assert_eq!(&created[13..], &[0; 4]);
    let mut resp = [0; 64];
    let n = fs
        .process_message(&write_req(2, 3, b"abc"), &mut resp)
        .unwrap();
    assert_eq!(&resp[7..n], &3u32.to_le_bytes());
    let disk = std::fs::read(root.path().join("disk.bin")).unwrap();
    assert_eq!(disk, b"\0\0\0abc");
    walk(&fs, 2, 3, &[]);
    assert_error_reply(&fs, &read_req(3, 0, 8), Error::EBADF);
    assert_eq!(open_fid(&fs, 3, OPEN_FLAG_RDONLY), created);
}

// Test: Clunk an open writer fid while reading from an independent open clone.
// Expected: Clunking fails a second time, clone reads exact slices and EOF,
//       and reopening an already open fid returns EINVAL.
#[test]
fn open_clone_reads_after_peer_clunk_and_rejects_reopen() {
    let (root, fs) = filesystem();
    std::fs::write(root.path().join("disk.bin"), b"\0\0\0abc").unwrap();
    attach(&fs, 1);
    walk(&fs, 1, 2, &["disk.bin"]);
    walk(&fs, 2, 3, &[]);
    open_fid(&fs, 2, OPEN_FLAG_RDWR);
    open_fid(&fs, 3, OPEN_FLAG_RDONLY);
    clunk_fid(&fs, 2);
    assert_error_reply(&fs, &request(120, |w| w.u32(2).unwrap()), Error::EINVAL);
    for (offset, expected) in [(0, &b"\0\0\0abc"[..]), (5, &b"c"[..]), (6, &b""[..])] {
        let bytes = read_fid(&fs, 3, offset, 8);
        let len = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
        assert_eq!((len, &bytes[4..]), (expected.len(), expected));
    }
    let reopen = request(12, |w| {
        w.u32(3).unwrap();
        w.u32(OPEN_FLAG_RDONLY).unwrap();
    });
    assert_error_reply(&fs, &reopen, Error::EINVAL);
}

// Test: Query file attributes before and after opening, and query statfs.
// Expected: Wire fields match host metadata and valid filesystem geometry.
#[test]
fn attribute_and_filesystem_replies_match_host_metadata() {
    let (root, fs) = filesystem();
    std::fs::write(root.path().join("file"), b"metadata").unwrap();
    attach(&fs, 1);
    walk(&fs, 1, 2, &["file"]);
    let stat = std::fs::metadata(root.path().join("file")).unwrap();
    assert_getattr_matches_stat(&getattr_fid(&fs, 2), &stat);
    open_fid(&fs, 2, OPEN_FLAG_RDONLY);
    assert_getattr_matches_stat(&getattr_fid(&fs, 2), &stat);

    let bytes = reply(&fs, 8, |w| w.u32(1).unwrap());
    assert_eq!(bytes.len(), 60);
    let mut r = SliceReader::new(&bytes);
    assert_ne!(r.u32().unwrap(), 0);
    assert!(r.u32().unwrap().is_power_of_two());
    let (blocks, free) = (r.u64().unwrap(), r.u64().unwrap());
    assert!(free <= blocks);
    assert!(r.u64().unwrap() <= free);
    assert!(r.u64().unwrap() > 0);
    let _ = (r.u64().unwrap(), r.u64().unwrap());
    assert!(r.u32().unwrap() > 0);
}

// Test: Create a symlink and read its target via 9P and host metadata.
// Expected: Symlink qid type and target string survive wire transport.
#[test]
fn symbolic_links_preserve_qid_and_target() {
    let (root, fs) = filesystem();
    std::fs::write(root.path().join("real"), b"retained").unwrap();
    attach(&fs, 1);
    let sym = reply(&fs, 16, |w| {
        w.u32(1).unwrap();
        w.string("symbolic".as_ref()).unwrap();
        w.string("real".as_ref()).unwrap();
        w.u32(0).unwrap();
    });
    assert_eq!(sym[0], 2);
    walk(&fs, 1, 2, &["symbolic"]);
    assert_eq!(reply(&fs, 22, |w| w.u32(2).unwrap()), b"\x04\x00real");
    let target = std::fs::read_link(root.path().join("symbolic")).unwrap();
    assert_eq!(target, Path::new("real"));
}

// Test: Create a hard link, then unlink the original filename.
// Expected: The alias shares the inode and retains file data after unlink.
#[test]
fn hard_links_preserve_inode_and_data_after_unlink() {
    let (root, fs) = filesystem();
    std::fs::write(root.path().join("real"), b"retained").unwrap();
    attach(&fs, 1);
    let qids = walk(&fs, 1, 3, &["real"]);
    let linked = reply(&fs, 70, |w| {
        w.u32(1).unwrap();
        w.u32(3).unwrap();
        w.string("alias".as_ref()).unwrap();
    });
    assert!(linked.is_empty());
    assert_eq!(walk(&fs, 1, 4, &["alias"])[0].path, qids[0].path);
    let unlinked = reply(&fs, 76, |w| {
        w.u32(1).unwrap();
        w.string("real".as_ref()).unwrap();
        w.u32(0).unwrap();
    });
    assert!(unlinked.is_empty());
    assert!(!root.path().join("real").exists());
    assert_eq!(
        std::fs::read(root.path().join("alias")).unwrap(),
        b"retained"
    );
}

fn mkdir_fid(fs: &Plan9FileSystem, parent: u32, name: &str) -> Vec<u8> {
    reply(fs, 72, |w| {
        w.u32(parent).unwrap();
        w.string(name.as_ref()).unwrap();
        w.u32(lx::S_IFDIR | 0o700).unwrap();
        w.u32(0).unwrap();
    })
}

fn readdir_req(fid: u32, offset: u64, count: u32) -> Vec<u8> {
    request(40, |w| {
        w.u32(fid).unwrap();
        w.u64(offset).unwrap();
        w.u32(count).unwrap();
    })
}

// Test: Enumerate a directory with tiny buffer, intermediate cookie, and EOF.
// Expected: Tiny buffer fails with EINVAL; full read lists all entries;
//       resuming returns the remaining slice and EOF returns zero bytes.
#[test]
fn directory_entries_preserve_names_types_and_resume_cookies() {
    let (root, fs) = filesystem();
    attach(&fs, 1);
    assert_eq!(mkdir_fid(&fs, 1, "dir")[0], 0x80);
    std::fs::write(root.path().join("dir/alpha"), b"a").unwrap();
    std::fs::write(root.path().join("dir/beta"), b"b").unwrap();
    walk(&fs, 1, 2, &["dir"]);
    open_fid(&fs, 2, OPEN_FLAG_RDONLY | OPEN_FLAG_DIRECTORY);
    assert_error_reply(&fs, &readdir_req(2, 0, 1), Error::EINVAL);
    let bytes = readdir_fid(&fs, 2, 0, 4096);
    let (entries, (resume, first_size), eof) = parse_readdir_entries(&bytes);
    assert_eq!(entries.len(), 4);
    assert_eq!(entries["alpha"], (0, lx::DT_REG));
    assert_eq!(entries["beta"], (0, lx::DT_REG));
    assert_eq!(entries["."], (0x80, lx::DT_DIR));
    assert_eq!(entries[".."], (0x80, lx::DT_DIR));
    let resumed = readdir_fid(&fs, 2, resume, 4096);
    assert_eq!(&resumed[4..], &bytes[4 + first_size..]);
    assert_eq!(readdir_fid(&fs, 2, eof, 4096), [0; 4]);
}

// Test: Fail midway through a path walk or on an invalid component, then reuse
//       the new fid.
// Expected: Failures return errno without installing a partial fid.
#[test]
fn failed_walks_do_not_publish_partial_fids_or_mutate_the_root() {
    let (root, fs) = filesystem();
    std::fs::create_dir(root.path().join("dir")).unwrap();
    std::fs::write(root.path().join("dir/file"), b"data").unwrap();
    attach(&fs, 1);
    for (names, expected) in [
        (&["dir", "missing"][..], Error::ENOENT),
        (&["dir", ".."][..], Error::EINVAL),
        (&["dir/file"][..], Error::EINVAL),
        (&[""][..], Error::EINVAL),
    ] {
        assert_error_reply(&fs, &walk_req(1, 2, names), expected);
    }
    let file = walk(&fs, 1, 2, &["dir", "file"]);
    assert_eq!((file[0].qid_type, file[1].qid_type), (0x80, 0));
    let ino = std::fs::metadata(root.path().join("dir/file"))
        .unwrap()
        .ino();
    assert_eq!(file[1].path, ino);
}

// Test: Send a no-op setattr, a recognized unsupported request, and an unknown
//       message type.
// Expected: Setattr leaves host bytes unchanged; unsupported and unknown types
//       return ENOTSUP and EINVAL respectively.
#[test]
fn ignored_and_unsupported_messages_keep_explicit_wire_results() {
    let (root, fs) = filesystem();
    std::fs::write(root.path().join("file"), b"unchanged").unwrap();
    attach(&fs, 1);
    walk(&fs, 1, 2, &["file"]);
    assert!(
        reply(&fs, 26, |w| {
            for value in [2, u32::MAX, 0, 0, 0] {
                w.u32(value).unwrap();
            }
            for _ in 0..5 {
                w.u64(0).unwrap();
            }
        })
        .is_empty()
    );
    assert_eq!(
        std::fs::read(root.path().join("file")).unwrap(),
        b"unchanged"
    );
    assert_error_reply(&fs, &request(6, |w| w.u32(7).unwrap()), Error::ENOTSUP);
    assert_error_reply(&fs, &request(255, |_| {}), Error::EINVAL);
}

// Test: Walk an unopened cloned fid in place through a directory to a file.
// Expected: Rwalk reports both qids, the reused fid opens/reads the file, and
//       the attached root fid still identifies the export root.
//
// IGNORED: Twalk with fid == newfid returns Rlerror(EINVAL) instead of Rwalk
//       because the existing fid is not replaced.
#[test]
#[ignore = "product bug: an in-place Twalk rejects the existing fid"]
fn in_place_walk_replaces_only_the_requested_fid() {
    let (root, fs) = filesystem();
    std::fs::create_dir(root.path().join("dir")).unwrap();
    std::fs::write(root.path().join("dir/file"), b"walked").unwrap();
    attach(&fs, 1);
    walk(&fs, 1, 2, &[]);
    let qids = walk(&fs, 2, 2, &["dir", "file"]);
    for (qid, path, kind) in [(&qids[0], "dir", 0x80), (&qids[1], "dir/file", 0)] {
        let ino = std::fs::metadata(root.path().join(path)).unwrap().ino();
        assert_eq!((qid.qid_type, qid.version, qid.path), (kind, 0, ino));
    }
    let opened = open_fid(&fs, 2, OPEN_FLAG_RDONLY);
    assert_eq!(&opened[..13], &getattr_fid(&fs, 2)[8..21]);
    assert_eq!(read_fid(&fs, 2, 0, 32), b"\x06\0\0\0walked");
    assert_eq!(walk(&fs, 1, 3, &["dir"])[0].path, qids[0].path);
}

// Test: Reject truncated writes and oversized reads on a real open file.
// Expected: Errno replies preserve buffer guards and file bytes without
//       corrupting the host file.
#[test]
fn wire_io_bounds_preserve_file_bytes_and_peer_access() {
    let (root, fs) = filesystem();
    let contents = b"\0\xfforiginal\x80";
    std::fs::write(root.path().join("file"), contents).unwrap();
    attach(&fs, 1);
    walk(&fs, 1, 2, &["file"]);
    open_fid(&fs, 2, OPEN_FLAG_RDWR);
    let mut write = write_req(2, 1, b"evil");
    let truncated = (write.len() - 1) as u32;
    write[..4].copy_from_slice(&truncated.to_le_bytes());
    assert_error_reply(&fs, &write, Error::EINVAL);
    let mut guarded = [0xcc; 17];
    let n = fs
        .process_message(&read_req(2, 0, 5), &mut guarded[1..16])
        .unwrap();
    assert_eq!(n, 11);
    assert_eq!(&guarded[1..12], b"\x0b\0\0\0\x07\x34\x12\x16\0\0\0");
    assert_eq!((guarded[0], &guarded[12..]), (0xcc, &[0xcc; 5][..]));
    assert_eq!(std::fs::read(root.path().join("file")).unwrap(), contents);
}

// Test: Perform an exact-capacity binary read after a peer fid is clunked.
// Expected: Wire envelope and payload bytes fit exactly without touching guard
//       bytes outside the response slice.
#[test]
fn exact_capacity_binary_read_preserves_response_guards() {
    let (root, fs) = filesystem();
    let contents = b"\0\xfforiginal\x80";
    std::fs::write(root.path().join("file"), contents).unwrap();
    attach(&fs, 1);
    walk(&fs, 1, 2, &["file"]);
    walk(&fs, 1, 3, &["file"]);
    open_fid(&fs, 2, OPEN_FLAG_RDWR);
    open_fid(&fs, 3, OPEN_FLAG_RDONLY);
    clunk_fid(&fs, 2);
    let read = request(116, |w| {
        w.u32(3).unwrap();
        w.u64(0).unwrap();
        w.u32(contents.len() as u32).unwrap();
    });
    let mut response = vec![0xcc; 11 + contents.len() + 2];
    let cap = response.len() - 1;
    let size = fs.process_message(&read, &mut response[1..cap]).unwrap();
    let mut expected = (11u32 + contents.len() as u32).to_le_bytes().to_vec();
    expected.extend_from_slice(b"\x75\x34\x12");
    expected.extend_from_slice(&(contents.len() as u32).to_le_bytes());
    expected.extend_from_slice(contents);
    assert_eq!(
        (response[0], &response[1..1 + size], response[cap]),
        (0xcc, expected.as_slice(), 0xcc)
    );
}

// Test: Walk into an occupied peer fid, then clunk and reset independent fids.
// Expected: Rejected replacement preserves peer bytes and root identity; reset
//       invalidates old fids and a fresh filesystem reuses the IDs cleanly.
#[test]
fn occupied_walk_and_reset_preserve_independent_ownership() {
    let (root, fs) = filesystem();
    std::fs::write(root.path().join("peer"), b"peer\0\xff").unwrap();
    std::fs::write(root.path().join("other"), b"other").unwrap();
    let root_qid = attach(&fs, 1);
    walk(&fs, 1, 2, &["peer"]);
    open_fid(&fs, 2, OPEN_FLAG_RDONLY);
    let clash = request(110, |w| {
        w.u32(1).unwrap();
        w.u32(2).unwrap();
        w.u16(1).unwrap();
        w.string("other".as_ref()).unwrap();
    });
    assert_error_reply(&fs, &clash, Error::EINVAL);
    assert_eq!(read_fid(&fs, 2, 0, 16), b"\x06\0\0\0peer\0\xff");
    assert_eq!(&getattr_fid(&fs, 1)[8..21], root_qid);
    clunk_fid(&fs, 1);
    assert_eq!(read_fid(&fs, 2, 4, 2), b"\x02\0\0\0\0\xff");
    fs.reset();
    assert_error_reply(&fs, &request(120, |w| w.u32(2).unwrap()), Error::EINVAL);
    let fresh = Plan9FileSystem::new(root.path(), false).unwrap();
    assert_eq!(attach(&fresh, 1), root_qid);
    walk(&fresh, 1, 2, &["other"]);
    open_fid(&fresh, 2, OPEN_FLAG_RDONLY);
    assert_eq!(read_fid(&fresh, 2, 0, 16), b"\x05\0\0\0other");
}
