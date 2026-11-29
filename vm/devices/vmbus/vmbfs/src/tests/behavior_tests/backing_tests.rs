// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::backing::FileError;
use crate::backing::VmbfsIo;
use crate::single_file_backing::VmbfsSingleFileBacking;
use std::io;
use std::io::Write;
use test_with_tracing::test;

// Test: Construct a single-file backing with separator-containing names,
//       then query and read exact and nonmatching paths on a regular file.
// Expected: Invalid names are rejected; only the exact rooted name resolves.
//       Failed lookups preserve the destination and later reads remain valid.
#[test]
fn single_file_names_and_failed_lookups_preserve_reads() {
    for name in ["dir/file", "dir\\file", "/file", "\\file"] {
        assert!(VmbfsSingleFileBacking::new(name, tempfile::tempfile().unwrap()).is_err());
    }
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(b"\0\x81\xffabcd").unwrap();
    let mut backing = VmbfsSingleFileBacking::new("File.bin", file).unwrap();
    for path in ["File.bin", "/file.bin", "/File.bin/child", "/"] {
        assert!(matches!(backing.file_info(path), Err(FileError::NotFound)));
        let mut bytes = [0xa5; 3];
        assert!(matches!(
            backing.read_file(path, 0, &mut bytes),
            Err(FileError::NotFound)
        ));
        assert_eq!(bytes, [0xa5; 3]);
    }
    let mut bytes = [0; 3];
    assert!(backing.read_file("/File.bin", 0, &mut bytes).is_ok());
    assert_eq!(bytes, [0, 0x81, 0xff]);
    let info = backing.file_info("/File.bin").ok().unwrap();
    assert_eq!(info.file_size, 7);
    assert!(!info.directory);
}

// Test: Convert filesystem errors used by backing implementations.
// Expected: Missing files and short reads retain their protocol categories;
//       other failures retain the original I/O kind and diagnostic payload.
#[test]
fn io_errors_preserve_categories_and_diagnostics() {
    assert!(matches!(
        FileError::from(io::Error::new(io::ErrorKind::NotFound, "missing")),
        FileError::NotFound
    ));
    assert!(matches!(
        FileError::from(io::Error::new(io::ErrorKind::UnexpectedEof, "short")),
        FileError::EndOfFile
    ));
    let FileError::Error(error) =
        io::Error::new(io::ErrorKind::PermissionDenied, "access denied").into()
    else {
        panic!("permission failure must retain its I/O error");
    };
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(error.to_string(), "access denied");
}
