// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Snapshot manifest types and I/O functions for saving/restoring VM snapshots.

use mesh::payload::Protobuf;
use mesh::payload::Timestamp;

pub mod publish;
pub mod restore;

pub use publish::check_snapshot_destination;
pub use publish::write_snapshot;
pub use restore::read_snapshot;

/// Current manifest format version. Bump when making incompatible changes.
pub const MANIFEST_VERSION: u32 = 1;

/// Manifest describing a VM snapshot.
#[derive(Clone, Protobuf)]
#[mesh(package = "openvmm.snapshot")]
pub struct SnapshotManifest {
    /// Manifest format version.
    #[mesh(1)]
    pub version: u32,
    /// When the snapshot was created.
    #[mesh(2)]
    pub created_at: Timestamp,
    /// OpenVMM version that created the snapshot.
    #[mesh(3)]
    pub openvmm_version: String,
    /// Guest RAM size in bytes.
    #[mesh(4)]
    pub memory_size_bytes: u64,
    /// Number of virtual processors.
    #[mesh(5)]
    pub vp_count: u32,
    /// Page size in bytes.
    #[mesh(6)]
    pub page_size: u32,
    /// Architecture string ("x86_64" or "aarch64").
    #[mesh(7)]
    pub architecture: String,
    /// Unique snapshot identifier generated at save time. Zero if the manifest
    /// has no snapshot ID.
    #[mesh(18, encoding = "mesh::payload::encoding::ZeroCopyEncoding")]
    pub snapshot_id: guid::Guid,
    // Field 19 is reserved for `compatibility_bundle_digest` and field 20 for
    // `memory_artifacts`.
}

/// Validate that a snapshot manifest is compatible with the running VM config.
///
/// Checks version, architecture, memory size, VP count, and page size.
/// Returns `Ok(())` if the manifest matches, or an error describing the
/// first mismatch found.
pub fn validate_manifest(
    manifest: &SnapshotManifest,
    expected_arch: &str,
    expected_memory_size: u64,
    expected_vp_count: u32,
    expected_page_size: u32,
) -> anyhow::Result<()> {
    if manifest.version != MANIFEST_VERSION {
        anyhow::bail!(
            "snapshot manifest version {} is not supported (expected {})",
            manifest.version,
            MANIFEST_VERSION,
        );
    }

    if manifest.architecture != expected_arch {
        anyhow::bail!(
            "snapshot architecture '{}' doesn't match expected '{}'",
            manifest.architecture,
            expected_arch,
        );
    }

    if manifest.memory_size_bytes != expected_memory_size {
        anyhow::bail!(
            "snapshot memory size ({} bytes) doesn't match expected ({} bytes)",
            manifest.memory_size_bytes,
            expected_memory_size,
        );
    }

    if manifest.vp_count != expected_vp_count {
        anyhow::bail!(
            "snapshot VP count ({}) doesn't match expected ({})",
            manifest.vp_count,
            expected_vp_count,
        );
    }

    if manifest.page_size != expected_page_size {
        anyhow::bail!(
            "snapshot page size ({}) doesn't match expected ({})",
            manifest.page_size,
            expected_page_size,
        );
    }

    Ok(())
}

/// Optional checks a caller can require a snapshot to pass on restore.
#[derive(Default)]
pub struct SnapshotExpectations {
    /// If set, the manifest's snapshot ID must equal this value. If `None`,
    /// the snapshot ID is not checked.
    pub snapshot_id: Option<guid::Guid>,
}

/// Validate that a snapshot manifest matches the caller's expectations.
pub fn validate_expectations(
    manifest: &SnapshotManifest,
    expectations: &SnapshotExpectations,
) -> anyhow::Result<()> {
    if let Some(expected) = expectations.snapshot_id {
        if manifest.snapshot_id != expected {
            anyhow::bail!("snapshot ID doesn't match the expected snapshot ID");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    const TEST_ID: guid::Guid = guid::guid!("3099921d-f0e6-48aa-9d58-8fd4811ce4d2");
    const OTHER_ID: guid::Guid = guid::guid!("7b2a8c1e-5f4d-4e3a-9b6c-0d1e2f3a4b5c");

    /// Helper: build a test manifest with sensible defaults.
    fn test_manifest() -> SnapshotManifest {
        SnapshotManifest {
            version: MANIFEST_VERSION,
            created_at: Timestamp {
                seconds: 1234567890,
                nanos: 987654321,
            },
            openvmm_version: "test-0.1.0".to_string(),
            memory_size_bytes: 1024,
            vp_count: 2,
            page_size: 4096,
            architecture: "x86_64".to_string(),
            snapshot_id: TEST_ID,
        }
    }

    // Test: Publish and read a snapshot containing RAM, device state and metadata.
    // Expected: Every manifest field and all device-state and RAM bytes survive.
    #[test]
    fn write_read_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");

        // Create a fake memory backing file in the same directory (same fs).
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, b"FAKEMEM").unwrap();

        let manifest = test_manifest();
        let state = b"saved-state-data";

        write_snapshot(&snap_dir, &manifest, state, &mem_path).unwrap();

        let (read_manifest, read_state) = read_snapshot(&snap_dir).unwrap();
        assert_eq!(read_manifest.version, manifest.version);
        assert_eq!(read_manifest.created_at.seconds, 1234567890);
        assert_eq!(read_manifest.created_at.nanos, 987654321);
        assert_eq!(read_manifest.openvmm_version, "test-0.1.0");
        assert_eq!(read_manifest.memory_size_bytes, manifest.memory_size_bytes);
        assert_eq!(read_manifest.vp_count, manifest.vp_count);
        assert_eq!(read_manifest.page_size, 4096);
        assert_eq!(read_manifest.architecture, manifest.architecture);
        assert_eq!(read_manifest.snapshot_id, manifest.snapshot_id);
        assert_eq!(read_state, state);

        assert_eq!(
            std::fs::read(snap_dir.join("memory.bin")).unwrap(),
            b"FAKEMEM"
        );
    }

    // Test: Decode a legacy manifest whose field 8 is an integer, not a snapshot ID.
    // Expected: The ID defaults to zero and the unsupported version is diagnosed.
    #[test]
    fn decode_manifest_without_snapshot_id() {
        // Older manifests have no snapshot ID, and NVX v6 manifests use field 8
        // for an integer. Both decode with a zero ID, so the version check can
        // reject unsupported formats with a clear error.
        #[derive(Protobuf)]
        #[mesh(package = "openvmm.snapshot")]
        struct OldManifest {
            #[mesh(1)]
            version: u32,
            #[mesh(8)]
            state_size_bytes: u64,
        }

        let bytes = mesh::payload::encode(OldManifest {
            version: 6,
            state_size_bytes: 4096,
        });
        let manifest: SnapshotManifest = mesh::payload::decode(&bytes).unwrap();
        assert!(manifest.snapshot_id.is_zero());
        let err = validate_manifest(&manifest, "x86_64", 1024, 2, 4096).unwrap_err();
        assert_eq!(
            err.to_string(),
            "snapshot manifest version 6 is not supported (expected 1)"
        );
    }

    // Test: Publish into a nested destination whose parent directories do not exist.
    // Expected: The complete snapshot is readable with the original state and RAM.
    #[test]
    fn write_snapshot_creates_dir() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("a").join("b").join("c");

        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, b"MEM").unwrap();

        write_snapshot(&snap_dir, &test_manifest(), b"state", &mem_path).unwrap();

        let (manifest, state) = read_snapshot(&snap_dir).unwrap();
        validate_manifest(&manifest, "x86_64", 1024, 2, 4096).unwrap();
        assert_eq!(manifest.snapshot_id, TEST_ID);
        assert_eq!(state, b"state");
        assert_eq!(std::fs::read(snap_dir.join("memory.bin")).unwrap(), b"MEM");
    }

    // Test: Publish into an existing directory containing the VM's memory backing.
    // Expected: Publication is rejected without writing metadata or changing RAM.
    #[test]
    fn write_snapshot_rejects_existing_directory() {
        // An existing destination is rejected even if it is empty or holds the
        // VM's own memory backing file, and nothing is written into it.
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        std::fs::create_dir_all(&snap_dir).unwrap();

        let mem_path = snap_dir.join("memory.bin");
        std::fs::write(&mem_path, b"MEM").unwrap();

        let err = write_snapshot(&snap_dir, &test_manifest(), b"state", &mem_path).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("snapshot destination {} already exists", snap_dir.display())
        );
        assert_eq!(std::fs::read(&mem_path).unwrap(), b"MEM");
        assert!(!snap_dir.join("state.bin").exists());
        assert!(!snap_dir.join("manifest.bin").exists());
    }

    // Test: Publish a second snapshot into the first snapshot's destination.
    // Expected: Rejection preserves the first snapshot's identity, state and RAM.
    #[test]
    fn write_snapshot_rejects_existing_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, b"MEM").unwrap();

        let mut first = test_manifest();
        first.snapshot_id = OTHER_ID;
        write_snapshot(&snap_dir, &first, b"first", &mem_path).unwrap();

        let second = test_manifest();
        let err = write_snapshot(&snap_dir, &second, b"second", &mem_path).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("snapshot destination {} already exists", snap_dir.display())
        );

        // The existing snapshot is untouched.
        let (manifest, state) = read_snapshot(&snap_dir).unwrap();
        assert_eq!(manifest.snapshot_id, OTHER_ID);
        assert_eq!(state, b"first");
        assert_eq!(std::fs::read(snap_dir.join("memory.bin")).unwrap(), b"MEM");
    }

    // Test: Publish with a nonexistent memory backing file after writing state.
    // Expected: Failure removes all files and the destination created by this call.
    #[test]
    fn write_snapshot_cleans_up_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        // The backing file doesn't exist, so linking memory.bin fails after
        // state.bin has been written.
        let mem_path = dir.path().join("missing.bin");

        let error = write_snapshot(&snap_dir, &test_manifest(), b"state", &mem_path).unwrap_err();
        assert_eq!(
            error
                .root_cause()
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .kind(),
            std::io::ErrorKind::NotFound
        );

        // Everything this call created, including the directory, is removed.
        assert!(!snap_dir.exists());
    }

    // Test: Check a destination that is an existing regular file.
    // Expected: The existing-destination error is returned and its bytes are preserved.
    #[test]
    fn check_snapshot_destination_rejects_file() {
        let dir = tempfile::tempdir().unwrap();
        let not_a_dir = dir.path().join("file");
        std::fs::write(&not_a_dir, b"x").unwrap();
        let err = check_snapshot_destination(&not_a_dir).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "snapshot destination {} already exists",
                not_a_dir.display()
            )
        );
        assert_eq!(std::fs::read(&not_a_dir).unwrap(), b"x");
    }

    // Test: Read a snapshot from an empty directory.
    // Expected: The missing-manifest error retains its original NotFound cause.
    #[test]
    fn read_snapshot_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        // No files written — read should fail.
        let error = read_snapshot(dir.path()).err().unwrap();
        assert_eq!(error.to_string(), "failed to read manifest.bin");
        assert_eq!(
            error
                .root_cause()
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .kind(),
            std::io::ErrorKind::NotFound
        );
    }

    // Test: Validate a manifest against the matching VM configuration.
    // Expected: All compatibility checks accept it.
    #[test]
    fn validate_manifest_ok() {
        let manifest = test_manifest();
        validate_manifest(&manifest, "x86_64", 1024, 2, 4096).unwrap();
    }

    // Test: Restore an x86_64 manifest with an aarch64 VM configuration.
    // Expected: The error identifies both architectures.
    #[test]
    fn validate_manifest_wrong_arch() {
        let manifest = test_manifest();
        let err = validate_manifest(&manifest, "aarch64", 1024, 2, 4096).unwrap_err();
        assert_eq!(
            err.to_string(),
            "snapshot architecture 'x86_64' doesn't match expected 'aarch64'"
        );
    }

    // Test: Restore with a memory size different from the snapshot.
    // Expected: The error identifies both byte sizes.
    #[test]
    fn validate_manifest_wrong_memory_size() {
        let manifest = test_manifest();
        let err = validate_manifest(&manifest, "x86_64", 9999, 2, 4096).unwrap_err();
        assert_eq!(
            err.to_string(),
            "snapshot memory size (1024 bytes) doesn't match expected (9999 bytes)"
        );
    }

    // Test: Restore with a processor count different from the snapshot.
    // Expected: The error identifies both processor counts.
    #[test]
    fn validate_manifest_wrong_vp_count() {
        let manifest = test_manifest();
        let err = validate_manifest(&manifest, "x86_64", 1024, 99, 4096).unwrap_err();
        assert_eq!(
            err.to_string(),
            "snapshot VP count (2) doesn't match expected (99)"
        );
    }

    // Test: Restore with a page size different from the snapshot.
    // Expected: The error identifies both page sizes.
    #[test]
    fn validate_manifest_wrong_page_size() {
        let manifest = test_manifest();
        let err = validate_manifest(&manifest, "x86_64", 1024, 2, 65536).unwrap_err();
        assert_eq!(
            err.to_string(),
            "snapshot page size (4096) doesn't match expected (65536)"
        );
    }

    fn expect_id(id: guid::Guid) -> SnapshotExpectations {
        SnapshotExpectations {
            snapshot_id: Some(id),
        }
    }

    // Test: Require the snapshot ID that is present in the manifest.
    // Expected: The caller's identity expectation is accepted.
    #[test]
    fn validate_expectations_snapshot_id_matches() {
        let manifest = test_manifest();
        validate_expectations(&manifest, &expect_id(TEST_ID)).unwrap();
    }

    // Test: Restore without specifying a snapshot ID expectation.
    // Expected: The snapshot is accepted without an identity check.
    #[test]
    fn validate_expectations_skipped_when_not_provided() {
        let manifest = test_manifest();
        validate_expectations(&manifest, &SnapshotExpectations::default()).unwrap();
    }

    // Test: Require a snapshot ID different from the manifest's ID.
    // Expected: The caller receives the identity-mismatch error.
    #[test]
    fn validate_expectations_snapshot_id_mismatch() {
        let manifest = test_manifest();
        let err = validate_expectations(&manifest, &expect_id(OTHER_ID)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "snapshot ID doesn't match the expected snapshot ID"
        );
    }

    // Test: Require an ID when the manifest has no snapshot ID.
    // Expected: A missing legacy ID does not satisfy the required identity.
    #[test]
    fn validate_expectations_snapshot_id_missing_from_manifest() {
        let mut manifest = test_manifest();
        manifest.snapshot_id = guid::Guid::ZERO;
        let err = validate_expectations(&manifest, &expect_id(TEST_ID)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "snapshot ID doesn't match the expected snapshot ID"
        );
    }

    // Test: Validate an unsupported snapshot manifest version.
    // Expected: The error identifies the unsupported and supported versions.
    #[test]
    fn validate_manifest_wrong_version() {
        let mut manifest = test_manifest();
        manifest.version = 999;
        let err = validate_manifest(&manifest, "x86_64", 1024, 2, 4096).unwrap_err();
        assert_eq!(
            err.to_string(),
            "snapshot manifest version 999 is not supported (expected 1)"
        );
    }

    // Test: Read a malformed manifest, then a valid manifest with missing state.
    // Expected: Decode and state-read failures stay distinct and preserve input bytes.
    #[test]
    fn read_snapshot_distinguishes_corrupt_manifest_and_missing_state() {
        let directory = tempfile::tempdir().unwrap();
        let manifest_path = directory.path().join("manifest.bin");
        // A length-delimited field declares five bytes but contains only one.
        let truncated = [0x1a, 5, b'x'];
        std::fs::write(&manifest_path, truncated).unwrap();
        let error = read_snapshot(directory.path()).err().unwrap();
        assert_eq!(error.to_string(), "failed to decode snapshot manifest");
        assert_eq!(std::fs::read(&manifest_path).unwrap(), truncated);

        let bytes = mesh::payload::encode(test_manifest());
        std::fs::write(&manifest_path, &bytes).unwrap();
        let error = read_snapshot(directory.path()).err().unwrap();
        assert_eq!(error.to_string(), "failed to read state.bin");
        assert_eq!(
            error
                .root_cause()
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(std::fs::read(&manifest_path).unwrap(), bytes);
        assert!(!directory.path().join("state.bin").exists());
    }

    #[cfg(unix)]
    mod publish_behavior;
}
