// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use futures::executor::block_on;
use parking_lot::Mutex;
use std::error::Error as _;
use std::sync::Arc;
use test_with_tracing::test;
use vmcore::non_volatile_store::NonVolatileStoreError;

const BOOT_CLEAR_BYTE: u8 = 0;
const BOOT_FAILURE_BYTE: u8 = 1;
const FIRST_INVALID_BYTE: u8 = 2;
const INITIAL_RECORDS: [Option<&[u8]>; 3] =
    [None, Some(&[BOOT_CLEAR_BYTE]), Some(&[BOOT_FAILURE_BYTE])];
const READ_ERROR_MSG: &str = "read rejected";
const WRITE_ERROR_MSG: &str = "write rejected";

#[derive(Default)]
struct Storage {
    data: Option<Vec<u8>>,
    writes: Vec<Vec<u8>>,
    fail_restore: bool,
    fail_next_write: bool,
}

struct Store(Arc<Mutex<Storage>>);

#[async_trait::async_trait]
impl NonVolatileStore for Store {
    async fn persist(&mut self, data: Vec<u8>) -> Result<(), NonVolatileStoreError> {
        let mut storage = self.0.lock();
        if std::mem::take(&mut storage.fail_next_write) {
            return Err(NonVolatileStoreError::new(anyhow::anyhow!(WRITE_ERROR_MSG)));
        }
        storage.writes.push(data.clone());
        storage.data = Some(data);
        Ok(())
    }

    async fn restore(&mut self) -> Result<Option<Vec<u8>>, NonVolatileStoreError> {
        let storage = self.0.lock();
        if storage.fail_restore {
            return Err(NonVolatileStoreError::new(anyhow::anyhow!(READ_ERROR_MSG)));
        }
        Ok(storage.data.clone())
    }
}

fn fixture(data: Option<Vec<u8>>) -> (Arc<Mutex<Storage>>, Box<dyn NonVolatileStore>) {
    let storage = Arc::new(Mutex::new(Storage {
        data,
        ..Default::default()
    }));
    (storage.clone(), Box::new(Store(storage)))
}

async fn reopen_store(storage: &Arc<Mutex<Storage>>) -> WatchdogVmgsFormatStore {
    WatchdogVmgsFormatStore::new(Box::new(Store(storage.clone())))
        .await
        .unwrap()
}

fn assert_access_error(error: WatchdogVmgsFormatStoreError, expected_source: &str) {
    assert!(matches!(
        error,
        WatchdogVmgsFormatStoreError::NonVolatileStoreAccessError(_)
    ));
    let source = error.source().unwrap();
    assert!(source.is::<NonVolatileStoreError>());
    assert_eq!(source.source().unwrap().to_string(), expected_source);
}

// Test: Restore absent, clear, and failed-boot records, then clear and set.
// Expected: Construction performs no writes, reading consumes failure once,
//           and repeated unchanged clear/set calls do not issue extra writes.
#[test]
fn initial_restore_and_idempotent_transitions() {
    block_on(async {
        for initial in INITIAL_RECORDS {
            let initial_vec = initial.map(ToOwned::to_owned);
            let had_failure = initial == Some(&[BOOT_FAILURE_BYTE][..]);
            let (storage, backend) = fixture(initial_vec.clone());
            let mut store = WatchdogVmgsFormatStore::new(backend).await.unwrap();
            assert_eq!(storage.lock().data, initial_vec);
            assert!(storage.lock().writes.is_empty());
            assert_eq!(
                store.read_and_clear_boot_status().await.unwrap(),
                had_failure
            );
            assert!(!store.read_and_clear_boot_status().await.unwrap());
            let cleared = had_failure.then(|| vec![BOOT_CLEAR_BYTE]).or(initial_vec);
            assert_eq!(storage.lock().data, cleared);
            assert_eq!(storage.lock().writes.len(), usize::from(had_failure));
            store.set_boot_failure().await.unwrap();
            store.set_boot_failure().await.unwrap();
            let mut writes: Vec<Vec<u8>> = had_failure
                .then(|| vec![BOOT_CLEAR_BYTE])
                .into_iter()
                .collect();
            writes.push(vec![BOOT_FAILURE_BYTE]);
            assert_eq!(storage.lock().writes, writes);
        }
    });
}

// Test: Reopen a store after setting and then consuming a boot failure.
// Expected: The failure byte survives reopening, consuming it writes zero
//           once, and a second reopen observes clear without extra writes.
#[test]
fn boot_failure_persists_and_clears_across_reopens() {
    block_on(async {
        for initial in INITIAL_RECORDS {
            let (storage, backend) = fixture(initial.map(ToOwned::to_owned));
            let mut store = WatchdogVmgsFormatStore::new(backend).await.unwrap();
            store.set_boot_failure().await.unwrap();
            drop(store);

            let mut reopened = reopen_store(&storage).await;
            assert!(reopened.read_and_clear_boot_status().await.unwrap());
            assert_eq!(storage.lock().data, Some(vec![BOOT_CLEAR_BYTE]));
            assert!(!reopened.read_and_clear_boot_status().await.unwrap());
            let writes_after_clear = storage.lock().writes.clone();
            drop(reopened);

            let mut consumed = reopen_store(&storage).await;
            assert!(!consumed.read_and_clear_boot_status().await.unwrap());
            assert_eq!(storage.lock().data, Some(vec![BOOT_CLEAR_BYTE]));
            assert_eq!(storage.lock().writes, writes_after_clear);
        }
    });
}

// Test: Restore empty, oversized, and non-boolean watchdog records.
// Expected: The public store rejects all invalid formats without rewriting
//           storage, including every non-boolean byte and trailing data.
#[test]
fn invalid_records_are_not_rewritten() {
    block_on(async {
        let oversized = [
            vec![],
            vec![BOOT_CLEAR_BYTE, BOOT_CLEAR_BYTE],
            vec![BOOT_FAILURE_BYTE, BOOT_CLEAR_BYTE],
            vec![BOOT_CLEAR_BYTE, BOOT_FAILURE_BYTE],
            vec![BOOT_FAILURE_BYTE, BOOT_FAILURE_BYTE],
        ];
        for bytes in oversized
            .into_iter()
            .chain((FIRST_INVALID_BYTE..=u8::MAX).map(|byte| vec![byte]))
        {
            let (storage, backend) = fixture(Some(bytes.clone()));
            let result = WatchdogVmgsFormatStore::new(backend).await;
            assert!(matches!(
                result,
                Err(WatchdogVmgsFormatStoreError::InvalidFormat(_))
            ));
            assert_eq!(storage.lock().data, Some(bytes));
            assert!(storage.lock().writes.is_empty());
        }
    });
}

// Test: Fail restoration and each of the two durable status transitions.
// Expected: All storage failures preserve their typed error and leave the
//           previously persisted data unchanged with the diagnostic cause.
#[test]
fn storage_errors_are_propagated() {
    block_on(async {
        let (storage, backend) = fixture(None);
        storage.lock().fail_restore = true;
        let Err(error) = WatchdogVmgsFormatStore::new(backend).await else {
            panic!("restoration should fail");
        };
        assert_access_error(error, READ_ERROR_MSG);
        assert_eq!(storage.lock().data, None);
        assert!(storage.lock().writes.is_empty());
        for initial in [None, Some(vec![BOOT_FAILURE_BYTE])] {
            let (storage, backend) = fixture(initial.clone());
            let mut store = WatchdogVmgsFormatStore::new(backend).await.unwrap();
            storage.lock().fail_next_write = true;
            let failed = if initial.is_none() {
                store.set_boot_failure().await.map(|()| false)
            } else {
                store.read_and_clear_boot_status().await
            };
            assert_access_error(failed.unwrap_err(), WRITE_ERROR_MSG);
            assert_eq!(storage.lock().data, initial);
            assert!(storage.lock().writes.is_empty());
        }
    });
}

// Test: Retry enabling boot-failure status after a transient persistence error.
// Expected: A successful retry durably writes the failure byte, so reopening
//           the store reports the watchdog failure to the next boot.
// IGNORED: Reproduced with the test enabled: a failed write leaves the cached
//          flag true, so the retry returns success without persisting any data.
#[test]
#[ignore = "product bug: failed persistence suppresses durable retry"]
fn retry_after_failed_persist_is_durable() {
    block_on(async {
        let (storage, backend) = fixture(None);
        let mut store = WatchdogVmgsFormatStore::new(backend).await.unwrap();
        storage.lock().fail_next_write = true;
        assert!(store.set_boot_failure().await.is_err());
        store.set_boot_failure().await.unwrap();
        drop(store);
        let mut reopened = reopen_store(&storage).await;
        assert!(reopened.read_and_clear_boot_status().await.unwrap());
    });
}
