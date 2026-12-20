// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Credential updates across acknowledged and ambiguous persistence failures.

#![cfg(target_os = "linux")]

use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use tdisp_lstoraccel::credential_store::CREDENTIAL_LEN;
use tdisp_lstoraccel::credential_store::CredentialStoreError;
use tdisp_lstoraccel::credential_store::LstoraccelCredentialStore;
use tdisp_lstoraccel::credential_store::NamespaceCredentialKey;
use test_with_tracing::test;
use vmcore::non_volatile_store::NonVolatileStore;
use vmcore::non_volatile_store::NonVolatileStoreError;

const VSN_LEN: usize = 20;
const FAILURE_POINTS: &[FailurePoint] = &[FailurePoint::BeforeCommit, FailurePoint::AfterCommit];
const PUT_PEER_KEY: NamespaceCredentialKey = NamespaceCredentialKey {
    vsn: [1; VSN_LEN],
    nsid: 7,
};
const PUT_TARGET_KEY: NamespaceCredentialKey = NamespaceCredentialKey {
    vsn: [2; VSN_LEN],
    nsid: 7,
};
const PUT_PEER_SECRET: [u8; CREDENTIAL_LEN] = [0x31; CREDENTIAL_LEN];
const PUT_TARGET_SECRET: [u8; CREDENTIAL_LEN] = [0x42; CREDENTIAL_LEN];
const PUT_RECOVERED_SECRET: [u8; CREDENTIAL_LEN] = [0x53; CREDENTIAL_LEN];
const REMOVE_PEER_KEY: NamespaceCredentialKey = NamespaceCredentialKey {
    vsn: [3; VSN_LEN],
    nsid: 8,
};
const REMOVE_TARGET_KEY: NamespaceCredentialKey = NamespaceCredentialKey {
    vsn: [3; VSN_LEN],
    nsid: 9,
};
const REMOVE_PEER_SECRET: [u8; CREDENTIAL_LEN] = [0x64; CREDENTIAL_LEN];
const REMOVE_TARGET_SECRET: [u8; CREDENTIAL_LEN] = [0x75; CREDENTIAL_LEN];

#[derive(Clone, Copy)]
enum FailurePoint {
    BeforeCommit,
    AfterCommit,
}

#[derive(Clone)]
struct FaultStore {
    bytes: Arc<Mutex<Option<Vec<u8>>>>,
    fail_next: Arc<AtomicBool>,
    point: FailurePoint,
}

impl FaultStore {
    fn new(point: FailurePoint) -> Self {
        Self {
            bytes: Arc::default(),
            fail_next: Arc::default(),
            point,
        }
    }

    fn fail_next(&self) {
        self.fail_next.store(true, Ordering::SeqCst);
    }

    async fn open(&self) -> LstoraccelCredentialStore {
        LstoraccelCredentialStore::open(Box::new(self.clone()))
            .await
            .unwrap()
    }
}

#[async_trait::async_trait]
impl NonVolatileStore for FaultStore {
    async fn persist(&mut self, data: Vec<u8>) -> Result<(), NonVolatileStoreError> {
        let fail = self.fail_next.swap(false, Ordering::SeqCst);
        if !fail || matches!(self.point, FailurePoint::AfterCommit) {
            *self.bytes.lock() = Some(data);
        }
        if fail {
            return Err(NonVolatileStoreError::new(std::io::Error::other(
                "injected persistence failure",
            )));
        }
        Ok(())
    }

    async fn restore(&mut self) -> Result<Option<Vec<u8>>, NonVolatileStoreError> {
        Ok(self.bytes.lock().clone())
    }
}

fn expected_after_failure<'a>(
    point: FailurePoint,
    before: Option<&'a [u8; CREDENTIAL_LEN]>,
    after: Option<&'a [u8; CREDENTIAL_LEN]>,
) -> Option<&'a [u8; CREDENTIAL_LEN]> {
    match point {
        FailurePoint::BeforeCommit => before,
        FailurePoint::AfterCommit => after,
    }
}

async fn replace_and_reopen(
    backend: &FaultStore,
    mut store: LstoraccelCredentialStore,
    key: &NamespaceCredentialKey,
    secret: &[u8; CREDENTIAL_LEN],
) -> LstoraccelCredentialStore {
    store.remove(key).await.unwrap();
    store.put(key, secret).await.unwrap();
    drop(store);
    backend.open().await
}

// Test: Fail credential put before and after the backend commits bytes, then
//       discard the failed wrapper and reopen it as required by its API.
// Expected: Failed puts never publish in-memory credentials; reopening
//           reflects persisted state and allows recovery without losing peers.
#[pal_async::async_test]
async fn failed_put_preserves_acknowledged_view_until_reopen() {
    for &point in FAILURE_POINTS {
        let backend = FaultStore::new(point);
        let mut store = backend.open().await;
        store.put(&PUT_PEER_KEY, &PUT_PEER_SECRET).await.unwrap();
        backend.fail_next();
        assert!(matches!(
            store.put(&PUT_TARGET_KEY, &PUT_TARGET_SECRET).await,
            Err(CredentialStoreError::Storage(_))
        ));
        assert_eq!(store.get(&PUT_PEER_KEY), Some(&PUT_PEER_SECRET));
        assert!(store.get(&PUT_TARGET_KEY).is_none());
        drop(store);

        let store = backend.open().await;
        let expected = expected_after_failure(point, None, Some(&PUT_TARGET_SECRET));
        assert_eq!(store.get(&PUT_TARGET_KEY), expected);
        assert_eq!(store.get(&PUT_PEER_KEY), Some(&PUT_PEER_SECRET));
        let store =
            replace_and_reopen(&backend, store, &PUT_TARGET_KEY, &PUT_RECOVERED_SECRET).await;
        assert_eq!(store.get(&PUT_TARGET_KEY), Some(&PUT_RECOVERED_SECRET));
        assert_eq!(store.get(&PUT_PEER_KEY), Some(&PUT_PEER_SECRET));
    }
}

// Test: Fail credential removal before and after its persisted commit and
//       reopen without reusing the failed wrapper for another update.
// Expected: The failed wrapper retains its acknowledged credential view;
//           reopening resolves the ambiguous removal without affecting peers.
#[pal_async::async_test]
async fn failed_remove_is_resolved_by_reopening() {
    for &point in FAILURE_POINTS {
        let backend = FaultStore::new(point);
        let mut store = backend.open().await;
        store
            .put(&REMOVE_PEER_KEY, &REMOVE_PEER_SECRET)
            .await
            .unwrap();
        store
            .put(&REMOVE_TARGET_KEY, &REMOVE_TARGET_SECRET)
            .await
            .unwrap();
        backend.fail_next();
        assert!(matches!(
            store.remove(&REMOVE_TARGET_KEY).await,
            Err(CredentialStoreError::Storage(_))
        ));
        assert_eq!(store.get(&REMOVE_TARGET_KEY), Some(&REMOVE_TARGET_SECRET));
        assert_eq!(store.get(&REMOVE_PEER_KEY), Some(&REMOVE_PEER_SECRET));
        drop(store);

        let store = backend.open().await;
        let expected = expected_after_failure(point, Some(&REMOVE_TARGET_SECRET), None);
        assert_eq!(store.get(&REMOVE_TARGET_KEY), expected);
        assert_eq!(store.get(&REMOVE_PEER_KEY), Some(&REMOVE_PEER_SECRET));
    }
}
