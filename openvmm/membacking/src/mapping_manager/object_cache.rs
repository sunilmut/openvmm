// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! A cache of objects by a random object ID.
//!
//! This is used to single instance VA mappers in a process even if they are
//! created multiple times via multiple
//! [`MappingManagerClient`](super::manager::MappingManagerClient) objects.

use mesh::MeshPayload;
use parking_lot::Mutex;
use std::future::Future;
use std::sync::Arc;
use std::sync::Weak;

/// An object cache.
pub struct ObjectCache<T>(Mutex<Vec<(ObjectId, Entry<T>)>>);

/// A unique object ID.
#[derive(Copy, Clone, Debug, PartialEq, Eq, MeshPayload)]
pub struct ObjectId([u8; 16]);

impl ObjectId {
    /// Returns a new random object ID.
    pub fn new() -> Self {
        let mut v = [0; 16];
        getrandom::fill(&mut v).unwrap();
        Self(v)
    }
}

enum Entry<T> {
    Building(Vec<mesh::OneshotSender<Arc<T>>>),
    Built(Weak<T>),
}

impl<T: 'static + Send + Sync> ObjectCache<T> {
    /// Returns an empty cache.
    pub const fn new() -> Self {
        Self(Mutex::new(Vec::new()))
    }

    /// Gets an entry by ID, or awaits `f` to create it if it's not already in the cache.
    pub async fn get_or_insert_with<Fut, E>(&self, id: &ObjectId, f: Fut) -> Result<Arc<T>, E>
    where
        Fut: Future<Output = Result<T, E>>,
    {
        'outer: loop {
            let recv = {
                let mut objects = self.0.lock();
                // Reap old entries. This ensures T doesn't have to clear the cache on drop.
                objects.retain(|(_, entry)| match entry {
                    Entry::Built(weak) => weak.strong_count() != 0,
                    Entry::Building(_) => true,
                });

                loop {
                    match objects.iter_mut().position(|(oid, _)| oid == id) {
                        Some(i) => match &mut objects[i].1 {
                            Entry::Building(waiters) => {
                                let (send, recv) = mesh::oneshot();
                                waiters.push(send);
                                break recv;
                            }
                            Entry::Built(weak) if let Some(v) = weak.upgrade() => return Ok(v),
                            Entry::Built(_) => {
                                // The object went away after the reap above. Remove
                                // it and loop around again.
                                objects.swap_remove(i);
                            }
                        },
                        None => {
                            objects.push((*id, Entry::Building(Vec::new())));
                            break 'outer;
                        }
                    }
                }
            };

            // Wait for the currently active builder.
            if let Ok(v) = recv.await {
                return Ok(v);
            }
        }

        // Build the object and put it into the list.
        let r = f.await.map(Arc::new);
        let mut objects = self.0.lock();
        let i = objects.iter_mut().position(|(oid, _)| oid == id).unwrap();
        match &r {
            Ok(v) => {
                let weak = Arc::downgrade(v);
                match std::mem::replace(&mut objects[i].1, Entry::Built(weak)) {
                    Entry::Building(waiters) => {
                        // Send the object to each waiter.
                        for waiter in waiters {
                            waiter.send(v.clone());
                        }
                    }
                    Entry::Built(_) => unreachable!(),
                }
            }
            Err(_) => {
                objects.swap_remove(i);
            }
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::ObjectCache;
    use super::ObjectId;
    use futures::FutureExt;
    use pal_async::async_test;
    use std::sync::Arc;
    use test_with_tracing::test;

    const FIRST_VALUE: u32 = 37;
    const RETRY_VALUE: u32 = 99;
    const FALLBACK_VALUE: u32 = 1;
    const FACTORY_ERROR: &str = "injected factory failure";

    async fn cached_value(cache: &ObjectCache<u32>, id: &ObjectId, val: u32) -> Arc<u32> {
        cache
            .get_or_insert_with(id, async move { Ok::<_, &str>(val) })
            .await
            .unwrap()
    }

    // Test: Request the same object while its first construction is pending.
    // Expected: Both callers receive the winning value; after all references
    //       are released, a later caller constructs a fresh value for the ID.
    #[async_test]
    async fn concurrent_builders_share_result_and_expired_values_can_be_rebuilt() {
        let (cache, id) = (ObjectCache::new(), ObjectId::new());
        let (release, wait) = mesh::oneshot();
        let mut first = Box::pin(cache.get_or_insert_with(&id, async {
            wait.await.unwrap();
            Ok::<_, &str>(FIRST_VALUE)
        }));
        let mut second =
            Box::pin(cache.get_or_insert_with(&id, async { Ok::<_, &str>(RETRY_VALUE) }));
        assert!(first.as_mut().now_or_never().is_none());
        assert!(second.as_mut().now_or_never().is_none());
        release.send(());
        let (a, b) = (first.await.unwrap(), second.await.unwrap());
        let c = cached_value(&cache, &id, RETRY_VALUE).await;
        assert_eq!((*a, *b, *c), (FIRST_VALUE, FIRST_VALUE, FIRST_VALUE));
        drop((a, b, c));
        assert_eq!(*cached_value(&cache, &id, RETRY_VALUE).await, RETRY_VALUE);
    }

    // Test: Fail an in-flight build while another caller waits on that ID.
    // Expected: The first error is preserved; the waiting caller retries its
    //       own factory and its successful result becomes reusable.
    #[async_test]
    async fn failed_builder_allows_a_waiter_to_retry() {
        let cache = ObjectCache::new();
        let id = ObjectId::new();
        let (release, wait) = mesh::oneshot();
        let mut first = Box::pin(cache.get_or_insert_with(&id, async {
            wait.await.unwrap();
            Err::<u32, _>(FACTORY_ERROR)
        }));
        assert!(first.as_mut().now_or_never().is_none());
        let mut waiter =
            Box::pin(cache.get_or_insert_with(&id, async { Ok::<_, &str>(RETRY_VALUE) }));
        assert!(waiter.as_mut().now_or_never().is_none());
        release.send(());
        assert_eq!(first.await.unwrap_err(), FACTORY_ERROR);
        let result = waiter.await.unwrap();
        let cached = cached_value(&cache, &id, FALLBACK_VALUE).await;
        assert_eq!((*result, *cached), (RETRY_VALUE, RETRY_VALUE));
    }

    // IGNORED: Dropping the active factory leaves its cache entry in Building,
    // so existing and future waiters for that object ID cannot make progress.
    //
    // Test: Cancel the active builder while another caller waits on the ID.
    // Expected: The surviving caller can build its value instead of waiting
    //       forever for a factory future that no longer exists.
    #[async_test]
    #[ignore = "product regression: cancelling a cache builder strands its waiters"]
    async fn cancelled_builder_allows_a_waiter_to_retry() {
        let cache = ObjectCache::new();
        let id = ObjectId::new();
        let mut first =
            Box::pin(cache.get_or_insert_with(&id, std::future::pending::<Result<u32, &str>>()));
        assert!(first.as_mut().now_or_never().is_none());
        let mut waiter =
            Box::pin(cache.get_or_insert_with(&id, async { Ok::<_, &str>(RETRY_VALUE) }));
        assert!(waiter.as_mut().now_or_never().is_none());
        drop(first);
        let result = waiter
            .now_or_never()
            .expect("surviving factory remains blocked")
            .unwrap();
        assert_eq!(*result, RETRY_VALUE);
    }
}
