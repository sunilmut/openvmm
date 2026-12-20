// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::Register;
use super::WatchdogServiceError;
use super::WatchdogServices;
use super::platform::BaseWatchdogPlatform;
use super::platform::WatchdogPlatform;
use super::resources::ResolveWatchdogPlatformError;
use super::resources::ResolvedWatchdogPlatform;
use super::resources::StaticWatchdogPlatformResolver;
use super::resources::WatchdogPlatformHandleKind;
use pal_async::DefaultDriver;
use pal_async::async_test;
use parking_lot::Mutex;
use std::sync::Arc;
use test_with_tracing::test;
use vm_resource::PlatformResource;
use vm_resource::ResolveResource;
use vm_resource::Resource;
use vm_resource::ResourceResolver;
use vmcore::non_volatile_store::EphemeralNonVolatileStore;
use vmcore::non_volatile_store::NonVolatileStore;
use vmcore::non_volatile_store::NonVolatileStoreError;
use vmcore::save_restore::SaveRestore;
use vmcore::vmtime::SavedState as VmTimeSavedState;
use vmcore::vmtime::VmTime;
use vmcore::vmtime::VmTimeKeeper;
use watchdog_vmgs_format::WatchdogVmgsFormatStoreError;

const PERSISTED_BOOT_CLEAR: u8 = 0;
const PERSISTED_BOOT_FAILURE: u8 = 1;
const MALFORMED_BOOT_STATUS: u8 = 2;
const CONFIG_BOOT_STATUS_BIT: u32 = 0x100;
const CONFIG_ONE_SHOT_DISARMED: u32 = 0x10;
const CONFIG_ONE_SHOT_CONFIGURED: u32 = 0x11;
const CONFIG_ONE_SHOT_ARMED: u32 = 0x13;
const CONFIG_CLEAR_BOOT_STATUS: u32 = CONFIG_BOOT_STATUS_BIT | CONFIG_ONE_SHOT_CONFIGURED;
const DEFAULT_RESOLUTION_SECS: u32 = 1;
const SAVED_COUNT_SECS: u32 = 9;
const TICKS_PER_SEC: u64 = 10_000_000;
const CONCURRENT_CALLERS: usize = 4;
const RESTORED_DEADLINE_STEPS: [(u64, u32, usize); 3] = [
    (8 * TICKS_PER_SEC, CONFIG_ONE_SHOT_ARMED, 0),
    (9 * TICKS_PER_SEC + 1, CONFIG_ONE_SHOT_DISARMED, 1),
    (10 * TICKS_PER_SEC, CONFIG_ONE_SHOT_DISARMED, 1),
];

struct Store {
    data: Arc<Mutex<Option<Vec<u8>>>>,
    fail_restore: bool,
    fail_persist: bool,
}

#[async_trait::async_trait]
impl NonVolatileStore for Store {
    async fn restore(&mut self) -> Result<Option<Vec<u8>>, NonVolatileStoreError> {
        if self.fail_restore {
            return Err(NonVolatileStoreError::new(std::io::Error::other(
                "restore unavailable",
            )));
        }
        Ok(self.data.lock().clone())
    }

    async fn persist(&mut self, data: Vec<u8>) -> Result<(), NonVolatileStoreError> {
        if self.fail_persist {
            return Err(NonVolatileStoreError::new(std::io::Error::other(
                "persist unavailable",
            )));
        }
        *self.data.lock() = Some(data);
        Ok(())
    }
}

fn make_store(
    data: Arc<Mutex<Option<Vec<u8>>>>,
    fail_restore: bool,
    fail_persist: bool,
) -> Box<dyn NonVolatileStore> {
    Box::new(Store {
        data,
        fail_restore,
        fail_persist,
    })
}

async fn make_platform(data: Arc<Mutex<Option<Vec<u8>>>>) -> BaseWatchdogPlatform {
    BaseWatchdogPlatform::new(make_store(data, false, false))
        .await
        .unwrap()
}

async fn make_watchdog(
    driver: &DefaultDriver,
    name: &'static str,
    platform: BaseWatchdogPlatform,
    restoring: bool,
) -> (VmTimeKeeper, WatchdogServices) {
    let keeper = VmTimeKeeper::new(driver, VmTime::from_100ns(0));
    let vmtime = keeper.builder().build(driver).await.unwrap();
    let watchdog =
        WatchdogServices::new(name, vmtime.access(name), Box::new(platform), restoring).await;
    (keeper, watchdog)
}

async fn resolve_platform(registry: &ResourceResolver) -> Box<dyn WatchdogPlatform> {
    registry
        .resolve::<WatchdogPlatformHandleKind, _>(Resource::new(PlatformResource), ())
        .await
        .unwrap()
        .into_inner()
}

async fn make_registry(
    data: Arc<Mutex<Option<Vec<u8>>>>,
    id: &'static str,
    events: Arc<Mutex<Vec<(&'static str, usize)>>>,
) -> ResourceResolver {
    let mut platform = make_platform(data).await;
    let mut calls = 0;
    platform.add_callback(Box::new(move || {
        calls += 1;
        events.lock().push((id, calls));
    }));
    let mut registry = ResourceResolver::new();
    registry.add_resolver(StaticWatchdogPlatformResolver::new(Box::new(platform)));
    registry
}

fn assert_already_consumed(result: Result<ResolvedWatchdogPlatform, vm_resource::ResolveError>) {
    assert!(matches!(
        result,
        Err(vm_resource::ResolveError::ResolverError { source, .. })
            if matches!(
                source.downcast_ref::<ResolveWatchdogPlatformError>(),
                Some(ResolveWatchdogPlatformError::AlreadyConsumed)
            )
    ));
}

fn resolve_concurrently(
    resolver: &StaticWatchdogPlatformResolver,
    count: usize,
) -> (Vec<ResolvedWatchdogPlatform>, usize) {
    let barrier = std::sync::Barrier::new(count);
    let results = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..count)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    resolver.resolve(PlatformResource, ())
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect::<Vec<_>>()
    });
    let mut winners = Vec::new();
    let mut rejected = 0;
    for result in results {
        match result {
            Ok(platform) => winners.push(platform),
            Err(ResolveWatchdogPlatformError::AlreadyConsumed) => rejected += 1,
        }
    }
    (winners, rejected)
}

// Test: Cold boot consumes persisted failure once; restore leaves it intact.
// Expected: Cold boot reports boot_status until W1C clearing; restoring does
//           not clear durable failure or set boot_status.
#[async_test]
async fn cold_boot_consumes_status_while_restore_preserves_it(driver: DefaultDriver) {
    for restoring in [false, true] {
        let data = Arc::new(Mutex::new(Some(vec![PERSISTED_BOOT_FAILURE])));
        let platform = make_platform(data.clone()).await;
        let keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
        let vmtime = keeper.builder().build(&driver).await.unwrap();
        let mut watchdog = WatchdogServices::new(
            "protocol",
            vmtime.access("protocol"),
            Box::new(platform),
            restoring,
        )
        .await;
        let expected_config = if restoring { 0 } else { CONFIG_BOOT_STATUS_BIT };
        assert_eq!(watchdog.read(Register::Config).unwrap(), expected_config);
        assert_eq!(*data.lock(), Some(vec![u8::from(restoring)]));
        watchdog.write(Register::Count, SAVED_COUNT_SECS).unwrap();
        watchdog
            .write(Register::Config, CONFIG_CLEAR_BOOT_STATUS)
            .unwrap();
        assert_eq!(
            watchdog.read(Register::Config).unwrap(),
            CONFIG_ONE_SHOT_CONFIGURED
        );
        assert_eq!(watchdog.read(Register::Count).unwrap(), SAVED_COUNT_SECS);
    }
}

// Test: Write invalid config bits and attempt writes to read-only Resolution.
// Expected: Each invalid bit returns InvalidConfigBits and resolution writes
//           return WriteResolution while preserving accepted register state.
#[async_test]
async fn rejected_config_and_resolution_writes_preserve_state(driver: DefaultDriver) {
    let data = Arc::new(Mutex::new(Some(vec![PERSISTED_BOOT_FAILURE])));
    let (_keeper, mut watchdog) =
        make_watchdog(&driver, "protocol", make_platform(data).await, false).await;
    watchdog.write(Register::Count, SAVED_COUNT_SECS).unwrap();
    watchdog
        .write(Register::Config, CONFIG_ONE_SHOT_CONFIGURED)
        .unwrap();
    let accepted = watchdog.read(Register::Config).unwrap();
    for bit in (2..32).filter(|bit| ![4, 8].contains(bit)) {
        let rejected = accepted | (1 << bit);
        assert!(matches!(
            watchdog.write(Register::Config, rejected),
            Err(WatchdogServiceError::InvalidConfigBits(value)) if value == rejected
        ));
        assert_eq!(watchdog.read(Register::Config).unwrap(), accepted);
        assert_eq!(watchdog.read(Register::Count).unwrap(), SAVED_COUNT_SECS);
    }
    assert!(matches!(
        watchdog.write(Register::Resolution, u32::MAX),
        Err(WatchdogServiceError::WriteResolution)
    ));
    assert_eq!(
        watchdog.read(Register::Resolution).unwrap(),
        DEFAULT_RESOLUTION_SECS
    );
}

// Test: A platform has multiple callbacks and a working nonvolatile store.
// Expected: Every callback runs in registration order, then a fresh platform
//           observes the durable failure and clears it exactly once.
#[async_test]
async fn all_callbacks_and_durable_boot_status() {
    let data = Arc::new(Mutex::new(None));
    let mut platform = make_platform(data.clone()).await;
    let callbacks = Arc::new(Mutex::new(Vec::new()));
    for name in ["first", "second"] {
        let callbacks = callbacks.clone();
        platform.add_callback(Box::new(move || callbacks.lock().push(name)));
    }
    platform.on_timeout().await;
    assert_eq!(*callbacks.lock(), ["first", "second"]);
    assert_eq!(*data.lock(), Some(vec![PERSISTED_BOOT_FAILURE]));

    let mut rebooted = make_platform(data.clone()).await;
    assert!(rebooted.read_and_clear_boot_status().await);
    assert!(!rebooted.read_and_clear_boot_status().await);
    assert_eq!(*data.lock(), Some(vec![PERSISTED_BOOT_CLEAR]));
}

// Test: Restore fails, stored data is malformed, or clearing cannot persist.
// Expected: Construction returns typed storage/format errors; a persist error
//           on boot-status clear reports false without overwriting stored data.
#[async_test]
async fn platform_storage_errors_are_reported_or_degraded() {
    let empty = Arc::new(Mutex::new(None));
    assert!(matches!(
        BaseWatchdogPlatform::new(make_store(empty, true, false)).await,
        Err(WatchdogVmgsFormatStoreError::NonVolatileStoreAccessError(_))
    ));
    let malformed = Arc::new(Mutex::new(Some(vec![MALFORMED_BOOT_STATUS])));
    assert!(matches!(
        BaseWatchdogPlatform::new(make_store(malformed, false, false)).await,
        Err(WatchdogVmgsFormatStoreError::InvalidFormat(_))
    ));
    let data = Arc::new(Mutex::new(Some(vec![PERSISTED_BOOT_FAILURE])));
    let mut platform = BaseWatchdogPlatform::new(make_store(data.clone(), false, true))
        .await
        .unwrap();
    assert!(!platform.read_and_clear_boot_status().await);
    assert_eq!(*data.lock(), Some(vec![PERSISTED_BOOT_FAILURE]));
}

// Test: Save a disabled watchdog configuration, overwrite registers, restore.
// Expected: Restoring recovers the saved config, count, and resolution state.
#[async_test]
async fn saved_registers_round_trip_after_overwrites(driver: DefaultDriver) {
    let platform = BaseWatchdogPlatform::new(EphemeralNonVolatileStore::new_boxed())
        .await
        .unwrap();
    let (_keeper, mut watchdog) = make_watchdog(&driver, "saved", platform, true).await;
    watchdog.write(Register::Count, SAVED_COUNT_SECS).unwrap();
    watchdog
        .write(Register::Config, CONFIG_ONE_SHOT_CONFIGURED)
        .unwrap();
    let saved = watchdog.save().unwrap();
    watchdog.write(Register::Count, 2).unwrap();
    watchdog.write(Register::Config, 0).unwrap();
    watchdog.restore(saved).unwrap();
    assert_eq!(
        watchdog.read(Register::Config).unwrap(),
        CONFIG_ONE_SHOT_CONFIGURED
    );
    assert_eq!(watchdog.read(Register::Count).unwrap(), SAVED_COUNT_SECS);
    assert_eq!(
        watchdog.read(Register::Resolution).unwrap(),
        DEFAULT_RESOLUTION_SECS
    );
}

// Test: Arm a restored watchdog and advance VmTime across its saved deadline.
// Expected: No timeout fires 1s early; passing the saved deadline runs the
//           callback once and disarms the watchdog.
#[async_test]
async fn restored_watchdog_fires_only_after_saved_deadline(driver: DefaultDriver) {
    let mut platform = BaseWatchdogPlatform::new(EphemeralNonVolatileStore::new_boxed())
        .await
        .unwrap();
    let expired = Arc::new(Mutex::new(Vec::new()));
    let cb = expired.clone();
    platform.add_callback(Box::new(move || cb.lock().push("expired")));
    let (mut keeper, mut watchdog) = make_watchdog(&driver, "saved", platform, true).await;
    watchdog.write(Register::Count, SAVED_COUNT_SECS).unwrap();
    watchdog
        .write(Register::Config, CONFIG_ONE_SHOT_CONFIGURED)
        .unwrap();
    let saved = watchdog.save().unwrap();
    watchdog.write(Register::Count, 2).unwrap();
    watchdog.restore(saved).unwrap();
    watchdog
        .write(Register::Config, CONFIG_ONE_SHOT_ARMED)
        .unwrap();
    for (ticks, expected_config, expected_fires) in RESTORED_DEADLINE_STEPS {
        keeper
            .restore(VmTimeSavedState::from_vmtime(VmTime::from_100ns(ticks)))
            .await;
        watchdog.poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
        assert_eq!(watchdog.read(Register::Config).unwrap(), expected_config);
        assert_eq!(expired.lock().len(), expected_fires);
    }
}

// Test: Resolve a preconfigured platform through cloned resource registries.
// Expected: Resolution succeeds once across clones, rejects further resolves
//           with AlreadyConsumed, and keeps working after registries drop.
#[async_test]
async fn resolved_platform_consumes_once_across_cloned_registries() {
    let data = Arc::new(Mutex::new(Some(vec![PERSISTED_BOOT_FAILURE])));
    let events = Arc::new(Mutex::new(Vec::new()));
    let registry = make_registry(data.clone(), "selected", events.clone()).await;
    let alias = registry.clone();
    let mut platform = resolve_platform(&alias).await;
    assert_eq!(*data.lock(), Some(vec![PERSISTED_BOOT_FAILURE]));
    assert!(events.lock().is_empty());
    for reg in [&registry, &alias] {
        assert_already_consumed(
            reg.resolve::<WatchdogPlatformHandleKind, _>(Resource::new(PlatformResource), ())
                .await,
        );
    }
    drop(alias);
    drop(registry);
    assert!(platform.read_and_clear_boot_status().await);
    assert!(!platform.read_and_clear_boot_status().await);
    assert_eq!(*data.lock(), Some(vec![PERSISTED_BOOT_CLEAR]));
}

// Test: Resolve two independent platform registries and trigger timeouts.
// Expected: Callbacks and durable status updates remain isolated between
//           the selected platform and its independent peer.
#[async_test]
async fn resolved_platforms_preserve_isolated_callbacks_and_storage() {
    let selected_data = Arc::new(Mutex::new(Some(vec![PERSISTED_BOOT_FAILURE])));
    let peer_data = Arc::new(Mutex::new(Some(vec![PERSISTED_BOOT_FAILURE])));
    let events = Arc::new(Mutex::new(Vec::new()));
    let selected_reg = make_registry(selected_data.clone(), "selected", events.clone()).await;
    let peer_reg = make_registry(peer_data.clone(), "peer", events.clone()).await;
    let mut selected = resolve_platform(&selected_reg).await;
    for call in 1..=2 {
        selected.on_timeout().await;
        assert_eq!(events.lock().len(), call);
        assert_eq!(events.lock()[call - 1], ("selected", call));
        assert_eq!(*selected_data.lock(), Some(vec![PERSISTED_BOOT_FAILURE]));
        assert_eq!(*peer_data.lock(), Some(vec![PERSISTED_BOOT_FAILURE]));
    }
    let mut peer = resolve_platform(&peer_reg).await;
    assert!(peer.read_and_clear_boot_status().await);
    assert_eq!(*peer_data.lock(), Some(vec![PERSISTED_BOOT_CLEAR]));
    assert_eq!(*selected_data.lock(), Some(vec![PERSISTED_BOOT_FAILURE]));
    peer.on_timeout().await;
    assert_eq!(
        *events.lock(),
        [("selected", 1), ("selected", 2), ("peer", 1)]
    );
    assert_eq!(*peer_data.lock(), Some(vec![PERSISTED_BOOT_FAILURE]));
}

// Test: Four callers concurrently request the same platform capability.
// Expected: Exactly one caller wins, all others get AlreadyConsumed, and
//           dropping the resolver leaves the winner's state and callback live.
#[async_test]
async fn concurrent_resolution_transfers_exactly_one_platform() {
    let data = Arc::new(Mutex::new(Some(vec![PERSISTED_BOOT_FAILURE])));
    let mut platform = make_platform(data.clone()).await;
    let calls = Arc::new(Mutex::new(0));
    let callback_calls = calls.clone();
    platform.add_callback(Box::new(move || *callback_calls.lock() += 1));
    let resolver = StaticWatchdogPlatformResolver::new(Box::new(platform));
    let (mut winners, rejected) = resolve_concurrently(&resolver, CONCURRENT_CALLERS);
    assert_eq!(winners.len(), 1);
    assert_eq!(rejected, CONCURRENT_CALLERS - 1);
    assert_eq!(*calls.lock(), 0);
    assert_eq!(*data.lock(), Some(vec![PERSISTED_BOOT_FAILURE]));
    assert!(matches!(
        resolver.resolve(PlatformResource, ()),
        Err(ResolveWatchdogPlatformError::AlreadyConsumed)
    ));
    drop(resolver);
    let mut winner = winners.pop().unwrap().into_inner();
    assert!(winner.read_and_clear_boot_status().await);
    assert_eq!(*data.lock(), Some(vec![PERSISTED_BOOT_CLEAR]));
    winner.on_timeout().await;
    assert_eq!(*calls.lock(), 1);
    assert_eq!(*data.lock(), Some(vec![PERSISTED_BOOT_FAILURE]));
}
