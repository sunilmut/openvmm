// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Reads the debugger tables out of a target.

use openvmm_hyperv_adapter_debug::EVENT_COUNT;
use openvmm_hyperv_adapter_debug::Event;
use openvmm_hyperv_adapter_debug::EventSnapshot;
use openvmm_hyperv_adapter_debug::RootImage;
use openvmm_hyperv_adapter_debug::SLOT_COUNT;
use openvmm_hyperv_adapter_debug::Slot;
use openvmm_hyperv_adapter_debug::SlotSnapshot;
use openvmm_hyperv_adapter_debug::Stats;
use openvmm_hyperv_adapter_debug::StatsSnapshot;
use zerocopy::FromBytes;

/// Target memory.
pub trait Memory {
    /// Fills `buf` from `address`, or fails if any of it is unreadable.
    fn read(&self, address: u64, buf: &mut [u8]) -> Result<(), String>;
}

/// Everything the commands show.
#[derive(Debug)]
pub struct Snapshot {
    /// Address of the root.
    pub root_address: u64,
    /// The root.
    pub root: RootImage,
    /// Counters.
    pub stats: StatsSnapshot,
    /// Every slot, used or not.
    pub slots: Vec<SlotSnapshot>,
    /// The ring, oldest first.
    pub events: Vec<EventSnapshot>,
    /// Current time on the target, or when the dump was written, as a
    /// FILETIME.
    pub now: u64,
}

fn read_vec(memory: &dyn Memory, address: u64, len: usize, what: &str) -> Result<Vec<u8>, String> {
    let mut buf = vec![0; len];
    memory.read(address, &mut buf).map_err(|err| {
        format!(
            "cannot read the {what} at 0x{address:x}: {err}. A minidump may not include the \
             adapter's data; use a full dump (.dump /ma)"
        )
    })?;
    Ok(buf)
}

/// Reads the root at `root_address` and the tables it points to.
pub fn load(memory: &dyn Memory, root_address: u64, now: u64) -> Result<Snapshot, String> {
    let bytes = read_vec(memory, root_address, size_of::<RootImage>(), "debug root")?;
    let root = RootImage::read_from_bytes(&bytes).expect("sized to fit");
    root.validate()
        .map_err(|err| format!("0x{root_address:x} is not usable: {err}"))?;

    let bytes = read_vec(memory, root.stats_address(), size_of::<Stats>(), "counters")?;
    let stats = Stats::read_from_bytes(&bytes)
        .expect("sized to fit")
        .snapshot();

    let bytes = read_vec(
        memory,
        root.slot_address(0),
        SLOT_COUNT * size_of::<Slot>(),
        "VM slots",
    )?;
    let slots = bytes
        .as_chunks::<{ size_of::<Slot>() }>()
        .0
        .iter()
        .enumerate()
        .map(|(i, chunk)| {
            Slot::read_from_bytes(chunk)
                .expect("sized to fit")
                .snapshot(i as u32)
        })
        .collect();

    let bytes = read_vec(
        memory,
        root.event_address(0),
        EVENT_COUNT * size_of::<Event>(),
        "event ring",
    )?;
    let mut events: Vec<_> = bytes
        .as_chunks::<{ size_of::<Event>() }>()
        .0
        .iter()
        .filter_map(|chunk| {
            Event::read_from_bytes(chunk)
                .expect("sized to fit")
                .snapshot()
        })
        .collect();
    events.sort_by_key(|e| e.seq);

    Ok(Snapshot {
        root_address,
        root,
        stats,
        slots,
        events,
        now,
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use openvmm_hyperv_adapter_debug::LEVEL_INFO;
    use openvmm_hyperv_adapter_debug::Root;
    use openvmm_hyperv_adapter_debug::Tables;
    use test_with_tracing::test;

    /// Reads this process's memory, standing in for a debug target.
    pub struct SelfMemory;

    impl Memory for SelfMemory {
        fn read(&self, address: u64, buf: &mut [u8]) -> Result<(), String> {
            use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
            use windows::Win32::System::Threading::GetCurrentProcess;
            // SAFETY: `buf` is valid for `buf.len()` bytes of writes, and
            // `ReadProcessMemory` fails instead of faulting on bad addresses.
            unsafe {
                ReadProcessMemory(
                    GetCurrentProcess(),
                    address as usize as *const _,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    None,
                )
            }
            .map_err(|err| err.to_string())
        }
    }

    /// Returns the address of a root over `tables`.
    pub fn root_address(root: &'static Root) -> u64 {
        std::ptr::from_ref(root) as usize as u64
    }

    // Test: Fill tables, then read them back through target memory the way
    // the extension does.
    // Expected: The slot and the event come back intact; a bad root address
    // and a root with a wrong signature are rejected.
    #[test]
    fn load_reads_tables_through_memory() {
        static TABLES: Tables = Tables::new();
        static ROOT: Root = Root::new(&TABLES);
        static NOT_ROOT: [u8; 128] = [0x5a; 128];

        let slot = TABLES.claim_slot("vm-a", 0x1234, 7).unwrap();
        slot.slot()
            .pid
            .store(99, std::sync::atomic::Ordering::Relaxed);
        TABLES.record_event(Some(&slot), LEVEL_INFO, 1, 8, format_args!("hello"));

        let snapshot = load(&SelfMemory, root_address(&ROOT), 9).unwrap();
        let s = &snapshot.slots[slot.index() as usize];
        assert_eq!((s.vm_id.as_str(), s.pid, s.context), ("vm-a", 99, 0x1234));
        assert_eq!(snapshot.events.len(), 1);
        assert_eq!(snapshot.events[0].text, "hello");
        assert_eq!(snapshot.stats.slots_claimed, 1);

        let err = load(
            &SelfMemory,
            std::ptr::from_ref(&NOT_ROOT) as usize as u64,
            0,
        )
        .unwrap_err();
        assert!(err.contains("signature"), "{err}");
        let err = load(&SelfMemory, 8, 0).unwrap_err();
        assert!(err.contains("cannot read"), "{err}");
    }
}
