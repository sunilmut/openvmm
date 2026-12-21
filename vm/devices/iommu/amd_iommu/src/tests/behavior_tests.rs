// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! MMIO, reset, command-ring, interrupt-remapping, and exclusion tests.

use super::*;
use iommu_common::InterruptRemapOutcome;
use iommu_common::InterruptRemapper;
use iommu_common::IommuTranslator;
use iommu_common::RetranslateInterrupts;
use std::cell::Cell;
use std::future::Future;
use std::pin::pin;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use test_with_tracing::test;
use vmcore::device_state::ChangeDeviceState;
use vmcore::msi::MsiMessage;
use vmcore::save_restore::SaveError;
use vmcore::save_restore::SaveRestore;

fn poll_ready<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("expected immediately ready future"),
    }
}

fn configure_evt_log(dev: &mut AmdIommuDevice, base_gpa: u64, enabled: bool) {
    let base = EvtLogBase::new()
        .with_base_addr(base_gpa >> 12)
        .with_length(8)
        .into_bits();
    mmio_write64(dev, MmioRegister::EVT_LOG_BASE.0 as u64, base);
    let ctrl = if enabled {
        IommuCtrl::new()
            .with_iommu_en(true)
            .with_evt_log_en(true)
            .with_evt_int_en(true)
            .into_bits()
    } else {
        0
    };
    mmio_write64(dev, MmioRegister::IOMMU_CTRL.0 as u64, ctrl);
}

fn assert_exclusion_fault(
    dev: &AmdIommuDevice,
    event_idx: u64,
    requester: u16,
    iova: u64,
    write: bool,
) {
    let mut recorded = [0u8; 16];
    dev.shared
        .guest_memory
        .read_at(0x9_0000 + event_idx * 16, &mut recorded)
        .unwrap();
    let expected = [
        u32::from(requester) << 16,
        0x2000_2345,
        iova as u32,
        if write { 0x8000_0000 } else { 0 },
    ]
    .map(u32::to_le_bytes)
    .concat();
    assert_eq!(recorded.as_slice(), expected);
}

fn assert_exclusion_matrix(allow_all: bool, device_excluded: bool) {
    let mut dev = create_test_device_for_translation();
    setup_iommu_with_devtab(&mut dev, 0x1_0000, 256);
    for requester in [0x71, 0x72] {
        let mut dte = make_dte_with_translation(0x5_0000, 1, true, true, 0x2345);
        dte.dw1 = dte.dw1.with_ex(requester == 0x71 && device_excluded);
        write_dte(&dev, 0x1_0000, requester, &dte);
    }
    let excl_base = ExclBase::new()
        .with_ex_en(true)
        .with_allow(allow_all)
        .with_base_addr(2)
        .into_bits();
    mmio_write64(&mut dev, MmioRegister::EXCL_BASE.0 as u64, excl_base);
    let excl_limit = ExclLimit::new().with_limit_addr(2).into_bits();
    mmio_write64(&mut dev, MmioRegister::EXCL_LIMIT.0 as u64, excl_limit);
    let translator = dev.shared_state().translator();
    let mut events = 0;
    for requester in [0x71, 0x72] {
        for write in [false, true] {
            for iova in [0x1fffu64, 0x2000, 0x2fff, 0x3000] {
                let observed = Cell::new(None);
                let result = translator.translate(requester, iova, write, |gpa| {
                    observed.set(Some(gpa));
                    0x1234_5678u32
                });
                let bypass = (allow_all || (requester == 0x71 && device_excluded))
                    && (0x2000..=0x2fff).contains(&iova);
                if bypass {
                    assert_eq!(result.unwrap(), 0x1234_5678);
                    assert_eq!(observed.get(), Some(iova));
                } else {
                    let fault = result.unwrap_err();
                    assert_eq!(fault.iova, iova);
                    assert!(matches!(
                        fault.error,
                        IommuFault::IoPageFault {
                            device_id,
                            domain_id: 0x2345,
                            address,
                            is_write,
                        } if device_id == requester && address == iova && is_write == write
                    ));
                    assert_eq!(observed.get(), None);
                    assert_exclusion_fault(&dev, events, requester, iova, write);
                    events += 1;
                }
                let tail = EvtLogTail::from_bits(mmio_read64(
                    &mut dev,
                    MmioRegister::EVT_LOG_TAIL.0 as u64,
                ));
                assert_eq!(tail.tail_ptr() as u64, events);
            }
        }
    }
}

struct TestRoute {
    requester: u16,
    shared: Arc<IommuSharedState>,
    deliveries: parking_lot::Mutex<Vec<InterruptRemapOutcome>>,
}

impl RetranslateInterrupts for TestRoute {
    fn device_id(&self) -> u16 {
        self.requester
    }

    fn retranslate(&self) {
        let msg = MsiMessage {
            address: 0xfee0_0000,
            data: 0x41,
        };
        let outcome = self.shared.remap_msi(self.requester, msg).unwrap();
        self.deliveries.lock().push(outcome);
    }
}

fn setup_invalidation_routes() -> (AmdIommuDevice, Vec<Arc<TestRoute>>) {
    let mut dev = create_test_device_with_memory();
    let devtab = DevTabBase::new().with_base_addr(4).with_size(0).into_bits();
    mmio_write64(&mut dev, MmioRegister::DEV_TAB_BASE.0 as u64, devtab);
    setup_iommu_enabled(&mut dev);
    let shared = dev.shared_state().clone();
    let mut routes: Vec<_> = (1..=5)
        .map(|requester| {
            let route = Arc::new(TestRoute {
                requester,
                shared: shared.clone(),
                deliveries: parking_lot::Mutex::new(Vec::new()),
            });
            shared.register_route(&(route.clone() as Arc<dyn RetranslateInterrupts>));
            route
        })
        .collect();
    shared.unregister_route(&(routes[3].clone() as Arc<dyn RetranslateInterrupts>));
    let dropped = Arc::downgrade(&routes[4]);
    drop(routes.pop().unwrap());
    assert!(
        dropped.upgrade().is_none(),
        "registration must not own route"
    );
    (dev, routes)
}

fn inv_int_cmd(requester: u32) -> CommandEntry {
    CommandEntry {
        dw0: requester,
        dw1: 0x5000_0000,
        dw2: 0,
        dw3: 0,
    }
}

struct CompletionObserver {
    memory: GuestMemory,
    observations: parking_lot::Mutex<Vec<(u64, u32, u64)>>,
}

impl SignalMsi for CompletionObserver {
    fn signal_msi(&self, _: Option<u32>, address: u64, data: u32) {
        let token = self.memory.read_plain::<u64>(0x2000).unwrap();
        self.observations.lock().push((address, data, token));
    }
}

fn enable_msi_capability(dev: &mut AmdIommuDevice, addr: u32, data: u32) {
    let cap = ((pci_read(dev, 0x40) >> 8) & 0xff) as u16;
    assert_ne!(cap, 0);
    for (offset, value) in [(4, addr), (8, 0), (12, data)] {
        assert!(matches!(
            dev.pci_cfg_write(
                cap + offset,
                ByteEnabledDwordWrite::with_all_bytes_enabled(value)
            ),
            IoResult::Ok
        ));
    }
    let ctrl = pci_read(dev, cap);
    assert!(matches!(
        dev.pci_cfg_write(
            cap,
            ByteEnabledDwordWrite::with_all_bytes_enabled(ctrl | (1 << 16))
        ),
        IoResult::Ok
    ));
}

// Test: Look up device IDs in an unmapped device table via device and shared.
// Expected: Reports DevTabHardwareError with requester and exact 32-byte GPA.
#[test]
fn unreadable_device_table_preserves_requester_and_exact_entry_address() {
    let mut dev = create_test_device_for_translation();
    let table = 0x20_0000;
    setup_iommu_with_devtab(&mut dev, table, 256);
    for device_id in [0, 0x71, 0xff] {
        let expected = table + u64::from(device_id) * 32;
        for result in [
            dev.lookup_dte(device_id),
            dev.shared_state().lookup_dte(device_id),
        ] {
            assert!(matches!(
                result,
                Err(IommuFault::DevTabHardwareError { device_id: actual, address })
                    if actual == device_id && address == expected
            ));
        }
    }
}

fn assert_invalid_mmio_width(mmio: &mut dyn MmioIntercept, addr: u64, len: usize) {
    let mut bytes = vec![0x5a; len];
    assert!(matches!(
        mmio.mmio_read(addr, &mut bytes),
        IoResult::Err(IoError::InvalidAccessSize)
    ));
    assert_eq!(bytes, vec![0xff; len]);
    assert!(matches!(
        mmio.mmio_write(addr, &vec![0xa5; len]),
        IoResult::Err(IoError::InvalidAccessSize)
    ));
}

// Test: Issue unsupported MMIO widths against a programmed register.
// Expected: Invalid reads fill 0xff, invalid writes preserve the register.
#[test]
fn unsupported_mmio_widths_return_open_bus_without_mutating_registers() {
    let mut dev = create_test_device_for_translation();
    let programmed = CmdBufBase::new()
        .with_base_addr(0x8_0000 >> 12)
        .with_length(8)
        .into_bits();
    mmio_write64(&mut dev, MmioRegister::CMD_BUF_BASE.0 as u64, programmed);
    let mmio = dev.supports_mmio().unwrap();
    let regions = mmio.get_static_regions();
    assert_eq!(regions.len(), 1);
    assert_eq!(
        regions[0].1,
        TEST_MMIO_BASE..=TEST_MMIO_BASE + MMIO_REGION_SIZE - 1
    );
    let addr = TEST_MMIO_BASE + MmioRegister::CMD_BUF_BASE.0 as u64;
    for len in [0, 1, 2, 3, 5, 6, 7, 9, 16] {
        assert_invalid_mmio_width(mmio, addr, len);
    }
    assert_eq!(
        mmio_read64(&mut dev, MmioRegister::CMD_BUF_BASE.0 as u64),
        programmed
    );
    assert_eq!(mmio_read64(&mut dev, 0x3ff8), 0);
}

const RESET_ZERO_REGS: [MmioRegister; 4] = [
    MmioRegister::IOMMU_CTRL,
    MmioRegister::GEN_XT_INT_CTRL,
    MmioRegister::PPR_XT_INT_CTRL,
    MmioRegister::IOMMU_STATUS,
];

fn program_control_and_xt_regs(dev: &mut AmdIommuDevice) -> u64 {
    mmio_write64(dev, MmioRegister::GEN_XT_INT_CTRL.0 as u64, 0x1234_5678);
    mmio_write64(dev, MmioRegister::PPR_XT_INT_CTRL.0 as u64, 0x8765_4321);
    let ctrl = IommuCtrl::new()
        .with_iommu_en(true)
        .with_ga_en(true)
        .into_bits();
    mmio_write64(dev, MmioRegister::IOMMU_CTRL.0 as u64, ctrl);
    ctrl
}

// Test: Program control/XT regs, attempt save, then reset with live handles.
// Expected: Save returns NotSupported; reset zeroes state and restores bypass.
#[test]
fn reset_clears_programmed_state_without_invalidating_shared_translation_handles() {
    let mut dev = create_test_device_for_translation();
    let shared = dev.shared_state().clone();
    assert_eq!(pci_read(&mut dev, 0) as u16, spec::registers::PCI_VENDOR_ID);
    let ctrl = program_control_and_xt_regs(&mut dev);
    assert!(matches!(dev.save(), Err(SaveError::NotSupported)));
    assert_eq!(dev.iommu_ctrl().into_bits(), ctrl);
    poll_ready(dev.reset());
    for reg in RESET_ZERO_REGS {
        assert_eq!(mmio_read64(&mut dev, reg.0 as u64), 0);
    }
    let feat = mmio_read64(&mut dev, MmioRegister::EXT_FEAT.0 as u64);
    assert_eq!(feat, ADVERTISED_EXT_FEAT);
    assert_eq!(mmio_read64(&mut dev, MmioRegister::EXT_FEAT2.0 as u64), 0);
    assert_eq!(
        shared.translate(0xffff, 0x1234_5678, true).unwrap(),
        0x1234_5678
    );
}

// Test: Queue an unmapped completion-wait store followed by a valid store.
// Expected: Second store completes and head advances past both commands.
#[test]
fn completion_store_failure_does_not_prevent_later_command_progress() {
    let mut dev = create_test_device_with_memory();
    setup_iommu_enabled(&mut dev);
    write_cmd(&dev, 0, &completion_wait_store(0xdead_0000, 0x1122_3344));
    write_cmd(
        &dev,
        1,
        &completion_wait_store(0x2000, 0xfedc_ba98_7654_3210),
    );
    poke_tail(&mut dev, 2);
    let head = CmdBufHead::from_bits(mmio_read64(&mut dev, MmioRegister::CMD_BUF_HEAD.0 as u64));
    let status = IommuStatus::from_bits(mmio_read64(&mut dev, MmioRegister::IOMMU_STATUS.0 as u64));
    assert_eq!(head.head_ptr(), 2);
    assert!(status.cmd_buf_run());
    assert_eq!(
        dev.shared.guest_memory.read_plain::<u64>(0x2000).unwrap(),
        0xfedc_ba98_7654_3210
    );
}

// Test: Look up a zeroed GA-format interrupt entry with RemapEn clear.
// Expected: Reports IoPageFault with the device ID and domain ID.
#[test]
fn ga_entry_without_remap_enable_faults_with_device_and_domain() {
    let mut dev = create_test_device_for_translation();
    let control = IommuCtrl::new().with_iommu_en(true).with_ga_en(true);
    mmio_write64(
        &mut dev,
        MmioRegister::IOMMU_CTRL.0 as u64,
        control.into_bits(),
    );
    let dte = make_dte_with_interrupt_remap(0xa_0000, 4, IntCtl::REMAP.0);
    assert!(matches!(
        dev.lookup_irte(0x71, &dte, 3),
        Err(IommuFault::IoPageFault {
            device_id: 0x71,
            domain_id: 1,
            address: 0,
            is_write: false,
        })
    ));
}

// Test: Deliver an MSI via InterruptRemapper with IntCtl::PASS_THROUGH.
// Expected: Returns PassThrough without logging any fault event.
#[test]
fn registered_route_remapper_preserves_passthrough_msi() {
    let mut dev = create_test_device_for_translation();
    setup_iommu_with_devtab(&mut dev, 0x1_0000, 256);
    let dte = make_dte_with_interrupt_remap(0xa_0000, 4, IntCtl::PASS_THROUGH.0);
    write_dte(&dev, 0x1_0000, 0x71, &dte);
    let remapper: &dyn InterruptRemapper = dev.shared_state().as_ref();
    let msg = MsiMessage {
        address: 0xfee2_3000,
        data: 0x81,
    };
    assert_eq!(
        remapper.remap_msi(0x71, msg),
        Some(InterruptRemapOutcome::PassThrough)
    );
    assert_eq!(
        mmio_read64(&mut dev, MmioRegister::EVT_LOG_TAIL.0 as u64),
        0
    );
}

// Test: Deliver an MSI via InterruptRemapper with IntCtl::ABORT.
// Expected: Drops MSI and logs the exact illegal-DTE event entry.
#[test]
fn registered_route_remapper_aborts_msi_and_logs_fault_event() {
    let mut dev = create_test_device_for_translation();
    setup_iommu_with_devtab(&mut dev, 0x1_0000, 256);
    let dte = make_dte_with_interrupt_remap(0xa_0000, 4, IntCtl::ABORT.0);
    write_dte(&dev, 0x1_0000, 0x71, &dte);
    let remapper: &dyn InterruptRemapper = dev.shared_state().as_ref();
    let msg = MsiMessage {
        address: 0xfee2_3000,
        data: 0x81,
    };
    assert_eq!(remapper.remap_msi(0x71, msg), None);
    let tail = EvtLogTail::from_bits(mmio_read64(&mut dev, MmioRegister::EVT_LOG_TAIL.0 as u64));
    assert_eq!(tail.tail_ptr(), 1);
    let event: EventEntry = dev.shared.guest_memory.read_plain(0x9_0000).unwrap();
    let expected = EventEntry::illegal_dev_table_entry(0x71, true, false, 0xfee2_3000);
    assert_eq!(event.as_bytes(), expected.as_bytes());
}

// Test: Read 32-bit and 128-bit GA interrupt entries from unmapped memory.
// Expected: Reports PageTabHardwareError with format-dependent entry GPA.
#[test]
fn unreadable_interrupt_tables_report_exact_device_and_entry_address() {
    for ga in [false, true] {
        let mut dev = create_test_device_for_translation();
        setup_iommu_with_devtab(&mut dev, 0x1_0000, 256);
        let control = IommuCtrl::new().with_iommu_en(true).with_ga_en(ga);
        mmio_write64(
            &mut dev,
            MmioRegister::IOMMU_CTRL.0 as u64,
            control.into_bits(),
        );
        let table = 0x20_0000;
        let dte = make_dte_with_interrupt_remap(table, 4, IntCtl::REMAP.0);
        let err = dev.lookup_irte(0x71, &dte, 3).unwrap_err();
        let expected_addr = table + 3 * if ga { 16 } else { 4 };
        assert!(matches!(
            err,
            IommuFault::PageTabHardwareError { device_id: 0x71, address }
                if address == expected_addr
        ));
    }
}

// Test: Write an event to an unmapped log buffer, then reconfigure valid RAM.
// Expected: Failed write leaves tail/interrupt clear; retry publishes event.
#[test]
fn failed_event_log_write_does_not_publish_tail_or_interrupt_status() {
    let mut dev = create_test_device_for_translation();
    configure_evt_log(&mut dev, 0x20_0000, true);
    let event = EventEntry::io_page_fault(0x71, 0x1234, false, true, 0xdead_1234);
    dev.write_event(event);
    assert_eq!(
        mmio_read64(&mut dev, MmioRegister::EVT_LOG_TAIL.0 as u64),
        0
    );
    let status = IommuStatus::from_bits(mmio_read64(&mut dev, MmioRegister::IOMMU_STATUS.0 as u64));
    assert!(!status.evt_log_int());
    configure_evt_log(&mut dev, 0x20_0000, false);
    configure_evt_log(&mut dev, 0x9_0000, true);
    dev.write_event(event);
    let recorded: EventEntry = dev.shared.guest_memory.read_plain(0x9_0000).unwrap();
    assert_eq!(recorded.as_bytes(), event.as_bytes());
    let tail = EvtLogTail::from_bits(mmio_read64(&mut dev, MmioRegister::EVT_LOG_TAIL.0 as u64));
    assert_eq!(tail.tail_ptr(), 1);
    let status = IommuStatus::from_bits(mmio_read64(&mut dev, MmioRegister::IOMMU_STATUS.0 as u64));
    assert!(status.evt_log_int());
}

// Test: Translate exclusion-range endpoints under global/per-device policies.
// Expected: Authorized addresses bypass; faults suppress callback and log.
#[test]
fn exclusion_range_boundaries_enforce_requester_permissions_and_fault_callbacks() {
    for allow_all in [false, true] {
        for device_excluded in [false, true] {
            assert_exclusion_matrix(allow_all, device_excluded);
        }
    }
}

fn run_invalidation_batch(
    dev: &mut AmdIommuDevice,
    routes: &[Arc<TestRoute>],
    cursor: &mut u64,
    commands: &[CommandEntry],
    counts: [usize; 4],
    expected_head: u32,
) {
    for command in commands {
        write_cmd(dev, *cursor, command);
        *cursor += 1;
    }
    poke_tail(dev, *cursor);
    for (route, count) in routes.iter().zip(counts) {
        assert_eq!(
            *route.deliveries.lock(),
            vec![InterruptRemapOutcome::PassThrough; count]
        );
    }
    let h = CmdBufHead::from_bits(mmio_read64(dev, MmioRegister::CMD_BUF_HEAD.0 as u64));
    assert_eq!(h.head_ptr(), expected_head);
}

fn setup_msi_completion_device() -> (
    AmdIommuDevice,
    Arc<CompletionObserver>,
    pci_core::msi::MsiConnection,
) {
    let memory = GuestMemory::allocate(0x10000);
    memory
        .write_plain(0x2000, &0x5555_5555_5555_5555u64)
        .unwrap();
    let observer = Arc::new(CompletionObserver {
        memory: memory.clone(),
        observations: parking_lot::Mutex::new(Vec::new()),
    });
    let connection = pci_core::msi::MsiConnection::new();
    connection.connect(observer.clone());
    let mut dev = AmdIommuDevice::new(
        memory,
        test_config(),
        &connection.target(),
        MockSignalMsi::new(),
    );
    enable_msi_capability(&mut dev, 0xfee0_0000, 0x41);
    setup_iommu_enabled(&mut dev);
    (dev, observer, connection)
}

fn invalidation_batches() -> Vec<(Vec<CommandEntry>, [usize; 4], u32)> {
    let global = CommandEntry {
        dw0: 0,
        dw1: 0x8000_0000,
        dw2: 0,
        dw3: 0,
    };
    let illegal = CommandEntry {
        dw0: 0,
        dw1: 0xf000_0000,
        dw2: 0,
        dw3: 0,
    };
    vec![
        (vec![inv_int_cmd(1), inv_int_cmd(1)], [1, 0, 0, 0], 2),
        (vec![inv_int_cmd(1), inv_int_cmd(2)], [2, 1, 1, 0], 4),
        (vec![global], [3, 2, 2, 0], 5),
        (
            vec![inv_int_cmd(1), illegal, inv_int_cmd(2)],
            [4, 2, 2, 0],
            6,
        ),
    ]
}

// Test: Run repeated, mixed, global, and pre-error interrupt invalidations.
// Expected: Coalescing hits live routes, skips removed ones, keeps prior work.
#[test]
fn command_invalidations_preserve_live_routes_and_pre_error_accepted_work() {
    let (mut dev, routes) = setup_invalidation_routes();
    let mut cursor = 0;
    for (cmds, counts, head) in invalidation_batches() {
        run_invalidation_batch(&mut dev, &routes, &mut cursor, &cmds, counts, head);
    }
    let st = IommuStatus::from_bits(mmio_read64(&mut dev, MmioRegister::IOMMU_STATUS.0 as u64));
    assert!(!st.cmd_buf_run());
    let mut recorded = [0u8; 16];
    dev.shared
        .guest_memory
        .read_at(0x1000, &mut recorded)
        .unwrap();
    assert_eq!(
        recorded,
        [0, 0, 0, 0, 0, 0, 0, 0x50, 0x60, 0, 0, 0, 0, 0, 0, 0]
    );
    let tail = EvtLogTail::from_bits(mmio_read64(&mut dev, MmioRegister::EVT_LOG_TAIL.0 as u64));
    assert_eq!(tail.tail_ptr(), 1);
}

// Test: Run store-and-interrupt completion waits with a synchronous MSI probe.
// Expected: Each MSI observes its own complete 64-bit store and head advance.
#[test]
fn completion_store_is_visible_when_its_msi_is_delivered() {
    let (mut dev, observer, _conn) = setup_msi_completion_device();
    assert!(observer.observations.lock().is_empty());
    let mut expected = Vec::new();
    let tokens = [0x1122_3344_5566_7788u64, 0xfedc_ba98_7654_3210];
    for (index, token) in tokens.into_iter().enumerate() {
        let mut command = completion_wait_store(0x2000, token);
        command.dw0 |= 2;
        write_cmd(&dev, index as u64, &command);
        poke_tail(&mut dev, index as u64 + 1);
        expected.push((0xfee0_0000, 0x41, token));
        assert_eq!(*observer.observations.lock(), expected);
        let h = CmdBufHead::from_bits(mmio_read64(&mut dev, MmioRegister::CMD_BUF_HEAD.0 as u64));
        assert_eq!(h.head_ptr(), index as u32 + 1);
    }
}
