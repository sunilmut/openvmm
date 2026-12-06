// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resource definitions for the 16550A UART.

#![forbid(unsafe_code)]

use mesh::MeshPayload;
use vm_resource::Resource;
use vm_resource::ResourceId;
use vm_resource::kind::ChipsetDeviceHandleKind;
use vm_resource::kind::SerialBackendHandle;
use x86defs::serial::COM_BASES;
use x86defs::serial::COM_IRQS;
pub use x86defs::serial::COM_REGISTER_COUNT;

/// A handle to a 16550A serial device.
#[derive(MeshPayload)]
pub struct Serial16550DeviceHandle {
    /// The base address for the device registers.
    pub base: MmioOrIoPort,
    /// The width of the device registers, in bytes.
    pub register_width: u8,
    /// The IRQ line for interrupts.
    pub irq: u32,
    /// The IO backend.
    pub io: Resource<SerialBackendHandle>,
    /// If true, wait for the guest to set DTR+RTS modem bits before
    /// transmitting data to it. Otherwise, relay data from `io` even if
    /// the guest does not appear to be ready.
    pub wait_for_rts: bool,
    /// If true, insert a debugger-mode relay between the emulator and the
    /// backend that keeps the backend drained, dropping bytes instead of
    /// applying backpressure. Intended for WinDbg / KD-over-serial.
    pub debugger_mode: bool,
}

impl ResourceId<ChipsetDeviceHandleKind> for Serial16550DeviceHandle {
    const ID: &'static str = "serial_16550";
}

/// A PC standard COM port.
#[derive(Copy, Clone, PartialEq, Eq, Debug, mesh::payload::Protobuf)]
pub enum ComPort {
    /// COM1, at 0x3f8/IRQ4.
    Com1,
    /// COM2, at 0x2f8/IRQ3.
    Com2,
    /// COM3, at 0x3e8/IRQ4.
    Com3,
    /// COM4, at 0x2e8/IRQ3.
    Com4,
}

impl ComPort {
    /// The IO port for the COM port.
    pub const fn io_port(&self) -> u16 {
        match *self {
            ComPort::Com1 => COM_BASES[0],
            ComPort::Com2 => COM_BASES[1],
            ComPort::Com3 => COM_BASES[2],
            ComPort::Com4 => COM_BASES[3],
        }
    }

    /// The IRQ line for the COM port.
    pub const fn irq(&self) -> u8 {
        match *self {
            ComPort::Com1 => COM_IRQS[0],
            ComPort::Com2 => COM_IRQS[1],
            ComPort::Com3 => COM_IRQS[2],
            ComPort::Com4 => COM_IRQS[3],
        }
    }
}

impl Serial16550DeviceHandle {
    /// Helper function to construct a standard PC COM port.
    pub fn com_port(com_port: ComPort, io: Resource<SerialBackendHandle>) -> Self {
        Self {
            base: MmioOrIoPort::IoPort(com_port.io_port()),
            register_width: 1,
            irq: com_port.irq().into(),
            io,
            wait_for_rts: false,
            debugger_mode: false,
        }
    }

    /// Helper function to construct the four standard PC COM ports.
    pub fn com_ports(io: [Resource<SerialBackendHandle>; 4]) -> [Self; 4] {
        let [com1, com2, com3, com4] = io;
        [
            Self::com_port(ComPort::Com1, com1),
            Self::com_port(ComPort::Com2, com2),
            Self::com_port(ComPort::Com3, com3),
            Self::com_port(ComPort::Com4, com4),
        ]
    }
}

/// The base address for the serial controller, either an MMIO address or an IO
/// port.
#[derive(MeshPayload)]
pub enum MmioOrIoPort {
    /// The physical MMIO address.
    Mmio(u64),
    /// The IO port.
    IoPort(u16),
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    macro_rules! backend {
        ($name:ident, $id:literal) => {
            #[derive(MeshPayload)]
            struct $name;
            impl ResourceId<SerialBackendHandle> for $name {
                const ID: &'static str = $id;
            }
        };
    }

    backend!(First, "test-first");
    backend!(Second, "test-second");
    backend!(Third, "test-third");
    backend!(Fourth, "test-fourth");

    // Test: Build and serialize four standard PC UARTs with distinct backends.
    // Expected: Each backend stays paired with its conventional COM port/IRQ;
    //       byte-wide registers and ungated, non-debugger transport defaults survive.
    #[test]
    fn standard_pc_ports_keep_backend_and_interrupt_pairings() {
        let handles = Serial16550DeviceHandle::com_ports([
            Resource::new(First),
            Resource::new(Second),
            Resource::new(Third),
            Resource::new(Fourth),
        ]);
        for (handle, (port, irq, backend)) in handles.into_iter().zip([
            (0x3f8, 4, "test-first"),
            (0x2f8, 3, "test-second"),
            (0x3e8, 4, "test-third"),
            (0x2e8, 3, "test-fourth"),
        ]) {
            let (bytes, resources) = mesh::Message::new(handle).serialize();
            let handle: Serial16550DeviceHandle = mesh::Message::serialized(&bytes, resources)
                .parse()
                .unwrap();
            assert!(matches!(handle.base, MmioOrIoPort::IoPort(value) if value == port));
            assert_eq!(handle.irq, irq);
            assert_eq!(handle.io.id(), backend);
            assert_eq!(handle.register_width, 1);
            assert!(!handle.wait_for_rts);
            assert!(!handle.debugger_mode);
        }
    }

    // Test: Serialize custom MMIO and IO-port UART resources.
    // Expected: High MMIO addresses, register widths, IRQs, backends, and
    //       independent transport policies retain their exact values.
    #[test]
    fn custom_ports_preserve_address_and_transport_policy() {
        let mmio = Serial16550DeviceHandle {
            base: MmioOrIoPort::Mmio(0x1_0000_1ff0),
            register_width: 4,
            irq: 0x1_0004,
            io: Resource::new(First),
            wait_for_rts: true,
            debugger_mode: false,
        };
        let (bytes, resources) = mesh::Message::new(mmio).serialize();
        let restored: Serial16550DeviceHandle = mesh::Message::serialized(&bytes, resources)
            .parse()
            .unwrap();
        assert!(matches!(restored.base, MmioOrIoPort::Mmio(0x1_0000_1ff0)));
        assert_eq!(restored.register_width, 4);
        assert_eq!(restored.irq, 0x1_0004);
        assert_eq!(restored.io.id(), "test-first");
        assert!(restored.wait_for_rts);
        assert!(!restored.debugger_mode);

        let io_port = Serial16550DeviceHandle {
            base: MmioOrIoPort::IoPort(0x3f0),
            register_width: 2,
            irq: 9,
            io: Resource::new(Second),
            wait_for_rts: false,
            debugger_mode: true,
        };
        let (bytes, resources) = mesh::Message::new(io_port).serialize();
        let restored: Serial16550DeviceHandle = mesh::Message::serialized(&bytes, resources)
            .parse()
            .unwrap();
        assert!(matches!(restored.base, MmioOrIoPort::IoPort(0x3f0)));
        assert_eq!(restored.register_width, 2);
        assert_eq!(restored.irq, 9);
        assert_eq!(restored.io.id(), "test-second");
        assert!(!restored.wait_for_rts);
        assert!(restored.debugger_mode);
    }
}
