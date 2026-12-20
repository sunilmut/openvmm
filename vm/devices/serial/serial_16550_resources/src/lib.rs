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

    const PC_COM1_PORT: u16 = 0x3f8;
    const PC_COM2_PORT: u16 = 0x2f8;
    const PC_COM3_PORT: u16 = 0x3e8;
    const PC_COM4_PORT: u16 = 0x2e8;
    const PC_COM1_COM3_IRQ: u32 = 4;
    const PC_COM2_COM4_IRQ: u32 = 3;
    const BYTE_REGISTER_WIDTH: u8 = 1;
    const WORD_REGISTER_WIDTH: u8 = 2;
    const DWORD_REGISTER_WIDTH: u8 = 4;
    const CUSTOM_MMIO_BASE: u64 = 0x1_0000_1ff0;
    const CUSTOM_MMIO_IRQ: u32 = 0x1_0004;
    const CUSTOM_IO_PORT: u16 = 0x3f0;
    const CUSTOM_IO_IRQ: u32 = 9;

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

    fn roundtrip_handle(handle: Serial16550DeviceHandle) -> Serial16550DeviceHandle {
        let (bytes, resources) = mesh::Message::new(handle).serialize();
        mesh::Message::serialized(&bytes, resources)
            .parse()
            .unwrap()
    }

    // Test: Build and serialize four standard PC UARTs with distinct backends.
    // Expected: Each backend stays paired with its standard COM port and IRQ,
    //           preserving byte-wide registers and default transport flags.
    #[test]
    fn standard_pc_ports_keep_backend_and_interrupt_pairings() {
        let handles = Serial16550DeviceHandle::com_ports([
            Resource::new(First),
            Resource::new(Second),
            Resource::new(Third),
            Resource::new(Fourth),
        ]);
        for (handle, (port, irq, backend)) in handles.into_iter().zip([
            (PC_COM1_PORT, PC_COM1_COM3_IRQ, First::ID),
            (PC_COM2_PORT, PC_COM2_COM4_IRQ, Second::ID),
            (PC_COM3_PORT, PC_COM1_COM3_IRQ, Third::ID),
            (PC_COM4_PORT, PC_COM2_COM4_IRQ, Fourth::ID),
        ]) {
            let handle = roundtrip_handle(handle);
            assert!(matches!(handle.base, MmioOrIoPort::IoPort(value) if value == port));
            assert_eq!(handle.irq, irq);
            assert_eq!(handle.io.id(), backend);
            assert_eq!(handle.register_width, BYTE_REGISTER_WIDTH);
            assert!(!handle.wait_for_rts);
            assert!(!handle.debugger_mode);
        }
    }

    // Test: Serialize a custom high-MMIO UART handle with RTS gating enabled.
    // Expected: The high MMIO base, 32-bit width, extended IRQ, backend ID,
    //           and independent transport flags survive mesh roundtrip.
    #[test]
    fn custom_mmio_port_preserves_address_and_transport_policy() {
        let restored = roundtrip_handle(Serial16550DeviceHandle {
            base: MmioOrIoPort::Mmio(CUSTOM_MMIO_BASE),
            register_width: DWORD_REGISTER_WIDTH,
            irq: CUSTOM_MMIO_IRQ,
            io: Resource::new(First),
            wait_for_rts: true,
            debugger_mode: false,
        });
        assert!(matches!(
            restored.base,
            MmioOrIoPort::Mmio(CUSTOM_MMIO_BASE)
        ));
        assert_eq!(restored.register_width, DWORD_REGISTER_WIDTH);
        assert_eq!(restored.irq, CUSTOM_MMIO_IRQ);
        assert_eq!(restored.io.id(), First::ID);
        assert!(restored.wait_for_rts);
        assert!(!restored.debugger_mode);
    }

    // Test: Serialize a custom IO-port UART handle in debugger mode.
    // Expected: The custom IO port, 16-bit width, IRQ, backend ID, and
    //           debugger-mode policy survive mesh roundtrip unchanged.
    #[test]
    fn custom_io_port_preserves_address_and_transport_policy() {
        let restored = roundtrip_handle(Serial16550DeviceHandle {
            base: MmioOrIoPort::IoPort(CUSTOM_IO_PORT),
            register_width: WORD_REGISTER_WIDTH,
            irq: CUSTOM_IO_IRQ,
            io: Resource::new(Second),
            wait_for_rts: false,
            debugger_mode: true,
        });
        assert!(matches!(
            restored.base,
            MmioOrIoPort::IoPort(CUSTOM_IO_PORT)
        ));
        assert_eq!(restored.register_width, WORD_REGISTER_WIDTH);
        assert_eq!(restored.irq, CUSTOM_IO_IRQ);
        assert_eq!(restored.io.id(), Second::ID);
        assert!(!restored.wait_for_rts);
        assert!(restored.debugger_mode);
    }
}
