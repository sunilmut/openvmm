// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Adapter configuration for one OpenVMM worker.
//!
//! This module turns untrusted input into a launch plan. It has three jobs:
//!
//! - Define the host-controlled launch policy ([`HostLaunchParams`]) and the
//!   validated VM description ([`WorkerConfig`]).
//! - Build a [`WorkerConfig`] from a Windows HCS `ComputeSystem` JSON document
//!   ([`crate::hcs_schema`]) with [`WorkerConfig::from_hcs_json`]. Every value
//!   that reaches a file name, pipe name, or command line is validated here.
//! - Translate a [`WorkerConfig`] into the
//!   `openvmm_ttrpc_vmservice::CreateVmRequest` that the worker receives over
//!   TTRPC with [`WorkerConfig::to_create_vm_request`].

use crate::context::AdapterContext;
use crate::hcs_schema;
use crate::trace::VmTrace;
use crate::win32;
use crate::worker::WorkerEventCallback;
use guid::Guid;
use openvmm_ttrpc_vmservice as vmservice;
use std::collections::BTreeMap;
use std::collections::HashSet;
use std::io;
use std::num::ParseIntError;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use thiserror::Error;

/// Length of a GUID string without braces.
const PLAIN_GUID_LEN: usize = 36;
/// Most synthetic NICs accepted from one HCS document.
const MAX_NIC_COUNT: usize = 64;
/// Most FlexIOV devices accepted from one HCS document.
const MAX_FLEXIOV_COUNT: usize = 16;
/// Most SCSI disks accepted from one HCS document: one per 8-bit LUN, because
/// the OpenVMM server attaches every disk to one controller.
const MAX_SCSI_DISKS: usize = u8::MAX as usize + 1;

// Well-known Hyper-V UEFI Secure Boot template GUIDs (`Msvm_VirtualSystemSettingData`).
const SB_TEMPLATE_MICROSOFT_WINDOWS: Guid = guid::guid!("1734c6e8-3154-4dda-ba5f-a874cc483422");
const SB_TEMPLATE_MICROSOFT_UEFI_CA: Guid = guid::guid!("272e7447-90a4-4563-a4b9-8e4ab00526ce");
const SB_TEMPLATE_OPEN_SOURCE_SHIELDED_VM: Guid =
    guid::guid!("4292ae2b-ee2c-42b5-a969-dd8f8689f6f3");

/// Error from [`validate_vm_id`].
#[derive(Debug, Error)]
#[error("vmId must be a GUID without braces (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)")]
pub struct VmIdError;

/// Error from parsing a GUID string.
#[derive(Debug, Error)]
pub enum GuidError {
    /// The string is not a plain or braced GUID.
    #[error("invalid GUID string '{value}'")]
    Malformed {
        /// The rejected string.
        value: String,
        /// Why parsing failed.
        #[source]
        source: guid::ParseError,
    },
    /// The GUID is all-zero where a real ID is required.
    #[error("GUID must not be all-zero")]
    Zero,
}

/// Error from [`MacAddress::parse`].
#[derive(Debug, Error)]
pub enum MacAddressError {
    /// The address has the wrong length.
    #[error("MAC address must be 12 hex characters or 17 characters (XX-XX-XX-XX-XX-XX)")]
    Length,
    /// The address contains a non-ASCII character.
    #[error("MAC address must contain only ASCII characters")]
    NonAscii,
    /// The first separator is not `-` or `:`.
    #[error("MAC address separator must be '-' or ':'")]
    Separator,
    /// A later separator differs from the first one.
    #[error("MAC address mixes separators at position {0}")]
    MixedSeparators(usize),
    /// An octet is not two hex digits.
    #[error("MAC address contains non-hex byte '{0}'")]
    NonHex(String),
    /// The address is all-zero or broadcast.
    #[error("MAC address must not be all-zero or broadcast")]
    Reserved,
}

/// Error from [`ScsiDiskConfig::detect_disk_type`].
#[derive(Debug, Error)]
#[error("unsupported disk image extension {0:?} (expected .vhd or .vhdx)")]
pub struct UnsupportedDiskType(String);

/// Error from converting a raw value to [`KvpPool`].
#[derive(Debug, Error)]
#[error("invalid KvpPool value {0} (expected 0..=3)")]
pub struct InvalidKvpPool(pub u32);

/// Error from building or validating a [`WorkerConfig`].
#[derive(Debug, Error)]
pub enum ConfigError {
    /// The HCS document cannot be parsed.
    #[error(transparent)]
    HcsSchema(#[from] hcs_schema::HcsSchemaError),
    /// The VM ID is not usable in file, pipe, and socket names.
    #[error(transparent)]
    VmId(#[from] VmIdError),
    /// `Chipset.Uefi.SecureBootTemplateId` is not a GUID.
    #[error("invalid Chipset.Uefi.SecureBootTemplateId")]
    SecureBootTemplateId(#[source] GuidError),
    /// `Chipset.Uefi.SecureBootTemplateId` names an unknown template.
    #[error("unsupported UEFI SecureBootTemplateId '{0}'")]
    UnsupportedSecureBootTemplate(Guid),
    /// A SCSI attachment key is not a LUN number.
    #[error("invalid SCSI LUN key '{lun}' on controller '{controller}'")]
    ScsiLunKey {
        /// Controller key.
        controller: String,
        /// Attachment key.
        lun: String,
        /// Parse failure.
        #[source]
        source: ParseIntError,
    },
    /// No free SCSI controller index is left.
    #[error("too many SCSI controllers")]
    TooManyScsiControllers,
    /// The document has more disks than the limit.
    #[error("SCSI disk count exceeds maximum supported ({MAX_SCSI_DISKS})")]
    TooManyScsiDisks,
    /// The document has more NICs than the limit.
    #[error("NIC count exceeds maximum supported ({MAX_NIC_COUNT})")]
    TooManyNics,
    /// A network adapter GUID field is malformed.
    #[error("invalid NetworkAdapters['{key}'].{field}")]
    NicGuid {
        /// Adapter key.
        key: String,
        /// Field name.
        field: &'static str,
        /// Parse failure.
        #[source]
        source: GuidError,
    },
    /// A connected network adapter has no MAC address.
    #[error("NetworkAdapters['{0}'] is connected but missing MacAddress")]
    NicMissingMac(String),
    /// A network adapter MAC address is malformed.
    #[error("invalid NetworkAdapters['{key}'].MacAddress")]
    NicMac {
        /// Adapter key.
        key: String,
        /// Parse failure.
        #[source]
        source: MacAddressError,
    },
    /// `openvmm_path` is empty.
    #[error("openVmmPath must not be empty")]
    EmptyOpenVmmPath,
    /// `openvmm_path` is relative.
    #[error("openVmmPath must be absolute")]
    RelativeOpenVmmPath,
    /// `firmware_path` is empty.
    #[error("firmwarePath must not be empty")]
    EmptyFirmwarePath,
    /// `firmware_path` is relative.
    #[error("firmwarePath must be absolute")]
    RelativeFirmwarePath,
    /// `firmware_path` is not UTF-8.
    #[error("firmwarePath is not valid UTF-8")]
    FirmwarePathNotUtf8,
    /// The guest RAM backing file path is not UTF-8.
    #[error("memory_backing_file is not valid UTF-8")]
    MemoryBackingFileNotUtf8,
    /// `restore_from_dir` is not UTF-8.
    #[error("restoreDirectory is not valid UTF-8")]
    RestoreDirNotUtf8,
    /// `log_directory` is empty.
    #[error("logDirectory must not be empty")]
    EmptyLogDirectory,
    /// `log_directory` is relative.
    #[error("logDirectory must be absolute")]
    RelativeLogDirectory,
    /// `log_directory` is not UTF-8.
    #[error("logDirectory must be valid UTF-8")]
    LogDirectoryNotUtf8,
    /// `log_directory` contains a comma.
    #[error("logDirectory must not contain ','")]
    LogDirectoryComma,
    /// `com1_pipe_path` is not a valid named pipe path.
    #[error("invalid COM1 pipe path (ComPorts['0'].NamedPipe)")]
    Com1Pipe(#[source] io::Error),
    /// `com2_pipe_path` is not a valid named pipe path.
    #[error("invalid COM2 pipe path (ComPorts['1'].NamedPipe)")]
    Com2Pipe(#[source] io::Error),
    /// `ComputeTopology.Memory.SizeInMB` is missing or zero.
    #[error("ComputeTopology.Memory.SizeInMB must be greater than zero")]
    ZeroMemory,
    /// `ComputeTopology.Processor.Count` is missing or zero.
    #[error("ComputeTopology.Processor.Count must be greater than zero")]
    ZeroProcessors,
    /// A SCSI disk image has an unsupported extension.
    #[error("invalid SCSI disk path at controller={controller} lun={lun}")]
    ScsiDiskType {
        /// Controller index.
        controller: u32,
        /// Logical unit number.
        lun: u32,
        /// Detection failure.
        #[source]
        source: UnsupportedDiskType,
    },
    /// A SCSI disk path is not UTF-8.
    #[error("scsi_disks[{idx}].host_path is not valid UTF-8")]
    ScsiDiskPathNotUtf8 {
        /// Disk index.
        idx: usize,
    },
    /// A SCSI disk path is relative.
    #[error("scsi_disks[{idx}].host_path must be absolute")]
    RelativeScsiDiskPath {
        /// Disk index.
        idx: usize,
    },
    /// A SCSI disk is on a controller other than 0.
    #[error(
        "SCSI disk at controller={controller} lun={lun} is not supported \
         (OpenVMM has one SCSI controller)"
    )]
    UnsupportedScsiController {
        /// Controller index.
        controller: u32,
        /// Logical unit number.
        lun: u32,
    },
    /// A SCSI LUN does not fit the server's 8-bit LUN.
    #[error("SCSI LUN {lun} at controller={controller} exceeds {max}", max = u8::MAX)]
    ScsiLunOutOfRange {
        /// Controller index.
        controller: u32,
        /// Logical unit number.
        lun: u32,
    },
    /// Two SCSI disks use the same LUN.
    #[error("duplicate SCSI LUN {lun} at controller={controller}")]
    DuplicateScsiLun {
        /// Controller index of the later disk.
        controller: u32,
        /// Logical unit number.
        lun: u32,
    },
    /// A NIC GUID is all-zero.
    #[error("nics[{idx}].{field} must not be all-zero GUID")]
    ZeroNicGuid {
        /// NIC index.
        idx: usize,
        /// Field name.
        field: &'static str,
    },
    /// Two NICs use the same instance ID.
    #[error("duplicate nics[{idx}].nic_id '{nic_id}'")]
    DuplicateNicId {
        /// NIC index.
        idx: usize,
        /// Repeated ID.
        nic_id: Guid,
    },
    /// Two NICs use the same VMSwitch port.
    #[error("duplicate VMSwitch port ({switch_id}, {port_id}) at nics[{idx}]")]
    DuplicateSwitchPort {
        /// NIC index.
        idx: usize,
        /// VMSwitch GUID.
        switch_id: Guid,
        /// Port GUID.
        port_id: Guid,
    },
    /// A FlexIOV device key or `EmulatorId` is not a valid GUID.
    #[error("invalid FlexibleIov '{key}' {field}")]
    FlexIovGuid {
        /// Device key in `Devices.FlexibleIov`.
        key: String,
        /// Field name.
        field: &'static str,
        /// Why parsing failed.
        #[source]
        source: GuidError,
    },
    /// A FlexIOV device asks for an out-of-process emulator.
    #[error("FlexibleIov '{key}' HostingModel '{model}' is not supported (expected Internal)")]
    UnsupportedFlexIovHostingModel {
        /// Device key in `Devices.FlexibleIov`.
        key: String,
        /// Requested hosting model.
        model: String,
    },
    /// A FlexIOV emulator has no usable machine-wide COM registration.
    #[error("FlexibleIov '{key}' emulator {emulator_id} is not registered")]
    FlexIovEmulatorNotRegistered {
        /// Device key in `Devices.FlexibleIov`.
        key: String,
        /// Emulator class ID.
        emulator_id: Guid,
        /// Why the lookup failed.
        #[source]
        source: io::Error,
    },
    /// A FlexIOV emulator is registered with a relative or non-UTF-8 path.
    #[error("FlexibleIov '{key}' emulator DLL path must be an absolute UTF-8 path")]
    FlexIovDllPath {
        /// Device key in `Devices.FlexibleIov`.
        key: String,
    },
    /// The HCS document has more FlexIOV devices than supported.
    #[error("too many FlexibleIov devices (max {MAX_FLEXIOV_COUNT})")]
    TooManyFlexIovDevices,
    /// A FlexIOV device asks for a VTL other than 0 or 2.
    #[error("FlexibleIov '{key}' TargetVtl {vtl} is not supported (expected 0 or 2)")]
    UnsupportedFlexIovTargetVtl {
        /// Device key in `Devices.FlexibleIov`.
        key: String,
        /// Requested VTL.
        vtl: u8,
    },
    /// A FlexIOV device targets VTL2, but the VM does not run OpenHCL.
    #[error("FlexibleIov '{key}' TargetVtl 2 requires OpenHCL")]
    FlexIovVtl2WithoutOpenhcl {
        /// Device key in `Devices.FlexibleIov`.
        key: String,
    },
    /// An OpenHCL VM has no IGVM file.
    #[error("OpenHCL requires Chipset.FirmwareFile.File")]
    MissingOpenhclFirmwareFile,
    /// A custom firmware file is set, but the VM does not run OpenHCL.
    #[error("Chipset.FirmwareFile is only supported with OpenHCL")]
    FirmwareFileWithoutOpenhcl,
    /// The OpenHCL IGVM path is relative or not UTF-8.
    #[error("OpenHCL firmware file must be an absolute UTF-8 path")]
    OpenhclFirmwarePath,
    /// The OpenHCL firmware command line is not UTF-8.
    #[error("Chipset.FirmwareFile.Parameters must be UTF-8")]
    FirmwareParametersNotUtf8,
    /// A base64 field does not decode.
    #[error("{field} is not valid base64")]
    InvalidBase64 {
        /// Field name.
        field: &'static str,
        /// Why decoding failed.
        #[source]
        source: base64::DecodeError,
    },
    /// OpenHCL is combined with guest isolation.
    #[error("OpenHCL with IsolationType '{0}' is not supported")]
    UnsupportedOpenhclIsolation(String),
    /// OpenHCL is combined with UEFI Secure Boot.
    #[error("OpenHCL with UEFI Secure Boot is not supported")]
    OpenhclSecureBoot,
    /// `Devices.VMBus.MessageRedirection` has an unknown value.
    #[error("unsupported VMBus MessageRedirection '{0}'")]
    UnsupportedMessageRedirection(String),
    /// VMBus redirection is requested, but the VM does not run OpenHCL.
    #[error("VMBus MessageRedirection RedirectToVtl2 requires OpenHCL")]
    MessageRedirectionWithoutOpenhcl,
}

/// Validates that `vm_id` is a GUID without braces.
///
/// The ID becomes part of socket, pipe, and log file names. A plain GUID
/// holds only hex digits and `-`, so it cannot traverse outside
/// `log_directory`.
fn validate_vm_id(vm_id: &str) -> Result<(), VmIdError> {
    // The length check rejects the braced form, which `Guid` also parses.
    if vm_id.len() != PLAIN_GUID_LEN || vm_id.parse::<Guid>().is_err() {
        return Err(VmIdError);
    }
    Ok(())
}

/// How `openvmm.exe` opens a COM port's named pipe.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub enum SerialPipeRole {
    /// Create the named pipe as a server.
    #[default]
    Server,
    /// Connect as a client to an existing named pipe server.
    Client,
}

/// How `openvmm.exe` opens the named pipe of each COM port.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub struct SerialPipeRoles {
    /// The role for COM1.
    pub com1: SerialPipeRole,
    /// The role for COM2.
    pub com2: SerialPipeRole,
}

/// Win32 named-pipe connection mode for COM1 and COM2.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub enum SerialPipeMode {
    /// Match Hyper-V's `CreateSerialNamedPipe`: connect as a client when the
    /// named pipe already exists (for example, when a host agent listens on
    /// it), otherwise create the named pipe server atomically with an SDDL.
    #[default]
    Auto,
    /// Always create the named pipe as a server (`FILE_CREATE` + atomic SDDL).
    ServerOnly,
    /// Always connect as a client to an already-existing named pipe server.
    ClientOnly,
}

/// UEFI Secure Boot initial variable template.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub enum SecureBootTemplate {
    /// Do not pre-populate Secure Boot variables.
    #[default]
    None,
    /// Populate the Microsoft Windows certificate database (`PK`/`KEK`/`db`/`dbx`).
    MicrosoftWindows,
    /// Populate the Microsoft UEFI Certificate Authority database.
    MicrosoftUefiCertificateAuthority,
}

/// Guest power operation sent through the Hyper-V Shutdown Integration Component.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum GuestPowerOp {
    /// Cooperative guest OS power-off (`OPERATION_POWER_OFF`).
    PowerOff,
    /// Cooperative guest OS reboot (`OPERATION_REBOOT`).
    Reboot,
    /// Cooperative guest OS hibernate (`OPERATION_HIBERNATE`).
    Hibernate,
}

/// KVP pool selector matching Hyper-V `IC_KVP_EXCHANGE_POOL`.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum KvpPool {
    /// Host-to-guest external pool (`ICKvpExchangePoolExternal = 0`).
    External,
    /// Guest-to-host pool (`ICKvpExchangePoolGuest = 1`).
    Guest,
    /// Guest intrinsic/auto pool (`ICKvpExchangePoolAuto = 2`).
    Auto,
    /// Host intrinsic/auto-external pool (`ICKvpExchangePoolAutoExternal = 3`).
    AutoExternal,
}

impl TryFrom<u32> for KvpPool {
    type Error = InvalidKvpPool;

    fn try_from(raw: u32) -> Result<Self, Self::Error> {
        match raw {
            0 => Ok(Self::External),
            1 => Ok(Self::Guest),
            2 => Ok(Self::Auto),
            3 => Ok(Self::AutoExternal),
            other => Err(InvalidKvpPool(other)),
        }
    }
}

impl From<KvpPool> for vmservice::KvpPool {
    fn from(pool: KvpPool) -> Self {
        match pool {
            KvpPool::External => Self::External,
            KvpPool::Guest => Self::Guest,
            KvpPool::Auto => Self::Auto,
            KvpPool::AutoExternal => Self::AutoExternal,
        }
    }
}

/// Host-controlled worker launch policy and OS handles passed separately from
/// VM configuration JSON.
pub struct HostLaunchParams {
    /// VM identifier string (plain GUID without braces).
    pub vm_id: String,
    /// Absolute host path to `openvmm.exe`, chosen by the host.
    pub openvmm_path: PathBuf,
    /// Absolute host path to UEFI firmware (`MSVM.fd`), chosen by the host.
    pub firmware_path: PathBuf,
    /// Directory where worker sockets and logs are written.
    pub log_directory: PathBuf,
    /// Named-pipe server/client negotiation mode for COM1 and COM2.
    pub serial_pipe_mode: SerialPipeMode,
    /// Optional per-VM Windows access token (e.g., Hyper-V's
    /// `NT VIRTUAL MACHINE\<VM-GUID>` token) used to launch `openvmm.exe` via
    /// `CreateProcessAsUserW`.
    pub worker_process_token: Option<OwnedHandle>,
    /// Optional directory containing a previously saved OpenVMM snapshot.
    pub restore_from_dir: Option<PathBuf>,
}

/// Validated SCSI disk attachment.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ScsiDiskConfig {
    /// SCSI controller index (`0`, `1`, ...).
    pub controller: u32,
    /// Logical unit number on `controller`.
    pub lun: u32,
    /// Full host path to `.vhd` or `.vhdx` image.
    pub host_path: PathBuf,
    /// Image type, detected from the `host_path` extension.
    pub disk_type: vmservice::DiskType,
    /// Whether the disk is exposed read-only.
    pub read_only: bool,
}

/// Synthetic VMBus NIC attached to a Hyper-V VMSwitch DirectIO port.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct NicConfig {
    /// VMBus channel instance GUID.
    pub nic_id: Guid,
    /// Validated MAC address.
    pub mac_address: MacAddress,
    /// Hyper-V VMSwitch GUID.
    pub switch_id: Guid,
    /// Hyper-V VMSwitch DIO port GUID (created and held by the adapter for the VM lifetime).
    pub port_id: Guid,
}

/// PCI device emulated by an in-process FlexIOV user mode emulator (UMED)
/// and exposed to the guest over VPCI.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct FlexIovDeviceConfig {
    /// Guest-visible VPCI instance ID.
    pub instance_id: Guid,
    /// Emulator COM class ID.
    pub emulator_id: Guid,
    /// Absolute path to the emulator DLL, from its COM registration.
    pub dll_path: PathBuf,
    /// Emulator-specific configuration strings.
    pub configuration: Vec<String>,
    /// VTL the device is exposed to.
    pub target_vtl: TargetVtl,
}

/// The VTL a device is exposed to.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum TargetVtl {
    /// The guest OS.
    Vtl0,
    /// The OpenHCL paravisor.
    Vtl2,
}

/// OpenHCL paravisor boot settings.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct OpenhclConfig {
    /// Absolute host path to the OpenHCL IGVM file.
    pub igvm_path: PathBuf,
    /// Paravisor command line.
    pub command_line: String,
    /// VTL2 settings passed to the paravisor unchanged. Empty means none.
    pub vtl2_settings: Vec<u8>,
    /// Whether VTL0 VMBus connections are redirected to VTL2.
    pub vmbus_redirect: bool,
}

/// Optional SMBIOS Type 1 (System Information) overrides from HCS `Chipset`.
///
/// A `None` field keeps the OpenVMM default for that string.
#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub struct SmbiosSystemConfig {
    /// System manufacturer.
    pub manufacturer: Option<String>,
    /// Product name.
    pub product_name: Option<String>,
    /// Product version.
    pub version: Option<String>,
    /// System serial number.
    pub serial_number: Option<String>,
    /// SKU number.
    pub sku_number: Option<String>,
    /// Product family.
    pub family: Option<String>,
    /// System UUID. Never the all-zero GUID.
    pub uuid: Option<Guid>,
}

/// Validated configuration for launching an OpenVMM worker and creating its VM.
pub struct WorkerConfig {
    /// VM identity and its TraceLogging registration.
    pub trace: Arc<VmTrace>,
    /// Full host path to `openvmm.exe`.
    pub openvmm_path: PathBuf,
    /// Full host path to UEFI firmware (`MSVM.fd`).
    pub firmware_path: PathBuf,
    /// SCSI disk attachments (sorted deterministically by `(controller, lun)`).
    pub scsi_disks: Vec<ScsiDiskConfig>,
    /// Optional COM1 Win32 named pipe path (`\\.\pipe\...`).
    pub com1_pipe_path: Option<PathBuf>,
    /// Optional COM2 Win32 named pipe path (`\\.\pipe\...`).
    pub com2_pipe_path: Option<PathBuf>,
    /// Named-pipe server/client negotiation mode for COM1 and COM2.
    pub serial_pipe_mode: SerialPipeMode,
    /// Directory where worker sockets and logs are written.
    pub log_directory: PathBuf,
    /// Guest RAM in MiB.
    pub memory_mb: u64,
    /// Guest virtual processor count.
    pub processor_count: u32,
    /// Whether UEFI Secure Boot enforcement is enabled.
    pub secure_boot_enabled: bool,
    /// UEFI Secure Boot initial variable template.
    pub secure_boot_template: SecureBootTemplate,
    /// When `true`, guest reset halts the VM instead of rebooting.
    pub stop_on_reset: bool,
    /// Optional SMBIOS Type 1 identity overrides.
    pub smbios_system: Option<SmbiosSystemConfig>,
    /// Synthetic VMBus NICs attached to Hyper-V VMSwitch DIO ports.
    pub nics: Vec<NicConfig>,
    /// FlexIOV UMED devices exposed over VPCI.
    pub flexiov_devices: Vec<FlexIovDeviceConfig>,
    /// OpenHCL paravisor settings. When set, the VM boots the OpenHCL IGVM
    /// file instead of `firmware_path`.
    pub openhcl: Option<OpenhclConfig>,
    /// Optional default Hyper-V socket bind SDDL for this VM.
    pub hvsocket_bind_sddl: Option<String>,
    /// Optional default Hyper-V socket connect SDDL for this VM.
    pub hvsocket_connect_sddl: Option<String>,
    /// Optional per-VM Windows access token used to launch `openvmm.exe`.
    pub worker_process_token: Option<OwnedHandle>,
    /// Optional callback for unsolicited worker events (guest halt, worker
    /// exit). [`Self::from_hcs_json`] leaves it unset; the caller sets it so
    /// that the callback can share [`Self::trace`].
    pub on_event: Option<WorkerEventCallback>,
    /// Optional snapshot directory to restore from via `RestoreVM`.
    pub restore_from_dir: Option<PathBuf>,
}

/// Trims `value` and treats an empty result as missing.
fn trimmed(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

/// Keeps `value` only when it is not an empty string.
fn non_empty_string(value: Option<String>) -> Option<String> {
    value.filter(|s| !s.is_empty())
}

/// Reads the guest memory size in MiB and the processor count.
///
/// There are no defaults. As in HCS, a missing value reads as `0`, which
/// [`WorkerConfig::validate`] rejects, just as vmwp rejects such a VM.
fn topology_from_hcs(topology: Option<&hcs_schema::HcsComputeTopology>) -> (u64, u32) {
    let memory_mb = topology
        .and_then(|t| t.memory.as_ref())
        .and_then(|m| m.size_in_mb)
        .unwrap_or(0);
    let processor_count = topology
        .and_then(|t| t.processor.as_ref())
        .and_then(|p| p.count)
        .unwrap_or(0);

    (memory_mb, processor_count)
}

impl SecureBootTemplate {
    /// Maps `Chipset.Uefi.SecureBootTemplateId` to the Secure Boot setting.
    ///
    /// A missing, empty, or all-zero ID turns Secure Boot off. An unknown ID
    /// is an error, so a VM never starts with a weaker policy than the host
    /// asked for.
    fn from_chipset(chipset: Option<&hcs_schema::HcsChipset>) -> Result<(bool, Self), ConfigError> {
        let template_id = chipset
            .and_then(|c| c.uefi.as_ref())
            .and_then(|u| u.secure_boot_template_id.as_deref());
        let Some(raw) = trimmed(template_id) else {
            return Ok((false, Self::None));
        };

        let parsed = parse_guid_allow_zero(raw).map_err(ConfigError::SecureBootTemplateId)?;
        if parsed == Guid::ZERO {
            Ok((false, Self::None))
        } else if parsed == SB_TEMPLATE_MICROSOFT_WINDOWS {
            Ok((true, Self::MicrosoftWindows))
        } else if parsed == SB_TEMPLATE_MICROSOFT_UEFI_CA
            || parsed == SB_TEMPLATE_OPEN_SOURCE_SHIELDED_VM
        {
            // OpenVMM has no Open Source Shielded VM template. That template
            // trusts the Microsoft UEFI CA, which signs the shims that Linux
            // guests boot through, so the UEFI CA template is the closest match.
            Ok((true, Self::MicrosoftUefiCertificateAuthority))
        } else {
            Err(ConfigError::UnsupportedSecureBootTemplate(parsed))
        }
    }
}

impl SmbiosSystemConfig {
    /// Collects the SMBIOS Type 1 overrides, or `None` when the chipset has
    /// none.
    ///
    /// A usable `SystemInformation` UUID or a non-empty serial number takes
    /// precedence over the older `BiosGUID` and `BiosSerialNumber` fields. An
    /// empty, all-zero, or malformed one does not hide them.
    fn from_chipset(trace: &VmTrace, chipset: hcs_schema::HcsChipset) -> Option<Self> {
        let sys = chipset.system_information.unwrap_or_default();
        let uuid = Self::parse_uuid(trace, sys.uuid.as_deref())
            .or_else(|| Self::parse_uuid(trace, chipset.bios_guid.as_deref()));
        let serial_number = non_empty_string(sys.serial_number)
            .or_else(|| non_empty_string(chipset.bios_serial_number));

        let cfg = Self {
            manufacturer: non_empty_string(sys.manufacturer),
            product_name: non_empty_string(sys.product_name),
            version: non_empty_string(sys.version),
            serial_number,
            sku_number: non_empty_string(sys.sku_number),
            family: non_empty_string(sys.family),
            uuid,
        };

        (!cfg.is_empty()).then_some(cfg)
    }

    /// Parses an SMBIOS UUID.
    ///
    /// A missing, empty, or all-zero value gives `None`. A malformed value
    /// also gives `None`, with a warning: the UUID only changes what the guest
    /// sees as its identity, so it does not justify failing the VM.
    fn parse_uuid(trace: &VmTrace, raw: Option<&str>) -> Option<Guid> {
        let raw = trimmed(raw)?;

        match parse_guid_allow_zero(raw) {
            Ok(guid) => Some(guid).filter(|&g| g != Guid::ZERO),
            Err(_) => {
                trace.warn("ignoring malformed SMBIOS system UUID");
                None
            }
        }
    }

    /// Returns `true` when no field is set, so no SMBIOS override is sent.
    fn is_empty(&self) -> bool {
        self.manufacturer.is_none()
            && self.product_name.is_none()
            && self.version.is_none()
            && self.serial_number.is_none()
            && self.sku_number.is_none()
            && self.family.is_none()
            && self.uuid.is_none()
    }
}

/// Reads the named pipe path of a COM port (`Devices.ComPorts[port]`). HCS
/// keys COM1 as `"0"` and COM2 as `"1"`.
fn com_pipe_from_hcs(devices: &hcs_schema::HcsDevices, port: &str) -> Option<PathBuf> {
    let pipe = devices.com_ports.get(port)?.named_pipe.as_deref();
    trimmed(pipe).map(PathBuf::from)
}

impl ScsiDiskConfig {
    /// Converts HCS SCSI controllers into disks sorted by `(controller, lun)`.
    ///
    /// A controller keyed by an index string keeps that index. A controller
    /// with any other key (such as a GUID) takes the lowest index that no
    /// numeric key claims, in key order.
    fn list_from_hcs(
        trace: &VmTrace,
        controllers: BTreeMap<String, hcs_schema::HcsScsiController>,
    ) -> Result<Vec<Self>, ConfigError> {
        let numeric_indexes: HashSet<u32> = controllers
            .keys()
            .filter_map(|key| key.parse().ok())
            .collect();
        let mut next_free_index = 0u32;
        let mut disks = Vec::new();

        for (ctrl_key, ctrl) in controllers {
            let controller = match ctrl_key.parse::<u32>() {
                Ok(index) => index,
                Err(_) => take_free_controller_index(&numeric_indexes, &mut next_free_index)?,
            };

            for (lun_key, attachment) in ctrl.attachments {
                let lun: u32 = lun_key.parse().map_err(|source| ConfigError::ScsiLunKey {
                    controller: ctrl_key.clone(),
                    lun: lun_key.clone(),
                    source,
                })?;
                let Some(disk) = Self::from_hcs(trace, controller, lun, attachment)? else {
                    continue;
                };

                if disks.len() >= MAX_SCSI_DISKS {
                    return Err(ConfigError::TooManyScsiDisks);
                }
                disks.push(disk);
            }
        }

        disks.sort_by_key(|d| (d.controller, d.lun));
        Ok(disks)
    }

    /// Converts one HCS SCSI attachment, or returns `None` when it is skipped.
    ///
    /// An attachment with no path is skipped silently. An attachment that is
    /// not a virtual disk (such as a DVD or ISO drive) is skipped with a
    /// warning, because the OpenVMM SCSI `DiskType` supports only VHD and VHDX
    /// images. A virtual disk whose path is not a `.vhd` or `.vhdx` image is
    /// an error.
    fn from_hcs(
        trace: &VmTrace,
        controller: u32,
        lun: u32,
        attachment: hcs_schema::HcsScsiAttachment,
    ) -> Result<Option<Self>, ConfigError> {
        let Some(path) = trimmed(attachment.path.as_deref()) else {
            return Ok(None);
        };

        if let Some(ty) = attachment.attachment_type.as_deref() {
            if !ty.eq_ignore_ascii_case("VirtualDisk") {
                trace.warn(format_args!(
                    "skipping unsupported HCS SCSI attachment type {ty} at {controller}:{lun}"
                ));
                return Ok(None);
            }
        }

        let host_path = PathBuf::from(path);
        let disk_type =
            Self::detect_disk_type(&host_path).map_err(|source| ConfigError::ScsiDiskType {
                controller,
                lun,
                source,
            })?;

        Ok(Some(Self {
            controller,
            lun,
            host_path,
            disk_type,
            read_only: attachment.read_only,
        }))
    }

    /// Detects the `vmservice::DiskType` from a supported disk image extension
    /// (`.vhd` or `.vhdx`), rejecting unsupported file types.
    fn detect_disk_type(path: &Path) -> Result<vmservice::DiskType, UnsupportedDiskType> {
        match path.extension().and_then(|ext| ext.to_str()) {
            Some(ext) if ext.eq_ignore_ascii_case("vhdx") => {
                Ok(vmservice::DiskType::ScsiDiskTypeVhdx)
            }
            Some(ext) if ext.eq_ignore_ascii_case("vhd") => {
                Ok(vmservice::DiskType::ScsiDiskTypeVhd1)
            }
            other => Err(UnsupportedDiskType(other.unwrap_or("<none>").to_owned())),
        }
    }
}

/// Returns the lowest controller index not in `used`, starting the search at
/// `*next_free_index`, and moves `*next_free_index` past the returned index.
fn take_free_controller_index(
    used: &HashSet<u32>,
    next_free_index: &mut u32,
) -> Result<u32, ConfigError> {
    while used.contains(next_free_index) {
        *next_free_index = next_free_index
            .checked_add(1)
            .ok_or(ConfigError::TooManyScsiControllers)?;
    }

    let assigned = *next_free_index;
    *next_free_index = assigned
        .checked_add(1)
        .ok_or(ConfigError::TooManyScsiControllers)?;
    Ok(assigned)
}

impl NicConfig {
    /// Converts the connected HCS network adapters into VMSwitch NICs.
    fn list_from_hcs(
        adapters: BTreeMap<String, hcs_schema::HcsNetworkAdapter>,
    ) -> Result<Vec<Self>, ConfigError> {
        let mut nics = Vec::new();

        for (key, adapter) in adapters {
            let Some(nic) = Self::from_hcs(&key, adapter)? else {
                continue;
            };

            if nics.len() >= MAX_NIC_COUNT {
                return Err(ConfigError::TooManyNics);
            }
            nics.push(nic);
        }

        Ok(nics)
    }

    /// Converts one HCS network adapter, or returns `None` when it is skipped.
    ///
    /// An adapter is skipped when it is explicitly disconnected, has no switch
    /// or port, or names an all-zero switch or port GUID. A connected adapter
    /// must carry a valid MAC address and instance ID.
    fn from_hcs(
        key: &str,
        adapter: hcs_schema::HcsNetworkAdapter,
    ) -> Result<Option<Self>, ConfigError> {
        if adapter.is_connected == Some(false) {
            return Ok(None);
        }
        let (Some(switch_raw), Some(port_raw)) = (
            trimmed(adapter.switch_id.as_deref()),
            trimmed(adapter.port_id.as_deref()),
        ) else {
            return Ok(None);
        };

        let nic_guid = |field: &'static str, source: GuidError| ConfigError::NicGuid {
            key: key.to_owned(),
            field,
            source,
        };
        let switch_id = parse_guid_allow_zero(switch_raw).map_err(|e| nic_guid("SwitchId", e))?;
        let port_id = parse_guid_allow_zero(port_raw).map_err(|e| nic_guid("PortId", e))?;
        if switch_id == Guid::ZERO || port_id == Guid::ZERO {
            return Ok(None);
        }

        let Some(mac_raw) = trimmed(adapter.mac_address.as_deref()) else {
            return Err(ConfigError::NicMissingMac(key.to_owned()));
        };
        let mac_address = MacAddress::parse(mac_raw).map_err(|source| ConfigError::NicMac {
            key: key.to_owned(),
            source,
        })?;

        // `InstanceId` is optional; the adapter key is the fallback.
        let nic_id_raw = trimmed(adapter.instance_id.as_deref()).unwrap_or(key);
        let nic_id = parse_non_zero_guid(nic_id_raw).map_err(|e| nic_guid("InstanceId", e))?;

        Ok(Some(Self {
            nic_id,
            mac_address,
            switch_id,
            port_id,
        }))
    }
}

impl FlexIovDeviceConfig {
    /// Converts the HCS FlexIOV devices, finding each emulator DLL with
    /// `resolve_dll`.
    ///
    /// Only in-process (`Internal`) emulators are supported, because
    /// `openvmm.exe` loads the emulator itself.
    fn list_from_hcs(
        devices: BTreeMap<String, hcs_schema::HcsFlexibleIoDevice>,
        resolve_dll: impl Fn(&Guid) -> io::Result<PathBuf>,
    ) -> Result<Vec<Self>, ConfigError> {
        if devices.len() > MAX_FLEXIOV_COUNT {
            return Err(ConfigError::TooManyFlexIovDevices);
        }

        devices
            .into_iter()
            .map(|(key, device)| {
                let flexiov_guid =
                    |field: &'static str, source: GuidError| ConfigError::FlexIovGuid {
                        key: key.clone(),
                        field,
                        source,
                    };
                let instance_id =
                    parse_non_zero_guid(key.trim()).map_err(|e| flexiov_guid("key", e))?;
                let emulator_id =
                    parse_non_zero_guid(trimmed(device.emulator_id.as_deref()).unwrap_or_default())
                        .map_err(|e| flexiov_guid("EmulatorId", e))?;
                if let Some(model) = trimmed(device.hosting_model.as_deref()) {
                    if !model.eq_ignore_ascii_case("Internal") {
                        return Err(ConfigError::UnsupportedFlexIovHostingModel {
                            key,
                            model: model.to_owned(),
                        });
                    }
                }
                let dll_path = resolve_dll(&emulator_id).map_err(|source| {
                    ConfigError::FlexIovEmulatorNotRegistered {
                        key: key.clone(),
                        emulator_id,
                        source,
                    }
                })?;
                if !dll_path.is_absolute() || dll_path.to_str().is_none() {
                    return Err(ConfigError::FlexIovDllPath { key });
                }
                let target_vtl = match device.target_vtl.unwrap_or(0) {
                    0 => TargetVtl::Vtl0,
                    2 => TargetVtl::Vtl2,
                    vtl => return Err(ConfigError::UnsupportedFlexIovTargetVtl { key, vtl }),
                };

                Ok(Self {
                    instance_id,
                    emulator_id,
                    dll_path,
                    configuration: device.configuration,
                    target_vtl,
                })
            })
            .collect()
    }
}

impl OpenhclConfig {
    /// Builds the OpenHCL settings, or `None` when the VM does not run
    /// OpenHCL.
    ///
    /// OpenHCL is selected by `SecuritySettings.Isolation.IsOpenHCL` or
    /// `HclEnabled`, and its IGVM file comes from `Chipset.FirmwareFile`.
    /// OpenVMM does not isolate OpenHCL VMs, so an isolation type other than
    /// `Disabled` or `GuestStateOnly` is rejected.
    fn from_hcs(
        firmware_file: Option<hcs_schema::HcsFirmwareFile>,
        security: Option<hcs_schema::HcsSecuritySettings>,
        vm_bus: Option<hcs_schema::HcsVmBus>,
    ) -> Result<Option<Self>, ConfigError> {
        let isolation = security.and_then(|s| s.isolation).unwrap_or_default();
        let vmbus_redirect = match trimmed(
            vm_bus
                .as_ref()
                .and_then(|v| v.message_redirection.as_deref()),
        ) {
            None => false,
            Some(v) if v.eq_ignore_ascii_case("None") => false,
            Some(v) if v.eq_ignore_ascii_case("RedirectToVtl2") => true,
            Some(v) => return Err(ConfigError::UnsupportedMessageRedirection(v.to_owned())),
        };

        if isolation.is_open_hcl != Some(true) && isolation.hcl_enabled != Some(true) {
            if firmware_file.is_some() {
                return Err(ConfigError::FirmwareFileWithoutOpenhcl);
            }
            if vmbus_redirect {
                return Err(ConfigError::MessageRedirectionWithoutOpenhcl);
            }
            return Ok(None);
        }

        if let Some(isolation_type) = trimmed(isolation.isolation_type.as_deref()) {
            if !isolation_type.eq_ignore_ascii_case("Disabled")
                && !isolation_type.eq_ignore_ascii_case("GuestStateOnly")
            {
                return Err(ConfigError::UnsupportedOpenhclIsolation(
                    isolation_type.to_owned(),
                ));
            }
        }

        let firmware_file = firmware_file.unwrap_or_default();
        let igvm_path = trimmed(firmware_file.file.as_deref())
            .ok_or(ConfigError::MissingOpenhclFirmwareFile)?
            .into();
        let parameters = decode_base64(
            "Chipset.FirmwareFile.Parameters",
            firmware_file.parameters.as_deref(),
        )?;
        let command_line = String::from_utf8(parameters)
            .map_err(|_| ConfigError::FirmwareParametersNotUtf8)?
            .trim_end_matches('\0')
            .to_owned();
        let vtl2_settings = decode_base64(
            "SecuritySettings.Isolation.Vtl2Settings",
            isolation.vtl2_settings.as_deref(),
        )?;

        Ok(Some(Self {
            igvm_path,
            command_line,
            vtl2_settings,
            vmbus_redirect,
        }))
    }
}

/// Decodes an optional standard base64 field. A missing field is empty.
fn decode_base64(field: &'static str, value: Option<&str>) -> Result<Vec<u8>, ConfigError> {
    use base64::Engine;

    base64::engine::general_purpose::STANDARD
        .decode(value.unwrap_or_default().trim())
        .map_err(|source| ConfigError::InvalidBase64 { field, source })
}

impl WorkerConfig {
    /// Builds a validated [`WorkerConfig`] by combining host-controlled launch
    /// parameters with a UTF-8 Windows HCS `ComputeSystem` JSON document. The
    /// worker traces to `context`.
    pub fn from_hcs_json(
        context: &Arc<AdapterContext>,
        host: HostLaunchParams,
        hcs_json: &[u8],
    ) -> Result<Self, ConfigError> {
        let vm = hcs_schema::parse_hcs_virtual_machine(hcs_json)?;
        let config = Self::from_host_and_vm(context, host, vm)?;
        config.validate()?;
        Ok(config)
    }

    /// Combines the host launch parameters with the parsed VM description.
    ///
    /// The result is not validated yet; the caller must call [`Self::validate`].
    fn from_host_and_vm(
        context: &Arc<AdapterContext>,
        host: HostLaunchParams,
        vm: hcs_schema::HcsVirtualMachine,
    ) -> Result<Self, ConfigError> {
        let (memory_mb, processor_count) = topology_from_hcs(vm.compute_topology.as_ref());
        let (secure_boot_enabled, secure_boot_template) =
            SecureBootTemplate::from_chipset(vm.chipset.as_ref())?;
        validate_vm_id(&host.vm_id)?;
        let trace = Arc::new(VmTrace::new(context.clone(), host.vm_id));
        let mut chipset = vm.chipset;
        let firmware_file = chipset.as_mut().and_then(|c| c.firmware_file.take());
        let smbios_system =
            chipset.and_then(|chipset| SmbiosSystemConfig::from_chipset(&trace, chipset));

        // `Devices` is optional in HCS; a missing object means no devices.
        let mut devices = vm.devices.unwrap_or_default();
        let openhcl =
            OpenhclConfig::from_hcs(firmware_file, vm.security_settings, devices.vm_bus.take())?;
        if openhcl.is_some() && secure_boot_enabled {
            return Err(ConfigError::OpenhclSecureBoot);
        }
        let com1_pipe_path = com_pipe_from_hcs(&devices, "0");
        let com2_pipe_path = com_pipe_from_hcs(&devices, "1");
        let scsi_disks = ScsiDiskConfig::list_from_hcs(&trace, devices.scsi)?;
        let nics = NicConfig::list_from_hcs(devices.network_adapters)?;
        let flexiov_devices =
            FlexIovDeviceConfig::list_from_hcs(devices.flexible_iov, win32::inproc_server_path)?;
        let hvsocket = devices.hv_socket.and_then(|h| h.hv_socket_config);
        let (hvsocket_bind_sddl, hvsocket_connect_sddl) = hvsocket.map_or((None, None), |c| {
            (
                trimmed(c.default_bind_security_descriptor.as_deref()).map(str::to_owned),
                trimmed(c.default_connect_security_descriptor.as_deref()).map(str::to_owned),
            )
        });

        Ok(Self {
            trace,
            openvmm_path: host.openvmm_path,
            firmware_path: host.firmware_path,
            scsi_disks,
            com1_pipe_path,
            com2_pipe_path,
            serial_pipe_mode: host.serial_pipe_mode,
            log_directory: host.log_directory,
            memory_mb,
            processor_count,
            secure_boot_enabled,
            secure_boot_template,
            stop_on_reset: vm.stop_on_reset,
            smbios_system,
            nics,
            flexiov_devices,
            openhcl,
            hvsocket_bind_sddl,
            hvsocket_connect_sddl,
            worker_process_token: host.worker_process_token,
            on_event: None,
            restore_from_dir: host.restore_from_dir,
        })
    }

    /// Validates required paths and parameters before launching a worker.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.openvmm_path.as_os_str().is_empty() {
            return Err(ConfigError::EmptyOpenVmmPath);
        }
        if !self.openvmm_path.is_absolute() {
            return Err(ConfigError::RelativeOpenVmmPath);
        }
        if self.firmware_path.as_os_str().is_empty() {
            return Err(ConfigError::EmptyFirmwarePath);
        }
        if !self.firmware_path.is_absolute() {
            return Err(ConfigError::RelativeFirmwarePath);
        }
        if self.firmware_path.to_str().is_none() {
            return Err(ConfigError::FirmwarePathNotUtf8);
        }
        if self.log_directory.as_os_str().is_empty() {
            return Err(ConfigError::EmptyLogDirectory);
        }
        if !self.log_directory.is_absolute() {
            return Err(ConfigError::RelativeLogDirectory);
        }
        self.validate_log_directory()?;
        if let Some(openhcl) = &self.openhcl {
            if !openhcl.igvm_path.is_absolute() || openhcl.igvm_path.to_str().is_none() {
                return Err(ConfigError::OpenhclFirmwarePath);
            }
        } else if let Some(dev) = self
            .flexiov_devices
            .iter()
            .find(|dev| dev.target_vtl == TargetVtl::Vtl2)
        {
            return Err(ConfigError::FlexIovVtl2WithoutOpenhcl {
                key: dev.instance_id.to_string(),
            });
        }

        self.validate_scsi_disks()?;
        // TODO: accept remote `\\server\pipe\...` paths, which Hyper-V allows,
        // once connecting to another machine cannot expose the host's
        // credentials.
        // This also rejects a path that is not UTF-8.
        if let Some(com1) = &self.com1_pipe_path {
            win32::validate_named_pipe_path(com1).map_err(ConfigError::Com1Pipe)?;
        }
        if let Some(com2) = &self.com2_pipe_path {
            win32::validate_named_pipe_path(com2).map_err(ConfigError::Com2Pipe)?;
        }
        if self.memory_mb == 0 {
            return Err(ConfigError::ZeroMemory);
        }
        if self.processor_count == 0 {
            return Err(ConfigError::ZeroProcessors);
        }

        self.validate_nics()
    }

    /// Rejects a `log_directory` that cannot be passed to the worker.
    ///
    /// The worker's TTRPC socket lives under this directory, and the adapter
    /// passes its path in the `--rpc` argument. `openvmm.exe` splits that
    /// argument at every comma and has no escape syntax, so a comma would
    /// inject extra `--rpc` options. A path that is not UTF-8 cannot be
    /// passed unchanged.
    fn validate_log_directory(&self) -> Result<(), ConfigError> {
        let Some(dir) = self.log_directory.to_str() else {
            return Err(ConfigError::LogDirectoryNotUtf8);
        };
        if dir.contains(',') {
            return Err(ConfigError::LogDirectoryComma);
        }

        Ok(())
    }

    /// Rejects disks that the OpenVMM server cannot attach.
    ///
    /// The server builds one SCSI controller and ignores `controller`, so
    /// every disk must be on controller 0, at a unique LUN that fits the
    /// 8-bit `lun` of `storvsp_resources::ScsiPath`. Paths travel as TTRPC
    /// strings, so they must be UTF-8, and `openvmm.exe` resolves them in its
    /// own working directory, so they must be absolute.
    fn validate_scsi_disks(&self) -> Result<(), ConfigError> {
        let mut seen_luns = HashSet::with_capacity(self.scsi_disks.len());

        for (idx, disk) in self.scsi_disks.iter().enumerate() {
            if disk.host_path.to_str().is_none() {
                return Err(ConfigError::ScsiDiskPathNotUtf8 { idx });
            }
            if !disk.host_path.is_absolute() {
                return Err(ConfigError::RelativeScsiDiskPath { idx });
            }
            let (controller, lun) = (disk.controller, disk.lun);
            if controller != 0 {
                return Err(ConfigError::UnsupportedScsiController { controller, lun });
            }
            if u8::try_from(lun).is_err() {
                return Err(ConfigError::ScsiLunOutOfRange { controller, lun });
            }
            if !seen_luns.insert(lun) {
                return Err(ConfigError::DuplicateScsiLun { controller, lun });
            }
        }

        Ok(())
    }

    /// Rejects all-zero GUIDs, repeated NIC IDs, and repeated VMSwitch ports.
    fn validate_nics(&self) -> Result<(), ConfigError> {
        let mut seen_nic_ids = HashSet::with_capacity(self.nics.len());
        let mut seen_switch_ports = HashSet::with_capacity(self.nics.len());

        for (idx, nic) in self.nics.iter().enumerate() {
            let guids = [
                ("nic_id", nic.nic_id),
                ("switch_id", nic.switch_id),
                ("port_id", nic.port_id),
            ];
            for (field, guid) in guids {
                if guid == Guid::ZERO {
                    return Err(ConfigError::ZeroNicGuid { idx, field });
                }
            }

            if !seen_nic_ids.insert(nic.nic_id) {
                return Err(ConfigError::DuplicateNicId {
                    idx,
                    nic_id: nic.nic_id,
                });
            }
            if !seen_switch_ports.insert((nic.switch_id, nic.port_id)) {
                return Err(ConfigError::DuplicateSwitchPort {
                    idx,
                    switch_id: nic.switch_id,
                    port_id: nic.port_id,
                });
            }
        }

        Ok(())
    }

    /// Builds the core `vmservice::VmConfig` shared by `CreateVM` and `RestoreVM`.
    ///
    /// `roles` selects how `openvmm.exe` opens each COM port's pipe.
    /// `pipe_sddl` is the security descriptor of each pipe that `openvmm.exe`
    /// creates as a server.
    pub fn to_vm_config(
        &self,
        roles: SerialPipeRoles,
        pipe_sddl: &str,
        memory_backing_file: Option<&Path>,
    ) -> Result<vmservice::VmConfig, ConfigError> {
        self.validate()?;
        self.vm_config(roles, pipe_sddl, memory_backing_file)
    }

    /// Builds the TTRPC `VmConfig`. The caller must have validated `self`.
    fn vm_config(
        &self,
        roles: SerialPipeRoles,
        pipe_sddl: &str,
        memory_backing_file: Option<&Path>,
    ) -> Result<vmservice::VmConfig, ConfigError> {
        let backing_file_path = memory_backing_file
            .map(|path| path_to_utf8(path).ok_or(ConfigError::MemoryBackingFileNotUtf8))
            .transpose()?;
        let hvsocket_config =
            parse_non_zero_guid(&self.trace.vm_id)
                .ok()
                .map(|guid| vmservice::HvSocketConfig {
                    path: String::new(),
                    windows_vm_id: guid.to_string(),
                    windows_default_bind_sddl: self.hvsocket_bind_sddl.clone().unwrap_or_default(),
                    windows_default_connect_sddl: self
                        .hvsocket_connect_sddl
                        .clone()
                        .unwrap_or_default(),
                });

        Ok(vmservice::VmConfig {
            memory_config: Some(vmservice::MemoryConfig {
                memory_mb: self.memory_mb,
                backing_file_path,
                ..Default::default()
            }),
            processor_config: Some(vmservice::ProcessorConfig {
                processor_count: self.processor_count,
                ..Default::default()
            }),
            devices_config: self.devices_config(),
            serial_config: self.serial_config(roles, pipe_sddl),
            boot_config: Some(self.boot_config()),
            hvsocket_config,
            guest_power_actions: self.guest_power_actions(),
            smbios_config: self.smbios_config(),
            ..Default::default()
        })
    }

    /// Builds the boot configuration: OpenHCL IGVM when configured, else UEFI.
    fn boot_config(&self) -> vmservice::vm_config::BootConfig {
        match &self.openhcl {
            Some(openhcl) => vmservice::vm_config::BootConfig::Igvm(vmservice::IgvmBoot {
                igvm_path: validated_utf8(&openhcl.igvm_path),
                personality: vmservice::igvm_boot::Personality::Openhcl as i32,
                openhcl: Some(vmservice::OpenhclConfig {
                    vtl2_settings: openhcl.vtl2_settings.clone(),
                    vmbus_redirect: openhcl.vmbus_redirect,
                    command_line: openhcl.command_line.clone(),
                }),
            }),
            None => vmservice::vm_config::BootConfig::Uefi(vmservice::Uefi {
                firmware_path: validated_utf8(&self.firmware_path),
                initial_variables: self.initial_variables(),
                secure_boot_enabled: self.secure_boot_enabled,
            }),
        }
    }

    /// Translates this configuration into a `CreateVmRequest`. See
    /// [`Self::to_vm_config`] for the parameters.
    pub fn to_create_vm_request(
        &self,
        roles: SerialPipeRoles,
        pipe_sddl: &str,
        memory_backing_file: Option<&Path>,
    ) -> Result<vmservice::CreateVmRequest, ConfigError> {
        let vm_config = self.to_vm_config(roles, pipe_sddl, memory_backing_file)?;
        Ok(vmservice::CreateVmRequest {
            config: Some(vm_config),
            log_id: self.trace.vm_id.clone(),
        })
    }

    /// Translates this configuration into a `RestoreVmRequest`.
    pub fn to_restore_vm_request(
        &self,
        source_dir: &Path,
        roles: SerialPipeRoles,
        pipe_sddl: &str,
    ) -> Result<vmservice::RestoreVmRequest, ConfigError> {
        let source_dir = path_to_utf8(source_dir).ok_or(ConfigError::RestoreDirNotUtf8)?;
        let vm_config = self.to_vm_config(roles, pipe_sddl, None)?;
        Ok(vmservice::RestoreVmRequest {
            source_dir,
            config: Some(vm_config),
            expected_snapshot_id: None,
            resume: false,
            kind: vmservice::RestoreKind::SameVm as i32,
        })
    }

    /// Builds the SCSI, NIC, and VPCI configuration, or `None` when the VM has
    /// none of them.
    fn devices_config(&self) -> Option<vmservice::DevicesConfig> {
        let scsi_disks = self.scsi_disk_requests();
        let nic_config = self.nic_requests();
        let vpci_devices = self.vpci_device_requests();

        if scsi_disks.is_empty() && nic_config.is_empty() && vpci_devices.is_empty() {
            return None;
        }
        Some(vmservice::DevicesConfig {
            scsi_disks,
            nic_config,
            vpci_devices,
            ..Default::default()
        })
    }

    /// Builds the TTRPC VPCI devices, one per FlexIOV emulator.
    ///
    /// The emulator sees the VM ID as both the VM name and ID.
    fn vpci_device_requests(&self) -> Vec<vmservice::VpciDeviceConfig> {
        self.flexiov_devices
            .iter()
            .map(|dev| vmservice::VpciDeviceConfig {
                device: Some(vmservice::PcieDeviceKind {
                    kind: Some(vmservice::pcie_device_kind::Kind::FlexiovUmed(
                        vmservice::FlexIovUmedDevice {
                            dll_path: validated_utf8(&dev.dll_path),
                            clsid: dev.emulator_id.to_string(),
                            configuration: dev.configuration.clone(),
                            vm_name: self.trace.vm_id.clone(),
                            vm_id: self.trace.vm_id.clone(),
                            processor_count: self.processor_count,
                            instance_id: dev.instance_id.to_string(),
                        },
                    )),
                }),
                instance_id: dev.instance_id.to_string(),
                vtl: match dev.target_vtl {
                    TargetVtl::Vtl0 => vmservice::DeviceVtl::DeviceVtl0,
                    TargetVtl::Vtl2 => vmservice::DeviceVtl::DeviceVtl2,
                } as i32,
            })
            .collect()
    }

    /// Builds the TTRPC SCSI disks.
    fn scsi_disk_requests(&self) -> Vec<vmservice::ScsiDisk> {
        self.scsi_disks
            .iter()
            .map(|disk| vmservice::ScsiDisk {
                controller: disk.controller,
                lun: disk.lun,
                host_path: validated_utf8(&disk.host_path),
                r#type: disk.disk_type as i32,
                read_only: disk.read_only,
            })
            .collect()
    }

    /// Builds the TTRPC NICs, each backed by a VMSwitch DirectIO port.
    fn nic_requests(&self) -> Vec<vmservice::NicConfig> {
        self.nics
            .iter()
            .map(|nic| vmservice::NicConfig {
                nic_id: nic.nic_id.to_string(),
                mac_address: nic.mac_address.to_string(),
                legacy_switch_id: String::new(),
                nic_name: String::new(),
                backend: Some(vmservice::nic_config::Backend::Dio(vmservice::DioBackend {
                    switch_id: nic.switch_id.to_string(),
                    port_id: nic.port_id.to_string(),
                })),
                frontend: vmservice::NicFrontend::Vmbus as i32,
            })
            .collect()
    }

    /// Builds the COM1 and COM2 ports, or `None` when neither is configured.
    fn serial_config(
        &self,
        roles: SerialPipeRoles,
        pipe_sddl: &str,
    ) -> Option<vmservice::SerialConfig> {
        let ports: Vec<_> = [
            (0, &self.com1_pipe_path, roles.com1),
            (1, &self.com2_pipe_path, roles.com2),
        ]
        .into_iter()
        .filter_map(|(port, path, role)| {
            let connect = role == SerialPipeRole::Client;
            Some(vmservice::serial_config::Config {
                port,
                socket_path: validated_utf8(path.as_ref()?),
                connect,
                windows_security_descriptor: if connect {
                    String::new()
                } else {
                    pipe_sddl.to_owned()
                },
            })
        })
        .collect();

        (!ports.is_empty()).then_some(vmservice::SerialConfig { ports })
    }

    /// Maps the Secure Boot template to the TTRPC initial variable set.
    fn initial_variables(&self) -> Option<vmservice::uefi::InitialVariables> {
        use vmservice::uefi::initial_variables::SecureBootTemplate as Template;

        let template = match self.secure_boot_template {
            SecureBootTemplate::None => return None,
            SecureBootTemplate::MicrosoftWindows => Template::MicrosoftWindows,
            SecureBootTemplate::MicrosoftUefiCertificateAuthority => {
                Template::MicrosoftUefiCertificateAuthority
            }
        };

        Some(vmservice::uefi::InitialVariables {
            secure_boot_template: template as i32,
            custom_uefi_json_path: None,
        })
    }

    /// Halts the VM on guest reset when `stop_on_reset` is set.
    fn guest_power_actions(&self) -> Option<vmservice::vm_config::GuestPowerActions> {
        self.stop_on_reset
            .then_some(vmservice::vm_config::GuestPowerActions {
                reset: vmservice::vm_config::GuestPowerAction::Halt as i32,
                ..Default::default()
            })
    }

    /// Builds the SMBIOS Type 1 override, or `None` when no field is set.
    fn smbios_config(&self) -> Option<vmservice::SmbiosConfig> {
        let sys = self.smbios_system.as_ref().filter(|s| !s.is_empty())?;

        Some(vmservice::SmbiosConfig {
            bios: None,
            system: Some(vmservice::smbios_config::System {
                manufacturer: sys.manufacturer.clone(),
                product_name: sys.product_name.clone(),
                version: sys.version.clone(),
                serial_number: sys.serial_number.clone(),
                sku_number: sys.sku_number.clone(),
                family: sys.family.clone(),
                uuid: sys.uuid.map(|g| g.to_string()),
            }),
        })
    }
}

/// Parses a plain or braced GUID string, accepting the all-zero GUID.
fn parse_guid_allow_zero(value: &str) -> Result<Guid, GuidError> {
    value.parse().map_err(|source| GuidError::Malformed {
        value: value.to_owned(),
        source,
    })
}

/// Parses a canonical plain or braced GUID string
/// (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`), rejecting the all-zero GUID.
fn parse_non_zero_guid(value: &str) -> Result<Guid, GuidError> {
    let parsed = parse_guid_allow_zero(value)?;
    if parsed == Guid::ZERO {
        return Err(GuidError::Zero);
    }
    Ok(parsed)
}

/// A MAC address that is neither all-zero nor broadcast.
///
/// It displays in canonical upper-case, hyphen-separated form
/// (`12-34-56-78-9A-BC`).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct MacAddress([u8; 6]);

impl MacAddress {
    /// Parses `XX-XX-XX-XX-XX-XX`, `XX:XX:XX:XX:XX:XX`, or 12 raw hex
    /// characters (`XXXXXXXXXXXX`), rejecting mixed separators, all-zero,
    /// and broadcast addresses.
    pub fn parse(value: &str) -> Result<Self, MacAddressError> {
        let octets = Self::parse_octets(value)?;

        if octets == [0u8; 6] || octets == [0xFFu8; 6] {
            return Err(MacAddressError::Reserved);
        }

        Ok(Self(octets))
    }

    /// Parses the six octets of a MAC address in raw or separated form.
    ///
    /// The input is checked to be ASCII first, so slicing it at fixed byte offsets
    /// cannot split a multi-byte character.
    fn parse_octets(value: &str) -> Result<[u8; 6], MacAddressError> {
        let bytes = value.as_bytes();

        // Octets start every 2 bytes without separators and every 3 bytes with them.
        let stride = match bytes.len() {
            12 => 2,
            17 => 3,
            _ => return Err(MacAddressError::Length),
        };
        if !value.is_ascii() {
            return Err(MacAddressError::NonAscii);
        }
        let separator = (stride == 3).then(|| bytes[2]);
        if matches!(separator, Some(sep) if sep != b'-' && sep != b':') {
            return Err(MacAddressError::Separator);
        }

        let mut octets = [0u8; 6];
        for (idx, octet) in octets.iter_mut().enumerate() {
            let start = idx * stride;
            if let Some(sep) = separator {
                if idx < 5 && bytes[start + 2] != sep {
                    return Err(MacAddressError::MixedSeparators(start + 2));
                }
            }
            *octet = Self::parse_hex_octet(&value[start..start + 2])?;
        }

        Ok(octets)
    }

    /// Parses exactly two hex digits.
    ///
    /// `u8::from_str_radix` also accepts a leading `+`, so the digits are checked
    /// separately.
    fn parse_hex_octet(pair: &str) -> Result<u8, MacAddressError> {
        match u8::from_str_radix(pair, 16) {
            Ok(octet) if pair.bytes().all(|b| b.is_ascii_hexdigit()) => Ok(octet),
            _ => Err(MacAddressError::NonHex(pair.to_owned())),
        }
    }
}

impl std::fmt::Display for MacAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02X}-{b:02X}-{c:02X}-{d:02X}-{e:02X}-{g:02X}")
    }
}

/// Converts a path that [`WorkerConfig::validate`] has checked to be UTF-8.
///
/// The TTRPC messages carry paths as strings. The conversion is lossless
/// because `validate` rejects paths that are not UTF-8.
fn validated_utf8(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Converts a path that `validate` does not cover to UTF-8, or `None` if it is
/// not valid UTF-8.
fn path_to_utf8(path: &Path) -> Option<String> {
    path.to_str().map(str::to_owned)
}

#[cfg(test)]
mod tests;
