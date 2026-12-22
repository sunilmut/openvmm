// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Validated adapter domain configuration, translation from Windows HCS
//! `ComputeSystem` JSON ([`crate::hcs_schema`]), and translation into
//! `openvmm_ttrpc_vmservice::CreateVmRequest`.

use crate::hcs_schema;
use crate::win32;
use crate::worker::VmState;
use anyhow::Context as _;
use anyhow::bail;
use guid::Guid;
use openvmm_ttrpc_vmservice as vmservice;
use std::collections::HashSet;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;

/// Callback invoked when the guest halts outside an adapter-initiated teardown.
pub type GuestHaltCallback = Arc<dyn Fn(VmState) + Send + Sync>;

/// Default guest memory size in MiB when omitted or `0` in HCS JSON.
pub const DEFAULT_MEMORY_MB: u64 = 1024;
/// Default guest virtual processor count when omitted or `0` in HCS JSON.
pub const DEFAULT_PROCESSOR_COUNT: u32 = 4;

const MAX_VM_ID_LEN: usize = 64;
const MAX_NIC_COUNT: usize = 64;
const MAX_SCSI_DISKS: usize = 256;

// Well-known Hyper-V UEFI Secure Boot template GUIDs (`Msvm_VirtualSystemSettingData`).
const SB_TEMPLATE_MICROSOFT_WINDOWS: Guid = guid::guid!("1734c6e8-3154-4dda-ba5f-a874cc483422");
const SB_TEMPLATE_MICROSOFT_UEFI_CA: Guid = guid::guid!("272e7447-90a4-4563-a4b9-8e4ab00526ce");
const SB_TEMPLATE_OPEN_SOURCE_SHIELDED_VM: Guid =
    guid::guid!("4292ae2b-ee2c-42b5-a969-dd8f8689f6f3");

/// Validates that `vm_id` is safe for use in socket, pipe, and log file names.
///
/// Only ASCII alphanumeric characters and hyphens (`-`) are permitted so
/// caller-supplied IDs cannot traverse outside `log_directory`.
pub fn validate_vm_id(vm_id: &str) -> anyhow::Result<()> {
    if vm_id.is_empty() || vm_id.len() > MAX_VM_ID_LEN {
        bail!("vm_id must be between 1 and {MAX_VM_ID_LEN} ASCII characters");
    }
    if !vm_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        bail!("vm_id contains disallowed characters (only ASCII alphanumeric and '-' allowed)");
    }
    Ok(())
}

/// COM1 Win32 named-pipe connection mode.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub enum SerialPipeMode {
    /// Match Hyper-V's `CreateSerialNamedPipe`: connect as a client when the
    /// named pipe already exists (e.g., Azure HostAgent RDNPC), otherwise
    /// create the named pipe server atomically with an explicit SDDL.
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

impl TryFrom<u32> for GuestPowerOp {
    type Error = anyhow::Error;

    fn try_from(raw: u32) -> Result<Self, Self::Error> {
        match raw {
            1 => Ok(Self::PowerOff),
            2 => Ok(Self::Reboot),
            3 => Ok(Self::Hibernate),
            other => bail!("invalid GuestPowerOp value {other} (expected 1..=3)"),
        }
    }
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
    type Error = anyhow::Error;

    fn try_from(raw: u32) -> Result<Self, Self::Error> {
        match raw {
            0 => Ok(Self::External),
            1 => Ok(Self::Guest),
            2 => Ok(Self::Auto),
            3 => Ok(Self::AutoExternal),
            other => bail!("invalid KvpPool value {other} (expected 0..=3)"),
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
    /// Full host path to `openvmm.exe` (from HKLM root policy).
    pub openvmm_path: PathBuf,
    /// Full host path to UEFI firmware (`MSVM.fd`, from HKLM root policy).
    pub firmware_path: PathBuf,
    /// Directory where worker sockets and logs are written.
    pub log_directory: PathBuf,
    /// COM1 named-pipe server/client negotiation mode.
    pub com1_pipe_mode: SerialPipeMode,
    /// Optional per-VM Windows access token (e.g., `NT VIRTUAL MACHINE\<VM-GUID>`
    /// from VMMS's `WpToken`) used to launch `openvmm.exe` via `CreateProcessAsUserW`.
    pub worker_process_token: Option<OwnedHandle>,
    /// Optional callback invoked when `WaitVM` observes a guest-initiated halt.
    pub on_guest_halt: Option<GuestHaltCallback>,
    /// Optional directory containing a previously saved OpenVMM snapshot to
    /// restore (`RestoreVM`) instead of cold-creating via `CreateVM`.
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
    /// Whether the disk is exposed read-only.
    pub read_only: bool,
}

/// Synthetic VMBus NIC attached to a Hyper-V VMSwitch DirectIO port.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct NicConfig {
    /// VMBus channel instance GUID.
    pub nic_id: Guid,
    /// Validated MAC address in canonical hyphen-separated hex form (`12-34-56-78-9A-BC`).
    pub mac_address: String,
    /// Hyper-V VMSwitch GUID.
    pub switch_id: Guid,
    /// Hyper-V VMSwitch DIO port GUID (created and held by the adapter for the VM lifetime).
    pub port_id: Guid,
}

/// Optional SMBIOS Type 1 (System Information) overrides from HCS `Chipset`.
#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub struct SmbiosSystemConfig {
    pub manufacturer: Option<String>,
    pub product_name: Option<String>,
    pub version: Option<String>,
    pub serial_number: Option<String>,
    pub sku_number: Option<String>,
    pub family: Option<String>,
    pub uuid: Option<Guid>,
}

impl SmbiosSystemConfig {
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

/// Validated configuration for launching an OpenVMM worker and creating its VM.
pub struct WorkerConfig {
    /// VM identifier string (plain GUID without braces).
    pub vm_id: String,
    /// Full host path to `openvmm.exe`.
    pub openvmm_path: PathBuf,
    /// Full host path to UEFI firmware (`MSVM.fd`).
    pub firmware_path: PathBuf,
    /// SCSI disk attachments (sorted deterministically by `(controller, lun)`).
    pub scsi_disks: Vec<ScsiDiskConfig>,
    /// Optional COM1 Win32 named pipe path (`\\.\pipe\...`).
    pub com1_pipe_path: Option<PathBuf>,
    /// COM1 named-pipe server/client negotiation mode.
    pub com1_pipe_mode: SerialPipeMode,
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
    /// Optional per-VM Windows access token used to launch `openvmm.exe`.
    pub worker_process_token: Option<OwnedHandle>,
    /// Optional callback invoked when `WaitVM` observes a guest-initiated halt.
    pub on_guest_halt: Option<GuestHaltCallback>,
    /// Optional snapshot directory to restore from via `RestoreVM`.
    pub restore_from_dir: Option<PathBuf>,
}

fn non_empty_string(opt: Option<String>) -> Option<String> {
    opt.filter(|s| !s.is_empty())
}

fn map_secure_boot_template(
    template_id: Option<&str>,
) -> anyhow::Result<(bool, SecureBootTemplate)> {
    let Some(raw) = template_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((false, SecureBootTemplate::None));
    };
    let parsed = parse_guid_allow_zero(raw).context("invalid Chipset.Uefi.SecureBootTemplateId")?;
    if parsed == Guid::ZERO {
        return Ok((false, SecureBootTemplate::None));
    }
    if parsed == SB_TEMPLATE_MICROSOFT_WINDOWS {
        Ok((true, SecureBootTemplate::MicrosoftWindows))
    } else if parsed == SB_TEMPLATE_MICROSOFT_UEFI_CA
        || parsed == SB_TEMPLATE_OPEN_SOURCE_SHIELDED_VM
    {
        Ok((true, SecureBootTemplate::MicrosoftUefiCertificateAuthority))
    } else {
        bail!("unsupported UEFI SecureBootTemplateId '{parsed}'");
    }
}

impl WorkerConfig {
    /// Builds a validated [`WorkerConfig`] by combining host-controlled launch
    /// parameters with a UTF-8 Windows HCS `ComputeSystem` JSON document.
    pub fn from_hcs_json(host: HostLaunchParams, hcs_json: &[u8]) -> anyhow::Result<Self> {
        let doc = hcs_schema::parse_hcs_compute_system(hcs_json)?;
        let vm = doc
            .virtual_machine
            .context("HCS ComputeSystem JSON missing VirtualMachine")?;

        let memory_mb = vm
            .compute_topology
            .as_ref()
            .and_then(|t| t.memory.as_ref())
            .and_then(|m| m.size_in_mb)
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_MEMORY_MB);

        let processor_count = vm
            .compute_topology
            .as_ref()
            .and_then(|t| t.processor.as_ref())
            .and_then(|p| p.count)
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_PROCESSOR_COUNT);

        let (secure_boot_enabled, secure_boot_template) = map_secure_boot_template(
            vm.chipset
                .as_ref()
                .and_then(|c| c.uefi.as_ref())
                .and_then(|u| u.secure_boot_template_id.as_deref()),
        )?;

        let smbios_system = vm.chipset.as_ref().and_then(|chipset| {
            let sys = chipset.system_information.as_ref();
            let uuid_raw = sys
                .and_then(|s| s.uuid.as_deref())
                .or(chipset.bios_guid.as_deref());
            let uuid = uuid_raw
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|s| parse_guid_allow_zero(s).ok())
                .filter(|&g| g != Guid::ZERO);
            let serial_number = non_empty_string(
                sys.and_then(|s| s.serial_number.clone())
                    .or_else(|| chipset.bios_serial_number.clone()),
            );
            let cfg = SmbiosSystemConfig {
                manufacturer: non_empty_string(sys.and_then(|s| s.manufacturer.clone())),
                product_name: non_empty_string(sys.and_then(|s| s.product_name.clone())),
                version: non_empty_string(sys.and_then(|s| s.version.clone())),
                serial_number,
                sku_number: non_empty_string(sys.and_then(|s| s.sku_number.clone())),
                family: non_empty_string(sys.and_then(|s| s.family.clone())),
                uuid,
            };
            (!cfg.is_empty()).then_some(cfg)
        });

        let mut scsi_disks = Vec::new();
        let mut com1_pipe_path = None;
        let mut nics = Vec::new();

        if let Some(devices) = vm.devices {
            // 1. COM1 named pipe (HCS `Devices.ComPorts["0"].NamedPipe`).
            if let Some(com1) = devices.com_ports.get("0") {
                if let Some(pipe) = com1
                    .named_pipe
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    com1_pipe_path = Some(PathBuf::from(pipe));
                }
            }

            // 2. SCSI controllers & LUN attachments.
            let used_numeric_controllers: HashSet<u32> = devices
                .scsi
                .keys()
                .filter_map(|k| k.parse::<u32>().ok())
                .collect();
            let mut next_controller = 0u32;
            for (ctrl_key, ctrl) in devices.scsi {
                let controller = if let Ok(idx) = ctrl_key.parse::<u32>() {
                    idx
                } else {
                    while used_numeric_controllers.contains(&next_controller) {
                        next_controller = next_controller
                            .checked_add(1)
                            .context("too many SCSI controllers")?;
                    }
                    let assigned = next_controller;
                    next_controller = next_controller
                        .checked_add(1)
                        .context("too many SCSI controllers")?;
                    assigned
                };

                for (lun_key, attachment) in ctrl.attachments {
                    let lun: u32 = lun_key.parse().with_context(|| {
                        format!("invalid SCSI LUN key '{lun_key}' on controller '{ctrl_key}'")
                    })?;
                    let Some(path_str) = attachment
                        .path
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };

                    // Skip non-VirtualDisk attachments (such as DVD/ISO drives)
                    // which OpenVMM SCSI `DiskType` does not currently support.
                    if let Some(ty) = attachment.attachment_type.as_deref() {
                        if !ty.eq_ignore_ascii_case("VirtualDisk") {
                            tracing::warn!(
                                target: "openvmm_vmms_adapter",
                                controller,
                                lun,
                                attachment_type = ty,
                                "skipping unsupported HCS SCSI attachment type"
                            );
                            continue;
                        }
                    }

                    if scsi_disks.len() >= MAX_SCSI_DISKS {
                        bail!("SCSI disk count exceeds maximum supported ({MAX_SCSI_DISKS})");
                    }
                    scsi_disks.push(ScsiDiskConfig {
                        controller,
                        lun,
                        host_path: PathBuf::from(path_str),
                        read_only: attachment.read_only,
                    });
                }
            }
            scsi_disks.sort_by_key(|d| (d.controller, d.lun));

            // 3. Connected Synthetic VMBus NICs (`Devices.NetworkAdapters`).
            for (nic_key, nic) in devices.network_adapters {
                if nic.is_connected == Some(false) {
                    continue;
                }
                let Some(switch_raw) = nic
                    .switch_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let Some(port_raw) = nic
                    .port_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let switch_id = parse_guid_allow_zero(switch_raw)
                    .with_context(|| format!("invalid NetworkAdapters['{nic_key}'].SwitchId"))?;
                let port_id = parse_guid_allow_zero(port_raw)
                    .with_context(|| format!("invalid NetworkAdapters['{nic_key}'].PortId"))?;
                if switch_id == Guid::ZERO || port_id == Guid::ZERO {
                    continue;
                }
                let Some(mac_raw) = nic
                    .mac_address
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    bail!("NetworkAdapters['{nic_key}'] is connected but missing MacAddress");
                };
                let mac_address = normalize_mac_address(mac_raw)
                    .with_context(|| format!("invalid NetworkAdapters['{nic_key}'].MacAddress"))?;
                let nic_id_raw = nic
                    .instance_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(nic_key.as_str());
                let nic_id = parse_non_zero_guid(nic_id_raw)
                    .with_context(|| format!("invalid NetworkAdapters['{nic_key}'].InstanceId"))?;

                if nics.len() >= MAX_NIC_COUNT {
                    bail!("NIC count exceeds maximum supported ({MAX_NIC_COUNT})");
                }
                nics.push(NicConfig {
                    nic_id,
                    mac_address,
                    switch_id,
                    port_id,
                });
            }
        }

        let config = Self {
            vm_id: host.vm_id,
            openvmm_path: host.openvmm_path,
            firmware_path: host.firmware_path,
            scsi_disks,
            com1_pipe_path,
            com1_pipe_mode: host.com1_pipe_mode,
            log_directory: host.log_directory,
            memory_mb,
            processor_count,
            secure_boot_enabled,
            secure_boot_template,
            stop_on_reset: vm.stop_on_reset,
            smbios_system,
            nics,
            worker_process_token: host.worker_process_token,
            on_guest_halt: host.on_guest_halt,
            restore_from_dir: host.restore_from_dir,
        };
        config.validate()?;
        Ok(config)
    }

    /// Validates required paths and parameters before launching a worker.
    pub fn validate(&self) -> anyhow::Result<()> {
        validate_vm_id(&self.vm_id)?;
        if self.openvmm_path.as_os_str().is_empty() {
            bail!("openvmm_path must not be empty");
        }
        if self.firmware_path.as_os_str().is_empty() {
            bail!("firmware_path must not be empty");
        }
        if self.log_directory.as_os_str().is_empty() {
            bail!("log_directory must not be empty");
        }
        let mut seen_luns = HashSet::with_capacity(self.scsi_disks.len());
        for (idx, disk) in self.scsi_disks.iter().enumerate() {
            detect_disk_type(&disk.host_path)
                .with_context(|| format!("invalid scsi_disks[{idx}].host_path"))?;
            if !seen_luns.insert((disk.controller, disk.lun)) {
                bail!(
                    "duplicate SCSI attachment at controller={} lun={}",
                    disk.controller,
                    disk.lun
                );
            }
        }
        if let Some(com1) = &self.com1_pipe_path {
            win32::validate_named_pipe_path(com1).context("invalid com1_pipe_path")?;
        }
        if self.memory_mb == 0 {
            bail!("memory_mb must be greater than zero");
        }
        if self.processor_count == 0 {
            bail!("processor_count must be greater than zero");
        }
        let mut seen_nic_ids = HashSet::with_capacity(self.nics.len());
        let mut seen_switch_ports = HashSet::with_capacity(self.nics.len());
        for (idx, nic) in self.nics.iter().enumerate() {
            if nic.nic_id == Guid::ZERO {
                bail!("nics[{idx}].nic_id must not be all-zero GUID");
            }
            if nic.switch_id == Guid::ZERO {
                bail!("nics[{idx}].switch_id must not be all-zero GUID");
            }
            if nic.port_id == Guid::ZERO {
                bail!("nics[{idx}].port_id must not be all-zero GUID");
            }
            if !seen_nic_ids.insert(nic.nic_id) {
                bail!("duplicate nics[{idx}].nic_id '{}'", nic.nic_id);
            }
            if !seen_switch_ports.insert((nic.switch_id, nic.port_id)) {
                bail!(
                    "duplicate VMSwitch port ({}, {}) at nics[{idx}]",
                    nic.switch_id,
                    nic.port_id
                );
            }
            normalize_mac_address(&nic.mac_address)
                .with_context(|| format!("invalid nics[{idx}].mac_address"))?;
        }
        Ok(())
    }

    /// Builds the core `vmservice::VmConfig` shared by `CreateVM` and `RestoreVM`.
    pub fn to_vm_config(
        &self,
        com2_pipe_path: &str,
        com2_sddl: Option<&str>,
        com1_connect: bool,
        com1_sddl: Option<&str>,
        memory_backing_file: Option<&Path>,
    ) -> anyhow::Result<vmservice::VmConfig> {
        self.validate()?;

        let firmware_path =
            path_to_utf8(&self.firmware_path).context("firmware_path is not valid UTF-8")?;

        let backing_file_path = memory_backing_file
            .map(|p| path_to_utf8(p).context("memory_backing_file is not valid UTF-8"))
            .transpose()?;

        let mut scsi_disks = Vec::with_capacity(self.scsi_disks.len());
        for disk in &self.scsi_disks {
            let host_path =
                path_to_utf8(&disk.host_path).context("scsi disk host_path is not valid UTF-8")?;
            let disk_type = detect_disk_type(&disk.host_path)?;
            scsi_disks.push(vmservice::ScsiDisk {
                controller: disk.controller,
                lun: disk.lun,
                host_path,
                r#type: disk_type as i32,
                read_only: disk.read_only,
            });
        }

        let mut ports = Vec::new();
        if let Some(com1) = &self.com1_pipe_path {
            ports.push(vmservice::serial_config::Config {
                port: 0,
                socket_path: path_to_utf8(com1).context("com1_pipe_path is not valid UTF-8")?,
                connect: com1_connect,
                windows_security_descriptor: if com1_connect {
                    String::new()
                } else {
                    com1_sddl.unwrap_or_default().to_owned()
                },
            });
        }
        if !com2_pipe_path.is_empty() {
            ports.push(vmservice::serial_config::Config {
                port: 1,
                socket_path: com2_pipe_path.to_owned(),
                connect: false,
                windows_security_descriptor: com2_sddl.unwrap_or_default().to_owned(),
            });
        }

        let mut nic_config = Vec::with_capacity(self.nics.len());
        for nic in &self.nics {
            let normalized_mac = normalize_mac_address(&nic.mac_address)?;
            nic_config.push(vmservice::NicConfig {
                nic_id: nic.nic_id.to_string(),
                mac_address: normalized_mac,
                legacy_switch_id: String::new(),
                nic_name: String::new(),
                backend: Some(vmservice::nic_config::Backend::Dio(vmservice::DioBackend {
                    switch_id: nic.switch_id.to_string(),
                    port_id: nic.port_id.to_string(),
                })),
                frontend: vmservice::NicFrontend::Vmbus as i32,
            });
        }

        let devices_config = (!scsi_disks.is_empty() || !nic_config.is_empty()).then_some(
            vmservice::DevicesConfig {
                scsi_disks,
                nic_config,
                ..Default::default()
            },
        );
        let serial_config = (!ports.is_empty()).then_some(vmservice::SerialConfig { ports });

        let initial_variables = match self.secure_boot_template {
            SecureBootTemplate::None => None,
            SecureBootTemplate::MicrosoftWindows => Some(vmservice::uefi::InitialVariables {
                secure_boot_template:
                    vmservice::uefi::initial_variables::SecureBootTemplate::MicrosoftWindows as i32,
                custom_uefi_json_path: None,
            }),
            SecureBootTemplate::MicrosoftUefiCertificateAuthority => {
                Some(vmservice::uefi::InitialVariables {
                    secure_boot_template:
                        vmservice::uefi::initial_variables::SecureBootTemplate::MicrosoftUefiCertificateAuthority
                            as i32,
                    custom_uefi_json_path: None,
                })
            }
        };

        let guest_power_actions =
            self.stop_on_reset
                .then_some(vmservice::vm_config::GuestPowerActions {
                    reset: vmservice::vm_config::GuestPowerAction::Halt as i32,
                    ..Default::default()
                });

        let smbios_config = self
            .smbios_system
            .as_ref()
            .filter(|s| !s.is_empty())
            .map(|sys| vmservice::SmbiosConfig {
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
            });

        // When `vm_id` is a valid non-zero Windows VM GUID, bind native kernel
        // `AF_HYPERV` (`\Device\VmbusProxy` + `\\.\VMBusPipe\partition\{<id>}`)
        // so Windows host tools (PowerShell Direct, HvSocket) connect natively.
        let hvsocket_config =
            parse_non_zero_guid(&self.vm_id)
                .ok()
                .map(|guid| vmservice::HvSocketConfig {
                    path: String::new(),
                    windows_vm_id: guid.to_string(),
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
            devices_config,
            serial_config,
            boot_config: Some(vmservice::vm_config::BootConfig::Uefi(vmservice::Uefi {
                firmware_path,
                initial_variables,
                secure_boot_enabled: self.secure_boot_enabled,
            })),
            hvsocket_config,
            guest_power_actions,
            smbios_config,
            ..Default::default()
        })
    }

    /// Translates this configuration into an `openvmm_ttrpc_vmservice::CreateVmRequest`.
    pub fn to_create_vm_request(
        &self,
        com2_pipe_path: &str,
        com2_sddl: Option<&str>,
        com1_connect: bool,
        com1_sddl: Option<&str>,
        memory_backing_file: Option<&Path>,
    ) -> anyhow::Result<vmservice::CreateVmRequest> {
        let vm_config = self.to_vm_config(
            com2_pipe_path,
            com2_sddl,
            com1_connect,
            com1_sddl,
            memory_backing_file,
        )?;
        Ok(vmservice::CreateVmRequest {
            config: Some(vm_config),
            log_id: self.vm_id.clone(),
        })
    }

    /// Translates this configuration into an `openvmm_ttrpc_vmservice::RestoreVmRequest`
    /// (paused until `start`/`resume` is called, matching `CreateVM` semantics).
    pub fn to_restore_vm_request(
        &self,
        source_dir: &Path,
        com2_pipe_path: &str,
        com2_sddl: Option<&str>,
        com1_connect: bool,
        com1_sddl: Option<&str>,
    ) -> anyhow::Result<vmservice::RestoreVmRequest> {
        let source_dir = path_to_utf8(source_dir).context("restore_from_dir is not valid UTF-8")?;
        // RestoreVM forbids `MemoryConfig.backing_file_path`.
        let vm_config =
            self.to_vm_config(com2_pipe_path, com2_sddl, com1_connect, com1_sddl, None)?;
        Ok(vmservice::RestoreVmRequest {
            source_dir,
            config: Some(vm_config),
            expected_snapshot_id: None,
            resume: false,
            kind: vmservice::RestoreKind::SameVm as i32,
        })
    }
}

fn parse_guid_allow_zero(value: &str) -> anyhow::Result<Guid> {
    let trimmed = value
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(value);
    trimmed
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid GUID string '{value}'"))
}

/// Parses a canonical plain or braced GUID string
/// (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`), rejecting the all-zero GUID.
pub fn parse_non_zero_guid(value: &str) -> anyhow::Result<Guid> {
    let parsed = parse_guid_allow_zero(value)?;
    if parsed == Guid::ZERO {
        bail!("GUID must not be all-zero");
    }
    Ok(parsed)
}

/// Validates and normalizes a MAC address (`XX-XX-XX-XX-XX-XX`,
/// `XX:XX:XX:XX:XX:XX`, or 12 raw hex characters `XXXXXXXXXXXX`) into
/// canonical uppercase hyphen-separated form, rejecting mixed separators,
/// all-zero, and broadcast addresses.
pub fn normalize_mac_address(value: &str) -> anyhow::Result<String> {
    let bytes = value.as_bytes();
    let mut octets = [0u8; 6];

    if bytes.len() == 12 {
        for (octet_idx, slot) in octets.iter_mut().enumerate() {
            let base = octet_idx * 2;
            let hex_pair = &value[base..base + 2];
            *slot = u8::from_str_radix(hex_pair, 16)
                .map_err(|_| anyhow::anyhow!("MAC address contains non-hex byte '{hex_pair}'"))?;
        }
    } else if bytes.len() == 17 {
        let sep = bytes[2];
        if sep != b'-' && sep != b':' {
            bail!("MAC address separator must be '-' or ':'");
        }
        for (octet_idx, slot) in octets.iter_mut().enumerate() {
            let base = octet_idx * 3;
            if octet_idx < 5 && bytes[base + 2] != sep {
                bail!("MAC address mixes separators at position {}", base + 2);
            }
            let hex_pair = &value[base..base + 2];
            *slot = u8::from_str_radix(hex_pair, 16)
                .map_err(|_| anyhow::anyhow!("MAC address contains non-hex byte '{hex_pair}'"))?;
        }
    } else {
        bail!("MAC address must be 12 hex characters or 17 characters (XX-XX-XX-XX-XX-XX)");
    }

    if octets == [0u8; 6] || octets == [0xFFu8; 6] {
        bail!("MAC address must not be all-zero or broadcast");
    }
    Ok(format!(
        "{:02X}-{:02X}-{:02X}-{:02X}-{:02X}-{:02X}",
        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5]
    ))
}

/// Detects the `vmservice::DiskType` from a supported disk image extension
/// (`.vhd` or `.vhdx`), rejecting unsupported file types.
pub fn detect_disk_type(path: &Path) -> anyhow::Result<vmservice::DiskType> {
    match path.extension().and_then(|ext| ext.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("vhdx") => Ok(vmservice::DiskType::ScsiDiskTypeVhdx),
        Some(ext) if ext.eq_ignore_ascii_case("vhd") => Ok(vmservice::DiskType::ScsiDiskTypeVhd1),
        other => bail!(
            "unsupported disk image extension {:?} (expected .vhd or .vhdx)",
            other.unwrap_or("<none>")
        ),
    }
}

fn path_to_utf8(path: &Path) -> anyhow::Result<String> {
    path.to_str()
        .map(str::to_owned)
        .context("path contains non-UTF-8 characters")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_host() -> HostLaunchParams {
        HostLaunchParams {
            vm_id: "921FBD7E-0437-4136-A386-B25AC2F562FF".to_owned(),
            openvmm_path: PathBuf::from(r"C:\test\openvmm.exe"),
            firmware_path: PathBuf::from(r"C:\test\MSVM.fd"),
            log_directory: PathBuf::from(r"C:\test\logs"),
            com1_pipe_mode: SerialPipeMode::Auto,
            worker_process_token: None,
            on_guest_halt: None,
            restore_from_dir: None,
        }
    }

    fn sample_hcs_json() -> &'static [u8] {
        br#"{
            "Owner": "VMMS",
            "SchemaVersion": { "Major": 2, "Minor": 5 },
            "VirtualMachine": {
                "StopOnReset": true,
                "ComputeTopology": {
                    "Memory": { "SizeInMB": 2048 },
                    "Processor": { "Count": 2 }
                },
                "Chipset": {
                    "Uefi": {
                        "SecureBootTemplateId": "1734c6e8-3154-4dda-ba5f-a874cc483422"
                    },
                    "SystemInformation": {
                        "Manufacturer": "Microsoft Corporation",
                        "ProductName": "Virtual Machine",
                        "UUID": "921fbd7e-0437-4136-a386-b25ac2f562ff"
                    }
                },
                "Devices": {
                    "ComPorts": {
                        "0": { "NamedPipe": "\\\\.\\pipe\\Ubuntu-com1" }
                    },
                    "Scsi": {
                        "0": {
                            "Attachments": {
                                "0": { "Type": "VirtualDisk", "Path": "C:\\vhds\\ubuntu\\bionic.VHDX" },
                                "1": { "Type": "VirtualDisk", "Path": "C:\\vhds\\ubuntu\\data.vhd", "ReadOnly": true },
                                "2": { "Type": "Iso", "Path": "C:\\isos\\unattended.iso" }
                            }
                        }
                    },
                    "NetworkAdapters": {
                        "11111111-2222-3333-4444-555555555555": {
                            "InstanceId": "11111111-2222-3333-4444-555555555555",
                            "MacAddress": "00155d010203",
                            "SwitchId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                            "PortId": "66666666-7777-8888-9999-aaaaaaaaaaaa",
                            "IsConnected": true
                        },
                        "disconnected": {
                            "InstanceId": "22222222-2222-3333-4444-555555555555",
                            "MacAddress": "00-15-5D-01-02-04",
                            "SwitchId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                            "PortId": "77777777-7777-8888-9999-aaaaaaaaaaaa",
                            "IsConnected": false
                        }
                    }
                }
            }
        }"#
    }

    #[test]
    fn detect_disk_type_handles_vhdx_case_insensitively() {
        assert_eq!(
            detect_disk_type(Path::new(r"C:\a\disk.vhdx")).expect("vhdx"),
            vmservice::DiskType::ScsiDiskTypeVhdx
        );
        assert_eq!(
            detect_disk_type(Path::new(r"C:\a\disk.VHDX")).expect("VHDX"),
            vmservice::DiskType::ScsiDiskTypeVhdx
        );
        assert_eq!(
            detect_disk_type(Path::new(r"C:\a\disk.vhd")).expect("vhd"),
            vmservice::DiskType::ScsiDiskTypeVhd1
        );
        assert_eq!(
            detect_disk_type(Path::new(r"C:\a\disk.VHD")).expect("VHD"),
            vmservice::DiskType::ScsiDiskTypeVhd1
        );
        assert!(detect_disk_type(Path::new(r"C:\a\image.iso")).is_err());
        assert!(detect_disk_type(Path::new(r"C:\a\noext")).is_err());
    }

    #[test]
    fn from_hcs_json_and_to_create_vm_request_maps_all_fields() {
        let cfg = WorkerConfig::from_hcs_json(sample_host(), sample_hcs_json())
            .expect("valid HCS JSON config");
        let req = cfg
            .to_create_vm_request(
                r"\\.\pipe\vmms-openvmm-test-com2",
                Some("D:P(A;;GA;;;SY)(A;;GA;;;BA)"),
                false,
                Some("D:P(A;;GA;;;SY)(A;;GRGW;;;BA)"),
                Some(Path::new(r"C:\test\logs\run\nonce\ram.bin")),
            )
            .expect("valid request");
        assert_eq!(req.log_id, cfg.vm_id);
        let vm = req.config.expect("vm config");
        let mem = vm.memory_config.expect("mem");
        assert_eq!(mem.memory_mb, 2048);
        assert_eq!(
            mem.backing_file_path.as_deref(),
            Some(r"C:\test\logs\run\nonce\ram.bin")
        );
        assert_eq!(
            vm.hvsocket_config
                .as_ref()
                .expect("hvsocket_config")
                .windows_vm_id,
            "921fbd7e-0437-4136-a386-b25ac2f562ff"
        );
        assert_eq!(vm.processor_config.expect("proc").processor_count, 2);

        let power = vm.guest_power_actions.expect("guest_power_actions");
        assert_eq!(
            power.reset,
            vmservice::vm_config::GuestPowerAction::Halt as i32
        );

        let smbios_sys = vm.smbios_config.expect("smbios").system.expect("system");
        assert_eq!(
            smbios_sys.manufacturer.as_deref(),
            Some("Microsoft Corporation")
        );
        assert_eq!(smbios_sys.product_name.as_deref(), Some("Virtual Machine"));
        assert_eq!(
            smbios_sys.uuid.as_deref(),
            Some("921fbd7e-0437-4136-a386-b25ac2f562ff")
        );

        let devices = vm.devices_config.expect("devices");
        assert_eq!(devices.scsi_disks.len(), 2);
        assert_eq!(devices.scsi_disks[0].controller, 0);
        assert_eq!(devices.scsi_disks[0].lun, 0);
        assert!(!devices.scsi_disks[0].read_only);
        assert_eq!(
            devices.scsi_disks[0].r#type,
            vmservice::DiskType::ScsiDiskTypeVhdx as i32
        );
        assert_eq!(devices.scsi_disks[1].controller, 0);
        assert_eq!(devices.scsi_disks[1].lun, 1);
        assert!(devices.scsi_disks[1].read_only);
        assert_eq!(
            devices.scsi_disks[1].r#type,
            vmservice::DiskType::ScsiDiskTypeVhd1 as i32
        );

        assert_eq!(devices.nic_config.len(), 1);
        assert_eq!(
            devices.nic_config[0].nic_id,
            "11111111-2222-3333-4444-555555555555"
        );
        assert_eq!(devices.nic_config[0].mac_address, "00-15-5D-01-02-03");
        assert_eq!(
            devices.nic_config[0].frontend,
            vmservice::NicFrontend::Vmbus as i32
        );
        match devices.nic_config[0].backend.as_ref().expect("backend") {
            vmservice::nic_config::Backend::Dio(dio) => {
                assert_eq!(dio.switch_id, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
                assert_eq!(dio.port_id, "66666666-7777-8888-9999-aaaaaaaaaaaa");
            }
            other => panic!("unexpected NIC backend: {other:?}"),
        }

        match vm.boot_config.expect("boot") {
            vmservice::vm_config::BootConfig::Uefi(uefi) => {
                assert!(uefi.secure_boot_enabled);
                let init = uefi.initial_variables.expect("initial_variables");
                assert_eq!(
                    init.secure_boot_template,
                    vmservice::uefi::initial_variables::SecureBootTemplate::MicrosoftWindows as i32
                );
            }
            other => panic!("unexpected boot config: {other:?}"),
        }

        let ports = vm.serial_config.expect("serial").ports;
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0].port, 0);
        assert_eq!(ports[0].socket_path, r"\\.\pipe\Ubuntu-com1");
        assert!(!ports[0].connect);
        assert_eq!(
            ports[0].windows_security_descriptor,
            "D:P(A;;GA;;;SY)(A;;GRGW;;;BA)"
        );
        assert_eq!(ports[1].port, 1);
        assert_eq!(ports[1].socket_path, r"\\.\pipe\vmms-openvmm-test-com2");
        assert!(!ports[1].connect);
        assert_eq!(
            ports[1].windows_security_descriptor,
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
        );

        let client_req = cfg
            .to_create_vm_request(
                r"\\.\pipe\vmms-openvmm-test-com2",
                Some("D:P(A;;GA;;;SY)(A;;GA;;;BA)"),
                true,
                Some("D:P(A;;GA;;;SY)(A;;GRGW;;;BA)"),
                None,
            )
            .expect("valid client-mode request");
        let client_ports = client_req
            .config
            .expect("vm config")
            .serial_config
            .expect("serial")
            .ports;
        assert!(client_ports[0].connect);
        assert!(client_ports[0].windows_security_descriptor.is_empty());
        assert_eq!(
            client_ports[1].windows_security_descriptor,
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
        );
    }

    #[test]
    fn mac_guid_secure_boot_and_duplicate_validation_rejects_malformed_inputs() {
        assert_eq!(
            normalize_mac_address("00:15:5d:aa:bb:cc").expect("colon mac"),
            "00-15-5D-AA-BB-CC"
        );
        assert_eq!(
            normalize_mac_address("00-15-5D-AA-BB-CC").expect("hyphen mac"),
            "00-15-5D-AA-BB-CC"
        );
        assert_eq!(
            normalize_mac_address("00155daabbcc").expect("raw 12-hex mac"),
            "00-15-5D-AA-BB-CC"
        );
        for bad_mac in [
            "00-15:5D-AA-BB-CC",
            "00-00-00-00-00-00",
            "FF-FF-FF-FF-FF-FF",
            "00-15-5D-AA-BB",
            "ZZ-15-5D-AA-BB-CC",
        ] {
            assert!(
                normalize_mac_address(bad_mac).is_err(),
                "expected MAC '{bad_mac}' to be rejected"
            );
        }

        assert!(parse_non_zero_guid("{11111111-2222-3333-4444-555555555555}").is_ok());
        assert!(parse_non_zero_guid("00000000-0000-0000-0000-000000000000").is_err());

        let bad_sb_json = br#"{
            "SchemaVersion": { "Major": 2, "Minor": 5 },
            "VirtualMachine": {
                "Chipset": { "Uefi": { "SecureBootTemplateId": "99999999-9999-9999-9999-999999999999" } }
            }
        }"#;
        assert!(WorkerConfig::from_hcs_json(sample_host(), bad_sb_json).is_err());

        let dup_port_json = br#"{
            "SchemaVersion": { "Major": 2, "Minor": 5 },
            "VirtualMachine": {
                "Devices": {
                    "NetworkAdapters": {
                        "a": {
                            "InstanceId": "11111111-2222-3333-4444-555555555555",
                            "MacAddress": "00-15-5D-01-02-03",
                            "SwitchId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                            "PortId": "66666666-7777-8888-9999-aaaaaaaaaaaa"
                        },
                        "b": {
                            "InstanceId": "22222222-2222-3333-4444-555555555555",
                            "MacAddress": "00-15-5D-01-02-04",
                            "SwitchId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                            "PortId": "66666666-7777-8888-9999-aaaaaaaaaaaa"
                        }
                    }
                }
            }
        }"#;
        assert!(WorkerConfig::from_hcs_json(sample_host(), dup_port_json).is_err());
    }

    #[test]
    fn validate_rejects_path_traversal_vm_id_and_non_pipe_com1() {
        for bad_id in [r"..\escape", "a/b", "vm id", "id\0null", "a.b"] {
            let mut host = sample_host();
            host.vm_id = bad_id.to_owned();
            assert!(
                WorkerConfig::from_hcs_json(host, sample_hcs_json()).is_err(),
                "expected vm_id '{bad_id}' to be rejected"
            );
        }

        for bad_pipe in [
            r"C:\\Windows\\System32\\drivers\\etc\\hosts",
            r"\\\\.\\pipe\\",
            r"\\\\.\\pipe\\..\\escape",
        ] {
            let json = format!(
                r#"{{"SchemaVersion":{{"Major":2,"Minor":5}},"VirtualMachine":{{"Devices":{{"ComPorts":{{"0":{{"NamedPipe":"{bad_pipe}"}}}}}}}}}}"#
            );
            assert!(
                WorkerConfig::from_hcs_json(sample_host(), json.as_bytes()).is_err(),
                "expected com1_pipe_path '{bad_pipe}' to be rejected"
            );
        }
    }
}
