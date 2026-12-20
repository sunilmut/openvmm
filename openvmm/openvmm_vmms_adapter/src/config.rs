// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Configuration validation and translation into `openvmm_ttrpc_vmservice`
//! protobuf requests.

use crate::win32;
use crate::worker::VmState;
use anyhow::Context as _;
use anyhow::bail;
use openvmm_ttrpc_vmservice as vmservice;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;

/// Callback invoked when the guest halts outside an adapter-initiated teardown.
pub type GuestHaltCallback = Arc<dyn Fn(VmState) + Send + Sync>;

/// Default guest memory size in MiB when the caller passes `0`.
pub const DEFAULT_MEMORY_MB: u64 = 1024;
/// Default guest virtual processor count when the caller passes `0`.
pub const DEFAULT_PROCESSOR_COUNT: u32 = 4;

const MAX_VM_ID_LEN: usize = 64;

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

/// Validated configuration for launching an OpenVMM worker and creating its VM.
pub struct WorkerConfig {
    /// VM identifier string (plain GUID without braces).
    pub vm_id: String,
    /// Full host path to `openvmm.exe`.
    pub openvmm_path: PathBuf,
    /// Full host path to UEFI firmware (`MSVM.fd`).
    pub firmware_path: PathBuf,
    /// Optional host path to the primary SCSI disk (`.vhd` or `.vhdx`).
    pub disk_path: Option<PathBuf>,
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
    /// Optional per-VM Windows access token (e.g., `NT VIRTUAL MACHINE\<VM-GUID>`
    /// from VMMS's `WpToken`) used to launch `openvmm.exe` via `CreateProcessAsUserW`.
    pub worker_process_token: Option<OwnedHandle>,
    /// Optional callback invoked when `WaitVM` observes a guest-initiated halt.
    pub on_guest_halt: Option<GuestHaltCallback>,
}

impl WorkerConfig {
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
        if let Some(disk_path) = &self.disk_path {
            detect_disk_type(disk_path)?;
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
        Ok(())
    }

    /// Translates this configuration into an `openvmm_ttrpc_vmservice::CreateVmRequest`.
    pub fn to_create_vm_request(
        &self,
        com2_pipe_path: &str,
        com1_connect: bool,
        com1_sddl: Option<&str>,
    ) -> anyhow::Result<vmservice::CreateVmRequest> {
        self.validate()?;

        let firmware_path =
            path_to_utf8(&self.firmware_path).context("firmware_path is not valid UTF-8")?;

        let mut scsi_disks = Vec::new();
        if let Some(disk_path) = &self.disk_path {
            let host_path = path_to_utf8(disk_path).context("disk_path is not valid UTF-8")?;
            let disk_type = detect_disk_type(disk_path)?;
            scsi_disks.push(vmservice::ScsiDisk {
                controller: 0,
                lun: 0,
                host_path,
                r#type: disk_type as i32,
                read_only: false,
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
                windows_security_descriptor: String::new(),
            });
        }

        let devices_config = (!scsi_disks.is_empty()).then_some(vmservice::DevicesConfig {
            scsi_disks,
            ..Default::default()
        });
        let serial_config = (!ports.is_empty()).then_some(vmservice::SerialConfig { ports });

        Ok(vmservice::CreateVmRequest {
            config: Some(vmservice::VmConfig {
                memory_config: Some(vmservice::MemoryConfig {
                    memory_mb: self.memory_mb,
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
                    secure_boot_enabled: self.secure_boot_enabled,
                    ..Default::default()
                })),
                ..Default::default()
            }),
            log_id: self.vm_id.clone(),
        })
    }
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

    fn sample_config() -> WorkerConfig {
        WorkerConfig {
            vm_id: "921FBD7E-0437-4136-A386-B25AC2F562FF".to_owned(),
            openvmm_path: PathBuf::from(r"C:\test\openvmm.exe"),
            firmware_path: PathBuf::from(r"C:\test\MSVM.fd"),
            disk_path: Some(PathBuf::from(r"C:\vhds\ubuntu\bionic.VHDX")),
            com1_pipe_path: Some(PathBuf::from(r"\\.\pipe\Ubuntu-com1")),
            com1_pipe_mode: SerialPipeMode::Auto,
            log_directory: PathBuf::from(r"C:\test\logs"),
            memory_mb: 2048,
            processor_count: 2,
            secure_boot_enabled: false,
            worker_process_token: None,
            on_guest_halt: None,
        }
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
    fn to_create_vm_request_maps_fields() {
        let cfg = sample_config();
        let req = cfg
            .to_create_vm_request(
                r"\\.\pipe\vmms-openvmm-test-com2",
                false,
                Some("D:P(A;;GA;;;SY)(A;;GRGW;;;BA)"),
            )
            .expect("valid request");
        assert_eq!(req.log_id, cfg.vm_id);
        let vm = req.config.expect("vm config");
        assert_eq!(vm.memory_config.expect("mem").memory_mb, 2048);
        assert_eq!(vm.processor_config.expect("proc").processor_count, 2);

        let disks = vm.devices_config.expect("devices").scsi_disks;
        assert_eq!(disks.len(), 1);
        assert_eq!(
            disks[0].r#type,
            vmservice::DiskType::ScsiDiskTypeVhdx as i32
        );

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
        assert!(ports[1].windows_security_descriptor.is_empty());

        // Client mode must set connect=true and omit server SDDL.
        let client_req = cfg
            .to_create_vm_request(
                r"\\.\pipe\vmms-openvmm-test-com2",
                true,
                Some("D:P(A;;GA;;;SY)(A;;GRGW;;;BA)"),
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
    }

    #[test]
    fn validate_rejects_missing_required_fields() {
        let mut cfg = sample_config();
        cfg.memory_mb = 0;
        assert!(cfg.validate().is_err());

        let mut cfg = sample_config();
        cfg.vm_id.clear();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_path_traversal_vm_id_and_non_pipe_com1() {
        for bad_id in [r"..\escape", "a/b", "vm id", "id\0null", "a.b"] {
            let mut cfg = sample_config();
            cfg.vm_id = bad_id.to_owned();
            assert!(
                cfg.validate().is_err(),
                "expected vm_id '{bad_id}' to be rejected"
            );
        }

        for bad_pipe in [
            r"C:\Windows\System32\drivers\etc\hosts",
            r"\\.\pipe\",
            r"\\.\pipe\..\escape",
        ] {
            let mut cfg = sample_config();
            cfg.com1_pipe_path = Some(PathBuf::from(bad_pipe));
            assert!(
                cfg.validate().is_err(),
                "expected com1_pipe_path '{bad_pipe}' to be rejected"
            );
        }
    }
}
