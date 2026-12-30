// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Hot-adds a FlexIOV UMED device to a running openvmm.exe over ttrpc.
//!
//! Usage: `hot_add <socket> <dll> <clsid> <vm-id> <vm-name> <processors>
//! <config-file>`, where `<config-file>` holds one UMED configuration string
//! per line. Prints the VPCI instance ID of the added device.

fn main() -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        use anyhow::Context;
        use openvmm_ttrpc_vmservice as vmservice;

        let args: Vec<String> = std::env::args().skip(1).collect();
        let [socket, dll_path, clsid, vm_id, vm_name, processors, config] = &args[..] else {
            anyhow::bail!(
                "usage: hot_add <socket> <dll> <clsid> <vm-id> <vm-name> <processors> <config-file>"
            );
        };
        let configuration = std::fs::read_to_string(config)
            .context("failed to read config file")?
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect();
        let instance_id = guid::Guid::new_random();
        let request = vmservice::AddVpciDeviceRequest {
            device: Some(vmservice::PcieDeviceKind {
                kind: Some(vmservice::pcie_device_kind::Kind::FlexiovUmed(
                    vmservice::FlexIovUmedDevice {
                        dll_path: dll_path.clone(),
                        clsid: clsid.clone(),
                        configuration,
                        vm_name: vm_name.clone(),
                        vm_id: vm_id.clone(),
                        processor_count: processors.parse().context("invalid processor count")?,
                        instance_id: instance_id.to_string(),
                    },
                )),
            }),
            instance_id: instance_id.to_string(),
        };
        pal_async::DefaultPool::run_with(async |driver| {
            let client = mesh_rpc::Client::new(
                &driver,
                mesh_rpc::client::UnixDialier::new(driver.clone(), socket),
            );
            client
                .call()
                .start(vmservice::Vm::AddVpciDevice, request)
                .await
                .map_err(|err| anyhow::anyhow!("AddVpciDevice failed: {}", err.message))
        })?;
        println!("{instance_id}");
    }
    Ok(())
}
