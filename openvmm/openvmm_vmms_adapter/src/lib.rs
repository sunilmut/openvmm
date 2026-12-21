// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Windows VMMS adapter DLL (`openvmm_vmms_adapter.dll`).
//!
//! Exposes a versioned C ABI (`OpenVmmVmmsGetApi`) consumed by a thin C++/WIL
//! COM shim in `vmms.exe`. Manages per-VM out-of-process `openvmm.exe` workers
//! over Win32 `AF_UNIX` TTRPC (`openvmm_ttrpc_vmservice`), COM1/COM2 named
//! pipes, and worker log isolation.

#![cfg(windows)]

pub mod abi;
mod config;
mod hcs_schema;
mod runtime;
mod win32;
mod worker;
