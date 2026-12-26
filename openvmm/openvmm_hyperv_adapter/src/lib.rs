// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Windows Hyper-V adapter DLL (`openvmm_hyperv_adapter.dll`).
//!
//! Exposes a versioned C ABI (`OpenVmmHyperVGetApi`) to a host process, such
//! as `vmms.exe` or `vmcompute.exe`. Manages per-VM out-of-process
//! `openvmm.exe` workers over Win32 `AF_UNIX` TTRPC
//! (`openvmm_ttrpc_vmservice`), COM1/COM2 named pipes, and worker log
//! isolation. All state lives in host-owned contexts, so the host can unload
//! the DLL after it closes them.

#![cfg(windows)]

pub mod abi;
mod config;
mod context;
mod error;
mod hcs_schema;
mod magic;
mod runtime;
mod trace;
mod win32;
mod worker;
