// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests for the exported C ABI layout, validation, and callbacks.

use super::*;
use crate::worker::test_support::MockServerHarness;
use std::ffi::OsStr;
use std::mem::MaybeUninit;
use std::mem::offset_of;
use std::sync::mpsc;
use std::time::Duration;
use test_with_tracing::test;
use windows_sys::Win32::Foundation::ERROR_INVALID_STATE;

const HEADER_U32_SIZE_ALIGN: [usize; 2] = [4, 4];
const HEADER_HOST_PARAMS_SIZE_ALIGN: [usize; 2] = [40, 8];
const HEADER_HOST_PARAMS_OFFSETS: [usize; 5] = [0, 4, 20, 24, 32];
const HEADER_CREATE_PARAMS_SIZE_ALIGN: [usize; 2] = [88, 8];
const HEADER_CREATE_PARAMS_OFFSETS: [usize; 13] =
    [0, 8, 16, 24, 32, 40, 48, 52, 53, 56, 64, 72, 80];
const HEADER_API_V1_SIZE_ALIGN: [usize; 2] = [232, 8];
const HEADER_API_V1_OFFSETS: [usize; 30] = [
    0, 4, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128, 136, 144, 152, 160,
    168, 176, 184, 192, 200, 208, 216, 224,
];
const HEADER_API_V1_RESERVED_MODIFY_OFFSET: usize = 144;
const HEADER_EVENT_SIZE_ALIGN: [usize; 2] = [24, 8];
const HEADER_EVENT_OFFSETS: [usize; 6] = [0, 4, 8, 16, 20, 21];
const VALID_HCS_JSON: &[u8] = br#"{"SchemaVersion":{"Major":2,"Minor":5},"VirtualMachine":{"ComputeTopology":{"Memory":{"SizeInMB":1024},"Processor":{"Count":2}}}}"#;
const INVALID_HCS_JSON: &[u8] = b"{not valid json";
const INVALID_PIPE_HCS_JSON: &[u8] = br#"{"SchemaVersion":{"Major":2,"Minor":5},"VirtualMachine":{"Devices":{"ComPorts":{"0":{"NamedPipe":"C:\\Windows\\win.ini"}}}}}"#;
const OVERSIZED_JSON_BYTES: u32 = MAX_HCS_JSON_BYTES as u32 + 1;
const ERR_PARAMS_NULL: &str = "params must not be null";
const ERR_RESERVED_BYTES: &str = "params.reserved bytes must be zero";
const ERR_PIPE_MODE: &str = "params.com1_pipe_mode must be";
const ERR_JSON_REQUIRED: &str = "params.vm_config_json must be non-null";
const ERR_JSON_PARSE: &str = "failed to parse HCS ComputeSystem JSON";
const ERR_VM_ID: &str = "vm_id contains disallowed characters";
const ERR_INVALID_PIPE: &str = "invalid com1_pipe_path";
const ERR_STRUCT_SIZE: &str = "params.struct_size does not match";
const TOO_SMALL_API_SIZE: u32 = 4;
const UNSUPPORTED_ABI_VERSION: u32 = 99;
const UNWRITTEN_ABI_VERSION: u32 = 0xDEAD_BEEF;
const TEST_VM_ID: &str = "921FBD7E-0437-4136-A386-B25AC2F562FF";
const TEST_OPENVMM_PATH: &str = r"C:\test\openvmm.exe";
const TEST_FIRMWARE_PATH: &str = r"C:\test\MSVM.fd";
const TEST_LOG_DIRECTORY: &str = r"C:\test\logs";
const INVALID_VM_ID: &str = r"..\escape";
const AUTO_PIPE_MODE: u8 = 0;
const INVALID_PIPE_MODE: u8 = 3;
const EXTRA_STRUCT_SIZE_BYTES: u32 = 8;
const TABLE_TAIL_BYTE: u8 = 0xA5;
const CANCEL_TEST_PROCESS_ID: u32 = 4545;
const GUEST_HALT_TEST_PROCESS_ID: u32 = 4646;
const DROPPED_OPERATION_ID: u64 = 42;
const COMPLETED_OPERATION_ID: u64 = 43;
const TEST_COMPLETION_SEQUENCE: u64 = 7;
const RESERVED_BYTE_COUNT: usize = 3;
const NO_FORCE: u8 = 0;
const FORCE: u8 = 1;
const POWER_OFF_REPEAT_COUNT: usize = 2;
const SEQUENCE_PAIR_SIZE: usize = 2;
const PANIC_TEST_MESSAGE: &str = "boom across ffi";
const PANIC_TEST_PROCESS_ID: u32 = 4747;
const HOST_CALLBACK_ID: u64 = 44;
const PANIC_SEQUENCE: u64 = 99;

fn wide(s: &str) -> Vec<u16> {
    win32::encode_wide_nul(OsStr::new(s))
}

struct HostParamsFixture {
    provider: HostProvider,
    name: Vec<u8>,
}

impl HostParamsFixture {
    fn new() -> Self {
        let provider = trace::test_host_provider();
        let name = [provider.name.as_bytes(), b"\0"].concat();
        Self { provider, name }
    }

    fn params(&self) -> OpenVmmHyperVHostParams {
        OpenVmmHyperVHostParams {
            struct_size: size_of::<OpenVmmHyperVHostParams>() as u32,
            trace_provider_id: self.provider.id,
            reserved: 0,
            trace_provider_name: self.name.as_ptr().cast(),
            trace_keyword: self.provider.keyword,
        }
    }
}

/// Calls `OpenVmmHyperVGetApi` and checks that it writes the table only when
/// it succeeds.
///
/// # Safety
///
/// `host_params` must meet the preconditions of `OpenVmmHyperVGetApi`.
unsafe fn get_api(host_params: *const OpenVmmHyperVHostParams) -> HRESULT {
    let mut storage = MaybeUninit::<OpenVmmHyperVApiV1>::uninit();
    let api = storage.as_mut_ptr();
    // SAFETY: `api` is writable storage for a table, the caller guarantees
    // `host_params`, and the field read back is initialized.
    unsafe {
        ptr::addr_of_mut!((*api).struct_size).write(size_of::<OpenVmmHyperVApiV1>() as u32);
        ptr::addr_of_mut!((*api).abi_version).write(UNWRITTEN_ABI_VERSION);
        let hr = OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION, host_params, api);
        let expected = if hr == win32::HR_OK {
            OPENVMM_HYPERV_ABI_VERSION
        } else {
            UNWRITTEN_ABI_VERSION
        };
        assert_eq!(ptr::addr_of!((*api).abi_version).read(), expected);
        hr
    }
}

struct CreateParamsFixture {
    vm_id: Vec<u16>,
    openvmm_path: Vec<u16>,
    firmware_path: Vec<u16>,
    log_directory: Vec<u16>,
    json: Vec<u8>,
}

impl CreateParamsFixture {
    fn new() -> Self {
        Self {
            vm_id: wide(TEST_VM_ID),
            openvmm_path: wide(TEST_OPENVMM_PATH),
            firmware_path: wide(TEST_FIRMWARE_PATH),
            log_directory: wide(TEST_LOG_DIRECTORY),
            json: VALID_HCS_JSON.to_vec(),
        }
    }

    fn params(&self) -> OpenVmmHyperVCreateParams {
        OpenVmmHyperVCreateParams {
            struct_size: size_of::<OpenVmmHyperVCreateParams>() as u32,
            vm_id: self.vm_id.as_ptr(),
            openvmm_path: self.openvmm_path.as_ptr(),
            firmware_path: self.firmware_path.as_ptr(),
            log_directory: self.log_directory.as_ptr(),
            vm_config_json: self.json.as_ptr(),
            vm_config_json_bytes: self.json.len() as u32,
            com1_pipe_mode: AUTO_PIPE_MODE,
            reserved: [0; RESERVED_BYTE_COUNT],
            worker_process_token: ptr::null_mut(),
            on_event: None,
            on_event_context: ptr::null_mut(),
            restore_directory: ptr::null(),
        }
    }
}

/// Calls the inner `create_worker` and returns its error.
fn create_worker_error(params: *const OpenVmmHyperVCreateParams) -> CreateError {
    let mut worker = ptr::null_mut();
    // SAFETY: The caller passes null or a fixture that owns all parameter
    // strings and JSON bytes, and `worker` is writable.
    let result = unsafe { create_worker(params, &mut worker) };
    assert!(worker.is_null());
    match result {
        Ok(()) => panic!("create_worker accepted invalid parameters"),
        Err(err) => err,
    }
}

fn assert_create_worker_rejected(params: &OpenVmmHyperVCreateParams, expected_error: &str) {
    let err = create_worker_error(params);

    let message = ErrorChain(&err.kind).to_string();
    assert_eq!(err.hr(), win32::HR_INVALIDARG);
    assert!(message.contains(expected_error), "{message}");
}

fn assert_enum_layout() {
    let vm_state = [
        size_of::<OpenVmmHyperVVmState>(),
        align_of::<OpenVmmHyperVVmState>(),
    ];
    let guest_power = [
        size_of::<OpenVmmHyperVGuestPowerOp>(),
        align_of::<OpenVmmHyperVGuestPowerOp>(),
    ];

    assert_eq!(vm_state, HEADER_U32_SIZE_ALIGN);
    assert_eq!(guest_power, HEADER_U32_SIZE_ALIGN);
}

#[cfg(target_pointer_width = "64")]
fn assert_host_params_layout() {
    let size_align = [
        size_of::<OpenVmmHyperVHostParams>(),
        align_of::<OpenVmmHyperVHostParams>(),
    ];
    let offsets = [
        offset_of!(OpenVmmHyperVHostParams, struct_size),
        offset_of!(OpenVmmHyperVHostParams, trace_provider_id),
        offset_of!(OpenVmmHyperVHostParams, reserved),
        offset_of!(OpenVmmHyperVHostParams, trace_provider_name),
        offset_of!(OpenVmmHyperVHostParams, trace_keyword),
    ];

    assert_eq!(size_align, HEADER_HOST_PARAMS_SIZE_ALIGN);
    assert_eq!(offsets, HEADER_HOST_PARAMS_OFFSETS);
}

#[cfg(target_pointer_width = "64")]
fn assert_create_params_layout() {
    let size_align = [
        size_of::<OpenVmmHyperVCreateParams>(),
        align_of::<OpenVmmHyperVCreateParams>(),
    ];
    let offsets = [
        offset_of!(OpenVmmHyperVCreateParams, struct_size),
        offset_of!(OpenVmmHyperVCreateParams, vm_id),
        offset_of!(OpenVmmHyperVCreateParams, openvmm_path),
        offset_of!(OpenVmmHyperVCreateParams, firmware_path),
        offset_of!(OpenVmmHyperVCreateParams, log_directory),
        offset_of!(OpenVmmHyperVCreateParams, vm_config_json),
        offset_of!(OpenVmmHyperVCreateParams, vm_config_json_bytes),
        offset_of!(OpenVmmHyperVCreateParams, com1_pipe_mode),
        offset_of!(OpenVmmHyperVCreateParams, reserved),
        offset_of!(OpenVmmHyperVCreateParams, worker_process_token),
        offset_of!(OpenVmmHyperVCreateParams, on_event),
        offset_of!(OpenVmmHyperVCreateParams, on_event_context),
        offset_of!(OpenVmmHyperVCreateParams, restore_directory),
    ];

    assert_eq!(size_align, HEADER_CREATE_PARAMS_SIZE_ALIGN);
    assert_eq!(offsets, HEADER_CREATE_PARAMS_OFFSETS);
}

#[cfg(target_pointer_width = "64")]
fn assert_api_v1_size_align() {
    let size_align = [
        size_of::<OpenVmmHyperVApiV1>(),
        align_of::<OpenVmmHyperVApiV1>(),
    ];
    assert_eq!(size_align, HEADER_API_V1_SIZE_ALIGN);
}

#[cfg(target_pointer_width = "64")]
fn assert_api_v1_offsets() {
    let offsets = [
        offset_of!(OpenVmmHyperVApiV1, struct_size),
        offset_of!(OpenVmmHyperVApiV1, abi_version),
        offset_of!(OpenVmmHyperVApiV1, create_worker),
        offset_of!(OpenVmmHyperVApiV1, initialize),
        offset_of!(OpenVmmHyperVApiV1, destroy_worker),
        offset_of!(OpenVmmHyperVApiV1, duplicate_process_handle),
        offset_of!(OpenVmmHyperVApiV1, duplicate_job_handle),
        offset_of!(OpenVmmHyperVApiV1, get_process_id),
        offset_of!(OpenVmmHyperVApiV1, start),
        offset_of!(OpenVmmHyperVApiV1, pause),
        offset_of!(OpenVmmHyperVApiV1, resume),
        offset_of!(OpenVmmHyperVApiV1, shutdown),
        offset_of!(OpenVmmHyperVApiV1, guest_shutdown),
        offset_of!(OpenVmmHyperVApiV1, power_off),
        offset_of!(OpenVmmHyperVApiV1, cancel),
        offset_of!(OpenVmmHyperVApiV1, query_state),
        offset_of!(OpenVmmHyperVApiV1, quiesce),
        offset_of!(OpenVmmHyperVApiV1, reserved_detach),
        offset_of!(OpenVmmHyperVApiV1, reserved_attach),
        offset_of!(OpenVmmHyperVApiV1, reserved_modify),
        offset_of!(OpenVmmHyperVApiV1, reset),
        offset_of!(OpenVmmHyperVApiV1, save),
        offset_of!(OpenVmmHyperVApiV1, get_heartbeat_status),
        offset_of!(OpenVmmHyperVApiV1, get_kvp_status),
        offset_of!(OpenVmmHyperVApiV1, get_shutdown_ic_status),
        offset_of!(OpenVmmHyperVApiV1, kvp_enumerate),
        offset_of!(OpenVmmHyperVApiV1, kvp_set),
        offset_of!(OpenVmmHyperVApiV1, kvp_delete),
        offset_of!(OpenVmmHyperVApiV1, kvp_get_ip_info),
        offset_of!(OpenVmmHyperVApiV1, kvp_set_ip_info),
    ];

    assert_eq!(offsets, HEADER_API_V1_OFFSETS);
    assert_eq!(
        offset_of!(OpenVmmHyperVApiV1, reserved_modify),
        HEADER_API_V1_RESERVED_MODIFY_OFFSET
    );
}

fn assert_event_layout() {
    let size_align = [
        size_of::<OpenVmmHyperVEvent>(),
        align_of::<OpenVmmHyperVEvent>(),
    ];
    let offsets = [
        offset_of!(OpenVmmHyperVEvent, struct_size),
        offset_of!(OpenVmmHyperVEvent, kind),
        offset_of!(OpenVmmHyperVEvent, sequence),
        offset_of!(OpenVmmHyperVEvent, exit_code),
        offset_of!(OpenVmmHyperVEvent, has_exit_code),
        offset_of!(OpenVmmHyperVEvent, reserved),
    ];

    assert_eq!(size_align, HEADER_EVENT_SIZE_ALIGN);
    assert_eq!(offsets, HEADER_EVENT_OFFSETS);
}

// Test: Rust ABI structs match the layout required by the C header.
// Expected: Sizes, alignments, and field offsets match the ABI contract.
#[test]
fn abi_layout_matches_c_header_contract() {
    assert_enum_layout();
    assert_host_params_layout();
    assert_create_params_layout();
    assert_api_v1_size_align();
    assert_api_v1_offsets();
    assert_event_layout();
}

// Test: API lookup validates pointers, ABI versions, and caller-provided size.
// Expected: Invalid inputs are rejected; a valid table is fully initialized.
#[test]
fn get_api_validates_version_and_struct_size() {
    let host = HostParamsFixture::new();
    let host_params = host.params();
    let mut api = MaybeUninit::<OpenVmmHyperVApiV1>::uninit();
    // SAFETY: Passing null explicitly to verify E_POINTER validation.
    let null_hrs = unsafe {
        [
            OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION, &host_params, ptr::null_mut()),
            OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION, ptr::null(), api.as_mut_ptr()),
        ]
    };
    assert_eq!(null_hrs, [win32::HR_POINTER; 2]);

    // SAFETY: The API reads this initialized field, and the final call writes
    // the complete table before `assume_init`.
    unsafe {
        ptr::addr_of_mut!((*api.as_mut_ptr()).struct_size).write(TOO_SMALL_API_SIZE);
        assert_eq!(
            OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION, &host_params, api.as_mut_ptr()),
            win32::HR_INVALIDARG
        );

        ptr::addr_of_mut!((*api.as_mut_ptr()).struct_size)
            .write(size_of::<OpenVmmHyperVApiV1>() as u32);
        assert_eq!(
            OpenVmmHyperVGetApi(UNSUPPORTED_ABI_VERSION, &host_params, api.as_mut_ptr()),
            win32::HR_NOINTERFACE
        );

        assert_eq!(
            OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION, &host_params, api.as_mut_ptr()),
            win32::HR_OK
        );
        let initialized = api.assume_init();
        assert_eq!(initialized.abi_version, OPENVMM_HYPERV_ABI_VERSION);
        assert!(initialized.reserved_detach.is_null());
        assert!(initialized.reserved_attach.is_null());
        assert!(initialized.reserved_modify.is_null());
        assert_eq!(
            initialized.struct_size,
            size_of::<OpenVmmHyperVApiV1>() as u32
        );
    }
}

// Test: API lookup with a caller table that is larger than the V1 table.
// Expected: The call fills the V1 table, sets `struct_size` to the V1 size,
// and does not write past the V1 table.
#[test]
fn get_api_fills_v1_into_larger_table() {
    #[repr(C)]
    struct LargerTable {
        api: MaybeUninit<OpenVmmHyperVApiV1>,
        tail: [u8; EXTRA_STRUCT_SIZE_BYTES as usize],
    }

    let host = HostParamsFixture::new();
    let host_params = host.params();
    let mut table = LargerTable {
        api: MaybeUninit::uninit(),
        tail: [TABLE_TAIL_BYTE; EXTRA_STRUCT_SIZE_BYTES as usize],
    };
    let api = table.api.as_mut_ptr();
    // SAFETY: `api` points to writable storage larger than the V1 table, and
    // its `struct_size` field is initialized before the call. The fields read
    // back are initialized by the successful call.
    unsafe {
        ptr::addr_of_mut!((*api).struct_size)
            .write(size_of::<OpenVmmHyperVApiV1>() as u32 + EXTRA_STRUCT_SIZE_BYTES);
        ptr::addr_of_mut!((*api).abi_version).write(UNWRITTEN_ABI_VERSION);
        assert_eq!(
            OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION, &host_params, api),
            win32::HR_OK
        );
        assert_eq!(
            ptr::addr_of!((*api).struct_size).read(),
            size_of::<OpenVmmHyperVApiV1>() as u32
        );
        assert_eq!(
            ptr::addr_of!((*api).abi_version).read(),
            OPENVMM_HYPERV_ABI_VERSION
        );
    }
    assert_eq!(
        table.tail,
        [TABLE_TAIL_BYTE; EXTRA_STRUCT_SIZE_BYTES as usize]
    );
}

// Test: API lookup with invalid host parameters, including the function table
// that a caller built for the two-parameter signature passes.
// Expected: Each call reports `HR_INVALIDARG` and does not write the table.
#[test]
fn get_api_rejects_invalid_host_params() {
    let host = HostParamsFixture::new();
    let mut too_long = vec![b'a'; trace::MAX_PROVIDER_NAME_BYTES + 1];
    too_long.push(0);
    let bad_names: [&[u8]; 3] = [b"\0", b"\xff\0", &too_long];
    let mut cases = vec![
        OpenVmmHyperVHostParams {
            struct_size: size_of::<OpenVmmHyperVHostParams>() as u32 + EXTRA_STRUCT_SIZE_BYTES,
            ..host.params()
        },
        OpenVmmHyperVHostParams {
            reserved: 1,
            ..host.params()
        },
        OpenVmmHyperVHostParams {
            trace_provider_id: Guid::ZERO,
            ..host.params()
        },
        OpenVmmHyperVHostParams {
            trace_provider_name: ptr::null(),
            ..host.params()
        },
    ];
    cases.extend(bad_names.map(|name| OpenVmmHyperVHostParams {
        trace_provider_name: name.as_ptr().cast(),
        ..host.params()
    }));
    for params in &cases {
        // SAFETY: Each name is null or NUL-terminated and outlives the call.
        assert_eq!(unsafe { get_api(params) }, win32::HR_INVALIDARG);
    }

    let table = api_v1_table(size_of::<OpenVmmHyperVApiV1>() as u32);
    // SAFETY: `table` is readable, aligned, and larger than the host
    // parameters, and its `struct_size` does not match them.
    let hr = unsafe { get_api(ptr::from_ref(&table).cast()) };
    assert_eq!(hr, win32::HR_INVALIDARG);
}

// Test: API lookup after an earlier lookup set the ETW provider.
// Expected: The same provider succeeds again. A different GUID, name, or
// keyword reports `ERROR_ALREADY_INITIALIZED` and does not write the table.
#[test]
fn get_api_keeps_the_first_provider() {
    let host = HostParamsFixture::new();
    // SAFETY: The fixture owns the NUL-terminated provider name.
    unsafe {
        assert_eq!(get_api(&host.params()), win32::HR_OK);
        assert_eq!(get_api(&host.params()), win32::HR_OK);
    }

    let mut other_id = host.provider.id;
    other_id.data1 ^= 1;
    let other_name = b"OpenVmm.HyperVAdapter.Other\0";
    let others = [
        OpenVmmHyperVHostParams {
            trace_provider_id: other_id,
            ..host.params()
        },
        OpenVmmHyperVHostParams {
            trace_provider_name: other_name.as_ptr().cast(),
            ..host.params()
        },
        OpenVmmHyperVHostParams {
            trace_keyword: host.provider.keyword << 1,
            ..host.params()
        },
    ];
    for params in &others {
        // SAFETY: Each name is NUL-terminated and outlives the call.
        let hr = unsafe { get_api(params) };
        assert_eq!(hr, win32::hr_from_win32(ERROR_ALREADY_INITIALIZED));
    }
}

// Test: Creating a worker with null parameters or output storage.
// Expected: The call reports `HR_POINTER`, clears no invalid storage, and
// reports the null-parameter error when the output pointer is valid.
#[test]
fn abi_create_worker_rejects_null_parameters() {
    let mut worker = ptr::null_mut();
    assert_eq!(
        // SAFETY: Null pointers deliberately exercise FFI validation.
        unsafe { abi_create_worker(ptr::null(), ptr::null_mut()) },
        win32::HR_POINTER
    );
    assert_eq!(
        // SAFETY: `worker` is valid writable output storage.
        unsafe { abi_create_worker(ptr::null(), &mut worker) },
        win32::HR_POINTER
    );
    assert!(worker.is_null());
    let err = create_worker_error(ptr::null());
    let message = ErrorChain(&err.kind).to_string();
    assert_eq!(err.hr(), win32::HR_POINTER);
    assert!(message.contains(ERR_PARAMS_NULL), "{message}");
}

// Test: Creating a worker with non-zero reserved bytes.
// Expected: The call returns `HR_INVALIDARG`, records the field error, and
// leaves the output handle null.
#[test]
fn abi_create_worker_rejects_nonzero_reserved_bytes() {
    let fixture = CreateParamsFixture::new();
    let params = OpenVmmHyperVCreateParams {
        reserved: [1, 0, 0],
        ..fixture.params()
    };
    assert_create_worker_rejected(&params, ERR_RESERVED_BYTES);
}

// Test: Creating a worker with an unknown COM1 pipe mode.
// Expected: The call returns `HR_INVALIDARG` and records the mode error.
#[test]
fn abi_create_worker_rejects_unknown_pipe_mode() {
    let fixture = CreateParamsFixture::new();
    let params = OpenVmmHyperVCreateParams {
        com1_pipe_mode: INVALID_PIPE_MODE,
        ..fixture.params()
    };
    assert_create_worker_rejected(&params, ERR_PIPE_MODE);
}

// Test: Creating a worker without a JSON buffer.
// Expected: The call returns `HR_INVALIDARG` with the required-buffer error.
#[test]
fn abi_create_worker_rejects_missing_json() {
    let fixture = CreateParamsFixture::new();
    let params = OpenVmmHyperVCreateParams {
        vm_config_json: ptr::null(),
        vm_config_json_bytes: 0,
        ..fixture.params()
    };
    assert_create_worker_rejected(&params, ERR_JSON_REQUIRED);
}

// Test: Creating a worker with a JSON buffer over the configured size limit.
// Expected: The call rejects the length before parsing the buffer.
#[test]
fn abi_create_worker_rejects_oversized_json() {
    let mut fixture = CreateParamsFixture::new();
    fixture.json.resize(OVERSIZED_JSON_BYTES as usize, 0);
    let params = OpenVmmHyperVCreateParams {
        vm_config_json_bytes: OVERSIZED_JSON_BYTES,
        ..fixture.params()
    };
    assert_create_worker_rejected(&params, ERR_JSON_REQUIRED);
}

// Test: Creating a worker with malformed HCS JSON.
// Expected: The call returns `HR_INVALIDARG` and preserves the parser context.
#[test]
fn abi_create_worker_rejects_malformed_json() {
    let fixture = CreateParamsFixture {
        json: INVALID_HCS_JSON.to_vec(),
        ..CreateParamsFixture::new()
    };
    let params = fixture.params();
    assert_create_worker_rejected(&params, ERR_JSON_PARSE);
}

// Test: Creating a worker with a path-traversal VM ID.
// Expected: The call returns `HR_INVALIDARG` with the VM ID validation error.
#[test]
fn abi_create_worker_rejects_invalid_vm_id() {
    let fixture = CreateParamsFixture {
        vm_id: wide(INVALID_VM_ID),
        ..CreateParamsFixture::new()
    };
    let params = fixture.params();
    assert_create_worker_rejected(&params, ERR_VM_ID);
}

// Test: Creating a worker with a non-pipe COM1 path in HCS JSON.
// Expected: The call returns `HR_INVALIDARG` with the COM1 path context.
#[test]
fn abi_create_worker_rejects_non_pipe_com1_path() {
    let fixture = CreateParamsFixture {
        json: INVALID_PIPE_HCS_JSON.to_vec(),
        ..CreateParamsFixture::new()
    };
    let params = fixture.params();
    assert_create_worker_rejected(&params, ERR_INVALID_PIPE);
}

// Test: Creating a worker with an unsupported create-parameter structure size.
// Expected: The call returns `HR_INVALIDARG` with the size mismatch error.
#[test]
fn abi_create_worker_rejects_oversized_struct() {
    let fixture = CreateParamsFixture::new();
    let params = OpenVmmHyperVCreateParams {
        struct_size: size_of::<OpenVmmHyperVCreateParams>() as u32 + EXTRA_STRUCT_SIZE_BYTES,
        ..fixture.params()
    };
    assert_create_worker_rejected(&params, ERR_STRUCT_SIZE);
}

/// One completion reported through the C callback.
#[derive(Debug)]
struct Done {
    id: u64,
    hr: HRESULT,
    sequence: u64,
}

/// Collects C callbacks; its address is the callback context.
struct Calls {
    done_tx: mpsc::Sender<Done>,
    done_rx: mpsc::Receiver<Done>,
    state_tx: mpsc::Sender<(HRESULT, OpenVmmHyperVVmState)>,
    state_rx: mpsc::Receiver<(HRESULT, OpenVmmHyperVVmState)>,
    event_tx: mpsc::Sender<OpenVmmHyperVEvent>,
    event_rx: mpsc::Receiver<OpenVmmHyperVEvent>,
}

const WAIT: Duration = Duration::from_secs(30);

impl Calls {
    fn new() -> Self {
        let (done_tx, done_rx) = mpsc::channel();
        let (state_tx, state_rx) = mpsc::channel();
        let (event_tx, event_rx) = mpsc::channel();
        Self {
            done_tx,
            done_rx,
            state_tx,
            state_rx,
            event_tx,
            event_rx,
        }
    }

    fn ctx(&self) -> *mut c_void {
        ptr::from_ref(self).cast_mut().cast()
    }

    fn done(&self) -> Done {
        self.done_rx.recv_timeout(WAIT).expect("completion")
    }

    /// Runs an accepted operation and waits for its completion.
    fn run(
        &self,
        f: impl FnOnce(Option<OpenVmmHyperVOnCompleteFn>, *mut c_void, *mut u64) -> HRESULT,
    ) -> Done {
        let mut id = 0;
        assert_eq!(f(Some(record_done), self.ctx(), &mut id), win32::HR_OK);
        let done = self.done();
        assert_eq!(done.id, id);
        done
    }

    fn state(&self, worker: *mut OpenVmmHyperVWorker) -> OpenVmmHyperVVmState {
        // SAFETY: `worker` is live and `self` outlives the callback.
        let hr = unsafe { abi_query_state(worker, Some(record_state), self.ctx()) };
        assert_eq!(hr, win32::HR_OK);
        let (hr, state) = self.state_rx.recv_timeout(WAIT).expect("state");
        assert_eq!(hr, win32::HR_OK);
        state
    }

    /// Destroys `worker` and waits for its final callback.
    fn destroy(&self, worker: *mut OpenVmmHyperVWorker) {
        // SAFETY: `worker` is live and not used afterwards.
        let hr = unsafe { abi_destroy_worker(worker, Some(record_done), self.ctx()) };
        assert_eq!(hr, win32::HR_OK);
        let done = self.done();
        assert_eq!((done.id, done.hr, done.sequence), (0, win32::HR_OK, 0));
    }

    fn assert_idle(&self) {
        assert!(matches!(
            self.done_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        assert!(matches!(
            self.state_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        assert!(matches!(
            self.event_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
    }
}

/// # Safety
///
/// `ctx` must point to a live [`Calls`].
unsafe extern "system" fn record_done(ctx: *mut c_void, id: u64, hr: HRESULT, sequence: u64) {
    // SAFETY: Tests pass a live `Calls` as the context.
    let calls = unsafe { &*ctx.cast::<Calls>() };
    let _ = calls.done_tx.send(Done { id, hr, sequence });
}

/// # Safety
///
/// `ctx` must point to a live [`Calls`].
unsafe extern "system" fn record_state(ctx: *mut c_void, hr: HRESULT, state: OpenVmmHyperVVmState) {
    // SAFETY: Tests pass a live `Calls` as the context.
    let calls = unsafe { &*ctx.cast::<Calls>() };
    let _ = calls.state_tx.send((hr, state));
}

/// # Safety
///
/// `ctx` must point to a live [`Calls`].
unsafe extern "system" fn record_event(ctx: *mut c_void, event: *const OpenVmmHyperVEvent) {
    // SAFETY: Tests pass a live `Calls` as the context, and `event` is
    // valid for the duration of the call.
    let (calls, event) = unsafe { (&*ctx.cast::<Calls>(), *event) };
    let _ = calls.event_tx.send(event);
}

fn into_raw(harness: &mut MockServerHarness) -> *mut OpenVmmHyperVWorker {
    let worker = harness.worker.take().expect("worker");
    Box::into_raw(Box::new(AbiWorker::new(worker))).cast()
}

// Test: ABI calls reject a null worker for handle and process queries.
// Expected: Each operation returns `HR_POINTER` and invokes no callback.
#[test]
fn abi_null_worker_and_callback_guards() {
    let mut handle: HANDLE = ptr::null_mut();
    let mut pid: u32 = 0;
    let calls = Calls::new();
    let cb = Some(record_done as OpenVmmHyperVOnCompleteFn);
    let ctx = calls.ctx();
    let null = ptr::null_mut();

    // SAFETY: Explicitly testing null-pointer validation across every ABI fn.
    unsafe {
        assert_eq!(abi_destroy_worker(null, cb, ctx), win32::HR_POINTER);
        assert_eq!(
            abi_duplicate_process_handle(null, &mut handle),
            win32::HR_POINTER
        );
        assert_eq!(
            abi_duplicate_job_handle(null, &mut handle),
            win32::HR_POINTER
        );
        assert_eq!(abi_get_process_id(null, &mut pid), win32::HR_POINTER);
    }
    calls.assert_idle();
}

// Test: `write_handle` with a null output pointer.
// Expected: It returns `HR_POINTER` and does not duplicate a handle.
#[test]
fn write_handle_checks_output_before_duplicating() {
    // SAFETY: `write_handle` accepts a null output pointer.
    let hr = unsafe {
        write_handle(ptr::null_mut(), || {
            panic!("duplicated a handle for a null output pointer")
        })
    };
    assert_eq!(hr, win32::HR_POINTER);
}

// Test: ABI operations reject a null worker before accepting callbacks.
// Expected: Each operation returns `HR_POINTER` and invokes no callback.
#[test]
fn abi_null_worker_operation_guards() {
    let mut id = 0;
    let calls = Calls::new();
    let cb = Some(record_done as OpenVmmHyperVOnCompleteFn);
    let ctx = calls.ctx();
    let null = ptr::null_mut();

    // SAFETY: Explicitly testing null-pointer validation across ABI operations.
    unsafe {
        assert_eq!(abi_initialize(null, cb, ctx, &mut id), win32::HR_POINTER);
        assert_eq!(abi_start(null, cb, ctx, &mut id), win32::HR_POINTER);
        assert_eq!(abi_pause(null, cb, ctx, &mut id), win32::HR_POINTER);
        assert_eq!(abi_resume(null, cb, ctx, &mut id), win32::HR_POINTER);
        assert_eq!(abi_shutdown(null, 0, cb, ctx, &mut id), win32::HR_POINTER);
        assert_eq!(
            abi_guest_shutdown(
                null,
                OpenVmmHyperVGuestPowerOp::PowerOff as u32,
                0,
                cb,
                ctx,
                &mut id
            ),
            win32::HR_POINTER
        );
        assert_eq!(abi_power_off(null, cb, ctx, &mut id), win32::HR_POINTER);
        assert_eq!(abi_cancel(null, 1), win32::HR_POINTER);
        assert_eq!(
            abi_query_state(null, Some(record_state), ctx),
            win32::HR_POINTER
        );
    }
    calls.assert_idle();
}

// Test: The FFI panic boundary catches a Rust panic.
// Expected: It returns `HR_UNEXPECTED` instead of unwinding into the caller.
#[test]
fn ffi_try_catches_panics_and_returns_e_unexpected() {
    let hr = ffi_try_hr(|| {
        panic!("{PANIC_TEST_MESSAGE}");
    });
    assert_eq!(hr, win32::HR_UNEXPECTED);
}

const MOCK_PROCESS_ID: u32 = 7777;
const INVALID_GUEST_POWER_OPS: [u32; 2] = [0, 99];
const UNKNOWN_OPERATION_ID: u64 = u64::MAX;

fn assert_worker_synchronous_guards(raw: *mut OpenVmmHyperVWorker, calls: &Calls) {
    let mut pid = 0;
    let mut job: HANDLE = ptr::null_mut();
    let mut id = 0;
    let ctx = calls.ctx();
    // SAFETY: `raw` is a live worker handle.
    unsafe {
        assert_eq!(abi_get_process_id(raw, &mut pid), win32::HR_OK);
        assert!(abi_duplicate_job_handle(raw, &mut job) < 0);
        assert_eq!(abi_start(raw, None, ctx, &mut id), win32::HR_POINTER);
        assert_eq!(
            abi_start(raw, Some(record_done), ctx, ptr::null_mut()),
            win32::HR_POINTER
        );
        assert_eq!(abi_query_state(raw, None, ctx), win32::HR_POINTER);
        for bad in INVALID_GUEST_POWER_OPS {
            assert_eq!(
                abi_guest_shutdown(raw, bad, 0, Some(record_done), ctx, &mut id),
                win32::HR_INVALIDARG
            );
        }
    }
    assert_eq!(pid, MOCK_PROCESS_ID);
    assert!(job.is_null());
    calls.assert_idle();
}

fn run_state_transitions(raw: *mut OpenVmmHyperVWorker, calls: &Calls) -> Vec<u64> {
    let mut sequences = Vec::new();
    for (op, state) in [
        (
            abi_start as OpenVmmHyperVOpFn,
            OpenVmmHyperVVmState::Running,
        ),
        (abi_pause, OpenVmmHyperVVmState::Paused),
        (abi_resume, OpenVmmHyperVVmState::Running),
    ] {
        // SAFETY: `raw` is live; Calls supplies valid callback arguments.
        let done = calls.run(|callback, context, id| unsafe { op(raw, callback, context, id) });
        assert_eq!(done.hr, win32::HR_OK);
        sequences.push(done.sequence);
        assert_eq!(calls.state(raw), state);
    }
    sequences
}

fn run_shutdown_operations(raw: *mut OpenVmmHyperVWorker, calls: &Calls) -> Vec<u64> {
    let mut sequences = Vec::new();
    // SAFETY: `raw` is live; Calls supplies valid callback arguments.
    let done = calls.run(|callback, context, id| unsafe {
        abi_guest_shutdown(
            raw,
            OpenVmmHyperVGuestPowerOp::Reboot as u32,
            FORCE,
            callback,
            context,
            id,
        )
    });
    assert_eq!(done.hr, win32::HR_OK);
    sequences.push(done.sequence);
    // SAFETY: `raw` is live; Calls supplies valid callback arguments.
    let done = calls
        .run(|callback, context, id| unsafe { abi_shutdown(raw, NO_FORCE, callback, context, id) });
    assert_eq!(done.hr, win32::HR_OK);
    sequences.push(done.sequence);
    for _ in 0..POWER_OFF_REPEAT_COUNT {
        // SAFETY: `raw` is live; Calls supplies valid callback arguments.
        let done =
            calls.run(|callback, context, id| unsafe { abi_power_off(raw, callback, context, id) });
        assert_eq!(done.hr, win32::HR_OK);
        sequences.push(done.sequence);
    }
    sequences
}

fn assert_rejected_after_teardown(raw: *mut OpenVmmHyperVWorker, calls: &Calls) {
    // SAFETY: `raw` is a live worker handle.
    unsafe {
        let done = calls.run(|callback, context, id| abi_start(raw, callback, context, id));
        assert_eq!(done.hr, win32::hr_from_win32(ERROR_INVALID_STATE));
        assert_eq!(done.sequence, 0);
        assert_eq!(abi_cancel(raw, UNKNOWN_OPERATION_ID), win32::HR_OK);
    }
}

// Test: A worker's lifecycle operations round-trip through the C ABI.
// Expected: State and sequence ordering are preserved; invalid operations
// report errors and synchronous rejects do not invoke callbacks.
#[test]
fn abi_full_lifecycle_roundtrip_against_mock_server() {
    let mut harness = MockServerHarness::start(MOCK_PROCESS_ID, true);
    let raw = into_raw(&mut harness);
    let calls = Calls::new();
    assert_worker_synchronous_guards(raw, &calls);
    let mut sequences = run_state_transitions(raw, &calls);
    sequences.extend(run_shutdown_operations(raw, &calls));
    assert_rejected_after_teardown(raw, &calls);
    assert!(
        sequences
            .windows(SEQUENCE_PAIR_SIZE)
            .all(|pair| pair[0] < pair[1]),
        "{sequences:?}"
    );
    calls.destroy(raw);
    calls.assert_idle();
    harness.shutdown_server();
}

fn cancel_shutdown_with_queued_pause(raw: *mut OpenVmmHyperVWorker, calls: &Calls) -> (u64, u64) {
    let ctx = calls.ctx();
    let mut shutdown_id = 0;
    let mut pause_id = 0;
    // SAFETY: `raw` is live and `calls` outlives every callback.
    unsafe {
        let done = calls.run(|cb, ctx, id| abi_start(raw, cb, ctx, id));
        assert_eq!(done.hr, win32::HR_OK);
        assert_eq!(
            abi_shutdown(raw, 0, Some(record_done), ctx, &mut shutdown_id),
            win32::HR_OK
        );
        assert_eq!(
            abi_pause(raw, Some(record_done), ctx, &mut pause_id),
            win32::HR_OK
        );
        assert!(pause_id > shutdown_id);
        assert_eq!(abi_cancel(raw, shutdown_id), win32::HR_OK);
        let done = calls.done();
        assert_eq!((done.id, done.hr), (shutdown_id, E_ABORT));
    }
    (shutdown_id, pause_id)
}

fn assert_destroy_aborts_queued_pause(raw: *mut OpenVmmHyperVWorker, calls: &Calls, pause_id: u64) {
    let ctx = calls.ctx();
    // SAFETY: `raw` is live and `calls` outlives the destroy callback.
    unsafe {
        assert_eq!(
            abi_destroy_worker(raw, Some(record_done), ctx),
            win32::HR_OK
        );
        let pause = calls.done();
        assert_eq!(pause.id, pause_id);
        let destroyed = calls.done();
        assert_eq!((destroyed.id, destroyed.hr), (0, win32::HR_OK));
    }
}

// Test: Cancelling graceful shutdown while a pause is queued, then destroying.
// Expected: Shutdown and pause report `E_ABORT`; destroy completes last.
#[test]
fn abi_cancel_reports_e_abort_and_destroy_completes_last() {
    let mut harness =
        MockServerHarness::start_with_options(CANCEL_TEST_PROCESS_ID, true, false, None);
    let raw = into_raw(&mut harness);
    let calls = Calls::new();
    let (_, pause_id) = cancel_shutdown_with_queued_pause(raw, &calls);
    assert_destroy_aborts_queued_pause(raw, &calls, pause_id);
    calls.assert_idle();
    harness.shutdown_server();
}

// Test: A guest halt is delivered to the registered C event callback.
// Expected: The callback receives a sized `GuestHalted` event without exit
// code data.
#[test]
fn abi_guest_halt_is_forwarded_as_c_event() {
    let calls = Calls::new();
    let on_event = c_event_forwarder(record_event, calls.ctx());
    let mut harness = MockServerHarness::start_with_options(
        GUEST_HALT_TEST_PROCESS_ID,
        true,
        true,
        Some(on_event),
    );
    harness.trigger_guest_halt();
    let event = calls.event_rx.recv_timeout(WAIT).expect("event");
    assert_eq!(event.struct_size, size_of::<OpenVmmHyperVEvent>() as u32);
    assert_eq!(event.kind, OpenVmmHyperVEventKind::GuestHalted as u32);
    assert_ne!(event.sequence, 0);
    assert_eq!(event.has_exit_code, 0);

    let raw = into_raw(&mut harness);
    calls.destroy(raw);
    harness.shutdown_server();
}

// Test: Dropping an accepted completion and completing another operation.
// Expected: Each operation invokes exactly one callback with its own result.
#[test]
fn dropped_completion_reports_e_abort_once() {
    let calls = Calls::new();
    drop(CCompletion::new(
        record_done,
        calls.ctx(),
        DROPPED_OPERATION_ID,
    ));
    let done = calls.done();
    assert_eq!(
        (done.id, done.hr, done.sequence),
        (DROPPED_OPERATION_ID, E_ABORT, 0)
    );
    CCompletion::new(record_done, calls.ctx(), COMPLETED_OPERATION_ID)
        .complete(Ok(TEST_COMPLETION_SEQUENCE));
    let done = calls.done();
    assert_eq!(
        (done.id, done.hr, done.sequence),
        (
            COMPLETED_OPERATION_ID,
            win32::HR_OK,
            TEST_COMPLETION_SEQUENCE
        )
    );
    calls.assert_idle();
}

/// Records through `record_done` and panics for [`PANIC_SEQUENCE`] before
/// the C callback runs.
fn record_or_panic(context: usize) -> impl Fn(Result<u64, HRESULT>) + Send + 'static {
    move |res| {
        let (hr, sequence) = match res {
            Ok(PANIC_SEQUENCE) => panic!("{PANIC_TEST_MESSAGE}"),
            Ok(sequence) => (win32::HR_OK, sequence),
            Err(hr) => (hr, 0),
        };
        // SAFETY: Tests pass a live `Calls` as the context.
        unsafe { record_done(context as *mut c_void, HOST_CALLBACK_ID, hr, sequence) }
    }
}

// Test: A host callback whose delivery panics, one that is dropped, and one
// that completes.
// Expected: Each invokes the C callback exactly once, with `E_UNEXPECTED`,
// `E_ABORT`, and its result.
#[test]
fn host_callback_reports_each_outcome_once() {
    let calls = Calls::new();
    let context = calls.ctx() as usize;
    let trace = Arc::new(VmTrace::new(String::new()));
    let callback = || HostCallback::new(Arc::clone(&trace), record_or_panic(context));
    for (outcome, expected) in [
        (Some(PANIC_SEQUENCE), (win32::HR_UNEXPECTED, 0)),
        (None, (E_ABORT, 0)),
        (
            Some(TEST_COMPLETION_SEQUENCE),
            (win32::HR_OK, TEST_COMPLETION_SEQUENCE),
        ),
    ] {
        match outcome {
            Some(sequence) => callback().complete(Ok(sequence)),
            None => drop(callback()),
        }
        let done = calls.done();
        assert_eq!(
            (done.id, done.hr, done.sequence),
            (HOST_CALLBACK_ID, expected.0, expected.1)
        );
        calls.assert_idle();
    }
}

async fn panicking_request() -> Result<u64, io::Error> {
    panic!("{PANIC_TEST_MESSAGE}")
}

// Test: A callback request panics on the VM's IOCP thread.
// Expected: Its C callback reports `E_UNEXPECTED`, and the thread still
// serves a state query and the destroy completion.
#[test]
fn panicking_callback_request_reports_e_unexpected() {
    let mut harness = MockServerHarness::start(PANIC_TEST_PROCESS_ID, true);
    let raw = into_raw(&mut harness);
    let calls = Calls::new();
    // SAFETY: `raw` is a live worker handle.
    let abi = unsafe { worker_ref(raw) }.expect("worker");
    spawn_callback(
        abi,
        "test-panicking-request",
        panicking_request(),
        record_or_panic(calls.ctx() as usize),
    );
    let done = calls.done();
    assert_eq!((done.id, done.hr), (HOST_CALLBACK_ID, win32::HR_UNEXPECTED));
    calls.state(raw);
    calls.destroy(raw);
    calls.assert_idle();
    harness.shutdown_server();
}
