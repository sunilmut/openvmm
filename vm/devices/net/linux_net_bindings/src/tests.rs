// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::gen_if as interfaces;
use super::gen_if_tun as tun;
use std::mem::{align_of, offset_of, size_of};
use test_with_tracing::test;

// Test: Check native 64-bit Linux interface ioctl offsets and extents.
// Expected: Names occupy the first 16 bytes, unions are naturally aligned,
//       and hardware-map fields retain their C layout.
#[test]
fn interface_request_configuration_and_hardware_map_match_linux_abi() {
    assert_eq!(
        (
            size_of::<interfaces::ifreq>(),
            align_of::<interfaces::ifreq>()
        ),
        (40, 8)
    );
    assert_eq!(offset_of!(interfaces::ifreq, ifr_ifrn), 0);
    assert_eq!(offset_of!(interfaces::ifreq, ifr_ifru), 16);
    assert_eq!(size_of::<interfaces::ifreq__bindgen_ty_1>(), 16);
    assert_eq!(size_of::<interfaces::ifreq__bindgen_ty_2>(), 24);
    assert_eq!(
        (
            size_of::<interfaces::ifconf>(),
            align_of::<interfaces::ifconf>()
        ),
        (16, 8)
    );
    assert_eq!(offset_of!(interfaces::ifconf, ifc_len), 0);
    assert_eq!(offset_of!(interfaces::ifconf, ifc_ifcu), 8);
    assert_eq!(size_of::<interfaces::ifmap>(), 24);
    assert_eq!(offset_of!(interfaces::ifmap, mem_start), 0);
    assert_eq!(offset_of!(interfaces::ifmap, mem_end), 8);
    assert_eq!(offset_of!(interfaces::ifmap, base_addr), 16);
    assert_eq!(offset_of!(interfaces::ifmap, irq), 18);
    assert_eq!(offset_of!(interfaces::ifmap, dma), 19);
    assert_eq!(offset_of!(interfaces::ifmap, port), 20);
}

// Test: Construct default configuration without a buffer or protocol descriptor.
// Expected: Neither bytes nor a data pointer are advertised until configured.
#[test]
fn default_interface_configuration_advertises_no_buffer_or_protocol_data() {
    let configuration = interfaces::ifconf::default();
    assert_eq!(configuration.ifc_len, 0);
    let settings = interfaces::if_settings::default();
    assert_eq!(settings.type_, 0);
    assert_eq!(settings.size, 0);
    // SAFETY: These pointer union members are initialized by their defaults.
    unsafe {
        assert!(configuration.ifc_ifcu.ifcu_buf.is_null());
        assert!(settings.ifs_ifsu.raw_hdlc.is_null());
    }
}

// Test: Invoke every TUN ioctl wrapper with an invalid descriptor and live storage.
// Expected: All return EBADF and preserve the request name, flags and header size.
#[test]
fn tun_ioctl_wrappers_propagate_invalid_descriptor_errors() {
    let mut request = interfaces::ifreq::default();
    let name = *b"test-tap-012345\0";
    request.ifr_ifrn.ifrn_name = name.map(|byte| byte as std::os::raw::c_char);
    let flags = (tun::IFF_TAP | tun::IFF_NO_PI | tun::IFF_VNET_HDR) as i16;
    request.ifr_ifru.ifru_flags = flags;
    let mut header_size = 0x1234;
    // SAFETY: Pointer arguments reference initialized live storage of the required types.
    // Descriptor -1 cannot identify a device or mutate any host network configuration.
    let results = unsafe {
        [
            ("set interface", super::tun_set_iff(-1, &request)),
            ("set offload", super::tun_set_offload(-1, 0x55)),
            ("get interface", super::tun_get_iff(-1, &mut request)),
            (
                "get header size",
                super::tun_get_vnet_hdr_sz(-1, &mut header_size),
            ),
            (
                "set header size",
                super::tun_set_vnet_hdr_sz(-1, &header_size),
            ),
        ]
    };
    for (operation, result) in results {
        assert_eq!(result, Err(nix::errno::Errno::EBADF), "{operation}");
    }
    assert_eq!(header_size, 0x1234);
    // SAFETY: Both members were initialized above; a failed ioctl preserves them.
    unsafe {
        assert_eq!(request.ifr_ifrn.ifrn_name.map(|byte| byte as u8), name);
        assert_eq!(request.ifr_ifru.ifru_flags, flags);
    }
}

// Test: Check Ethernet, packet-info and BPF descriptors against the Linux ABI.
// Expected: Fields retain kernel offsets; an empty BPF program has no pointer.
#[test]
fn tun_packet_and_bpf_headers_match_kernel_layout_and_empty_program_contract() {
    assert_eq!(
        (size_of::<tun::ethhdr>(), align_of::<tun::ethhdr>()),
        (14, 1)
    );
    assert_eq!(offset_of!(tun::ethhdr, h_dest), 0);
    assert_eq!(offset_of!(tun::ethhdr, h_source), 6);
    assert_eq!(offset_of!(tun::ethhdr, h_proto), 12);
    assert_eq!(size_of::<tun::tun_pi>(), 4);
    assert_eq!(offset_of!(tun::tun_pi, proto), 2);
    assert_eq!(size_of::<tun::sock_filter>(), 8);
    assert_eq!(offset_of!(tun::sock_filter, code), 0);
    assert_eq!(offset_of!(tun::sock_filter, jt), 2);
    assert_eq!(offset_of!(tun::sock_filter, jf), 3);
    assert_eq!(offset_of!(tun::sock_filter, k), 4);
    assert_eq!(
        (size_of::<tun::sock_fprog>(), align_of::<tun::sock_fprog>()),
        (16, 8)
    );
    assert_eq!(offset_of!(tun::sock_fprog, filter), 8);
    let program = tun::sock_fprog::default();
    assert_eq!(program.len, 0);
    assert!(program.filter.is_null());
}

// Test: Obtain const and mutable pointers to a two-address TUN filter tail.
// Expected: Both locate byte four, preserving flags, count and MAC bytes.
#[test]
fn tun_filter_tail_pointers_identify_adjacent_mac_storage() {
    #[repr(C)]
    struct FilterBuffer {
        header: tun::tun_filter,
        addresses: [[u8; 6]; 2],
    }
    let mut buffer = FilterBuffer {
        header: tun::tun_filter {
            flags: 1,
            count: 2,
            addr: tun::__IncompleteArrayField::new(),
        },
        addresses: [[0, 1, 2, 3, 4, 5], [0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54]],
    };
    assert_eq!(size_of::<tun::tun_filter>(), 4);
    assert_eq!(offset_of!(tun::tun_filter, addr), 4);
    assert_eq!(offset_of!(FilterBuffer, addresses), 4);
    assert_eq!(buffer.header.addr.as_ptr(), buffer.addresses.as_ptr());
    assert_eq!(
        buffer.header.addr.as_mut_ptr(),
        buffer.addresses.as_mut_ptr()
    );
    assert_eq!((buffer.header.flags, buffer.header.count), (1, 2));
    assert_eq!(
        buffer.addresses,
        [[0, 1, 2, 3, 4, 5], [0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54]]
    );
}

// Test: Read and mutate counted TUN MAC tails, including zero and full capacity.
// Expected: Only counted slots change; header fields and the guard are preserved.
#[test]
fn tun_filter_counted_tail_slices_preserve_header_and_adjacent_storage() {
    #[repr(C)]
    struct FilterBuffer {
        header: tun::tun_filter,
        addresses: [[u8; 6]; 4],
    }
    let first = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01];
    let second = [0x33, 0x33, 0x00, 0x00, 0x00, 0x02];
    let replacement = [0x01, 0x00, 0x5e, 0x7f, 0x12, 0x34];
    let third = [0x33, 0x33, 0xff, 0x12, 0x34, 0x56];
    let guard = [0xcc; 6];
    let mut buffer = FilterBuffer {
        header: tun::tun_filter {
            flags: 1,
            count: 2,
            addr: tun::__IncompleteArrayField::new(),
        },
        addresses: [first, second, third, guard],
    };
    // SAFETY: The repr(C) tail immediately follows the header, has four live MAC slots,
    // and both requested slices are limited to two slots with exclusive access for mutation.
    unsafe {
        let addresses = buffer
            .header
            .addr
            .as_slice(usize::from(buffer.header.count));
        assert_eq!(addresses, &[first, second]);
        let addresses = buffer
            .header
            .addr
            .as_mut_slice(usize::from(buffer.header.count));
        addresses[1] = replacement;
    }
    assert_eq!(buffer.addresses, [first, replacement, third, guard]);
    assert_eq!((buffer.header.flags, buffer.header.count), (1, 2));

    buffer.header.count = 0;
    // SAFETY: Even the empty slices have a valid aligned pointer into live storage.
    unsafe {
        assert!(buffer.header.addr.as_slice(0).is_empty());
        assert!(buffer.header.addr.as_mut_slice(0).is_empty());
    }
    assert_eq!(buffer.addresses, [first, replacement, third, guard]);
    assert_eq!((buffer.header.flags, buffer.header.count), (1, 0));

    buffer.header.count = 3;
    // SAFETY: Three initialized slots precede the guard, with no other live borrow.
    unsafe {
        let addresses = buffer.header.addr.as_mut_slice(3);
        assert_eq!(addresses, &[first, replacement, third]);
        addresses[2] = second;
        assert_eq!(
            buffer.header.addr.as_slice(3),
            &[first, replacement, second]
        );
    }
    assert_eq!(buffer.addresses, [first, replacement, second, guard]);
    assert_eq!((buffer.header.flags, buffer.header.count), (1, 3));
}

// Test: Exchange Ethernet and TUN packet-info headers with literal Linux bytes.
// Expected: MACs retain their positions and protocols use network byte order,
//       while packet-info flags use native order rather than swapping with proto.
#[test]
fn network_headers_encode_and_decode_exact_protocol_bytes() {
    let header = tun::ethhdr {
        h_dest: [0x33, 0x33, 0, 0, 0, 1],
        h_source: [2, 0x12, 0x34, 0x56, 0x78, 0x9a],
        h_proto: (tun::ETH_P_IPV6 as u16).to_be(),
    };
    // SAFETY: ethhdr is packed, contains only initialized integer fields and
    // occupies exactly 14 bytes, with no padding or pointer representations.
    let bytes = unsafe { std::slice::from_raw_parts(std::ptr::from_ref(&header).cast::<u8>(), 14) };
    assert_eq!(
        bytes,
        &[
            0x33, 0x33, 0, 0, 0, 1, 2, 0x12, 0x34, 0x56, 0x78, 0x9a, 0x86, 0xdd
        ]
    );

    let wire: [u8; 14] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 3, 4, 5, 6, 7, 8, 6];
    // SAFETY: The literal has the full packed header extent; all bit patterns
    // are valid for its integer fields. read_unaligned makes no alignment claim.
    let decoded = unsafe { wire.as_ptr().cast::<tun::ethhdr>().read_unaligned() };
    assert_eq!(decoded.h_dest, [0xff; 6]);
    assert_eq!(decoded.h_source, [2, 3, 4, 5, 6, 7]);
    assert_eq!(u16::from_be(decoded.h_proto), 0x0806);

    let packet_info = tun::tun_pi {
        flags: tun::TUN_PKT_STRIP as u16,
        proto: (tun::ETH_P_IP as u16).to_be(),
    };
    // SAFETY: tun_pi has two initialized u16 fields and no padding (four bytes).
    let bytes =
        unsafe { std::slice::from_raw_parts(std::ptr::from_ref(&packet_info).cast::<u8>(), 4) };
    let expected = if cfg!(target_endian = "little") {
        [1, 0, 8, 0]
    } else {
        [0, 1, 8, 0]
    };
    assert_eq!(bytes, &expected);

    let wire: [u8; 4] = [0, 0, 0x86, 0xdd];
    // SAFETY: Four initialized bytes fully represent the two u16 fields.
    let decoded = unsafe { wire.as_ptr().cast::<tun::tun_pi>().read_unaligned() };
    assert_eq!(decoded.flags, 0);
    assert_eq!(u16::from_be(decoded.proto), 0x86dd);
}
