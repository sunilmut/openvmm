// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Linux 64-bit ABI layout and ioctl error tests for TUN/TAP bindings.

// UNSAFETY: Calling unsafe ioctl wrappers, reading C union members, and
// inspecting raw wire bytes of packed C structs in ABI tests.
#![expect(unsafe_code)]

use super::gen_if as interfaces;
use super::gen_if_tun as tun;
use std::mem::align_of;
use std::mem::offset_of;
use std::mem::size_of;
use zerocopy::FromZeros;

// Test: Check native 64-bit Linux interface ioctl offsets and extents.
// Expected: Names occupy the first 16 bytes, unions are naturally aligned,
//       and hardware-map fields retain their C layout.
#[test]
fn interface_request_configuration_and_hardware_map_match_linux_abi() {
    assert_eq!(size_of::<interfaces::ifreq>(), 40);
    assert_eq!(align_of::<interfaces::ifreq>(), 8);
    assert_eq!(offset_of!(interfaces::ifreq, ifr_ifrn), 0);
    assert_eq!(offset_of!(interfaces::ifreq, ifr_ifru), 16);
    assert_eq!(size_of::<interfaces::ifreq__bindgen_ty_1>(), 16);
    assert_eq!(size_of::<interfaces::ifreq__bindgen_ty_2>(), 24);
    assert_eq!(size_of::<interfaces::ifconf>(), 16);
    assert_eq!(align_of::<interfaces::ifconf>(), 8);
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

// Test: Construct zeroed configuration without a buffer or protocol descriptor.
// Expected: Neither bytes nor a data pointer are advertised until configured.
#[test]
fn zeroed_interface_configuration_advertises_no_buffer_or_protocol_data() {
    let configuration = interfaces::ifconf::new_zeroed();
    assert_eq!(configuration.ifc_len, 0);
    let settings = interfaces::if_settings::new_zeroed();
    assert_eq!(settings.type_, 0);
    assert_eq!(settings.size, 0);
    // SAFETY: These pointer union members were zero-initialized above.
    unsafe {
        assert!(configuration.ifc_ifcu.ifcu_buf.is_null());
        assert!(settings.ifs_ifsu.raw_hdlc.is_null());
    }
}

// Test: Invoke every TUN ioctl wrapper with an invalid descriptor and storage.
// Expected: All return EBADF and preserve name, flags, and header size.
#[test]
fn tun_ioctl_wrappers_propagate_invalid_descriptor_errors() {
    let mut request = interfaces::ifreq::new_zeroed();
    let name = *b"test-tap-012345\0";
    request.ifr_ifrn.ifrn_name = name.map(|byte| byte as std::os::raw::c_char);
    let flags = (tun::IFF_TAP | tun::IFF_NO_PI | tun::IFF_VNET_HDR) as i16;
    request.ifr_ifru.ifru_flags = flags;
    let mut header_size = 0x1234;
    // SAFETY: Arguments point to live initialized storage; fd -1 cannot
    // refer to a host network device.
    let results = unsafe {
        [
            ("set iff", super::tun_set_iff(-1, &mut request)),
            ("set offload", super::tun_set_offload(-1, 0x55)),
            ("get iff", super::tun_get_iff(-1, &mut request)),
            ("get hdr", super::tun_get_vnet_hdr_sz(-1, &mut header_size)),
            ("set hdr", super::tun_set_vnet_hdr_sz(-1, &header_size)),
        ]
    };
    for (op, result) in results {
        assert_eq!(result, Err(nix::errno::Errno::EBADF), "{op}");
    }
    assert_eq!(header_size, 0x1234);
    // SAFETY: Both union fields were initialized above; EBADF preserves them.
    unsafe {
        assert_eq!(request.ifr_ifrn.ifrn_name.map(|b| b as u8), name);
        assert_eq!(request.ifr_ifru.ifru_flags, flags);
    }
}

// Test: Check Ethernet and TUN packet-info descriptors against Linux ABI.
// Expected: Struct sizes, alignments, and field offsets match kernel headers.
#[test]
fn tun_packet_headers_match_kernel_layout() {
    assert_eq!(size_of::<tun::ethhdr>(), 14);
    assert_eq!(align_of::<tun::ethhdr>(), 1);
    assert_eq!(offset_of!(tun::ethhdr, h_dest), 0);
    assert_eq!(offset_of!(tun::ethhdr, h_source), 6);
    assert_eq!(offset_of!(tun::ethhdr, h_proto), 12);
    assert_eq!(size_of::<tun::tun_pi>(), 4);
    assert_eq!(align_of::<tun::tun_pi>(), 2);
    assert_eq!(offset_of!(tun::tun_pi, flags), 0);
    assert_eq!(offset_of!(tun::tun_pi, proto), 2);
}

// Test: Check flexible-array TUN filter header and two-address tail layout.
// Expected: Empty filter occupies 4 bytes; tail starts immediately at byte 4.
#[test]
fn tun_filter_tail_layout_identifies_adjacent_mac_storage() {
    let filter = tun::tun_filter {
        flags: 1,
        count: 2,
        addr: [[0, 1, 2, 3, 4, 5], [0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54]],
    };
    assert_eq!(size_of::<tun::tun_filter>(), 4);
    assert_eq!(size_of::<tun::tun_filter<[[u8; 6]; 2]>>(), 16);
    assert_eq!(offset_of!(tun::tun_filter<[[u8; 6]; 2]>, addr), 4);
    assert_eq!((filter.flags, filter.count), (1, 2));
    assert_eq!(
        filter.addr,
        [[0, 1, 2, 3, 4, 5], [0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54]]
    );
}

// Test: Read and mutate counted TUN MAC tails via DST coercion across bounds.
// Expected: Only counted slots change; header and guard slots stay intact.
#[test]
fn tun_filter_dst_tail_slices_preserve_header_and_adjacent_storage() {
    let first = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01];
    let second = [0x33, 0x33, 0x00, 0x00, 0x00, 0x02];
    let replacement = [0x01, 0x00, 0x5e, 0x7f, 0x12, 0x34];
    let third = [0x33, 0x33, 0xff, 0x12, 0x34, 0x56];
    let guard = [0xcc; 6];
    let mut filter = tun::tun_filter {
        flags: 1,
        count: 2,
        addr: [first, second, third, guard],
    };
    let dst: &mut tun::tun_filter<[[u8; 6]]> = &mut filter;
    let count = usize::from(dst.count);
    assert_eq!(&dst.addr[..count], &[first, second]);
    dst.addr[..count][1] = replacement;
    assert_eq!(&dst.addr, &[first, replacement, third, guard]);

    dst.count = 0;
    assert!(dst.addr[..usize::from(dst.count)].is_empty());

    dst.count = 3;
    let active = &mut dst.addr[..usize::from(dst.count)];
    assert_eq!(active, &[first, replacement, third]);
    active[2] = second;
    assert_eq!((filter.flags, filter.count), (1, 3));
    assert_eq!(filter.addr, [first, replacement, second, guard]);
}

// Test: Encode and decode packed Ethernet headers with literal wire bytes.
// Expected: Destination, source, and big-endian EtherType match wire layout.
#[test]
fn ethhdr_encodes_and_decodes_exact_wire_bytes() {
    let header = tun::ethhdr {
        h_dest: [0x33, 0x33, 0, 0, 0, 1],
        h_source: [2, 0x12, 0x34, 0x56, 0x78, 0x9a],
        h_proto: (tun::ETH_P_IPV6 as u16).to_be(),
    };
    // SAFETY: ethhdr is packed, initialized, and 14 bytes with no padding.
    let bytes = unsafe { std::slice::from_raw_parts(std::ptr::from_ref(&header).cast::<u8>(), 14) };
    assert_eq!(
        bytes,
        &[
            0x33, 0x33, 0, 0, 0, 1, 2, 0x12, 0x34, 0x56, 0x78, 0x9a, 0x86, 0xdd
        ]
    );
    let wire: [u8; 14] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 3, 4, 5, 6, 7, 8, 6];
    // SAFETY: 14 initialized bytes cover all packed integer fields of ethhdr.
    let decoded = unsafe { wire.as_ptr().cast::<tun::ethhdr>().read_unaligned() };
    assert_eq!(decoded.h_dest, [0xff; 6]);
    assert_eq!(decoded.h_source, [2, 3, 4, 5, 6, 7]);
    assert_eq!(u16::from_be(decoded.h_proto), 0x0806);
}

// Test: Encode and decode TUN packet-info headers with literal wire bytes.
// Expected: Flags use native endianness while proto uses network byte order.
#[test]
fn tun_pi_encodes_and_decodes_exact_wire_bytes() {
    let packet_info = tun::tun_pi {
        flags: tun::TUN_PKT_STRIP as u16,
        proto: (tun::ETH_P_IP as u16).to_be(),
    };
    // SAFETY: tun_pi has two initialized u16 fields and no padding.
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
