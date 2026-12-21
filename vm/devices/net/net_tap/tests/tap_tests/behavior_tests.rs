// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration test for resolving and reconfiguring a real TAP endpoint.

use super::*;
use futures::FutureExt;
use net_backend::RxOffloadSupport;
use net_backend::resolve::ResolveEndpointParams;
use net_backend_resources::mac_address::MacAddress;
use net_backend_resources::tap::TapHandle;
use net_tap::resolver::TapResolver;
use vm_resource::ResolveResource;

async fn assert_tap_rx_cycle(
    driver: &DefaultDriver,
    endpoint: &mut Box<dyn Endpoint>,
    pool: &mut net_backend::tests::Bufs,
    memory: &guestmem::GuestMemory,
    index: usize,
    enabled: RxOffloadSupport,
) {
    let mut queues = Vec::new();
    endpoint
        .get_queues(
            vec![QueueConfig {
                driver: Box::new(driver.clone()),
                enabled_rx_offloads: enabled,
            }],
            None,
            &mut queues,
        )
        .await
        .unwrap();
    let queue = &mut queues[0];
    let id = RxId(index as u32 + 1);
    queue.rx_avail(pool, &[id]);
    let mut frame = vec![0x71 + index as u8; 60];
    frame[..14].copy_from_slice(&[
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0, 2, 0x88, 0xb5,
    ]);
    send_ethernet_frame("tap_cycle", &frame);
    let mut timer = pal_async::timer::PolledTimer::new(driver);
    futures::select! {
        _ = poll_fn(|cx| queue.poll_ready(cx, pool)).fuse() => {},
        _ = timer.sleep(std::time::Duration::from_secs(5)).fuse() => panic!("real TAP RX timed out"),
    }
    let mut done = [RxId(99)];
    assert_eq!(queue.rx_poll(pool, &mut done).unwrap(), 1);
    assert_eq!(done[0].0, id.0);
    assert_eq!(pool.rx_metadata(done[0]).unwrap().len, frame.len());
    let mut received = vec![0; frame.len()];
    memory
        .read_at(done[0].0 as u64 * 2048, &mut received)
        .unwrap();
    assert_eq!(received, frame);
    drop(queues);
    endpoint.stop().await;
}

fn resolve_tap_fd(fd: std::os::fd::OwnedFd) -> Result<Box<dyn Endpoint>, tap::Error> {
    let params = ResolveEndpointParams {
        mac_address: MacAddress::new([2, 0, 0, 0, 0, 1]),
    };
    TapResolver.resolve(TapHandle { fd }, params).map(|ep| ep.0)
}

// Test: Resolve a real TAP handle, cycle queues across RX offload modes, and
//       reject a non-TAP file descriptor.
// Expected: Capabilities advertise checksum/TSO/USO, each queue cycle delivers
//       exact frames across stop/recreate, and /dev/null yields an ioctl error.
pub(super) async fn resolve_reconfigure(driver: DefaultDriver) {
    let null_fd = std::fs::File::open("/dev/null").unwrap().into();
    assert!(matches!(
        resolve_tap_fd(null_fd),
        Err(tap::Error::GetTapAttributes(_))
    ));
    let mut endpoint = resolve_tap_fd(tap::open_tap("tap_cycle").unwrap()).unwrap();
    configure_tap("tap_cycle", "10.2.0.1/24");
    disable_ipv6("tap_cycle");
    assert_eq!(
        (endpoint.endpoint_type(), endpoint.is_ordered()),
        ("tap", true)
    );
    let s = endpoint.tx_offload_support();
    assert!(s.ipv4_header && s.tcp && s.udp && s.tso && s.uso);
    let (mut pool, memory) = make_pool();
    let all = RxOffloadSupport {
        checksum: true,
        tcpv4_gso: true,
        tcpv6_gso: true,
        ..Default::default()
    };
    for (i, enabled) in [
        RxOffloadSupport::default(),
        all,
        RxOffloadSupport::default(),
    ]
    .into_iter()
    .enumerate()
    {
        assert_tap_rx_cycle(&driver, &mut endpoint, &mut pool, &memory, i, enabled).await;
    }
}
