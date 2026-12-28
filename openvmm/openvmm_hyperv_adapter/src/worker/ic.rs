// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration component status, guest KVP data, and their errors.

use super::types::RpcError;
use openvmm_ttrpc_vmservice as vmservice;
use parking_lot::Mutex;
use thiserror::Error;

/// Operational status reported by the Hyper-V Heartbeat IC.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub enum HeartbeatStatus {
    #[default]
    Disconnected,
    NoContact,
    Ok,
    LostCommunication,
}

/// Guest application health state reported by Heartbeat IC v3.1+.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub enum HeartbeatAppState {
    #[default]
    Unknown,
    Healthy,
    Critical,
}

/// Combined Heartbeat IC status snapshot.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub struct HeartbeatInfo {
    pub status: HeartbeatStatus,
    pub app_state: HeartbeatAppState,
}

/// Integration component status as last reported by `openvmm.exe`.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub struct IcStatus {
    pub heartbeat: HeartbeatInfo,
    pub kvp_connected: bool,
    pub shutdown_connected: bool,
}

#[derive(Default)]
struct IcStatusCacheInner {
    snapshot: Option<IcStatus>,
    closed: bool,
}

/// Integration component status fed by the actor's `WaitIcStatusChange`
/// long-poll so getters answer without an RPC. Closed for good once the VM
/// is torn down.
#[derive(Default)]
pub(super) struct IcStatusCache {
    inner: Mutex<IcStatusCacheInner>,
}

impl IcStatusCache {
    /// Returns the cached status, `IcStatus::default()` (everything
    /// disconnected) before the first report, or `None` once closed.
    pub(super) fn get(&self) -> Option<IcStatus> {
        let inner = self.inner.lock();
        (!inner.closed).then(|| inner.snapshot.unwrap_or_default())
    }

    pub(super) fn store(&self, snapshot: IcStatus) {
        let mut inner = self.inner.lock();
        if !inner.closed {
            inner.snapshot = Some(snapshot);
        }
    }

    pub(super) fn close(&self) {
        let mut inner = self.inner.lock();
        inner.closed = true;
        inner.snapshot = None;
    }
}

impl HeartbeatInfo {
    /// Converts a `GetHeartbeatStatus` response.
    pub(super) fn from_proto(resp: &vmservice::GetHeartbeatStatusResponse) -> Self {
        use vmservice::get_heartbeat_status_response::ApplicationState as ProtoApp;
        use vmservice::get_heartbeat_status_response::Status as ProtoStatus;

        let status = match ProtoStatus::from_i32(resp.status) {
            Some(ProtoStatus::NoContact) => HeartbeatStatus::NoContact,
            Some(ProtoStatus::Ok) => HeartbeatStatus::Ok,
            Some(ProtoStatus::LostCommunication) => HeartbeatStatus::LostCommunication,
            _ => HeartbeatStatus::Disconnected,
        };
        let app_state = match ProtoApp::from_i32(resp.application_state) {
            Some(ProtoApp::Healthy) => HeartbeatAppState::Healthy,
            Some(ProtoApp::Critical) => HeartbeatAppState::Critical,
            _ => HeartbeatAppState::Unknown,
        };
        Self { status, app_state }
    }
}

/// Formatted guest KVP IP information matching Hyper-V `IKvpExchangePriv`.
#[derive(Debug, Clone, Eq, PartialEq, Default)]
pub struct FormattedKvpIpInfo {
    pub address_family: u8,
    pub dhcp_enabled: bool,
    pub origins: Vec<u16>,
    pub ip_addresses: String,
    pub subnets: String,
    pub gateways: String,
    pub dns_servers: String,
}

/// Integration component status is unavailable because the VM is not running.
#[derive(Debug, Error)]
#[error("integration component status rejected: VM is not running")]
pub struct IcStatusUnavailable;

/// Why a guest KVP request failed.
#[derive(Debug, Error)]
pub enum KvpError {
    #[error("{0} rejected: VM is not running")]
    NotRunning(&'static str),
    #[error(transparent)]
    Rpc(#[from] RpcError),
    #[error("EnumerateKvp returned found=true without item")]
    MissingItem,
    #[error("GetKvpIpInfo returned empty info payload")]
    MissingIpInfo,
    #[error(transparent)]
    IpInfo(#[from] KvpIpInfoError),
}

/// Why a formatted KVP IP configuration could not be parsed.
#[derive(Debug, Error)]
pub enum KvpIpInfoError {
    #[error("invalid IPv6 prefix '{prefix}'")]
    Ipv6Prefix {
        prefix: String,
        #[source]
        source: std::num::ParseIntError,
    },
    #[error("invalid IP address '{0}'")]
    Address(String),
}

impl FormattedKvpIpInfo {
    /// Converts guest IP information to the Hyper-V `IKvpExchangePriv` form.
    pub(super) fn from_proto(info: vmservice::KvpIpInfo) -> Self {
        let mut address_family = 0u8;
        if info.ipv4_enabled {
            address_family |= 0x01;
        }
        if info.ipv6_enabled {
            address_family |= 0x02;
        }

        let origin_to_u16 = |raw: i32| -> u16 {
            match vmservice::KvpAddressOrigin::from_i32(raw) {
                Some(vmservice::KvpAddressOrigin::Other) => 1,
                Some(vmservice::KvpAddressOrigin::Static) => 2,
                _ => 0,
            }
        };

        let mut ips = Vec::with_capacity(info.ipv4_addresses.len() + info.ipv6_addresses.len());
        let mut subnets = Vec::with_capacity(info.ipv4_addresses.len() + info.ipv6_addresses.len());
        let mut origins = Vec::with_capacity(info.ipv4_addresses.len() + info.ipv6_addresses.len());

        for a in info.ipv4_addresses {
            ips.push(a.address);
            subnets.push(a.subnet);
            origins.push(origin_to_u16(a.origin));
        }
        for a in info.ipv6_addresses {
            ips.push(a.address);
            subnets.push(a.prefix_length.to_string());
            origins.push(origin_to_u16(a.origin));
        }

        let mut gateways = info.ipv4_gateways;
        gateways.extend(info.ipv6_gateways);

        let mut dns_servers = info.ipv4_dns_servers;
        dns_servers.extend(info.ipv6_dns_servers);

        Self {
            address_family,
            dhcp_enabled: info.dhcp_enabled,
            origins,
            ip_addresses: ips.join(";"),
            subnets: subnets.join(";"),
            gateways: gateways.join(";"),
            dns_servers: dns_servers.join(";"),
        }
    }

    /// Parses the Hyper-V form back into guest IP information.
    pub(super) fn to_proto(&self) -> Result<vmservice::KvpIpInfo, KvpIpInfoError> {
        let mut ipv4_addresses = Vec::new();
        let mut ipv6_addresses = Vec::new();
        let ips: Vec<&str> = self
            .ip_addresses
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let subs: Vec<&str> = self
            .subnets
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        for (idx, ip_str) in ips.iter().enumerate() {
            let sub_str = subs.get(idx).copied().unwrap_or("");
            if let Ok(v4) = ip_str.parse::<std::net::Ipv4Addr>() {
                ipv4_addresses.push(vmservice::KvpIpv4AddressInfo {
                    address: v4.to_string(),
                    subnet: sub_str.to_owned(),
                    origin: vmservice::KvpAddressOrigin::Unknown as i32,
                });
            } else if let Ok(v6) = ip_str.parse::<std::net::Ipv6Addr>() {
                let prefix_length: u32 =
                    sub_str.trim_start_matches('/').parse().map_err(|source| {
                        KvpIpInfoError::Ipv6Prefix {
                            prefix: sub_str.to_owned(),
                            source,
                        }
                    })?;
                ipv6_addresses.push(vmservice::KvpIpv6AddressInfo {
                    address: v6.to_string(),
                    prefix_length,
                    origin: vmservice::KvpAddressOrigin::Unknown as i32,
                });
            } else {
                return Err(KvpIpInfoError::Address((*ip_str).to_owned()));
            }
        }

        let split_v4_v6 = |list: &str| -> Result<(Vec<String>, Vec<String>), KvpIpInfoError> {
            let mut v4s = Vec::new();
            let mut v6s = Vec::new();
            for item in list.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                if item.parse::<std::net::Ipv4Addr>().is_ok() {
                    v4s.push(item.to_owned());
                } else if item.parse::<std::net::Ipv6Addr>().is_ok() {
                    v6s.push(item.to_owned());
                } else {
                    return Err(KvpIpInfoError::Address(item.to_owned()));
                }
            }
            Ok((v4s, v6s))
        };

        let (ipv4_gateways, ipv6_gateways) = split_v4_v6(&self.gateways)?;
        let (ipv4_dns_servers, ipv6_dns_servers) = split_v4_v6(&self.dns_servers)?;

        Ok(vmservice::KvpIpInfo {
            ipv4_enabled: (self.address_family & 0x01) != 0,
            ipv6_enabled: (self.address_family & 0x02) != 0,
            dhcp_enabled: self.dhcp_enabled,
            ipv4_addresses,
            ipv6_addresses,
            ipv4_gateways,
            ipv6_gateways,
            ipv4_dns_servers,
            ipv6_dns_servers,
        })
    }
}
