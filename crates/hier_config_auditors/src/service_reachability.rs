//! End-to-end `DHCPv4`/`DHCPv6` relay and device management-service reachability verifiers.
//!
//! - [`DhcpRelayReachabilityQuestion`] — verifies every enabled interface/SVI with
//!   `DHCPv4` (`ip helper-address`) or `DHCPv6` (`ipv6 dhcp relay`) helpers end-to-end:
//!   relay `giaddr` / `source-interface` selection, VRF override / interface VRF,
//!   unicast `UDP/67` (IPv4) or `UDP/547` (IPv6) forward reachability across transit
//!   routing, ACLs, NAT, and stateful firewalls, and server unicast return path back
//!   to the relay `giaddr`.
//! - [`DeviceServiceReachabilityQuestion`] & [`verify_device_services`] — audits
//!   bidirectional reachability for every device's configured management-plane control
//!   services (`ntp`, `tacacs+`, `radius`, `syslog`, `dns`, `snmp_trap`, `sflow`, `ipfix`)
//!   honoring explicit `(vrf, source_interface)` bindings in [`hier_config_ir::ManagementConfig`]
//!   with automatic fallback to the outgoing FIB interface IP and default VRF.

use hier_config_questions_core::{answer_columns, answer_row, define_question};
use std::net::IpAddr;

use hier_config_dataplane::{BidirectionalTraceResult, Dataplane, StartLocation, TracerouteEngine};
use hier_config_ir::{
    AaaGroupProtocol, DEFAULT_VRF, FlowExportProtocol, InterfaceConfig, NeutralDeviceConfig,
};
use hier_config_route_arena::FibAction;
use hier_config_symbolic::{Flow, TcpFlags};

use hier_config_questions_core::answer::{AnswerRow, AnswerTable, AnswerValue};
use hier_config_questions_core::assertions::AssertionResult;
use hier_config_questions_core::dsl::{SUCCESS_DISPOSITIONS, filtered_devices, matches_filter};
use hier_config_questions_core::questions::disposition_name;

const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;
const DHCPV4_SERVER_PORT: u16 = 67;
const DHCPV6_SERVER_PORT: u16 = 547;
const EPHEMERAL_SRC_PORT: u16 = 49152;
const MAX_NEXT_VRF_HOPS: usize = 4;

define_question! {
    /// Verifies end-to-end bidirectional reachability for all configured DHCPv4/v6
    /// relay (`ip helper-address` / `ipv6 dhcp relay`) helpers on enabled interfaces/SVIs.
    pub struct DhcpRelayReachabilityQuestion {
        /// Optional device name filter (empty = all devices).
        nodes: Vec<String> => set with_nodes,
        /// Optional interface name filter (empty = all interfaces).
        interfaces: Vec<String> => set with_interfaces,
        /// Optional VRF filter (empty = all VRFs).
        vrfs: Vec<String> => set with_vrfs,
        /// When `true`, emit only unreachable relay targets.
        failures_only: bool => const_set with_failures_only,
    }
}

impl DhcpRelayReachabilityQuestion {
    /// Executes the `DHCPv4`/`DHCPv6` relay reachability verification against `dataplane`.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let mut table = AnswerTable::new(
            "dhcpRelayReachability",
            answer_columns! {
                "node": Str,
                "interface": Str,
                "vrf": Str,
                "ip_version": Str,
                "giaddr": Str,
                "dhcp_server": Str,
                "forward_disposition": Str,
                "return_disposition": Str,
                "reachable": Bool,
                "blocking_node": Str,
                "detail": Str,
            },
        );

        let snapshot = dataplane.snapshot();
        let engine = TracerouteEngine::new(dataplane);

        for (node, dev) in filtered_devices(snapshot, &self.nodes) {
            for iface in dev.neutral.interfaces.values() {
                if !iface.is_enabled() {
                    continue;
                }
                let Some(svc) = iface.services.as_deref() else {
                    continue;
                };
                if svc.deactivated || svc.dhcp_helpers.is_empty() {
                    continue;
                }
                if !matches_filter(&self.interfaces, &iface.name) {
                    continue;
                }

                for helper in &svc.dhcp_helpers {
                    let is_v6 = helper.address.is_ipv6();
                    let ip_version = if is_v6 { "ipv6" } else { "ipv4" };
                    let effective_vrf = helper
                        .vrf
                        .as_deref()
                        .filter(|v| !v.is_empty())
                        .or_else(|| iface.vrf())
                        .unwrap_or(DEFAULT_VRF);

                    if !matches_filter(&self.vrfs, effective_vrf) {
                        continue;
                    }

                    let giaddr_res =
                        resolve_relay_giaddr(dev, iface, helper.source_interface.as_deref(), is_v6);

                    let (giaddr_str, fwd_disp, ret_disp, reachable, blocking_node, detail) =
                        match giaddr_res {
                            Err(err_detail) => (
                                String::new(),
                                "config_error".to_string(),
                                "none".to_string(),
                                false,
                                node.clone(),
                                err_detail,
                            ),
                            Ok((giaddr, src_label)) => {
                                let port = if is_v6 {
                                    DHCPV6_SERVER_PORT
                                } else {
                                    DHCPV4_SERVER_PORT
                                };
                                let flow = Flow {
                                    src_ip: giaddr,
                                    dst_ip: helper.address,
                                    ip_protocol: IP_PROTO_UDP,
                                    src_port: port,
                                    dst_port: port,
                                    icmp_type: 0,
                                    icmp_code: 0,
                                    tcp_flags: TcpFlags::NONE,
                                };
                                let start = StartLocation::node_vrf(
                                    node.clone(),
                                    effective_vrf.to_string(),
                                );
                                let traces = engine.trace_bidirectional(&start, flow);
                                let summary = summarize_bidirectional_results(node, &traces);
                                let detail = if summary.reachable {
                                    format!(
                                        "{} relay via {src_label} ({giaddr}) -> {} (UDP/{port}) reachable bidirectionally",
                                        if is_v6 { "DHCPv6" } else { "DHCPv4" },
                                        helper.address
                                    )
                                } else {
                                    summary.failure_detail.unwrap_or_else(|| {
                                        format!(
                                            "{} relay to {} failed",
                                            if is_v6 { "DHCPv6" } else { "DHCPv4" },
                                            helper.address
                                        )
                                    })
                                };
                                (
                                    giaddr.to_string(),
                                    summary.forward_disposition,
                                    summary.return_disposition,
                                    summary.reachable,
                                    summary.blocking_node,
                                    detail,
                                )
                            }
                        };

                    if self.failures_only && reachable {
                        continue;
                    }

                    table.push_row(answer_row! {
                        "node" => node.as_str(),
                        "interface" => iface.name.as_str(),
                        "vrf" => effective_vrf,
                        "ip_version" => ip_version,
                        "giaddr" => giaddr_str,
                        "dhcp_server" => helper.address.to_string(),
                        "forward_disposition" => fwd_disp,
                        "return_disposition" => ret_disp,
                        "reachable" => reachable,
                        "blocking_node" => blocking_node,
                        "detail" => detail,
                    });
                }
            }
        }

        table
    }
}

define_question! {
    /// Audits bidirectional reachability from every device to all configured
    /// management-plane infrastructure services (`ntp`, `tacacs+`, `radius`, `syslog`,
    /// `dns`, `snmp_trap`, `sflow`, `ipfix`) honoring `(vrf, source_interface)` bindings.
    pub struct DeviceServiceReachabilityQuestion {
        /// Optional device name filter (empty = all devices).
        nodes: Vec<String> => set with_nodes,
        /// Optional service filter (empty = all services; e.g. `["ntp", "tacacs+", "syslog"]`).
        services: Vec<String> => set with_services,
        /// Optional VRF filter (empty = all VRFs).
        vrfs: Vec<String> => set with_vrfs,
        /// When `true`, emit only unreachable service targets.
        failures_only: bool => const_set with_failures_only,
    }
}

#[derive(Debug, Clone)]
struct ManagementServiceTarget {
    service: &'static str,
    vrf: Option<String>,
    source_iface: Option<String>,
    server: String,
    ip_protocol: u8,
    port: u16,
    label: String,
}

impl DeviceServiceReachabilityQuestion {
    /// Executes the device management-service reachability audit against `dataplane`.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let mut table = AnswerTable::new(
            "deviceServiceReachability",
            answer_columns! {
                "node": Str,
                "service": Str,
                "vrf": Str,
                "source_interface": Str,
                "source_ip": Str,
                "server_ip": Str,
                "protocol": Str,
                "port": Int,
                "forward_disposition": Str,
                "return_disposition": Str,
                "reachable": Bool,
                "detail": Str,
            },
        );

        let snapshot = dataplane.snapshot();
        let engine = TracerouteEngine::new(dataplane);

        for (node, dev) in filtered_devices(snapshot, &self.nodes) {
            let targets = extract_management_service_targets(dev);
            for target in targets {
                if !matches_service_filter(&self.services, target.service) {
                    continue;
                }
                let effective_vrf = target
                    .vrf
                    .as_deref()
                    .filter(|v| !v.is_empty())
                    .unwrap_or(DEFAULT_VRF);
                if !matches_filter(&self.vrfs, effective_vrf) {
                    continue;
                }

                let proto_name = if target.ip_protocol == IP_PROTO_TCP {
                    "tcp"
                } else {
                    "udp"
                };

                let Ok(server_ip) = target.server.trim().parse::<IpAddr>() else {
                    let row_reachable = false;
                    if self.failures_only && row_reachable {
                        continue;
                    }
                    table.push_row(answer_row! {
                        "node" => node.as_str(),
                        "service" => target.service,
                        "vrf" => effective_vrf,
                        "source_interface" => target.source_iface.as_deref().unwrap_or(""),
                        "source_ip" => "",
                        "server_ip" => target.server.as_str(),
                        "protocol" => proto_name,
                        "port" => u64::from(target.port),
                        "forward_disposition" => "unresolved_host",
                        "return_disposition" => "none",
                        "reachable" => false,
                        "detail" => format!(
                            "{} target '{}' is not an IP literal (DNS resolution not modeled)",
                            target.label, target.server
                        ),
                    });
                    continue;
                };

                let src_res = resolve_service_source(
                    dataplane,
                    node,
                    dev,
                    effective_vrf,
                    target.source_iface.as_deref(),
                    server_ip,
                );

                let (src_iface_str, src_ip_str, fwd_disp, ret_disp, reachable, detail) =
                    match src_res {
                        Err((disp, err_detail)) => (
                            target.source_iface.clone().unwrap_or_default(),
                            String::new(),
                            disp.to_string(),
                            "none".to_string(),
                            false,
                            err_detail,
                        ),
                        Ok((resolved_iface, source_ip)) => {
                            let flow = Flow {
                                src_ip: source_ip,
                                dst_ip: server_ip,
                                ip_protocol: target.ip_protocol,
                                src_port: EPHEMERAL_SRC_PORT,
                                dst_port: target.port,
                                icmp_type: 0,
                                icmp_code: 0,
                                tcp_flags: if target.ip_protocol == IP_PROTO_TCP {
                                    TcpFlags::from_bits(TcpFlags::SYN)
                                } else {
                                    TcpFlags::NONE
                                },
                            };
                            let start =
                                StartLocation::node_vrf(node.clone(), effective_vrf.to_string());
                            let traces = engine.trace_bidirectional(&start, flow);
                            let summary = summarize_bidirectional_results(node, &traces);
                            let detail = if summary.reachable {
                                format!(
                                    "{} via {resolved_iface} ({source_ip}) -> {server_ip} ({}/{}) reachable bidirectionally",
                                    target.label,
                                    proto_name.to_ascii_uppercase(),
                                    target.port
                                )
                            } else {
                                summary.failure_detail.unwrap_or_else(|| {
                                    format!("{} to {server_ip} failed", target.label)
                                })
                            };
                            (
                                resolved_iface,
                                source_ip.to_string(),
                                summary.forward_disposition,
                                summary.return_disposition,
                                summary.reachable,
                                detail,
                            )
                        }
                    };

                if self.failures_only && reachable {
                    continue;
                }

                table.push_row(answer_row! {
                    "node" => node.as_str(),
                    "service" => target.service,
                    "vrf" => effective_vrf,
                    "source_interface" => src_iface_str,
                    "source_ip" => src_ip_str,
                    "server_ip" => server_ip.to_string(),
                    "protocol" => proto_name,
                    "port" => u64::from(target.port),
                    "forward_disposition" => fwd_disp,
                    "return_disposition" => ret_disp,
                    "reachable" => reachable,
                    "detail" => detail,
                });
            }
        }

        table
    }
}

/// Convenience entry point for auditing all configured management-plane services across
/// every device in `dataplane`.
#[must_use]
pub fn verify_device_services(dataplane: &Dataplane) -> AnswerTable {
    DeviceServiceReachabilityQuestion::new().execute(dataplane)
}

/// Asserts that every DHCP relay entry in `table` is bidirectionally reachable.
#[must_use]
pub fn assert_dhcp_relay_reachable(table: &AnswerTable) -> AssertionResult {
    assert_all_reachable(table, "assert_dhcp_relay_reachable", "DHCP relay target(s)")
}

/// Asserts that every management-service target in `table` is bidirectionally reachable.
#[must_use]
pub fn assert_device_services_reachable(table: &AnswerTable) -> AssertionResult {
    assert_all_reachable(
        table,
        "assert_device_services_reachable",
        "device management service target(s)",
    )
}

fn assert_all_reachable(table: &AnswerTable, assertion_name: &str, noun: &str) -> AssertionResult {
    let failing: Vec<AnswerRow> = table
        .rows()
        .iter()
        .filter(|row| !matches!(row.get("reachable"), Some(AnswerValue::Bool(true))))
        .cloned()
        .collect();
    if failing.is_empty() {
        AssertionResult::pass(
            assertion_name,
            format!("all {} {noun} are bidirectionally reachable", table.len()),
        )
    } else {
        AssertionResult::fail(
            assertion_name,
            format!(
                "{} of {} {noun} failed bidirectional reachability",
                failing.len(),
                table.len()
            ),
            failing,
        )
    }
}

struct BidirSummary {
    forward_disposition: String,
    return_disposition: String,
    reachable: bool,
    blocking_node: String,
    failure_detail: Option<String>,
}

fn summarize_bidirectional_results(
    origin_node: &str,
    results: &[BidirectionalTraceResult],
) -> BidirSummary {
    if results.is_empty() {
        return BidirSummary {
            forward_disposition: "no_route".to_string(),
            return_disposition: "none".to_string(),
            reachable: false,
            blocking_node: origin_node.to_string(),
            failure_detail: Some(format!(
                "no forward trace produced on {origin_node} (missing VRF or route)"
            )),
        };
    }

    if let Some(failed_fwd) = results
        .iter()
        .find(|bt| !SUCCESS_DISPOSITIONS.contains(&bt.forward_trace.disposition))
    {
        let fwd_disp = disposition_name(failed_fwd.forward_trace.disposition).to_string();
        let blk = failed_fwd
            .forward_trace
            .hops
            .last()
            .map_or_else(|| origin_node.to_string(), |h| h.node.clone());
        return BidirSummary {
            forward_disposition: fwd_disp.clone(),
            return_disposition: "none".to_string(),
            reachable: false,
            blocking_node: blk.clone(),
            failure_detail: Some(format!("forward path failed at {blk} ({fwd_disp})")),
        };
    }

    let fwd_disp = disposition_name(results[0].forward_trace.disposition).to_string();

    for bt in results {
        if bt.reverse_traces.is_empty() {
            let blk = bt
                .forward_trace
                .hops
                .last()
                .map_or_else(|| origin_node.to_string(), |h| h.node.clone());
            return BidirSummary {
                forward_disposition: fwd_disp,
                return_disposition: "none".to_string(),
                reachable: false,
                blocking_node: blk.clone(),
                failure_detail: Some(format!("no return path from {blk}")),
            };
        }
        if let Some(failed_ret) = bt
            .reverse_traces
            .iter()
            .find(|rt| !SUCCESS_DISPOSITIONS.contains(&rt.disposition))
        {
            let ret_disp = disposition_name(failed_ret.disposition).to_string();
            let blk = failed_ret
                .hops
                .last()
                .map_or_else(|| origin_node.to_string(), |h| h.node.clone());
            return BidirSummary {
                forward_disposition: fwd_disp,
                return_disposition: ret_disp.clone(),
                reachable: false,
                blocking_node: blk.clone(),
                failure_detail: Some(format!("return path failed at {blk} ({ret_disp})")),
            };
        }
    }

    let ret_disp = disposition_name(results[0].reverse_traces[0].disposition).to_string();
    BidirSummary {
        forward_disposition: fwd_disp,
        return_disposition: ret_disp,
        reachable: true,
        blocking_node: String::new(),
        failure_detail: None,
    }
}

fn find_interface<'a>(dev: &'a NeutralDeviceConfig, name: &str) -> Option<&'a InterfaceConfig> {
    if let Some(exact) = dev.neutral.interfaces.get(name) {
        return Some(exact);
    }
    dev.neutral
        .interfaces
        .values()
        .find(|i| i.name.eq_ignore_ascii_case(name))
}

fn primary_ip_for_interface(
    dev: &NeutralDeviceConfig,
    iface: &InterfaceConfig,
    want_v6: bool,
) -> Option<IpAddr> {
    if !iface.is_enabled() || iface.services.as_deref().is_some_and(|svc| svc.deactivated) {
        return None;
    }
    if want_v6 {
        let addrs = iface.ipv6_addresses();
        addrs
            .iter()
            .find(|p| !p.addr().is_unicast_link_local())
            .or_else(|| addrs.first())
            .map(|p| IpAddr::V6(p.addr()))
    } else if let Some(first_v4) = iface.ipv4_addresses().first() {
        Some(IpAddr::V4(first_v4.addr()))
    } else if let Some(donor_name) = iface.unnumbered_donor() {
        let donor = find_interface(dev, donor_name)?;
        if !donor.is_enabled() {
            return None;
        }
        donor.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr()))
    } else {
        None
    }
}

fn resolve_relay_giaddr(
    dev: &NeutralDeviceConfig,
    relay_iface: &InterfaceConfig,
    source_interface: Option<&str>,
    want_v6: bool,
) -> Result<(IpAddr, String), String> {
    let af = if want_v6 { "IPv6" } else { "IPv4" };
    if let Some(src_name) = source_interface.filter(|s| !s.is_empty()) {
        let Some(src_iface) = find_interface(dev, src_name) else {
            return Err(format!("source-interface '{src_name}' not found on device"));
        };
        let Some(ip) = primary_ip_for_interface(dev, src_iface, want_v6) else {
            return Err(format!(
                "source-interface '{}' is disabled or lacks an {af} address",
                src_iface.name
            ));
        };
        Ok((ip, src_iface.name.to_string()))
    } else {
        let Some(ip) = primary_ip_for_interface(dev, relay_iface, want_v6) else {
            return Err(format!(
                "relay interface '{}' lacks an {af} giaddr address",
                relay_iface.name
            ));
        };
        Ok((ip, relay_iface.name.to_string()))
    }
}

fn resolve_service_source(
    dataplane: &Dataplane,
    node: &str,
    dev: &NeutralDeviceConfig,
    vrf: &str,
    explicit_source_iface: Option<&str>,
    server_ip: IpAddr,
) -> Result<(String, IpAddr), (&'static str, String)> {
    let want_v6 = server_ip.is_ipv6();
    let af = if want_v6 { "IPv6" } else { "IPv4" };

    if let Some(src_name) = explicit_source_iface.filter(|s| !s.is_empty()) {
        let Some(src_iface) = find_interface(dev, src_name) else {
            return Err((
                "config_error",
                format!("configured source-interface '{src_name}' not found on {node}"),
            ));
        };
        let Some(ip) = primary_ip_for_interface(dev, src_iface, want_v6) else {
            return Err((
                "config_error",
                format!(
                    "configured source-interface '{}' on {node} is disabled or lacks an {af} address",
                    src_iface.name
                ),
            ));
        };
        return Ok((src_iface.name.to_string(), ip));
    }

    // Standard device fallback: select primary IP of the outgoing FIB interface for server_ip.
    if let Some(out) = lookup_outgoing_interface_ip(dataplane, node, dev, vrf, server_ip, want_v6) {
        return Ok(out);
    }

    // No outgoing FIB route with an address: fall back to any enabled interface in `vrf`
    // (preferring Loopback interfaces) so TracerouteEngine reports exact NO_ROUTE/NULL_ROUTED.
    if let Some(fallback) = fallback_vrf_source_ip(dev, vrf, want_v6) {
        return Ok(fallback);
    }

    let has_route = dataplane
        .fibs()
        .get(node)
        .and_then(|vrfs| vrfs.get(vrf))
        .and_then(|fib| fib.lookup(server_ip))
        .is_some();
    if has_route {
        Err((
            "config_error",
            format!("no enabled {af} source interface available in VRF '{vrf}' on {node}"),
        ))
    } else {
        Err((
            "no_route",
            format!("no route to {server_ip} in VRF '{vrf}' on {node} and no {af} source IP"),
        ))
    }
}

fn lookup_outgoing_interface_ip(
    dataplane: &Dataplane,
    node: &str,
    dev: &NeutralDeviceConfig,
    start_vrf: &str,
    server_ip: IpAddr,
    want_v6: bool,
) -> Option<(String, IpAddr)> {
    let device_fibs = dataplane.fibs().get(node)?;
    let mut cur_vrf = start_vrf;
    for _ in 0..MAX_NEXT_VRF_HOPS {
        let fib = device_fibs.get(cur_vrf)?;
        let actions = fib.lookup(server_ip)?;
        for action in actions {
            match action {
                FibAction::Forward {
                    egress_iface: iface,
                    ..
                }
                | FibAction::DeliverToSubnet { iface } => {
                    if let Some(cfg) = find_interface(dev, iface)
                        && let Some(ip) = primary_ip_for_interface(dev, cfg, want_v6)
                    {
                        return Some((cfg.name.to_string(), ip));
                    }
                }
                FibAction::Accept => {
                    return Some(("local".to_string(), server_ip));
                }
                FibAction::NextVrf(next_vrf) => {
                    cur_vrf = next_vrf.as_str();
                    break;
                }
                FibAction::DropNullRoute => {}
            }
        }
        if !actions.iter().any(|a| matches!(a, FibAction::NextVrf(_))) {
            break;
        }
    }
    None
}

fn fallback_vrf_source_ip(
    dev: &NeutralDeviceConfig,
    vrf: &str,
    want_v6: bool,
) -> Option<(String, IpAddr)> {
    let mut best_non_loopback: Option<(String, IpAddr)> = None;
    for iface in dev.neutral.interfaces.values() {
        let iface_vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
        if !iface_vrf.eq_ignore_ascii_case(vrf) {
            continue;
        }
        let Some(ip) = primary_ip_for_interface(dev, iface, want_v6) else {
            continue;
        };
        if iface.name.to_ascii_lowercase().starts_with("loopback")
            || iface.name.to_ascii_lowercase().starts_with("lo")
        {
            return Some((iface.name.to_string(), ip));
        }
        if best_non_loopback.is_none() {
            best_non_loopback = Some((iface.name.to_string(), ip));
        }
    }
    best_non_loopback
}

fn extract_management_service_targets(dev: &NeutralDeviceConfig) -> Vec<ManagementServiceTarget> {
    let mgmt = dev.neutral.effective_management();
    let mut targets = Vec::new();

    for ntp in &mgmt.time_and_naming.ntp_servers {
        targets.push(ManagementServiceTarget {
            service: "ntp",
            vrf: ntp.vrf.clone(),
            source_iface: ntp
                .source_iface
                .clone()
                .or_else(|| mgmt.time_and_naming.ntp_source_iface.clone()),
            server: ntp.address.clone(),
            ip_protocol: IP_PROTO_UDP,
            port: 123,
            label: "ntp".to_string(),
        });
    }

    for group in mgmt.aaa.server_groups.values() {
        let (service, ip_protocol, default_port, label_prefix) = match group.protocol {
            AaaGroupProtocol::TacacsPlus => ("tacacs+", IP_PROTO_TCP, 49, "tacacs+"),
            AaaGroupProtocol::Radius => ("radius", IP_PROTO_UDP, 1812, "radius"),
            AaaGroupProtocol::Ldap => continue,
        };
        for member in &group.servers {
            targets.push(ManagementServiceTarget {
                service,
                vrf: group.vrf.clone(),
                source_iface: group.source_iface.clone(),
                server: member.host.clone(),
                ip_protocol,
                port: member.port.unwrap_or(default_port),
                label: format!("{label_prefix}({})", group.name),
            });
        }
    }

    for syslog in &mgmt.observability.syslog_hosts {
        let (ip_protocol, default_port) = match syslog
            .transport
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("tcp") => (IP_PROTO_TCP, 514),
            Some("tls") => (IP_PROTO_TCP, 6514),
            _ => (IP_PROTO_UDP, 514),
        };
        targets.push(ManagementServiceTarget {
            service: "syslog",
            vrf: syslog.vrf.clone(),
            source_iface: syslog
                .source_iface
                .clone()
                .or_else(|| mgmt.observability.syslog_source_iface.clone()),
            server: syslog.host.clone(),
            ip_protocol,
            port: syslog.port.unwrap_or(default_port),
            label: "syslog".to_string(),
        });
    }

    for dns in &mgmt.time_and_naming.dns_servers {
        targets.push(ManagementServiceTarget {
            service: "dns",
            vrf: dns.vrf.clone(),
            source_iface: dns.source_iface.clone(),
            server: dns.address.clone(),
            ip_protocol: IP_PROTO_UDP,
            port: 53,
            label: "dns".to_string(),
        });
    }

    for trap in &mgmt.observability.snmp.trap_hosts {
        targets.push(ManagementServiceTarget {
            service: "snmp_trap",
            vrf: trap
                .vrf
                .clone()
                .or_else(|| mgmt.observability.snmp.vrf.clone()),
            source_iface: mgmt.observability.snmp.source_iface.clone(),
            server: trap.host.clone(),
            ip_protocol: IP_PROTO_UDP,
            port: 162,
            label: format!("snmp_trap(v{})", trap.version),
        });
    }

    for exp in &mgmt.observability.flow_exporters {
        let (service, default_port) = match exp.protocol {
            FlowExportProtocol::Sflow => ("sflow", 6343),
            FlowExportProtocol::Ipfix => ("ipfix", 4739),
            FlowExportProtocol::NetFlowV9 => ("ipfix", 2055),
        };
        targets.push(ManagementServiceTarget {
            service,
            vrf: exp.vrf.clone(),
            source_iface: exp.source_iface.clone(),
            server: exp.destination.clone(),
            ip_protocol: IP_PROTO_UDP,
            port: exp.port.unwrap_or(default_port),
            label: format!("{}({})", exp.protocol.as_str(), exp.name),
        });
    }

    targets
}

fn canonical_service_name(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tacacs" | "tacacs+" | "tacacs_plus" | "tacacs-plus" => "tacacs+".to_string(),
        "snmp-trap" | "snmp_trap" | "snmptrap" | "snmp" => "snmp_trap".to_string(),
        "netflow" | "netflow_v9" | "netflow-v9" | "ipfix" => "ipfix".to_string(),
        other => other.to_string(),
    }
}

fn matches_service_filter(filter: &[String], service: &str) -> bool {
    if filter.is_empty() {
        return true;
    }
    let target = canonical_service_name(service);
    filter.iter().any(|f| canonical_service_name(f) == target)
}

#[cfg(test)]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use hier_config_dataplane::Dataplane;
    use hier_config_ir::{
        AaaGroupMember, AaaGroupProtocol, AaaServerGroup, AclAction, AclLine, DEFAULT_VRF,
        DhcpHelperAddress, DnsServerEntry, FlowExportProtocol, FlowExporterConfig, IpAccessList,
        IpPrefix, IpProtocol, Ipv4Prefix, Ipv6AccessList, Ipv6AclLine, Ipv6Prefix,
        ManagementConfig, NeutralConfig, NeutralDeviceConfig, NeutralInterface, NtpServerEntry,
        PortRange, SnmpTrapHost, StaticRoute, StaticRouteNextHop, SyslogTarget,
    };
    use hier_config_topology::NetworkSnapshot;

    use super::*;
    use hier_config_questions_core::dsl::{row_str, row_u64};

    fn row_bool(row: &AnswerRow, col: &str) -> bool {
        matches!(row.get(col), Some(AnswerValue::Bool(true)))
    }

    fn v4_pfx(cidr: &str) -> Ipv4Prefix {
        cidr.parse().expect("valid ipv4 prefix")
    }

    fn v6_pfx(cidr: &str) -> Ipv6Prefix {
        cidr.parse().expect("valid ipv6 prefix")
    }

    fn ip_pfx(cidr: &str) -> IpPrefix {
        cidr.parse().expect("valid ip prefix")
    }

    fn v4(s: &str) -> IpAddr {
        IpAddr::V4(s.parse::<Ipv4Addr>().expect("valid ipv4"))
    }

    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse::<Ipv6Addr>().expect("valid ipv6"))
    }

    fn add_iface<'a>(
        cfg: &'a mut NeutralConfig,
        name: &str,
        vrf: Option<&str>,
        v4_cidrs: &[&str],
        v6_cidrs: &[&str],
    ) -> &'a mut NeutralInterface {
        let mut iface = NeutralInterface::new(name);
        if let Some(v) = vrf {
            iface.l3_mut().vrf = Some(v.to_string());
        }
        for c in v4_cidrs {
            iface.l3_mut().ipv4_addresses.push(v4_pfx(c));
        }
        for c in v6_cidrs {
            iface.l3_mut().ipv6_addresses.push(v6_pfx(c));
        }
        cfg.interfaces.entry(name.to_string()).or_insert(iface)
    }

    fn push_route(cfg: &mut NeutralConfig, vrf: &str, prefix: &str, nh: IpAddr) {
        cfg.routing_mut().static_routes.push(StaticRoute {
            vrf: vrf.to_string(),
            prefix: ip_pfx(prefix),
            next_hop: StaticRouteNextHop::Ip { address: nh },
            admin_distance: None,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
    }

    /// Builds a 3-node dual-stack topology: `access1` <-> `core1` <-> `dhcp1`.
    fn build_dhcp_relay_topology(
        include_return_route: bool,
        block_dhcp_acl: bool,
    ) -> (NetworkSnapshot, Dataplane) {
        let mut access = NeutralConfig::new();
        access.system.hostname = Some("access1".to_string());
        {
            let vlan10 = add_iface(
                &mut access,
                "Vlan10",
                None,
                &["10.1.10.1/24"],
                &["2001:db8:10::1/64"],
            );
            vlan10.services_mut().dhcp_helpers.push(DhcpHelperAddress {
                address: v4("10.50.0.10"),
                source_interface: None,
                vrf: None,
            });
            vlan10.services_mut().dhcp_helpers.push(DhcpHelperAddress {
                address: v6("2001:db8:50::10"),
                source_interface: None,
                vrf: None,
            });
        }
        add_iface(
            &mut access,
            "Loopback0",
            None,
            &["10.255.0.1/32"],
            &["2001:db8:ff::1/128"],
        );
        add_iface(
            &mut access,
            "Eth1",
            None,
            &["10.0.12.1/30"],
            &["2001:db8:12::1/64"],
        );
        push_route(&mut access, DEFAULT_VRF, "10.50.0.0/24", v4("10.0.12.2"));
        push_route(
            &mut access,
            DEFAULT_VRF,
            "2001:db8:50::/64",
            v6("2001:db8:12::2"),
        );

        let mut core = NeutralConfig::new();
        core.system.hostname = Some("core1".to_string());
        let eth1 = add_iface(
            &mut core,
            "Eth1",
            None,
            &["10.0.12.2/30"],
            &["2001:db8:12::2/64"],
        );
        if block_dhcp_acl {
            eth1.security_mut().ingress_ipv4_acl = Some("BLOCK_DHCP_V4".to_string());
            eth1.security_mut().ingress_ipv6_acl = Some("BLOCK_DHCP_V6".to_string());
        }
        add_iface(
            &mut core,
            "Eth2",
            None,
            &["10.50.0.1/24"],
            &["2001:db8:50::1/64"],
        );
        if include_return_route {
            push_route(&mut core, DEFAULT_VRF, "10.1.10.0/24", v4("10.0.12.1"));
            push_route(&mut core, DEFAULT_VRF, "10.255.0.1/32", v4("10.0.12.1"));
            push_route(
                &mut core,
                DEFAULT_VRF,
                "2001:db8:10::/64",
                v6("2001:db8:12::1"),
            );
            push_route(
                &mut core,
                DEFAULT_VRF,
                "2001:db8:ff::1/128",
                v6("2001:db8:12::1"),
            );
        }
        if block_dhcp_acl {
            let mut deny_v4 = AclLine::new(AclAction::Deny);
            deny_v4.protocol = IpProtocol::Udp;
            deny_v4.dst_ports = vec![PortRange::single(67)];
            let permit_v4 = AclLine::new(AclAction::Permit);
            core.security_mut().ipv4_acls.insert(
                "BLOCK_DHCP_V4".to_string(),
                IpAccessList {
                    name: "BLOCK_DHCP_V4".to_string(),
                    lines: vec![deny_v4, permit_v4],
                },
            );

            let mut deny_v6 = Ipv6AclLine::new(AclAction::Deny);
            deny_v6.protocol = IpProtocol::Udp;
            deny_v6.dst_ports = vec![PortRange::single(547)];
            let permit_v6 = Ipv6AclLine::new(AclAction::Permit);
            core.security_mut().ipv6_acls.insert(
                "BLOCK_DHCP_V6".to_string(),
                Ipv6AccessList {
                    name: "BLOCK_DHCP_V6".to_string(),
                    lines: vec![deny_v6, permit_v6],
                },
            );
        }

        let mut dhcp = NeutralConfig::new();
        dhcp.system.hostname = Some("dhcp1".to_string());
        add_iface(
            &mut dhcp,
            "Eth1",
            None,
            &["10.50.0.10/24"],
            &["2001:db8:50::10/64"],
        );
        push_route(&mut dhcp, DEFAULT_VRF, "0.0.0.0/0", v4("10.50.0.1"));
        push_route(&mut dhcp, DEFAULT_VRF, "::/0", v6("2001:db8:50::1"));

        let snap = NetworkSnapshot::new()
            .with_device("access1", NeutralDeviceConfig::from_model(access))
            .with_device("core1", NeutralDeviceConfig::from_model(core))
            .with_device("dhcp1", NeutralDeviceConfig::from_model(dhcp));
        let dp = Dataplane::from_snapshot(&snap);
        (snap, dp)
    }

    #[test]
    fn dhcp_relay_healthy_dual_stack_v4_and_v6() {
        let (_snap, dp) = build_dhcp_relay_topology(true, false);
        let table = DhcpRelayReachabilityQuestion::new().execute(&dp);
        assert_eq!(table.len(), 2);

        let v4_row = table
            .rows()
            .iter()
            .find(|r| row_str(r, "ip_version") == "ipv4")
            .expect("ipv4 row");
        assert_eq!(row_str(v4_row, "node"), "access1");
        assert_eq!(row_str(v4_row, "interface"), "Vlan10");
        assert_eq!(row_str(v4_row, "vrf"), DEFAULT_VRF);
        assert_eq!(row_str(v4_row, "giaddr"), "10.1.10.1");
        assert_eq!(row_str(v4_row, "dhcp_server"), "10.50.0.10");
        assert_eq!(row_str(v4_row, "forward_disposition"), "accepted");
        assert_eq!(row_str(v4_row, "return_disposition"), "accepted");
        assert!(row_bool(v4_row, "reachable"));
        assert_eq!(row_str(v4_row, "blocking_node"), "");

        let v6_row = table
            .rows()
            .iter()
            .find(|r| row_str(r, "ip_version") == "ipv6")
            .expect("ipv6 row");
        assert_eq!(row_str(v6_row, "giaddr"), "2001:db8:10::1");
        assert_eq!(row_str(v6_row, "dhcp_server"), "2001:db8:50::10");
        assert_eq!(row_str(v6_row, "forward_disposition"), "accepted");
        assert_eq!(row_str(v6_row, "return_disposition"), "accepted");
        assert!(row_bool(v6_row, "reachable"));
        assert_eq!(row_str(v6_row, "blocking_node"), "");

        assert!(assert_dhcp_relay_reachable(&table).is_passed());
    }

    #[test]
    fn dhcp_relay_broken_missing_return_route_to_giaddr() {
        let (_snap, dp) = build_dhcp_relay_topology(false, false);
        let table = DhcpRelayReachabilityQuestion::new().execute(&dp);
        assert_eq!(table.len(), 2);

        for row in table.rows() {
            assert_eq!(row_str(row, "forward_disposition"), "accepted");
            assert_eq!(row_str(row, "return_disposition"), "no_route");
            assert!(!row_bool(row, "reachable"));
            assert_eq!(row_str(row, "blocking_node"), "core1");
        }
        assert!(assert_dhcp_relay_reachable(&table).is_failed());
    }

    #[test]
    fn dhcp_relay_broken_transit_acl_blocks_udp_67_and_547() {
        let (_snap, dp) = build_dhcp_relay_topology(true, true);
        let table = DhcpRelayReachabilityQuestion::new().execute(&dp);
        assert_eq!(table.len(), 2);

        for row in table.rows() {
            assert_eq!(row_str(row, "forward_disposition"), "denied_in");
            assert_eq!(row_str(row, "return_disposition"), "none");
            assert!(!row_bool(row, "reachable"));
            assert_eq!(row_str(row, "blocking_node"), "core1");
        }
    }

    #[test]
    fn dhcp_relay_vrf_isolation_and_source_interface_override() {
        let mut access = NeutralConfig::new();
        access.system.hostname = Some("access1".to_string());
        // Isolated VRF CORP has no route to DHCP server.
        {
            let vlan10 = add_iface(&mut access, "Vlan10", Some("CORP"), &["10.1.10.1/24"], &[]);
            vlan10.services_mut().dhcp_helpers.push(DhcpHelperAddress {
                address: v4("10.50.0.10"),
                source_interface: None,
                vrf: None,
            });
            // VRF override to MGMT with explicit Loopback100 source_interface -> succeeds!
            vlan10.services_mut().dhcp_helpers.push(DhcpHelperAddress {
                address: v4("10.50.0.10"),
                source_interface: Some("Loopback100".to_string()),
                vrf: Some("MGMT".to_string()),
            });
            // Missing source_interface -> CONFIG_ERROR
            vlan10.services_mut().dhcp_helpers.push(DhcpHelperAddress {
                address: v4("10.50.0.10"),
                source_interface: Some("Loopback999".to_string()),
                vrf: Some("MGMT".to_string()),
            });
        }
        // Shutdown interface should be skipped completely.
        {
            let vlan_down = add_iface(&mut access, "Vlan99", None, &["10.1.99.1/24"], &[]);
            vlan_down.enabled = Some(false);
            vlan_down
                .services_mut()
                .dhcp_helpers
                .push(DhcpHelperAddress {
                    address: v4("10.50.0.10"),
                    source_interface: None,
                    vrf: None,
                });
        }
        add_iface(
            &mut access,
            "Loopback100",
            Some("MGMT"),
            &["10.200.0.1/32"],
            &[],
        );
        add_iface(&mut access, "Eth1", Some("MGMT"), &["10.50.0.1/24"], &[]);

        let mut dhcp = NeutralConfig::new();
        dhcp.system.hostname = Some("dhcp1".to_string());
        add_iface(&mut dhcp, "Eth1", None, &["10.50.0.10/24"], &[]);
        push_route(&mut dhcp, DEFAULT_VRF, "10.200.0.1/32", v4("10.50.0.1"));

        let snap = NetworkSnapshot::new()
            .with_device("access1", NeutralDeviceConfig::from_model(access))
            .with_device("dhcp1", NeutralDeviceConfig::from_model(dhcp));
        let dp = Dataplane::from_snapshot(&snap);

        let table = DhcpRelayReachabilityQuestion::new().execute(&dp);
        assert_eq!(table.len(), 3);

        // 1. CORP VRF isolated -> no_route
        let corp = &table.rows()[0];
        assert_eq!(row_str(corp, "vrf"), "CORP");
        assert_eq!(row_str(corp, "forward_disposition"), "no_route");
        assert!(!row_bool(corp, "reachable"));
        assert_eq!(row_str(corp, "blocking_node"), "access1");

        // 2. MGMT VRF override + Loopback100 giaddr -> reachable
        let mgmt_ok = &table.rows()[1];
        assert_eq!(row_str(mgmt_ok, "vrf"), "MGMT");
        assert_eq!(row_str(mgmt_ok, "giaddr"), "10.200.0.1");
        assert!(row_bool(mgmt_ok, "reachable"));

        // 3. Missing Loopback999 -> config_error
        let missing_src = &table.rows()[2];
        assert_eq!(row_str(missing_src, "forward_disposition"), "config_error");
        assert!(!row_bool(missing_src, "reachable"));

        // failures_only returns only the 2 failing rows
        let fails = DhcpRelayReachabilityQuestion::new()
            .with_failures_only(true)
            .execute(&dp);
        assert_eq!(fails.len(), 2);
    }

    #[test]
    fn device_service_reachability_healthy_and_broken_management_services() {
        let mut edge = NeutralConfig::new();
        edge.system.hostname = Some("edge1".to_string());
        // MGMT VRF interfaces
        add_iface(
            &mut edge,
            "Loopback100",
            Some("MGMT"),
            &["198.51.100.101/32"],
            &[],
        );
        add_iface(&mut edge, "Mgmt1", Some("MGMT"), &["198.51.100.1/30"], &[]);
        push_route(&mut edge, "MGMT", "198.51.100.10/32", v4("198.51.100.2"));
        // Default VRF interface (no explicit source_interface -> outgoing interface fallback)
        add_iface(&mut edge, "Eth1", None, &["192.0.2.1/30"], &[]);
        push_route(&mut edge, DEFAULT_VRF, "192.0.2.10/32", v4("192.0.2.2"));

        let mut mgmt = ManagementConfig::default();
        mgmt.time_and_naming.ntp_source_iface = Some("Loopback100".to_string());
        mgmt.time_and_naming.ntp_servers.push(NtpServerEntry {
            address: "198.51.100.10".to_string(),
            vrf: Some("MGMT".to_string()),
            source_iface: None,
            prefer: true,
            key_id: None,
        });
        // DNS in default VRF with NO source_iface -> resolves to Eth1 (192.0.2.1)
        mgmt.time_and_naming.dns_servers.push(DnsServerEntry {
            address: "192.0.2.10".to_string(),
            vrf: None,
            source_iface: None,
        });
        mgmt.aaa.server_groups.insert(
            "TAC".to_string(),
            AaaServerGroup {
                name: "TAC".to_string(),
                protocol: AaaGroupProtocol::TacacsPlus,
                vrf: Some("MGMT".to_string()),
                source_iface: Some("Loopback100".to_string()),
                servers: vec![AaaGroupMember {
                    host: "198.51.100.10".to_string(),
                    ..AaaGroupMember::default()
                }],
            },
        );
        mgmt.aaa.server_groups.insert(
            "RAD".to_string(),
            AaaServerGroup {
                name: "RAD".to_string(),
                protocol: AaaGroupProtocol::Radius,
                vrf: Some("MGMT".to_string()),
                source_iface: Some("Loopback100".to_string()),
                servers: vec![AaaGroupMember {
                    host: "198.51.100.10".to_string(),
                    ..AaaGroupMember::default()
                }],
            },
        );
        mgmt.observability.syslog_source_iface = Some("Loopback100".to_string());
        mgmt.observability.syslog_hosts.push(SyslogTarget {
            host: "198.51.100.10".to_string(),
            vrf: Some("MGMT".to_string()),
            transport: Some("udp".to_string()),
            port: None,
            facility: None,
            min_severity: None,
            source_iface: None,
        });
        mgmt.observability.snmp.source_iface = Some("Loopback100".to_string());
        mgmt.observability.snmp.trap_hosts.push(SnmpTrapHost {
            host: "198.51.100.10".to_string(),
            version: "3".to_string(),
            vrf: Some("MGMT".to_string()),
            credential: None,
        });
        mgmt.observability.flow_exporters.push(FlowExporterConfig {
            name: "SFLOW1".to_string(),
            protocol: FlowExportProtocol::Sflow,
            destination: "198.51.100.10".to_string(),
            port: None,
            vrf: Some("MGMT".to_string()),
            source_iface: Some("Loopback100".to_string()),
            sampling_rate: Some(1000),
        });
        mgmt.observability.flow_exporters.push(FlowExporterConfig {
            name: "IPFIX1".to_string(),
            protocol: FlowExportProtocol::Ipfix,
            destination: "198.51.100.10".to_string(),
            port: None,
            vrf: Some("MGMT".to_string()),
            source_iface: Some("Loopback100".to_string()),
            sampling_rate: None,
        });
        edge.management = Some(std::sync::Arc::new(mgmt));

        // Transit gateway `mgmt-gw` carrying both MGMT and default VRF links to `mgmt-srv`
        let mut gw = NeutralConfig::new();
        gw.system.hostname = Some("mgmt-gw".to_string());
        let gw_in = add_iface(&mut gw, "Eth1", None, &["198.51.100.2/30"], &[]);
        gw_in.security_mut().ingress_ipv4_acl = Some("MGMT_POLICY".to_string());
        add_iface(&mut gw, "Eth2", None, &["198.51.100.9/30"], &[]);
        add_iface(&mut gw, "Eth3", None, &["192.0.2.2/30"], &[]);
        add_iface(&mut gw, "Eth4", None, &["192.0.2.9/30"], &[]);
        push_route(
            &mut gw,
            DEFAULT_VRF,
            "198.51.100.101/32",
            v4("198.51.100.1"),
        );

        // Block TACACS+ (TCP/49) on mgmt-gw, allow everything else.
        let mut deny_tacacs = AclLine::new(AclAction::Deny);
        deny_tacacs.protocol = IpProtocol::Tcp;
        deny_tacacs.dst_ports = vec![PortRange::single(49)];
        let permit_any = AclLine::new(AclAction::Permit);
        gw.security_mut().ipv4_acls.insert(
            "MGMT_POLICY".to_string(),
            IpAccessList {
                name: "MGMT_POLICY".to_string(),
                lines: vec![deny_tacacs, permit_any],
            },
        );

        let mut srv = NeutralConfig::new();
        srv.system.hostname = Some("mgmt-srv".to_string());
        add_iface(&mut srv, "Eth1", None, &["198.51.100.10/30"], &[]);
        add_iface(&mut srv, "Eth2", None, &["192.0.2.10/30"], &[]);
        push_route(
            &mut srv,
            DEFAULT_VRF,
            "198.51.100.101/32",
            v4("198.51.100.9"),
        );
        push_route(&mut srv, DEFAULT_VRF, "192.0.2.0/30", v4("192.0.2.9"));

        let snap = NetworkSnapshot::new()
            .with_device("edge1", NeutralDeviceConfig::from_model(edge))
            .with_device("mgmt-gw", NeutralDeviceConfig::from_model(gw))
            .with_device("mgmt-srv", NeutralDeviceConfig::from_model(srv));
        let dp = Dataplane::from_snapshot(&snap);

        let table = verify_device_services(&dp);
        assert_eq!(table.len(), 8);

        let find_svc = |svc: &str| {
            table
                .rows()
                .iter()
                .find(|r| row_str(r, "service") == svc)
                .unwrap_or_else(|| panic!("missing service row '{svc}'"))
        };

        // Healthy services via Loopback100 in MGMT VRF
        for (svc, proto, port) in [
            ("ntp", "udp", 123u64),
            ("radius", "udp", 1812),
            ("syslog", "udp", 514),
            ("snmp_trap", "udp", 162),
            ("sflow", "udp", 6343),
            ("ipfix", "udp", 4739),
        ] {
            let row = find_svc(svc);
            assert_eq!(row_str(row, "vrf"), "MGMT", "{svc}");
            assert_eq!(row_str(row, "source_interface"), "Loopback100", "{svc}");
            assert_eq!(row_str(row, "source_ip"), "198.51.100.101", "{svc}");
            assert_eq!(row_str(row, "protocol"), proto, "{svc}");
            assert_eq!(row_u64(row, "port"), port, "{svc}");
            assert!(row_bool(row, "reachable"), "{svc} should be reachable");
            assert_eq!(row_str(row, "forward_disposition"), "accepted", "{svc}");
            assert_eq!(row_str(row, "return_disposition"), "accepted", "{svc}");
        }

        // DNS in default VRF fell back to outgoing interface Eth1 (192.0.2.1)
        let dns = find_svc("dns");
        assert_eq!(row_str(dns, "vrf"), DEFAULT_VRF);
        assert_eq!(row_str(dns, "source_interface"), "Eth1");
        assert_eq!(row_str(dns, "source_ip"), "192.0.2.1");
        assert_eq!(row_u64(dns, "port"), 53);
        assert!(row_bool(dns, "reachable"));

        // TACACS+ blocked by transit ACL on mgmt-gw
        let tacacs = find_svc("tacacs+");
        assert_eq!(row_str(tacacs, "protocol"), "tcp");
        assert_eq!(row_u64(tacacs, "port"), 49);
        assert!(!row_bool(tacacs, "reachable"));
        assert_eq!(row_str(tacacs, "forward_disposition"), "denied_in");
        assert_eq!(row_str(tacacs, "return_disposition"), "none");

        assert!(assert_device_services_reachable(&table).is_failed());

        // Service filter alias ("tacacs") + failures_only
        let filtered = DeviceServiceReachabilityQuestion::new()
            .with_services(vec!["tacacs".to_string()])
            .with_failures_only(true)
            .execute(&dp);
        assert_eq!(filtered.len(), 1);
        assert_eq!(row_str(&filtered.rows()[0], "service"), "tacacs+");
    }
}
