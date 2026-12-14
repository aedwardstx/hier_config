//! AWS networking model lowering into [`NeutralDeviceConfig`] & [`NetworkSnapshot`].

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::firewall::{SecurityZone, ZonePolicyRule};
use hier_config_ir::load_balancer::{
    LbAlgorithm, LoadBalancerPool, PoolMember, SnatMode, VirtualServer,
};
use hier_config_ir::policy_fwd::{NatDirection, NatKind, NatRule};
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, PortRange};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, StaticRoute, StaticRouteNextHop,
};
use hier_config_topology::{
    HostEndpoint, Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface,
};
use serde::{Deserialize, Serialize};

/// Top-level AWS region/account JSON snapshot (compatible with Batfish `aws_configs/` JSON).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsSnapshot {
    /// AWS VPCs.
    #[serde(default)]
    pub vpcs: Vec<AwsVpc>,
    /// AWS Subnets.
    #[serde(default)]
    pub subnets: Vec<AwsSubnet>,
    /// AWS Route Tables.
    #[serde(default)]
    pub route_tables: Vec<AwsRouteTable>,
    /// AWS Internet Gateways.
    #[serde(default)]
    pub internet_gateways: Vec<AwsInternetGateway>,
    /// AWS NAT Gateways.
    #[serde(default)]
    pub nat_gateways: Vec<AwsNatGateway>,
    /// AWS Transit Gateways.
    #[serde(default)]
    pub transit_gateways: Vec<AwsTransitGateway>,
    /// AWS VPC Peering Connections.
    #[serde(default)]
    pub vpc_peering_connections: Vec<AwsVpcPeering>,
    /// AWS stateless Network ACLs.
    #[serde(default)]
    pub network_acls: Vec<AwsNetworkAcl>,
    /// AWS stateful Security Groups.
    #[serde(default)]
    pub security_groups: Vec<AwsSecurityGroup>,
    /// AWS Application / Network Load Balancers.
    #[serde(default)]
    pub load_balancers: Vec<AwsLoadBalancer>,
    /// AWS EC2 Instances.
    #[serde(default)]
    pub instances: Vec<AwsInstance>,
}

/// AWS VPC definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsVpc {
    /// VPC ID (e.g. `vpc-1234`).
    pub vpc_id: String,
    /// Primary IPv4 CIDR block.
    pub cidr_block: String,
}

/// AWS Subnet definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsSubnet {
    /// Subnet ID (e.g. `subnet-1`).
    pub subnet_id: String,
    /// Owning VPC ID.
    pub vpc_id: String,
    /// Subnet IPv4 CIDR block.
    pub cidr_block: String,
}

/// AWS Route Table entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsRoute {
    /// Destination IPv4 CIDR block.
    pub destination_cidr_block: String,
    /// Target Internet Gateway, NAT Gateway, Transit Gateway, or `local`.
    #[serde(default)]
    pub gateway_id: Option<String>,
    /// Target NAT Gateway ID.
    #[serde(default)]
    pub nat_gateway_id: Option<String>,
    /// Target Transit Gateway ID.
    #[serde(default)]
    pub transit_gateway_id: Option<String>,
    /// Target VPC Peering Connection ID.
    #[serde(default)]
    pub vpc_peering_connection_id: Option<String>,
}

/// AWS Route Table definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsRouteTable {
    /// Route Table ID.
    pub route_table_id: String,
    /// Owning VPC ID.
    pub vpc_id: String,
    /// Associated Subnet IDs (empty = VPC main route table).
    #[serde(default)]
    pub subnet_ids: Vec<String>,
    /// Routes installed in this table.
    #[serde(default)]
    pub routes: Vec<AwsRoute>,
}

/// AWS Internet Gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsInternetGateway {
    /// IGW ID (e.g. `igw-1`).
    pub internet_gateway_id: String,
    /// Attached VPC IDs.
    #[serde(default)]
    pub vpc_ids: Vec<String>,
}

/// AWS NAT Gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsNatGateway {
    /// NAT Gateway ID.
    pub nat_gateway_id: String,
    /// Hosting Subnet ID.
    pub subnet_id: String,
    /// Public Elastic IPv4 address.
    pub public_ip: String,
    /// Private IPv4 address.
    pub private_ip: String,
}

/// AWS Transit Gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsTransitGateway {
    /// TGW ID (e.g. `tgw-1`).
    pub transit_gateway_id: String,
    /// Attached VPC IDs.
    #[serde(default)]
    pub attached_vpc_ids: Vec<String>,
}

/// AWS VPC Peering Connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsVpcPeering {
    /// Peering ID (e.g. `pcx-1`).
    pub vpc_peering_connection_id: String,
    /// Requester VPC ID.
    pub requester_vpc_id: String,
    /// Accepter VPC ID.
    pub accepter_vpc_id: String,
}

/// Single rule inside an [`AwsNetworkAcl`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsNetworkAclEntry {
    /// Rule number (lower evaluated first).
    pub rule_number: u32,
    /// `"allow"` or `"deny"`.
    pub rule_action: String,
    /// `true` for egress, `false` for ingress.
    #[serde(default)]
    pub egress: bool,
    /// Protocol (`"-1"`, `"6"`, `"17"`, `"1"`, `"tcp"`, `"udp"`, `"icmp"`).
    pub protocol: String,
    /// Source (ingress) or destination (egress) CIDR block.
    pub cidr_block: String,
    /// Optional start port.
    #[serde(default)]
    pub from_port: Option<u16>,
    /// Optional end port.
    #[serde(default)]
    pub to_port: Option<u16>,
}

/// AWS stateless Network ACL attached to one or more subnets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsNetworkAcl {
    /// NACL ID.
    pub network_acl_id: String,
    /// Owning VPC ID.
    pub vpc_id: String,
    /// Associated Subnet IDs.
    #[serde(default)]
    pub subnet_ids: Vec<String>,
    /// Ordered NACL entries.
    #[serde(default)]
    pub entries: Vec<AwsNetworkAclEntry>,
}

/// Single rule inside an [`AwsSecurityGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsSecurityGroupRule {
    /// Protocol (`"-1"`, `"tcp"`, `"udp"`, `"icmp"`).
    pub ip_protocol: String,
    /// Optional start port.
    #[serde(default)]
    pub from_port: Option<u16>,
    /// Optional end port.
    #[serde(default)]
    pub to_port: Option<u16>,
    /// Matched IPv4 CIDR block.
    pub cidr_ip: String,
}

/// AWS stateful Security Group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsSecurityGroup {
    /// Security Group ID.
    pub group_id: String,
    /// Owning VPC ID.
    pub vpc_id: String,
    /// Stateful inbound permit rules.
    #[serde(default)]
    pub ingress: Vec<AwsSecurityGroupRule>,
    /// Stateful outbound permit rules.
    #[serde(default)]
    pub egress: Vec<AwsSecurityGroupRule>,
}

/// AWS ALB/NLB Load Balancer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsLoadBalancer {
    /// Load balancer name.
    pub name: String,
    /// Owning VPC ID.
    pub vpc_id: String,
    /// Virtual IPv4 address.
    pub vip: String,
    /// Listener port.
    pub port: u16,
    /// Backend target IPv4 addresses.
    #[serde(default)]
    pub target_ips: Vec<String>,
    /// Target port.
    pub target_port: u16,
}

/// AWS EC2 Instance endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AwsInstance {
    /// Instance ID (e.g. `i-web1`).
    pub instance_id: String,
    /// Hosting Subnet ID.
    pub subnet_id: String,
    /// Private IPv4 address.
    pub private_ip: String,
    /// Attached Security Group IDs.
    #[serde(default)]
    pub security_group_ids: Vec<String>,
}

/// Parses an AWS JSON document into an [`AwsSnapshot`].
///
/// # Errors
/// Returns [`serde_json::Error`] if the JSON is malformed.
pub fn parse_aws_snapshot_json(json_str: &str) -> Result<AwsSnapshot, serde_json::Error> {
    serde_json::from_str(json_str)
}

/// Lowers an [`AwsSnapshot`] JSON string directly into `snapshot`.
///
/// # Errors
/// Returns [`serde_json::Error`] if the JSON is malformed.
pub fn load_aws_json_into_snapshot(
    snapshot: &mut NetworkSnapshot,
    json_str: &str,
) -> Result<(), serde_json::Error> {
    let aws = parse_aws_snapshot_json(json_str)?;
    lower_aws_into_snapshot(snapshot, &aws);
    Ok(())
}

/// Lowers an [`AwsSnapshot`] into vendor-neutral router/firewall/LB devices and
/// EC2 [`HostEndpoint`]s inside `snapshot`.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub fn lower_aws_into_snapshot(snapshot: &mut NetworkSnapshot, aws: &AwsSnapshot) {
    let mut vpc_models: BTreeMap<String, NeutralConfig> = BTreeMap::new();
    let mut subnet_gw_ip: BTreeMap<String, (String, Ipv4Addr, u8)> = BTreeMap::new();
    let mut extra_l1: Vec<Layer1Edge> = Vec::new();

    for vpc in &aws.vpcs {
        let mut m = NeutralConfig::new();
        m.hostname = Some(vpc.vpc_id.clone());
        vpc_models.insert(vpc.vpc_id.clone(), m);
    }

    // 1. Subnets -> SVI interfaces on owning VPC router (gateway = first usable IP).
    for subnet in &aws.subnets {
        let Ok(pfx) = subnet.cidr_block.parse::<Ipv4Prefix>() else {
            continue;
        };
        let gw_ip = Ipv4Addr::from(u32::from(pfx.network()) + 1);
        let Ok(gw_pfx) = Ipv4Prefix::new(gw_ip, pfx.prefix_len()) else {
            continue;
        };
        let vpc = vpc_models.entry(subnet.vpc_id.clone()).or_insert_with(|| {
            let mut m = NeutralConfig::new();
            m.hostname = Some(subnet.vpc_id.clone());
            m
        });
        let mut iface = NeutralInterface::new(subnet.subnet_id.clone());
        iface.ipv4_addresses.push(gw_pfx);
        vpc.interfaces.insert(subnet.subnet_id.clone(), iface);
        subnet_gw_ip.insert(
            subnet.subnet_id.clone(),
            (subnet.vpc_id.clone(), gw_ip, pfx.prefix_len()),
        );
    }

    // 2. Network ACLs -> stateless IPv4 ACLs attached to subnet interfaces.
    for nacl in &aws.network_acls {
        let Some(vpc) = vpc_models.get_mut(&nacl.vpc_id) else {
            continue;
        };
        let mut in_entries: Vec<&AwsNetworkAclEntry> =
            nacl.entries.iter().filter(|e| !e.egress).collect();
        let mut out_entries: Vec<&AwsNetworkAclEntry> =
            nacl.entries.iter().filter(|e| e.egress).collect();
        in_entries.sort_by_key(|e| e.rule_number);
        out_entries.sort_by_key(|e| e.rule_number);

        let in_name = format!("{}-in", nacl.network_acl_id);
        let out_name = format!("{}-out", nacl.network_acl_id);
        if !in_entries.is_empty() {
            vpc.ipv4_acls.insert(
                in_name.clone(),
                IpAccessList {
                    name: in_name.clone(),
                    lines: in_entries.iter().map(|e| lower_nacl_entry(e)).collect(),
                },
            );
        }
        if !out_entries.is_empty() {
            vpc.ipv4_acls.insert(
                out_name.clone(),
                IpAccessList {
                    name: out_name.clone(),
                    lines: out_entries.iter().map(|e| lower_nacl_entry(e)).collect(),
                },
            );
        }
        for sub_id in &nacl.subnet_ids {
            if let Some(iface) = vpc.interfaces.get_mut(sub_id) {
                if !in_entries.is_empty() {
                    iface.ingress_ipv4_acl = Some(in_name.clone());
                }
                if !out_entries.is_empty() {
                    iface.egress_ipv4_acl = Some(out_name.clone());
                }
            }
        }
    }

    // 3. Security Groups -> stateful ZonePolicyRules on owning VPC.
    for sg in &aws.security_groups {
        let Some(vpc) = vpc_models.get_mut(&sg.vpc_id) else {
            continue;
        };
        vpc.security_zones
            .entry(sg.group_id.clone())
            .or_insert_with(|| SecurityZone::new(sg.group_id.clone()));
        for (idx, r) in sg.ingress.iter().enumerate() {
            let mut zp =
                ZonePolicyRule::new(format!("{}-in-{idx}", sg.group_id), AclAction::Permit);
            zp.dst_zones.insert(sg.group_id.clone());
            if let Ok(pfx) = r.cidr_ip.parse::<Ipv4Prefix>() {
                zp.src_prefixes.push(IpPrefix::V4(pfx));
            }
            zp.ip_protocols.push(parse_cloud_proto(&r.ip_protocol));
            if let (Some(f), Some(t)) = (r.from_port, r.to_port)
                && let Ok(range) = PortRange::new(f, t)
            {
                zp.dst_ports.push(range);
            }
            std::sync::Arc::make_mut(&mut vpc.zone_policies).push(zp);
        }
    }

    // 4. NAT Gateways -> SNAT rules on hosting VPC.
    for nat in &aws.nat_gateways {
        if let Some((vpc_id, _, _)) = subnet_gw_ip.get(&nat.subnet_id)
            && let Some(vpc) = vpc_models.get_mut(vpc_id)
            && let Ok(pub_ip) = nat.public_ip.parse::<Ipv4Addr>()
            && let Ok(pub_pfx) = Ipv4Prefix::new(pub_ip, 32)
        {
            vpc.nat_rules.push(NatRule {
                name: nat.nat_gateway_id.clone(),
                direction: NatDirection::Source,
                kind: NatKind::DynamicPool,
                match_acl: None,
                match_prefix: None,
                translated_prefix: Some(pub_pfx),
                pool_name: None,
                interface: Some(nat.subnet_id.clone()),
                vrf: None,
                overload: true,
            });
        }
    }

    // 5. Load Balancers -> VirtualServer + LoadBalancerPool on owning VPC.
    for lb in &aws.load_balancers {
        let Some(vpc) = vpc_models.get_mut(&lb.vpc_id) else {
            continue;
        };
        let Ok(vip) = lb.vip.parse::<Ipv4Addr>() else {
            continue;
        };
        let pool_name = format!("{}-pool", lb.name);
        let members: Vec<PoolMember> = lb
            .target_ips
            .iter()
            .filter_map(|s| s.parse::<Ipv4Addr>().ok())
            .map(|ip| PoolMember {
                address: IpAddr::V4(ip),
                port: lb.target_port,
                weight: 1,
                enabled: true,
                track_id: None,
            })
            .collect();
        vpc.lb_pools.insert(
            pool_name.clone(),
            LoadBalancerPool {
                name: pool_name.clone(),
                algorithm: LbAlgorithm::RoundRobin,
                members,
                health_monitor: Some("http".to_string()),
            },
        );
        vpc.virtual_servers.insert(
            lb.name.clone(),
            VirtualServer {
                name: lb.name.clone(),
                vrf: DEFAULT_VRF.to_string(),
                vip: IpAddr::V4(vip),
                vip_port: Some(lb.port),
                protocol: Some(6),
                pool_name,
                snat: SnatMode::Automap,
                enabled: true,
                source_filter_acl: None,
            },
        );
    }

    // 6. Internet Gateways & Transit Gateways + VPC Peering links.
    let mut p2p_idx = 0_u8;
    let mut gw_next_hop: BTreeMap<(String, String), Ipv4Addr> = BTreeMap::new();

    for igw in &aws.internet_gateways {
        let mut igw_m = NeutralConfig::new();
        igw_m.hostname = Some(igw.internet_gateway_id.clone());
        for vpc_id in &igw.vpc_ids {
            let (vpc_ip, igw_ip) = alloc_p2p(&mut p2p_idx);
            if let Some(vpc) = vpc_models.get_mut(vpc_id) {
                add_p2p_iface(vpc, &igw.internet_gateway_id, vpc_ip);
                add_p2p_iface(&mut igw_m, vpc_id, igw_ip);
                gw_next_hop.insert((vpc_id.clone(), igw.internet_gateway_id.clone()), igw_ip);
                extra_l1.push(Layer1Edge::new(
                    NodeInterface::new(vpc_id.clone(), igw.internet_gateway_id.clone()),
                    NodeInterface::new(igw.internet_gateway_id.clone(), vpc_id.clone()),
                ));
            }
        }
        snapshot.devices_mut().insert(
            igw.internet_gateway_id.clone(),
            NeutralDeviceConfig::from_model(igw_m),
        );
    }

    for tgw in &aws.transit_gateways {
        let mut tgw_m = NeutralConfig::new();
        tgw_m.hostname = Some(tgw.transit_gateway_id.clone());
        for vpc_id in &tgw.attached_vpc_ids {
            let (vpc_ip, tgw_ip) = alloc_p2p(&mut p2p_idx);
            if let Some(vpc) = vpc_models.get_mut(vpc_id) {
                add_p2p_iface(vpc, &tgw.transit_gateway_id, vpc_ip);
                add_p2p_iface(&mut tgw_m, vpc_id, tgw_ip);
                gw_next_hop.insert((vpc_id.clone(), tgw.transit_gateway_id.clone()), tgw_ip);
                if let Some(vpc_def) = aws.vpcs.iter().find(|v| v.vpc_id == *vpc_id)
                    && let Ok(v_pfx) = vpc_def.cidr_block.parse::<Ipv4Prefix>()
                {
                    tgw_m.static_routes.push(StaticRoute {
                        vrf: DEFAULT_VRF.to_string(),
                        prefix: IpPrefix::V4(v_pfx),
                        next_hop: StaticRouteNextHop::Ip {
                            address: IpAddr::V4(vpc_ip),
                        },
                        admin_distance: None,
                        tag: None,
                        track_id: None,
                    });
                }
                extra_l1.push(Layer1Edge::new(
                    NodeInterface::new(vpc_id.clone(), tgw.transit_gateway_id.clone()),
                    NodeInterface::new(tgw.transit_gateway_id.clone(), vpc_id.clone()),
                ));
            }
        }
        snapshot.devices_mut().insert(
            tgw.transit_gateway_id.clone(),
            NeutralDeviceConfig::from_model(tgw_m),
        );
    }

    for pcx in &aws.vpc_peering_connections {
        let (ip_a, ip_b) = alloc_p2p(&mut p2p_idx);
        if let Some(vpc_a) = vpc_models.get_mut(&pcx.requester_vpc_id) {
            add_p2p_iface(vpc_a, &pcx.vpc_peering_connection_id, ip_a);
            gw_next_hop.insert(
                (
                    pcx.requester_vpc_id.clone(),
                    pcx.vpc_peering_connection_id.clone(),
                ),
                ip_b,
            );
        }
        if let Some(vpc_b) = vpc_models.get_mut(&pcx.accepter_vpc_id) {
            add_p2p_iface(vpc_b, &pcx.vpc_peering_connection_id, ip_b);
            gw_next_hop.insert(
                (
                    pcx.accepter_vpc_id.clone(),
                    pcx.vpc_peering_connection_id.clone(),
                ),
                ip_a,
            );
        }
        extra_l1.push(Layer1Edge::new(
            NodeInterface::new(
                pcx.requester_vpc_id.clone(),
                pcx.vpc_peering_connection_id.clone(),
            ),
            NodeInterface::new(
                pcx.accepter_vpc_id.clone(),
                pcx.vpc_peering_connection_id.clone(),
            ),
        ));
    }

    // 7. Route Tables -> StaticRoutes on owning VPC router.
    for rt in &aws.route_tables {
        let Some(vpc) = vpc_models.get_mut(&rt.vpc_id) else {
            continue;
        };
        for r in &rt.routes {
            let Ok(pfx) = r.destination_cidr_block.parse::<Ipv4Prefix>() else {
                continue;
            };
            let target = r
                .gateway_id
                .as_deref()
                .or(r.transit_gateway_id.as_deref())
                .or(r.vpc_peering_connection_id.as_deref())
                .or(r.nat_gateway_id.as_deref());
            let Some(tgt) = target else {
                continue;
            };
            if tgt.eq_ignore_ascii_case("local") {
                continue;
            }
            let next_hop = gw_next_hop
                .get(&(rt.vpc_id.clone(), tgt.to_string()))
                .map_or_else(
                    || StaticRouteNextHop::Interface {
                        interface: tgt.to_string(),
                    },
                    |&ip| StaticRouteNextHop::Ip {
                        address: IpAddr::V4(ip),
                    },
                );
            vpc.static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.to_string(),
                prefix: IpPrefix::V4(pfx),
                next_hop,
                admin_distance: None,
                tag: None,
                track_id: None,
            });
        }
    }

    for (vpc_id, model) in vpc_models {
        snapshot
            .devices_mut()
            .insert(vpc_id, NeutralDeviceConfig::from_model(model));
    }

    // 8. EC2 Instances -> HostEndpoints wired to their Subnet interface on the VPC.
    for inst in &aws.instances {
        if let Some((vpc_id, gw_ip, plen)) = subnet_gw_ip.get(&inst.subnet_id)
            && let Ok(ip) = inst.private_ip.parse::<Ipv4Addr>()
            && let Ok(host_pfx) = Ipv4Prefix::new(ip, *plen)
        {
            let mut host = HostEndpoint::new(inst.instance_id.clone(), "eth0").with_ipv4(host_pfx);
            host.gateway_ipv4 = Some(*gw_ip);
            *snapshot = std::mem::take(snapshot).with_host(host);
            extra_l1.push(Layer1Edge::new(
                NodeInterface::new(inst.instance_id.clone(), "eth0"),
                NodeInterface::new(vpc_id.clone(), inst.subnet_id.clone()),
            ));
        }
    }

    if !extra_l1.is_empty() {
        let mut l1 = snapshot
            .raw_layer1()
            .cloned()
            .unwrap_or_else(Layer1Topology::new);
        for e in extra_l1 {
            l1.add_edge(e);
        }
        *snapshot = std::mem::take(snapshot).with_layer1(l1);
    }
}

const fn alloc_p2p(counter: &mut u8) -> (Ipv4Addr, Ipv4Addr) {
    let idx = *counter;
    *counter = counter.saturating_add(1);
    (
        Ipv4Addr::new(169, 254, idx, 0),
        Ipv4Addr::new(169, 254, idx, 1),
    )
}

fn add_p2p_iface(model: &mut NeutralConfig, name: &str, ip: Ipv4Addr) {
    let mut iface = NeutralInterface::new(name);
    if let Ok(pfx) = Ipv4Prefix::new(ip, 31) {
        iface.ipv4_addresses.push(pfx);
    }
    model.interfaces.insert(name.to_string(), iface);
}

fn parse_cloud_proto(raw: &str) -> IpProtocol {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tcp" | "6" => IpProtocol::Tcp,
        "udp" | "17" => IpProtocol::Udp,
        "icmp" | "1" => IpProtocol::Icmp,
        _ => IpProtocol::Any,
    }
}

fn lower_nacl_entry(entry: &AwsNetworkAclEntry) -> AclLine {
    let action = if entry.rule_action.eq_ignore_ascii_case("allow") {
        AclAction::Permit
    } else {
        AclAction::Deny
    };
    let pfx = entry.cidr_block.parse::<Ipv4Prefix>().ok();
    let mut dst_ports = Vec::new();
    if let (Some(f), Some(t)) = (entry.from_port, entry.to_port)
        && let Ok(range) = PortRange::new(f, t)
    {
        dst_ports.push(range);
    }
    AclLine {
        name: None,
        sequence: Some(entry.rule_number),
        action,
        protocol: parse_cloud_proto(&entry.protocol),
        src_prefix: if entry.egress { None } else { pfx },
        dst_prefix: if entry.egress { pfx } else { None },
        src_ports: Vec::new(),
        dst_ports,
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        log: false,
        src_object_group: None,
        dst_object_group: None,
        service_object_group: None,
    }
}
