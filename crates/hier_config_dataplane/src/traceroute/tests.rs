#[cfg(test)]
mod junos_protect_re_tests {
    use super::super::*;
    use hier_config_ir::{
        AclLine, IpProtocol, Ipv4Prefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
        PortRange,
    };
    use hier_config_topology::NetworkSnapshot;
    use std::net::Ipv4Addr;

    #[test]
    fn test_junos_2764_lo0_protect_re_filter_on_accepted_traffic() {
        let mut model = NeutralConfig::new();
        let mut ge0 = NeutralInterface::new("ge-0/0/0.0");
        ge0.l3_mut()
            .ipv4_addresses
            .push("10.0.0.1/30".parse::<Ipv4Prefix>().unwrap());
        model.interfaces.insert("ge-0/0/0.0".to_string(), ge0);

        let mut lo0 = NeutralInterface::new("lo0.0");
        lo0.l3_mut()
            .ipv4_addresses
            .push("192.0.2.1/32".parse::<Ipv4Prefix>().unwrap());
        lo0.security_mut().ingress_ipv4_acl = Some("PROTECT_RE".to_string());
        model.interfaces.insert("lo0.0".to_string(), lo0);

        let mut allow_ssh = AclLine::new(AclAction::Permit);
        allow_ssh.name = Some("ALLOW_SSH".to_string());
        allow_ssh.protocol = IpProtocol::Tcp;
        allow_ssh.dst_ports = vec![PortRange::single(22)];
        let mut deny_all = AclLine::new(AclAction::Deny);
        deny_all.name = Some("DENY_ALL".to_string());
        model.security_mut().ipv4_acls.insert(
            "PROTECT_RE".to_string(),
            IpAccessList {
                name: "PROTECT_RE".to_string(),
                lines: vec![allow_ssh, deny_all],
            },
        );

        let snapshot =
            NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(model));
        let dp = Dataplane::from_snapshot(&snapshot);
        let engine = TracerouteEngine::new(&dp);

        let tcp_flow = |dst: Ipv4Addr, src_port: u16, dst_port: u16| Flow {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            dst_ip: IpAddr::V4(dst),
            ip_protocol: 6,
            src_port,
            dst_port,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::default(),
        };

        // Telnet to device's ge-0/0/0.0 IP must be blocked by lo0.0 PROTECT_RE filter.
        let denied = engine.trace(
            &StartLocation::interface("r1", "ge-0/0/0.0"),
            tcp_flow(Ipv4Addr::new(10, 0, 0, 1), 45000, 23),
        );
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0].disposition, FlowDisposition::DeniedIn);
        assert!(denied[0].hops[0].steps.iter().any(|s| matches!(
            s,
            TraceHopStep::DeniedByIngressAcl { acl_name, .. } if acl_name == "PROTECT_RE"
        )));

        // SSH to device's lo0.0 IP must be permitted by PROTECT_RE and Accepted.
        let allowed = engine.trace(
            &StartLocation::interface("r1", "ge-0/0/0.0"),
            tcp_flow(Ipv4Addr::new(192, 0, 2, 1), 45001, 22),
        );
        assert_eq!(allowed.len(), 1);
        assert_eq!(allowed[0].disposition, FlowDisposition::Accepted);
        assert!(allowed[0].hops[0].steps.iter().any(|s| matches!(
            s,
            TraceHopStep::PermittedByIngressAcl { acl_name, .. } if acl_name == "PROTECT_RE"
        )));
    }
}
