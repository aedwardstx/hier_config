use super::*;

define_question! {
    /// Batfish-analogous `bidirectionalReachability` question that computes symbolic
    /// forward reachability to `SUCCESS` dispositions, reverses the concrete return
    /// flow from destination back to source with stateful firewall session support,
    /// and reports flows that succeed in both directions or fail on return.
    pub struct BidirectionalReachabilityQuestion {
        /// Start locations to analyze (empty defaults to all devices/VRFs and hosts).
        start_locations: Vec<StartLocation> => push(StartLocation) with_start_location,
        /// Symbolic forward packet header constraint.
        headers: HeaderConstraint => set with_headers,
        /// Optional filter on bidirectional outcome: `Some(true)` keeps only flows that
        /// succeed in both directions, `Some(false)` keeps only flows that succeed forward
        /// but fail on return, `None` keeps all forward-succeeding flows.
        require_return_success: Option<bool> => const_some(bool) with_require_return_success,
        /// Optional hop-count cap override.
        max_hops: Option<usize> => const_some(usize) with_max_hops,
        /// Optional BDD node budget override.
        max_bdd_nodes: Option<usize> => const_some(usize) with_max_bdd_nodes,
    }
}

impl BidirectionalReachabilityQuestion {
    /// return-path verification.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute(&self, dataplane: &Dataplane) -> Result<AnswerTable, QuestionError> {
        let max_hops = self.max_hops.unwrap_or(MAX_TRACEROUTE_HOPS);
        let mut arena =
            BddArena::with_max_nodes(self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES));
        let header_bdd = self.headers.encode(&mut arena)?;
        let starts = resolve_start_locations(dataplane.snapshot(), &self.start_locations);

        let sym_engine = SymbolicReachabilityEngine::new(dataplane).with_max_hops(max_hops);
        let trace_engine = TracerouteEngine::new(dataplane).with_max_hops(max_hops);
        let results = sym_engine.reachability_many(&mut arena, &starts, header_bdd)?;

        let columns = answer_columns! {
            "Start_Location": Str, "Forward_Flow": Obj, "Reverse_Flow": Obj,
            "Forward_Disposition": Str, "Reverse_Disposition": Str,
            "Bidirectional_Success": Bool, "Sessions_Created": Int,
            "Forward_Traces": List, "Reverse_Traces": List,
        };

        let mut rows = Vec::new();
        for (start, result) in starts.iter().zip(results.iter()) {
            let start_label = format_start_location(start);
            let preferred_src =
                encode_preferred_start_src_bdd(&mut arena, dataplane.snapshot(), start)?;
            for &disp in &SUCCESS_DISPOSITIONS {
                let mut remaining_bdd = result.bdd_for(disp);
                let max_probes = if self.require_return_success.is_some() {
                    8
                } else {
                    1
                };
                let mut guided_witness: Option<hier_config_symbolic::Flow> = None;
                for _ in 0..max_probes {
                    let witness = match guided_witness.take() {
                        Some(w) => w,
                        None => {
                            match preferred_bidir_witness(&mut arena, remaining_bdd, preferred_src)?
                            {
                                Some(w) => w,
                                None => break,
                            }
                        }
                    };
                    let bidir_results = trace_engine.trace_bidirectional(start, witness);
                    let mut matched_this_probe = false;
                    for bt in &bidir_results {
                        if !bt.forward_trace.disposition.is_successful() {
                            continue;
                        }
                        let rev_ok = !bt.reverse_traces.is_empty()
                            && bt
                                .reverse_traces
                                .iter()
                                .all(|r| r.disposition.is_successful());
                        if self
                            .require_return_success
                            .is_some_and(|want| want != rev_ok)
                        {
                            continue;
                        }
                        matched_this_probe = true;
                        let rev_disp = bt
                            .reverse_traces
                            .first()
                            .map(|r| disposition_name(r.disposition));
                        rows.push(
                            answer_row! {
                                "Start_Location" => start_label.clone(),
                                "Forward_Flow" => flow_to_value(bt.forward_flow),
                                "Reverse_Flow" => bt.reverse_flow.map(flow_to_value),
                                "Forward_Disposition" => disposition_name(bt.forward_trace.disposition),
                                "Reverse_Disposition" => rev_disp,
                                "Bidirectional_Success" => rev_ok,
                                "Sessions_Created" => bt.sessions.len(),
                                "Forward_Traces" => AnswerValue::List(vec![trace_to_value(&bt.forward_trace)]),
                                "Reverse_Traces" => traces_to_value(&bt.reverse_traces),
                            },
                        );
                    }
                    if matched_this_probe {
                        break;
                    }
                    if let Some(want) = self.require_return_success
                        && guided_witness.is_none()
                    {
                        guided_witness = find_return_guided_witness(
                            &mut arena,
                            &sym_engine,
                            remaining_bdd,
                            preferred_src,
                            &bidir_results,
                            want,
                        )?;
                    }
                    remaining_bdd = carve_witness_class(&mut arena, remaining_bdd, witness)?;
                }
            }
        }

        Ok(AnswerTable::new("bidirectional_reachability", columns).with_rows(rows))
    }
}

fn or_host_src_prefixes(
    arena: &mut BddArena,
    acc: &mut BddId,
    v4_pfxs: &[hier_config_ir::Ipv4Prefix],
    v6_pfxs: &[hier_config_ir::Ipv6Prefix],
) -> Result<(), BddLimitError> {
    use hier_config_symbolic::{
        IpPrefix as HsIpPrefix, Ipv4Prefix as HsIpv4, Ipv6Prefix as HsIpv6,
    };

    for p in v4_pfxs {
        if let Ok(hp) = HsIpv4::new(p.addr(), 32) {
            let b = HeaderSpace::encode_src_prefix(arena, HsIpPrefix::V4(hp))?;
            *acc = arena.or(*acc, b)?;
        }
    }
    for p in v6_pfxs {
        if let Ok(hp) = HsIpv6::new(p.addr(), 128) {
            let b = HeaderSpace::encode_src_prefix(arena, HsIpPrefix::V6(hp))?;
            *acc = arena.or(*acc, b)?;
        }
    }
    Ok(())
}

fn encode_iface_peer_subnet_src_bdd(
    arena: &mut BddArena,
    iface: &hier_config_ir::InterfaceConfig,
) -> Result<BddId, BddLimitError> {
    use hier_config_symbolic::{
        IpPrefix as HsIpPrefix, Ipv4Prefix as HsIpv4, Ipv6Prefix as HsIpv6,
    };

    let mut acc = BddId::FALSE;
    for p in iface.ipv4_addresses() {
        let Ok(hs_p) = HsIpv4::new(p.network(), p.prefix_len()) else {
            continue;
        };
        let mut sub = HeaderSpace::encode_src_prefix(arena, HsIpPrefix::V4(hs_p))?;
        if let Ok(self_ip) = HsIpv4::new(p.addr(), 32) {
            let self_b = HeaderSpace::encode_src_prefix(arena, HsIpPrefix::V4(self_ip))?;
            sub = arena.diff(sub, self_b)?;
        }
        if p.prefix_len() <= 30
            && let Ok(net_ip) = HsIpv4::new(p.network(), 32)
        {
            let net_b = HeaderSpace::encode_src_prefix(arena, HsIpPrefix::V4(net_ip))?;
            sub = arena.diff(sub, net_b)?;
        }
        acc = arena.or(acc, sub)?;
    }
    for p in iface.ipv6_addresses() {
        let Ok(hs_p) = HsIpv6::new(p.network(), p.prefix_len()) else {
            continue;
        };
        let mut sub = HeaderSpace::encode_src_prefix(arena, HsIpPrefix::V6(hs_p))?;
        if let Ok(self_ip) = HsIpv6::new(p.addr(), 128) {
            let self_b = HeaderSpace::encode_src_prefix(arena, HsIpPrefix::V6(self_ip))?;
            sub = arena.diff(sub, self_b)?;
        }
        acc = arena.or(acc, sub)?;
    }
    Ok(acc)
}

fn encode_preferred_start_src_bdd(
    arena: &mut BddArena,
    snapshot: &NetworkSnapshot,
    start: &StartLocation,
) -> Result<BddId, BddLimitError> {
    use hier_config_symbolic::{
        IpPrefix as HsIpPrefix, Ipv4Prefix as HsIpv4, Ipv6Prefix as HsIpv6,
    };

    let mut acc = BddId::FALSE;
    match start {
        StartLocation::NodeVrf { node, vrf } => {
            if let Some(host) = snapshot.host(node) {
                or_host_src_prefixes(arena, &mut acc, &host.ipv4_addresses, &host.ipv6_addresses)?;
            } else if let Some(dev) = snapshot.device(node) {
                for iface in dev.neutral.interfaces.values().filter(|i| i.is_enabled()) {
                    if iface.vrf().unwrap_or("default") == vrf.as_str() {
                        or_host_src_prefixes(
                            arena,
                            &mut acc,
                            iface.ipv4_addresses(),
                            iface.ipv6_addresses(),
                        )?;
                    }
                }
            }
        }
        StartLocation::Interface { node, interface } => {
            if let Some(dev) = snapshot.device(node)
                && let Some(iface) = dev.neutral.interfaces.get(interface)
            {
                for host in snapshot.hosts().values().filter(|h| h.enabled) {
                    for hp in &host.ipv4_addresses {
                        if iface
                            .ipv4_addresses()
                            .iter()
                            .any(|ip| ip.contains(hp.addr()))
                            && let Ok(exact) = HsIpv4::new(hp.addr(), 32)
                        {
                            let b = HeaderSpace::encode_src_prefix(arena, HsIpPrefix::V4(exact))?;
                            acc = arena.or(acc, b)?;
                        }
                    }
                    for hp in &host.ipv6_addresses {
                        if iface
                            .ipv6_addresses()
                            .iter()
                            .any(|ip| ip.contains(hp.addr()))
                            && let Ok(exact) = HsIpv6::new(hp.addr(), 128)
                        {
                            let b = HeaderSpace::encode_src_prefix(arena, HsIpPrefix::V6(exact))?;
                            acc = arena.or(acc, b)?;
                        }
                    }
                }
                if acc.is_false() {
                    acc = encode_iface_peer_subnet_src_bdd(arena, iface)?;
                }
            }
        }
    }
    Ok(acc)
}

fn preferred_bidir_witness(
    arena: &mut BddArena,
    bdd: BddId,
    preferred_src: BddId,
) -> Result<Option<hier_config_symbolic::Flow>, BddLimitError> {
    use hier_config_symbolic::{PortRange as HsPort, TcpFlags, TcpFlagsMatch};

    if bdd.is_false() {
        return Ok(None);
    }
    let mut base = bdd;
    if !preferred_src.is_false() {
        let with_src = arena.and(base, preferred_src)?;
        if !with_src.is_false() {
            base = with_src;
        }
    }
    if let Ok(ephem_range) = HsPort::new(49152, 65535)
        && let Ok(ephem_bdd) = HeaderSpace::encode_src_port_range(arena, ephem_range)
    {
        let with_ephem = arena.and(base, ephem_bdd)?;
        if !with_ephem.is_false() {
            base = with_ephem;
        }
    }
    // Prefer standard session-tracked transport protocols (TCP SYN, UDP, ICMP Echo)
    // over ip_protocol=0 (HOPOPT) when unconstrained.
    let tcp = HeaderSpace::encode_ip_protocol(arena, 6)?;
    let syn = HeaderSpace::encode_tcp_flags(
        arena,
        TcpFlagsMatch::new(TcpFlags::SYN | TcpFlags::ACK, TcpFlags::SYN),
    )?;
    let tcp_syn = arena.and(tcp, syn)?;
    let cand_tcp = arena.and(base, tcp_syn)?;
    if let Some(w) = HeaderSpace::sat_flow(arena, cand_tcp) {
        return Ok(Some(w));
    }
    for proto in [6_u8, 17_u8, 1_u8, 58_u8] {
        let p_bdd = HeaderSpace::encode_ip_protocol(arena, proto)?;
        let cand = arena.and(base, p_bdd)?;
        if let Some(w) = HeaderSpace::sat_flow(arena, cand) {
            return Ok(Some(w));
        }
    }
    Ok(HeaderSpace::sat_flow(arena, base))
}

fn reverse_start_from_trace(trace: &Trace) -> Option<StartLocation> {
    use hier_config_dataplane::TraceHopStep;

    let last_hop = trace.hops.last()?;
    match trace.disposition {
        FlowDisposition::Accepted => Some(StartLocation::node_vrf(
            last_hop.node.clone(),
            last_hop.vrf.clone(),
        )),
        FlowDisposition::DeliveredToSubnet | FlowDisposition::ExitsNetwork => {
            last_hop.steps.iter().rev().find_map(|step| match step {
                TraceHopStep::DeliveredToSubnet { egress_iface }
                | TraceHopStep::ExitsNetwork { egress_iface } => Some(StartLocation::interface(
                    last_hop.node.clone(),
                    egress_iface.clone(),
                )),
                _ => None,
            })
        }
        _ => None,
    }
}

fn preferred_reverse_witness(
    arena: &mut BddArena,
    bdd: BddId,
) -> Result<Option<hier_config_symbolic::Flow>, BddLimitError> {
    use hier_config_symbolic::PortRange as HsPort;

    if bdd.is_false() {
        return Ok(None);
    }
    let mut base = bdd;
    // On a reverse flow (server -> client), dst_port is the client's ephemeral port.
    if let Ok(ephem_range) = HsPort::new(49152, 65535)
        && let Ok(ephem_bdd) = HeaderSpace::encode_dst_port_range(arena, ephem_range)
    {
        let with_ephem = arena.and(base, ephem_bdd)?;
        if !with_ephem.is_false() {
            base = with_ephem;
        }
    }
    for proto in [6_u8, 17_u8, 1_u8, 58_u8] {
        let p_bdd = HeaderSpace::encode_ip_protocol(arena, proto)?;
        let cand = arena.and(base, p_bdd)?;
        if let Some(w) = HeaderSpace::sat_flow(arena, cand) {
            return Ok(Some(w));
        }
    }
    Ok(HeaderSpace::sat_flow(arena, base))
}

fn translate_reverse_witness_to_forward(
    arena: &mut BddArena,
    rev_bdd: BddId,
    forward_bdd: BddId,
    preferred_src: BddId,
) -> Result<Option<hier_config_symbolic::Flow>, BddLimitError> {
    use hier_config_symbolic::PortRange as HsPort;

    let Some(rev_w) = preferred_reverse_witness(arena, rev_bdd)? else {
        return Ok(None);
    };
    let proto_bdd = HeaderSpace::encode_ip_protocol(arena, rev_w.ip_protocol)?;
    let mut fwd_cand = arena.and(forward_bdd, proto_bdd)?;
    if matches!(rev_w.ip_protocol, 6 | 17) {
        if let Ok(dp) = HeaderSpace::encode_dst_port_range(arena, HsPort::single(rev_w.src_port)) {
            fwd_cand = arena.and(fwd_cand, dp)?;
        }
        if let Ok(sp) = HeaderSpace::encode_src_port_range(arena, HsPort::single(rev_w.dst_port)) {
            let with_sp = arena.and(fwd_cand, sp)?;
            if !with_sp.is_false() {
                fwd_cand = with_sp;
            }
        }
    }
    preferred_bidir_witness(arena, fwd_cand, preferred_src)
}

fn find_return_guided_witness(
    arena: &mut BddArena,
    sym_engine: &SymbolicReachabilityEngine<'_>,
    forward_bdd: BddId,
    preferred_src: BddId,
    bidir_results: &[hier_config_dataplane::BidirectionalTraceResult],
    want_return_ok: bool,
) -> Result<Option<hier_config_symbolic::Flow>, BddLimitError> {
    use hier_config_symbolic::{
        IpPrefix as HsIpPrefix, Ipv4Prefix as HsIpv4, Ipv6Prefix as HsIpv6, PortRange as HsPort,
    };

    let to_host_pfx = |ip: IpAddr| match ip {
        IpAddr::V4(v4) => HsIpv4::new(v4, 32).ok().map(HsIpPrefix::V4),
        IpAddr::V6(v6) => HsIpv6::new(v6, 128).ok().map(HsIpPrefix::V6),
    };

    for bt in bidir_results {
        let (Some(rev_start), Some(rev_flow)) =
            (reverse_start_from_trace(&bt.forward_trace), bt.reverse_flow)
        else {
            continue;
        };
        let (Some(r_src), Some(r_dst)) =
            (to_host_pfx(rev_flow.src_ip), to_host_pfx(rev_flow.dst_ip))
        else {
            continue;
        };
        let s_bdd = HeaderSpace::encode_src_prefix(arena, r_src)?;
        let d_bdd = HeaderSpace::encode_dst_prefix(arena, r_dst)?;
        let rev_query = arena.and(s_bdd, d_bdd)?;
        let rev_res = sym_engine.reachability(arena, &rev_start, rev_query)?;
        let rev_succ = rev_res.union_for(arena, &SUCCESS_DISPOSITIONS)?;
        let target_rev = if want_return_ok {
            rev_succ
        } else {
            arena.diff(rev_query, rev_succ)?
        };
        if target_rev.is_false() {
            continue;
        }
        // First keep the forward service protocol + dst_port (rev_flow.src_port) fixed
        // so forward-constrained service queries solve directly for a return-permitted src_port.
        let rev_proto_bdd = HeaderSpace::encode_ip_protocol(arena, rev_flow.ip_protocol)?;
        let mut locked_rev = arena.and(target_rev, rev_proto_bdd)?;
        if matches!(rev_flow.ip_protocol, 6 | 17)
            && let Ok(sp_bdd) =
                HeaderSpace::encode_src_port_range(arena, HsPort::single(rev_flow.src_port))
        {
            locked_rev = arena.and(locked_rev, sp_bdd)?;
        }
        if let Some(guided) =
            translate_reverse_witness_to_forward(arena, locked_rev, forward_bdd, preferred_src)?
        {
            return Ok(Some(guided));
        }
        if let Some(guided) =
            translate_reverse_witness_to_forward(arena, target_rev, forward_bdd, preferred_src)?
        {
            return Ok(Some(guided));
        }
    }
    Ok(None)
}

fn carve_witness_class(
    arena: &mut BddArena,
    current: BddId,
    witness: hier_config_symbolic::Flow,
) -> Result<BddId, BddLimitError> {
    use hier_config_symbolic::{
        IpPrefix as HsIpPrefix, Ipv4Prefix as HsIpv4, Ipv6Prefix as HsIpv6, PortRange as HsPort,
    };

    let proto_bdd = HeaderSpace::encode_ip_protocol(arena, witness.ip_protocol)?;
    if matches!(witness.ip_protocol, 6 | 17)
        && let Ok(port_bdd) =
            HeaderSpace::encode_dst_port_range(arena, HsPort::single(witness.dst_port))
    {
        let proto_port = arena.and(proto_bdd, port_bdd)?;
        let diff = arena.diff(current, proto_port)?;
        if !diff.is_false() {
            return Ok(diff);
        }
    }
    let diff_proto = arena.diff(current, proto_bdd)?;
    if !diff_proto.is_false() {
        return Ok(diff_proto);
    }
    let to_host_pfx = |ip: IpAddr| match ip {
        IpAddr::V4(v4) => HsIpv4::new(v4, 32).ok().map(HsIpPrefix::V4),
        IpAddr::V6(v6) => HsIpv6::new(v6, 128).ok().map(HsIpPrefix::V6),
    };
    if let Some(dst_pfx) = to_host_pfx(witness.dst_ip) {
        let dst_bdd = HeaderSpace::encode_dst_prefix(arena, dst_pfx)?;
        let diff_dst = arena.diff(current, dst_bdd)?;
        if !diff_dst.is_false() {
            return Ok(diff_dst);
        }
    }
    if let Some(src_pfx) = to_host_pfx(witness.src_ip) {
        let src_bdd = HeaderSpace::encode_src_prefix(arena, src_pfx)?;
        let diff_src = arena.diff(current, src_bdd)?;
        if !diff_src.is_false() {
            return Ok(diff_src);
        }
    }
    let exact = HeaderSpace::encode_flow(arena, witness)?;
    arena.diff(current, exact)
}
