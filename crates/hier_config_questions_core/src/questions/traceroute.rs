use super::{
    AnswerTable, AnswerValue, Dataplane, EpistemicVerdict, Flow, FlowDisposition, IpAddr, Ipv4Addr,
    MAX_TRACEROUTE_HOPS, StartLocation, TcpFlags, Trace, TracerouteEngine, UnknownsLedger,
    disposition_name, epistemic_verdict_for_traces, flow_to_value, format_start_location,
    trace_hops_to_value,
};

// ============================================================================
// 1. TracerouteQuestion & BidirectionalTracerouteQuestion
// ============================================================================

/// Batfish-analogous concrete hop-by-hop `traceroute` question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TracerouteQuestion {
    /// Origin location for the packet.
    pub start_location: StartLocation,
    /// Concrete packet header to trace.
    pub flow: Flow,
    /// Optional hop-count cap override (defaults to [`MAX_TRACEROUTE_HOPS`]).
    pub max_hops: Option<usize>,
    /// When `true`, skips ACL/firewall filters and records `FilterSkipped` hop steps (#7884).
    pub ignore_filters: bool,
    /// When `true`, infers `flow.src_ip` from the matching egress interface or loopback (#2292).
    pub infer_src_ip: bool,
}

impl_question_builders!(TracerouteQuestion {
    const_some max_hops: usize => with_max_hops,
    const_set ignore_filters: bool => with_ignore_filters,
});

impl TracerouteQuestion {
    /// Creates a new [`TracerouteQuestion`].
    pub const fn new(start_location: StartLocation, flow: Flow) -> Self {
        Self {
            start_location,
            flow,
            max_hops: None,
            ignore_filters: false,
            infer_src_ip: false,
        }
    }

    /// Creates a [`TracerouteQuestion`] with an optional `src_ip`; when `None`,
    /// `src_ip` is inferred from the egress interface of the matching route or
    /// loopback at execution time (#2292).
    #[must_use]
    pub const fn from_optional_src(
        start_location: StartLocation,
        src_ip: Option<IpAddr>,
        dst_ip: IpAddr,
        ip_protocol: u8,
        src_port: u16,
        dst_port: u16,
    ) -> Self {
        let placeholder = match dst_ip {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        };
        let flow = Flow {
            src_ip: match src_ip {
                Some(ip) => ip,
                None => placeholder,
            },
            dst_ip,
            ip_protocol,
            src_port,
            dst_port,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: if ip_protocol == 6 {
                TcpFlags::from_bits(TcpFlags::SYN)
            } else {
                TcpFlags::NONE
            },
        };
        Self {
            start_location,
            flow,
            max_hops: None,
            ignore_filters: false,
            infer_src_ip: src_ip.is_none(),
        }
    }

    /// Controls whether ACL and firewall filters are bypassed and reported as
    /// Resolves the concrete [`Flow`] (inferring `src_ip` when `infer_src_ip` is enabled).
    #[must_use]
    pub fn resolved_flow(&self, dataplane: &Dataplane) -> Option<Flow> {
        if !self.infer_src_ip {
            return Some(self.flow);
        }
        let engine = TracerouteEngine::new(dataplane);
        let src_ip = engine.infer_source_ip(&self.start_location, self.flow.dst_ip)?;
        Some(Flow {
            src_ip,
            ..self.flow
        })
    }

    /// Executes the traceroute and returns the raw ECMP [`Trace`] branches.
    pub fn execute_traces(&self, dataplane: &Dataplane) -> Vec<Trace> {
        let engine = TracerouteEngine::new(dataplane)
            .with_max_hops(self.max_hops.unwrap_or(MAX_TRACEROUTE_HOPS))
            .with_ignore_filters(self.ignore_filters);
        let Some(flow) = self.resolved_flow(dataplane) else {
            return vec![Trace {
                disposition: FlowDisposition::InsufficientInfo,
                hops: Vec::new(),
            }];
        };
        engine.trace(&self.start_location, flow)
    }

    /// Executes the traceroute and formats all branches into a sorted [`AnswerTable`].
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        self.execute_with_epistemic(dataplane).0
    }

    /// Executes the traceroute and returns both the formatted [`AnswerTable`]
    /// (including a per-branch path-scoped `epistemic_verdict` column) and the
    /// combined path-scoped [`UnknownsLedger`] across all returned traces.
    pub fn execute_with_epistemic(&self, dataplane: &Dataplane) -> (AnswerTable, UnknownsLedger) {
        let effective_flow = self.resolved_flow(dataplane).unwrap_or(self.flow);
        let traces = self.execute_traces(dataplane);
        let snapshot = dataplane.snapshot();
        let ledger = UnknownsLedger::for_traces(snapshot, &traces);
        let start_label = format_start_location(&self.start_location);
        let flow_val = flow_to_value(effective_flow);

        let columns = answer_columns! {
            "start_location": Str, "disposition": Str, "hop_count": Int, "hops": List,
            "flow": Obj, "epistemic_verdict": Str, "citations": List,
        };

        let rows = traces
            .iter()
            .map(|trace| {
                let verdict = UnknownsLedger::for_traces(snapshot, std::slice::from_ref(trace))
                    .verdict
                    .as_str();
                let citations = crate::citations::citations_for_trace(
                    snapshot,
                    Some(dataplane),
                    trace,
                    Some(effective_flow.dst_ip),
                )
                .iter()
                .map(crate::citations::citation_to_answer_value)
                .collect::<Vec<_>>();
                answer_row! {
                    "start_location" => start_label.clone(),
                    "disposition" => disposition_name(trace.disposition),
                    "hop_count" => trace.hops.len(),
                    "hops" => trace_hops_to_value(trace), "flow" => flow_val.clone(),
                    "epistemic_verdict" => verdict,
                    "citations" => AnswerValue::List(citations),
                }
            })
            .collect();

        (
            AnswerTable::new("traceroute", columns).with_rows(rows),
            ledger,
        )
    }

    /// Evaluates the path-scoped [`EpistemicVerdict`] and triggering reasons across
    /// the devices and interfaces traversed by this traceroute.
    pub fn epistemic_verdict_for_trace(
        &self,
        dataplane: &Dataplane,
    ) -> (EpistemicVerdict, Vec<String>) {
        let traces = self.execute_traces(dataplane);
        epistemic_verdict_for_traces(dataplane.snapshot(), &traces)
    }
}

/// Paired forward and reverse traces returned by [`BidirectionalTracerouteQuestion`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BidirectionalTrace {
    /// Forward packet header.
    pub forward_flow: Flow,
    /// Forward trace result.
    pub forward_trace: Trace,
    /// Reverse packet header if the forward trace was accepted.
    pub reverse_flow: Option<Flow>,
    /// Reverse trace branches from the accepting `(node, vrf)` back to the sender.
    pub reverse_traces: Vec<Trace>,
}

/// Batfish-analogous `bidirectionalTraceroute` question verifying both forward
/// delivery and return-path reachability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BidirectionalTracerouteQuestion {
    /// Origin location for the forward packet.
    pub start_location: StartLocation,
    /// Concrete forward packet header.
    pub flow: Flow,
    /// Optional hop-count cap override.
    pub max_hops: Option<usize>,
    /// When `true`, skips ACL/firewall filters and records `FilterSkipped` hop steps (#7884).
    pub ignore_filters: bool,
}

impl_question_builders!(BidirectionalTracerouteQuestion {
    const_some max_hops: usize => with_max_hops,
    const_set ignore_filters: bool => with_ignore_filters,
});

impl BidirectionalTracerouteQuestion {
    /// Creates a new [`BidirectionalTracerouteQuestion`].
    pub const fn new(start_location: StartLocation, flow: Flow) -> Self {
        Self {
            start_location,
            flow,
            max_hops: None,
            ignore_filters: false,
        }
    }

    /// Controls whether ACL and firewall filters are bypassed and reported as
    /// Executes forward and (when accepted) reverse traces, returning structured [`BidirectionalTrace`] entries.
    pub fn execute_bidirectional(&self, dataplane: &Dataplane) -> Vec<BidirectionalTrace> {
        let engine = TracerouteEngine::new(dataplane)
            .with_max_hops(self.max_hops.unwrap_or(MAX_TRACEROUTE_HOPS))
            .with_ignore_filters(self.ignore_filters);
        engine
            .trace_bidirectional(&self.start_location, self.flow)
            .into_iter()
            .map(|res| BidirectionalTrace {
                forward_flow: res.forward_flow,
                forward_trace: res.forward_trace,
                reverse_flow: res.reverse_flow,
                reverse_traces: res.reverse_traces,
            })
            .collect()
    }

    /// Executes the bidirectional traceroute and formats results into a sorted [`AnswerTable`].
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let traces = self.execute_bidirectional(dataplane);
        let start_label = format_start_location(&self.start_location);

        let columns = answer_columns! {
            "start_location": Str, "forward_disposition": Str,
            "reverse_disposition": Str, "bidirectional_success": Bool,
            "forward_hops": List, "reverse_hops": List, "forward_flow": Obj,
            "reverse_flow": Obj,
        };

        let mut rows = Vec::new();
        for bt in &traces {
            let mut push_row = |rev: Option<&Trace>| {
                let ok = bt.forward_trace.disposition.is_successful()
                    && rev.is_some_and(|r| r.disposition.is_successful());
                rows.push(answer_row! {
                    "start_location" => start_label.clone(),
                    "forward_disposition" => disposition_name(bt.forward_trace.disposition),
                    "reverse_disposition" => rev.map(|r| disposition_name(r.disposition)),
                    "bidirectional_success" => ok,
                    "forward_hops" => trace_hops_to_value(&bt.forward_trace),
                    "reverse_hops" => rev.map_or(AnswerValue::Null, trace_hops_to_value),
                    "forward_flow" => flow_to_value(bt.forward_flow),
                    "reverse_flow" => bt.reverse_flow.map(flow_to_value),
                });
            };
            if bt.reverse_traces.is_empty() {
                push_row(None);
            } else {
                for rev in &bt.reverse_traces {
                    push_row(Some(rev));
                }
            }
        }

        AnswerTable::new("bidirectional_traceroute", columns).with_rows(rows)
    }
}
