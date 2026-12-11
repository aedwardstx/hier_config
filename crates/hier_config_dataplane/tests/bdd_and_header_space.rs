//! Unit and property tests for `BddArena` and `HeaderSpace`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_dataplane::{
    BddArena, BddId, BddLimitError, BddVar, Flow, HeaderError, HeaderSpace, IpPrefix, Ipv4Prefix,
    Ipv6Prefix, PortRange, TcpFlags, TcpFlagsMatch,
};
use proptest::prelude::*;

/// Small boolean expression AST over variables `0..4` for property-testing ROBDD laws.
#[derive(Debug, Clone)]
enum Expr {
    Const(bool),
    Var(BddVar),
    Not(Box<Self>),
    And(Box<Self>, Box<Self>),
    Or(Box<Self>, Box<Self>),
    Xor(Box<Self>, Box<Self>),
}

impl Expr {
    fn eval(&self, mask: u8) -> bool {
        match self {
            Self::Const(b) => *b,
            Self::Var(v) => ((mask >> v) & 1) != 0,
            Self::Not(e) => !e.eval(mask),
            Self::And(a, b) => a.eval(mask) && b.eval(mask),
            Self::Or(a, b) => a.eval(mask) || b.eval(mask),
            Self::Xor(a, b) => a.eval(mask) ^ b.eval(mask),
        }
    }

    fn to_bdd(&self, arena: &mut BddArena) -> BddId {
        match self {
            Self::Const(false) => BddId::FALSE,
            Self::Const(true) => BddId::TRUE,
            Self::Var(v) => arena.var(*v).expect("test arena should not hit limit"),
            Self::Not(e) => {
                let id = e.to_bdd(arena);
                arena.not(id).expect("test arena should not hit limit")
            }
            Self::And(a, b) => {
                let lhs = a.to_bdd(arena);
                let rhs = b.to_bdd(arena);
                arena
                    .and(lhs, rhs)
                    .expect("test arena should not hit limit")
            }
            Self::Or(a, b) => {
                let lhs = a.to_bdd(arena);
                let rhs = b.to_bdd(arena);
                arena.or(lhs, rhs).expect("test arena should not hit limit")
            }
            Self::Xor(a, b) => {
                let lhs = a.to_bdd(arena);
                let rhs = b.to_bdd(arena);
                arena
                    .xor(lhs, rhs)
                    .expect("test arena should not hit limit")
            }
        }
    }
}

fn arb_expr() -> impl Strategy<Value = Expr> {
    let leaf = prop_oneof![
        any::<bool>().prop_map(Expr::Const),
        (0u16..4).prop_map(Expr::Var),
    ];
    leaf.prop_recursive(4, 32, 2, |inner| {
        prop_oneof![
            inner.clone().prop_map(|e| Expr::Not(Box::new(e))),
            (inner.clone(), inner.clone()).prop_map(|(a, b)| Expr::And(Box::new(a), Box::new(b))),
            (inner.clone(), inner.clone()).prop_map(|(a, b)| Expr::Or(Box::new(a), Box::new(b))),
            (inner.clone(), inner).prop_map(|(a, b)| Expr::Xor(Box::new(a), Box::new(b))),
        ]
    })
}

fn arb_ipv4_prefix() -> impl Strategy<Value = Ipv4Prefix> {
    (any::<u32>(), 0u8..=32)
        .prop_map(|(bits, len)| Ipv4Prefix::new(Ipv4Addr::from_bits(bits), len).unwrap())
}

fn arb_ipv6_prefix() -> impl Strategy<Value = Ipv6Prefix> {
    (any::<u128>(), 0u8..=128)
        .prop_map(|(bits, len)| Ipv6Prefix::new(Ipv6Addr::from_bits(bits), len).unwrap())
}

fn arb_port_range() -> impl Strategy<Value = PortRange> {
    (any::<u16>(), any::<u16>()).prop_map(|(a, b)| {
        let (start, end) = if a <= b { (a, b) } else { (b, a) };
        PortRange::new(start, end).unwrap()
    })
}

const fn make_v4_flow(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, ip_protocol: u8) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src_ip),
        dst_ip: IpAddr::V4(dst_ip),
        ip_protocol,
        src_port: 0,
        dst_port: 0,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    }
}

#[test]
fn terminals_and_basic_node_inspection() {
    let mut arena = BddArena::default();
    assert_eq!(arena.node_count(), 0);
    assert!(!arena.is_sat(BddArena::FALSE));
    assert!(arena.is_sat(BddArena::TRUE));
    assert!(!arena.is_tautology(BddArena::FALSE));
    assert!(arena.is_tautology(BddArena::TRUE));
    assert_eq!(arena.node(BddId::FALSE), None);
    assert_eq!(arena.node(BddId::TRUE), None);
    assert_eq!(arena.sat_one(BddId::FALSE), None);
    assert_eq!(arena.sat_one(BddId::TRUE), Some(vec![]));

    let x0 = arena.var(0).unwrap();
    assert_eq!(arena.node(x0), Some((0, BddId::FALSE, BddId::TRUE)));
    assert_eq!(arena.node_count(), 1);
    // Hash-consing reuses the identical node.
    assert_eq!(arena.var(0).unwrap(), x0);
    assert_eq!(arena.node_count(), 1);
}

#[test]
fn max_bdd_nodes_budget_is_enforced() {
    let mut zero_arena = BddArena::with_max_nodes(0);
    assert_eq!(zero_arena.max_nodes(), 0);
    // Terminal-only ops never allocate nodes.
    assert_eq!(zero_arena.and(BddId::TRUE, BddId::FALSE), Ok(BddId::FALSE));
    assert_eq!(zero_arena.not(BddId::FALSE), Ok(BddId::TRUE));

    let err = zero_arena.var(0).unwrap_err();
    assert_eq!(
        err,
        BddLimitError {
            limit: 0,
            attempted: 1,
        }
    );
    assert!(err.to_string().contains("limit 0"));
    assert_eq!(zero_arena.node_count(), 0);

    // Budget of 3 allows 3 decision nodes and fails cleanly on the 4th.
    let mut tiny = BddArena::with_max_nodes(3);
    let _v0 = tiny.var(0).unwrap();
    let _v1 = tiny.var(1).unwrap();
    let _v2 = tiny.var(2).unwrap();
    assert_eq!(tiny.node_count(), 3);
    let tiny_err = tiny.var(3).unwrap_err();
    assert_eq!(
        tiny_err,
        BddLimitError {
            limit: 3,
            attempted: 4,
        }
    );
    assert_eq!(tiny.node_count(), 3);

    // Raising the budget allows subsequent allocations to succeed.
    tiny.set_max_nodes(16);
    assert_eq!(tiny.max_nodes(), 16);
    assert!(tiny.var(3).is_ok());
}

#[test]
fn header_validation_errors_and_display() {
    let v4_err = Ipv4Prefix::new(Ipv4Addr::LOCALHOST, 33).unwrap_err();
    assert_eq!(
        v4_err,
        HeaderError::InvalidPrefixLength {
            prefix_len: 33,
            max: 32,
        }
    );
    assert!(v4_err.to_string().contains("/33"));

    let v6_err = Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 129).unwrap_err();
    assert_eq!(
        v6_err,
        HeaderError::InvalidPrefixLength {
            prefix_len: 129,
            max: 128,
        }
    );
    assert!(v6_err.to_string().contains("/129"));

    let port_err = PortRange::new(443, 80).unwrap_err();
    assert_eq!(
        port_err,
        HeaderError::InvalidPortRange {
            start: 443,
            end: 80,
        }
    );
    assert!(port_err.to_string().contains("443..=80"));
}

#[test]
fn ipv4_and_ipv6_are_disjoint() {
    let mut arena = BddArena::new();
    let v4_src = HeaderSpace::encode_src_prefix(
        &mut arena,
        IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap()),
    )
    .unwrap();
    let v6_dst = HeaderSpace::encode_dst_prefix(
        &mut arena,
        IpPrefix::V6(Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32).unwrap()),
    )
    .unwrap();
    assert_eq!(arena.and(v4_src, v6_dst).unwrap(), BddId::FALSE);

    let v4_only = HeaderSpace::encode_ipv4_only(&mut arena).unwrap();
    let v6_only = HeaderSpace::encode_ipv6_only(&mut arena).unwrap();
    assert_eq!(arena.and(v4_only, v6_only).unwrap(), BddId::FALSE);
    assert_eq!(arena.or(v4_only, v6_only).unwrap(), BddId::TRUE);

    // Mismatched-family Flow never matches and encodes to FALSE.
    let mixed_flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
        dst_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip_protocol: 6,
        src_port: 12345,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    assert_eq!(
        HeaderSpace::encode_flow(&mut arena, mixed_flow).unwrap(),
        BddId::FALSE
    );
    assert!(!HeaderSpace::eval_flow(&arena, BddId::TRUE, mixed_flow));
}

#[test]
fn existential_quantification_projects_out_header_field() {
    let mut arena = BddArena::new();
    let sport =
        HeaderSpace::encode_src_port_range(&mut arena, PortRange::new(1024, 65535).unwrap())
            .unwrap();
    let dport =
        HeaderSpace::encode_dst_port_range(&mut arena, PortRange::new(80, 443).unwrap()).unwrap();
    let combined = arena.and(sport, dport).unwrap();

    let projected = arena
        .exists(combined, &HeaderSpace::src_port_vars())
        .unwrap();
    assert_eq!(projected, dport);
}

#[test]
fn acl_composite_predicate_witness_round_trip() {
    let mut arena = BddArena::new();
    let src = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 17), 24).unwrap();
    let dst = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 25).unwrap();
    let sport = PortRange::new(1024, 65535).unwrap();
    let dport = PortRange::new(8000, 8080).unwrap();
    let flags = TcpFlagsMatch::new(TcpFlags::SYN | TcpFlags::ACK, TcpFlags::SYN);

    let mut bdd = HeaderSpace::encode_src_ipv4_prefix(&mut arena, src).unwrap();
    let dst_bdd = HeaderSpace::encode_dst_ipv4_prefix(&mut arena, dst).unwrap();
    bdd = arena.and(bdd, dst_bdd).unwrap();
    let proto_bdd = HeaderSpace::encode_ip_protocol(&mut arena, 6).unwrap();
    bdd = arena.and(bdd, proto_bdd).unwrap();
    let sport_bdd = HeaderSpace::encode_src_port_range(&mut arena, sport).unwrap();
    bdd = arena.and(bdd, sport_bdd).unwrap();
    let dport_bdd = HeaderSpace::encode_dst_port_range(&mut arena, dport).unwrap();
    bdd = arena.and(bdd, dport_bdd).unwrap();
    let flags_bdd = HeaderSpace::encode_tcp_flags(&mut arena, flags).unwrap();
    bdd = arena.and(bdd, flags_bdd).unwrap();

    let witness = HeaderSpace::sat_flow(&arena, bdd).expect("predicate must be satisfiable");
    assert!(HeaderSpace::eval_flow(&arena, bdd, witness));
    assert!(IpPrefix::V4(src).contains(witness.src_ip));
    assert!(IpPrefix::V4(dst).contains(witness.dst_ip));
    assert_eq!(witness.ip_protocol, 6);
    assert!(sport.contains(witness.src_port));
    assert!(dport.contains(witness.dst_port));
    assert!(flags.matches(witness.tcp_flags));

    // Singleton encode_flow round-trips back to the exact same Flow.
    let singleton = HeaderSpace::encode_flow(&mut arena, witness).unwrap();
    assert_eq!(HeaderSpace::sat_flow(&arena, singleton), Some(witness));
    assert_eq!(arena.diff(singleton, bdd).unwrap(), BddId::FALSE);
}

proptest! {
    #[test]
    fn prop_boolean_algebra_laws(a_expr in arb_expr(), b_expr in arb_expr(), c_expr in arb_expr()) {
        let mut arena = BddArena::new();
        let a = a_expr.to_bdd(&mut arena);
        let b = b_expr.to_bdd(&mut arena);
        let c = c_expr.to_bdd(&mut arena);

        // Truth-table agreement for all 16 assignments of vars 0..4.
        for mask in 0u8..16 {
            let eval_fn = |v: BddVar| ((mask >> v) & 1) != 0;
            prop_assert_eq!(arena.eval(a, eval_fn), a_expr.eval(mask));
            prop_assert_eq!(arena.eval(b, eval_fn), b_expr.eval(mask));
        }

        // Identity & domination
        prop_assert_eq!(arena.and(a, BddId::TRUE).unwrap(), a);
        prop_assert_eq!(arena.and(a, BddId::FALSE).unwrap(), BddId::FALSE);
        prop_assert_eq!(arena.or(a, BddId::FALSE).unwrap(), a);
        prop_assert_eq!(arena.or(a, BddId::TRUE).unwrap(), BddId::TRUE);
        prop_assert_eq!(arena.xor(a, BddId::FALSE).unwrap(), a);

        // Idempotence & complement
        let not_a = arena.not(a).unwrap();
        let not_b = arena.not(b).unwrap();
        prop_assert_eq!(arena.not(not_a).unwrap(), a);
        prop_assert_eq!(arena.and(a, a).unwrap(), a);
        prop_assert_eq!(arena.or(a, a).unwrap(), a);
        prop_assert_eq!(arena.and(a, not_a).unwrap(), BddId::FALSE);
        prop_assert_eq!(arena.or(a, not_a).unwrap(), BddId::TRUE);
        prop_assert_eq!(arena.xor(a, a).unwrap(), BddId::FALSE);
        prop_assert_eq!(arena.xor(a, not_a).unwrap(), BddId::TRUE);

        // Commutativity
        prop_assert_eq!(arena.and(a, b).unwrap(), arena.and(b, a).unwrap());
        prop_assert_eq!(arena.or(a, b).unwrap(), arena.or(b, a).unwrap());
        prop_assert_eq!(arena.xor(a, b).unwrap(), arena.xor(b, a).unwrap());

        // Associativity
        let ab = arena.and(a, b).unwrap();
        let bc = arena.and(b, c).unwrap();
        prop_assert_eq!(arena.and(ab, c).unwrap(), arena.and(a, bc).unwrap());
        let a_or_b = arena.or(a, b).unwrap();
        let b_or_c = arena.or(b, c).unwrap();
        prop_assert_eq!(arena.or(a_or_b, c).unwrap(), arena.or(a, b_or_c).unwrap());
        let a_xor_b = arena.xor(a, b).unwrap();
        let b_xor_c = arena.xor(b, c).unwrap();
        prop_assert_eq!(arena.xor(a_xor_b, c).unwrap(), arena.xor(a, b_xor_c).unwrap());

        // De Morgan & absorption
        prop_assert_eq!(arena.not(ab).unwrap(), arena.or(not_a, not_b).unwrap());
        prop_assert_eq!(arena.not(a_or_b).unwrap(), arena.and(not_a, not_b).unwrap());
        prop_assert_eq!(arena.and(a, a_or_b).unwrap(), a);
        prop_assert_eq!(arena.or(a, ab).unwrap(), a);

        // Distributivity
        let lhs_dist = arena.and(a, b_or_c).unwrap();
        let ac = arena.and(a, c).unwrap();
        let rhs_dist = arena.or(ab, ac).unwrap();
        prop_assert_eq!(lhs_dist, rhs_dist);

        // ITE, implies, diff definitions
        let ite_res = arena.ite(a, b, c).unwrap();
        let not_a_and_c = arena.and(not_a, c).unwrap();
        prop_assert_eq!(ite_res, arena.or(ab, not_a_and_c).unwrap());
        prop_assert_eq!(arena.implies(a, b).unwrap(), arena.or(not_a, b).unwrap());
        prop_assert_eq!(arena.diff(a, b).unwrap(), arena.and(a, not_b).unwrap());
    }

    #[test]
    fn prop_quantifiers_restrict_and_sat_one(
        expr in arb_expr(),
        q_mask in 0u8..16,
        var in 0u16..4,
        val in any::<bool>(),
    ) {
        let mut arena = BddArena::new();
        let bdd = expr.to_bdd(&mut arena);

        // Restrict matches concrete evaluation.
        let restricted = arena.restrict(bdd, var, val).unwrap();
        for mask in 0u8..16 {
            let fixed_mask = if val { mask | (1 << var) } else { mask & !(1 << var) };
            let eval_fn = |v: BddVar| ((mask >> v) & 1) != 0;
            prop_assert_eq!(arena.eval(restricted, eval_fn), expr.eval(fixed_mask));
        }

        // Existential and universal quantification match brute-force truth table.
        let q_vars: Vec<BddVar> = (0u16..4).filter(|v| ((q_mask >> v) & 1) != 0).collect();
        let ex = arena.exists(bdd, &q_vars).unwrap();
        let all = arena.forall(bdd, &q_vars).unwrap();
        for base in 0u8..16 {
            let mut any_true = false;
            let mut all_true = true;
            for sub in 0u8..16 {
                let combined = (base & !q_mask) | (sub & q_mask);
                let v = expr.eval(combined);
                any_true |= v;
                all_true &= v;
            }
            let eval_fn = |v: BddVar| ((base >> v) & 1) != 0;
            prop_assert_eq!(arena.eval(ex, eval_fn), any_true);
            prop_assert_eq!(arena.eval(all, eval_fn), all_true);
        }

        // Single-variable exists_var matches exists(&[var]).
        prop_assert_eq!(
            arena.exists_var(bdd, var).unwrap(),
            arena.exists(bdd, &[var]).unwrap()
        );

        // sat_one soundness: witness must evaluate to true under any completion of don't-cares.
        match arena.sat_one(bdd) {
            None => prop_assert_eq!(bdd, BddId::FALSE),
            Some(witness) => {
                for default_val in [false, true] {
                    let satisfied = arena.eval(bdd, |v| {
                        witness
                            .iter()
                            .find(|&&(wv, _)| wv == v)
                            .map_or(default_val, |&(_, b)| b)
                    });
                    prop_assert!(satisfied);
                }
            }
        }
    }

    #[test]
    fn prop_ipv4_prefix_matches_concrete(
        src_prefix in arb_ipv4_prefix(),
        dst_prefix in arb_ipv4_prefix(),
        src_bits in any::<u32>(),
        dst_bits in any::<u32>(),
    ) {
        let mut arena = BddArena::new();
        let src_bdd = HeaderSpace::encode_src_ipv4_prefix(&mut arena, src_prefix).unwrap();
        let dst_bdd = HeaderSpace::encode_dst_ipv4_prefix(&mut arena, dst_prefix).unwrap();
        let both = arena.and(src_bdd, dst_bdd).unwrap();

        let src_ip = Ipv4Addr::from_bits(src_bits);
        let dst_ip = Ipv4Addr::from_bits(dst_bits);
        let flow = Flow {
            src_port: 1234,
            dst_port: 80,
            ..make_v4_flow(src_ip, dst_ip, 6)
        };

        prop_assert_eq!(HeaderSpace::eval_flow(&arena, src_bdd, flow), src_prefix.contains(src_ip));
        prop_assert_eq!(HeaderSpace::eval_flow(&arena, dst_bdd, flow), dst_prefix.contains(dst_ip));
        prop_assert_eq!(
            HeaderSpace::eval_flow(&arena, both, flow),
            src_prefix.contains(src_ip) && dst_prefix.contains(dst_ip)
        );

        let witness = HeaderSpace::sat_flow(&arena, both).unwrap();
        prop_assert!(HeaderSpace::eval_flow(&arena, both, witness));
        prop_assert!(IpPrefix::V4(src_prefix).contains(witness.src_ip));
        prop_assert!(IpPrefix::V4(dst_prefix).contains(witness.dst_ip));
    }

    #[test]
    fn prop_ipv6_prefix_matches_concrete(
        src_prefix in arb_ipv6_prefix(),
        dst_prefix in arb_ipv6_prefix(),
        src_bits in any::<u128>(),
        dst_bits in any::<u128>(),
    ) {
        let mut arena = BddArena::new();
        let src_bdd = HeaderSpace::encode_src_ipv6_prefix(&mut arena, src_prefix).unwrap();
        let dst_bdd = HeaderSpace::encode_dst_ipv6_prefix(&mut arena, dst_prefix).unwrap();
        let both = arena.and(src_bdd, dst_bdd).unwrap();

        let src_ip = Ipv6Addr::from_bits(src_bits);
        let dst_ip = Ipv6Addr::from_bits(dst_bits);
        let flow = Flow {
            src_ip: IpAddr::V6(src_ip),
            dst_ip: IpAddr::V6(dst_ip),
            ip_protocol: 58,
            src_port: 0,
            dst_port: 0,
            icmp_type: 128,
            icmp_code: 0,
            tcp_flags: TcpFlags::NONE,
        };

        prop_assert_eq!(HeaderSpace::eval_flow(&arena, src_bdd, flow), src_prefix.contains(src_ip));
        prop_assert_eq!(HeaderSpace::eval_flow(&arena, dst_bdd, flow), dst_prefix.contains(dst_ip));
        prop_assert_eq!(
            HeaderSpace::eval_flow(&arena, both, flow),
            src_prefix.contains(src_ip) && dst_prefix.contains(dst_ip)
        );

        let witness = HeaderSpace::sat_flow(&arena, both).unwrap();
        prop_assert!(HeaderSpace::eval_flow(&arena, both, witness));
        prop_assert!(IpPrefix::V6(src_prefix).contains(witness.src_ip));
        prop_assert!(IpPrefix::V6(dst_prefix).contains(witness.dst_ip));
    }

    #[test]
    fn prop_port_ranges_icmp_and_tcp_flags_match_concrete(
        src_range in arb_port_range(),
        dst_range in arb_port_range(),
        proto in any::<u8>(),
        icmp_type in any::<u8>(),
        icmp_code in any::<u8>(),
        flags_mask in any::<u8>(),
        flags_val in any::<u8>(),
        pkt_sport in any::<u16>(),
        pkt_dport in any::<u16>(),
        pkt_proto in any::<u8>(),
        pkt_itype in any::<u8>(),
        pkt_icode in any::<u8>(),
        pkt_flags in any::<u8>(),
    ) {
        let mut arena = BddArena::new();
        let sr_bdd = HeaderSpace::encode_src_port_range(&mut arena, src_range).unwrap();
        let dr_bdd = HeaderSpace::encode_dst_port_range(&mut arena, dst_range).unwrap();
        let p_bdd = HeaderSpace::encode_ip_protocol(&mut arena, proto).unwrap();
        let it_bdd = HeaderSpace::encode_icmp_type(&mut arena, icmp_type).unwrap();
        let ic_bdd = HeaderSpace::encode_icmp_code(&mut arena, icmp_code).unwrap();
        let tf_match = TcpFlagsMatch::new(flags_mask, flags_val);
        let tf_bdd = HeaderSpace::encode_tcp_flags(&mut arena, tf_match).unwrap();

        let flow = Flow {
            src_port: pkt_sport,
            dst_port: pkt_dport,
            icmp_type: pkt_itype,
            icmp_code: pkt_icode,
            tcp_flags: TcpFlags::from_bits(pkt_flags),
            ..make_v4_flow(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, pkt_proto)
        };

        prop_assert_eq!(HeaderSpace::eval_flow(&arena, sr_bdd, flow), src_range.contains(pkt_sport));
        prop_assert_eq!(HeaderSpace::eval_flow(&arena, dr_bdd, flow), dst_range.contains(pkt_dport));
        prop_assert_eq!(HeaderSpace::eval_flow(&arena, p_bdd, flow), pkt_proto == proto);
        prop_assert_eq!(HeaderSpace::eval_flow(&arena, it_bdd, flow), pkt_itype == icmp_type);
        prop_assert_eq!(HeaderSpace::eval_flow(&arena, ic_bdd, flow), pkt_icode == icmp_code);
        prop_assert_eq!(
            HeaderSpace::eval_flow(&arena, tf_bdd, flow),
            tf_match.matches(TcpFlags::from_bits(pkt_flags))
        );

        // Intersect all field predicates and verify sat_flow witness.
        let mut all = arena.and(sr_bdd, dr_bdd).unwrap();
        all = arena.and(all, p_bdd).unwrap();
        all = arena.and(all, it_bdd).unwrap();
        all = arena.and(all, ic_bdd).unwrap();
        all = arena.and(all, tf_bdd).unwrap();

        let witness = HeaderSpace::sat_flow(&arena, all).unwrap();
        prop_assert!(HeaderSpace::eval_flow(&arena, all, witness));
        prop_assert!(src_range.contains(witness.src_port));
        prop_assert!(dst_range.contains(witness.dst_port));
        prop_assert_eq!(witness.ip_protocol, proto);
        prop_assert_eq!(witness.icmp_type, icmp_type);
        prop_assert_eq!(witness.icmp_code, icmp_code);
        prop_assert!(tf_match.matches(witness.tcp_flags));
    }
}
