//! Vendor-neutral behavioral tests for `hier_config_ir` core modules:
//! `codec`, `residual`, `catalog`, `primitives`, `mtu`, `vendor_ext`,
//! `vlan_set`, `secret`, `device`, and `json_schema`.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error as _;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_core::{Driver, DriverRules, Platform, Tree};
use hier_config_ir::{
    AclAction, AclLine, CatalogMap, ConsumedNodes, DeviceConfig, IpAccessList, IpPrefix,
    IpProtocol, Ipv4Prefix, Ipv6Prefix, LowerError, LoweringOptions, MtuSource,
    NEUTRAL_CONFIG_SCHEMA_V1, NeutralConfig, NeutralInterface, PlatformCodec,
    PlatformExtensionData, PortRange, PortRangeError, PrefixError, REDACTION_PLACEHOLDER,
    RenderError, RenderMode, ResidualConfig, SecretValue, SharedStrSet, StructureId, StructureKind,
    TcpFlags, TtlMatch, TunnelConfig, TunnelMode, VendorExtension, VlanSet, effective_mtu,
    effective_mtu_for_device_with_default, effective_mtu_with_ext, format_dscp_value,
    format_junos_dscp_value, lower_tree_model_only_ref_with_codec,
    lower_tree_model_only_ref_with_codec_opts, lower_tree_model_only_with_codec,
    lower_tree_model_only_with_codec_opts, lower_tree_with_codec, lower_tree_with_codec_opts,
    parse_dscp_value, redact_lineage, redact_secret_line, render_tree_with_codec,
    serialize_with_secrets,
};

struct SyntheticCodec {
    platform: Platform,
    needs_canon: bool,
    emit_unsupported: bool,
    emit_ext_empty: bool,
}

impl SyntheticCodec {
    const fn new(platform: Platform, needs_canon: bool) -> Self {
        Self {
            platform,
            needs_canon,
            emit_unsupported: false,
            emit_ext_empty: false,
        }
    }
}

impl PlatformCodec for SyntheticCodec {
    fn platform(&self) -> Platform {
        self.platform
    }

    fn needs_canonicalize(&self) -> bool {
        self.needs_canon
    }

    fn lower(
        &self,
        canonical_tree: &Tree,
        vendor_ext: &mut Option<Box<VendorExtension>>,
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        let mut cfg = NeutralConfig::new();
        for top_id in canonical_tree.arena[canonical_tree.root].children.iter() {
            let Some(node) = canonical_tree.get(top_id) else {
                continue;
            };
            let text = node.text.trim();
            if let Some(host) = text.strip_prefix("hostname ") {
                cfg.system.hostname = Some(host.to_string());
                consumed.mark(top_id);
            } else if let Some(acl_name) = text.strip_prefix("ip access-list ") {
                let mut acl = IpAccessList {
                    name: acl_name.to_string(),
                    ..IpAccessList::default()
                };
                acl.lines.push(AclLine::new(AclAction::Permit));
                cfg.security_mut()
                    .ipv4_acls
                    .insert(acl_name.to_string(), acl);
                consumed.mark_subtree(canonical_tree, top_id);
                let sid = StructureId::new(StructureKind::Ipv4Acl, acl_name);
                consumed.record_definition(sid.clone(), top_id);
                consumed.record_definition(sid.clone(), top_id); // duplicate dedup branch
                consumed.record_definition_line(sid.clone(), text);
                consumed.record_reference_line(sid, "synthetic", text);
            } else if let Some(ifname) = text.strip_prefix("interface ") {
                let mut iface = NeutralInterface::new(ifname);
                for cid in node.children.iter() {
                    if let Some(cnode) = canonical_tree.get(cid)
                        && let Some(acl) = cnode.text.trim().strip_prefix("ip access-group ")
                    {
                        iface.security_mut().ingress_ipv4_acl = Some(acl.to_string());
                        consumed.mark(cid);
                    }
                }
                consumed.mark(top_id);
                cfg.interfaces.insert(ifname.to_string(), iface);
            }
        }
        if self.emit_ext_empty {
            *vendor_ext = Some(Box::new(VendorExtension::for_platform(self.platform)));
        }
        Ok(cfg)
    }

    fn lower_management_and_extensions(
        &self,
        _canonical_tree: &Tree,
        model: &mut NeutralConfig,
        vendor_ext: &mut Option<Box<VendorExtension>>,
        _consumed: &mut ConsumedNodes,
    ) -> Result<(), LowerError> {
        model.management_mut().identity.domain_name = Some("synth.local".to_string());
        if !self.emit_ext_empty {
            let mut ext = VendorExtension::for_platform(self.platform);
            ext.data_mut().tcam_profile = Some("default".to_string());
            *vendor_ext = Some(Box::new(ext));
        }
        Ok(())
    }

    fn emit(
        &self,
        model: &NeutralConfig,
        _vendor_ext: Option<&VendorExtension>,
    ) -> Result<Tree, RenderError> {
        if self.emit_unsupported {
            return Err(RenderError::UnsupportedFeature {
                platform: self.platform,
                feature: "synthetic_unsupported".to_string(),
            });
        }
        let driver = Driver {
            platform: self.platform,
            rules: DriverRules::default(),
            negation_prefix: "no ".to_string(),
            declaration_prefix: String::new(),
        };
        let mut tree = Tree::new(driver);
        let root = tree.root;
        if let Some(host) = &model.system.hostname {
            tree.add_child(root, &format!("hostname {host}"), false, false)?;
        }
        for name in model.interfaces.keys() {
            let if_id = tree.add_child(root, &format!("interface {name}"), false, false)?;
            tree.add_child(if_id, "no shutdown", false, false)?;
        }
        Ok(tree)
    }
}

fn build_synthetic_tree(platform: Platform, lines: &[(&str, &[&str])]) -> Tree {
    let driver = Driver {
        platform,
        rules: DriverRules::default(),
        negation_prefix: "no ".to_string(),
        declaration_prefix: String::new(),
    };
    let mut tree = Tree::new(driver);
    let root = tree.root;
    for (parent, children) in lines {
        let pid = tree
            .add_child(root, parent, false, false)
            .expect("add parent");
        for child in *children {
            tree.add_child(pid, child, false, false).expect("add child");
        }
    }
    tree
}

#[test]
fn ir_core_codec_and_residual_roundtrip_and_modes() {
    let tree = build_synthetic_tree(
        Platform::Generic,
        &[
            ("hostname synth-r1", &[]),
            ("ip access-list USED_ACL", &["permit ip any any"]),
            ("ip access-list DORMANT_ACL", &["deny ip any any"]),
            (
                "interface Eth1",
                &["ip access-group USED_ACL", "unmodeled-leaf secret mypass"],
            ),
            (
                "unmodeled-section",
                &["nested-cmd password 7 123456", "keep-me"],
            ),
        ],
    );

    let codec_canon = SyntheticCodec::new(Platform::Generic, true);
    let codec_nocanon = SyntheticCodec::new(Platform::Generic, false);
    assert_eq!(
        codec_canon.redact_secret_line("password 7 topsecret"),
        "password 7 <REDACTED>"
    );
    assert_eq!(
        codec_canon.redact_lineage(&["key mysecret".to_string()]),
        vec!["key <REDACTED>".to_string()]
    );

    // Full lowering with provenance & residual
    let dev_full = lower_tree_with_codec_opts(
        &tree,
        &codec_canon,
        LoweringOptions::full().with_retain_provenance(true),
    )
    .expect("lower full");
    assert_eq!(
        dev_full.neutral.system.hostname.as_deref(),
        Some("synth-r1")
    );
    assert_eq!(
        dev_full
            .neutral
            .management
            .as_deref()
            .and_then(|m| m.identity.domain_name.as_deref()),
        Some("synth.local")
    );
    assert!(!dev_full.residual.is_empty());
    assert!(dev_full.residual.len() >= 3);
    assert!(!dev_full.residual.leaf_lineages().is_empty());
    let redacted = dev_full.residual.redacted_sample_lineages(2);
    assert_eq!(redacted.len(), 2);
    assert!(
        redacted
            .iter()
            .flatten()
            .any(|s| s.contains(REDACTION_PLACEHOLDER))
    );
    let prov = dev_full.provenance.as_ref().expect("provenance retained");
    assert!(!prov.is_empty());
    assert!(
        !prov
            .definition_lines
            .contains_key(&StructureId::new(StructureKind::Ipv4Acl, "NOPE"))
    );

    // ActiveOnly lowering prunes DORMANT_ACL into dormant_roots
    let dev_active =
        lower_tree_with_codec_opts(&tree, &codec_nocanon, LoweringOptions::active_only())
            .expect("lower active_only");
    assert!(
        dev_active
            .neutral
            .security
            .as_deref()
            .is_some_and(|s| s.ipv4_acls.contains_key("USED_ACL"))
    );
    assert!(
        !dev_active
            .neutral
            .security
            .as_deref()
            .is_some_and(|s| s.ipv4_acls.contains_key("DORMANT_ACL"))
    );
    assert!(!dev_active.residual.dormant_roots.is_empty());
    let any_dormant = dev_active
        .residual
        .tree
        .descendants(dev_active.residual.tree.root)
        .any(|nid| dev_active.residual.is_dormant_lineage(nid));
    assert!(any_dormant);
    assert!(
        !dev_active
            .residual
            .is_dormant_lineage(dev_active.residual.tree.root)
    );

    // ForwardingOnly lowering skips lower_management_and_extensions
    let mut codec_empty_ext = SyntheticCodec::new(Platform::Generic, false);
    codec_empty_ext.emit_ext_empty = true;
    let dev_fwd =
        lower_tree_with_codec_opts(&tree, &codec_empty_ext, LoweringOptions::forwarding_only())
            .expect("lower forwarding_only");
    assert!(dev_fwd.neutral.management.is_none());
    assert!(dev_fwd.vendor_ext.is_none());

    // Default lower_tree_with_codec + model-only variants (ref & owned)
    let dev_default = lower_tree_with_codec(&tree, &codec_canon).expect("lower default");
    assert!(!dev_default.residual.is_empty());
    let dev_ref = lower_tree_model_only_ref_with_codec(&tree, &codec_nocanon).expect("model ref");
    assert!(dev_ref.residual.is_empty());
    let dev_ref_opts = lower_tree_model_only_ref_with_codec_opts(
        &tree,
        &codec_canon,
        LoweringOptions::active_only(),
    )
    .expect("model ref opts");
    assert!(dev_ref_opts.residual.is_empty());
    let dev_owned =
        lower_tree_model_only_with_codec(tree.clone(), &codec_nocanon).expect("model owned");
    assert!(dev_owned.residual.is_empty());
    let dev_owned_opts = lower_tree_model_only_with_codec_opts(
        tree.clone(),
        &codec_canon,
        LoweringOptions::forwarding_only(),
    )
    .expect("model owned opts");
    assert!(dev_owned_opts.residual.is_empty());

    // Render: empty residual, same-vendor merge, cross-vendor Strict error, cross-vendor AuditDropResidual
    let out_empty =
        render_tree_with_codec(&dev_ref, &codec_canon, RenderMode::Strict).expect("render empty");
    assert!(out_empty.dropped_residual.is_none());

    let out_same = render_tree_with_codec(&dev_full, &codec_canon, RenderMode::Strict)
        .expect("render same vendor");
    assert!(out_same.dropped_residual.is_none());
    assert!(out_same.tree.len() > out_empty.tree.len());

    let other_codec = SyntheticCodec::new(Platform::AristaEos, false);
    let err_strict = render_tree_with_codec(&dev_full, &other_codec, RenderMode::Strict)
        .expect_err("strict cross-vendor must fail");
    assert!(
        err_strict
            .to_string()
            .contains("refusing cross-vendor render")
    );
    assert!(err_strict.source().is_none());

    let out_audit = render_tree_with_codec(&dev_full, &other_codec, RenderMode::AuditDropResidual)
        .expect("audit drop residual");
    assert!(out_audit.dropped_residual.is_some());

    // Error Display & source() coverage
    let mut unsup_codec = SyntheticCodec::new(Platform::Generic, false);
    unsup_codec.emit_unsupported = true;
    let err_unsup = render_tree_with_codec(&dev_ref, &unsup_codec, RenderMode::Strict)
        .expect_err("unsupported feature");
    assert!(err_unsup.to_string().contains("does not support feature"));
    assert!(err_unsup.source().is_none());

    let l_unsup = LowerError::UnsupportedPlatform(Platform::Vyos);
    assert!(l_unsup.to_string().contains("vyos"));
    assert!(l_unsup.source().is_none());
    let l_inv = LowerError::InvalidConfig {
        message: "bad syntax".to_string(),
    };
    assert!(l_inv.to_string().contains("bad syntax"));
    assert!(l_inv.source().is_none());

    let r_unsup = RenderError::UnsupportedPlatform(Platform::Vyos);
    assert!(r_unsup.to_string().contains("vyos"));
    assert!(r_unsup.source().is_none());

    // ConsumedNodes direct API coverage
    let mut cn = ConsumedNodes::new();
    let mut cn_tree = ConsumedNodes::for_tree(&tree);
    assert_eq!(cn.consumed_count(), 0);
    let first_child = tree.arena[tree.root].children.iter().next().expect("child");
    cn.mark(first_child);
    assert!(cn.is_consumed(first_child));
    assert_eq!(cn.consumed_count(), 1);
    cn.unmark(first_child);
    assert!(!cn.is_consumed(first_child));
    cn_tree.mark_subtree(&tree, first_child);
    let res = ResidualConfig::from_unconsumed(&tree, &cn_tree).expect("from_unconsumed");
    assert!(!res.is_empty());
    assert!(!res.is_dormant_lineage(res.tree.root));
    assert_eq!(ResidualConfig::default().len(), 0);

    // DeviceConfig constructors & json_schema
    let mut dc = DeviceConfig::new(NeutralConfig::new(), ResidualConfig::empty());
    dc.vendor_ext_mut(Platform::Generic)
        .data_mut()
        .system_jumbomtu = Some(9000);
    let dc_json = dc.to_json(false).expect("dc to_json");
    assert!(dc_json.contains("9000"));
    let dc_model = DeviceConfig::from_model(NeutralConfig::new());
    assert!(dc_model.residual.is_empty());
    assert_eq!(NeutralConfig::json_schema(), NEUTRAL_CONFIG_SCHEMA_V1);
    assert!(NEUTRAL_CONFIG_SCHEMA_V1.contains("$schema"));
}

#[test]
fn ir_core_catalog_and_shared_str_set_coverage() {
    // SharedStrSet
    let mut s = SharedStrSet::new();
    assert!(s.is_empty());
    assert!(s.ptr_eq(&SharedStrSet::default()));
    assert!(s.as_arcs().is_empty());
    assert!(s.as_arc_slice().is_empty());
    assert_eq!(
        SharedStrSet::from_sorted_arcs(Arc::from([])),
        SharedStrSet::new()
    );
    let pre: Arc<[Arc<str>]> = Arc::from([Arc::from("a"), Arc::from("b")]);
    let s2 = SharedStrSet::from_sorted_arcs(pre);
    assert_eq!(s2.len(), 2);
    assert!(s.insert("z"));
    assert!(s.insert("a"));
    assert!(!s.insert("a"));
    s.extend_strings(Vec::<String>::new());
    s.extend(vec!["m".to_string(), "a".to_string()]);
    assert_eq!(s.len(), 3);
    assert!(s.contains("m"));
    let mut iter = (&s).into_iter();
    assert_eq!(iter.len(), 3);
    assert_eq!(iter.size_hint(), (3, Some(3)));
    assert_eq!(iter.next_back(), Some("z"));
    assert_eq!(iter.next(), Some("a"));
    assert!(format!("{s:?}").contains('m'));

    let from_str_iter: SharedStrSet = ["b".to_string(), "a".to_string()].into_iter().collect();
    let from_empty_str: SharedStrSet = std::iter::empty::<String>().collect();
    assert!(from_empty_str.is_empty());
    let from_arc_iter: SharedStrSet = [Arc::from("b"), Arc::from("a")].into_iter().collect();
    let from_empty_arc: SharedStrSet = std::iter::empty::<Arc<str>>().collect();
    assert!(from_empty_arc.is_empty());
    assert_eq!(from_str_iter, from_arc_iter);

    let json = serde_json::to_string(&from_str_iter).expect("ser");
    let back: SharedStrSet = serde_json::from_str(&json).expect("de");
    assert_eq!(back, from_str_iter);
    let empty_back: SharedStrSet = serde_json::from_str("[]").expect("de empty");
    assert!(empty_back.is_empty());

    // CatalogMap: Owned + Overlay full matrix
    let mut base_map = BTreeMap::new();
    base_map.insert(Arc::from("A"), Arc::new(1u32));
    base_map.insert(Arc::from("B"), Arc::new(2u32));
    base_map.insert(Arc::from("C"), Arc::new(3u32));
    base_map.insert(Arc::from("D"), Arc::new(4u32));
    let base = Arc::new(base_map);

    let mut overrides = BTreeMap::new();
    overrides.insert(Arc::from("B"), None); // remove base
    overrides.insert(Arc::from("C"), Some(Arc::new(30u32))); // replace base
    overrides.insert(Arc::from("E"), Some(Arc::new(50u32))); // add new
    overrides.insert(Arc::from("Z_NONEXISTENT"), None); // dropped during retain

    let mut ov = CatalogMap::from_overlay(Arc::clone(&base), overrides);
    assert!(ov.is_overlay());
    assert_eq!(ov.override_count(), 3);
    assert_eq!(ov.len(), 4);
    assert!(!ov.is_empty());
    assert!(ov.contains_key("A"));
    assert!(!ov.contains_key("B"));
    assert_eq!(*ov["C"], 30);
    assert!(Arc::ptr_eq(ov.base_arc().expect("base"), &base));

    // Overlay clone equality fast path
    let ov_clone = ov.clone();
    assert_eq!(ov, ov_clone);

    // Overlay insert over tombstone, over base, over existing override, and new key
    assert_eq!(ov.insert("B", Arc::new(20u32)), None); // over tombstone
    assert_eq!(ov.insert("A", Arc::new(10u32)), Some(Arc::new(1u32))); // over base
    assert_eq!(ov.insert("E", Arc::new(55u32)), Some(Arc::new(50u32))); // over override
    assert_eq!(ov.insert("F", Arc::new(60u32)), None); // brand new

    // Overlay remove: override-only key, base-backed override, base-only key, missing key
    assert_eq!(ov.remove("F"), Some(Arc::new(60u32)));
    assert_eq!(ov.remove("A"), Some(Arc::new(10u32)));
    assert_eq!(ov.remove("D"), Some(Arc::new(4u32)));
    assert_eq!(ov.remove("MISSING"), None);

    // Overlay get_mut: existing override, base key, missing key
    if let Some(v) = ov.get_mut("C") {
        *v = Arc::new(31u32);
    }
    if let Some(v) = ov.get_mut("B") {
        *v = Arc::new(21u32);
    }
    assert!(ov.get_mut("MISSING").is_none());

    // Iterators + Debug impls
    let it = ov.iter();
    assert!(format!("{it:?}").contains("CatalogMapIter"));
    let kt = ov.keys();
    assert!(format!("{kt:?}").contains("CatalogMapKeys"));
    let vt = ov.values();
    assert!(format!("{vt:?}").contains("CatalogMapValues"));
    assert!(format!("{ov:?}").contains('C'));
    let vals: Vec<u32> = ov.values().map(|v| **v).collect();
    assert_eq!(vals, vec![21, 31, 55]);

    // Materialize via entry, retain, values_mut, into_iter
    ov.entry("G").or_insert_with(|| Arc::new(70u32));
    assert!(!ov.is_overlay());
    assert_eq!(ov.override_count(), 0);
    assert!(ov.base_arc().is_none());
    ov.retain(|k, _| k.as_ref() != "G");
    for v in ov.values_mut() {
        *v = Arc::new(**v + 1);
    }
    assert_eq!(ov.clone().into_iter().count(), 3);

    // Owned FromIterator + Inequality + Serde
    let owned: CatalogMap<u32> = std::iter::once(("A", Arc::new(1u32))).collect();
    assert_ne!(owned, ov);
    let owned_json = serde_json::to_string(&owned).expect("ser");
    let owned_back: CatalogMap<u32> = serde_json::from_str(&owned_json).expect("de");
    assert_eq!(owned_back, owned);
    let _ = (&owned).into_iter().count();
}

#[test]
fn ir_core_primitives_vlan_set_and_secret_coverage() {
    // PrefixError Display & FromStr errors
    for (bad, expected) in [
        ("10.0.0.1", PrefixError::MissingPrefixLength),
        ("not_an_ip/24", PrefixError::InvalidAddress),
        ("10.0.0.1/abc", PrefixError::InvalidPrefixLength),
        (
            "10.0.0.1/33",
            PrefixError::PrefixLengthOutOfRange {
                prefix_len: 33,
                max_len: 32,
            },
        ),
    ] {
        let err = bad.parse::<Ipv4Prefix>().expect_err("must fail");
        assert_eq!(err, expected);
        assert!(!err.to_string().is_empty());
    }
    assert!("bad/64".parse::<Ipv6Prefix>().is_err());
    assert!("2001:db8::1".parse::<Ipv6Prefix>().is_err());
    assert!("2001:db8::1/bad".parse::<Ipv6Prefix>().is_err());
    assert!("2001:db8::1/129".parse::<Ipv6Prefix>().is_err());

    let v4: Ipv4Prefix = "10.1.2.3/24".parse().expect("v4");
    assert_eq!(v4.host_mask(), Ipv4Addr::new(0, 0, 0, 255));
    assert_eq!(v4.broadcast(), Ipv4Addr::new(10, 1, 2, 255));
    assert_eq!(v4.mask(), Ipv4Addr::new(255, 255, 255, 0));
    assert_eq!(v4.canonical().to_string(), "10.1.2.0/24");
    assert_eq!(
        Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)
            .expect("default")
            .mask_bits(),
        0
    );

    let v6: Ipv6Prefix = "2001:db8::1/64".parse().expect("v6");
    assert_eq!(v6.canonical().to_string(), "2001:db8::/64");
    assert!(v6.contains("2001:db8::99".parse().expect("v6 addr")));

    let ip4: IpPrefix = v4.into();
    let ip6: IpPrefix = v6.into();
    assert!(ip4.is_ipv4() && !ip4.is_ipv6());
    assert!(ip6.is_ipv6() && !ip6.is_ipv4());
    assert_eq!(ip4.prefix_len(), 24);
    assert_eq!(ip6.prefix_len(), 64);
    assert_eq!(ip4.addr(), IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));
    assert_eq!(ip4.canonical(), IpPrefix::V4(v4.canonical()));
    assert_eq!(ip6.canonical(), IpPrefix::V6(v6.canonical()));
    assert!("notip/24".parse::<IpPrefix>().is_err());
    assert!("10.0.0.1".parse::<IpPrefix>().is_err());
    assert!("10.0.0.1/xyz".parse::<IpPrefix>().is_err());
    assert_eq!("2001:db8::1/64".parse::<IpPrefix>().expect("ip6"), ip6);

    // PortRange & PortRangeError
    let pr_err = PortRange::new(100, 50).expect_err("inverted");
    assert_eq!(
        pr_err,
        PortRangeError::InvertedBounds {
            start: 100,
            end: 50
        }
    );
    assert!(pr_err.to_string().contains("100"));
    assert_eq!(PortRange::single(443).to_string(), "443");
    assert_eq!(
        PortRange::new(80, 8080).expect("range").to_string(),
        "80-8080"
    );
    assert!(PortRange::any().contains(12345));
    assert_eq!(PortRange::any().start(), 0);
    assert_eq!(PortRange::any().end(), u16::MAX);

    // IpProtocol all variants Display, to_number, from_number, FromStr
    let protos = [
        (IpProtocol::Any, None, "any"),
        (IpProtocol::Icmp, Some(1), "icmp"),
        (IpProtocol::Igmp, Some(2), "igmp"),
        (IpProtocol::Tcp, Some(6), "tcp"),
        (IpProtocol::Udp, Some(17), "udp"),
        (IpProtocol::Gre, Some(47), "gre"),
        (IpProtocol::Esp, Some(50), "esp"),
        (IpProtocol::Ah, Some(51), "ah"),
        (IpProtocol::Icmpv6, Some(58), "icmpv6"),
        (IpProtocol::Ospf, Some(89), "ospf"),
        (IpProtocol::Number(132), Some(132), "132"),
    ];
    for (p, num, text) in protos {
        assert_eq!(p.to_number(), num);
        assert_eq!(p.to_string(), text);
        assert_eq!(text.parse::<IpProtocol>().expect("parse proto"), p);
        if let Some(n) = num {
            assert_eq!(IpProtocol::from_number(n), p);
        }
    }
    assert_eq!("ip".parse::<IpProtocol>().expect("ip"), IpProtocol::Any);
    assert_eq!("ahp".parse::<IpProtocol>().expect("ahp"), IpProtocol::Ah);
    assert_eq!(
        "icmp6".parse::<IpProtocol>().expect("icmp6"),
        IpProtocol::Icmpv6
    );
    assert!("not-a-proto".parse::<IpProtocol>().is_err());

    // TcpFlags & TtlMatch
    let tf = TcpFlags::new(TcpFlags::SYN | TcpFlags::ACK, TcpFlags::SYN);
    assert!(!tf.is_unconstrained());
    assert!(tf.matches(TcpFlags::SYN));
    assert!(!tf.matches(TcpFlags::SYN | TcpFlags::ACK));
    assert!(
        TcpFlags::require_all(TcpFlags::FIN | TcpFlags::RST).matches(TcpFlags::FIN | TcpFlags::RST)
    );
    assert!(TcpFlags::default().is_unconstrained());

    assert!(TtlMatch::eq(64).matches(64));
    assert!(TtlMatch::neq(64).matches(63));
    assert!(!TtlMatch::neq(64).matches(64));
    assert!(TtlMatch::gt(255).is_none());
    assert!(TtlMatch::gt(10).expect("gt").matches(11));
    assert!(TtlMatch::lt(0).is_none());
    assert!(TtlMatch::lt(10).expect("lt").matches(9));
    assert!(TtlMatch::range(20, 10).is_none());
    assert!(TtlMatch::range(10, 20).expect("range").matches(15));

    // DSCP parse & format all symbolic values
    let dscps = [
        (0, "default", "be"),
        (8, "cs1", "cs1"),
        (10, "af11", "af11"),
        (12, "af12", "af12"),
        (14, "af13", "af13"),
        (16, "cs2", "cs2"),
        (18, "af21", "af21"),
        (20, "af22", "af22"),
        (22, "af23", "af23"),
        (24, "cs3", "cs3"),
        (26, "af31", "af31"),
        (28, "af32", "af32"),
        (30, "af33", "af33"),
        (32, "cs4", "cs4"),
        (34, "af41", "af41"),
        (36, "af42", "af42"),
        (38, "af43", "af43"),
        (40, "cs5", "cs5"),
        (44, "va", "va"),
        (46, "ef", "ef"),
        (48, "cs6", "cs6"),
        (56, "cs7", "cs7"),
        (5, "5", "5"),
    ];
    for (val, std_name, junos_name) in dscps {
        assert_eq!(parse_dscp_value(std_name), Some(val));
        assert_eq!(parse_dscp_value(junos_name), Some(val));
        assert_eq!(format_dscp_value(val), std_name);
        assert_eq!(format_junos_dscp_value(val), junos_name);
    }
    assert_eq!(parse_dscp_value("voice-admit"), Some(44));
    assert_eq!(parse_dscp_value("nc1"), Some(48));
    assert_eq!(parse_dscp_value("nc2"), Some(56));
    assert_eq!(parse_dscp_value("64"), None);

    // VlanSet full API
    let mut vs = VlanSet::from([10u16, 20, 30, 4094]);
    assert_eq!(vs.len(), 4);
    assert!(!vs.is_empty());
    assert!(vs.contains(&20));
    assert!(vs.remove(&20));
    assert!(!vs.remove(&20));
    let bt = vs.to_btree_set();
    assert_eq!(vs, bt);
    assert_eq!(bt, vs);
    let vs2 = VlanSet::from(bt.clone());
    assert_eq!(vs, vs2);
    let mut hasher = DefaultHasher::new();
    vs.hash(&mut hasher);
    assert!(hasher.finish() != 0);
    assert!(format!("{vs:?}").contains("10"));
    let vit = vs.iter();
    assert!(format!("{vit:?}").contains("VlanSetIter"));
    let collected: Vec<u16> = vs.clone().into_iter().collect();
    assert_eq!(collected, vec![10, 30, 4094]);
    let vs_from_iter: VlanSet = bt.into_iter().collect();
    assert_eq!(vs_from_iter, vs);
    vs.extend(vec![100u16, 101]);
    vs.extend(200u16..=202);
    assert!(vs.contains(&201));
    vs.clear();
    assert!(vs.is_empty());
    let bad_vs: Result<VlanSet, _> = serde_json::from_str("\"not-a-seq\"");
    assert!(bad_vs.is_err());

    // SecretValue & redaction
    let s1 = SecretValue::from("hunter2");
    let s2 = SecretValue::from(String::from("hunter2"));
    assert_eq!(s1, s2);
    assert_eq!(s1.reveal(), "hunter2");
    assert_eq!(s1.len(), 7);
    assert!(!s1.is_empty());
    assert_eq!(format!("{s1}"), REDACTION_PLACEHOLDER);
    assert!(format!("{s1:?}").contains(REDACTION_PLACEHOLDER));
    let redacted_json = serde_json::to_string(&s1).expect("redacted ser");
    assert_eq!(redacted_json, format!("\"{REDACTION_PLACEHOLDER}\""));
    let revealed_json =
        serialize_with_secrets(true, || serde_json::to_string(&s1)).expect("revealed ser");
    assert_eq!(revealed_json, "\"hunter2\"");
    let back: SecretValue = serde_json::from_str(&revealed_json).expect("de secret");
    assert_eq!(back.into_inner(), "hunter2");
    assert_eq!(
        redact_secret_line("snmp-server community \"secret with spaces\" RO"),
        "snmp-server community \"<REDACTED>\" RO"
    );
    assert_eq!(
        redact_lineage(&["enable secret level 15 5 $1$abc".to_string()]),
        vec!["enable secret level 15 5 <REDACTED>".to_string()]
    );
}

#[test]
fn ir_core_mtu_and_vendor_ext_coverage() {
    // All 14 Platform variants in VendorExtension::for_platform + Linux
    let all_platforms = [
        Platform::AristaEos,
        Platform::ArubaAoscx,
        Platform::CiscoIos,
        Platform::CiscoNxos,
        Platform::CiscoXr,
        Platform::FortinetFortios,
        Platform::Generic,
        Platform::HpComware5,
        Platform::HpProcurve,
        Platform::HuaweiVrp,
        Platform::JuniperJunos,
        Platform::NokiaSrl,
        Platform::RuckusFastiron,
        Platform::Vyos,
    ];
    for plat in all_platforms {
        let mut ext = VendorExtension::for_platform(plat);
        assert!(ext.data().is_empty());
        assert_eq!(ext.platform_name(), plat.as_str());
        ext.data_mut().tcam_profile = Some("vxlan".to_string());
        ext.data_mut().system_jumbomtu = Some(9216);
        ext.data_mut()
            .port_breakouts
            .insert("Eth1".to_string(), "4x25g".to_string());
        ext.data_mut().features.insert("bgp".to_string());
        ext.data_mut().daemons.insert(
            "TerminAttr".to_string(),
            "exec /usr/bin/TerminAttr".to_string(),
        );
        ext.data_mut()
            .daemons
            .insert("grpc".to_string(), "shutdown".to_string());
        ext.data_mut()
            .event_scripts
            .insert("ev1".to_string(), "action".to_string());
        ext.data_mut()
            .extra_attributes
            .insert("k".to_string(), "v".to_string());
        assert!(!ext.data().is_empty());
        let postures = ext.telemetry_agent_postures();
        assert_eq!(postures.len(), 2);
        let rows = ext.flatten_entries();
        assert!(rows.len() >= 6);
    }
    let linux_ext = VendorExtension::Linux(PlatformExtensionData::default());
    assert_eq!(linux_ext.platform_name(), "linux");
    assert!(linux_ext.data().is_empty());

    // effective_mtu 5-level precedence hierarchy
    let mut cfg = NeutralConfig::new();
    cfg.interfaces.insert(
        "Gi0/0".to_string(),
        NeutralInterface::new("Gi0/0").with_mtu(9000),
    );
    cfg.interfaces
        .insert("Gi0/0.100".to_string(), NeutralInterface::new("Gi0/0.100"));
    cfg.interfaces
        .insert("Eth1".to_string(), NeutralInterface::new("Eth1"));
    cfg.interfaces
        .insert("Loopback0".to_string(), NeutralInterface::new("Loopback0"));
    let mut tun0 = NeutralInterface::new("Tunnel0");
    tun0.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::GreIp),
        source_ip: None,
        destination_ip: None,
        ipsec_profile: None,
        pre_shared_key: None,
        tunnel_key: None,
    }));
    cfg.interfaces.insert("Tunnel0".to_string(), tun0);
    cfg.interfaces
        .insert("st0.1".to_string(), NeutralInterface::new("st0.1"));
    cfg.interfaces
        .insert("Vlan100".to_string(), NeutralInterface::new("Vlan100"));

    // Level 1: Explicit + Level 2: ParentInherited + Level 4: Tunnel + Level 5: VendorDefault
    let dev_plain = DeviceConfig::from_neutral(cfg.clone());
    let m_exp = effective_mtu(&dev_plain, "Gi0/0");
    assert_eq!(m_exp.mtu, 9000);
    assert_eq!(m_exp.source, MtuSource::Explicit);
    assert_eq!(m_exp.source.as_str(), "explicit");

    let m_par = effective_mtu(&dev_plain, "Gi0/0.100");
    assert_eq!(m_par.mtu, 9000);
    assert_eq!(m_par.source, MtuSource::ParentInherited);
    assert_eq!(m_par.source.as_str(), "parent_inherited");

    let m_gre = effective_mtu(&dev_plain, "Tunnel0");
    assert_eq!(m_gre.mtu, 1476);
    assert_eq!(m_gre.source, MtuSource::TunnelEncapDefault);
    assert_eq!(m_gre.source.as_str(), "tunnel_encap_default");

    let m_ipsec = effective_mtu(&dev_plain, "st0.1");
    assert_eq!(m_ipsec.mtu, 1420);
    assert_eq!(m_ipsec.source, MtuSource::TunnelEncapDefault);

    let m_lo = effective_mtu(&dev_plain, "Loopback0");
    assert_eq!(m_lo.mtu, 65535);
    assert_eq!(m_lo.source, MtuSource::VendorDefault);
    assert_eq!(m_lo.source.as_str(), "vendor_default");

    let m_custom_def = effective_mtu_for_device_with_default(&dev_plain, "Eth1", 1514);
    assert_eq!(m_custom_def.mtu, 1514);

    // Level 1 via vendor_ext interface_extra_kv + Level 3 via EOS interface defaults stanza
    let mut eos_ext = VendorExtension::for_platform(Platform::AristaEos);
    eos_ext.data_mut().interface_extra_kv.insert(
        "Eth2".to_string(),
        BTreeMap::from([("ip mtu".to_string(), "1600".to_string())]),
    );
    eos_ext.data_mut().stanzas.insert(
        "interface defaults".to_string(),
        vec![
            "mtu 9100".to_string(),
            "ethernet".to_string(),
            "  mtu 9214".to_string(),
        ],
    );
    assert_eq!(
        effective_mtu_with_ext(&cfg, Some(&eos_ext), "Eth2").mtu,
        1600
    );
    let m_eos_eth = effective_mtu_with_ext(&cfg, Some(&eos_ext), "Eth1");
    assert_eq!(m_eos_eth.mtu, 9214);
    assert_eq!(m_eos_eth.source, MtuSource::DeviceDefault);
    assert_eq!(m_eos_eth.source.as_str(), "device_default");
    assert_eq!(
        effective_mtu_with_ext(&cfg, Some(&eos_ext), "Vlan100").mtu,
        9100
    );

    // Level 3 via HP ProCurve VLAN jumbo in vendor_ext & residual
    let mut hp_ext = VendorExtension::for_platform(Platform::HpProcurve);
    hp_ext
        .data_mut()
        .stanzas
        .insert("vlan 100".to_string(), vec!["jumbo".to_string()]);
    assert_eq!(
        effective_mtu_with_ext(&cfg, Some(&hp_ext), "Vlan100").mtu,
        9216
    );

    // Level 1 & Level 3 via residual tree (interface defaults, system mtu routing, system jumbomtu, interface ip mtu)
    let res_tree = build_synthetic_tree(
        Platform::CiscoIos,
        &[
            ("interface Eth3", &["ip mtu 1400"]),
            ("system mtu routing 1500", &[]),
        ],
    );
    let dev_res = DeviceConfig::new(
        cfg.clone(),
        ResidualConfig {
            source_platform: Some(Platform::CiscoIos),
            tree: Box::new(res_tree),
            dormant_roots: BTreeSet::new(),
        },
    );
    assert_eq!(effective_mtu(&dev_res, "Eth3").mtu, 1400);
    assert_eq!(effective_mtu(&dev_res, "Eth1").mtu, 1500);

    let res_eos_tree = build_synthetic_tree(
        Platform::AristaEos,
        &[("interface defaults", &["mtu 9050"])],
    );
    let dev_res_eos = DeviceConfig::new(
        cfg.clone(),
        ResidualConfig {
            source_platform: Some(Platform::AristaEos),
            tree: Box::new(res_eos_tree),
            dormant_roots: BTreeSet::new(),
        },
    );
    assert_eq!(effective_mtu(&dev_res_eos, "Eth1").mtu, 9050);

    let res_jumbo_tree =
        build_synthetic_tree(Platform::CiscoNxos, &[("system jumbomtu 9216", &[])]);
    let dev_res_jumbo = DeviceConfig::new(
        cfg,
        ResidualConfig {
            source_platform: Some(Platform::CiscoNxos),
            tree: Box::new(res_jumbo_tree),
            dormant_roots: BTreeSet::new(),
        },
    );
    assert_eq!(effective_mtu(&dev_res_jumbo, "Eth1").mtu, 9216);
}
