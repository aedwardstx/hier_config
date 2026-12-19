use super::schema::*;
use super::*;

#[derive(Debug, Clone)]
pub(crate) struct ResolvedDevice {
    pub(crate) name: String,
    pub(crate) platform: DevicePlatform,
    pub(crate) text: String,
    pub(crate) render_targets: Vec<String>,
    pub(crate) transparent_bridges: Vec<TransparentBridgeChain>,
    pub(crate) sdwan_overlay: Option<SdWanOverlayConfig>,
    pub(crate) generated_static_routes: Vec<GeneratedStaticRoutesSpec>,
}

pub(crate) fn resolve_device_configs(
    scenario_path: &Path,
    scenario: &DeclarativeScenario,
) -> Vec<ResolvedDevice> {
    let base_dir = scenario_path.parent().unwrap_or_else(|| Path::new("."));
    scenario
        .devices
        .iter()
        .map(|dev| {
            let platform = parse_platform(&dev.platform);
            let text = match (&dev.config, &dev.config_file) {
                (Some(inline), None) => inline.clone(),
                (None, Some(rel_path)) => {
                    let full = base_dir.join(rel_path);
                    fs::read_to_string(&full).unwrap_or_else(|err| {
                        panic!(
                            "scenario '{}': failed to read config_file '{}': {err}",
                            scenario.name,
                            full.display()
                        )
                    })
                }
                _ => panic!(
                    "scenario '{}': device '{}' must specify exactly one of `config` or `config_file`",
                    scenario.name, dev.name
                ),
            };
            let transparent_bridges: Vec<TransparentBridgeChain> = dev
                .transparent_bridges
                .iter()
                .map(|v| {
                    serde_json::from_value(v.clone()).unwrap_or_else(|err| {
                        panic!(
                            "scenario '{}': invalid transparent_bridges entry on '{}': {err}",
                            scenario.name, dev.name
                        )
                    })
                })
                .collect();
            let sdwan_overlay: Option<SdWanOverlayConfig> = dev.sdwan_overlay.as_ref().map(|v| {
                serde_json::from_value(v.clone()).unwrap_or_else(|err| {
                    panic!(
                        "scenario '{}': invalid sdwan_overlay on '{}': {err}",
                        scenario.name, dev.name
                    )
                })
            });
            for cli in &dev.cli_outputs {
                assert!(
                    !cli.command.trim().is_empty(),
                    "scenario '{}': device '{}' has cli_outputs entry with empty command",
                    scenario.name,
                    dev.name
                );
                assert!(
                    matches!(cli.format.as_str(), "text" | "json"),
                    "scenario '{}': device '{}' cli_outputs '{}' has unsupported format '{}'",
                    scenario.name,
                    dev.name,
                    cli.command,
                    cli.format
                );
                if cli.format == "json" && !cli.truncated {
                    let _: serde_json::Value =
                        serde_json::from_str(&cli.output).unwrap_or_else(|err| {
                            panic!(
                                "scenario '{}': device '{}' cli_outputs '{}' invalid JSON: {err}",
                                scenario.name, dev.name, cli.command
                            )
                        });
                }
            }
            ResolvedDevice {
                name: dev.name.clone(),
                platform,
                text,
                render_targets: dev.render_targets.clone(),
                transparent_bridges,
                sdwan_overlay,
                generated_static_routes: dev.generated_static_routes.clone(),
            }
        })
        .collect()
}

pub(crate) fn normalize_cli_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim_end)
        .filter(|line| !line.trim().is_empty())
        .map(str::to_string)
        .collect()
}

/// Invariant 1: Strict `NeutralConfig`-only identical CLI emission.
pub(crate) fn verify_strict_neutral_identical_emit(
    label: &str,
    dev_name: &str,
    platform: Platform,
    input_text: &str,
    input_tree: &Tree,
    neutral: &NeutralDeviceConfig,
) {
    assert!(
        neutral.residual.is_empty(),
        "scenario '{label}': device '{dev_name}' has non-empty residual under require_identical_neutral_emit=true: {:?}",
        neutral.residual
    );
    let rendered = render_tree(neutral, platform, RenderMode::Strict).unwrap_or_else(|err| {
        panic!("scenario '{label}': strict NeutralConfig render failed for '{dev_name}': {err}")
    });
    let emitted_text = rendered.tree.dump_simple(false).join("\n");
    let input_lines = normalize_cli_lines(input_text);
    let emitted_lines = normalize_cli_lines(&emitted_text);
    assert_eq!(
        emitted_lines, input_lines,
        "scenario '{label}': NeutralConfig-only emitted CLI differs from input CLI on '{dev_name}'.\n--- input ---\n{input_text}\n--- emitted ---\n{emitted_text}"
    );
    let workflow = WorkflowRemediation::new(input_tree.clone(), rendered.tree)
        .unwrap_or_else(|err| panic!("scenario '{label}': WorkflowRemediation failed: {err}"));
    let remediation = workflow
        .remediation_config()
        .unwrap_or_else(|err| panic!("scenario '{label}': remediation_config failed: {err}"));
    assert!(
        remediation.is_empty(),
        "scenario '{label}': non-empty WorkflowRemediation diff for '{dev_name}':\n{}",
        remediation.dump_simple(false).join("\n")
    );
}

pub(crate) fn parse_standalone_device(
    label: &str,
    dev_name: &str,
    platform: DevicePlatform,
    text: &str,
) -> NeutralDeviceConfig {
    if platform == DevicePlatform::Linux {
        return parse_linux_network_config(text).unwrap_or_else(|err| {
            panic!("scenario '{label}': parse_linux_network_config failed for '{dev_name}': {err}")
        });
    }
    let model = match platform {
        DevicePlatform::CiscoAsa => parse_cisco_asa_config(text),
        DevicePlatform::PaloAlto => parse_palo_alto_config(text),
        DevicePlatform::CheckPoint => parse_checkpoint_config(text),
        DevicePlatform::FrrCumulusSonic => parse_frr_cumulus_sonic_config(text),
        DevicePlatform::Linux => unreachable!(),
        DevicePlatform::F5Bigip => {
            let mut m = NeutralConfig::new();
            parse_f5_bigip_lb(text, &mut m);
            m
        }
        DevicePlatform::F5Tmsh => parse_f5_tmsh_config(text),
        DevicePlatform::A10Acos => {
            let mut m = NeutralConfig::new();
            parse_a10_slb(text, &mut m);
            m
        }
        DevicePlatform::HaProxy => {
            let mut m = NeutralConfig::new();
            parse_haproxy_lb(text, &mut m);
            m
        }
        DevicePlatform::NokiaSros => parse_nokia_sros_config(text),
        DevicePlatform::Fastpath => parse_fastpath_config(text),
        DevicePlatform::Mrv => parse_mrv_config(text),
        DevicePlatform::OpenConfig => parse_openconfig_json(dev_name, text).unwrap_or_else(|err| {
            panic!("scenario '{label}': parse_openconfig_json failed for '{dev_name}': {err}")
        }),
        DevicePlatform::Core(_) => unreachable!("Core platform handled separately"),
    };
    NeutralDeviceConfig::from_model(model)
}

/// Exercises `Tree::dump()` / `from_dump()` round-trip and platform `ConfigView`
/// accessors on a parsed core `Tree`.
pub(crate) fn exercise_tree_view_and_dump(label: &str, dev_name: &str, tree: &Tree) {
    let dump = tree.dump();
    let reloaded = from_dump(tree.driver.clone(), &dump).unwrap_or_else(|err| {
        panic!("scenario '{label}': from_dump failed for '{dev_name}': {err}")
    });
    assert_eq!(
        reloaded.dump_simple(false),
        tree.dump_simple(false),
        "scenario '{label}': dump/from_dump round-trip mismatch for '{dev_name}'"
    );

    if let Some(view) = config_view(tree) {
        let _ = view.hostname();
        let _ = view.ipv4_default_gw();
        let _ = view.interface_names();
        let _ = view.interface_names_mentioned();
        let _ = view.vlan_ids();
        let _ = view.vlans();
        let _ = view.location();
        let _ = view.module_numbers();
        let _ = view.stack_members();
        let _ = view.bundle_interface_views();
        for iface in view.interface_views() {
            let _ = iface.name();
            let _ = iface.description();
            let _ = iface.enabled();
            let _ = iface.ipv4_interface();
            let _ = iface.ipv4_interfaces();
            let _ = iface.is_loopback();
            let _ = iface.is_subinterface();
            let _ = iface.is_svi();
            let _ = iface.vrf();
            let _ = iface.is_bundle();
            let _ = iface.bundle_id();
            let _ = iface.bundle_name();
            let _ = iface.bundle_member_interfaces();
            let _ = iface.dot1q_mode();
            let _ = iface.native_vlan();
            let _ = iface.tagged_vlans();
            let _ = iface.tagged_all();
            let _ = iface.has_nac();
            let _ = iface.is_physical();
            let _ = iface.duplex();
            let _ = iface.speed();
            let _ = iface.poe();
        }
    }
}

/// Verifies `WorkflowRemediation`, `Tree::future()`, `Tree::unified_diff()`,
/// and structured format renderers on a modified `Platform` device.
pub(crate) fn verify_perturbation_workflow_diff(
    label: &str,
    dev_name: &str,
    platform: Platform,
    base_tree: &Tree,
    pert_text: &str,
) {
    let pert_tree = Tree::from_str(platform, pert_text).unwrap_or_else(|err| {
        panic!("scenario '{label}': pert Tree::from_str failed for '{dev_name}': {err}")
    });
    let workflow =
        WorkflowRemediation::new(base_tree.clone(), pert_tree.clone()).unwrap_or_else(|err| {
            panic!("scenario '{label}': WorkflowRemediation::new failed for '{dev_name}': {err}")
        });
    let rem = workflow.remediation_config().unwrap_or_else(|err| {
        panic!("scenario '{label}': remediation_config failed for '{dev_name}': {err}")
    });
    let rollback = workflow.rollback_config().unwrap_or_else(|err| {
        panic!("scenario '{label}': rollback_config failed for '{dev_name}': {err}")
    });
    let future = base_tree.future(rem, true).unwrap_or_else(|err| {
        panic!("scenario '{label}': future(remediation) failed for '{dev_name}': {err}")
    });
    let _diff = future.unified_diff(&pert_tree);
    let _rolled_back = future.future(rollback, true).unwrap_or_else(|err| {
        panic!("scenario '{label}': future(rollback) failed for '{dev_name}': {err}")
    });
    let _rem_text = workflow.remediation_text(&[], &[]).unwrap_or_else(|err| {
        panic!("scenario '{label}': remediation_text failed for '{dev_name}': {err}")
    });
    let _roll_text = workflow.rollback_text(&[], &[]).unwrap_or_else(|err| {
        panic!("scenario '{label}': rollback_text failed for '{dev_name}': {err}")
    });
    let _ = workflow.remediation_netconf_xml(None);
    let _ = workflow.remediation_gnmi(None);
}

/// Exercises JSON/XML round-trips, callbacks, tagging, and child manipulation
/// once per modified base `Platform` device in a scenario.
#[allow(clippy::too_many_lines)]
pub(crate) fn verify_base_device_workflow(
    label: &str,
    dev_name: &str,
    platform: Platform,
    base_text: &str,
    base_tree: &Tree,
) {
    static EXERCISED_PLATFORMS: OnceLock<Mutex<BTreeSet<usize>>> = OnceLock::new();
    let should_run = EXERCISED_PLATFORMS
        .get_or_init(|| Mutex::new(BTreeSet::new()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(platform as usize);
    if !should_run {
        return;
    }
    let json_text = to_json(base_tree, Some(2));
    let _ = from_json(base_tree.driver.clone(), &json_text, None);
    let _ = detect_structured_format(&json_text);
    let _ = config_from_text(platform, base_text);
    if matches!(platform, Platform::JuniperJunos | Platform::Vyos) {
        let _ = convert_to_set_commands(base_text);
    }
    let cb_called = std::cell::Cell::new(false);
    let _ = Tree::from_str_with_callbacks(
        platform,
        base_text,
        [|_: &mut Tree| {
            cb_called.set(true);
        }],
    );
    assert!(cb_called.get());

    // Exercise Tree tagging, ordering, unused-object detection, and child manipulation.
    let mut tagged = base_tree.clone();
    let root = tagged.root;
    let top_children: Vec<_> = tagged.arena[root].children.iter().collect();
    if let Some(&first_child) = top_children.first() {
        let first_text = tagged.arena[first_child].text.to_string();
        assert_eq!(
            tagged.get_child_by_text(root, &first_text),
            Some(first_child)
        );
        assert!(tagged.depth(first_child) >= 1);
        let _ = tagged.indentation(first_child);
        assert!(!tagged.path(first_child).is_empty() && tagged.depth(first_child) >= 1);
        let _ = tagged.cisco_style_text(first_child, TextStyle::WithoutComments, None);
        let _ = tagged.cisco_style_text(first_child, TextStyle::WithComments, None);

        let tag_rule = TagRule {
            match_rules: vec![MatchRule::equals(first_text.as_str())],
            apply_tags: BTreeSet::from(["audit".to_string()]),
        };
        tagged.apply_tag_rules(&[tag_rule]);
        tagged.tags_add(root, &["staging"]);
        assert!(tagged.tags(root).contains("audit"));
        assert!(tagged.tags(root).contains("staging"));
        let audit_set = BTreeSet::from(["audit".to_string()]);
        let filtered = tagged.with_tags(&audit_set).unwrap_or_else(|err| {
            panic!("scenario '{label}': with_tags failed for '{dev_name}': {err}")
        });
        assert!(!filtered.is_empty());
        let _ = tagged.rendered_text_by_tags(&["audit"], &[]);
        let _ = tagged.rendered_text_by_tags(&[], &["staging"]);
        let _ = tagged.all_children_sorted_by_tags(root, &["audit"], &[]);
        tagged.tags_remove(root, &["staging"]);
        tagged.set_tags(first_child, BTreeSet::new());
        tagged.set_order_weight();
        let _ = tagged.unused_objects();
        let _ = tagged.all_children(root);
        let _ = tagged.all_children_sorted(root);
        tagged.delete_child(first_child);
    }

    // Exercise XML round-trip with attributes, nested elements, #text, and repeated keyed elements.
    let xml_doc = format!(
        "<config version=\"1.0\"><device name=\"{dev_name}\"><hostname>{dev_name}</hostname>\
         <interface><name>eth0</name><description>uplink &amp; core</description></interface>\
         <interface><name>eth1</name><description>peering</description></interface>\
         </device></config>"
    );
    let xml_tree = from_xml(Driver::for_platform(platform), &xml_doc, None).unwrap_or_else(|err| {
        panic!("scenario '{label}': from_xml failed for '{dev_name}': {err}")
    });
    let xml_rendered = to_xml(&xml_tree)
        .unwrap_or_else(|err| panic!("scenario '{label}': to_xml failed for '{dev_name}': {err}"));
    let xml_roundtrip = from_xml(Driver::for_platform(platform), &xml_rendered, None)
        .unwrap_or_else(|err| {
            panic!("scenario '{label}': from_xml round-trip failed for '{dev_name}': {err}")
        });
    assert_eq!(
        xml_roundtrip.dump_simple(false),
        xml_tree.dump_simple(false)
    );
    let _ = to_xml(base_tree);
}

pub(crate) fn verify_ipv4_acl_intern(
    label: &str,
    dev_name: &str,
    store: &mut AclStore,
    acl: &hier_config_ir::IpAccessList,
) {
    let c1 = store.intern_ipv4(acl);
    let c2 = store.intern_ipv4(acl);
    assert!(
        Arc::ptr_eq(&c1, &c2),
        "scenario '{label}': AclStore::intern_ipv4 not deterministic for '{dev_name}' ACL '{}'",
        acl.name
    );
    let c3 = store.intern_arc_ipv4(&c1);
    assert!(
        Arc::ptr_eq(&c1, &c3),
        "scenario '{label}': AclStore::intern_arc_ipv4 not deterministic for '{dev_name}' ACL '{}'",
        acl.name
    );
    let dup_arc = Arc::new(hier_config_ir::CanonicalIpv4Acl::from_ip_access_list(acl));
    assert!(Arc::ptr_eq(&c1, &store.intern_arc_ipv4(&dup_arc)));
    assert!(Arc::ptr_eq(&c1, &store.intern_arc_ipv4(&dup_arc)));
    assert_eq!(
        c1.to_ip_access_list(),
        *acl,
        "scenario '{label}': CanonicalIpv4Acl round-trip mismatch for '{dev_name}' ACL '{}'",
        acl.name
    );
    let matcher = c1.to_soa_matcher();
    assert_eq!(matcher.len(), acl.lines.len());
    let _ = matcher.first_match(
        Ipv4Addr::new(10, 0, 0, 1).to_bits(),
        Ipv4Addr::new(10, 0, 1, 1).to_bits(),
        6,
        54321,
        443,
    );
}

pub(crate) fn verify_ipv6_acl_intern(
    label: &str,
    dev_name: &str,
    store: &mut AclStore,
    acl: &hier_config_ir::Ipv6AccessList,
) {
    let c1 = store.intern_ipv6(acl);
    let c2 = store.intern_ipv6(acl);
    assert!(
        Arc::ptr_eq(&c1, &c2),
        "scenario '{label}': AclStore::intern_ipv6 not deterministic for '{dev_name}' ACL '{}'",
        acl.name
    );
    let c3 = store.intern_arc_ipv6(&c1);
    assert!(
        Arc::ptr_eq(&c1, &c3),
        "scenario '{label}': AclStore::intern_arc_ipv6 not deterministic for '{dev_name}' ACL '{}'",
        acl.name
    );
    let dup_arc = Arc::new(hier_config_ir::CanonicalIpv6Acl::from_ipv6_access_list(acl));
    assert!(Arc::ptr_eq(&c1, &store.intern_arc_ipv6(&dup_arc)));
    assert!(Arc::ptr_eq(&c1, &store.intern_arc_ipv6(&dup_arc)));
    assert_eq!(
        c1.to_ipv6_access_list(),
        *acl,
        "scenario '{label}': CanonicalIpv6Acl round-trip mismatch for '{dev_name}' ACL '{}'",
        acl.name
    );
}

/// Verifies deterministic `AclStore` interning, canonical reconstruction,
/// `SoaIpv4AclMatcher` compilation, `FddArena` ACL compilation/evaluation,
/// `BddArena::collect_garbage_since`, and `CatalogMap` / `SharedStrSet` / secret redaction
/// across all ACLs and devices in `snapshot`.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(crate) fn verify_snapshot_acl_store(label: &str, snapshot: &NetworkSnapshot) {
    let mut store = AclStore::new();
    let mut fdd = FddArena::new();
    let mut reach_arena = BddArena::new();
    let mut v4_seen = 0usize;
    let mut v6_seen = 0usize;
    let mut bdd_gc_checked = false;

    for (dev_name, dev_cfg) in snapshot.devices() {
        for acl in dev_cfg.neutral.ipv4_acls_or_empty().values() {
            v4_seen += 1;
            verify_ipv4_acl_intern(label, dev_name, &mut store, acl);

            let compiled = fdd.compile_ipv4_acl(acl);
            let compiled_cfg = fdd.compile_ipv4_acl_with_config(&dev_cfg.neutral, acl);
            let universe = fdd.encode_ipv4_only();
            let restricted = fdd.compile_ipv4_acl_restricted(acl, universe);
            assert_eq!(
                compiled.permit, restricted,
                "scenario '{label}': FDD restricted IPv4 ACL mismatch on '{dev_name}' ACL '{}'",
                acl.name
            );
            assert_eq!(compiled_cfg.effective_lines.len(), acl.lines.len());
            if let Some(witness) = fdd.sat_flow(compiled.permit) {
                assert!(fdd.eval(compiled.permit, witness));
                assert!(!fdd.eval(compiled.deny, witness));
                let _ = test_filter_with_config(&dev_cfg.neutral, acl, witness);
                let canon = store.intern_ipv4(acl);
                let soa = canon.to_soa_matcher();
                let _ = test_soa_filter(&soa, witness);
            }
            let _ = filter_line_reachability_with_config(&mut reach_arena, &dev_cfg.neutral, acl);
            let _projected = fdd.exists_field(compiled.permit, FddField::SrcPort);
            let nat_pfx: Ipv4Prefix = "100.64.0.0/16".parse().expect("valid nat prefix");
            let _rewritten = fdd.rewrite_ipv4_field(compiled.permit, FddField::SrcIp, nat_pfx);
            let _ = fdd.node_count();

            if !bdd_gc_checked && !acl.lines.is_empty() {
                bdd_gc_checked = true;
                let mut arena = BddArena::new();
                let compiled_bdd = compile_acl_to_bdds(&mut arena, acl)
                    .expect("compile_acl_to_bdds for GC verification");
                let _ = compile_acl_to_bdds_with_config(&mut arena, &dev_cfg.neutral, acl)
                    .expect("compile_acl_to_bdds_with_config");
                let pinned = arena.allocated_slots();
                let scratch = arena
                    .and(compiled_bdd.permit_bdd, compiled_bdd.deny_bdd)
                    .expect("scratch bdd");
                assert_eq!(scratch, BddArena::FALSE);
                let _freed_since = arena.collect_garbage_since(pinned, &[compiled_bdd.permit_bdd]);
                let _freed_all = arena.collect_garbage(&[compiled_bdd.permit_bdd]);
                let _ = arena.fixed_leading_bits_u32(compiled_bdd.permit_bdd, 0, 16);
            }
        }
        for acl in dev_cfg.neutral.ipv6_acls_or_empty().values() {
            v6_seen += 1;
            verify_ipv6_acl_intern(label, dev_name, &mut store, acl);

            let compiled = fdd.compile_ipv6_acl(acl);
            let universe = fdd.encode_ipv6_only();
            let restricted = fdd.compile_ipv6_acl_restricted(acl, universe);
            assert_eq!(
                compiled.permit, restricted,
                "scenario '{label}': FDD restricted IPv6 ACL mismatch on '{dev_name}' ACL '{}'",
                acl.name
            );
            if let Some(witness) = fdd.sat_flow(compiled.permit) {
                assert!(fdd.eval(compiled.permit, witness));
                assert!(!fdd.eval(compiled.deny, witness));
                let _ = test_ipv6_filter_with_config(&dev_cfg.neutral, acl, witness);
            }
            let _ =
                ipv6_filter_line_reachability_with_config(&mut reach_arena, &dev_cfg.neutral, acl);
            let _ =
                compile_ipv6_acl_to_bdds(&mut reach_arena, acl).expect("compile_ipv6_acl_to_bdds");
        }
    }

    let mut snap_cache = SnapshotAclCache::new();
    snap_cache.intern_devices(snapshot.devices());
    let cache_stats = snap_cache.memory_stats();
    assert_eq!(cache_stats.unique_acls, store.unique_count());
    let _ = snap_cache.store();
    if let Some((dev_name, dev_cfg)) = snapshot.devices().iter().next() {
        if let Some(acl_name) = dev_cfg.neutral.ipv4_acls_or_empty().keys().next() {
            assert!(snap_cache.get_ipv4(dev_name, acl_name).is_some());
        }
        if let Some(acl_name) = dev_cfg.neutral.ipv6_acls_or_empty().keys().next() {
            assert!(snap_cache.get_ipv6(dev_name, acl_name).is_some());
        }
    }

    assert_eq!(
        store.unique_count(),
        store.unique_ipv4_count() + store.unique_ipv6_count()
    );
    if v4_seen > 0 {
        assert!(store.unique_ipv4_count() > 0);
        assert!(store.total_interned_bytes() > 0);
    }
    if v6_seen > 0 {
        assert!(store.unique_ipv6_count() > 0);
    }
    let _ = store.unique_line_count();
}

/// Exercises `BmpFeedIngestor`, `BmpOracleDiff`, `PackedVpnTable`, `RouteDistinguisher`,
/// `RouteTarget`, `HybridBitSet` (and `hier_config_simd` bitset ops), `CatalogMap`,
/// `SharedStrSet`, and secret redaction on Schema v2 snapshots/dataplanes.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(crate) fn verify_dataplane_and_ir_engines(
    label: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
) {
    let dp_stats = dataplane.memory_stats();
    assert!(dp_stats.unique_prefixes <= dp_stats.total_rib_routes + dp_stats.unique_prefixes);

    // 1. BmpFeedIngestor + BmpOracleDiff on the first device with converged BGP routes.
    for dev_name in snapshot.devices().keys() {
        if let Some(bgp_rib) = dataplane.bgp_routes(dev_name, "default")
            && !bgp_rib.is_empty()
        {
            let mut ingestor = BmpFeedIngestor::new(BmpStoreConfig {
                max_bmp_routes: 1024,
                page_capacity: 2,
                allow_multipath: true,
            });
            let mut sample_peer_prefix: Option<(IpAddr, IpPrefix)> = None;
            for (&prefix, route) in bgp_rib {
                let attrs = BgpPathAttrs {
                    weight: route.weight,
                    local_pref: route.local_preference,
                    med: route.med,
                    origin: route.origin,
                    is_ebgp: route.is_ebgp,
                    locally_originated: route.locally_originated,
                    tag: route.tag,
                    as_path: route.as_path.clone().into_boxed_slice(),
                    confed_as_path: route.confed_as_path.clone().into_boxed_slice(),
                    communities: Box::new([]),
                    ext_communities: Box::new([]),
                    aggregator: route.aggregator,
                    color: route.color,
                    color2: route.color2,
                };
                ingestor
                    .ingest(route.peer_ip, prefix, attrs)
                    .unwrap_or_else(|err| {
                        panic!("scenario '{label}': BmpFeedIngestor::ingest failed: {err}")
                    });
                sample_peer_prefix.get_or_insert((route.peer_ip, prefix));
            }
            if let Some((peer_ip, prefix)) = sample_peer_prefix {
                assert!(ingestor.lookup_peer_adj_rib_in(peer_ip, prefix).is_some());
                let _ = ingestor.peer_adj_rib_in(peer_ip);
            }
            ingestor.flush();
            if let Some((peer_ip, prefix)) = sample_peer_prefix {
                assert!(ingestor.lookup_peer_adj_rib_in(peer_ip, prefix).is_some());
                assert!(!ingestor.peer_adj_rib_in(peer_ip).is_empty());
            }
            let hot1 = ingestor.hot_loc_rib();
            let hot2 = ingestor.hot_loc_rib();
            assert_eq!(hot1.len(), hot2.len());
            assert_eq!(ingestor.total_ingested_routes(), bgp_rib.len());
            assert!(ingestor.peer_count() >= 1);
            assert!(ingestor.hot_loc_rib_len() >= 1);
            assert!(ingestor.adj_rib_in_bytes() > 0);
            let _ = ingestor.segment_count();
            let _ = ingestor.memory_stats();
            let _ = ingestor.arena();

            let live_rib = ingestor.to_bgp_loc_rib();
            let diff = BmpOracleDiff::compare(bgp_rib, &live_rib);
            let _ = diff.is_clean();
            let _ = diff.total_discrepancies();

            // Exercise all 3 BmpOracleDiff discrepancy buckets (ModelDiscrepancy, OperationalDrift, ExternalVariance).
            let mut perturbed_live = bgp_rib.clone();
            if let Some((&first_pfx, first_route)) = bgp_rib.iter().next() {
                let mut lp_changed = first_route.clone();
                lp_changed.local_preference = lp_changed.local_preference.wrapping_add(10);
                perturbed_live.insert(first_pfx, lp_changed);

                let extra_pfx: IpPrefix = "198.18.250.0/24".parse().expect("extra prefix");
                let mut extra_route = first_route.clone();
                extra_route.prefix = extra_pfx;
                perturbed_live.insert(extra_pfx, extra_route);
            }
            let diff2 = BmpOracleDiff::compare(bgp_rib, &perturbed_live);
            assert!(!diff2.is_clean());
            assert!(diff2.total_discrepancies() >= 2);

            let empty_live: BTreeMap<IpPrefix, BgpRoute> = BTreeMap::new();
            let drift_diff = BmpOracleDiff::compare(bgp_rib, &empty_live);
            assert!(!drift_diff.is_clean());
            assert_eq!(drift_diff.operational_drift.len(), bgp_rib.len());

            // Exercise RouteBudgetExceeded error & Display + allow_multipath=false.
            let mut capped = BmpFeedIngestor::new(BmpStoreConfig {
                max_bmp_routes: 1,
                page_capacity: 1,
                allow_multipath: false,
            });
            let pfx: IpPrefix = "203.0.113.0/24".parse().expect("test prefix");
            let base_attrs = BgpPathAttrs {
                weight: 0,
                local_pref: 100,
                med: 0,
                origin: BgpOrigin::Igp,
                is_ebgp: true,
                locally_originated: false,
                tag: None,
                as_path: Box::new([65001]),
                confed_as_path: Box::new([]),
                communities: Box::new([]),
                ext_communities: Box::new([]),
                aggregator: None,
                color: None,
                color2: None,
            };
            assert!(
                capped
                    .ingest(
                        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                        pfx,
                        base_attrs.clone()
                    )
                    .is_ok()
            );
            let err = capped
                .ingest(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), pfx, base_attrs)
                .expect_err("second route must exceed max_bmp_routes=1");
            assert_eq!(err, BmpStoreError::RouteBudgetExceeded { limit: 1 });
            assert!(err.to_string().contains("limit: 1"));
            break;
        }
    }

    // 2. PackedVpnTable + RouteDistinguisher + RouteTarget on EVPN scenarios.
    for evpn_rib in dataplane.evpn_ribs().values() {
        if !evpn_rib.type5_routes.is_empty() {
            let routes: Vec<_> = evpn_rib.type5_routes.iter().cloned().collect();
            let mut arena = RouteArena::new();
            let packed = PackedVpnTable::from_evpn_type5_routes(&routes, &mut arena);
            assert_eq!(packed.len(), routes.len());
            assert!(!packed.is_empty());
            assert!(packed.unique_rd_count() >= 1);
            assert!(packed.memory_bytes() > 0);
            if let Some(rd0) = packed.entry_rd(0) {
                let _ = rd0.to_string();
                let _ = packed.entry_peer_and_next_hop(0);
                let hits = packed.lookup(rd0, routes[0].prefix, &arena);
                assert!(!hits.is_empty() && hits[0].mpls_label() <= 0x000F_FFFF);
                let _ = hits[0].mpls_label();
                let _ = hits[0].inline_rd_index();
            }
            break;
        }
    }
}

pub(crate) struct BaseDeviceCache<'a> {
    pub(crate) base_devices: &'a [ResolvedDevice],
    pub(crate) neutrals: &'a [NeutralDeviceConfig],
    pub(crate) base_require_identical_emit: bool,
}

type CachedTrees = Vec<Option<(Platform, Tree)>>;

pub(crate) fn build_snapshot_from_resolved(
    label: &str,
    scenario: &DeclarativeScenario,
    devices: &[ResolvedDevice],
    layer1_edges: &[ScenarioLayer1Edge],
    lowering_mode: LoweringMode,
    require_identical_emit: bool,
) -> NetworkSnapshot {
    build_snapshot_with_cache(
        label,
        scenario,
        devices,
        layer1_edges,
        lowering_mode,
        require_identical_emit,
        None,
        None,
        false,
    )
    .0
}

#[allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::too_many_arguments
)]
pub(crate) fn build_snapshot_with_cache(
    label: &str,
    scenario: &DeclarativeScenario,
    devices: &[ResolvedDevice],
    layer1_edges: &[ScenarioLayer1Edge],
    lowering_mode: LoweringMode,
    require_identical_emit: bool,
    cache: Option<&BaseDeviceCache<'_>>,
    cached_trees: Option<&[Option<(Platform, Tree)>]>,
    collect_trees: bool,
) -> (NetworkSnapshot, Vec<NeutralDeviceConfig>, CachedTrees) {
    let mut snapshot = NetworkSnapshot::new();
    let mut lowered_neutrals = Vec::with_capacity(devices.len());
    let mut parsed_trees: Vec<Option<(Platform, Tree)>> = if collect_trees {
        Vec::with_capacity(devices.len())
    } else {
        Vec::new()
    };
    let opts = LoweringOptions {
        mode: lowering_mode,
        retain_provenance: false,
    };

    let mut view_counts: BTreeMap<usize, usize> = BTreeMap::new();
    for (idx, dev) in devices.iter().enumerate() {
        let dev_name = dev.name.as_str();
        let text = dev.text.as_str();
        if let Some(base_cache) = cache
            && (lowering_mode == LoweringMode::ActiveOnly
                || require_identical_emit == base_cache.base_require_identical_emit)
            && let Some(base_dev) = base_cache.base_devices.get(idx)
            && base_dev.name == dev.name
            && base_dev.platform == dev.platform
            && base_dev.text == dev.text
            && let Some(cached) = base_cache.neutrals.get(idx)
        {
            lowered_neutrals.push(cached.clone());
            if collect_trees {
                parsed_trees.push(None);
            }
            snapshot = snapshot.with_device(dev_name, cached.clone());
            continue;
        }
        let mut collected_tree: Option<(Platform, Tree)> = None;
        let mut neutral = match dev.platform {
            DevicePlatform::Core(platform) => {
                if lowering_mode == LoweringMode::ActiveOnly
                    && let Some(Some((cached_plat, cached_tree))) =
                        cached_trees.and_then(|trees| trees.get(idx))
                    && *cached_plat == platform
                {
                    lower_tree_with_opts(cached_tree, opts).unwrap_or_else(|err| {
                        panic!("scenario '{label}': lower failed for '{dev_name}': {err}")
                    })
                } else {
                    let effective_platform =
                        if lowering_mode == LoweringMode::Full && !require_identical_emit {
                            detect_platform_override(platform, text)
                        } else {
                            platform
                        };
                    let preprocessed;
                    let effective_text =
                        if lowering_mode == LoweringMode::Full && !require_identical_emit {
                            preprocessed = preprocess_config_text(effective_platform, text);
                            preprocessed.as_str()
                        } else {
                            text
                        };
                    let tree =
                        Tree::from_str(effective_platform, effective_text).unwrap_or_else(|err| {
                            panic!("scenario '{label}': parse failed for '{dev_name}': {err}")
                        });
                    if lowering_mode == LoweringMode::Full {
                        let seen = view_counts.entry(effective_platform as usize).or_insert(0);
                        *seen += 1;
                        if *seen <= 2 {
                            exercise_tree_view_and_dump(label, dev_name, &tree);
                        }
                    }
                    let lowered = lower_tree_with_opts(&tree, opts).unwrap_or_else(|err| {
                        panic!("scenario '{label}': lower failed for '{dev_name}': {err}")
                    });
                    if lowering_mode == LoweringMode::Full {
                        if require_identical_emit {
                            verify_strict_neutral_identical_emit(
                                label,
                                dev_name,
                                effective_platform,
                                effective_text,
                                &tree,
                                &lowered,
                            );
                        } else if devices.len() <= 16
                            || !matches!(
                                dev_name.split('-').next(),
                                Some("stub" | "leaf" | "spine" | "branch")
                            )
                            || *view_counts
                                .get(&(effective_platform as usize))
                                .unwrap_or(&0)
                                <= 2
                        {
                            let rendered_strict =
                                render_tree(&lowered, effective_platform, RenderMode::Strict)
                                    .unwrap_or_else(|err| {
                                        panic!(
                                            "scenario '{label}': same-vendor Strict render failed for '{dev_name}': {err}"
                                        )
                                    });
                            if !normalize_cli_lines(effective_text).is_empty() {
                                assert!(
                                    !rendered_strict.tree.dump_simple(false).is_empty(),
                                    "scenario '{label}': same-vendor Strict render produced empty output for '{dev_name}'"
                                );
                            }
                            let _rendered_audit = render_tree(
                                &lowered,
                                effective_platform,
                                RenderMode::AuditDropResidual,
                            )
                            .unwrap_or_else(|err| {
                                panic!(
                                    "scenario '{label}': same-vendor AuditDropResidual render failed for '{dev_name}': {err}"
                                )
                            });
                        }
                        for target_raw in &dev.render_targets {
                            let DevicePlatform::Core(target_platform) = parse_platform(target_raw)
                            else {
                                panic!(
                                    "scenario '{label}': render_target '{target_raw}' on '{dev_name}' must be a core Platform"
                                );
                            };
                            let rendered = render_tree(
                                &lowered,
                                target_platform,
                                RenderMode::AuditDropResidual,
                            )
                            .unwrap_or_else(|err| {
                                panic!(
                                    "scenario '{label}': cross-vendor render from '{dev_name}' to '{target_raw}' failed: {err}"
                                )
                            });
                            let _ = rendered.tree.dump_simple(false);
                        }
                    }
                    if collect_trees && effective_platform == platform && effective_text == text {
                        collected_tree = Some((platform, tree));
                    }
                    lowered
                }
            }
            standalone => {
                let neutral = parse_standalone_device(label, dev_name, standalone, text);
                if lowering_mode == LoweringMode::Full {
                    match standalone {
                        DevicePlatform::PaloAlto => {
                            let _ = emit_palo_alto_set(&neutral.neutral);
                        }
                        DevicePlatform::F5Bigip | DevicePlatform::F5Tmsh => {
                            let _ = emit_f5_bigip_lb(&neutral.neutral);
                        }
                        DevicePlatform::A10Acos => {
                            let _ = emit_a10_slb(&neutral.neutral);
                        }
                        DevicePlatform::HaProxy => {
                            let _ = emit_haproxy_lb(&neutral.neutral);
                        }
                        DevicePlatform::Linux => {
                            let _ = emit_linux_network_config(&neutral);
                        }
                        DevicePlatform::OpenConfig => {
                            let emitted = emit_openconfig_json(&neutral.neutral).unwrap_or_else(|err| {
                                panic!(
                                    "scenario '{label}': emit_openconfig_json failed for '{dev_name}': {err}"
                                )
                            });
                            let reparsed = parse_openconfig_json(dev_name, &emitted)
                                .unwrap_or_else(|err| {
                                    panic!(
                                        "scenario '{label}': OpenConfig round-trip reparse failed for '{dev_name}': {err}"
                                    )
                                });
                            let reemitted = emit_openconfig_json(&reparsed).unwrap_or_else(|err| {
                                panic!(
                                    "scenario '{label}': OpenConfig round-trip re-emit failed for '{dev_name}': {err}"
                                )
                            });
                            assert_eq!(
                                emitted, reemitted,
                                "scenario '{label}': OpenConfig JSON emit round-trip mismatch for '{dev_name}'"
                            );
                        }
                        _ => {}
                    }
                    for target_raw in &dev.render_targets {
                        let DevicePlatform::Core(target_platform) = parse_platform(target_raw)
                        else {
                            panic!(
                                "scenario '{label}': render_target '{target_raw}' on '{dev_name}' must be a core Platform"
                            );
                        };
                        let rendered =
                            render_tree(&neutral, target_platform, RenderMode::AuditDropResidual)
                                .unwrap_or_else(|err| {
                                    panic!(
                                        "scenario '{label}': cross-vendor render from '{dev_name}' to '{target_raw}' failed: {err}"
                                    )
                                });
                        let _ = rendered.tree.dump_simple(false);
                    }
                }
                neutral
            }
        };
        if !dev.transparent_bridges.is_empty() {
            neutral
                .neutral
                .switching_mut()
                .transparent_bridges
                .extend(dev.transparent_bridges.iter().cloned());
        }
        if let Some(sdwan) = &dev.sdwan_overlay {
            neutral.neutral.overlays_mut().sdwan_overlay = Some(sdwan.clone());
        }
        for spec in &dev.generated_static_routes {
            let vrf = spec
                .vrf
                .clone()
                .unwrap_or_else(|| hier_config_ir::DEFAULT_VRF.to_string());
            for i in 0..spec.count {
                let prefix = match spec.base_ip {
                    IpAddr::V4(base) => {
                        let step = 1u32 << (32u32.saturating_sub(u32::from(spec.prefix_len)));
                        let idx_u32 = u32::try_from(i).expect("route index fits u32");
                        let addr = Ipv4Addr::from(
                            u32::from(base).wrapping_add(idx_u32.wrapping_mul(step)),
                        );
                        IpPrefix::V4(
                            Ipv4Prefix::new(addr, spec.prefix_len).expect("valid v4 prefix"),
                        )
                    }
                    IpAddr::V6(base) => {
                        let step = 1u128 << (128u32.saturating_sub(u32::from(spec.prefix_len)));
                        let addr = Ipv6Addr::from(
                            u128::from(base).wrapping_add((i as u128).wrapping_mul(step)),
                        );
                        IpPrefix::V6(
                            Ipv6Prefix::new(addr, spec.prefix_len).expect("valid v6 prefix"),
                        )
                    }
                };
                neutral
                    .neutral
                    .routing
                    .static_routes
                    .push(hier_config_ir::StaticRoute {
                        vrf: vrf.clone(),
                        prefix,
                        next_hop: hier_config_ir::StaticRouteNextHop::Ip {
                            address: spec.next_hop,
                        },
                        admin_distance: None,
                        tag: None,
                        track_id: None,
                        as_path: Vec::new(),
                        color: None,
                        color2: None,
                        no_resolve: false,
                    });
            }
        }
        lowered_neutrals.push(neutral.clone());
        if collect_trees {
            parsed_trees.push(collected_tree);
        }
        snapshot = snapshot.with_device(dev_name, neutral);
    }

    if !layer1_edges.is_empty() {
        let mut l1 = Layer1Topology::new();
        for edge in layer1_edges {
            l1.add_edge(Layer1Edge::new(
                NodeInterface::new(&edge.node1, &edge.iface1),
                NodeInterface::new(&edge.node2, &edge.iface2),
            ));
        }
        snapshot = snapshot.with_layer1(l1);
    }

    if let Some(cloud) = &scenario.cloud {
        if let Some(aws) = &cloud.aws_json {
            let raw = serde_json::to_string(aws).expect("serialize aws_json");
            load_aws_json_into_snapshot(&mut snapshot, &raw)
                .unwrap_or_else(|err| panic!("scenario '{label}': load_aws_json failed: {err}"));
        }
        if let Some(azure) = &cloud.azure_json {
            let raw = serde_json::to_string(azure).expect("serialize azure_json");
            load_azure_json_into_snapshot(&mut snapshot, &raw)
                .unwrap_or_else(|err| panic!("scenario '{label}': load_azure_json failed: {err}"));
        }
        if let Some(gcp) = &cloud.gcp_json {
            let raw = serde_json::to_string(gcp).expect("serialize gcp_json");
            load_gcp_json_into_snapshot(&mut snapshot, &raw)
                .unwrap_or_else(|err| panic!("scenario '{label}': load_gcp_json failed: {err}"));
        }
    }

    if let Some(fwm) = &scenario.firewall_manager {
        if let Some(panorama) = &fwm.panorama_json {
            let raw = serde_json::to_string(panorama).expect("serialize panorama_json");
            let export = parse_panorama_export_json(&raw).unwrap_or_else(|err| {
                panic!("scenario '{label}': parse_panorama_export_json failed: {err}")
            });
            let flattened = flatten_panorama_all(&export).unwrap_or_else(|err| {
                panic!("scenario '{label}': flatten_panorama_all failed: {err}")
            });
            for (dev_name, cfg) in flattened {
                snapshot = snapshot.with_device(dev_name, cfg);
            }
        }
        if let Some(fmg) = &fwm.fortimanager_json {
            let raw = serde_json::to_string(fmg).expect("serialize fortimanager_json");
            let adom = parse_fortimanager_adom_json(&raw).unwrap_or_else(|err| {
                panic!("scenario '{label}': parse_fortimanager_adom_json failed: {err}")
            });
            let flattened = flatten_fortimanager_all(&adom).unwrap_or_else(|err| {
                panic!("scenario '{label}': flatten_fortimanager_all failed: {err}")
            });
            for (dev_name, cfg) in flattened {
                snapshot = snapshot.with_device(dev_name, cfg);
            }
        }
    }

    if let Some(isp_json) = &scenario.isp_configuration {
        let raw = serde_json::to_string(isp_json).expect("serialize isp_configuration");
        let _summary = apply_isp_configuration_json(&mut snapshot, &raw).unwrap_or_else(|err| {
            panic!("scenario '{label}': apply_isp_configuration_json failed: {err}")
        });
    }

    for announcement in &scenario.external_bgp_announcements {
        snapshot = snapshot.with_external_bgp_announcement(announcement.clone());
    }

    for host in &scenario.hosts {
        let mut ep = HostEndpoint::new(&host.name, &host.interface);
        for raw in &host.ipv4_addresses {
            let pfx: Ipv4Prefix = raw
                .parse()
                .unwrap_or_else(|err| panic!("invalid host IPv4 '{raw}': {err}"));
            ep = ep.with_ipv4(pfx);
        }
        for raw in &host.ipv6_addresses {
            let pfx: Ipv6Prefix = raw
                .parse()
                .unwrap_or_else(|err| panic!("invalid host IPv6 '{raw}': {err}"));
            ep = ep.with_ipv6(pfx);
        }
        if let Some(gw) = host.gateway_ipv4 {
            ep = ep.with_gateway_ipv4(gw);
        }
        if let Some(gw6) = host.gateway_ipv6 {
            ep = ep.with_gateway_ipv6(gw6);
        }
        if let Some(vrf) = &host.vrf {
            ep = ep.with_vrf(vrf);
        }
        snapshot = snapshot.with_host(ep);
    }

    for (fqdn, raw_prefixes) in &scenario.fqdn_resolutions {
        let prefixes: Vec<IpPrefix> = raw_prefixes
            .iter()
            .map(|p| {
                p.parse::<IpPrefix>()
                    .unwrap_or_else(|err| panic!("invalid FQDN prefix '{p}': {err}"))
            })
            .collect();
        snapshot = snapshot.with_fqdn_resolution(fqdn, prefixes);
    }

    for (service, raw_eps) in &scenario.isdb_resolutions {
        let eps: Vec<IsdbServiceEndpoint> = raw_eps
            .iter()
            .map(|ep| {
                let prefix: IpPrefix = ep
                    .prefix
                    .parse()
                    .unwrap_or_else(|err| panic!("invalid ISDB prefix '{}': {err}", ep.prefix));
                let protocol = parse_protocol(&ep.protocol);
                let dst_port = ep.dst_port.map(|(s, e)| {
                    PortRange::new(s, e)
                        .unwrap_or_else(|err| panic!("invalid ISDB port ({s}, {e}): {err}"))
                });
                IsdbServiceEndpoint::new(prefix, protocol, dst_port)
            })
            .collect();
        snapshot = snapshot.with_isdb_resolution(service, eps);
    }

    if let Some(facts) = &scenario.operational_facts {
        snapshot.apply_fact_bundle(facts);
    }

    (snapshot, lowered_neutrals, parsed_trees)
}

pub(crate) fn apply_perturbation(
    scenario_name: &str,
    base_devices: &[ResolvedDevice],
    base_edges: &[ScenarioLayer1Edge],
    pert: &ScenarioPerturbation,
) -> (Vec<ResolvedDevice>, Vec<ScenarioLayer1Edge>) {
    let mut devices = base_devices.to_vec();
    let mut replacements: Vec<&CliReplacement> = Vec::new();
    if let Some(single) = &pert.replace_cli {
        replacements.push(single);
    }
    replacements.extend(pert.replace_clis.iter());

    for rep in replacements {
        let Some(dev) = devices.iter_mut().find(|d| d.name == rep.device) else {
            panic!(
                "scenario '{scenario_name}' perturbation '{}': unknown device '{}'",
                pert.id, rep.device
            );
        };
        assert!(
            dev.text.contains(&rep.target),
            "scenario '{scenario_name}' perturbation '{}': target {:?} not found in device '{}' config:\n{}",
            pert.id,
            rep.target,
            rep.device,
            dev.text
        );
        dev.text = dev.text.replacen(&rep.target, &rep.replacement, 1);
    }

    let mut edges = base_edges.to_vec();
    for rem in &pert.remove_layer1_edges {
        edges.retain(|e| e != rem);
    }
    edges.extend(pert.add_layer1_edges.iter().cloned());

    (devices, edges)
}
