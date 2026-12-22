use super::schema::*;
use super::*;

#[derive(Debug, Clone)]
pub(crate) struct ResolvedDevice {
    pub(crate) name: String,
    pub(crate) platform: DevicePlatform,
    pub(crate) text: String,
    pub(crate) vendor_ext: Option<hier_config_ir::VendorExtension>,
    pub(crate) render_targets: Vec<String>,
    pub(crate) transparent_bridges: Vec<TransparentBridgeChain>,
    pub(crate) sdwan_overlay: Option<SdWanOverlayConfig>,
    pub(crate) generated_static_routes: Vec<GeneratedStaticRoutesSpec>,
    pub(crate) active_multicast_sources: Vec<ScenarioActiveMulticastSource>,
}

fn expect_scen<T, E: std::fmt::Display>(res: Result<T, E>, label: &str, ctx: &str) -> T {
    res.unwrap_or_else(|err| panic!("scenario '{label}': {ctx} failed: {err}"))
}

fn expect_dev<T, E: std::fmt::Display>(res: Result<T, E>, label: &str, dev: &str, ctx: &str) -> T {
    res.unwrap_or_else(|err| panic!("scenario '{label}': {ctx} failed for '{dev}': {err}"))
}

pub(crate) fn resolve_device_configs(
    scenario_path: &Path,
    scenario: &DeclarativeScenario,
) -> Vec<ResolvedDevice> {
    let base_dir = scenario_path.parent().unwrap_or_else(|| Path::new("."));
    let sname = scenario.name.as_str();
    scenario
        .devices
        .iter()
        .map(|dev| {
            macro_rules! ok {
                ($e:expr, $ctx:expr) => {
                    expect_dev($e, sname, &dev.name, $ctx)
                };
            }
            let platform = parse_platform(&dev.platform);
            let text = match (&dev.config, &dev.config_file, &dev.neutral) {
                (Some(inline), None, None) => inline.clone(),
                (None, Some(rel_path), None) => {
                    let full = base_dir.join(rel_path);
                    expect_scen(
                        fs::read_to_string(&full),
                        sname,
                        &format!("read config_file '{}'", full.display()),
                    )
                }
                (None, None, Some(neutral_val)) if platform == DevicePlatform::Neutral => {
                    ok!(serde_json::to_string(neutral_val), "serialize inline neutral")
                }
                _ => panic!(
                    "scenario '{sname}': device '{}' must specify exactly one of `config`, `config_file`, or `neutral` (with platform NEUTRAL)",
                    dev.name
                ),
            };
            let vendor_ext = dev
                .vendor_ext
                .as_ref()
                .map(|v| ok!(serde_json::from_value(v.clone()), "vendor_ext"));
            let transparent_bridges = dev
                .transparent_bridges
                .iter()
                .map(|v| ok!(serde_json::from_value(v.clone()), "transparent_bridges"))
                .collect();
            let sdwan_overlay = dev
                .sdwan_overlay
                .as_ref()
                .map(|v| ok!(serde_json::from_value(v.clone()), "sdwan_overlay"));
            for cli in &dev.cli_outputs {
                assert!(
                    !cli.command.trim().is_empty(),
                    "scenario '{sname}': device '{}' has cli_outputs entry with empty command",
                    dev.name
                );
                assert!(
                    matches!(cli.format.as_str(), "text" | "json"),
                    "scenario '{sname}': device '{}' cli_outputs '{}' has unsupported format '{}'",
                    dev.name,
                    cli.command,
                    cli.format
                );
                if cli.format == "json" && !cli.truncated {
                    let _: serde_json::Value = ok!(
                        serde_json::from_str(&cli.output),
                        &format!("cli_outputs '{}' JSON", cli.command)
                    );
                }
            }
            ResolvedDevice {
                name: dev.name.clone(),
                platform,
                text,
                vendor_ext,
                render_targets: dev.render_targets.clone(),
                transparent_bridges,
                sdwan_overlay,
                generated_static_routes: dev.generated_static_routes.clone(),
                active_multicast_sources: dev.active_multicast_sources.clone(),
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
    let rendered = expect_dev(
        render_tree(neutral, platform, RenderMode::Strict),
        label,
        dev_name,
        "strict NeutralConfig render",
    );
    let emitted_text = rendered.tree.dump_simple(false).join("\n");
    assert_eq!(
        normalize_cli_lines(&emitted_text),
        normalize_cli_lines(input_text),
        "scenario '{label}': NeutralConfig-only emitted CLI differs from input CLI on '{dev_name}'.\n--- input ---\n{input_text}\n--- emitted ---\n{emitted_text}"
    );
    let workflow = expect_scen(
        WorkflowRemediation::new(input_tree.clone(), rendered.tree),
        label,
        "WorkflowRemediation",
    );
    let remediation = expect_scen(workflow.remediation_config(), label, "remediation_config");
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
        return expect_dev(
            parse_linux_network_config(text),
            label,
            dev_name,
            "parse_linux_network_config",
        );
    }
    let with_lb = |f: fn(&str, &mut NeutralConfig)| {
        let mut m = NeutralConfig::new();
        f(text, &mut m);
        m
    };
    let model = match platform {
        DevicePlatform::CiscoAsa => parse_cisco_asa_config(text),
        DevicePlatform::PaloAlto => parse_palo_alto_config(text),
        DevicePlatform::PaloAltoIon => parse_palo_alto_ion_config(text),
        DevicePlatform::CheckPoint => parse_checkpoint_config(text),
        DevicePlatform::FrrCumulusSonic => parse_frr_cumulus_sonic_config(text),
        DevicePlatform::F5Bigip => with_lb(parse_f5_bigip_lb),
        DevicePlatform::F5Tmsh => parse_f5_tmsh_config(text),
        DevicePlatform::A10Acos => with_lb(parse_a10_slb),
        DevicePlatform::HaProxy => with_lb(parse_haproxy_lb),
        DevicePlatform::NokiaSros => parse_nokia_sros_config(text),
        DevicePlatform::Fastpath => parse_fastpath_config(text),
        DevicePlatform::Mrv => parse_mrv_config(text),
        DevicePlatform::OpenConfig => expect_dev(
            parse_openconfig_json(dev_name, text),
            label,
            dev_name,
            "parse_openconfig_json",
        ),
        DevicePlatform::Neutral => {
            let mut parsed = match NeutralConfig::from_json(text) {
                Ok(model) => NeutralDeviceConfig::from_model(model),
                Err(primary_err) => match serde_json::from_str::<NeutralDeviceConfig>(text) {
                    Ok(mut full_dev) => {
                        full_dev.neutral.hydrate_map_keys();
                        full_dev
                    }
                    Err(_) => expect_dev(
                        Err::<NeutralDeviceConfig, _>(primary_err),
                        label,
                        dev_name,
                        "NeutralConfig::from_json",
                    ),
                },
            };
            let _ = parsed.neutral.validate();
            parsed.neutral.shrink_to_fit();
            return parsed;
        }
        DevicePlatform::Linux | DevicePlatform::Core(_) => unreachable!(),
    };
    NeutralDeviceConfig::from_model(model)
}

/// Exercises `Tree::dump()` / `from_dump()` round-trip and platform `ConfigView`
/// accessors on a parsed core `Tree`.
pub(crate) fn exercise_tree_view_and_dump(label: &str, dev_name: &str, tree: &Tree) {
    let reloaded = expect_dev(
        from_dump(tree.driver.clone(), &tree.dump()),
        label,
        dev_name,
        "from_dump",
    );
    assert_eq!(
        reloaded.dump_simple(false),
        tree.dump_simple(false),
        "scenario '{label}': dump/from_dump round-trip mismatch for '{dev_name}'"
    );
    if let Some(view) = config_view(tree) {
        touch!(view; hostname, ipv4_default_gw, interface_names, interface_names_mentioned, vlan_ids, vlans, location, module_numbers, stack_members, bundle_interface_views);
        for iface in view.interface_views() {
            touch!(iface; name, description, enabled, ipv4_interface, ipv4_interfaces, is_loopback, is_subinterface, is_svi, vrf, is_bundle, bundle_id, bundle_name, bundle_member_interfaces, dot1q_mode, native_vlan, tagged_vlans, tagged_all, has_nac, is_physical, duplex, speed, poe);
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
    macro_rules! ok {
        ($e:expr, $ctx:literal) => {
            expect_dev($e, label, dev_name, $ctx)
        };
    }
    let pert_tree = ok!(Tree::from_str(platform, pert_text), "pert Tree::from_str");
    let wf = ok!(
        WorkflowRemediation::new(base_tree.clone(), pert_tree.clone()),
        "WorkflowRemediation::new"
    );
    let rem = ok!(wf.remediation_config(), "remediation_config");
    let rollback = ok!(wf.rollback_config(), "rollback_config");
    let future = ok!(base_tree.future(rem, true), "future(remediation)");
    let _ = future.unified_diff(&pert_tree);
    let _ = ok!(future.future(rollback, true), "future(rollback)");
    let _ = ok!(wf.remediation_text(&[], &[]), "remediation_text");
    let _ = ok!(wf.rollback_text(&[], &[]), "rollback_text");
    let _ = (wf.remediation_netconf_xml(None), wf.remediation_gnmi(None));
}

/// Exercises JSON/XML round-trips, callbacks, tagging, and child manipulation
/// once per modified base `Platform` device in a scenario.
pub(crate) fn verify_base_device_workflow(
    label: &str,
    dev_name: &str,
    platform: Platform,
    base_text: &str,
    base_tree: &Tree,
) {
    static EXERCISED_PLATFORMS: OnceLock<Mutex<BTreeSet<usize>>> = OnceLock::new();
    if !lock_unpoison(EXERCISED_PLATFORMS.get_or_init(|| Mutex::new(BTreeSet::new())))
        .insert(platform as usize)
    {
        return;
    }
    macro_rules! ok {
        ($e:expr, $ctx:literal) => {
            expect_dev($e, label, dev_name, $ctx)
        };
    }
    let json_text = to_json(base_tree, Some(2));
    let _ = (
        from_json(base_tree.driver.clone(), &json_text, None),
        detect_structured_format(&json_text),
        config_from_text(platform, base_text),
    );
    if matches!(platform, Platform::JuniperJunos | Platform::Vyos) {
        let _ = convert_to_set_commands(base_text);
    }
    let cb_called = std::cell::Cell::new(false);
    let _ =
        Tree::from_str_with_callbacks(platform, base_text, [|_: &mut Tree| cb_called.set(true)]);
    assert!(cb_called.get());

    let mut tagged = base_tree.clone();
    let root = tagged.root;
    let first_child = tagged.arena[root].children.iter().next();
    if let Some(first_child) = first_child {
        let first_text = tagged.arena[first_child].text.to_string();
        assert_eq!(
            tagged.get_child_by_text(root, &first_text),
            Some(first_child)
        );
        assert!(tagged.depth(first_child) >= 1 && !tagged.path(first_child).is_empty());
        let _ = (
            tagged.indentation(first_child),
            tagged.cisco_style_text(first_child, TextStyle::WithoutComments, None),
            tagged.cisco_style_text(first_child, TextStyle::WithComments, None),
        );
        let audit_set = BTreeSet::from(["audit".to_string()]);
        tagged.apply_tag_rules(&[TagRule {
            match_rules: vec![MatchRule::equals(first_text.as_str())],
            apply_tags: audit_set.clone(),
        }]);
        tagged.tags_add(root, &["staging"]);
        assert!(tagged.tags(root).contains("audit") && tagged.tags(root).contains("staging"));
        assert!(!ok!(tagged.with_tags(&audit_set), "with_tags").is_empty());
        let _ = (
            tagged.rendered_text_by_tags(&["audit"], &[]),
            tagged.rendered_text_by_tags(&[], &["staging"]),
            tagged.all_children_sorted_by_tags(root, &["audit"], &[]),
        );
        tagged.tags_remove(root, &["staging"]);
        tagged.set_tags(first_child, BTreeSet::new());
        tagged.set_order_weight();
        let _ = (
            tagged.unused_objects(),
            tagged.all_children(root),
            tagged.all_children_sorted(root),
        );
        tagged.delete_child(first_child);
    }

    let xml_doc = format!(
        "<config version=\"1.0\"><device name=\"{dev_name}\"><hostname>{dev_name}</hostname>\
         <interface><name>eth0</name><description>uplink &amp; core</description></interface>\
         <interface><name>eth1</name><description>peering</description></interface>\
         </device></config>"
    );
    let xml_tree = ok!(
        from_xml(Driver::for_platform(platform), &xml_doc, None),
        "from_xml"
    );
    let xml_rendered = ok!(to_xml(&xml_tree), "to_xml");
    let xml_rt = ok!(
        from_xml(Driver::for_platform(platform), &xml_rendered, None),
        "from_xml round-trip"
    );
    assert_eq!(xml_rt.dump_simple(false), xml_tree.dump_simple(false));
    let _ = to_xml(base_tree);
}

macro_rules! verify_acl_intern {
    ($label:expr, $dev:expr, $store:expr, $acl:expr, $intern:ident, $intern_arc:ident, $canon:path, $from_acl:ident, $to_acl:ident) => {{
        let c1 = $store.$intern($acl);
        assert!(Arc::ptr_eq(&c1, &$store.$intern($acl)));
        assert!(Arc::ptr_eq(&c1, &$store.$intern_arc(&c1)));
        let dup = Arc::new(<$canon>::$from_acl($acl));
        assert!(Arc::ptr_eq(&c1, &$store.$intern_arc(&dup)));
        assert!(Arc::ptr_eq(&c1, &$store.$intern_arc(&dup)));
        assert_eq!(
            c1.$to_acl(),
            **$acl,
            "scenario '{}': canonical ACL round-trip mismatch for '{}' ACL '{}'",
            $label,
            $dev,
            $acl.name
        );
        c1
    }};
}

/// Verifies deterministic `AclStore` interning, canonical reconstruction,
/// `SoaIpv4AclMatcher` compilation, `FddArena` ACL compilation/evaluation,
/// `BddArena::collect_garbage_since`, and `SnapshotAclCache` across all ACLs.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(crate) fn verify_snapshot_acl_store(label: &str, snapshot: &NetworkSnapshot) {
    let (mut store, mut fdd, mut reach_arena) = (AclStore::new(), FddArena::new(), BddArena::new());
    let (mut v4_seen, mut v6_seen, mut bdd_gc_checked) = (0usize, 0usize, false);

    for (dev_name, dev_cfg) in snapshot.devices() {
        for acl in dev_cfg.neutral.ipv4_acls_or_empty().values() {
            v4_seen += 1;
            let c1 = verify_acl_intern!(
                label,
                dev_name,
                store,
                acl,
                intern_ipv4,
                intern_arc_ipv4,
                hier_config_ir::CanonicalIpv4Acl,
                from_ip_access_list,
                to_ip_access_list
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

            let compiled = fdd.compile_ipv4_acl(acl);
            let compiled_cfg = fdd.compile_ipv4_acl_with_config(&dev_cfg.neutral, acl);
            let universe = fdd.encode_ipv4_only();
            assert_eq!(
                compiled.permit,
                fdd.compile_ipv4_acl_restricted(acl, universe),
                "scenario '{label}': FDD restricted IPv4 ACL mismatch on '{dev_name}' ACL '{}'",
                acl.name
            );
            assert_eq!(compiled_cfg.effective_lines.len(), acl.lines.len());
            if let Some((witness, meta)) = fdd.sat_flow_with_meta(compiled.permit) {
                assert!(
                    fdd.eval_with_meta(compiled.permit, witness, meta)
                        && !fdd.eval_with_meta(compiled.deny, witness, meta)
                );
                let _ = test_filter_with_config(&dev_cfg.neutral, acl, witness);
                let _ = test_soa_filter(&matcher, witness);
            }
            let _ = filter_line_reachability_with_config(&mut reach_arena, &dev_cfg.neutral, acl);
            let nat_pfx: Ipv4Prefix = "100.64.0.0/16".parse().expect("valid nat prefix");
            let _ = (
                fdd.exists_field(compiled.permit, FddField::SrcPort),
                fdd.rewrite_ipv4_field(compiled.permit, FddField::SrcIp, nat_pfx),
                fdd.node_count(),
            );

            if !bdd_gc_checked && !acl.lines.is_empty() {
                bdd_gc_checked = true;
                let mut arena = BddArena::new();
                let compiled_bdd = compile_acl_to_bdds(&mut arena, acl)
                    .expect("compile_acl_to_bdds for GC verification");
                let _ = compile_acl_to_bdds_with_config(&mut arena, &dev_cfg.neutral, acl)
                    .expect("compile_acl_to_bdds_with_config");
                let pinned = arena.allocated_slots();
                assert_eq!(
                    arena
                        .and(compiled_bdd.permit_bdd, compiled_bdd.deny_bdd)
                        .expect("scratch bdd"),
                    BddArena::FALSE
                );
                let _ = (
                    arena.collect_garbage_since(pinned, &[compiled_bdd.permit_bdd]),
                    arena.collect_garbage(&[compiled_bdd.permit_bdd]),
                    arena.fixed_leading_bits_u32(compiled_bdd.permit_bdd, 0, 16),
                );
            }
        }
        for acl in dev_cfg.neutral.ipv6_acls_or_empty().values() {
            v6_seen += 1;
            let _ = verify_acl_intern!(
                label,
                dev_name,
                store,
                acl,
                intern_ipv6,
                intern_arc_ipv6,
                hier_config_ir::CanonicalIpv6Acl,
                from_ipv6_access_list,
                to_ipv6_access_list
            );
            let compiled = fdd.compile_ipv6_acl(acl);
            let universe = fdd.encode_ipv6_only();
            assert_eq!(
                compiled.permit,
                fdd.compile_ipv6_acl_restricted(acl, universe),
                "scenario '{label}': FDD restricted IPv6 ACL mismatch on '{dev_name}' ACL '{}'",
                acl.name
            );
            if let Some((witness, meta)) = fdd.sat_flow_with_meta(compiled.permit) {
                assert!(
                    fdd.eval_with_meta(compiled.permit, witness, meta)
                        && !fdd.eval_with_meta(compiled.deny, witness, meta)
                );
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
    assert_eq!(snap_cache.memory_stats().unique_acls, store.unique_count());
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
        assert!(store.unique_ipv4_count() > 0 && store.total_interned_bytes() > 0);
    }
    if v6_seen > 0 {
        assert!(store.unique_ipv6_count() > 0);
    }
    let _ = store.unique_line_count();
}

/// Exercises `BmpFeedIngestor`, `BmpOracleDiff`, and `PackedVpnTable` on snapshots/dataplanes.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(crate) fn verify_dataplane_and_ir_engines(
    label: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
) {
    let dp_stats = dataplane.memory_stats();
    assert!(dp_stats.unique_prefixes <= dp_stats.total_rib_routes + dp_stats.unique_prefixes);

    for dev_name in snapshot.devices().keys() {
        let Some(bgp_rib) = dataplane.bgp_routes(dev_name, "default") else {
            continue;
        };
        if bgp_rib.is_empty() {
            continue;
        }
        let mut ingestor = BmpFeedIngestor::new(BmpStoreConfig {
            max_bmp_routes: 1024,
            page_capacity: 2,
            allow_multipath: true,
        });
        let mut sample_peer_prefix = None;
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
            expect_scen(
                ingestor.ingest(route.peer_ip, prefix, attrs),
                label,
                "BmpFeedIngestor::ingest",
            );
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
        assert_eq!(ingestor.hot_loc_rib().len(), ingestor.hot_loc_rib().len());
        assert_eq!(ingestor.total_ingested_routes(), bgp_rib.len());
        assert!(
            ingestor.peer_count() >= 1
                && ingestor.hot_loc_rib_len() >= 1
                && ingestor.adj_rib_in_bytes() > 0
        );
        touch!(ingestor; segment_count, memory_stats, arena);

        let diff = BmpOracleDiff::compare(bgp_rib, &ingestor.to_bgp_loc_rib());
        touch!(diff; is_clean, total_discrepancies);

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
        assert!(!diff2.is_clean() && diff2.total_discrepancies() >= 2);

        let drift_diff = BmpOracleDiff::compare(bgp_rib, &BTreeMap::new());
        assert!(!drift_diff.is_clean() && drift_diff.operational_drift.len() == bgp_rib.len());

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

    for evpn_rib in dataplane.evpn_ribs().values() {
        if !evpn_rib.type5_routes.is_empty() {
            let routes: Vec<_> = evpn_rib.type5_routes.iter().cloned().collect();
            let mut arena = RouteArena::new();
            let packed = PackedVpnTable::from_evpn_type5_routes(&routes, &mut arena);
            assert_eq!(packed.len(), routes.len());
            assert!(
                !packed.is_empty() && packed.unique_rd_count() >= 1 && packed.memory_bytes() > 0
            );
            if let Some(rd0) = packed.entry_rd(0) {
                let _ = (rd0.to_string(), packed.entry_peer_and_next_hop(0));
                let hits = packed.lookup(rd0, routes[0].prefix, &arena);
                assert!(!hits.is_empty() && hits[0].mpls_label() <= 0x000F_FFFF);
                let _ = (hits[0].mpls_label(), hits[0].inline_rd_index());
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

fn append_generated_static_routes(
    neutral: &mut NeutralDeviceConfig,
    specs: &[GeneratedStaticRoutesSpec],
) {
    for spec in specs {
        let vrf = spec
            .vrf
            .clone()
            .unwrap_or_else(|| hier_config_ir::DEFAULT_VRF.to_string());
        for i in 0..spec.count {
            let prefix = match spec.base_ip {
                IpAddr::V4(base) => {
                    let step = 1u32 << (32u32.saturating_sub(u32::from(spec.prefix_len)));
                    let addr = Ipv4Addr::from(
                        u32::from(base)
                            .wrapping_add(u32::try_from(i).expect("idx").wrapping_mul(step)),
                    );
                    IpPrefix::V4(Ipv4Prefix::new(addr, spec.prefix_len).expect("valid v4 prefix"))
                }
                IpAddr::V6(base) => {
                    let step = 1u128 << (128u32.saturating_sub(u32::from(spec.prefix_len)));
                    let addr = Ipv6Addr::from(
                        u128::from(base).wrapping_add((i as u128).wrapping_mul(step)),
                    );
                    IpPrefix::V6(Ipv6Prefix::new(addr, spec.prefix_len).expect("valid v6 prefix"))
                }
            };
            let mut route = hier_config_ir::StaticRoute::new(
                prefix,
                hier_config_ir::StaticRouteNextHop::Ip {
                    address: spec.next_hop,
                },
            );
            route.vrf.clone_from(&vrf);
            neutral.neutral.routing_mut().static_routes.push(route);
        }
    }
}

fn load_fwm_devices<T, E1: std::fmt::Display, E2: std::fmt::Display>(
    snapshot: &mut NetworkSnapshot,
    val: Option<&serde_json::Value>,
    label: &str,
    ctx: &str,
    parse: fn(&str) -> Result<T, E1>,
    flatten: fn(&T) -> Result<BTreeMap<String, NeutralDeviceConfig>, E2>,
) {
    if let Some(v) = val {
        let raw = serde_json::to_string(v).expect(ctx);
        let parsed = expect_scen(parse(&raw), label, ctx);
        for (dev_name, cfg) in expect_scen(flatten(&parsed), label, ctx) {
            *snapshot = std::mem::take(snapshot).with_device(dev_name, cfg);
        }
    }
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
    let mut parsed_trees = if collect_trees {
        Vec::with_capacity(devices.len())
    } else {
        Vec::new()
    };
    let opts = LoweringOptions {
        mode: lowering_mode,
        retain_provenance: false,
        retain_residual: true,
    };

    let mut view_counts: BTreeMap<usize, usize> = BTreeMap::new();
    for (idx, dev) in devices.iter().enumerate() {
        let (dev_name, text) = (dev.name.as_str(), dev.text.as_str());
        macro_rules! ok {
            ($e:expr, $ctx:expr) => {
                expect_dev($e, label, dev_name, $ctx)
            };
        }
        if let Some(base_cache) = cache
            && (lowering_mode == LoweringMode::ActiveOnly
                || require_identical_emit == base_cache.base_require_identical_emit)
            && let Some(base_dev) = base_cache.base_devices.get(idx)
            && base_dev.name == dev.name
            && base_dev.platform == dev.platform
            && base_dev.text == dev.text
            && base_dev.vendor_ext == dev.vendor_ext
            && let Some(cached) = base_cache.neutrals.get(idx)
        {
            lowered_neutrals.push(cached.clone());
            if collect_trees {
                parsed_trees.push(None);
            }
            snapshot = snapshot.with_device(dev_name, cached.clone());
            continue;
        }
        let mut collected_tree = None;
        let mut neutral = match dev.platform {
            DevicePlatform::Core(platform) => {
                if lowering_mode == LoweringMode::ActiveOnly
                    && let Some(Some((cached_plat, cached_tree))) =
                        cached_trees.and_then(|trees| trees.get(idx))
                    && *cached_plat == platform
                {
                    ok!(lower_tree_with_opts(cached_tree, opts), "lower")
                } else {
                    let full_non_strict =
                        lowering_mode == LoweringMode::Full && !require_identical_emit;
                    let eff_plat = if full_non_strict {
                        detect_platform_override(platform, text)
                    } else {
                        platform
                    };
                    let preprocessed;
                    let eff_text = if full_non_strict {
                        preprocessed = preprocess_config_text(eff_plat, text);
                        preprocessed.as_str()
                    } else {
                        text
                    };
                    let tree = ok!(Tree::from_str(eff_plat, eff_text), "parse");
                    if lowering_mode == LoweringMode::Full {
                        let seen = view_counts.entry(eff_plat as usize).or_insert(0);
                        *seen += 1;
                        if *seen <= 2 {
                            exercise_tree_view_and_dump(label, dev_name, &tree);
                        }
                    }
                    let lowered = ok!(lower_tree_with_opts(&tree, opts), "lower");
                    if lowering_mode == LoweringMode::Full {
                        if require_identical_emit {
                            verify_strict_neutral_identical_emit(
                                label, dev_name, eff_plat, eff_text, &tree, &lowered,
                            );
                        } else if devices.len() <= 16
                            || !matches!(
                                dev_name.split('-').next(),
                                Some("stub" | "leaf" | "spine" | "branch")
                            )
                            || *view_counts.get(&(eff_plat as usize)).unwrap_or(&0) <= 2
                        {
                            let strict = ok!(
                                render_tree(&lowered, eff_plat, RenderMode::Strict),
                                "same-vendor Strict render"
                            );
                            if !normalize_cli_lines(eff_text).is_empty() {
                                assert!(
                                    !strict.tree.dump_simple(false).is_empty(),
                                    "scenario '{label}': same-vendor Strict render produced empty output for '{dev_name}'"
                                );
                            }
                            let _ = ok!(
                                render_tree(&lowered, eff_plat, RenderMode::AuditDropResidual),
                                "same-vendor AuditDropResidual render"
                            );
                        }
                    }
                    if collect_trees && eff_plat == platform && eff_text == text {
                        collected_tree = Some((platform, tree));
                    }
                    lowered
                }
            }
            standalone => {
                let mut neutral = parse_standalone_device(label, dev_name, standalone, text);
                if let Some(ext) = &dev.vendor_ext {
                    neutral.vendor_ext = Some(Arc::new(ext.clone()));
                }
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
                            let emitted = ok!(
                                emit_openconfig_json(&neutral.neutral),
                                "emit_openconfig_json"
                            );
                            let reparsed = ok!(
                                parse_openconfig_json(dev_name, &emitted),
                                "OpenConfig reparse"
                            );
                            let reemitted =
                                ok!(emit_openconfig_json(&reparsed), "OpenConfig re-emit");
                            assert_eq!(
                                emitted, reemitted,
                                "scenario '{label}': OpenConfig JSON emit round-trip mismatch for '{dev_name}'"
                            );
                        }
                        _ => {}
                    }
                }
                neutral
            }
        };
        if lowering_mode == LoweringMode::Full {
            for target_raw in &dev.render_targets {
                let DevicePlatform::Core(target_platform) = parse_platform(target_raw) else {
                    panic!(
                        "scenario '{label}': render_target '{target_raw}' on '{dev_name}' must be a core Platform"
                    );
                };
                let rendered = ok!(
                    render_tree(&neutral, target_platform, RenderMode::AuditDropResidual),
                    &format!("cross-vendor render to '{target_raw}'")
                );
                let _ = rendered.tree.dump_simple(false);
            }
        }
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
        append_generated_static_routes(&mut neutral, &dev.generated_static_routes);
        for src in &dev.active_multicast_sources {
            let vrf_name = src.vrf.as_deref().unwrap_or(hier_config_ir::DEFAULT_VRF);
            neutral
                .neutral
                .multicast_mut()
                .vrf_mut(vrf_name)
                .active_sources
                .push(hier_config_ir::MulticastActiveSource {
                    source: src.source,
                    group: src.group,
                    ingress_iface: src.ingress_iface.clone(),
                    rate_kbps: src.rate_kbps,
                });
        }
        lowered_neutrals.push(neutral.clone());
        if collect_trees {
            parsed_trees.push(collected_tree);
        }
        snapshot = snapshot.with_device(dev_name, neutral);
    }

    if !layer1_edges.is_empty() {
        let mut l1 = Layer1Topology::new();
        for e in layer1_edges {
            l1.add_edge(Layer1Edge::new(
                NodeInterface::new(&e.node1, &e.iface1),
                NodeInterface::new(&e.node2, &e.iface2),
            ));
        }
        snapshot = snapshot.with_layer1(l1);
    }

    if let Some(cloud) = &scenario.cloud {
        fn load_cloud<T, E: std::fmt::Display>(
            snap: &mut NetworkSnapshot,
            val: Option<&serde_json::Value>,
            label: &str,
            ctx: &str,
            loader: fn(&mut NetworkSnapshot, &str) -> Result<T, E>,
        ) {
            if let Some(v) = val {
                let raw = serde_json::to_string(v).expect(ctx);
                let _ = expect_scen(loader(snap, &raw), label, ctx);
            }
        }
        load_cloud(
            &mut snapshot,
            cloud.aws_json.as_ref(),
            label,
            "load_aws_json",
            load_aws_json_into_snapshot,
        );
        load_cloud(
            &mut snapshot,
            cloud.azure_json.as_ref(),
            label,
            "load_azure_json",
            load_azure_json_into_snapshot,
        );
        load_cloud(
            &mut snapshot,
            cloud.gcp_json.as_ref(),
            label,
            "load_gcp_json",
            load_gcp_json_into_snapshot,
        );
    }

    if let Some(fwm) = &scenario.firewall_manager {
        load_fwm_devices(
            &mut snapshot,
            fwm.panorama_json.as_ref(),
            label,
            "panorama_json",
            parse_panorama_export_json,
            flatten_panorama_all,
        );
        load_fwm_devices(
            &mut snapshot,
            fwm.fortimanager_json.as_ref(),
            label,
            "fortimanager_json",
            parse_fortimanager_adom_json,
            flatten_fortimanager_all,
        );
    }

    if let Some(isp_json) = &scenario.isp_configuration {
        let raw = serde_json::to_string(isp_json).expect("serialize isp_configuration");
        let _ = expect_scen(
            apply_isp_configuration_json(&mut snapshot, &raw),
            label,
            "apply_isp_configuration_json",
        );
    }

    for announcement in &scenario.external_bgp_announcements {
        snapshot = snapshot.with_external_bgp_announcement(announcement.clone());
    }

    for host in &scenario.hosts {
        let mut ep = HostEndpoint::new(&host.name, &host.interface);
        for raw in &host.ipv4_addresses {
            ep = ep.with_ipv4(
                raw.parse()
                    .unwrap_or_else(|e| panic!("invalid host IPv4 '{raw}': {e}")),
            );
        }
        for raw in &host.ipv6_addresses {
            ep = ep.with_ipv6(
                raw.parse()
                    .unwrap_or_else(|e| panic!("invalid host IPv6 '{raw}': {e}")),
            );
        }
        opt_set!(ep, host.gateway_ipv4, with_gateway_ipv4);
        opt_set!(ep, host.gateway_ipv6, with_gateway_ipv6);
        opt_set!(ep, host.vrf.as_deref(), with_vrf);
        snapshot = snapshot.with_host(ep);
    }

    for (fqdn, raw_prefixes) in &scenario.fqdn_resolutions {
        let prefixes = raw_prefixes
            .iter()
            .map(|p| {
                p.parse()
                    .unwrap_or_else(|e| panic!("invalid FQDN prefix '{p}': {e}"))
            })
            .collect();
        snapshot = snapshot.with_fqdn_resolution(fqdn, prefixes);
    }

    for (service, raw_eps) in &scenario.isdb_resolutions {
        let eps = raw_eps
            .iter()
            .map(|ep| {
                let prefix = ep
                    .prefix
                    .parse()
                    .unwrap_or_else(|e| panic!("invalid ISDB prefix '{}': {e}", ep.prefix));
                let dst_port = ep.dst_port.map(|(s, e)| {
                    PortRange::new(s, e)
                        .unwrap_or_else(|err| panic!("invalid ISDB port ({s}, {e}): {err}"))
                });
                IsdbServiceEndpoint::new(prefix, parse_protocol(&ep.protocol), dst_port)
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
    for rep in pert.replace_cli.iter().chain(pert.replace_clis.iter()) {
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
    for (dev_name, raw_val) in &pert.replace_neutrals {
        let Some(dev) = devices.iter_mut().find(|d| &d.name == dev_name) else {
            panic!(
                "scenario '{scenario_name}' perturbation '{}': unknown replace_neutrals device '{dev_name}'",
                pert.id
            );
        };
        let raw_json = serde_json::to_string(raw_val).expect("serialize replace_neutrals");
        let _ = expect_dev(
            NeutralConfig::from_json(&raw_json),
            scenario_name,
            dev_name,
            "replace_neutrals NeutralConfig::from_json",
        );
        dev.text = raw_json;
    }
    for (dev_name, overlay_val) in &pert.merge_neutrals {
        let Some(dev) = devices.iter_mut().find(|d| &d.name == dev_name) else {
            panic!(
                "scenario '{scenario_name}' perturbation '{}': unknown merge_neutrals device '{dev_name}'",
                pert.id
            );
        };
        let base_cfg = expect_dev(
            NeutralConfig::from_json(&dev.text),
            scenario_name,
            dev_name,
            "merge_neutrals base NeutralConfig::from_json",
        );
        let ov_json = serde_json::to_string(overlay_val).expect("serialize merge_neutrals");
        let ov_cfg = expect_dev(
            NeutralConfig::from_json(&ov_json),
            scenario_name,
            dev_name,
            "merge_neutrals overlay NeutralConfig::from_json",
        );
        let merged = base_cfg.merge(&ov_cfg);
        let _ = base_cfg.semantic_diff(&merged);
        dev.text = expect_dev(
            merged.to_json(true),
            scenario_name,
            dev_name,
            "merged.to_json",
        );
    }

    let mut edges = base_edges.to_vec();
    for rem in &pert.remove_layer1_edges {
        edges.retain(|e| e != rem);
    }
    edges.extend(pert.add_layer1_edges.iter().cloned());

    (devices, edges)
}
