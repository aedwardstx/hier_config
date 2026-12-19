//! Integration tests for first-class NAC (`SwitchportNacPolicy`, `NacUserRole`,
//! `NacPortControl`) IR modeling and bidirectional HP `ProCurve` + Cisco IOS codecs.

use hier_config_codecs::{expand_procurve_port_list, lower_tree, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{NacPortControl, NeutralConfig, RenderMode, SwitchportNacPolicy};

#[test]
fn procurve_port_list_expansion_handles_stack_slot_and_alpha_ranges() {
    assert_eq!(
        expand_procurve_port_list("1/1-1/4,2/1-2,A1-A3,10-12,Trk1"),
        vec![
            "1/1", "1/2", "1/3", "1/4", "2/1", "2/2", "A1", "A2", "A3", "10", "11", "12", "Trk1"
        ]
    );
    assert_eq!(
        expand_procurve_port_list("1/A1-1/A3,1/B1-B2"),
        vec!["1/A1", "1/A2", "1/A3", "1/B1", "1/B2"]
    );
    let stacked = expand_procurve_port_list("1/1-1/24");
    assert_eq!(stacked.len(), 24);
    assert_eq!(stacked.first().map(String::as_str), Some("1/1"));
    assert_eq!(stacked.last().map(String::as_str), Some("1/24"));
}

fn assert_expected_stacked_nac(nac: &SwitchportNacPolicy) {
    assert_eq!(
        *nac,
        SwitchportNacPolicy {
            dot1x_enabled: true,
            mab_enabled: true,
            port_control: Some(NacPortControl::Auto),
            auth_priority: vec!["dot1x".to_string(), "mac-based".to_string()],
            reauth_period_secs: Some(3600),
            cached_reauth_period_secs: Some(7200),
            periodic_reauth: true,
            server_timeout_secs: Some(30),
            tx_period_secs: Some(10),
            max_reauth_req: Some(2),
            critical_auth_action: None,
            server_alive_action: None,
            controlled_direction: Some("in".to_string()),
            unauth_vlan: Some(200),
            auth_vlan: Some(100),
            ..SwitchportNacPolicy::default()
        }
    );
}

fn assert_procurve_user_roles(model: &NeutralConfig) {
    let roles = &model.services.as_deref().expect("services").nac_user_roles;
    assert_eq!(roles.len(), 2);

    let corp_role = &roles["CORP-DATA"];
    assert_eq!(corp_role.vlan_id, Some(100));
    assert_eq!(corp_role.policy.as_deref(), Some("CORP-POLICY"));
    assert_eq!(corp_role.reauth_period_secs, Some(3600));

    let guest_role = &roles["GUEST-ROLE"];
    assert_eq!(guest_role.vlan_id, Some(200));
    assert_eq!(guest_role.policy, None);
    assert_eq!(guest_role.reauth_period_secs, Some(1800));
}

fn assert_procurve_alpha_ports(model: &NeutralConfig) {
    for port in ["A1", "A2"] {
        let nac = model.interfaces[port]
            .nac_policy()
            .expect("nac policy on alpha port");
        assert!(!nac.dot1x_enabled);
        assert!(nac.mab_enabled);
        assert_eq!(nac.controlled_direction.as_deref(), Some("both"));
        assert_eq!(nac.unauth_vlan, Some(200));
    }
}

#[test]
fn procurve_nac_lowers_out_of_residual_and_round_trips() {
    let cfg = concat!(
        "hostname \"SW-ACCESS-01\"\n",
        "aaa authorization user-role name \"CORP-DATA\"\n",
        "  vlan-id 100\n",
        "  policy \"CORP-POLICY\"\n",
        "  reauth-period 3600\n",
        "  exit\n",
        "aaa authorization user-role name \"GUEST-ROLE\"\n",
        "  vlan-id 200\n",
        "  reauth-period 1800\n",
        "  exit\n",
        "aaa port-access authenticator active\n",
        "aaa port-access authenticator 1/1-1/4\n",
        "aaa port-access authenticator 1/1-1/4 tx-period 10\n",
        "aaa port-access authenticator 1/1-1/4 server-timeout 30\n",
        "aaa port-access authenticator 1/1-1/4 max-requests 2\n",
        "aaa port-access authenticator 1/1-1/4 control auto\n",
        "aaa port-access authenticator 1/1-1/4 unauth-vid 200\n",
        "aaa port-access authenticator 1/1-1/4 auth-vid 100\n",
        "aaa port-access mac-based 1/1-1/4\n",
        "aaa port-access 1/1-1/4 controlled-direction in\n",
        "aaa port-access 1/1-1/4 cached-reauth-period 7200\n",
        "aaa port-access 1/1-1/4 reauth-period 3600\n",
        "aaa port-access 1/1-1/4 auth-priority dot1x mac-based\n",
        "aaa port-access A1-A2 controlled-direction both\n",
        "aaa port-access mac-based A1-A2 unauth-vid 200\n",
    );

    let tree = Tree::from_str(Platform::HpProcurve, cfg).expect("parse procurve NAC config");
    let lowered = lower_tree(&tree).expect("lower procurve NAC config");

    // All NAC lines must move out of ResidualConfig into NeutralConfig.
    assert!(
        lowered.residual.is_empty(),
        "expected empty residual after lowering NAC lines, got: {:?}",
        lowered.residual.leaf_lineages()
    );
    assert!(
        lowered
            .neutral
            .services
            .as_deref()
            .is_some_and(|s| s.nac_global_enabled)
    );
    assert_procurve_user_roles(&lowered.neutral);
    for port in ["1/1", "1/2", "1/3", "1/4"] {
        let nac = lowered.neutral.interfaces[port]
            .nac_policy()
            .expect("nac policy on stacked port");
        assert_expected_stacked_nac(nac);
    }
    assert_procurve_alpha_ports(&lowered.neutral);

    // Strict same-vendor round-trip must preserve the entire NAC model losslessly.
    let rendered =
        render_tree(&lowered, Platform::HpProcurve, RenderMode::Strict).expect("render procurve");
    let reparsed = lower_tree(&rendered.tree).expect("re-lower procurve");
    assert!(reparsed.residual.is_empty());
    assert_eq!(
        reparsed
            .neutral
            .services
            .as_deref()
            .is_some_and(|s| s.nac_global_enabled),
        lowered
            .neutral
            .services
            .as_deref()
            .is_some_and(|s| s.nac_global_enabled)
    );
    assert_eq!(
        reparsed
            .neutral
            .services
            .as_deref()
            .map(|s| &s.nac_user_roles),
        lowered
            .neutral
            .services
            .as_deref()
            .map(|s| &s.nac_user_roles)
    );
    for port in ["1/1", "1/2", "1/3", "1/4", "A1", "A2"] {
        assert_eq!(
            reparsed.neutral.interfaces[port].nac_policy(),
            lowered.neutral.interfaces[port].nac_policy()
        );
    }
}

#[test]
fn cisco_ios_ibns_dot1x_mab_lowers_and_round_trips_losslessly() {
    let cfg = concat!(
        "hostname SW-IOS-01\n",
        "dot1x system-auth-control\n",
        "interface GigabitEthernet1/0/1\n",
        " switchport mode access\n",
        " switchport access vlan 100\n",
        " authentication event server dead action authorize vlan 100\n",
        " authentication event server alive action reinitialize\n",
        " authentication event no-response action authorize vlan 200\n",
        " authentication port-control auto\n",
        " authentication priority dot1x mab\n",
        " authentication periodic\n",
        " authentication timer reauthenticate 3600\n",
        " mab\n",
        " dot1x pae authenticator\n",
        " dot1x timeout server-timeout 30\n",
        " dot1x timeout tx-period 10\n",
        " dot1x max-reauth-req 2\n",
        "interface GigabitEthernet1/0/2\n",
        " switchport mode access\n",
        " switchport access vlan 100\n",
        " authentication port-control force-authorized\n",
        "interface GigabitEthernet1/0/3\n",
        " switchport mode access\n",
        " authentication port-control force-unauthorized\n",
    );

    let tree = Tree::from_str(Platform::CiscoIos, cfg).expect("parse ios NAC config");
    let lowered = lower_tree(&tree).expect("lower ios NAC config");

    assert!(
        lowered.residual.is_empty(),
        "expected empty residual after lowering IOS NAC lines, got: {:?}",
        lowered.residual.leaf_lineages()
    );
    assert!(
        lowered
            .neutral
            .services
            .as_deref()
            .is_some_and(|s| s.nac_global_enabled)
    );

    let gi1_nac = lowered.neutral.interfaces["GigabitEthernet1/0/1"]
        .nac_policy()
        .expect("nac policy on Gi1/0/1");
    assert_eq!(
        *gi1_nac,
        SwitchportNacPolicy {
            dot1x_enabled: true,
            mab_enabled: true,
            port_control: Some(NacPortControl::Auto),
            auth_priority: vec!["dot1x".to_string(), "mab".to_string()],
            reauth_period_secs: Some(3600),
            cached_reauth_period_secs: None,
            periodic_reauth: true,
            server_timeout_secs: Some(30),
            tx_period_secs: Some(10),
            max_reauth_req: Some(2),
            critical_auth_action: Some("authorize vlan 100".to_string()),
            server_alive_action: Some("reinitialize".to_string()),
            controlled_direction: None,
            unauth_vlan: Some(200),
            auth_vlan: None,
            ..SwitchportNacPolicy::default()
        }
    );

    assert_eq!(
        lowered.neutral.interfaces["GigabitEthernet1/0/2"]
            .nac_policy()
            .and_then(|p| p.port_control),
        Some(NacPortControl::ForceAuthorized)
    );
    assert_eq!(
        lowered.neutral.interfaces["GigabitEthernet1/0/3"]
            .nac_policy()
            .and_then(|p| p.port_control),
        Some(NacPortControl::ForceUnauthorized)
    );

    // Strict same-vendor round-trip must produce identical NeutralConfig and empty residual.
    let rendered =
        render_tree(&lowered, Platform::CiscoIos, RenderMode::Strict).expect("render ios");
    let reparsed = lower_tree(&rendered.tree).expect("re-lower ios");
    assert!(reparsed.residual.is_empty());
    assert_eq!(reparsed.neutral, lowered.neutral);
}

#[test]
fn nac_cross_vendor_translation_and_serde_round_trip() {
    let procurve_cfg = concat!(
        "hostname \"SW-EDGE-01\"\n",
        "aaa port-access authenticator active\n",
        "aaa port-access authenticator 1-2\n",
        "aaa port-access authenticator 1-2 control auto\n",
        "aaa port-access authenticator 1-2 tx-period 15\n",
        "aaa port-access authenticator 1-2 server-timeout 25\n",
        "aaa port-access authenticator 1-2 max-requests 3\n",
        "aaa port-access authenticator 1-2 unauth-vid 999\n",
        "aaa port-access mac-based 1-2\n",
        "aaa port-access 1-2 reauth-period 7200\n",
    );

    let tree = Tree::from_str(Platform::HpProcurve, procurve_cfg).expect("parse procurve");
    let lowered = lower_tree(&tree).expect("lower procurve");
    assert!(lowered.residual.is_empty());

    // JSON serde round-trip on NeutralConfig.
    let json = lowered.neutral.to_json(false).expect("serialize model");
    let decoded: NeutralConfig = serde_json::from_str(&json).expect("deserialize model");
    assert_eq!(decoded, lowered.neutral);

    // Translate ProCurve NAC model to Cisco IOS and verify lowered semantics.
    let ios_rendered =
        render_tree(&lowered, Platform::CiscoIos, RenderMode::Strict).expect("render to ios");
    let ios_relowered = lower_tree(&ios_rendered.tree).expect("re-lower ios");
    assert!(ios_relowered.residual.is_empty());
    assert!(
        ios_relowered
            .neutral
            .services
            .as_deref()
            .is_some_and(|s| s.nac_global_enabled)
    );
    let port1_nac = ios_relowered.neutral.interfaces["1"]
        .nac_policy()
        .expect("nac on port 1");
    assert!(port1_nac.dot1x_enabled);
    assert!(port1_nac.mab_enabled);
    assert_eq!(port1_nac.port_control, Some(NacPortControl::Auto));
    assert_eq!(port1_nac.tx_period_secs, Some(15));
    assert_eq!(port1_nac.server_timeout_secs, Some(25));
    assert_eq!(port1_nac.max_reauth_req, Some(3));
    assert_eq!(port1_nac.unauth_vlan, Some(999));
    assert_eq!(port1_nac.reauth_period_secs, Some(7200));
    assert!(port1_nac.periodic_reauth);
}
