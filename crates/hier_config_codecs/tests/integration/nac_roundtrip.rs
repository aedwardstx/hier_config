//! Integration tests for first-class NAC (`SwitchportNacPolicy`, `NacUserRole`,
//! `NacPortControl`) IR modeling and bidirectional HP `ProCurve` + Cisco IOS codecs.

use crate::common::{
    assert_all, assert_eqs, assert_zero_residual, assert_zero_residual_roundtrip, lower_raw,
    render_and_relower, strs, svc,
};
use hier_config_codecs::expand_procurve_port_list;
use hier_config_core::Platform;
use hier_config_ir::{NacPortControl, NeutralConfig, SwitchportNacPolicy};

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
            auth_priority: strs(&["dot1x", "mac-based"]),
            reauth_period_secs: Some(3600),
            cached_reauth_period_secs: Some(7200),
            periodic_reauth: true,
            server_timeout_secs: Some(30),
            tx_period_secs: Some(10),
            max_reauth_req: Some(2),
            controlled_direction: Some("in".to_string()),
            unauth_vlan: Some(200),
            auth_vlan: Some(100),
            ..SwitchportNacPolicy::default()
        }
    );
}

fn assert_procurve_user_roles(model: &NeutralConfig) {
    let roles = &svc(model).nac_user_roles;
    let (corp, guest) = (&roles["CORP-DATA"], &roles["GUEST-ROLE"]);
    assert_eqs!(
        roles.len() => 2;
        corp.vlan_id => Some(100); corp.policy.as_deref() => Some("CORP-POLICY"); corp.reauth_period_secs => Some(3600);
        guest.vlan_id => Some(200); guest.policy => None; guest.reauth_period_secs => Some(1800);
    );
}

fn assert_procurve_alpha_ports(model: &NeutralConfig) {
    for port in ["A1", "A2"] {
        let nac = model.interfaces[port].nac_policy().expect("nac policy");
        assert_all!(!nac.dot1x_enabled; nac.mab_enabled);
        assert_eqs!(nac.controlled_direction.as_deref() => Some("both"); nac.unauth_vlan => Some(200));
    }
}

#[test]
fn procurve_nac_lowers_out_of_residual_and_round_trips() {
    let cfg = "\
hostname \"SW-ACCESS-01\"
aaa authorization user-role name \"CORP-DATA\"
  vlan-id 100
  policy \"CORP-POLICY\"
  reauth-period 3600
  exit
aaa authorization user-role name \"GUEST-ROLE\"
  vlan-id 200
  reauth-period 1800
  exit
aaa port-access authenticator active
aaa port-access authenticator 1/1-1/4
aaa port-access authenticator 1/1-1/4 tx-period 10
aaa port-access authenticator 1/1-1/4 server-timeout 30
aaa port-access authenticator 1/1-1/4 max-requests 2
aaa port-access authenticator 1/1-1/4 control auto
aaa port-access authenticator 1/1-1/4 unauth-vid 200
aaa port-access authenticator 1/1-1/4 auth-vid 100
aaa port-access mac-based 1/1-1/4
aaa port-access 1/1-1/4 controlled-direction in
aaa port-access 1/1-1/4 cached-reauth-period 7200
aaa port-access 1/1-1/4 reauth-period 3600
aaa port-access 1/1-1/4 auth-priority dot1x mac-based
aaa port-access A1-A2 controlled-direction both
aaa port-access mac-based A1-A2 unauth-vid 200
";
    let lowered = lower_raw(Platform::HpProcurve, cfg);
    assert_zero_residual(&lowered, "procurve NAC");
    let s1 = svc(&lowered.neutral);
    assert!(s1.nac_global_enabled);
    assert_procurve_user_roles(&lowered.neutral);
    for port in ["1/1", "1/2", "1/3", "1/4"] {
        assert_expected_stacked_nac(lowered.neutral.interfaces[port].nac_policy().expect("nac"));
    }
    assert_procurve_alpha_ports(&lowered.neutral);
    let (_, reparsed) = render_and_relower(&lowered, Platform::HpProcurve);
    assert_zero_residual(&reparsed, "procurve NAC round-trip");
    let s2 = svc(&reparsed.neutral);
    assert_eqs!(s2.nac_global_enabled => s1.nac_global_enabled; s2.nac_user_roles => s1.nac_user_roles);
    for port in ["1/1", "1/2", "1/3", "1/4", "A1", "A2"] {
        assert_eq!(
            reparsed.neutral.interfaces[port].nac_policy(),
            lowered.neutral.interfaces[port].nac_policy()
        );
    }
}

#[test]
fn cisco_ios_ibns_dot1x_mab_lowers_and_round_trips_losslessly() {
    let cfg = "\
hostname SW-IOS-01
dot1x system-auth-control
interface GigabitEthernet1/0/1
 switchport mode access
 switchport access vlan 100
 authentication event server dead action authorize vlan 100
 authentication event server alive action reinitialize
 authentication event no-response action authorize vlan 200
 authentication port-control auto
 authentication priority dot1x mab
 authentication periodic
 authentication timer reauthenticate 3600
 mab
 dot1x pae authenticator
 dot1x timeout server-timeout 30
 dot1x timeout tx-period 10
 dot1x max-reauth-req 2
interface GigabitEthernet1/0/2
 switchport mode access
 switchport access vlan 100
 authentication port-control force-authorized
interface GigabitEthernet1/0/3
 switchport mode access
 authentication port-control force-unauthorized
";
    let lowered = assert_zero_residual_roundtrip(Platform::CiscoIos, cfg);
    assert!(svc(&lowered.neutral).nac_global_enabled);
    assert_eqs!(
        *lowered.neutral.interfaces["GigabitEthernet1/0/1"].nac_policy().expect("Gi1/0/1") => SwitchportNacPolicy {
            dot1x_enabled: true, mab_enabled: true, port_control: Some(NacPortControl::Auto),
            auth_priority: strs(&["dot1x", "mab"]), reauth_period_secs: Some(3600), periodic_reauth: true,
            server_timeout_secs: Some(30), tx_period_secs: Some(10), max_reauth_req: Some(2),
            critical_auth_action: Some("authorize vlan 100".to_string()),
            server_alive_action: Some("reinitialize".to_string()), unauth_vlan: Some(200),
            ..SwitchportNacPolicy::default()
        };
        lowered.neutral.interfaces["GigabitEthernet1/0/2"].nac_policy().and_then(|p| p.port_control) => Some(NacPortControl::ForceAuthorized);
        lowered.neutral.interfaces["GigabitEthernet1/0/3"].nac_policy().and_then(|p| p.port_control) => Some(NacPortControl::ForceUnauthorized);
    );
}

#[test]
fn nac_cross_vendor_translation_and_serde_round_trip() {
    let procurve_cfg = "\
hostname \"SW-EDGE-01\"
aaa port-access authenticator active
aaa port-access authenticator 1-2
aaa port-access authenticator 1-2 control auto
aaa port-access authenticator 1-2 tx-period 15
aaa port-access authenticator 1-2 server-timeout 25
aaa port-access authenticator 1-2 max-requests 3
aaa port-access authenticator 1-2 unauth-vid 999
aaa port-access mac-based 1-2
aaa port-access 1-2 reauth-period 7200
";
    let lowered = lower_raw(Platform::HpProcurve, procurve_cfg);
    assert_zero_residual(&lowered, "procurve nac");
    let json = lowered.neutral.to_json(false).expect("serialize model");
    let decoded: NeutralConfig = serde_json::from_str(&json).expect("deserialize model");
    let (_, ios) = render_and_relower(&lowered, Platform::CiscoIos);
    let p1 = ios.neutral.interfaces["1"].nac_policy().expect("port 1");
    assert_all!(ios.residual.is_empty(); svc(&ios.neutral).nac_global_enabled; p1.dot1x_enabled; p1.mab_enabled; p1.periodic_reauth);
    assert_eqs!(
        decoded => lowered.neutral; p1.port_control => Some(NacPortControl::Auto);
        p1.tx_period_secs => Some(15); p1.server_timeout_secs => Some(25);
        p1.max_reauth_req => Some(3); p1.unauth_vlan => Some(999); p1.reauth_period_secs => Some(7200);
    );
}
