use hier_config_core::models::Platform;
use hier_config_core::tree::Tree;

#[test]
fn test_rm_ipv6_acl_sequence_numbers() {
    let config_text = "ipv6 access-list TEST_IPV6_ACL\n sequence 10 permit tcp any any eq 443\n sequence 20 deny ipv6 any any\n";
    let tree = Tree::from_str(Platform::CiscoIos, config_text).unwrap();
    let acl_id = tree
        .get_child_by_text(tree.root, "ipv6 access-list TEST_IPV6_ACL")
        .expect("ACL not found");

    assert!(
        tree.get_child_by_text(acl_id, "permit tcp any any eq 443")
            .is_some()
    );
    assert!(
        tree.get_child_by_text(acl_id, "deny ipv6 any any")
            .is_some()
    );
    let children_texts: Vec<&str> = tree.arena[acl_id]
        .children
        .iter()
        .map(|id| tree.arena[id].text.as_ref())
        .collect();
    assert!(!children_texts.iter().any(|t| t.starts_with("sequence")));
}

#[test]
fn test_remove_ipv4_acl_remarks() {
    let config_text = "ip access-list extended TEST_ACL\n remark Allow HTTPS traffic\n permit tcp any any eq 443\n remark Block all other traffic\n deny ip any any\n";
    let tree = Tree::from_str(Platform::CiscoIos, config_text).unwrap();
    let acl_id = tree
        .get_child_by_text(tree.root, "ip access-list extended TEST_ACL")
        .expect("ACL not found");

    assert!(
        tree.get_child_by_text(acl_id, "10 permit tcp any any eq 443")
            .is_some()
    );
    assert!(
        tree.get_child_by_text(acl_id, "20 deny ip any any")
            .is_some()
    );
    let children_texts: Vec<&str> = tree.arena[acl_id]
        .children
        .iter()
        .map(|id| tree.arena[id].text.as_ref())
        .collect();
    assert!(!children_texts.iter().any(|t| t.starts_with("remark")));
}

#[test]
fn test_add_acl_sequence_numbers() {
    let config_text = "ip access-list extended TEST_ACL\n permit tcp any any eq 443\n permit tcp any any eq 80\n deny ip any any\n";
    let tree = Tree::from_str(Platform::CiscoIos, config_text).unwrap();
    let acl_id = tree
        .get_child_by_text(tree.root, "ip access-list extended TEST_ACL")
        .expect("ACL not found");

    assert!(
        tree.get_child_by_text(acl_id, "10 permit tcp any any eq 443")
            .is_some()
    );
    assert!(
        tree.get_child_by_text(acl_id, "20 permit tcp any any eq 80")
            .is_some()
    );
    assert!(
        tree.get_child_by_text(acl_id, "30 deny ip any any")
            .is_some()
    );
}

#[test]
fn test_vlan_id_list_split_on_load() {
    let config_text = "vlan 69,381\n";
    let tree = Tree::from_str(Platform::CiscoIos, config_text).unwrap();

    assert!(tree.get_child_by_text(tree.root, "vlan 69").is_some());
    assert!(tree.get_child_by_text(tree.root, "vlan 381").is_some());
    assert!(tree.get_child_by_text(tree.root, "vlan 69,381").is_none());
}

#[test]
fn test_vlan_id_range_split_on_load() {
    let config_text = "vlan 10-12\n";
    let tree = Tree::from_str(Platform::CiscoIos, config_text).unwrap();

    let children: Vec<&str> = tree.arena[tree.root]
        .children
        .iter()
        .map(|id| tree.arena[id].text.as_ref())
        .collect();
    assert_eq!(children, vec!["vlan 10", "vlan 11", "vlan 12"]);
}

#[test]
fn test_single_vlan_not_split_on_load() {
    let config_text = "vlan 44\n name servers\n";
    let tree = Tree::from_str(Platform::CiscoIos, config_text).unwrap();

    let vlan_id = tree
        .get_child_by_text(tree.root, "vlan 44")
        .expect("vlan 44 not found");
    assert!(tree.get_child_by_text(vlan_id, "name servers").is_some());
}

#[test]
fn test_non_vlan_id_line_not_split_on_load() {
    let config_text = "vlan internal allocation policy ascending\n";
    let tree = Tree::from_str(Platform::CiscoIos, config_text).unwrap();

    assert!(
        tree.get_child_by_text(tree.root, "vlan internal allocation policy ascending")
            .is_some()
    );
}

#[test]
fn test_malformed_vlan_range_left_untouched() {
    let config_text = "vlan 1-2-3\n";
    let tree = Tree::from_str(Platform::CiscoIos, config_text).unwrap();

    assert!(tree.get_child_by_text(tree.root, "vlan 1-2-3").is_some());
    assert!(tree.get_child_by_text(tree.root, "vlan 1").is_none());
}

#[test]
fn test_reversed_vlan_range_left_untouched() {
    let config_text = "vlan 5-3,7\n";
    let tree = Tree::from_str(Platform::CiscoIos, config_text).unwrap();

    assert!(tree.get_child_by_text(tree.root, "vlan 5-3,7").is_some());
    assert!(tree.get_child_by_text(tree.root, "vlan 7").is_none());
}

#[test]
fn test_cisco_ios_trunk_allowed_vlan_not_split() {
    let config_text = "interface GigabitEthernet0/1\n switchport trunk allowed vlan 150-166\n";
    let tree = Tree::from_str(Platform::CiscoIos, config_text).unwrap();

    let intf_id = tree
        .get_child_by_text(tree.root, "interface GigabitEthernet0/1")
        .expect("interface not found");
    let children: Vec<&str> = tree.arena[intf_id]
        .children
        .iter()
        .map(|id| tree.arena[id].text.as_ref())
        .collect();
    assert_eq!(children, vec!["switchport trunk allowed vlan 150-166"]);
}

#[test]
fn test_large_ipv4_acl_batch_update_equivalence_and_speed() {
    use std::fmt::Write as _;
    use std::time::Instant;

    const LINE_COUNT: usize = 2_000;
    let mut config = String::with_capacity(LINE_COUNT * 56);
    config.push_str("ip access-list extended LARGE_V4_ACL\n");
    for i in 0..LINE_COUNT {
        let third = i / 256;
        let fourth = i % 256;
        let _ = writeln!(
            config,
            " permit tcp 10.0.{third}.{fourth} 0.0.0.0 any eq 443"
        );
    }

    let start = Instant::now();
    let tree = Tree::from_str(Platform::CiscoIos, &config).unwrap();
    let elapsed = start.elapsed();

    assert!(
        elapsed.as_secs_f64() < 5.0,
        "2,000-line IPv4 ACL post-load took too long: {elapsed:?}"
    );

    let v4_acl = tree
        .get_child_by_text(tree.root, "ip access-list extended LARGE_V4_ACL")
        .expect("IPv4 ACL not found");
    let v4_children: Vec<&str> = tree.arena[v4_acl]
        .children
        .iter()
        .map(|id| tree.arena[id].text.as_ref())
        .collect();
    assert_eq!(v4_children.len(), LINE_COUNT);
    for (i, line) in v4_children.iter().enumerate() {
        let seq = (i + 1) * 10;
        let third = i / 256;
        let fourth = i % 256;
        assert_eq!(
            *line,
            format!("{seq} permit tcp 10.0.{third}.{fourth} 0.0.0.0 any eq 443")
        );
    }
    assert!(
        tree.get_child_by_text(v4_acl, "10 permit tcp 10.0.0.0 0.0.0.0 any eq 443")
            .is_some()
    );
    assert!(
        tree.get_child_by_text(v4_acl, "20000 permit tcp 10.0.7.207 0.0.0.0 any eq 443")
            .is_some()
    );
    assert!(
        tree.get_child_by_text(v4_acl, "permit tcp 10.0.0.0 0.0.0.0 any eq 443")
            .is_none()
    );
}

#[test]
fn test_large_ipv6_acl_batch_update_equivalence_and_speed() {
    use std::fmt::Write as _;
    use std::time::Instant;

    const LINE_COUNT: usize = 2_000;
    let mut config = String::with_capacity(LINE_COUNT * 64);
    config.push_str("ipv6 access-list LARGE_V6_ACL\n");
    for i in 0..LINE_COUNT {
        let seq = (i + 1) * 10;
        let _ = writeln!(
            config,
            " sequence {seq} permit tcp 2001:db8::{i:x}/128 any eq 443"
        );
    }

    let start = Instant::now();
    let tree = Tree::from_str(Platform::CiscoIos, &config).unwrap();
    let elapsed = start.elapsed();

    assert!(
        elapsed.as_secs_f64() < 5.0,
        "2,000-line IPv6 ACL post-load took too long: {elapsed:?}"
    );

    let v6_acl = tree
        .get_child_by_text(tree.root, "ipv6 access-list LARGE_V6_ACL")
        .expect("IPv6 ACL not found");
    let v6_children: Vec<&str> = tree.arena[v6_acl]
        .children
        .iter()
        .map(|id| tree.arena[id].text.as_ref())
        .collect();
    assert_eq!(v6_children.len(), LINE_COUNT);
    for (i, line) in v6_children.iter().enumerate() {
        assert_eq!(*line, format!("permit tcp 2001:db8::{i:x}/128 any eq 443"));
    }
    assert!(
        tree.get_child_by_text(v6_acl, "permit tcp 2001:db8::0/128 any eq 443")
            .is_some()
    );
    assert!(
        tree.get_child_by_text(v6_acl, "permit tcp 2001:db8::7cf/128 any eq 443")
            .is_some()
    );
    assert!(
        tree.get_child_by_text(v6_acl, "sequence 10 permit tcp 2001:db8::0/128 any eq 443")
            .is_none()
    );
}
