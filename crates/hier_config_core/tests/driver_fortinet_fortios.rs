use hier_config_core::driver::Driver;
use hier_config_core::models::Platform;
use hier_config_core::parser::parse_fast;
use hier_config_core::tree::Tree;

#[test]
fn test_swap_negation_direct() {
    let driver = Driver::for_platform(Platform::FortinetFortios);
    let result = driver.swap_negation("set description 'test value'");
    assert_eq!(result, "unset description");

    let result2 = driver.swap_negation("unset description");
    assert_eq!(result2, "set description");
}

#[test]
fn test_swap_negation_declaration_prefix_with_no_trailing_text() {
    let driver = Driver::for_platform(Platform::FortinetFortios);
    let result = driver.swap_negation("set ");
    // When text is just the declaration prefix "set " with no first word in stripped,
    // it falls through to text.to_string(), which is "set ".
    // (Note: in Python child text was "set ", trimmed was "set", result was "set" or "set ").
    // In Rust driver.swap_negation("set ") -> "set ".
    assert!(result.starts_with("set"));
}

#[test]
fn test_multiline_pem_certificates_fold_inside_edit_parent() {
    let raw = r#"#config-version=FGT60F-7.2.5-FW-build1517:opmode=0:vdom=0:user=admin
config vpn certificate local
    edit "Lab_Cert_1"
        set certificate "-----BEGIN CERTIFICATE-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
-----END CERTIFICATE-----
"
        set private-key "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
-----END PRIVATE KEY-----
"
    next
    edit "Lab_Cert_2"
        set certificate "-----BEGIN CERTIFICATE-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
-----END CERTIFICATE-----
"
    next
end
"#;

    let tree = Tree::from_str(Platform::FortinetFortios, raw)
        .expect("multi-line PEM certificates must parse without DuplicateChildError");

    let cert_section = tree.arena[tree.root]
        .children
        .get("config vpn certificate local")
        .expect("config vpn certificate local exists");
    let cert1 = tree.arena[cert_section]
        .children
        .get("edit \"Lab_Cert_1\"")
        .expect("edit Lab_Cert_1 exists");
    let cert2 = tree.arena[cert_section]
        .children
        .get("edit \"Lab_Cert_2\"")
        .expect("edit Lab_Cert_2 exists");

    assert_eq!(tree.arena[cert1].children.len(), 2);
    assert_eq!(tree.arena[cert2].children.len(), 1);
    assert!(tree.arena[cert1].children.iter().any(|id| {
        tree.arena[id]
            .text
            .starts_with("set certificate \"-----BEGIN CERTIFICATE-----\\n")
    }));
    // Continuation lines must not leak to root.
    assert!(tree.arena[tree.root].children.get("\"").is_none());
    assert!(
        tree.arena[tree.root]
            .children
            .get("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            .is_none()
    );
}

#[test]
fn test_multiline_html_buffer_and_comments_preserve_quotes_and_embedded_terminators() {
    let raw = r#"# header comment with "unmatched quote should not start multiline mode
config system replacemsg http "blocked-page"
    set buffer "<html>
<head>
<style>
#header { color: #000; }
</style>
</head>
<body>
<div class=\"box\">
blocked
</div>
<div class=\"footer\">

</div>
</body>
</html>"
    set header http
    set format html
end
config firewall address
    edit "lab-net"
        set subnet 192.0.2.0 255.255.255.0
        set comment "line1
next
end
line2"
    next
end
"#;

    let tree = Tree::from_str(Platform::FortinetFortios, raw)
        .expect("multi-line HTML buffer and comment must parse cleanly");

    let replacemsg = tree.arena[tree.root]
        .children
        .get("config system replacemsg http \"blocked-page\"")
        .expect("replacemsg section exists");
    assert_eq!(tree.arena[replacemsg].children.len(), 3);
    assert!(tree.arena[replacemsg].children.iter().any(|id| {
        let text = tree.arena[id].text.as_ref();
        text.starts_with("set buffer \"<html>\\n")
            && text.contains("#header { color: #000; }")
            && text.contains("<div class=\\\"box\\\">")
            && text.ends_with("</html>\"")
    }));

    let addr = tree.arena[tree.root]
        .children
        .get("config firewall address")
        .expect("firewall address section exists");
    let lab_net = tree.arena[addr]
        .children
        .get("edit \"lab-net\"")
        .expect("edit lab-net exists");
    assert!(
        tree.arena[lab_net]
            .children
            .get("set comment \"line1\\nnext\\nend\\nline2\"")
            .is_some()
    );
}

#[test]
fn test_nested_config_edit_next_end_blocks_at_arbitrary_depth() {
    let raw = r#"config system virtual-switch
    edit "lan"
        set physical-switch "sw0"
        config port
            edit "port10"
            next
            edit "port11"
            next
            edit "port12"
            next
        end
    next
    edit "dmz"
        set physical-switch "sw0"
        config port
            edit "port13"
            next
            edit "port14"
            next
        end
    next
end
"#;

    let tree = Tree::from_str(Platform::FortinetFortios, raw)
        .expect("nested config/edit/next/end blocks must parse without DuplicateChildError");

    let vswitch = tree.arena[tree.root]
        .children
        .get("config system virtual-switch")
        .expect("virtual-switch section exists");
    let lan = tree.arena[vswitch]
        .children
        .get("edit \"lan\"")
        .expect("edit lan exists");
    let port = tree.arena[lan]
        .children
        .get("config port")
        .expect("nested config port exists");

    assert!(tree.arena[port].children.get("edit \"port10\"").is_some());
    assert!(tree.arena[port].children.get("edit \"port11\"").is_some());
    assert!(tree.arena[port].children.get("edit \"port12\"").is_some());

    // Fast-load path (used by HConfig.from_lines) must also handle nested blocks cleanly.
    let lines: Vec<&str> = raw.lines().collect();
    let fast_tree = parse_fast(
        Driver::for_platform(Platform::FortinetFortios),
        &lines,
        true,
    )
    .expect("parse_fast must handle nested next/end cleanly");
    assert_eq!(tree.dump_simple(false), fast_tree.dump_simple(false));
}

#[test]
fn test_deeply_nested_five_level_vdom_config_blocks() {
    let raw = r#"config vdom
    edit "vdom-a"
        config system virtual-switch
            edit "sw-lan"
                config port
                    edit "port1"
                        set status up
                    next
                    edit "port2"
                        set status down
                    next
                end
            next
        end
    next
end
"#;

    let tree = Tree::from_str(Platform::FortinetFortios, raw)
        .expect("5-level nested VDOM config must parse cleanly");

    let vdom = tree.arena[tree.root].children.get("config vdom").unwrap();
    let vdom_a = tree.arena[vdom].children.get("edit \"vdom-a\"").unwrap();
    let vswitch = tree.arena[vdom_a]
        .children
        .get("config system virtual-switch")
        .unwrap();
    let sw_lan = tree.arena[vswitch].children.get("edit \"sw-lan\"").unwrap();
    let port = tree.arena[sw_lan].children.get("config port").unwrap();
    assert!(tree.arena[port].children.get("edit \"port1\"").is_some());
    assert!(tree.arena[port].children.get("edit \"port2\"").is_some());
}

#[test]
fn test_multi_vdom_repeated_config_sections_parse_without_duplicate_error() {
    // Realistic FortiGate multi-VDOM `show full-configuration` repeats `config vdom`,
    // `config system settings`, `config system object-tagging`, and `config system global`.
    let raw = r#"#config-version=FGT60F-7.2.5-FW-build1517:opmode=0:vdom=1:user=admin
#global_vdom=1
config vdom
edit root
next
edit vdom-a
next
end
config global
config system global
    set hostname "lab-fgt-01"
    set vdom-mode multi-vdom
end
config system object-tagging
    edit "global-tag"
    next
end
end
config vdom
edit root
config system settings
    set opmode nat
end
config system object-tagging
    edit "root-tag"
    next
end
config system interface
    edit "port1"
        set vdom "root"
        set ip 192.0.2.1 255.255.255.0
    next
end
end
config vdom
edit vdom-a
config system settings
    set opmode nat
end
config system object-tagging
    edit "vdom-a-tag"
    next
end
config system interface
    edit "port2"
        set vdom "vdom-a"
        set ip 198.51.100.1 255.255.255.0
    next
end
end
"#;

    let tree = Tree::from_str(Platform::FortinetFortios, raw)
        .expect("multi-VDOM show full-configuration must parse without DuplicateChildError");

    let vdom_count = tree.arena[tree.root]
        .children
        .iter()
        .filter(|&id| tree.arena[id].text.as_ref() == "config vdom")
        .count();
    assert_eq!(vdom_count, 3);

    // Also test indented multi-VDOM with repeated sections under an edit block.
    let indented = r#"config vdom
    edit "root"
        config system object-tagging
            edit "tag-1"
            next
        end
        config system object-tagging
            edit "tag-2"
            next
        end
    next
end
config vdom
    edit "vdom-b"
        config system settings
            set opmode nat
        end
    next
end
"#;
    let indented_tree = Tree::from_str(Platform::FortinetFortios, indented)
        .expect("indented multi-VDOM with repeated sub-sections must parse cleanly");
    assert_eq!(indented_tree.arena[indented_tree.root].children.len(), 2);
}

#[test]
fn test_remediation_and_sectional_exiting_preserved_with_multiline_values() {
    let running_raw = r#"config vpn certificate local
  edit "Lab_Cert"
    set certificate "-----BEGIN CERTIFICATE-----
OLD_LINE_1
OLD_LINE_2
-----END CERTIFICATE-----
"
    set comments "old line 1
old line 2"
  next
end
"#;
    let intended_raw = r#"config vpn certificate local
  edit "Lab_Cert"
    set certificate "-----BEGIN CERTIFICATE-----
NEW_LINE_1
NEW_LINE_2
-----END CERTIFICATE-----
"
  next
end
"#;

    let running = Tree::from_str(Platform::FortinetFortios, running_raw).unwrap();
    let intended = Tree::from_str(Platform::FortinetFortios, intended_raw).unwrap();
    let remediation = running.config_to_get_to(&intended).unwrap();

    assert_eq!(
        remediation.dump_simple(true),
        vec![
            "config vpn certificate local",
            "  edit \"Lab_Cert\"",
            "    unset comments",
            "    set certificate \"-----BEGIN CERTIFICATE-----\\nNEW_LINE_1\\nNEW_LINE_2\\n-----END CERTIFICATE-----\\n\"",
            "    next",
            "  end",
        ]
    );

    let empty = Tree::for_platform(Platform::FortinetFortios);
    let future = empty.future(&intended, false).unwrap();
    assert_eq!(intended.unified_diff(&future), Vec::<String>::new());
}
