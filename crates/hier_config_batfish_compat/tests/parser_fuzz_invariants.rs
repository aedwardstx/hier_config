//! Structure-aware deterministic parser & codec fuzzing suite.
//!
//! Mutates seed vendor configurations across Cisco IOS, Arista EOS, Cisco NX-OS,
//! Cisco IOS-XR, Juniper Junos, Fortinet `FortiOS`, `VyOS`, and Linux network configs
//! using a deterministic PRNG to assert:
//!
//! 1. **Panic-freedom** across malformed, truncated, over-indented, and adversarial inputs.
//! 2. **Strict determinism** (`lower(parse(x)) == lower(parse(x))`).
//! 3. **Bounded execution** with zero infinite loops or stack overflows.

#![forbid(unsafe_code)]

use hier_config_codecs::{lower_tree, parse_linux_network_config};
use hier_config_core::{Platform, Tree};

/// Deterministic xorshift64* PRNG so fuzz failures are 100% reproducible.
struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    const fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        usize::try_from(self.next_u64() % (upper as u64)).unwrap_or(0)
    }
}

const ADVERSARIAL_TOKENS: &[&str] = &[
    "999.999.999.999/99",
    "::::/999",
    "4294967296",
    "-1",
    "0.0.0.0/0",
    "permit",
    "deny",
    "shutdown",
    "no",
    "vrf",
    "router bgp 65001",
    "interface Ethernet99999/99999.4095",
    "set security policies from-zone A to-zone B policy P then permit",
    "ip rule add pref 999999 fwmark 0xffffffff lookup 999999",
    "tc filter add dev eth0 ingress protocol ip flower dst_ip 192.0.2.0/24 action drop",
    "\"unterminated quote",
    "!@#$%^&*(){}[]",
    "日本語_utf8_token",
];

fn mutate_config(seed_text: &str, rng: &mut Rng) -> String {
    let mut lines: Vec<String> = seed_text.lines().map(ToOwned::to_owned).collect();
    if lines.is_empty() {
        lines.push("hostname fuzz".to_string());
    }

    let ops = 1 + rng.gen_range(6);
    for _ in 0..ops {
        match rng.gen_range(7) {
            // 0: Delete a random line
            0 if lines.len() > 1 => {
                let idx = rng.gen_range(lines.len());
                lines.remove(idx);
            }
            // 1: Duplicate a random line with slight variation
            1 => {
                let idx = rng.gen_range(lines.len());
                let dup = format!("{} {}", lines[idx], rng.gen_range(100));
                lines.insert(idx, dup);
            }
            // 2: Alter leading indentation
            2 => {
                let idx = rng.gen_range(lines.len());
                let spaces = " ".repeat(rng.gen_range(8));
                lines[idx] = format!("{spaces}{}", lines[idx].trim_start());
            }
            // 3: Truncate a line mid-token
            3 => {
                let idx = rng.gen_range(lines.len());
                let chars: Vec<char> = lines[idx].chars().collect();
                if chars.len() > 2 {
                    let cut = rng.gen_range(chars.len());
                    lines[idx] = chars[..cut].iter().collect();
                }
            }
            // 4: Splice an adversarial token into a line
            4 => {
                let idx = rng.gen_range(lines.len());
                let tok = ADVERSARIAL_TOKENS[rng.gen_range(ADVERSARIAL_TOKENS.len())];
                lines[idx] = format!("{} {tok}", lines[idx]);
            }
            // 5: Insert a brand-new adversarial line
            5 => {
                let idx = rng.gen_range(lines.len() + 1);
                let spaces = " ".repeat(rng.gen_range(4));
                let tok = ADVERSARIAL_TOKENS[rng.gen_range(ADVERSARIAL_TOKENS.len())];
                lines.insert(idx, format!("{spaces}{tok}"));
            }
            // 6: Swap two lines
            _ if lines.len() >= 2 => {
                let a = rng.gen_range(lines.len());
                let b = rng.gen_range(lines.len());
                lines.swap(a, b);
            }
            _ => {}
        }
    }

    lines.join("\n")
}

const VENDOR_SEEDS: &[(Platform, &str)] = &[
    (
        Platform::CiscoIos,
        concat!(
            "hostname ios-seed\n",
            "vrf definition BLUE\n",
            " address-family ipv4\n",
            "interface GigabitEthernet0/0\n",
            " ip address 192.0.2.1 255.255.255.252\n",
            " ip access-group IN_ACL in\n",
            " no shutdown\n",
            "ip access-list extended IN_ACL\n",
            " permit tcp 192.0.2.0 0.0.0.255 any eq 443\n",
            " deny ip any any\n",
            "router bgp 65001\n",
            " neighbor 192.0.2.2 remote-as 65002\n",
            "router ospf 1\n",
            " network 192.0.2.0 0.0.0.3 area 0\n",
        ),
    ),
    (
        Platform::AristaEos,
        concat!(
            "hostname eos-seed\n",
            "vlan 100\n",
            "interface Ethernet1\n",
            " no switchport\n",
            " ip address 198.51.100.1/30\n",
            "router bgp 65100\n",
            " router-id 198.51.100.1\n",
            " neighbor 198.51.100.2 remote-as 65200\n",
        ),
    ),
    (
        Platform::CiscoNxos,
        concat!(
            "hostname nxos-seed\n",
            "feature bgp\n",
            "feature ospf\n",
            "interface Ethernet1/1\n",
            " no switchport\n",
            " ip address 203.0.113.1/30\n",
            " no shutdown\n",
        ),
    ),
    (
        Platform::CiscoXr,
        concat!(
            "hostname xr-seed\n",
            "interface GigabitEthernet0/0/0/0\n",
            " ipv4 address 192.0.2.5/30\n",
            "!\n",
            "router static\n",
            " address-family ipv4 unicast\n",
            "  203.0.113.0/24 192.0.2.6\n",
            " !\n",
            "!\n",
        ),
    ),
    (
        Platform::JuniperJunos,
        concat!(
            "set system host-name junos-seed\n",
            "set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.9/30\n",
            "set routing-options static route 203.0.113.0/24 next-hop 192.0.2.10\n",
            "set firewall family inet filter PROTECT term allow from protocol tcp\n",
            "set firewall family inet filter PROTECT term allow then accept\n",
        ),
    ),
    (
        Platform::FortinetFortios,
        concat!(
            "config system global\n",
            " set hostname fgt-seed\n",
            "end\n",
            "config system interface\n",
            " edit port1\n",
            "  set ip 192.0.2.13 255.255.255.252\n",
            " next\n",
            "end\n",
        ),
    ),
    (
        Platform::Vyos,
        concat!(
            "set system host-name vyos-seed\n",
            "set interfaces ethernet eth0 address 192.0.2.17/30\n",
            "set protocols static route 203.0.113.0/24 next-hop 192.0.2.18\n",
        ),
    ),
    (
        Platform::HpProcurve,
        concat!(
            "hostname \"procurve-seed\"\n",
            "ip routing\n",
            "spanning-tree\n",
            "vlan 10\n",
            "  name \"USERS\"\n",
            "  ip address 192.0.2.21 255.255.255.252\n",
            "  untagged 1-2\n",
            "interface 3\n",
            "  name \"Uplink\"\n",
            "  tagged vlan 10\n",
            "ip route 203.0.113.0 255.255.255.0 192.0.2.22\n",
        ),
    ),
];

#[test]
fn structure_aware_fuzz_all_deep_vendor_codecs_panic_free_and_deterministic() {
    let mut rng = Rng::new(0x5EED_CAFE_BEEF_1234);
    let iterations_per_platform = 64;

    for &(platform, seed_cfg) in VENDOR_SEEDS {
        for _ in 0..iterations_per_platform {
            let mutated = mutate_config(seed_cfg, &mut rng);

            let first = Tree::from_str(platform, &mutated).map(|t| lower_tree(&t));
            let second = Tree::from_str(platform, &mutated).map(|t| lower_tree(&t));

            match (first, second) {
                (Ok(Ok(a)), Ok(Ok(b))) => {
                    assert_eq!(
                        a.model, b.model,
                        "non-deterministic model lowering for {platform:?}"
                    );
                    assert_eq!(
                        a.residual.leaf_lineages(),
                        b.residual.leaf_lineages(),
                        "non-deterministic residual projection for {platform:?}"
                    );
                }
                (Ok(Err(e1)), Ok(Err(e2))) => {
                    assert_eq!(e1.to_string(), e2.to_string());
                }
                (Err(e1), Err(e2)) => {
                    assert_eq!(e1.to_string(), e2.to_string());
                }
                _ => panic!("non-deterministic parse/lower outcome for {platform:?}"),
            }
        }
    }
}

#[test]
fn structure_aware_fuzz_linux_network_codec_panic_free_and_deterministic() {
    let linux_seed = concat!(
        "ip addr add 192.0.2.1/24 dev eth0\n",
        "ip route add 203.0.113.0/24 via 192.0.2.2 dev eth0\n",
        "ip rule add pref 100 from 192.0.2.0/24 lookup 100\n",
        "tc qdisc add dev eth0 root handle 1: htb default 10\n",
        "tc class add dev eth0 parent 1: classid 1:10 htb rate 100mbit\n",
        "tc filter add dev eth0 protocol ip parent 1: flower dst_ip 203.0.113.0/24 classid 1:10\n",
    );

    let mut rng = Rng::new(0x1122_3344_5566_7788);
    for _ in 0..128 {
        let mutated = mutate_config(linux_seed, &mut rng);
        let a = parse_linux_network_config(&mutated);
        let b = parse_linux_network_config(&mutated);
        match (a, b) {
            (Ok(cfg_a), Ok(cfg_b)) => {
                assert_eq!(cfg_a, cfg_b, "non-deterministic Linux lowering");
            }
            (Err(e1), Err(e2)) => {
                assert_eq!(e1.to_string(), e2.to_string());
            }
            _ => panic!("non-deterministic Linux parse result"),
        }
    }
}
