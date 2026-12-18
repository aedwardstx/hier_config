# 14-Platform Full-Box Golden Configuration Corpus

This directory contains one realistic, sanitized, secret-free full-box
production configuration for every built-in `Platform` variant in `hier_config`:

1. `cisco_ios.conf` (`Platform::CiscoIos`)
2. `cisco_xr.conf` (`Platform::CiscoXr`)
3. `cisco_nxos.conf` (`Platform::CiscoNxos`)
4. `arista_eos.conf` (`Platform::AristaEos`)
5. `juniper_junos.conf` (`Platform::JuniperJunos`)
6. `aruba_aoscx.conf` (`Platform::ArubaAoscx`)
7. `fortinet_fortios.conf` (`Platform::FortinetFortios`)
8. `generic.conf` (`Platform::Generic`)
9. `hp_comware5.conf` (`Platform::HpComware5`)
10. `hp_procurve.conf` (`Platform::HpProcurve`)
11. `huawei_vrp.conf` (`Platform::HuaweiVrp`)
12. `nokia_srl.conf` (`Platform::NokiaSrl`)
13. `ruckus_fastiron.conf` (`Platform::RuckusFastiron`)
14. `vyos.conf` (`Platform::Vyos`)

Each file combines Ring 1a (forwarding: VRFs, interfaces, routing, ACLs),
Ring 1b (management: identity, NTP, DNS, AAA, SSH/VTY, APIs, syslog, SNMPv3,
NetFlow/IPFIX/sFlow, CoPP), Ring 2 (platform hardware/daemon/feature extensions),
and at most `< 5%` Ring 3 residual lines.

All credentials, keys, and password hashes are synthetic placeholders
(`SYNTHETIC_*`). Enforced by
`crates/hier_config_codecs/tests/integration/golden_full_box_coverage.rs`
with a strict `>= 95%` modeled-line floor and zero remediation diff on re-render.
