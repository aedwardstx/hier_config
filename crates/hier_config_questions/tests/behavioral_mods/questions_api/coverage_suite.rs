use super::*;

// ============================================================================
// Coverage Tests: sandbox.rs, discovery.rs, index_sidecar.rs, skeleton.rs,
// cache.rs, and lazy_snapshot.rs
// ============================================================================

struct CovTempDir {
    path: std::path::PathBuf,
}

impl CovTempDir {
    fn new(tag: &str) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("hc_q_behav_cov_{tag}_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for CovTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn sandbox_and_discovery_comprehensive_coverage() {
    use hier_config_questions_core::{
        discovery::DetectedSourceKind, discovery::InventoryDeviceSpec,
        discovery::InventoryRuleSpec, discovery::InventorySpec, discovery::StandaloneCodecKind,
        discovery::classify_source_from_sniff, discovery::compute_device_names,
        discovery::discover_config_dir, discovery::glob_matches_ci,
        discovery::hydrate_device_source_arc, discovery::is_known_non_config_file,
        discovery::parse_inventory_platform, discovery::platform_canonical_name,
    };
    use hier_config_questions_core::{
        sandbox::DirCycleTracker, sandbox::MAX_CONFIG_FILE_BYTES, sandbox::SandboxError,
        sandbox::check_file_size_limit, sandbox::read_sandboxed_file_to_string,
        sandbox::resolve_allowed_directory, sandbox::resolve_sandboxed_entry,
        sandbox::resolve_sandboxed_path, sandbox::validate_relative_path,
    };
    use std::path::Path;

    let tmp = CovTempDir::new("sandbox_disc");
    let root = tmp.path().join("repo");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(root.join("site-a/leaf1")).expect("create site-a");
    std::fs::create_dir_all(root.join("site-b/leaf1")).expect("create site-b");
    std::fs::create_dir_all(&outside).expect("create outside");

    let sample_ios =
        "!\nhostname ios-r1\ninterface Ethernet0\n ip address 10.1.1.1 255.255.255.252\n!\n";
    std::fs::write(root.join("site-a/leaf1/running-config"), sample_ios).expect("write ios");
    std::fs::write(
        root.join("site-b/leaf1/running-config"),
        "hostname eos-sw1\n!\ninterface Ethernet1\n ip address 10.2.2.1/30\n!\nmanagement api http-commands\n no shutdown\n",
    )
    .expect("write eos");
    std::fs::write(
        root.join("junos1.set"),
        "set system host-name junos1\nset interfaces ge-0/0/0 unit 0 family inet address 10.3.3.1/30\n",
    )
    .expect("write junos");
    std::fs::write(
        root.join("oc1.json"),
        r#"{"system":{"hostname":"oc1"},"interfaces":{}}"#,
    )
    .expect("write json");
    std::fs::write(root.join("README.md"), "# ignore me\n").expect("write readme");
    std::fs::write(root.join("bad_utf8.cfg"), [0xFF_u8, 0xFE, 0x00, 0x01]).expect("write bin");
    std::fs::write(outside.join("secret.cfg"), "hostname secret\n").expect("write outside");

    let canon_root = std::fs::canonicalize(&root).expect("canon root");

    // 1. sandbox::validate_relative_path
    assert!(validate_relative_path(Path::new("site-a/leaf1/running-config")).is_ok());
    assert!(matches!(
        validate_relative_path(Path::new("")),
        Err(SandboxError::BadRequest(_))
    ));
    assert!(matches!(
        validate_relative_path(Path::new("a\0b")),
        Err(SandboxError::PathSandboxViolation(_))
    ));
    assert!(matches!(
        validate_relative_path(Path::new("/etc/passwd")),
        Err(SandboxError::PathSandboxViolation(_))
    ));
    assert!(matches!(
        validate_relative_path(Path::new("../outside/secret.cfg")),
        Err(SandboxError::PathSandboxViolation(_))
    ));

    // 2. sandbox::resolve_sandboxed_path
    assert!(resolve_sandboxed_path(&root, Path::new("junos1.set")).is_ok());
    assert!(matches!(
        resolve_sandboxed_path(&tmp.path().join("no_such_root"), Path::new("a.cfg")),
        Err(SandboxError::NotFound(_))
    ));
    assert!(matches!(
        resolve_sandboxed_path(&root, Path::new("no_such_file.cfg")),
        Err(SandboxError::NotFound(_))
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let escape_link = root.join("escape.cfg");
        symlink(outside.join("secret.cfg"), &escape_link).expect("create escape symlink");
        let intra_link = root.join("intra.set");
        symlink(root.join("junos1.set"), &intra_link).expect("create intra symlink");
        let dangling_link = root.join("dangling.cfg");
        symlink(root.join("does_not_exist.cfg"), &dangling_link).expect("create dangling");
        let loop_link = root.join("site-a/loop_dir");
        symlink(&root, &loop_link).expect("create cyclic dir symlink");

        assert!(matches!(
            resolve_sandboxed_path(&root, Path::new("escape.cfg")),
            Err(SandboxError::PathSandboxViolation(_))
        ));
        assert!(resolve_sandboxed_entry(&canon_root, &intra_link, true).is_ok());
        assert!(matches!(
            resolve_sandboxed_entry(&canon_root, &escape_link, true),
            Err(SandboxError::PathSandboxViolation(_))
        ));
        assert!(matches!(
            resolve_sandboxed_entry(&canon_root, &dangling_link, true),
            Err(SandboxError::NotFound(_))
        ));
        assert!(matches!(
            read_sandboxed_file_to_string(&canon_root, &escape_link, MAX_CONFIG_FILE_BYTES),
            Err(SandboxError::PathSandboxViolation(_))
        ));
    }

    // 3. sandbox::resolve_allowed_directory
    let allowed = std::slice::from_ref(&root);
    assert!(matches!(
        resolve_allowed_directory(allowed, ""),
        Err(SandboxError::BadRequest(_))
    ));
    assert!(matches!(
        resolve_allowed_directory(allowed, "bad\0path"),
        Err(SandboxError::PathSandboxViolation(_))
    ));
    assert!(matches!(
        resolve_allowed_directory(&[], "site-a"),
        Err(SandboxError::PathSandboxViolation(_))
    ));
    assert!(matches!(
        resolve_allowed_directory(&[tmp.path().join("missing_root")], "site-a"),
        Err(SandboxError::PathSandboxViolation(_))
    ));
    assert!(matches!(
        resolve_allowed_directory(allowed, "../outside"),
        Err(SandboxError::PathSandboxViolation(_))
    ));
    assert!(resolve_allowed_directory(allowed, "site-a").is_ok());
    assert!(resolve_allowed_directory(allowed, &root.join("site-a").to_string_lossy()).is_ok());
    assert!(matches!(
        resolve_allowed_directory(allowed, &outside.to_string_lossy()),
        Err(SandboxError::PathSandboxViolation(_))
    ));
    assert!(matches!(
        resolve_allowed_directory(allowed, "junos1.set"),
        Err(SandboxError::BadRequest(_))
    ));
    assert!(matches!(
        resolve_allowed_directory(allowed, "no_such_subdir"),
        Err(SandboxError::NotFound(_))
    ));

    // 4. sandbox::resolve_sandboxed_entry (non-symlink), check_file_size_limit, read_sandboxed_file_to_string
    assert!(resolve_sandboxed_entry(&canon_root, &canon_root.join("junos1.set"), false).is_ok());
    assert!(matches!(
        resolve_sandboxed_entry(&canon_root, &outside.join("secret.cfg"), false),
        Err(SandboxError::PathSandboxViolation(_))
    ));
    assert!(matches!(
        resolve_sandboxed_entry(&canon_root, Path::new("a\0b"), false),
        Err(SandboxError::PathSandboxViolation(_))
    ));
    assert!(check_file_size_limit(&root.join("junos1.set"), MAX_CONFIG_FILE_BYTES).is_ok());
    assert!(matches!(
        check_file_size_limit(&root.join("junos1.set"), 5),
        Err(SandboxError::FileTooLarge { .. })
    ));
    assert!(matches!(
        check_file_size_limit(&root, MAX_CONFIG_FILE_BYTES),
        Err(SandboxError::BadRequest(_))
    ));
    assert!(matches!(
        check_file_size_limit(&root.join("missing.cfg"), MAX_CONFIG_FILE_BYTES),
        Err(SandboxError::NotFound(_))
    ));
    assert!(read_sandboxed_file_to_string(&canon_root, &root.join("junos1.set"), 1024).is_ok());
    assert!(matches!(
        read_sandboxed_file_to_string(&canon_root, &root.join("bad_utf8.cfg"), 1024),
        Err(SandboxError::Io(_))
    ));

    // 5. DirCycleTracker + SandboxError Display & From conversion
    let mut tracker = DirCycleTracker::new();
    assert!(tracker.try_visit(&canon_root));
    assert!(!tracker.try_visit(&canon_root));
    assert_eq!(tracker.visited_count(), 1);
    for err in [
        SandboxError::PathSandboxViolation("v".into()),
        SandboxError::NotFound("n".into()),
        SandboxError::BadRequest("b".into()),
        SandboxError::FileTooLarge {
            path: root.join("x"),
            size: 20,
            limit: 10,
        },
        SandboxError::Io("io".into()),
    ] {
        assert!(!err.to_string().is_empty());
        let qerr: hier_config_questions_core::QuestionError = err.into();
        assert!(!qerr.to_string().is_empty());
    }

    // 6. discovery: parse_inventory_platform, platform_canonical_name, glob_matches_ci
    for (alias, expected) in [
        ("CISCO_IOSXE", Platform::CiscoIos),
        ("eos", Platform::AristaEos),
        ("NXOS", Platform::CiscoNxos),
        ("IOSXR", Platform::CiscoXr),
        ("JUNOS", Platform::JuniperJunos),
        ("FORTIGATE", Platform::FortinetFortios),
        ("PROCURVE", Platform::HpProcurve),
        ("AOSCX", Platform::ArubaAoscx),
        ("COMWARE", Platform::HpComware5),
        ("VRP", Platform::HuaweiVrp),
        ("SRLINUX", Platform::NokiaSrl),
        ("FASTIRON", Platform::RuckusFastiron),
        ("VYOS", Platform::Vyos),
    ] {
        assert_eq!(parse_inventory_platform(alias), Some(expected));
        assert!(!platform_canonical_name(expected).is_empty());
    }
    assert_eq!(parse_inventory_platform("GENERIC"), Some(Platform::Generic));
    assert_eq!(platform_canonical_name(Platform::Generic), "GENERIC");
    assert_eq!(parse_inventory_platform("NOT_A_PLATFORM"), None);

    assert!(glob_matches_ci("site-a/*", "SITE-A/leaf1"));
    assert!(glob_matches_ci("r?-edge*", "R1-EDGE-01"));
    assert!(!glob_matches_ci("r?-core", "r1-edge"));

    // 7. discovery: InventorySpec write/load/resolve
    let mut inv = InventorySpec {
        default_platform: Some("CISCO_IOS".to_string()),
        ..InventorySpec::default()
    };
    inv.devices.insert(
        "ExactDev".to_string(),
        InventoryDeviceSpec {
            platform: "ARISTA_EOS".to_string(),
            site: Some("dc1".to_string()),
            role: Some("leaf".to_string()),
            confidence: Some("user".to_string()),
            residual_ratio: Some(0.01),
            reason: Some("pinned".to_string()),
        },
    );
    inv.rules.push(InventoryRuleSpec {
        pattern: "junos*".to_string(),
        platform: "JUNIPER_JUNOS".to_string(),
        site: Some("wan".to_string()),
        role: Some("edge".to_string()),
    });
    let inv_path = root.join("inventory.json");
    inv.write_to_file(&inv_path).expect("write inventory");
    let loaded_inv = InventorySpec::load_sidecar(&root).expect("load sidecar");
    assert_eq!(
        loaded_inv.resolve("ExactDev").expect("exact").platform,
        Platform::AristaEos
    );
    assert_eq!(
        loaded_inv.resolve("exactdev").expect("ci").platform,
        Platform::AristaEos
    );
    assert_eq!(
        loaded_inv.resolve("junos1").expect("glob").platform,
        Platform::JuniperJunos
    );
    assert_eq!(
        loaded_inv.resolve("other").expect("default").platform,
        Platform::CiscoIos
    );
    assert!(InventorySpec::load_sidecar(&outside).is_none());
    assert!(InventorySpec::from_file(&outside.join("missing.json")).is_err());

    // 8. discovery: is_known_non_config_file, compute_device_names, classify_source_from_sniff
    assert!(is_known_non_config_file(Path::new("inventory.json")));
    assert!(is_known_non_config_file(Path::new("README.md")));
    assert!(is_known_non_config_file(Path::new(".hier_index")));
    assert!(!is_known_non_config_file(Path::new("router1.cfg")));

    let names = compute_device_names(
        &canon_root,
        &[
            canon_root.join("site-a/leaf1/running-config"),
            canon_root.join("site-b/leaf1/running-config"),
            canon_root.join("junos1.set"),
        ],
    );
    assert_eq!(names.len(), 3);
    assert_ne!(names[0], names[1]);

    assert!(matches!(
        classify_source_from_sniff(Path::new("a.json"), r#"{"system":{"hostname":"x"}}"#),
        Some(DetectedSourceKind::StructuredJson)
    ));
    assert!(matches!(
        classify_source_from_sniff(Path::new("asa.cfg"), "ASA Version 9.16\nhostname fw1\n"),
        Some(DetectedSourceKind::StandaloneCli(
            StandaloneCodecKind::CiscoAsa
        ))
    ));
    assert!(matches!(
        classify_source_from_sniff(
            Path::new("pan.set"),
            "set deviceconfig system hostname pa1\n"
        ),
        Some(DetectedSourceKind::StandaloneCli(
            StandaloneCodecKind::PaloAlto
        ))
    ));
    assert!(matches!(
        classify_source_from_sniff(
            Path::new("hap.cfg"),
            "global\n  maxconn 4096\nfrontend http_in\n  bind *:80\n  default_backend web_pool\nbackend web_pool\n  server s1 10.0.0.1:80\n"
        ),
        Some(DetectedSourceKind::StandaloneCli(
            StandaloneCodecKind::HaProxy
        ))
    ));
    assert!(classify_source_from_sniff(Path::new("ios.cfg"), sample_ios).is_some());

    // 9. discover_config_dir + hydrate_device_source_arc
    let report = discover_config_dir(&root, Some(&inv)).expect("discover_config_dir");
    assert!(report.sources.len() >= 3);
    for src in report.sources.values() {
        if src.device_name != "bad_utf8" {
            let hydrated = hydrate_device_source_arc(
                src,
                Some(&canon_root),
                hier_config_ir::LoweringOptions::default(),
            );
            assert!(
                hydrated.is_ok(),
                "hydrate {} failed: {hydrated:?}",
                src.device_name
            );
        }
    }
    assert!(discover_config_dir(&tmp.path().join("nope"), None).is_err());
    assert!(discover_config_dir(&root.join("junos1.set"), None).is_err());
}

#[test]
fn index_sidecar_codec_recovery_and_git_delta_coverage() {
    use hier_config_questions_core::{
        DeviceIndexRecord, FleetRoutingSkeleton, HierIndexSidecar, INDEX_HEADER_BYTES, IndexError,
        IndexSourceKind, blake3_file, cache_index_path, codec_fingerprint, git_changed_paths_since,
        git_diff_tree_paths, git_head_oid, git_status_dirty_paths, inventory_blake3_prefix,
        load_sidecar_with_recovery, scan_config_text_skeleton,
    };
    use hier_config_questions_core::{
        discovery::DetectedSourceKind, discovery::InventorySpec, discovery::StandaloneCodecKind,
        discovery::discover_config_dir,
    };
    use std::process::Command;

    let tmp = CovTempDir::new("index_sidecar");
    let repo = tmp.path().join("repo");
    let cache_dir = tmp.path().join("cache");
    std::fs::create_dir_all(&repo).expect("create repo");
    std::fs::create_dir_all(&cache_dir).expect("create cache");

    let cfg_a = "hostname r1\ninterface Ethernet0\n ip address 10.0.12.1 255.255.255.252\nrouter bgp 65001\n neighbor 10.0.12.2 remote-as 65002\n";
    let cfg_b = "hostname r2\ninterface Ethernet0\n ip address 10.0.12.2 255.255.255.252\nrouter bgp 65002\n neighbor 10.0.12.1 remote-as 65001\n";
    std::fs::write(repo.join("r1.cfg"), cfg_a).expect("write r1");
    std::fs::write(repo.join("r2.cfg"), cfg_b).expect("write r2");

    // Exercise IndexSourceKind conversions & labels
    for plat in [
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
    ] {
        let k = IndexSourceKind::from_detected(&DetectedSourceKind::CoreCli(plat)).expect("core");
        assert_eq!(k.into_detected(), DetectedSourceKind::CoreCli(plat));
        assert!(!k.platform_label().is_empty());
    }
    let sk = IndexSourceKind::from_detected(&DetectedSourceKind::StandaloneCli(
        StandaloneCodecKind::PaloAlto,
    ))
    .expect("standalone");
    assert_eq!(sk.platform_label(), "PALO_ALTO");
    let jk = IndexSourceKind::from_detected(&DetectedSourceKind::StructuredJson).expect("json");
    assert_eq!(jk.platform_label(), "OPENCONFIG_JSON");
    assert!(
        IndexSourceKind::from_detected(&DetectedSourceKind::InlineCli {
            platform: Platform::CiscoIos,
            text: std::sync::Arc::from(""),
        })
        .is_none()
    );

    // Build catalog & sidecar
    let disc = discover_config_dir(&repo, None).expect("discover");
    let skel = FleetRoutingSkeleton::build(&disc.sources, &BTreeMap::new(), &[], None);
    let mut records = Vec::new();
    for src in disc.sources.values() {
        let raw_path = src.path.as_ref().expect("disk path");
        let raw_text = std::fs::read_to_string(raw_path).expect("read cfg");
        records.push(DeviceIndexRecord {
            device_name: src.device_name.clone(),
            rel_path: src.rel_path.clone(),
            site: src.site.clone(),
            role: src.role.clone(),
            kind: IndexSourceKind::from_detected(&src.kind).expect("disk kind"),
            inventory_pinned: src.inventory_pinned,
            byte_len: src.byte_len,
            mtime_secs: src.mtime_secs,
            mtime_nanos: src.mtime_nanos,
            raw_blake3: blake3_file(raw_path).expect("blake3_file"),
            skeleton: scan_config_text_skeleton(&raw_text),
        });
    }
    assert!(blake3_file(&repo.join("nonexistent.cfg")).is_err());

    let inv_prefix = inventory_blake3_prefix(None);
    assert_eq!(inv_prefix, [0_u8; 8]);
    let inv = InventorySpec::default();
    assert_ne!(inventory_blake3_prefix(Some(&inv)), [0_u8; 8]);
    assert_eq!(codec_fingerprint().len(), 16);

    let sidecar = HierIndexSidecar::from_catalog(records, &skel, None, None);
    let reassembled = sidecar.to_fleet_skeleton(None);
    assert_eq!(reassembled.devices.len(), 2);

    // Encode / decode round-trip
    let encoded = sidecar.to_bytes();
    let decoded = HierIndexSidecar::from_bytes(&encoded).expect("decode sidecar");
    assert_eq!(decoded.devices.len(), 2);
    let canon_repo = std::fs::canonicalize(&repo).expect("canon repo");
    assert_eq!(
        decoded.devices[0].to_lazy_source(&canon_repo).device_name,
        "r1"
    );

    // Atomic write & recovery loader
    let sidecar_path = cache_index_path(&cache_dir, &canon_repo);
    assert!(
        load_sidecar_with_recovery(&sidecar_path, inv_prefix)
            .sidecar
            .is_none()
    );
    sidecar.write_atomic(&sidecar_path).expect("write_atomic");
    let ok_outcome = load_sidecar_with_recovery(&sidecar_path, inv_prefix);
    assert!(ok_outcome.sidecar.is_some());
    assert!(ok_outcome.warning.is_none());

    // Inventory mismatch warning
    let inv_mismatch = load_sidecar_with_recovery(&sidecar_path, [1_u8; 8]);
    assert!(inv_mismatch.sidecar.is_none());
    assert_eq!(
        inv_mismatch.warning.expect("warn").code,
        "inventory_mismatch"
    );

    // Bit-flip -> integrity_check_failed
    let mut flipped = encoded.clone();
    flipped[INDEX_HEADER_BYTES + 2] ^= 0x5A;
    std::fs::write(&sidecar_path, &flipped).expect("write flipped");
    let flip_out = load_sidecar_with_recovery(&sidecar_path, inv_prefix);
    assert_eq!(
        flip_out.warning.expect("warn").code,
        "integrity_check_failed"
    );

    // Corrupt magic -> invalid_magic (re-hash trailer not needed because magic checked first or after MAC)
    let mut bad_magic = encoded.clone();
    bad_magic[0..8].copy_from_slice(b"BADMAGIC");
    let mac = hier_config_simd::blake3_hash(&bad_magic[..bad_magic.len() - 32]);
    let len = bad_magic.len();
    bad_magic[len - 32..].copy_from_slice(&mac);
    assert_eq!(
        HierIndexSidecar::from_bytes(&bad_magic).unwrap_err(),
        IndexError::InvalidMagic
    );

    // Unsupported schema version
    let mut bad_ver = encoded.clone();
    bad_ver[8..12].copy_from_slice(&99_u32.to_le_bytes());
    let mac2 = hier_config_simd::blake3_hash(&bad_ver[..bad_ver.len() - 32]);
    let len2 = bad_ver.len();
    bad_ver[len2 - 32..].copy_from_slice(&mac2);
    assert_eq!(
        HierIndexSidecar::from_bytes(&bad_ver).unwrap_err(),
        IndexError::UnsupportedSchemaVersion(99)
    );

    // Codec fingerprint mismatch via read_from_file
    let mut bad_fp = sidecar.clone();
    bad_fp.codec_fingerprint = [0xAA; 16];
    bad_fp.write_atomic(&sidecar_path).expect("write bad fp");
    let fp_out = load_sidecar_with_recovery(&sidecar_path, inv_prefix);
    assert_eq!(
        fp_out.warning.expect("warn").code,
        "codec_fingerprint_mismatch"
    );

    // Truncated -> corrupt_format
    assert!(matches!(
        HierIndexSidecar::from_bytes(&encoded[..20]),
        Err(IndexError::CorruptFormat(_))
    ));

    // Unsafe path in sidecar -> UnsafePath
    let mut unsafe_sc = sidecar.clone();
    unsafe_sc.devices[0].rel_path = "../escape.cfg".to_string();
    let unsafe_bytes = unsafe_sc.to_bytes();
    assert!(matches!(
        HierIndexSidecar::from_bytes(&unsafe_bytes),
        Err(IndexError::UnsafePath(_))
    ));

    // Display & code for every IndexError variant
    for err in [
        IndexError::Io("io".into()),
        IndexError::FileTooLarge { size: 2, limit: 1 },
        IndexError::InvalidMagic,
        IndexError::UnsupportedSchemaVersion(2),
        IndexError::CodecFingerprintMismatch,
        IndexError::InventoryMismatch,
        IndexError::IntegrityCheckFailed,
        IndexError::CorruptFormat("c".into()),
        IndexError::UnsafePath("u".into()),
    ] {
        assert!(!err.code().is_empty());
        assert!(!err.to_string().is_empty());
    }

    // Non-git directory returns None
    assert!(git_head_oid(&repo).is_none());

    // Git delta detection on a fresh temporary git repository (if git is installed)
    let git_ok = Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status()
        .is_ok_and(|s| s.success());
    if git_ok {
        let _ = Command::new("git")
            .args(["config", "user.email", "test@example.invalid"])
            .current_dir(&repo)
            .status();
        let _ = Command::new("git")
            .args(["config", "user.name", "Test Bot"])
            .current_dir(&repo)
            .status();
        let _ = Command::new("git")
            .args(["add", "."])
            .current_dir(&repo)
            .status();
        let committed = Command::new("git")
            .args(["commit", "-q", "-m", "init"])
            .current_dir(&repo)
            .status()
            .is_ok_and(|s| s.success());
        if committed {
            let oid1 = git_head_oid(&repo).expect("head oid 1");
            assert!(
                git_status_dirty_paths(&repo)
                    .expect("clean status")
                    .is_empty()
            );
            let clean_delta = git_changed_paths_since(&repo, oid1).expect("clean delta");
            assert!(clean_delta.clean_unchanged);
            assert!(clean_delta.changed_rel_paths.is_empty());

            // Modify r1.cfg -> dirty working tree
            std::fs::write(repo.join("r1.cfg"), format!("{cfg_a}!\n")).expect("modify r1");
            let dirty = git_status_dirty_paths(&repo).expect("dirty status");
            assert!(dirty.iter().any(|p| p.contains("r1.cfg")));
            let dirty_delta = git_changed_paths_since(&repo, oid1).expect("dirty delta");
            assert!(!dirty_delta.clean_unchanged);
            assert!(dirty_delta.changed_rel_paths.contains("r1.cfg"));

            // Commit change and verify git_diff_tree_paths + git_changed_paths_since
            let _ = Command::new("git")
                .args(["add", "r1.cfg"])
                .current_dir(&repo)
                .status();
            let _ = Command::new("git")
                .args(["commit", "-q", "-m", "update r1"])
                .current_dir(&repo)
                .status();
            let oid2 = git_head_oid(&repo).expect("head oid 2");
            assert_ne!(oid1, oid2);
            let diff_paths = git_diff_tree_paths(&repo, &oid1, &oid2).expect("diff tree");
            assert!(diff_paths.iter().any(|p| p.contains("r1.cfg")));
            let post_commit_delta = git_changed_paths_since(&repo, oid1).expect("post commit");
            assert!(!post_commit_delta.clean_unchanged);
            assert!(post_commit_delta.changed_rel_paths.contains("r1.cfg"));
        }
    }
}

#[test]
fn skeleton_multi_vendor_and_batch_planner_coverage() {
    use hier_config_ir::{
        FhrpProtocol, FirstHopRedundancyGroup, IpPrefix, MlagDomain, NatDirection, NatKind,
        NatPool, NatRule, NeutralVrf, PbrEntry, PbrPolicy, SdWanOverlayConfig, SdWanTopologyMode,
        SwitchportMode, TunnelConfig, TunnelMode, VxlanVniConfig,
    };
    use hier_config_questions_core::{
        DemandBatchPlanner, FleetRoutingSkeleton, QuestionDemand, plan_demand_batches,
        scan_config_text_skeleton, skeleton_from_neutral,
    };
    use hier_config_topology::HostEndpoint;
    use std::sync::Arc;

    // 1. Multi-vendor text scanning: IOS, EOS, Junos, NX-OS, XR, FortiOS, pure L2 switch
    let ios_text = "\
hostname ios-pe1
vrf definition CUST_A
 rd 65001:100
 route-target import 65001:100
 route-target export 65001:100
 route-target import 65001:200
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
 ipv6 address 2001:db8::1/128
interface Ethernet0/0
 ip address 10.0.12.1 255.255.255.252
 standby 10 ip 10.0.12.254
 vrrp 20 ip 10.0.12.253
interface Tunnel0
 tunnel source 10.255.0.1
 tunnel destination 10.255.0.2
router bgp 65001
 neighbor 10.0.12.2 remote-as 65002
 neighbor 10.255.0.2 remote-as 65001
router ospf 1
 network 10.0.0.0 0.0.255.255 area 0
ip route 0.0.0.0 0.0.0.0 10.0.12.2
ip nat inside source static 10.10.1.10 198.51.100.10
";
    let eos_text = "\
hostname eos-leaf1
vrf instance CUST_A
mlag configuration
 domain-id MLAG_POD1
 peer-address 10.254.0.2
interface Vxlan1
 vxlan source-interface Loopback0
 vxlan vlan 100 vni 10100
 vxlan vrf CUST_A vni 50001
interface Vlan100
 ip address virtual 10.100.0.1/24
 ip address 10.100.0.2/24
interface Ethernet1
 switchport mode trunk
 switchport trunk allowed vlan 100,200-202
router bgp 65101
 neighbor 10.0.12.1 remote-as 65001
";
    let junos_text = "\
set system host-name junos-gw1
set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.1/30
set interfaces lo0 unit 0 family inet address 10.255.0.2/32
set routing-instances CUST_A instance-type vrf
set routing-instances CUST_A vrf-target target:65001:100
set routing-options static route 0.0.0.0/0 next-hop 10.0.23.2
set protocols bgp group EBGP neighbor 10.0.23.2 peer-as 65003
set security nat destination pool WEB address 10.100.0.10/32
set security nat destination rule-set RS1 rule R1 match destination-address 203.0.113.10/32
";
    let nxos_text = "\
hostname nxos-leaf2
vpc domain 10
 peer-keepalive destination 10.254.0.1
vrf context CUST_A
 address-family ipv4 unicast
  route-target import 65001:100
  route-target export 65001:100
interface nve1
 member vni 10100
 member vni 50001 associate-vrf
interface Ethernet1/1
 switchport mode access
 switchport access vlan 100
interface Vlan100
 ip address 10.100.0.3/24
 hsrp 100
  ip 10.100.0.1
";
    let xr_text = "\
hostname xr-p1
vrf CUST_A
 address-family ipv4 unicast
  import route-target
   65001:100
  export route-target
   65001:100
interface GigabitEthernet0/0/0/0
 ipv4 address 10.0.23.2 255.255.255.252
router bgp 65003
 neighbor 10.0.23.1
  remote-as 65002
router isis CORE
";
    let fortios_text = "\
config system global
 set hostname fgt-edge1
end
config system interface
 edit \"port1\"
  set ip 10.0.34.1 255.255.255.252
 next
end
config firewall vip
 edit \"VIP_WEB\"
  set extip 198.51.100.50
  set mappedip \"10.100.0.50\"
 next
end
config vpn ipsec phase1-interface
 edit \"WAN_TUN\"
  set remote-gw 10.255.0.1
 next
end
config router bgp
 set as 65004
 config neighbor
  edit \"10.0.34.2\"
   set remote-as 65003
  next
 end
end
";
    let l2_only_text = "\
hostname l2-sw1
vlan 100,200
interface GigabitEthernet0/1
 switchport mode trunk
 switchport trunk allowed vlan 100,200
";

    let sk_ios = scan_config_text_skeleton(ios_text);
    let sk_eos = scan_config_text_skeleton(eos_text);
    let sk_junos = scan_config_text_skeleton(junos_text);
    let sk_nxos = scan_config_text_skeleton(nxos_text);
    let sk_xr = scan_config_text_skeleton(xr_text);
    let sk_fgt = scan_config_text_skeleton(fortios_text);
    let sk_l2 = scan_config_text_skeleton(l2_only_text);

    assert!(sk_ios.has_default_route);
    assert!(!sk_ios.vrfs.is_empty());
    assert!(!sk_ios.route_targets_import.is_empty());
    assert!(!sk_ios.vips.is_empty());
    assert!(!sk_eos.vxlan_vnis.is_empty());
    assert!(sk_eos.mlag_domain.is_some());
    assert!(!sk_junos.owned_ips.is_empty());
    assert!(!sk_nxos.vxlan_vnis.is_empty());
    assert!(!sk_xr.owned_ips.is_empty());
    assert!(!sk_fgt.owned_ips.is_empty());
    assert!(!sk_l2.l2_vlans.is_empty());

    // 2. NeutralConfig -> skeleton_from_neutral (rich overlays, VRFs, NAT, PBR, SD-WAN, MLAG, FHRP)
    let mut nc = NeutralConfig::new().with_hostname("neutral-hub");
    let mut vrf = NeutralVrf::new("CUST_A");
    vrf.import_route_targets.insert("65001:100".to_string());
    vrf.export_route_targets.insert("65001:200".to_string());
    nc.vrfs.insert("CUST_A".into(), vrf);
    let mut eth = NeutralInterface::new("Ethernet0")
        .with_ipv4_address("10.0.34.2/30".parse().expect("v4"))
        .with_ipv6_address("2001:db8:34::2/64".parse().expect("v6"));
    eth.protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 1,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 34, 254)),
            virtual_mac: None,
            priority: 110,
            preempt: true,
            auth: None,
        });
    eth.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::GreIpv6),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 34, 2))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1))),
        tunnel_key: None,
        ipsec_profile: None,
        pre_shared_key: None,
    }));
    nc.interfaces.insert("Ethernet0".into(), eth);

    let mut l2_port = NeutralInterface::new("Ethernet1");
    let l2 = l2_port.l2_mut();
    l2.mode = Some(SwitchportMode::Trunk);
    l2.allowed_vlans.insert(100);
    l2.allowed_vlans.insert(101);
    nc.interfaces.insert("Ethernet1".into(), l2_port);

    let mut bgp = BgpProcess::new(65003);
    bgp.neighbors.insert(
        IpAddr::V4(Ipv4Addr::new(10, 0, 34, 1)),
        BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 34, 1))),
    );
    nc.routing_mut().bgp_processes.push(bgp);
    nc.routing_mut().static_routes.push(StaticRoute::new(
        IpPrefix::V4("0.0.0.0/0".parse().expect("def")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 34, 1)),
        },
    ));
    nc.switching_mut().mlag = Some(MlagDomain {
        domain_id: "MLAG_POD1".to_string(),
        peer_address: Some(IpAddr::V4(Ipv4Addr::new(10, 254, 0, 1))),
        ..MlagDomain::default()
    });
    let sec = nc.security_mut();
    sec.nat_pools.insert(
        "DNAT_POOL".into(),
        NatPool {
            name: "DNAT_POOL".into(),
            start_ip: Ipv4Addr::new(198, 51, 100, 60),
            end_ip: Ipv4Addr::new(198, 51, 100, 63),
            prefix_len: 30,
        },
    );
    sec.nat_rules.push(NatRule {
        name: "DNAT_1".into(),
        direction: NatDirection::Destination,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some(IpPrefix::V4("198.51.100.60/30".parse().expect("dnat"))),
        translated_prefix: Some(IpPrefix::V4("10.100.0.60/30".parse().expect("tr"))),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: Some("DNAT_POOL".into()),
        vrf: None,
        reversible: true,
        interface: None,
        overload: false,
        match_route_map: None,
    });

    let ov = nc.overlays_mut();
    let mut vni = VxlanVniConfig::l2(10100, 100);
    vni.vrf = Some("CUST_A".into());
    vni.vtep_ip = Some(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 9)));
    vni.flood_vteps
        .insert(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)));
    vni.import_rts.insert("65001:100".into());
    vni.export_rts.insert("65001:100".into());
    ov.vxlan_vnis.insert(10100, vni);
    ov.pbr_policies.insert(
        "PBR1".into(),
        PbrPolicy {
            name: "PBR1".into(),
            entries: vec![PbrEntry {
                sequence: Some(10),
                set_next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1))),
                set_next_vrf: Some("CUST_A".into()),
                ..PbrEntry::default()
            }],
        },
    );
    let mut tcolors = BTreeMap::new();
    tcolors.insert("Ethernet0".to_string(), "mpls".to_string());
    let mut hubs = BTreeSet::new();
    hubs.insert("ios-pe1".to_string());
    ov.sdwan_overlay = Some(SdWanOverlayConfig {
        site_id: 10,
        system_ip: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 9)),
        topology_mode: SdWanTopologyMode::HubAndSpoke { hubs },
        tunnel_colors: tcolors,
        sla_classes: BTreeMap::new(),
        path_policies: Vec::new(),
    });

    let sk_neutral = skeleton_from_neutral(&nc);
    assert!(sk_neutral.has_default_route);
    assert!(sk_neutral.has_inter_vrf_leak);
    assert!(!sk_neutral.dnat_prefixes.is_empty());
    assert!(!sk_neutral.sdwan_colors.is_empty());

    // 3. Assemble FleetRoutingSkeleton with hosts & Layer1Topology
    let mut prelowered = BTreeMap::new();
    prelowered.insert("neutral-hub".to_string(), nc);
    let mut host = HostEndpoint::new("app-host1", "Ethernet0");
    host.ipv4_addresses
        .push("10.100.0.50/24".parse().expect("host ip"));
    host.gateway_ipv4 = Some(Ipv4Addr::new(10, 100, 0, 1));
    let mut l1 = Layer1Topology::new();
    l1.add_bidirectional_edge(
        NodeInterface::new("ios-pe1", "Ethernet0/0"),
        NodeInterface::new("eos-leaf1", "Ethernet1"),
    );

    let mut devices = BTreeMap::new();
    devices.insert("ios-pe1".into(), sk_ios);
    devices.insert("eos-leaf1".into(), sk_eos);
    devices.insert("junos-gw1".into(), sk_junos);
    devices.insert("nxos-leaf2".into(), sk_nxos);
    devices.insert("xr-p1".into(), sk_xr);
    devices.insert("fgt-edge1".into(), sk_fgt);
    devices.insert("l2-sw1".into(), sk_l2);
    devices.insert("neutral-hub".into(), sk_neutral);

    let mut sites = BTreeMap::new();
    sites.insert("ios-pe1".into(), "site-a".into());
    sites.insert("eos-leaf1".into(), "site-a".into());
    sites.insert("l2-sw1".into(), "site-a".into());
    sites.insert("junos-gw1".into(), "site-b".into());
    sites.insert("nxos-leaf2".into(), "site-b".into());
    sites.insert("xr-p1".into(), "site-c".into());
    sites.insert("fgt-edge1".into(), "site-c".into());
    sites.insert("neutral-hub".into(), "site-c".into());

    let fleet = FleetRoutingSkeleton::assemble(devices, &sites, Some(&l1));
    assert!(
        !fleet
            .resolve_ip_devices(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)))
            .is_empty()
    );
    assert!(
        !fleet
            .resolve_ip_devices(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 61)))
            .is_empty()
    );
    assert!(
        !fleet
            .expand_neighborhood_uncapped(&["ios-pe1".into()], 1)
            .is_empty()
    );
    assert!(
        !fleet
            .expand_transit_cone(
                &["ios-pe1".into()],
                &[],
                &[IpAddr::V4(Ipv4Addr::new(10, 0, 23, 2))],
            )
            .is_empty()
    );
    let cohort_edges =
        fleet.inter_cohort_edges(|d| sites.get(d).cloned().unwrap_or_else(|| "default".into()));
    assert!(!cohort_edges.is_empty());

    // Also exercise FleetRoutingSkeleton::build with prelowered + host
    let built = FleetRoutingSkeleton::build(&BTreeMap::new(), &prelowered, &[host], Some(&l1));
    assert!(built.devices.contains_key("neutral-hub"));
    assert!(built.devices.contains_key("app-host1"));

    // 4. DemandBatchPlanner & plan_demand_batches
    let planner = DemandBatchPlanner::default();
    assert!(planner.plan(&fleet, &[]).is_empty());
    let demands = vec![
        QuestionDemand::NodeLocal {
            nodes: vec!["ios-pe1".into()],
            need_dormant: false,
        },
        QuestionDemand::NodeLocal {
            nodes: vec!["ios-pe1".into(), "eos-leaf1".into()],
            need_dormant: true,
        },
        QuestionDemand::NodeLocal {
            nodes: Vec::new(),
            need_dormant: false,
        },
        QuestionDemand::Neighborhood {
            nodes: vec!["ios-pe1".into()],
        },
        QuestionDemand::Neighborhood { nodes: Vec::new() },
        QuestionDemand::FlowEndpoints {
            start_node: Some("ios-pe1".into()),
            src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1))),
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 23, 2))),
        },
        QuestionDemand::FleetWide,
    ];
    let batches = plan_demand_batches(&fleet, &demands, 16);
    assert!(!batches.is_empty());
    let total_indices: usize = batches.iter().map(|b| b.demand_indices.len()).sum();
    assert_eq!(total_indices, demands.len());
    let _ = Arc::new(fleet);
}

#[test]
fn cache_and_lazy_snapshot_lifecycle_coverage() {
    use hier_config_questions::detect_platform_from_text;
    use hier_config_questions_core::{IndexWritePolicy, QuestionDemand};
    use hier_config_questions_core::{
        cache::DeviceCacheKey, cache::ScopedContextCache, cache::ScopedExecutionContext,
        cache::SegmentedWeightCache, cache::SingleflightLoader, cache::approx_device_heap_bytes,
        cache::cone_cache_key,
    };
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. cache.rs: approx_device_heap_bytes, SegmentedWeightCache, SingleflightLoader, ScopedContextCache
    let (devices, l1) = build_neutral_fleet();
    let r1_dev = Arc::new(devices.get("r1").expect("r1").clone());
    let r2_dev = Arc::new(devices.get("r2").expect("r2").clone());
    let r3_dev = Arc::new(devices.get("r3").expect("r3").clone());
    let w1 = approx_device_heap_bytes(&r1_dev);
    assert!(w1 > 0);

    // Budget sized so probationary (20% = 2*w1) fits 2 entries and evicts to ghost ring on 3rd
    let cache = SegmentedWeightCache::new(w1 * 10);
    assert!(cache.is_empty());
    let k1 = DeviceCacheKey::new("r1", [1_u8; 32]);
    let k2 = DeviceCacheKey::new("r2", [2_u8; 32]);
    let k3 = DeviceCacheKey::new("r3", [3_u8; 32]);
    let k4 = DeviceCacheKey::new("r4", [4_u8; 32]);

    assert!(cache.get(&k1).is_none());
    let _ = cache.insert(k1.clone(), Arc::clone(&r1_dev), false);
    assert!(cache.get_ephemeral(&k1).is_some());
    assert!(cache.get(&k1).is_some()); // promotes k1 to Protected
    assert!(cache.get(&k1).is_some()); // Protected LRU hit
    let _ = cache.insert(k2.clone(), Arc::clone(&r2_dev), true); // ephemeral bypass
    assert_eq!(cache.stats().ephemeral_bypasses, 1);

    // Push enough entries to trigger probationary eviction into ghost ring, then re-insert ghost key
    let _ = cache.insert(k2.clone(), Arc::clone(&r2_dev), false);
    let _ = cache.insert(k3.clone(), Arc::clone(&r3_dev), false);
    let _ = cache.insert(k4.clone(), Arc::clone(&r1_dev), false);
    let _ = cache.insert(k2.clone(), Arc::clone(&r2_dev), false);
    assert!(!format!("{cache:?}").is_empty());
    assert!(cache.invalidate_device("r1") <= 2);
    cache.clear();
    assert!(cache.is_empty());

    // SingleflightLoader: miss -> hit, error propagation, ephemeral, concurrent deduplication
    let sf = SingleflightLoader::new();
    let sf_cache = SegmentedWeightCache::default();
    let calls = Arc::new(AtomicUsize::new(0));
    let k_sf = DeviceCacheKey::new("sf1", [7_u8; 32]);
    std::thread::scope(|s| {
        let mut hs = Vec::new();
        for _ in 0..4 {
            let sf_ref = &sf;
            let cache_ref = &sf_cache;
            let calls_ref = Arc::clone(&calls);
            let key_c = k_sf.clone();
            let dev_c = Arc::clone(&r1_dev);
            hs.push(s.spawn(move || {
                sf_ref.get_or_load(cache_ref, key_c, false, || {
                    calls_ref.fetch_add(1, Ordering::SeqCst);
                    Ok(dev_c)
                })
            }));
        }
        for h in hs {
            assert!(h.join().expect("join").is_ok());
        }
    });
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(
        sf.get_or_load(
            &sf_cache,
            DeviceCacheKey::new("err_dev", [8_u8; 32]),
            true,
            || Err("boom".to_string()),
        )
        .is_err()
    );

    // ScopedExecutionContext & ScopedContextCache
    let snap = Arc::new(
        NetworkSnapshot::new()
            .with_device("r1", (*r1_dev).clone())
            .with_device("r2", (*r2_dev).clone())
            .with_layer1(l1),
    );
    let ck_a = cone_cache_key(&[("r1", [1_u8; 32]), ("r2", [2_u8; 32])]);
    let ck_b = cone_cache_key(&[("r2", [2_u8; 32]), ("r1", [1_u8; 32])]);
    assert_eq!(ck_a, ck_b);

    let sc_cache = ScopedContextCache::with_capacity(2);
    assert!(sc_cache.is_empty());
    let ctx1 = sc_cache.get_or_insert_with(ck_a, || {
        Arc::new(ScopedExecutionContext::new(Arc::clone(&snap)))
    });
    assert_eq!(ctx1.snapshot().devices().len(), 2);
    let _ = ctx1.topology();
    let _ = ctx1.dataplane().fibs();
    assert!(sc_cache.get(&ck_a).is_some());
    sc_cache.insert([9_u8; 32], Arc::clone(&ctx1));
    sc_cache.insert([10_u8; 32], Arc::clone(&ctx1)); // triggers LRU eviction
    assert_eq!(sc_cache.len(), 2);
    let zero_cap = ScopedContextCache::with_capacity(0);
    zero_cap.insert(ck_a, Arc::clone(&ctx1));
    assert!(zero_cap.is_empty());

    // 2. lazy_snapshot.rs: from_dir_with_options (InRepoSidecar, CacheDir, ReadOnly),
    //    corrupt sidecar recovery, reload (modified/added/removed + git repo),
    //    from_files, from_map, CoW forks, query helpers, detect_platform_from_text
    let tmp = CovTempDir::new("lazy_snap");
    let repo = tmp.path().join("fleet");
    let ext_cache = tmp.path().join("ext_cache");
    std::fs::create_dir_all(&repo).expect("create fleet");
    std::fs::create_dir_all(&ext_cache).expect("create ext_cache");

    let cfg_r1 = "\
hostname r1
interface Loopback0
 ip address 10.1.1.1 255.255.255.255
interface Ethernet0
 ip address 10.0.12.1 255.255.255.252
router ospf 1
 network 10.0.0.0 0.255.255.255 area 0
router bgp 65001
 neighbor 10.0.12.2 remote-as 65002
 network 10.1.1.1 mask 255.255.255.255
";
    let cfg_r2 = "\
hostname r2
interface Loopback0
 ip address 10.2.2.2 255.255.255.255
interface Ethernet0
 ip address 10.0.12.2 255.255.255.252
router ospf 1
 network 10.0.0.0 0.255.255.255 area 0
router bgp 65002
 neighbor 10.0.12.1 remote-as 65001
 network 10.2.2.2 mask 255.255.255.255
";
    std::fs::write(repo.join("r1.cfg"), cfg_r1).expect("write r1");
    std::fs::write(repo.join("r2.cfg"), cfg_r2).expect("write r2");

    // InRepoSidecar writes .hier_index, then second load reads it
    let mut ls = LazySnapshot::from_dir_with_options(&repo, None, IndexWritePolicy::InRepoSidecar)
        .expect("from_dir InRepoSidecar");
    assert_eq!(ls.device_names(), vec!["r1".to_string(), "r2".to_string()]);
    assert_eq!(ls.index_write_policy(), &IndexWritePolicy::InRepoSidecar);
    assert!(ls.canon_root().is_some());
    assert!(ls.default_sidecar_path().is_some());
    let _ = ls
        .write_index_sidecar(&repo.join(".hier_index"))
        .expect("write sidecar");
    let ls_reloaded = LazySnapshot::from_dir(&repo).expect("from_dir with sidecar");
    assert!(ls_reloaded.index_warnings().is_empty());

    // Corrupt sidecar triggers auto-recovery warning
    std::fs::write(repo.join(".hier_index"), b"CORRUPT_SIDECAR_BYTES").expect("corrupt");
    let ls_recovered = LazySnapshot::from_dir(&repo).expect("auto-recover");
    assert!(!ls_recovered.index_warnings().is_empty());

    // External CacheDir policy
    let ls_cache_dir = LazySnapshot::from_dir_with_options(
        &repo,
        None,
        IndexWritePolicy::CacheDir(ext_cache.clone()),
    )
    .expect("from_dir CacheDir");
    assert_eq!(ls_cache_dir.device_names().len(), 2);

    // Reload after modify + add + remove
    std::fs::write(repo.join("r1.cfg"), format!("{cfg_r1}!\n")).expect("modify r1");
    std::fs::write(
        repo.join("r3.cfg"),
        "hostname r3\ninterface Loopback0\n ip address 10.3.3.3 255.255.255.255\n",
    )
    .expect("add r3");
    std::fs::remove_file(repo.join("r2.cfg")).expect("remove r2");
    let rel_rep = ls.reload().expect("reload");
    assert!(rel_rep.added > 0 || rel_rep.modified > 0 || rel_rep.removed > 0);
    // Restore r2.cfg and remove r3.cfg for query checks
    std::fs::write(repo.join("r2.cfg"), cfg_r2).expect("restore r2");
    let _ = std::fs::remove_file(repo.join("r3.cfg"));
    let _ = ls.reload().expect("reload 2");

    // Git-backed reload
    let git_ok = Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status()
        .is_ok_and(|s| s.success());
    if git_ok {
        let _ = Command::new("git")
            .args(["config", "user.email", "test@example.invalid"])
            .current_dir(&repo)
            .status();
        let _ = Command::new("git")
            .args(["config", "user.name", "Test Bot"])
            .current_dir(&repo)
            .status();
        let _ = Command::new("git")
            .args(["add", "r1.cfg", "r2.cfg"])
            .current_dir(&repo)
            .status();
        let _ = Command::new("git")
            .args(["commit", "-q", "-m", "base"])
            .current_dir(&repo)
            .status();
        let ls_git =
            LazySnapshot::from_dir_with_options(&repo, None, IndexWritePolicy::CacheDir(ext_cache))
                .expect("git lazy");
        let _ = ls_git.reload().expect("git clean reload");
    }

    // Exercise hydration, stats, skeleton, summaries, batch planner, scoped context, CoW forks, queries
    let _ = ls.hydrate_single_device("r1").expect("hydrate r1");
    assert!(ls.is_hydrated("r1"));
    assert_eq!(
        ls.hydrate_devices_shared(&["r1".into(), "r2".into()], LoweringMode::ActiveOnly)
            .expect("hyd shared")
            .len(),
        2
    );
    assert!(ls.cache_stats().max_bytes > 0);
    assert_eq!(ls.stats().total_devices, 2);
    assert_eq!(ls.skeleton().expect("skel").devices.len(), 2);
    assert!(!ls.device_graph_summaries().expect("summaries").is_empty());
    assert!(
        !ls.plan_demand_batches(
            &[QuestionDemand::NodeLocal {
                nodes: vec!["r1".into()],
                need_dormant: false,
            }],
            8,
        )
        .expect("plan")
        .is_empty()
    );
    let _ = ls
        .scoped_context(&["r1".into(), "r2".into()])
        .expect("scoped ctx");
    let (plat, raw) = ls.read_device_source("r1").expect("read source");
    assert_eq!(plat, Platform::CiscoIos);
    assert!(raw.contains("hostname r1"));
    let _ = ls.build_index_sidecar().expect("build sidecar");

    // CoW forks
    let mut text_ov = BTreeMap::new();
    text_ov.insert(
        "r1".to_string(),
        (Some(Platform::CiscoIos), cfg_r1.to_string()),
    );
    let mut forked = ls.fork_with_overrides(text_ov);
    assert_eq!(forked.device_names().len(), 2);

    let mut neutral_ov = BTreeMap::new();
    neutral_ov.insert("r1".to_string(), (*r1_dev).clone());
    let forked_n = ls.fork_with_neutral_overrides(neutral_ov);
    assert_eq!(forked_n.device_names().len(), 2);

    // Query methods on LazySnapshot
    let _ = ls
        .routes_filtered(&["r1".into()], &[], None, &[])
        .expect("routes_filtered");
    let _ = ls
        .lpm_routes(IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2)), Some("r1"), None)
        .expect("lpm");
    let _ = ls.bgp_rib(Some("r1"), None).expect("bgp_rib");
    let _ = ls.evpn_rib(Some("r1")).expect("evpn_rib");
    let _ = ls.zone_policies(&["r1".into()]).expect("zone_policies");
    let _ = ls
        .multicast_tree("r1", "10.1.1.1", "239.1.1.1", None, Some("both"))
        .expect("mcast");
    let _ = ls.sdwan_paths().expect("sdwan");
    let _ = ls.prefix_tracer("10.2.2.2/32").expect("prefix_tracer");
    let _ = ls
        .management_posture(&["r1".into()], false)
        .expect("mgmt_posture");
    let _ = ls.unknowns_verdict(&["r1".into()]).expect("unknowns");
    let sample_flow: Flow =
        Packet::tcp(Ipv4Addr::new(10, 1, 1, 1), Ipv4Addr::new(10, 2, 2, 2), 443)
            .expect("tcp flow")
            .into();
    let _ = ls
        .test_filters(&["r1".into()], None, sample_flow)
        .expect("test_filters");
    let _ = ls
        .search_filters(
            &["r1".into()],
            None,
            AclAction::Permit,
            HeaderConstraint::default(),
        )
        .expect("search_filters");
    let hc_r2 = HeaderConstraint::ipv4()
        .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 2, 2, 2), 32).expect("dst"));
    let _ = ls
        .reachability(Some("r1"), hc_r2.clone())
        .expect("reachability");
    let trace_rep = ls
        .traceroute_detailed("r1", sample_flow)
        .expect("traceroute_detailed");
    let _ = trace_rep.ensure_accepted();
    let _ = trace_rep.ensure_denied();
    let _ = ls
        .differential_reachability(&mut forked, &["r1".into()], hc_r2)
        .expect("diff reach");

    // from_files, from_map, builders, and detect_platform_from_text
    let ls_files = LazySnapshot::from_files(&[repo.join("r1.cfg")])
        .expect("from_files")
        .with_cache_budget_bytes(1024 * 1024)
        .with_lowering_mode(LoweringMode::ActiveOnly)
        .with_facts(OperationalFactBundle::default())
        .with_layer1_topology(Layer1Topology::new());
    ls_files.add_layer1_edge_shared("r1", "Ethernet0", "r2", "Ethernet0", true);
    ls_files.set_facts_shared(OperationalFactBundle::default());
    assert_eq!(ls_files.device_names(), vec!["r1".to_string()]);

    let mut cfg_map = BTreeMap::new();
    cfg_map.insert("r1".to_string(), (None, cfg_r1.to_string()));
    let mut ls_map = LazySnapshot::from_map(cfg_map);
    ls_map.add_layer1_edge("r1", "Ethernet0", "r2", "Ethernet0", false);
    ls_map.set_facts(OperationalFactBundle::default());
    let _ = ls_map.materialize().expect("materialize");

    for sample in [
        "set system host-name j1\nset interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30\n",
        "config system global\n set hostname fg1\nend\n",
        "feature bgp\nfeature vpc\nhostname nx1\n",
        "!! IOS XR Configuration\nhostname xr1\n",
        "management api http-commands\n no shutdown\nhostname eos1\n",
        "sysname hw1\n",
        "set system host-name vyos1\n",
        "hostname ios1\ninterface GigabitEthernet0/0\n",
    ] {
        let _ = detect_platform_from_text(sample);
    }
}

#[test]
fn wave2_deep_coverage_sidecar_skeleton_discovery_cache_and_lazy_snapshot() {
    use hier_config_ir::{IpPrefix, LoweringOptions};
    use hier_config_questions_core::{
        DeviceIndexRecord, DeviceRoutingSkeleton, FleetRoutingSkeleton, HierIndexSidecar,
        IndexSourceKind, IndexWritePolicy,
    };
    use hier_config_questions_core::{
        cache::DeviceCacheKey, cache::ScopedContextCache, cache::SegmentedWeightCache,
        cache::approx_device_heap_bytes,
    };
    use hier_config_questions_core::{
        discovery::DetectedSourceKind, discovery::LazyDeviceSource, discovery::StandaloneCodecKind,
        discovery::hydrate_device_source_arc,
    };
    use std::process::Command;
    use std::sync::Arc;

    // -----------------------------------------------------------------------
    // 1. index_sidecar.rs: all 14 Platform + all 13 StandaloneCodecKind + StructuredJson
    //    + rich DeviceRoutingSkeleton (VRFs, RTs, MLAG, SD-WAN, VNIs, VIPs, DNAT, L2, cohort_edges)
    // -----------------------------------------------------------------------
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
    let all_standalone = [
        StandaloneCodecKind::CiscoAsa,
        StandaloneCodecKind::PaloAlto,
        StandaloneCodecKind::PaloAltoIon,
        StandaloneCodecKind::Checkpoint,
        StandaloneCodecKind::FrrCumulusSonic,
        StandaloneCodecKind::NokiaSros,
        StandaloneCodecKind::F5Tmsh,
        StandaloneCodecKind::F5Bigip,
        StandaloneCodecKind::A10Slb,
        StandaloneCodecKind::HaProxy,
        StandaloneCodecKind::Fastpath,
        StandaloneCodecKind::Mrv,
        StandaloneCodecKind::Linux,
    ];

    let mut rich_skel = DeviceRoutingSkeleton::default();
    rich_skel.vrfs.push("CUST_A".into());
    rich_skel.route_targets_import.push("65001:100".into());
    rich_skel.route_targets_export.push("65001:100".into());
    rich_skel.mlag_domain = Some("MLAG_1".into());
    rich_skel.sdwan_colors.push("mpls".into());
    rich_skel.sdwan_hubs.push("dev_0".into());
    rich_skel.vxlan_vnis.push(10100);
    rich_skel
        .owned_ips
        .push(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)));
    rich_skel
        .owned_ips
        .push(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)));
    rich_skel
        .vips
        .push(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 254)));
    rich_skel
        .peer_ips
        .push(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2)));
    rich_skel
        .tunnel_peer_ips
        .push(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2)));
    rich_skel
        .connected_subnets
        .push(IpPrefix::V4("10.1.0.0/24".parse().expect("sub")));
    rich_skel
        .dnat_prefixes
        .push(IpPrefix::V4("198.51.100.0/24".parse().expect("dnat")));
    rich_skel.l2_vlans.insert(100);
    rich_skel.has_default_route = true;
    rich_skel.has_inter_vrf_leak = true;
    rich_skel.has_multicast = true;
    rich_skel.bgp_asn = Some(65001);
    rich_skel.interface_count = 4;

    let mut records = Vec::new();
    let mut skel_map = BTreeMap::new();
    let mut site_map = BTreeMap::new();
    for (idx, plat) in all_platforms.iter().enumerate() {
        let name = format!("dev_{idx:02}");
        let mut s = rich_skel.clone();
        s.owned_ips[0] = IpAddr::V4(Ipv4Addr::new(10, 1, 0, u8::try_from(idx + 1).expect("u8")));
        s.peer_ips[0] = IpAddr::V4(Ipv4Addr::new(
            10,
            1,
            0,
            u8::try_from((idx + 1) % 14 + 1).expect("u8"),
        ));
        let site = if idx % 2 == 0 { "site-a" } else { "site-b" };
        skel_map.insert(name.clone(), s.clone());
        site_map.insert(name.clone(), site.to_string());
        records.push(DeviceIndexRecord {
            device_name: name.clone(),
            rel_path: format!("{name}.cfg"),
            site: site.to_string(),
            role: "leaf".to_string(),
            kind: IndexSourceKind::CoreCli(*plat),
            inventory_pinned: idx % 2 == 0,
            byte_len: 128,
            mtime_secs: 1_700_000_000,
            mtime_nanos: 0,
            raw_blake3: [u8::try_from(idx).expect("u8"); 32],
            skeleton: s,
        });
    }
    for (idx, sk) in all_standalone.iter().enumerate() {
        let name = format!("sa_{idx:02}");
        let s = DeviceRoutingSkeleton::default();
        skel_map.insert(name.clone(), s.clone());
        site_map.insert(name.clone(), "site-sa".to_string());
        records.push(DeviceIndexRecord {
            device_name: name.clone(),
            rel_path: format!("{name}.cfg"),
            site: "site-sa".to_string(),
            role: "edge".to_string(),
            kind: IndexSourceKind::StandaloneCli(*sk),
            inventory_pinned: false,
            byte_len: 64,
            mtime_secs: 1_700_000_000,
            mtime_nanos: 0,
            raw_blake3: [0x55; 32],
            skeleton: s,
        });
    }
    records.push(DeviceIndexRecord {
        device_name: "zz_json".to_string(),
        rel_path: "zz_json.json".to_string(),
        site: "site-b".to_string(),
        role: "core".to_string(),
        kind: IndexSourceKind::StructuredJson,
        inventory_pinned: false,
        byte_len: 32,
        mtime_secs: 1_700_000_000,
        mtime_nanos: 0,
        raw_blake3: [0x77; 32],
        skeleton: DeviceRoutingSkeleton::default(),
    });
    skel_map.insert("zz_json".into(), DeviceRoutingSkeleton::default());
    site_map.insert("zz_json".into(), "site-b".into());

    let fleet_skel = FleetRoutingSkeleton::assemble(skel_map, &site_map, None);
    let sidecar = HierIndexSidecar::from_catalog(records, &fleet_skel, Some([0x11; 20]), None);
    assert!(!sidecar.cohort_edges.is_empty());
    let raw_bytes = sidecar.to_bytes();
    let rt = HierIndexSidecar::from_bytes(&raw_bytes).expect("round-trip rich sidecar");
    assert_eq!(
        rt.devices.len(),
        all_platforms.len() + all_standalone.len() + 1
    );
    assert_eq!(rt.cohort_edges.len(), sidecar.cohort_edges.len());

    // -----------------------------------------------------------------------
    // 2. skeleton.rs: partition_connected_batches on >32 connected devices (with hubs)
    // -----------------------------------------------------------------------
    let mut big_devs = BTreeMap::new();
    let mut big_sites = BTreeMap::new();
    for i in 0..45_u8 {
        let name = if i == 0 {
            "core-0".to_string()
        } else {
            format!("leaf-{i:02}")
        };
        let mut s = DeviceRoutingSkeleton::default();
        s.owned_ips
            .push(IpAddr::V4(Ipv4Addr::new(10, 50, 0, i + 1)));
        if i > 0 {
            s.peer_ips.push(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 1)));
        }
        big_devs.insert(name.clone(), s);
        big_sites.insert(name, format!("site-{}", i % 3));
    }
    let big_fleet = FleetRoutingSkeleton::assemble(big_devs, &big_sites, None);
    let batches = big_fleet.partition_connected_batches(None, &big_sites, 32);
    assert!(batches.len() >= 2);
    let empty_filter = BTreeSet::new();
    assert!(
        big_fleet
            .partition_connected_batches(Some(&empty_filter), &big_sites, 32)
            .is_empty()
    );

    // -----------------------------------------------------------------------
    // 3. discovery.rs: hydrate_device_source_arc across all 13 StandaloneCodecKind + JSON + PreLowered
    // -----------------------------------------------------------------------
    let tmp = CovTempDir::new("wave2_disc");
    let canon_tmp = std::fs::canonicalize(tmp.path()).expect("canon tmp");
    let standalone_samples: [(StandaloneCodecKind, &str); 13] = [
        (
            StandaloneCodecKind::CiscoAsa,
            "ASA Version 9.16\nhostname asa1\n",
        ),
        (
            StandaloneCodecKind::PaloAlto,
            "set deviceconfig system hostname pa1\n",
        ),
        (StandaloneCodecKind::PaloAltoIon, "hostname ion1\n"),
        (StandaloneCodecKind::Checkpoint, "set hostname cp1\n"),
        (
            StandaloneCodecKind::FrrCumulusSonic,
            "frr version 8.4\nhostname frr1\n",
        ),
        (
            StandaloneCodecKind::NokiaSros,
            "configure system name \"sros1\"\n",
        ),
        (
            StandaloneCodecKind::F5Tmsh,
            "sys global-settings { hostname f5t1 }\n",
        ),
        (
            StandaloneCodecKind::F5Bigip,
            "ltm virtual vs1 { destination 10.0.0.1:443 }\n",
        ),
        (
            StandaloneCodecKind::A10Slb,
            "slb virtual-server vs1 10.0.0.1\n",
        ),
        (
            StandaloneCodecKind::HaProxy,
            "frontend http_in\n  bind *:80\n  default_backend web\nbackend web\n  server s1 10.0.0.1:80\n",
        ),
        (StandaloneCodecKind::Fastpath, "hostname fp1\n"),
        (StandaloneCodecKind::Mrv, "hostname mrv1\n"),
        (
            StandaloneCodecKind::Linux,
            "auto eth0\niface eth0 inet static\n address 10.0.0.1/24\n",
        ),
    ];
    for (idx, (kind, text)) in standalone_samples.iter().enumerate() {
        let fname = format!("sa_{idx}.cfg");
        let fpath = canon_tmp.join(&fname);
        std::fs::write(&fpath, text).expect("write standalone");
        let src = LazyDeviceSource {
            device_name: format!("sa_{idx}"),
            rel_path: fname,
            path: Some(fpath),
            kind: DetectedSourceKind::StandaloneCli(*kind),
            site: "default".into(),
            role: "edge".into(),
            inventory_pinned: false,
            byte_len: text.len() as u64,
            mtime_secs: 0,
            mtime_nanos: 0,
        };
        assert!(!kind.as_str().is_empty());
        let _ = hydrate_device_source_arc(&src, Some(&canon_tmp), LoweringOptions::default());
    }
    // StructuredJson: OpenConfig + invalid JSON + non-object JSON + unknown schema JSON
    for (name, body, expect_ok) in [
        (
            "oc_ok.json",
            r#"{"openconfig-interfaces:interfaces":{"interface":[]}}"#,
            true,
        ),
        ("bad.json", "{not-json", false),
        ("arr.json", "[1,2,3]", false),
        ("unk.json", r#"{"foo":"bar"}"#, false),
    ] {
        let fpath = canon_tmp.join(name);
        std::fs::write(&fpath, body).expect("write json");
        let src = LazyDeviceSource {
            device_name: name.into(),
            rel_path: name.into(),
            path: Some(fpath),
            kind: DetectedSourceKind::StructuredJson,
            site: "default".into(),
            role: "edge".into(),
            inventory_pinned: false,
            byte_len: body.len() as u64,
            mtime_secs: 0,
            mtime_nanos: 0,
        };
        let res = hydrate_device_source_arc(&src, Some(&canon_tmp), LoweringOptions::default());
        assert_eq!(res.is_ok(), expect_ok, "json case {name}: {res:?}");
    }
    // PreLowered source
    let pre_src = LazyDeviceSource {
        device_name: "pre1".into(),
        rel_path: String::new(),
        path: None,
        kind: DetectedSourceKind::PreLowered(Arc::new(NeutralDeviceConfig::from_neutral(
            NeutralConfig::new().with_hostname("pre1"),
        ))),
        site: "default".into(),
        role: "core".into(),
        inventory_pinned: false,
        byte_len: 0,
        mtime_secs: 0,
        mtime_nanos: 0,
    };
    assert!(hydrate_device_source_arc(&pre_src, None, LoweringOptions::default()).is_ok());

    // -----------------------------------------------------------------------
    // 4. cache.rs: Protected LRU eviction + ghost hit promotion + ScopedContextCache default/clear
    // -----------------------------------------------------------------------
    let (fleet_devs, _) = build_neutral_fleet();
    let d1 = Arc::new(fleet_devs.get("r1").expect("r1").clone());
    let w = approx_device_heap_bytes(&d1);
    // 80% protected budget = 2.4 * w -> promoting 4 entries forces protected eviction!
    let tight = SegmentedWeightCache::new(w * 3);
    // Actually with w*5, prob_max = w, prot_max = 4*w -> promote 5 entries to force prot eviction
    let prot_cache = SegmentedWeightCache::new(w * 5);
    for i in 0..7_u8 {
        let k = DeviceCacheKey::new(format!("p{i}"), [i; 32]);
        let _ = prot_cache.insert(k.clone(), Arc::clone(&d1), false);
        let _ = prot_cache.get(&k); // promote to protected
    }
    assert!(prot_cache.stats().evictions > 0);
    // Trigger ghost hit promotion: insert 3 into prob without reading, then re-insert first (evicted to ghost)
    let g_cache = SegmentedWeightCache::new(w * 10);
    let g0 = DeviceCacheKey::new("g0", [10; 32]);
    let g1 = DeviceCacheKey::new("g1", [11; 32]);
    let g2 = DeviceCacheKey::new("g2", [12; 32]);
    let _ = g_cache.insert(g0.clone(), Arc::clone(&d1), false);
    let _ = g_cache.insert(g1, Arc::clone(&d1), false);
    let _ = g_cache.insert(g2, Arc::clone(&d1), false);
    let _ = g_cache.insert(g0, Arc::clone(&d1), false); // ghost hit -> promotes directly to Protected
    assert!(g_cache.stats().promotions >= 1);
    let _ = tight;
    let sc_def = ScopedContextCache::default();
    sc_def.clear();
    assert!(sc_def.is_empty());

    // -----------------------------------------------------------------------
    // 5. lazy_snapshot.rs: configs/ subdir + layer1_topology.json + hosts.json + facts.json
    //    + Git incremental reload (modified + added + deleted)
    //    + routes_filtered protocol expansion + remaining LazySnapshot query methods
    // -----------------------------------------------------------------------
    let snap_dir = tmp.path().join("batfish_layout");
    let cfg_dir = snap_dir.join("configs");
    std::fs::create_dir_all(&cfg_dir).expect("create configs/");
    let r1_txt = "hostname r1\ninterface Loopback0\n ip address 10.1.1.1 255.255.255.255\ninterface Ethernet0\n ip address 10.0.12.1 255.255.255.252\nrouter ospf 1\n network 10.0.0.0 0.255.255.255 area 0\n";
    let r2_txt = "hostname r2\ninterface Loopback0\n ip address 10.2.2.2 255.255.255.255\ninterface Ethernet0\n ip address 10.0.12.2 255.255.255.252\nrouter ospf 1\n network 10.0.0.0 0.255.255.255 area 0\n";
    std::fs::write(cfg_dir.join("r1.cfg"), r1_txt).expect("write r1");
    std::fs::write(cfg_dir.join("r2.cfg"), r2_txt).expect("write r2");
    let mut l1_json_topo = Layer1Topology::new();
    l1_json_topo.add_bidirectional_edge(
        NodeInterface::new("r1", "Ethernet0"),
        NodeInterface::new("r2", "Ethernet0"),
    );
    std::fs::write(
        snap_dir.join("layer1_topology.json"),
        serde_json::to_string(&l1_json_topo).expect("ser l1"),
    )
    .expect("write l1");
    let mut h1 = hier_config_topology::HostEndpoint::new("h1", "Ethernet0");
    h1.ipv4_addresses
        .push("10.0.12.1/30".parse().expect("h1 ip"));
    std::fs::write(
        snap_dir.join("hosts.json"),
        serde_json::to_string(&vec![h1]).expect("ser hosts"),
    )
    .expect("write hosts");

    let mut ls =
        LazySnapshot::from_dir_with_options(&snap_dir, None, IndexWritePolicy::InRepoSidecar)
            .expect("from batfish layout");
    let _ = ls.cache();
    let _ = ls.routes(&["r1".into()]).expect("routes");
    let _ = ls
        .routes_filtered(
            &["r1".into()],
            &["default".into()],
            Some("10.0.0.0/8"),
            &[
                "bgp".into(),
                "ospf".into(),
                "isis".into(),
                "static".into(),
                "connected".into(),
                "eigrp".into(),
                "rip".into(),
            ],
        )
        .expect("routes_filtered all protos");
    assert!(
        ls.routes_filtered(&["r1".into()], &[], None, &["unknown_proto".into()])
            .is_err()
    );
    let _ = ls.node_properties(&["r1".into()]).expect("node_properties");
    let _ = ls
        .interface_properties(&["r1".into()])
        .expect("interface_properties");
    let _ = ls
        .defined_structures(&["r1".into()])
        .expect("defined_structures");
    let _ = ls
        .unused_structures(&["r1".into()])
        .expect("unused_structures");
    let _ = ls
        .undefined_references(&["r1".into()])
        .expect("undefined_references");
    let _ = ls
        .bgp_session_compatibility(&["r1".into()])
        .expect("bgp_compat");
    let _ = ls
        .ospf_session_compatibility(&["r1".into()])
        .expect("ospf_compat");
    let _ = ls.vrrp_hsrp_properties(&["r1".into()]).expect("vrrp_props");
    let _ = ls.mlag_properties(&["r1".into()]).expect("mlag_props");
    let _ = ls.stp_topology(&["r1".into()]).expect("stp");
    let _ = ls
        .evaluate_audit(&NetworkAuditSuite::new())
        .expect("eval audit");
    let mut fork2 = ls.fork_with_overrides(BTreeMap::new());
    let _ = ls
        .evaluate_differential_audit(&mut fork2, &[], &NetworkAuditSuite::new())
        .expect("eval diff audit");
    let _ = ls.compare_filters("r1", "ACL_A", "ACL_B");
    let _ = ls.compare_route_policies("r1", "RP_A", "RP_B");
    let _ = ls
        .policy_path(
            "r1",
            Packet::tcp(Ipv4Addr::new(10, 1, 1, 1), Ipv4Addr::new(10, 2, 2, 2), 443)
                .expect("tcp flow")
                .into(),
        )
        .expect("policy_path");

    // Git incremental reload with modified + added + deleted files
    let git_dir = tmp.path().join("git_fleet");
    std::fs::create_dir_all(&git_dir).expect("create git_fleet");
    std::fs::write(git_dir.join("r1.cfg"), r1_txt).expect("write git r1");
    std::fs::write(git_dir.join("r2.cfg"), r2_txt).expect("write git r2");
    if Command::new("git")
        .args(["init", "-q"])
        .current_dir(&git_dir)
        .status()
        .is_ok_and(|s| s.success())
    {
        let _ = Command::new("git")
            .args(["config", "user.email", "test@example.invalid"])
            .current_dir(&git_dir)
            .status();
        let _ = Command::new("git")
            .args(["config", "user.name", "Test Bot"])
            .current_dir(&git_dir)
            .status();
        let _ = Command::new("git")
            .args(["add", "."])
            .current_dir(&git_dir)
            .status();
        if Command::new("git")
            .args(["commit", "-q", "-m", "v1"])
            .current_dir(&git_dir)
            .status()
            .is_ok_and(|s| s.success())
        {
            let ls_g = LazySnapshot::from_dir_with_options(
                &git_dir,
                None,
                IndexWritePolicy::InRepoSidecar,
            )
            .expect("git ls");
            // Modify r1, add r3, delete r2, commit, and reload
            std::fs::write(git_dir.join("r1.cfg"), format!("{r1_txt}!\n")).expect("mod r1");
            std::fs::write(
                git_dir.join("r3.cfg"),
                "hostname r3\ninterface Loopback0\n ip address 10.3.3.3 255.255.255.255\n",
            )
            .expect("add r3");
            std::fs::remove_file(git_dir.join("r2.cfg")).expect("del r2");
            let _ = Command::new("git")
                .args(["add", "-A"])
                .current_dir(&git_dir)
                .status();
            let _ = Command::new("git")
                .args(["commit", "-q", "-m", "v2"])
                .current_dir(&git_dir)
                .status();
            let rep = ls_g.reload().expect("git delta reload");
            assert!(rep.added >= 1 || rep.modified >= 1 || rep.removed >= 1);
        }
    }
}
