//! Security, cryptographic hygiene, resiliency, service reachability, site
//! symmetry, and residual-bundle auditors for `hier_config`.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::assert_is_empty))]

pub mod crypto_posture;
pub mod residual_bundle;
pub mod resiliency_security;
pub mod service_reachability;
pub mod site_symmetry;

pub use crypto_posture::{
    CryptoComplianceProfile, CryptoDeviceRollbackCommands, CryptoDeviceStageCommands,
    CryptoFinding, CryptoFindingKind, CryptoPlanCoordination, CryptoPostureQuestion,
    CryptoPostureResult, CryptoRemediationDialect, CryptoRemediationPlan, CryptoRemediationStage,
    CryptoRollbackStage, CryptoUpgradePlan, DEFAULT_CERT_EXPIRY_WARNING_DAYS, ParsedX509Cert,
    X509PublicKeyType, assert_crypto_posture_clean, detect_device_dialect, parse_x509_der,
    parse_x509_pem_certificates, synthesize_crypto_remediation_plan,
};
pub use residual_bundle::{
    BundlePrivacyAudit, DEFAULT_RESIDUAL_BUNDLE_TOP_N, EpistemicImpactSummary,
    PlatformResidualStats, RESIDUAL_BUNDLE_SCHEMA_VERSION, ResidualAgentBundle,
    ResidualAgentBundleQuestion, ResidualDiagnosticsOverlay, ResidualGrammarCluster,
    ResidualSeverity, anonymize_residual_line, anonymize_residual_subtree,
    build_residual_agent_bundle, bundle_to_answer_table, verify_bundle_privacy,
};
pub use resiliency_security::{
    ControlPlaneSecurityFinding, ControlPlaneSecurityKind, ControlPlaneSecurityQuestion,
    FindingSeverity, LeakedRouteImpact, RecoverySloPolicy, ResiliencyIssue, ResiliencyIssueKind,
    ResiliencyProbeFlow, ResiliencyScannerQuestion, RouteLeakBlastRadius, RouteLeakScenario,
    RouteLeakSimulationQuestion, effective_interface_bandwidth_bps, find_resiliency_issues,
};
pub use service_reachability::{
    DeviceServiceReachabilityQuestion, DhcpRelayReachabilityQuestion,
    assert_device_services_reachable, assert_dhcp_relay_reachable, verify_device_services,
};
pub use site_symmetry::{
    DeviceStructuralSignature, SiteCohort, SiteSymmetryQuestion, SiteSymmetryReport,
    SnowflakeReport, extract_config_signature, extract_device_signature, jaccard_similarity,
};
