//! Batfish snapshot loader, declarative ref-test runner, and parity scoreboard
//! for `hier_config`.
//!
//! This crate ingests standard Batfish testrig directories (`configs/`,
//! `hosts/*.json`, `batfish/layer1_topology.json`), lowers device
//! configurations through [`hier_config_ir`], builds a
//! [`hier_config_topology::NetworkSnapshot`], and executes declarative Batfish
//! `questions/*.json` + `.ref` expected answers as well as canonical JSON spec
//! bundles exported by `scripts/extract_batfish_specs.py`.

#![forbid(unsafe_code)]

pub mod grammar_harness;
pub mod loader;
pub mod question_templates;
pub mod runner;

pub use grammar_harness::{
    CorpusFileKind, FileExerciseStatus, FileGrammarResult, GrammarCorpusReport, GrammarHarness,
    GrammarHarnessError, OFFLINE_GRAMMAR_FIXTURES, OfflineGrammarFixture, VendorGrammarMetrics,
    classify_corpus_file, verify_offline_linux_and_lb_grammars,
};
pub use loader::{
    BatfishSnapshotLoader, DEFAULT_MAX_SNAPSHOT_BYTES, DEFAULT_MAX_SNAPSHOT_FILES, LoadedSnapshot,
    SnapshotLoadConfig, SnapshotLoadError, detect_platform, parse_iptables_filter_table,
};
pub use question_templates::{
    AllowedValueSpec, BATFISH_QUESTION_CATALOG, KNOWN_BATFISH_PARAM_TYPES, QuestionCatalogEntry,
    QuestionMappingStatus, QuestionTemplate, TemplateError, TemplateInstance, TemplateRegistry,
    TemplateSuiteReport, TemplateTier, TemplateValidationCommand, TemplateValidationResult,
    TemplateVariable, is_known_param_type, lookup_catalog_entry, parse_template_json,
    parse_template_kv_args, parse_validate_template_commands, question_catalog,
    validate_template_schema,
};
pub use runner::{
    BatfishRefTestRunner, BatfishSnapshotCache, CanonicalSpec, CanonicalSpecBundle, CaseResult,
    CaseStatus, ParityReport, ParitySummary, RefTestError, SpecAssertion,
};
