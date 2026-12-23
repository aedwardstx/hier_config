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
#![cfg_attr(test, allow(clippy::assert_is_empty))]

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

pub(crate) fn sorted_dir_entries(
    dir: &std::path::Path,
) -> std::io::Result<Vec<std::path::PathBuf>> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        paths.push(entry?.path());
    }
    paths.sort();
    Ok(paths)
}

pub(crate) fn has_ext(path: &std::path::Path, ext: &str) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case(ext))
}

#[cfg(test)]
pub(crate) mod test_util {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    pub(crate) struct TempDir(PathBuf);

    impl TempDir {
        pub(crate) fn new(tag: &str) -> Self {
            let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("hier_config_bf_{tag}_{}_{seq}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        pub(crate) fn path(&self) -> &Path {
            &self.0
        }

        pub(crate) fn join(&self, rel: impl AsRef<Path>) -> PathBuf {
            self.0.join(rel)
        }

        pub(crate) fn write(&self, rel: impl AsRef<Path>, content: impl AsRef<[u8]>) -> PathBuf {
            let full = self.0.join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).expect("create parent dir");
            }
            fs::write(&full, content).expect("write test file");
            full
        }

        pub(crate) fn write_all(&self, files: &[(&str, &str)]) {
            for &(rel, content) in files {
                self.write(rel, content);
            }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}
