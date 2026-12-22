//! Consolidated integration test harness for `hier_config_batfish_compat`.

#![forbid(unsafe_code)]

mod batfish_behavioral_dataplane;
mod batfish_dataplane_testrigs;
mod batfish_golden_refs;
mod batfish_grammar_and_questions;
mod batfish_parity;
mod batfish_vendor_corpus_sweep;
mod common;
mod tier4_and_isp_suite;
mod upstream_batfish_suite;
mod vendor_codecs_parity;
