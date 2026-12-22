//! Dataplane verification commands (`trace`, `reach`, `diff`, `multicast`, `acl`, `policy`).

use std::path::PathBuf;
use std::time::Instant;

use clap::{Args, Subcommand};
use hier_config_questions::LazySnapshot;
use hier_config_questions_core::{
    DifferentialReachabilityQuestion, DifferentialRoutesQuestion, HeaderConstraint,
};
use hier_config_runtime::questions::dispatch_question;
use serde_json::{Map, Value, json};

use crate::error::{CliError, CliResult};
use crate::output::{OutputFormat, render_answer_table};
use crate::snapshot::{emit_stats, load_dataset};

/// Arguments for `trace`.
#[derive(Debug, Clone, Args)]
pub struct TraceArgs {
    /// Snapshot directory or scenario JSON file.
    #[arg(short = 's', long = "snapshot")]
    pub snapshot: PathBuf,
    /// Source node or `node:interface` (e.g. `leaf1` or `leaf1:Ethernet1`).
    #[arg(long = "src")]
    pub src: String,
    /// Destination IP address.
    #[arg(long = "dst")]
    pub dst: String,
    /// Source IP address override.
    #[arg(long = "src-ip")]
    pub src_ip: Option<String>,
    /// IP protocol (`tcp`, `udp`, `icmp`, or number).
    #[arg(long = "proto", default_value = "tcp")]
    pub proto: String,
    /// Destination L4 port.
    #[arg(long = "dport")]
    pub dport: Option<u16>,
    /// Source L4 port.
    #[arg(long = "sport")]
    pub sport: Option<u16>,
    /// Run bidirectional traceroute (forward + reverse return path).
    #[arg(long = "bidirectional")]
    pub bidirectional: bool,
    /// Force eager full-fleet hydration.
    #[arg(long = "eager")]
    pub eager: bool,
    /// Emit hydration stats to stderr.
    #[arg(long = "stats")]
    pub stats: bool,
    /// Output format (`auto`, `table`, `json`, `ndjson`, `csv`, `markdown`, `sarif`, `junit`).
    #[arg(long = "output", value_enum, default_value_t = OutputFormat::Auto)]
    pub output: OutputFormat,
}

/// Arguments for `reach`.
#[derive(Debug, Clone, Args)]
pub struct ReachArgs {
    /// Snapshot directory or scenario JSON file.
    #[arg(short = 's', long = "snapshot")]
    pub snapshot: PathBuf,
    /// Optional source node selector or glob.
    #[arg(long = "src")]
    pub src: Option<String>,
    /// Optional destination CIDR or IP.
    #[arg(long = "dst")]
    pub dst: Option<String>,
    /// Optional IP protocol (`tcp`, `udp`, `icmp`).
    #[arg(long = "proto")]
    pub proto: Option<String>,
    /// Optional destination port.
    #[arg(long = "dport")]
    pub dport: Option<u16>,
    /// Force eager full-fleet hydration.
    #[arg(long = "eager")]
    pub eager: bool,
    /// Emit hydration stats to stderr.
    #[arg(long = "stats")]
    pub stats: bool,
    /// Output format (`auto`, `table`, `json`, `ndjson`, `csv`, `markdown`, `sarif`, `junit`).
    #[arg(long = "output", value_enum, default_value_t = OutputFormat::Auto)]
    pub output: OutputFormat,
}

/// Arguments for `diff` (differential reachability & differential routes).
#[derive(Debug, Clone, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct DiffArgs {
    /// Baseline snapshot directory or scenario JSON file.
    #[arg(long = "base")]
    pub base: PathBuf,
    /// Candidate snapshot directory or scenario JSON file.
    #[arg(long = "candidate")]
    pub candidate: PathBuf,
    /// Diff routing tables (`differential_routes`) instead of reachability.
    #[arg(long = "routes")]
    pub routes: bool,
    /// Exit with code 2 if any behavioral differences are detected.
    #[arg(long = "check")]
    pub check: bool,
    /// Force eager full-fleet hydration instead of demand-driven cone scoping.
    #[arg(long = "eager")]
    pub eager: bool,
    /// Emit hydration stats to stderr.
    #[arg(long = "stats")]
    pub stats: bool,
    /// Output format (`auto`, `table`, `json`, `ndjson`, `csv`, `markdown`, `sarif`, `junit`).
    #[arg(long = "output", value_enum, default_value_t = OutputFormat::Auto)]
    pub output: OutputFormat,
}

/// Subcommands under `multicast`.
#[derive(Debug, Clone, Subcommand)]
pub enum MulticastCommand {
    /// Trace a multicast `(S, G)` or `(*, G)` forwarding tree.
    Trace(MulticastTraceArgs),
    /// Audit Reverse Path Forwarding (RPF) across the snapshot.
    Rpf(MulticastRpfArgs),
    /// Inspect MVPN PMSI tunnel status.
    Mvpn(MulticastSimpleArgs),
}

/// Arguments for `multicast trace`.
#[derive(Debug, Clone, Args)]
pub struct MulticastTraceArgs {
    /// Snapshot directory or scenario JSON file.
    #[arg(short = 's', long = "snapshot")]
    pub snapshot: PathBuf,
    /// Multicast source IP.
    #[arg(long = "src")]
    pub src: Option<String>,
    /// Multicast group IP.
    #[arg(long = "group")]
    pub group: String,
    /// Optional VRF name.
    #[arg(long = "vrf")]
    pub vrf: Option<String>,
    /// Output format.
    #[arg(long = "output", value_enum, default_value_t = OutputFormat::Auto)]
    pub output: OutputFormat,
}

/// Arguments for `multicast rpf`.
#[derive(Debug, Clone, Args)]
pub struct MulticastRpfArgs {
    /// Snapshot directory or scenario JSON file.
    #[arg(short = 's', long = "snapshot")]
    pub snapshot: PathBuf,
    /// Exit with code 2 if any RPF failures are detected.
    #[arg(long = "check")]
    pub check: bool,
    /// Output format.
    #[arg(long = "output", value_enum, default_value_t = OutputFormat::Auto)]
    pub output: OutputFormat,
}

/// Arguments for simple multicast queries (`mvpn`).
#[derive(Debug, Clone, Args)]
pub struct MulticastSimpleArgs {
    /// Snapshot directory or scenario JSON file.
    #[arg(short = 's', long = "snapshot")]
    pub snapshot: PathBuf,
    /// Output format.
    #[arg(long = "output", value_enum, default_value_t = OutputFormat::Auto)]
    pub output: OutputFormat,
}

/// Subcommands under `acl`.
#[derive(Debug, Clone, Subcommand)]
pub enum AclCommand {
    /// Test a flow against a specific ACL/filter.
    Test(AclTestArgs),
    /// Detect shadowed or unreachable ACL lines.
    Shadow(AclShadowArgs),
}

/// Arguments for `acl test`.
#[derive(Debug, Clone, Args)]
pub struct AclTestArgs {
    /// Snapshot directory or scenario JSON file.
    #[arg(short = 's', long = "snapshot")]
    pub snapshot: PathBuf,
    /// Target device name.
    #[arg(long = "node")]
    pub node: String,
    /// ACL / filter name.
    #[arg(long = "filter")]
    pub filter: String,
    /// Source IP address.
    #[arg(long = "src")]
    pub src: String,
    /// Destination IP address.
    #[arg(long = "dst")]
    pub dst: String,
    /// IP protocol (`tcp`, `udp`, `icmp`).
    #[arg(long = "proto", default_value = "tcp")]
    pub proto: String,
    /// Destination port.
    #[arg(long = "dport")]
    pub dport: Option<u16>,
    /// Output format.
    #[arg(long = "output", value_enum, default_value_t = OutputFormat::Auto)]
    pub output: OutputFormat,
}

/// Arguments for `acl shadow`.
#[derive(Debug, Clone, Args)]
pub struct AclShadowArgs {
    /// Snapshot directory or scenario JSON file.
    #[arg(short = 's', long = "snapshot")]
    pub snapshot: PathBuf,
    /// Optional device name filter.
    #[arg(long = "node")]
    pub node: Option<String>,
    /// Exit with code 2 if any shadowed lines are detected.
    #[arg(long = "check")]
    pub check: bool,
    /// Output format.
    #[arg(long = "output", value_enum, default_value_t = OutputFormat::Auto)]
    pub output: OutputFormat,
}

/// Subcommands under `policy`.
#[derive(Debug, Clone, Subcommand)]
pub enum PolicyCommand {
    /// Symbolically search route policies (Minesweeper).
    Search(PolicySearchArgs),
}

/// Arguments for `policy search`.
#[derive(Debug, Clone, Args)]
pub struct PolicySearchArgs {
    /// Snapshot directory or scenario JSON file.
    #[arg(short = 's', long = "snapshot")]
    pub snapshot: PathBuf,
    /// Target device name.
    #[arg(long = "node")]
    pub node: String,
    /// Route policy / route-map name.
    #[arg(long = "policy")]
    pub policy: String,
    /// Optional prefix constraint (CIDR).
    #[arg(long = "prefix")]
    pub prefix: Option<String>,
    /// Desired action (`permit` or `deny`).
    #[arg(long = "action", default_value = "permit")]
    pub action: String,
    /// Output format.
    #[arg(long = "output", value_enum, default_value_t = OutputFormat::Auto)]
    pub output: OutputFormat,
}

/// Runs `trace`.
///
/// # Errors
/// Returns [`CliError`] if loading the snapshot or tracing fails.
pub fn run_trace(args: &TraceArgs) -> CliResult<()> {
    let dataset = load_dataset(&args.snapshot, args.eager, args.stats)?;
    let (start_node, start_iface) = match args.src.split_once(':') {
        Some((n, i)) => (n.to_string(), Some(i.to_string())),
        None => (args.src.clone(), None),
    };

    let mut params = Map::new();
    params.insert("start_node".to_string(), json!(start_node));
    if let Some(iface) = start_iface {
        params.insert("start_interface".to_string(), json!(iface));
    }
    params.insert("dst_ip".to_string(), json!(args.dst));
    if let Some(src_ip) = &args.src_ip {
        params.insert("src_ip".to_string(), json!(src_ip));
    }
    params.insert("ip_protocol".to_string(), json!(args.proto));
    if let Some(dport) = args.dport {
        params.insert("dst_port".to_string(), json!(dport));
    }
    if let Some(sport) = args.sport {
        params.insert("src_port".to_string(), json!(sport));
    }

    let question = if args.bidirectional {
        "bidirectional_traceroute"
    } else {
        "traceroute"
    };
    let table = dispatch_question(&dataset, question, &[], &Value::Object(params))?;
    let rendered = render_answer_table(&table, args.output, &args.snapshot.display().to_string())?;
    print!("{rendered}");
    Ok(())
}

/// Runs `reach`.
///
/// # Errors
/// Returns [`CliError`] if loading the snapshot or reachability analysis fails.
pub fn run_reach(args: &ReachArgs) -> CliResult<()> {
    let dataset = load_dataset(&args.snapshot, args.eager, args.stats)?;
    let mut params = Map::new();
    let mut req_nodes = Vec::new();
    if let Some(src) = &args.src {
        req_nodes.push(src.clone());
        params.insert("src_nodes".to_string(), json!([src]));
    }
    if let Some(dst) = &args.dst {
        params.insert("dst_ips".to_string(), json!(dst));
    }
    if let Some(proto) = &args.proto {
        params.insert("ip_protocols".to_string(), json!([proto]));
    }
    if let Some(dport) = args.dport {
        params.insert("dst_ports".to_string(), json!(dport.to_string()));
    }

    let table = dispatch_question(&dataset, "reachability", &req_nodes, &Value::Object(params))?;
    let rendered = render_answer_table(&table, args.output, &args.snapshot.display().to_string())?;
    print!("{rendered}");
    Ok(())
}

/// Runs `diff`.
///
/// # Errors
/// Returns [`CliError`] on load/evaluation failure or exit code `2` when
/// `--check` detects differences.
pub fn run_diff(args: &DiffArgs) -> CliResult<()> {
    let start = Instant::now();
    let table = if !args.eager && !args.routes && args.base.is_dir() && args.candidate.is_dir() {
        let base_lazy = LazySnapshot::from_dir(&args.base)?;
        let cand_lazy = LazySnapshot::from_dir(&args.candidate)?;
        let scope_nodes = changed_devices_between_lazy(&base_lazy, &cand_lazy);
        let t = base_lazy.differential_reachability_shared(
            &cand_lazy,
            &scope_nodes,
            HeaderConstraint::default(),
        )?;
        if args.stats {
            let st = base_lazy.stats();
            let skipped = st.total_devices.saturating_sub(st.hydrated_devices);
            let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
            eprintln!(
                "[stats] devices={} hydrated={} skipped={} sidecar={} elapsed_ms={elapsed_ms:.2}",
                st.total_devices, st.hydrated_devices, skipped, st.index_loaded_from_sidecar
            );
        }
        t
    } else {
        let base_dataset = load_dataset(&args.base, args.eager, false)?;
        let cand_dataset = load_dataset(&args.candidate, args.eager, false)?;

        let base_dataplane = base_dataset.dataplane()?;
        let cand_dataplane = cand_dataset.dataplane()?;

        let t = if args.routes {
            DifferentialRoutesQuestion::new().execute(&base_dataplane, &cand_dataplane)
        } else {
            DifferentialReachabilityQuestion::new().execute(&base_dataplane, &cand_dataplane)?
        };
        if args.stats {
            emit_stats(&base_dataset, start);
        }
        t
    };

    let rendered = render_answer_table(&table, args.output, &args.candidate.display().to_string())?;
    print!("{rendered}");

    if args.check && !table.rows().is_empty() {
        return Err(CliError::verification(format!(
            "differential check detected {} difference(s)",
            table.rows().len()
        )));
    }
    Ok(())
}

fn changed_devices_between_lazy(base: &LazySnapshot, cand: &LazySnapshot) -> Vec<String> {
    let base_names: std::collections::BTreeSet<String> = base.device_names().into_iter().collect();
    let cand_names: std::collections::BTreeSet<String> = cand.device_names().into_iter().collect();
    let mut changed = Vec::new();
    for name in base_names.union(&cand_names) {
        if !base_names.contains(name) || !cand_names.contains(name) {
            changed.push(name.clone());
            continue;
        }
        let b_txt = base.read_device_source(name).ok().map(|(_, s)| s);
        let c_txt = cand.read_device_source(name).ok().map(|(_, s)| s);
        if b_txt != c_txt {
            changed.push(name.clone());
        }
    }
    changed
}

/// Runs `multicast` subcommands.
///
/// # Errors
/// Returns [`CliError`] on load/query error or exit code `2` for `rpf --check`.
pub fn run_multicast(cmd: &MulticastCommand) -> CliResult<()> {
    match cmd {
        MulticastCommand::Trace(args) => {
            let dataset = load_dataset(&args.snapshot, false, false)?;
            let mut params = Map::new();
            params.insert("group".to_string(), json!(args.group));
            if let Some(src) = &args.src {
                params.insert("source".to_string(), json!(src));
            }
            if let Some(vrf) = &args.vrf {
                params.insert("vrf".to_string(), json!(vrf));
            }
            let table = dispatch_question(&dataset, "multicast_tree", &[], &Value::Object(params))?;
            let rendered =
                render_answer_table(&table, args.output, &args.snapshot.display().to_string())?;
            print!("{rendered}");
            Ok(())
        }
        MulticastCommand::Rpf(args) => {
            let dataset = load_dataset(&args.snapshot, false, false)?;
            let table = dispatch_question(&dataset, "multicast_rpf_audit", &[], &Value::Null)?;
            let rendered =
                render_answer_table(&table, args.output, &args.snapshot.display().to_string())?;
            print!("{rendered}");
            if args.check && !table.rows().is_empty() {
                return Err(CliError::verification(format!(
                    "multicast RPF audit reported {} row(s)",
                    table.rows().len()
                )));
            }
            Ok(())
        }
        MulticastCommand::Mvpn(args) => {
            let dataset = load_dataset(&args.snapshot, false, false)?;
            let table = dispatch_question(&dataset, "mvpn_pmsi_status", &[], &Value::Null)?;
            let rendered =
                render_answer_table(&table, args.output, &args.snapshot.display().to_string())?;
            print!("{rendered}");
            Ok(())
        }
    }
}

/// Runs `acl` subcommands.
///
/// # Errors
/// Returns [`CliError`] on load/query error or exit code `2` for `shadow --check`.
pub fn run_acl(cmd: &AclCommand) -> CliResult<()> {
    match cmd {
        AclCommand::Test(args) => {
            let dataset = load_dataset(&args.snapshot, false, false)?;
            let mut params = Map::new();
            params.insert("node".to_string(), json!(args.node));
            params.insert("filter".to_string(), json!(args.filter));
            params.insert("src_ip".to_string(), json!(args.src));
            params.insert("dst_ip".to_string(), json!(args.dst));
            params.insert("ip_protocol".to_string(), json!(args.proto));
            if let Some(dport) = args.dport {
                params.insert("dst_port".to_string(), json!(dport));
            }
            let table = dispatch_question(&dataset, "test_filters", &[], &Value::Object(params))?;
            let rendered =
                render_answer_table(&table, args.output, &args.snapshot.display().to_string())?;
            print!("{rendered}");
            Ok(())
        }
        AclCommand::Shadow(args) => {
            let dataset = load_dataset(&args.snapshot, false, false)?;
            let req_nodes = args.node.iter().cloned().collect::<Vec<_>>();
            let table = dispatch_question(
                &dataset,
                "filter_line_reachability",
                &req_nodes,
                &Value::Null,
            )?;
            let rendered =
                render_answer_table(&table, args.output, &args.snapshot.display().to_string())?;
            print!("{rendered}");
            if args.check && !table.rows().is_empty() {
                return Err(CliError::verification(format!(
                    "ACL shadow check detected {} shadowed/unreachable line(s)",
                    table.rows().len()
                )));
            }
            Ok(())
        }
    }
}

/// Runs `policy` subcommands.
///
/// # Errors
/// Returns [`CliError`] on load/query failure.
pub fn run_policy(cmd: &PolicyCommand) -> CliResult<()> {
    match cmd {
        PolicyCommand::Search(args) => {
            let dataset = load_dataset(&args.snapshot, false, false)?;
            let mut params = Map::new();
            params.insert("node".to_string(), json!(args.node));
            params.insert("policy".to_string(), json!(args.policy));
            params.insert("action".to_string(), json!(args.action));
            if let Some(prefix) = &args.prefix {
                params.insert("prefix".to_string(), json!(prefix));
            }
            let table = dispatch_question(
                &dataset,
                "search_route_policies",
                &[],
                &Value::Object(params),
            )?;
            let rendered =
                render_answer_table(&table, args.output, &args.snapshot.display().to_string())?;
            print!("{rendered}");
            Ok(())
        }
    }
}
