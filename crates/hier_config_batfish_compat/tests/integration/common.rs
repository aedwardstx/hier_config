#![allow(dead_code)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use hier_config_batfish_compat::{BatfishSnapshotLoader, LoadedSnapshot};
use hier_config_dataplane::Dataplane;
use hier_config_ir::{DEFAULT_VRF, IpPrefix};
use hier_config_route_arena::RouteProtocol;
use hier_config_symbolic::{Flow, TcpFlags};

pub(crate) const BF_RES: &str = "projects/batfish/src/test/resources/org/batfish";
pub(crate) const AIO_RES: &str = "projects/allinone/src/test/resources/org/batfish";

macro_rules! require_corpus {
    ($name:expr) => {
        crate::common::require_corpus!($name, None)
    };
    ($name:expr, $sub:expr) => {{
        let Some(corpus) = crate::common::find_corpus_with_subdir($sub) else {
            eprintln!("skipping {}: corpus not found", $name);
            return;
        };
        corpus
    }};
}
pub(crate) use require_corpus;

pub(crate) fn is_readable_dir(path: &Path) -> bool {
    path.is_dir() && fs::read_dir(path).is_ok()
}

pub(crate) fn find_corpus_with_subdir(subdir: Option<&str>) -> Option<PathBuf> {
    let readable = |root: &Path| match subdir {
        Some(sub) => is_readable_dir(&root.join(sub)),
        None => is_readable_dir(root),
    };
    if let Ok(env_path) = std::env::var("BATFISH_CORPUS_DIR") {
        let p = PathBuf::from(env_path);
        return readable(&p).then_some(p);
    }
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .ok()?;
    let direct = workspace_root.join(".cache/batfish-corpus");
    if readable(&direct) {
        return Some(direct);
    }
    let dot_git = workspace_root.join(".git");
    if dot_git.is_file()
        && let Ok(content) = fs::read_to_string(&dot_git)
        && let Some(gitdir) = content.trim().strip_prefix("gitdir:").map(str::trim)
    {
        let gitdir_path = PathBuf::from(gitdir);
        if let Some(main_repo) = gitdir_path
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        {
            let candidate = main_repo.join(".cache/batfish-corpus");
            if readable(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

pub(crate) fn load_and_converge(corpus: &Path, rel_dir: &str) -> (LoadedSnapshot, Dataplane) {
    let dir = corpus.join(rel_dir);
    assert!(
        dir.is_dir(),
        "expected upstream testrig directory at {}",
        dir.display()
    );
    let snap = BatfishSnapshotLoader::new()
        .load(&dir)
        .unwrap_or_else(|err| panic!("failed to load testrig '{rel_dir}': {err}"));
    assert!(
        !snap.snapshot.devices().is_empty(),
        "testrig '{rel_dir}' loaded 0 devices"
    );
    let dp = Dataplane::from_snapshot(&snap.snapshot);
    assert!(
        dp.report().converged,
        "testrig '{rel_dir}' did not converge: {:?}",
        dp.report()
    );
    (snap, dp)
}

pub(crate) fn has_rib_route(dp: &Dataplane, node: &str, vrf: &str, prefix_str: &str) -> bool {
    let prefix: IpPrefix = prefix_str.parse().expect("valid prefix");
    dp.vrf_rib(node, vrf)
        .and_then(|rib| rib.routes_for_prefix(prefix))
        .is_some_and(|routes| !routes.is_empty())
}

pub(crate) fn has_rib_route_with_protocol(
    dp: &Dataplane,
    node: &str,
    vrf: &str,
    prefix_str: &str,
    proto: RouteProtocol,
) -> bool {
    let prefix: IpPrefix = prefix_str.parse().expect("valid prefix");
    dp.vrf_rib(node, vrf)
        .and_then(|rib| rib.routes_for_prefix(prefix))
        .is_some_and(|routes| routes.iter().any(|r| r.protocol == proto))
}

pub(crate) fn assert_rib_proto(
    dp: &Dataplane,
    node: &str,
    vrf: &str,
    prefix_str: &str,
    proto: RouteProtocol,
) {
    assert!(
        has_rib_route_with_protocol(dp, node, vrf, prefix_str, proto),
        "{node} ({vrf}) missing {proto:?} route {prefix_str}"
    );
}

pub(crate) fn assert_no_rib(dp: &Dataplane, node: &str, vrf: &str, prefix_str: &str) {
    assert!(
        !has_rib_route(dp, node, vrf, prefix_str),
        "{node} ({vrf}) unexpectedly has route {prefix_str}"
    );
}

pub(crate) fn rib_p(dp: &Dataplane, node: &str, pfx: &str, proto: RouteProtocol) {
    assert_rib_proto(dp, node, DEFAULT_VRF, pfx, proto);
}

pub(crate) fn no_rib(dp: &Dataplane, node: &str, pfx: &str) {
    assert_no_rib(dp, node, DEFAULT_VRF, pfx);
}

pub(crate) fn p4(s: &str) -> Ipv4Addr {
    s.parse().expect("valid IPv4")
}

pub(crate) const fn icmp_flow(src: Ipv4Addr, dst: Ipv4Addr) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 1,
        src_port: 0,
        dst_port: 0,
        icmp_type: 8,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    }
}

pub(crate) const fn tcp_flow(src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 6,
        src_port: 49_152,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    }
}
