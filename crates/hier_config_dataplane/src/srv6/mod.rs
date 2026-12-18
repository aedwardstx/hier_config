#![allow(clippy::doc_markdown)]
//! SRv6 (RFC 8986 / RFC 8754 / RFC 9800 uSID `NEXT-C-SID` / RFC 9252 / RFC 9352 / RFC 9855)
//! dataplane engine, Local SID Table (MySID), uSID carrier compression, and SRv6 TI-LFA.

pub mod control_plane;
pub mod sid_table;
pub mod usid;

use hier_config_topology::NetworkSnapshot;

use crate::mpls::{FlexAlgoTables, TrafficEngineeringDb};

pub use control_plane::synthesize_srv6_dataplane;
pub use sid_table::{
    Srv6Dataplane, Srv6HeadendEntry, Srv6LocalSidEntry, Srv6LocalSidTable, Srv6LocatorRoute,
    Srv6ResolvedPolicy, Srv6TiLfaBackup,
};
pub use usid::{
    build_locator_function_sid, extract_active_usid, extract_block_bits, locator_usid,
    pack_usid_carriers, shift_usid_da,
};

/// Returns `true` if any device in `snapshot` configures SRv6.
/// Fast `O(N)` check ensuring zero overhead on non-SRv6 snapshots.
#[must_use]
pub fn snapshot_has_srv6(snapshot: &NetworkSnapshot) -> bool {
    snapshot.devices().values().any(|dev_cfg| {
        let dev = &dev_cfg.model;
        dev.srv6
            .as_deref()
            .is_some_and(|s| s.enabled || !s.locators.is_empty() || !s.static_sids.is_empty())
    })
}

/// Computes the converged [`Srv6Dataplane`] for `snapshot` (or returns [`Srv6Dataplane::empty()`]
/// in `O(N)` when no device configures SRv6).
#[must_use]
pub fn compute_srv6_dataplane(
    snapshot: &NetworkSnapshot,
    ted: &TrafficEngineeringDb,
    flex_algo: &FlexAlgoTables,
) -> Srv6Dataplane {
    if !snapshot_has_srv6(snapshot) {
        return Srv6Dataplane::empty();
    }
    synthesize_srv6_dataplane(snapshot, ted, flex_algo)
}
