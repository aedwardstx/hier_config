//! Fleet routing skeleton re-exports backed by the unified
//! [`hier_config_questions_core::skeleton`] v2 engine.

pub use hier_config_questions_core::{
    skeleton::CohortEdgeSummary, skeleton::DeviceGraphSummary, skeleton::DeviceRoutingSkeleton,
    skeleton::FleetRoutingSkeleton, skeleton::PROTO_BGP, skeleton::PROTO_L1, skeleton::PROTO_L2,
    skeleton::PROTO_L3, skeleton::PROTO_TUNNEL, skeleton::PROTO_VXLAN,
    skeleton::scan_config_text_skeleton, skeleton::skeleton_from_neutral,
};
