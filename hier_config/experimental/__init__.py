"""Experimental network-analysis, vendor-neutral IR, and verification APIs.

Importing any module under ``hier_config.experimental`` emits a one-time
:class:`HierConfigExperimentalWarning` (a :class:`FutureWarning` subclass) to
signal that signatures, schemas, and behavior may change between minor ``4.x``
releases without a major version bump.

Silence the warning in CI or scripts with either::

    warnings.filterwarnings("ignore", category=HierConfigExperimentalWarning)

or by setting the environment variable ``HIER_CONFIG_SILENCE_EXPERIMENTAL=1``.
"""

from __future__ import annotations

from hier_config._hier_config_rust import (
    AnswerTable,
    AssertionResult,
    AuditFinding,
    AuditReport,
    BgpProcessView,
    DeviceConfig,
    Flow,
    InterfacesView,
    InterfaceView,
    LazySnapshot,
    ManagementView,
    NetworkAuditSuite,
    NetworkSnapshot,
    NeutralConfig,
    OspfProcessView,
    OverlaysView,
    PolicyView,
    RoutingView,
    SecurityView,
    SemanticDiff,
    SemanticDiffEntry,
    ServicesView,
    SwitchingView,
    SystemView,
    Trace,
    UnmodeledResidualError,
    VrfsView,
    VrfView,
    assert_all_flows_accepted,
    assert_no_flows_accepted,
    assert_no_shadowed_filter_lines,
    assert_zero_undefined_references,
)
from hier_config.experimental._warnings import HierConfigExperimentalWarning
from hier_config.experimental.network import (
    DeviceHandle,
    Network,
    StagedNetwork,
)
from hier_config.experimental.network_models import (
    BgpSessionRecord,
    FlowChangeRecord,
    HydrationStats,
    Layer3LinkRecord,
    Packet,
    PolicyPathResult,
    QueryResult,
    ReachabilityDiff,
    RouteRecord,
    ShadowedRuleRecord,
    StructureRecord,
    TraceResult,
    Traffic,
    Verdict,
)

__all__ = (
    "AnswerTable",
    "AssertionResult",
    "AuditFinding",
    "AuditReport",
    "BgpProcessView",
    "BgpSessionRecord",
    "DeviceConfig",
    "DeviceHandle",
    "Flow",
    "FlowChangeRecord",
    "HierConfigExperimentalWarning",
    "HydrationStats",
    "InterfaceView",
    "InterfacesView",
    "Layer3LinkRecord",
    "LazySnapshot",
    "ManagementView",
    "Network",
    "NetworkAuditSuite",
    "NetworkSnapshot",
    "NeutralConfig",
    "OspfProcessView",
    "OverlaysView",
    "Packet",
    "PolicyPathResult",
    "PolicyView",
    "QueryResult",
    "ReachabilityDiff",
    "RouteRecord",
    "RoutingView",
    "SecurityView",
    "SemanticDiff",
    "SemanticDiffEntry",
    "ServicesView",
    "ShadowedRuleRecord",
    "StagedNetwork",
    "StructureRecord",
    "SwitchingView",
    "SystemView",
    "Trace",
    "TraceResult",
    "Traffic",
    "UnmodeledResidualError",
    "Verdict",
    "VrfView",
    "VrfsView",
    "assert_all_flows_accepted",
    "assert_no_flows_accepted",
    "assert_no_shadowed_filter_lines",
    "assert_zero_undefined_references",
)
