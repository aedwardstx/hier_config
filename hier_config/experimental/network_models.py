"""Strongly-typed immutable models, builders, and result containers for :class:`Network`."""

from __future__ import annotations

import json
from enum import StrEnum
from typing import TYPE_CHECKING, Generic, TypeVar, cast, overload

from hier_config._hier_config_rust import AnswerTable, Flow, Trace
from hier_config.models import BaseModel

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Sequence

    _StrOrSeq = str | Sequence[str] | None
    _IntOrSeq = int | Sequence[int] | None

_T = TypeVar("_T", bound=BaseModel)
_S = TypeVar("_S", str, int)

_TCP_FIN = 0x01
_TCP_SYN = 0x02
_TCP_RST = 0x04
_TCP_ACK = 0x10


def _norm_tuple(value: _S | Sequence[_S] | None, scalar: type[_S]) -> tuple[_S, ...]:
    if value is None:
        return ()
    if isinstance(value, (str, int)):
        return (value,) if isinstance(value, scalar) else ()
    return tuple(value)


class Verdict(StrEnum):
    """Epistemic verification verdict based on unmodeled residual config lines."""

    PROVEN = "proven"
    CONDITIONAL = "conditional"
    UNVERIFIABLE = "unverifiable"

    @classmethod
    def parse(cls, value: str) -> Verdict:
        """Normalize a verdict string into a :class:`Verdict` member."""
        lower = value.strip().lower()
        if lower == "conditional":
            return cls.CONDITIONAL
        if lower == "unverifiable":
            return cls.UNVERIFIABLE
        return cls.PROVEN


class QueryResult(Generic[_T]):
    """Strongly-typed, immutable sequence of query records with table/JSON export."""

    def __init__(
        self,
        items: tuple[_T, ...],
        *,
        table: AnswerTable | None = None,
    ) -> None:
        self._items = items
        self._table = table

    def __len__(self) -> int:
        return len(self._items)

    def __bool__(self) -> bool:
        return bool(self._items)

    def __iter__(self) -> Iterator[_T]:
        return iter(self._items)

    @overload
    def __getitem__(self, index: int) -> _T: ...

    @overload
    def __getitem__(self, index: slice) -> tuple[_T, ...]: ...

    def __getitem__(self, index: int | slice) -> _T | tuple[_T, ...]:
        return self._items[index]

    def __eq__(self, other: object) -> bool:
        if isinstance(other, QueryResult):
            other_res = cast("QueryResult[BaseModel]", other)
            return self._items == other_res._items
        if isinstance(other, tuple):
            return self._items == other
        return NotImplemented

    __hash__ = None  # type: ignore[assignment]

    def __repr__(self) -> str:
        return f"QueryResult({self._items!r})"

    def filter(self, predicate: Callable[[_T], bool]) -> QueryResult[_T]:
        """Return a new :class:`QueryResult` containing only items matching ``predicate``."""
        return QueryResult(tuple(item for item in self._items if predicate(item)))

    def assert_empty(self, message: str | None = None) -> None:
        """Raise :class:`AssertionError` if this result contains any records."""
        if self._items:
            detail = message or f"expected 0 records, found {len(self._items)}"
            raise AssertionError(detail)

    def assert_all(
        self,
        predicate: Callable[[_T], bool],
        message: str | None = None,
    ) -> None:
        """Raise :class:`AssertionError` if any record fails ``predicate``."""
        failing = [item for item in self._items if not predicate(item)]
        if failing:
            detail = (
                message
                or f"{len(failing)} of {len(self._items)} record(s) failed assertion"
            )
            raise AssertionError(detail)

    def to_dicts(self) -> list[dict[str, object]]:
        """Serialize every record to a plain dictionary."""
        return [item.model_dump() for item in self._items]

    def to_columns(self) -> dict[str, list[object]]:
        """Return a column-oriented dict for zero-dependency Polars/Pandas handoff."""
        dicts = self.to_dicts()
        if not dicts:
            return {}
        keys = list(dicts[0].keys())
        return {key: [row.get(key) for row in dicts] for key in keys}

    def to_json(self) -> str:
        """Serialize all records to a JSON array string."""
        return json.dumps(self.to_dicts(), indent=2)

    def to_table(self) -> AnswerTable | None:
        """Return the underlying :class:`AnswerTable`, if backed by one."""
        return self._table


class Packet(BaseModel):
    """Human-friendly concrete packet header specification converting to :class:`Flow`."""

    src_ip: str
    dst_ip: str
    ip_protocol: int
    src_port: int = 49152
    dst_port: int = 0
    icmp_type: int = 0
    icmp_code: int = 0
    tcp_flags: int = 0

    @classmethod
    def tcp(
        cls,
        src: str,
        dst: str,
        dport: int,
        *,
        sport: int = 49152,
        flags: str = "S",
    ) -> Packet:
        """Build a TCP packet using flag letters (``S``, ``A``, ``F``, ``R``)."""
        upper = flags.upper()
        bitmask = (
            (_TCP_SYN if "S" in upper else 0)
            | (_TCP_ACK if "A" in upper else 0)
            | (_TCP_FIN if "F" in upper else 0)
            | (_TCP_RST if "R" in upper else 0)
        )
        return cls(
            src_ip=src,
            dst_ip=dst,
            ip_protocol=6,
            src_port=sport,
            dst_port=dport,
            tcp_flags=bitmask,
        )

    @classmethod
    def udp(
        cls,
        src: str,
        dst: str,
        dport: int,
        *,
        sport: int = 49152,
    ) -> Packet:
        """Build a UDP packet."""
        return cls(
            src_ip=src,
            dst_ip=dst,
            ip_protocol=17,
            src_port=sport,
            dst_port=dport,
        )

    @classmethod
    def icmp(
        cls,
        src: str,
        dst: str,
        *,
        icmp_type: int = 8,
        icmp_code: int = 0,
    ) -> Packet:
        """Build an ICMP packet (defaults to Echo Request)."""
        return cls(
            src_ip=src,
            dst_ip=dst,
            ip_protocol=1,
            src_port=0,
            dst_port=0,
            icmp_type=icmp_type,
            icmp_code=icmp_code,
        )

    def to_flow(self) -> Flow:
        """Convert to a native dataplane :class:`Flow`."""
        return Flow(
            self.src_ip,
            self.dst_ip,
            ip_protocol=self.ip_protocol,
            src_port=self.src_port,
            dst_port=self.dst_port,
            icmp_type=self.icmp_type,
            icmp_code=self.icmp_code,
            tcp_flags=self.tcp_flags,
        )


class Traffic(BaseModel):
    """Human-friendly symbolic traffic space specification for BDD queries."""

    src_ips: tuple[str, ...] = ()
    dst_ips: tuple[str, ...] = ()
    ip_protocols: tuple[int, ...] = ()
    src_ports: tuple[int, ...] = ()
    dst_ports: tuple[int, ...] = ()

    @classmethod
    def _transport(
        cls,
        proto: int,
        *,
        src: _StrOrSeq = None,
        dst: _StrOrSeq = None,
        sport: _IntOrSeq = None,
        dport: _IntOrSeq = None,
    ) -> Traffic:
        return cls(
            src_ips=_norm_tuple(src, str),
            dst_ips=_norm_tuple(dst, str),
            ip_protocols=(proto,),
            src_ports=_norm_tuple(sport, int),
            dst_ports=_norm_tuple(dport, int),
        )

    @classmethod
    def any(
        cls,
        *,
        src: _StrOrSeq = None,
        dst: _StrOrSeq = None,
    ) -> Traffic:
        """Match any IPv4/IPv6 traffic optionally constrained by ``src`` / ``dst``."""
        return cls(
            src_ips=_norm_tuple(src, str),
            dst_ips=_norm_tuple(dst, str),
        )

    @classmethod
    def tcp(
        cls,
        *,
        src: _StrOrSeq = None,
        dst: _StrOrSeq = None,
        sport: _IntOrSeq = None,
        dport: _IntOrSeq = None,
    ) -> Traffic:
        """Match symbolic TCP traffic (protocol 6)."""
        return cls._transport(6, src=src, dst=dst, sport=sport, dport=dport)

    @classmethod
    def udp(
        cls,
        *,
        src: _StrOrSeq = None,
        dst: _StrOrSeq = None,
        sport: _IntOrSeq = None,
        dport: _IntOrSeq = None,
    ) -> Traffic:
        """Match symbolic UDP traffic (protocol 17)."""
        return cls._transport(17, src=src, dst=dst, sport=sport, dport=dport)

    @classmethod
    def icmp(
        cls,
        *,
        src: _StrOrSeq = None,
        dst: _StrOrSeq = None,
    ) -> Traffic:
        """Match symbolic ICMP traffic (protocol 1)."""
        return cls._transport(1, src=src, dst=dst)


class HydrationStats(BaseModel):
    """Hydration and pull-tier telemetry for a :class:`Network`."""

    total_devices: int
    hydrated_devices: int
    blobs_read: int
    full_rehydrations: int
    ip_index_scans: int
    dataplane_builds: int
    tier0_queries: int
    tier1_queries: int
    tier2_queries: int
    tier3_queries: int
    hydrated_cache_bytes: int = 0
    hydrated_cache_max_bytes: int = 0
    cache_hits: int = 0
    cache_evictions: int = 0
    fib_reuses: int = 0
    index_loaded_from_sidecar: bool = False
    incremental_reload_files: int = 0


class BgpSessionRecord(BaseModel):
    """Strongly-typed BGP session compatibility result."""

    node: str
    vrf: str
    local_as: int | None
    local_ip: str | None
    remote_node: str | None
    remote_as: int | None
    remote_ip: str | None
    session_type: str
    status: str
    reason: str

    @property
    def is_established(self) -> bool:
        """Whether the session compatibility status is ``UNIQUE_MATCH``."""
        return self.status == "UNIQUE_MATCH"


class ShadowedRuleRecord(BaseModel):
    """Strongly-typed unreachable / shadowed ACL rule result."""

    node: str
    filter_name: str
    address_family: str
    unreachable_line_index: int
    blocking_lines: tuple[int, ...]
    independently_unmatchable: bool


class RouteRecord(BaseModel):
    """Strongly-typed converged RIB route entry."""

    node: str
    vrf: str
    network: str
    protocol: str
    admin_distance: int
    metric: int
    next_hop_type: str
    next_hop_ip: str | None
    next_hop_interface: str | None
    next_vrf: str | None
    tag: int | None


class Layer3LinkRecord(BaseModel):
    """Strongly-typed synthesized Layer 3 adjacency."""

    node1: str
    interface1: str
    ip1: str
    node2: str
    interface2: str
    ip2: str
    prefix: str
    vrf: str


class StructureRecord(BaseModel):
    """Strongly-typed named configuration structure entry."""

    node: str
    structure_kind: str
    structure_name: str


class FlowChangeRecord(BaseModel):
    """Concrete flow equivalence class that changed disposition across a staged change."""

    start_location: str
    flow: str
    reference_disposition: str
    candidate_disposition: str


class ReachabilityDiff(BaseModel):
    """Differential reachability summary between baseline and staged networks."""

    changed_flow_count: int
    dropped_count: int
    added_count: int
    regressions: tuple[FlowChangeRecord, ...] = ()
    exposures: tuple[FlowChangeRecord, ...] = ()

    @property
    def has_regressions(self) -> bool:
        """Whether any previously accepted flow is now dropped."""
        return self.dropped_count > 0

    @property
    def has_new_exposures(self) -> bool:
        """Whether any previously dropped flow became newly accepted."""
        return self.added_count > 0

    def assert_no_regressions(self) -> None:
        """Raise :class:`AssertionError` with concrete broken flows if any regressed."""
        if self.has_regressions:
            preview = "; ".join(
                f"{r.start_location} [{r.flow}]: "
                f"{r.reference_disposition} -> {r.candidate_disposition}"
                for r in self.regressions[:3]
            )
            suffix = f": {preview}" if preview else ""
            msg = (
                f"staged network introduced {self.dropped_count} reachability "
                f"regression(s) ({self.changed_flow_count} total changed flow "
                f"classes){suffix}"
            )
            raise AssertionError(msg)

    def raise_if_regressed(self) -> None:
        """Alias for :meth:`assert_no_regressions`."""
        self.assert_no_regressions()

    def assert_no_new_exposures(self) -> None:
        """Raise :class:`AssertionError` if any previously dropped flow is now accepted."""
        if self.has_new_exposures:
            preview = "; ".join(
                f"{r.start_location} [{r.flow}]: "
                f"{r.reference_disposition} -> {r.candidate_disposition}"
                for r in self.exposures[:3]
            )
            suffix = f": {preview}" if preview else ""
            msg = (
                f"staged network introduced {self.added_count} newly exposed "
                f"flow class(es){suffix}"
            )
            raise AssertionError(msg)


class TraceResult:
    """Strongly-typed traceroute outcome with ECMP traces and epistemic verdict."""

    def __init__(
        self,
        *,
        traces: tuple[Trace, ...],
        accepted: bool,
        verdict: str,
        unknowns: AnswerTable,
        table: AnswerTable,
    ) -> None:
        self._traces = traces
        self._accepted = accepted
        self._verdict = Verdict.parse(verdict)
        self._unknowns = unknowns
        self._table = table

    @property
    def traces(self) -> tuple[Trace, ...]:
        """Concrete ECMP :class:`Trace` paths."""
        return self._traces

    @property
    def accepted(self) -> bool:
        """Whether at least one trace ended in an accepted disposition."""
        return self._accepted

    @property
    def dispositions(self) -> tuple[str, ...]:
        """Final disposition string of each ECMP trace path."""
        return tuple(trace.disposition for trace in self._traces)

    @property
    def verdict(self) -> Verdict:
        """Path-scoped epistemic :class:`Verdict`."""
        return self._verdict

    @property
    def unknowns(self) -> AnswerTable:
        """Path-scoped Unknowns Ledger covering only traversed devices."""
        return self._unknowns

    def assert_accepted(self) -> None:
        """Raise :class:`AssertionError` when no trace path was accepted."""
        if not self._accepted:
            msg = (
                f"expected packet to be accepted, got dispositions "
                f"{self.dispositions!r} (verdict={self._verdict.value!r})"
            )
            raise AssertionError(msg)

    def assert_denied(self) -> None:
        """Raise :class:`AssertionError` when any trace path was accepted."""
        if self._accepted:
            msg = (
                f"expected packet to be denied, got dispositions "
                f"{self.dispositions!r} (verdict={self._verdict.value!r})"
            )
            raise AssertionError(msg)

    def to_table(self) -> AnswerTable:
        """Return the tabular :class:`AnswerTable` representation of this trace."""
        return self._table

    def __len__(self) -> int:
        return len(self._traces)

    def __iter__(self) -> Iterator[Trace]:
        return iter(self._traces)

    def __getitem__(self, index: int) -> Trace:
        return self._traces[index]

    def __repr__(self) -> str:
        return (
            f"TraceResult(accepted={self._accepted!r}, "
            f"dispositions={self.dispositions!r}, verdict={self._verdict.value!r})"
        )


class PolicyPathResult(BaseModel):
    """Strongly-typed firewall policy-path report with epistemic verdict."""

    forward_path_count: int
    reverse_path_count: int
    asymmetric_return_risk: bool
    minimal_cut_set: tuple[str, ...]
    verdict: Verdict
    raw_json: str

    def to_dict(self) -> dict[str, object]:
        """Parse the underlying JSON payload into a plain dictionary."""
        parsed: object = json.loads(self.raw_json)
        if not isinstance(parsed, dict):
            msg = f"unexpected policy_path payload type: {type(parsed).__name__}"
            raise TypeError(msg)
        mapping = cast("dict[object, object]", parsed)
        return {str(k): v for k, v in mapping.items()}
