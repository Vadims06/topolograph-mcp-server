# schemas.py
from typing import Literal, Optional, TypedDict, List, Union
from typing_extensions import NotRequired


class Node(TypedDict):
    type: str  # "node"
    node_id: str  # the router's key in the graph (the identifier as recorded for a router the graph no longer has); an IS-IS router without a TE Router ID has a minted 127.0.0.x key
    display_name: str  # not an identifier
    systemid: Optional[str]  # IS-IS System ID, null for OSPF and BGP-only routers
    router_id: Optional[str]  # the Router ID; null when the graph holds only a minted key


class Network(TypedDict):
    type: str  # "network"
    prefix: str


class Link(TypedDict):
    type: str  # "link"
    edge_key: Optional[str]  # null for a link the graph holds no single edge for
    src: Node
    dst: Node
    local_ip_address: Optional[str]  # the interface address of src
    remote_ip_address: Optional[str]  # the interface address of dst
    cost: Optional[int]


class NetworkUpDownEvent(TypedDict):
    event_detected_by: Node
    graph_time: str
    timestamp: str
    watcher_time: str
    event_status: str
    watcher_name: str
    isis_level: Optional[int]  # 1 or 2; null for OSPF
    event_name: str
    event_object: Network
    area: str
    asn: str
    new_cost: Optional[int]  # null when the object went down, and for a TE change
    old_cost: Optional[int]  # null when the object came up, and for a TE change
    protocol: str
    local_ip_address: str
    subnet_type: str
    int_ext_subtype: int
    object_status: str


class NetworkMetricChangeEvent(TypedDict):
    event_detected_by: Node
    graph_time: str
    timestamp: str
    watcher_time: str
    event_status: str
    watcher_name: str
    isis_level: Optional[int]  # 1 or 2; null for OSPF
    event_name: str
    event_object: Network
    area: str
    asn: str
    new_cost: Optional[int]  # null when the object went down, and for a TE change
    old_cost: Optional[int]  # null when the object came up, and for a TE change
    protocol: str
    local_ip_address: str
    subnet_type: str
    int_ext_subtype: int
    object_status: str


class HostUpDownEvent(TypedDict):
    event_detected_by: Node
    graph_time: str
    timestamp: str
    watcher_time: str
    event_status: str
    watcher_name: str
    isis_level: Optional[int]  # 1 or 2; null for OSPF
    event_name: str
    event_object: Link
    area: str
    asn: str
    new_cost: Optional[int]  # null when the object went down, and for a TE change
    old_cost: Optional[int]  # null when the object came up, and for a TE change
    protocol: str
    object_status: str


class LinkMetricChangeEvent(TypedDict):
    event_detected_by: Node
    graph_time: str
    timestamp: str
    watcher_time: str
    event_status: str
    watcher_name: str
    isis_level: Optional[int]  # 1 or 2; null for OSPF
    event_name: str
    event_object: Link
    area: str
    asn: str
    new_cost: Optional[int]  # null when the object went down, and for a TE change
    old_cost: Optional[int]  # null when the object came up, and for a TE change
    protocol: str
    object_status: str


class Pagination(TypedDict):
    page: int
    per_page: int
    total: int
    total_pages: int


class NetworkEventsResponse(TypedDict):
    items: List[Union[NetworkUpDownEvent, NetworkMetricChangeEvent]]  # oldest first; the kind is event_name, the state event_status
    pagination: Pagination


class SrEvent(TypedDict):
    """An SRv6 or SR-MPLS change; the other fields depend on the kind."""
    event_name: Literal["srv6_locator", "srv6_end_x", "sr_capability", "prefix_sid", "adj_sid"]
    event_detected_by: Node
    event_object: Union[Link, Network, Node]


class AdjacencyEventsResponse(TypedDict):
    items: List[Union[HostUpDownEvent, LinkMetricChangeEvent, SrEvent]]  # link, TE, SRv6 and SR events; oldest first
    pagination: Pagination


class EventsSummaryItem(TypedDict):
    event_object: Union[Link, Network]
    event_status: str  # "up" | "down" | "changed", at the end of the window
    down_count: int
    up_count: int
    change_count: int
    start_time: str  # ISO 8601, the first change in the window
    end_time: str  # ISO 8601, the last change in the window
    longest_calm_sec: Optional[int]  # None when it went down, only came up or changed fewer than twice


class EventsSummaryResponse(TypedDict):
    graph_time: str
    watcher_name: Optional[str]
    items: List[EventsSummaryItem]
    pagination: Pagination


# functional form: "from" is a Python keyword
CspfPathResponse = TypedDict("CspfPathResponse", {
    "from": NotRequired[Node],
    "requested_from": NotRequired[str],  # the source as sent, when the graph has no such router
    "to": NotRequired[Node],
    "requested": NotRequired[str],  # the target as sent, when the graph has no such router
    "cost": Optional[int],
    "paths": List[dict],  # {cost, nodes, links}
    "reason": str,
    "reason_code": NotRequired[Optional[str]],
    "binding_constraints": NotRequired[Optional[List]],
})


class Graph(TypedDict):
    graph_time: str
    timestamp: str
    hosts: dict
    networks: dict
    areas: List[str]  # OSPF "0.0.0.0", IS-IS "49.0001"
    watcher_name: NotRequired[Optional[str]]
    protocols: List[str]  # this graph's IGP, plus bgp when a BGP epoch is bound
    is_from_watcher: bool  # whether from watcher


class BgpGraph(TypedDict):
    graph_time: str
    timestamp: str
    nodes: NotRequired[list]
    sessions: NotRequired[list]


class BgpNode(Node):
    asn: NotRequired[Union[int, str]]
    role: NotRequired[str]  # speaker, peer
    device_role: NotRequired[str]
    label: NotRequired[str]
    router_ip: NotRequired[str]
    rib_view: NotRequired[Optional[str]]
    can_build_path: NotRequired[bool]
    assumptions: NotRequired[List[str]]  # import_not_observed, reflection_assumed
    observed_by: NotRequired[List[Node]]


class BgpSession(TypedDict):
    src: Node
    dst: Node
    local_ip: NotRequired[str]
    peer_ip: NotRequired[str]
    asn: NotRequired[Union[int, str]]
    peer_type: NotRequired[int]
    families: NotRequired[List[str]]
    policies: NotRequired[List[str]]
    igp_relation: NotRequired[str]  # intra-domain, inter-domain, external
    bgp_session_type: NotRequired[str]  # ibgp, ebgp


class BgpRoute(TypedDict):
    prefix: str
    afi: NotRequired[int]
    safi: NotRequired[int]
    rd: NotRequired[Optional[str]]
    vrf: NotRequired[Optional[str]]
    nexthop: NotRequired[Optional[Node]]  # the router that holds nexthop_address in a session of the same BGP graph, else null
    nexthop_address: NotRequired[Optional[str]]
    labels: NotRequired[List[int]]
    bmp_source: NotRequired[List[Node]]
    bmp_ribs: NotRequired[List[str]]
    peer_ip: NotRequired[Optional[str]]
    path_id: NotRequired[Optional[int]]
    route_targets: NotRequired[List[str]]
    as_path: NotRequired[List[str]]
    local_pref: NotRequired[Optional[int]]
    med: NotRequired[Optional[int]]
    origin: NotRequired[Optional[str]]
    originator: NotRequired[Optional[Node]]
    cluster_list: NotRequired[List[str]]
    communities: NotRequired[List[str]]
    large_communities: NotRequired[List[str]]
    extended_communities: NotRequired[List[str]]


class BgpRouteSummary(TypedDict):
    rib_view: Optional[str]
    total: int
    by_ribs: List[dict]
    adj_rib_out: int


class BgpRouteDiffRow(TypedDict):
    prefix: str
    diff_status: str  # added, withdrawn, changed
    diff_prev: NotRequired[dict]


class BgpBinding(TypedDict):
    bgp_graph_time: str
    igp_graph_time: str
    matched_nodes: List[Node]
    source_coverage: float
    state: str  # bound, partial, needs_mapping


class VrfAddressFamily(TypedDict):
    afi: str
    safi: str
    import_rts: List[str]
    export_rts: List[str]


class Vrf(TypedDict):
    node: Node
    rd: str
    name: str
    observed_at: str
    address_families: List[VrfAddressFamily]


class VpnRow(TypedDict):
    name: Optional[str]  # VRF name, when known; else grouped by route target
    route_targets: List[str]
    route_distinguishers: List[str]
    vni: Optional[int]
    l3vni: Optional[int]
    prefix_count: int


class BgpNodesResponse(TypedDict):
    items: List[BgpNode]
    pagination: Pagination


class BgpSessionsResponse(TypedDict):
    items: List[BgpSession]
    pagination: Pagination


class BgpRoutesResponse(TypedDict):
    items: List[BgpRoute]
    pagination: Pagination


class BgpRouteCompareResponse(TypedDict):
    items: List[BgpRouteDiffRow]


class BgpBindingsResponse(TypedDict):
    items: List[BgpBinding]


class VrfInventoryResponse(TypedDict):
    items: List[Vrf]


class VpnsResponse(TypedDict):
    items: List[VpnRow]
    pagination: Pagination
    # Router-scoped only (list_vpns(router_id=...)):
    evidence: NotRequired[str]  # loc_rib, adj_rib_in, loc_rib_reflected, adj_rib_out
    can_build_path: NotRequired[bool]
    assumptions: NotRequired[List[str]]
