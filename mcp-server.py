# server.py
from fastmcp import FastMCP
from fastmcp.server.auth import AccessToken, AuthProvider, RemoteAuthProvider, TokenVerifier
from fastmcp.server.dependencies import get_http_request
from mcp.types import ToolAnnotations
import requests
from starlette.requests import Request
from pydantic import Field
from typing import Annotated, Literal, Optional, List, Union
import asyncio
import hashlib
import os
import json
import logging
from pathlib import Path
import time

# Import schemas from separate file
from schemas import (
    NetworkEventsResponse,
    AdjacencyEventsResponse,
    EventsSummaryResponse,
    CspfPathResponse,
    BgpGraph,
    BgpRouteSummary,
    BgpBinding,
    BgpNodesResponse,
    BgpSessionsResponse,
    BgpRoutesResponse,
    BgpRouteCompareResponse,
    BgpBindingsResponse,
    VrfInventoryResponse,
    VpnsResponse,
)


logging.basicConfig(level=logging.DEBUG)


# Site origin that is both the authorization server and the API host, e.g. https://topolograph.com.
# Unset (self-hosted, CI) leaves the server without HTTP-layer auth: a caller's API token is
# forwarded as before and the API alone decides.
PUBLIC_URL = os.getenv("TOPOLOGRAPH_PUBLIC_URL", "").strip().rstrip("/")

# Revocation reaches the MCP server this late; one userinfo call per request would load the API.
TOKEN_CACHE_TTL_SEC = 30
# A flood of random bearers must not become a flood of userinfo calls.
REJECTED_CACHE_TTL_SEC = 5
TOKEN_CACHE_MAX = 10000
# Unknown bearers cost one userinfo call each; at most this many run at once, the rest wait.
USERINFO_CONCURRENCY = 4


def _remember(cache: dict[str, float], key: str, now: float, ttl_sec: float) -> None:
    """Expired entries are swept only when full, so a flood of rejections stays O(1) each."""
    if len(cache) >= TOKEN_CACHE_MAX:
        for stale in [k for k, until in cache.items() if until <= now]:
            del cache[stale]
        if len(cache) >= TOKEN_CACHE_MAX:
            return
    cache[key] = now + ttl_sec


class TopolographTokenVerifier(TokenVerifier):
    """Rejects a dead token with 401 here, so the client re-authorizes instead of seeing a tool error."""

    def __init__(self, public_url: str):
        super().__init__(base_url=public_url)
        self.userinfo_url = f"{public_url}/oauth/agent/userinfo"
        self.verified_until: dict[str, float] = {}
        self.rejected_until: dict[str, float] = {}
        self.userinfo_slots = asyncio.Semaphore(USERINFO_CONCURRENCY)

    async def verify_token(self, token: str) -> AccessToken | None:
        key = hashlib.sha256(token.encode()).hexdigest()
        now = time.monotonic()
        if self.rejected_until.get(key, 0) > now:
            return None
        if self.verified_until.get(key, 0) > now:
            return AccessToken(token=token, client_id="topolograph", scopes=[])
        async with self.userinfo_slots:
            response = await asyncio.to_thread(
                requests.get, self.userinfo_url, headers={"Authorization": f"Bearer {token}"}, timeout=10)
        # The wait for a slot and the call can outlast a cache lifetime
        now = time.monotonic()
        if response.status_code != 200:
            self.verified_until.pop(key, None)
            _remember(self.rejected_until, key, now, REJECTED_CACHE_TTL_SEC)
            return None
        _remember(self.verified_until, key, now, TOKEN_CACHE_TTL_SEC)
        return AccessToken(token=token, client_id="topolograph", scopes=[])


def create_auth_provider(public_url: str) -> AuthProvider | None:
    """Advertises Topolograph as the authorization server so a CLI can sign in through the browser."""
    if not public_url:
        return None
    return RemoteAuthProvider(
        token_verifier=TopolographTokenVerifier(public_url),
        authorization_servers=[public_url],
        base_url=public_url,
        resource_name="Topolograph MCP",
    )


mcp = FastMCP(
    name="OSPF_Analyser",
    instructions="""
              Read-only access to OSPF/IS-IS graphs, MPLS TE, BGP and VPN/EVPN data stored in Topolograph.
              Answer routing-domain questions from these tools, not from model knowledge or shell commands.
              Pick the data set first: an IGP graph_time from get_all_graphs, or a BGP epoch from list_bgp_graphs.
              Quote the graph_time used and report empty results as unknown, not as absence.""",
    # server.json is the one place the release version is written
    version=json.loads(Path(__file__).with_name("server.json").read_text())["version"],
    auth=create_auth_provider(PUBLIC_URL),
)

# Base URL for your Flask+Connexion API
API_BASE = os.getenv("TOPOLOGRAPH_API_BASE", "")
if not API_BASE:
    raise ValueError("TOPOLOGRAPH_API_BASE environment variable is not set")

# Read-only mode hides mutation tools (upload_graph, add_lsp, update_lsp,
# delete_lsp) from tools/list entirely, instead of merely rejecting calls to
# them at runtime. Defaults to enabled: agent-facing deployments should opt
# into write access explicitly, not the other way around. Fails closed: only
# a recognized "disable" value turns it off, so a blank or misspelled value
# (e.g. an unset Compose substitution) stays read-only instead of silently
# exposing every mutation tool.
READ_ONLY = os.getenv("TOPOLOGRAPH_MCP_READ_ONLY", "true").strip().lower() not in ("0", "false", "no", "off")

# a host behind a reverse proxy sets 127.0.0.1 so the plain-HTTP port is not public
BIND_HOST = os.getenv("TOPOLOGRAPH_MCP_HOST", "0.0.0.0")


def get_auth_headers():
    """Get authentication headers for API requests"""

    # Try to get token from request context first
    try:
        request: Request = get_http_request()
        auth_header = request.headers.get('Authorization', '')
        logging.debug(f"Authorization header present: {bool(auth_header)}")
        if auth_header.startswith('Bearer '):
            token = auth_header.split(' ', 1)[1]
            logging.debug("Using bearer token from request context for authentication")
            return {
                "Authorization": f"Bearer {token}",
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json"
            }
    except Exception as e:
        logging.debug(f"Could not get token from request context: {e}")

    return {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json"
    }


def _require_write_enabled():
    """Defense-in-depth guard for mutation tools. Read-only mode is primarily
    enforced by hiding write/destructive tools from tools/list (see
    mcp.exclude_tags below); this guard protects against a
    mutation tool being reachable despite that -- e.g. a future registration
    or configuration regression -- and must never be the only safeguard.
    """
    if READ_ONLY:
        raise PermissionError(
            "This Topolograph MCP server is running in read-only mode "
            "(TOPOLOGRAPH_MCP_READ_ONLY=true); mutation tools are disabled."
        )


# The agent passes this on to a user who is not signed in, instead of the bare API text.
SIGN_IN_REQUIRED = (
    "Not signed in to Topolograph. On topolograph.com, sign in to ask about your graphs. "
    "On a self-hosted Topolograph, set a valid Topolograph API token for the agent."
)


def raise_for_status_with_context(resp, graph_time: str = ""):
    """Like resp.raise_for_status(), but on error transfers the backend's own
    message (the JSON 'detail' or 'error' field) with its machine-readable
    'code' and 'action', and appends the graph_time, so the agent can report
    exactly what the API said, act on the code, and name the snapshot.
    """
    if resp.ok:
        return
    if resp.status_code == 401:
        raise ValueError(SIGN_IN_REQUIRED)
    try:
        body = resp.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        body = {}
    message = (body.get("detail") or body.get("error") or resp.text or "request failed").strip().rstrip(".")
    hints = [f"{key}={body[key]}" for key in ("code", "action") if body.get(key)]
    if resp.status_code == 429:
        hints.append(f"retry_after_sec={resp.headers.get('Retry-After', 'unknown')}")
    if hints:
        message = f"{message} ({', '.join(hints)})"
    raise ValueError(f"{message} in graph_time {graph_time}" if graph_time else message)


def require_watcher_graph(graph_time: str):
    """Reject event queries on non-watcher graphs. Manually uploaded / YAML graphs
    are not monitored and have no events; reporting 'no events' for them is misleading.
    """
    resp = requests.get(f"{API_BASE}/graph/{graph_time}", headers=get_auth_headers())
    raise_for_status_with_context(resp, graph_time)
    if not resp.json().get("is_from_watcher"):
        raise ValueError(
            f"graph_time {graph_time} is not monitored by a watcher (manually "
            f"uploaded), so it has no events; use a graph with is_monitored=true"
        )


# Descriptions shared by several tools, shown in each tool's input schema.
GraphTime = Annotated[str, Field(description="Graph name with date, hours and host count, e.g. 01Sep2025_12h44m36s_8_hosts, or the slug, which stays the same when the graph is refreshed or renamed; get_all_graphs lists both, the newest graph included")]
GraphTimeOrWatcher = Annotated[str, Field(description="Graph name or slug, or the name of your OSPF/IS-IS watcher (Enterprise) to read its newest snapshot with events up to now; the answer then names that snapshot in graph_time")]
BgpGraphTime = Annotated[str, Field(description="The BGP graph epoch to query (see list_bgp_graphs)")]
Page = Annotated[int, Field(description="Page number, 1-indexed")]
PerPage = Annotated[int, Field(description="Items per page")]
At = Annotated[Optional[str], Field(description="ISO 8601 moment; state with watcher events applied up to it")]
MtId = Annotated[Optional[int], Field(ge=0, le=4095, description="IS-IS topology the path runs in (0 is the default topology, the one unless the user or an error names another). A topology that is not in the graph is refused; a prefix advertised only in another topology is refused with an error naming it")]
StartTime = Annotated[Optional[str], Field(description="Start time in ISO 8601 format, e.g. 2025-06-30T20:00:00Z")]
EndTime = Annotated[Optional[str], Field(description="End time in ISO 8601 format; defaults to current time")]
LastMinutes = Annotated[Optional[int], Field(description="Minutes to look back from now; overrides start_time and end_time")]
Prefix = Annotated[Optional[str], Field(description="CIDR is an exact match; an address returns every covering route, longest prefix first")]
Vni = Annotated[Optional[int], Field(description="EVPN L2VNI")]
Vrf = Annotated[Optional[str], Field(description="VRF name, resolved to its RDs across the bound epoch's own routers")]
RouteTarget = Annotated[Optional[str], Field(description="Any of the route's route targets")]
RouteDistinguisher = Annotated[Optional[str], Field(description="Route distinguisher")]
Mac = Annotated[Optional[str], Field(description="EVPN MAC address, exact match")]


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_graph_by_time(graph_time: GraphTime):
    """
    Fetch a graph by graph name from Topolograph API.
    graph name is a string with included date and hours and number of hosts, i.e 01Sep2025_12h44m36s_8_hosts
    """
    url = f"{API_BASE}/graph/{graph_time}"
    resp = requests.get(url, headers=get_auth_headers())
    raise_for_status_with_context(resp, graph_time)
    return resp.json()

@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_all_graphs(
    protocol: Annotated[Optional[str], Field(description="Filter graphs by protocol (ospf, ospfv3, isis, yaml)")] = None,
    area: Annotated[Optional[str], Field(description="Filter graphs by area, in any spelling: \"0\", \"0.0.0.0\", \"49.0001\"")] = None,
    is_monitored: Annotated[Optional[bool], Field(description="true = only watcher-received graphs, false = only manually uploaded")] = None,
    name: Annotated[Optional[str], Field(description="Case-insensitive substring over graph_time, watcher_name or the name the user gave the graph, e.g. \"before_maintenance\"")] = None,
    latest_only: Annotated[bool, Field(description="Return only the newest graph of each network among those matching the filters: one per watcher, and for uploads one per set of routers")] = False,
    page: Page = 1,
    per_page: PerPage = 50,
) -> dict:
    """
    Description:
        This tool retrieves available graphs from the Topolograph API with optional
        filtering. This tool is a first step for all analysis.
        One account often holds several networks (an OSPF and an IS-IS one, several sites):
        latest_only=true answers one graph for each. An uploaded graph that lacks an area of an
        older one does not replace it, so both are listed.
        Each graph reports two monitoring flags:
          - is_from_watcher: the graph was received from a watcher (vs manually uploaded).
            Only such graphs have events; filter with is_monitored=true when answering
            change/event questions.
          - is_live: the source watcher is currently sending heartbeats.

    Output fields:
        dict with keys:
            items: list of graphs, each with is_from_watcher and is_live flags,
                name (what the user calls the graph) and slug (names it in the other tools)
            pagination: page, per_page, total, total_pages

    Equivalent to GET /graph with query parameters.
    """
    url = f"{API_BASE}/graph"
    params: dict = {"page": page, "per_page": per_page}
    if protocol:
        params["protocol"] = protocol
    if area:
        params["area"] = area
    if is_monitored is not None:
        params["is_monitored"] = str(is_monitored).lower()
    if name:
        params["name"] = name
    if latest_only:
        params["latest_only"] = "true"

    resp = requests.get(url, headers=get_auth_headers(), params=params)
    raise_for_status_with_context(resp)
    return resp.json()


@mcp.tool(
    tags={"write"},
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=True),
)
def upload_graph(graph: Annotated[dict, Field(description="Graph to upload, sent as the JSON body of POST /graph")]):
    """
    Upload a new graph into Topolograph API.
    Equivalent to POST /graph with JSON body.
    """
    _require_write_enabled()
    url = f"{API_BASE}/graph"
    resp = requests.post(url, json=graph, headers=get_auth_headers())
    raise_for_status_with_context(resp)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_network_by_graph_time(
    graph_time: GraphTime,
    network_w_digit_mask: Annotated[Optional[str], Field(description="Network with mask, e.g. 10.0.0.0/24; finds all devices which terminate it")] = None,
    ip_address: Annotated[Optional[str], Field(description="IP address to find which network it belongs to")] = None,
    node_id: Annotated[Optional[str], Field(description="Exact node identifier (no hostname or case-insensitive lookup); finds all networks terminated by the node. OSPF: Router ID, e.g. \"10.10.10.1\"; IS-IS: System ID, e.g. \"1921.6800.1001\"")] = None,
    filter_type: Annotated[Optional[Literal['all', 'backuped_only', 'non_backuped_only']], Field(description="Lists the networks of the graph by backup status; not with network_w_digit_mask, ip_address or node_id")] = None,
    at: Annotated[Optional[str], Field(description="ISO 8601 moment; state with watcher events applied up to it. ")] = None,
    page: Annotated[int, Field(description="Page number, 1-indexed, of the list read with filter_type or at; check pagination.total")] = 1,
    per_page: Annotated[int, Field(description="Items per page of the list read with filter_type or at")] = 50,
):
    """
    Fetch network data by explicit graph_time.

    Description:
        This tool retrieves network information for a specific graph time.
        Universal tool that works with both OSPF and IS-IS protocols.
        Use 'node_id' to find all networks terminated by a specific node.
        Use 'ip_address' to find which network a specific IP belongs to.

    Output fields:
        dict with items: network objects {type: network, prefix} with is_backuped,
        areas, and advertised_by: [{type: node, node_id, display_name, systemid, router_id, cost, area (null for an external route),
        metric_type: intra, E1, E2, or null on IS-IS}]. The same item for every query:
        a lookup by node_id or address lists each matching network with all its advertisers.

    Examples:
        - get_network_by_graph_time("graph123", node_id="10.10.10.1")  # All networks terminated by OSPF Router ID
        - get_network_by_graph_time("graph123", node_id="1921.6800.1001")  # All networks terminated by IS-IS System ID
        - get_network_by_graph_time("graph123", ip_address="192.168.1.5")  # Find network for IP 192.168.1.5

    Equivalent to GET /network/{graph_time}, or GET /graph/{graph_time}/networks with filter_type or with at alone.
    """
    is_lookup = bool(network_w_digit_mask or ip_address or node_id)
    if filter_type or (at and not is_lookup):
        if is_lookup:
            raise ValueError("filter_type cannot be combined with network_w_digit_mask, ip_address or node_id")
        params = {"filter_type": filter_type} if filter_type else {}
        if at:
            params["at"] = at
        params.update(page=page, per_page=per_page)
        resp = requests.get(f"{API_BASE}/graph/{graph_time}/networks", headers=get_auth_headers(), params=params)
        raise_for_status_with_context(resp, graph_time)
        return resp.json()
    url = f"{API_BASE}/network/{graph_time}"
    params = {}
    if network_w_digit_mask:
        params["network_w_digit_mask"] = network_w_digit_mask
    if ip_address:
        params["ip_address"] = ip_address
    if node_id:
        params["node_id"] = node_id
    if at:
        params["at"] = at

    resp = requests.get(url, headers=get_auth_headers(), params=params)
    raise_for_status_with_context(resp, graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_graph_status(graph_time: GraphTime) -> dict:
    """
    Get the status of a graph based on its health.

    Description:
        This tool returns the status of a graph including connectivity information
        and various event counts.

    Output fields:
        dict: A dictionary containing status information with keys:
            - status: The overall status (ok, warning, critical, no_monitoring_data: no watcher monitors the graph)
            - details: Dictionary with detailed information including:
                - is_connected: Boolean indicating if graph is connected (Полносвязный граф)
                - up_node_events: Count of node up events (Восстановление узла)
                - down_node_events: Count of node down events (Падение узла)
                - all_host_up_down_events: Count of all host up/down events
                - network_up_down_events: Count of network up/down events (Падение сети)
                - adjacency_cost_change_events: Count of adjacency cost change events (изменение стоимости линка)
                - top_unstable_devices: Top-N node objects, each with event_count, sorted desc (самые нестабильные устройства)

    Equivalent to GET /graph/{graph_time}/status.
    """
    url = f"{API_BASE}/graph/{graph_time}/status"
    resp = requests.get(url, headers=get_auth_headers())
    raise_for_status_with_context(resp, graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_network_events(
    graph_time: GraphTime,
    start_time: StartTime = None,
    end_time: EndTime = None,
    last_minutes: LastMinutes = None,
    prefix: Annotated[Optional[str], Field(min_length=1, description="Only the events of this network, e.g. 10.0.12.0/30")] = None,
    node: Annotated[Optional[str], Field(min_length=1, description="Only the events this router reported; node id, display name, Router ID or IS-IS System ID")] = None,
    page: Page = 1,
    per_page: Annotated[int, Field(description="Events per page")] = 50,
) -> NetworkEventsResponse:
    """
    Description:
        This tool returns networks events: network up/down and network cost change events.
        Use this tool only to get details about networks events.
        Asked about one network, pass prefix: the answer then holds its events only.
        Events exist ONLY for watcher-monitored graphs (is_monitored=true).
        Manually uploaded or YAML graphs are not monitored and have no events;
        first call get_all_graphs(is_monitored=true, latest_only=true): it answers
        one graph per network, and a question that names no graph is about each of them.

    Output fields:
        NetworkEventsResponse: A dictionary with keys:
            - items: one page of network events, oldest first, each once: NetworkUpDownEvent (event_status up or down) and
              NetworkMetricChangeEvent (event_status changed). The kind is event_name, the state event_status.
              old_cost is null for a network that came up, new_cost for one that went down.
            - pagination: page, per_page, total, total_pages
        In every event event_detected_by is the router that advertised the change, a node
        {type: node, node_id, display_name, systemid, router_id}; event_object is the network {type: network, prefix}.

    Equivalent to GET /events/{graph_time}/networks.
    """
    require_watcher_graph(graph_time)
    url = f"{API_BASE}/events/{graph_time}/networks"
    params = {"page": page, "per_page": per_page}
    if last_minutes:
        params["last_minutes"] = last_minutes
    else:
        if start_time:
            params["start_time"] = start_time
        if end_time:
            params["end_time"] = end_time
    if prefix is not None:
        params["prefix"] = prefix
    if node is not None:
        params["node"] = node

    resp = requests.get(url, headers=get_auth_headers(), params=params)
    raise_for_status_with_context(resp, graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_adjacency_events(
    graph_time: GraphTime,
    start_time: StartTime = None,
    end_time: EndTime = None,
    last_minutes: LastMinutes = None,
    node: Annotated[Optional[List[Annotated[str, Field(min_length=1)]]], Field(min_length=1, max_length=2, description="One router: only the events it reported or is an end of. Two routers: only the events of the links between them. Node id, display name, Router ID or IS-IS System ID")] = None,
    page: Page = 1,
    per_page: Annotated[int, Field(description="Events per page")] = 50,
) -> AdjacencyEventsResponse:
    """
    Description:
        This tool returns links/adjacencies events including nodes/hosts up/down events, as one paged list.
        Use this tool only to get details about nodes/hosts events.
        Asked about one link, pass its two routers in node; about one router, pass that router.
        SRv6 locator and End.X changes are also returned here.
        Events exist ONLY for watcher-monitored graphs (is_monitored=true).
        Manually uploaded or YAML graphs are not monitored and have no events;
        first call get_all_graphs(is_monitored=true, latest_only=true): it answers
        one graph per network, and a question that names no graph is about each of them.

    Output fields:
        AdjacencyEventsResponse: A dictionary with keys:
            - items: one page of events, oldest first, each once. The kind is event_name and the state event_status
              (up, down or changed): adjacency (a link went down or came up),
              metric (a link cost changed), temetric (TE attribute change), srv6_locator and srv6_end_x (SRv6 changes; locator prefix and algorithm, SID,
              and the LAN neighbor router as a node when the link does not name it), sr_capability,
              prefix_sid and adj_sid. Changed events include attribute/old_value/new_value, and non-down events include item.
              old_cost is null for an adjacency that came up, new_cost for one that went down.
              A temetric event read from history has te_changes: {attribute, before, after} against the link's
              previous TE state; after null means the link no longer advertises that attribute.
              In every event event_detected_by is the router that reported it, a node
              {type: node, node_id, display_name, systemid, router_id}; event_object is what changed: the link
              {type: link, edge_key, src, dst, local_ip_address, remote_ip_address, cost} for adjacency, metric, temetric,
              srv6_end_x and adj_sid events (both routers report an up or a down of the same link; for the other changes src is the
              router that changed), the network {type: network, prefix} for
              srv6_locator and prefix_sid events, a node for sr_capability events.
            - pagination: page, per_page, total, total_pages

    Equivalent to GET /events/{graph_time}/adjacency.
    """
    require_watcher_graph(graph_time)
    url = f"{API_BASE}/events/{graph_time}/adjacency"
    params = {"page": page, "per_page": per_page}
    if last_minutes:
        params["last_minutes"] = last_minutes
    else:
        if start_time:
            params["start_time"] = start_time
        if end_time:
            params["end_time"] = end_time
    if node is not None:
        params["node"] = node

    resp = requests.get(url, headers=get_auth_headers(), params=params)
    raise_for_status_with_context(resp, graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_events_summary(
    graph_time: GraphTime,
    start_time: StartTime = None,
    end_time: EndTime = None,
    last_minutes: LastMinutes = None,
    page: Page = 1,
    per_page: Annotated[int, Field(description="Items per page")] = 50,
) -> EventsSummaryResponse:
    """
    Description:
        This tool tells what changed in a window: per link, LAN or prefix how often, between which times and the
        longest calm, so you can say what is still down, what flapped and how steadily without scanning raw events.
        It reads adjacency up/down, IGP cost changes of links, prefix up/down and prefix cost changes; TE attributes,
        SR, SRv6 and router flags are in the events of get_adjacency_events.
        Events exist ONLY for watcher-monitored graphs (is_monitored=true);
        first call get_all_graphs(is_monitored=true, latest_only=true): it answers
        one graph per network, and a question that names no graph is about each of them.
        To read the events of an item, pass its start_time and end_time to get_adjacency_events with the two
        routers of the link in node, or to get_network_events with the prefix.

    Output fields:
        EventsSummaryResponse: A dictionary with keys:
            - graph_time, watcher_name
            - items: the objects that are down now first, then the most changed. Each has event_object (a link or
              a prefix), event_status (the state at the end of the window, "up" or "down"; a link is down until both its
              routers tell it is back, a prefix is up while any router advertises it; "changed" for a cost), down_count, up_count and change_count (how often it went down, came up and changed its cost;
              a break told by both routers counts once; a down_count of 1 or more means it went down in the window, also when event_status is up now; 0 means it only appeared), start_time and end_time (its first and last change in the
              window) and longest_calm_sec (whole seconds from a recovery to the next down, for a cost between two
              changes; null when it went down, only came up or changed fewer than twice)
            - pagination: page, per_page, total, total_pages

    Equivalent to GET /events/{graph_time}/summary.
    """
    require_watcher_graph(graph_time)
    url = f"{API_BASE}/events/{graph_time}/summary"
    params = {"page": page, "per_page": per_page}
    if last_minutes:
        params["last_minutes"] = last_minutes
    else:
        if start_time:
            params["start_time"] = start_time
        if end_time:
            params["end_time"] = end_time

    resp = requests.get(url, headers=get_auth_headers(), params=params)
    raise_for_status_with_context(resp, graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_nodes(
    graph_time: GraphTimeOrWatcher,
    protocol: Annotated[Optional[str], Field(description="Only return if graph matches protocol (ospf, ospfv3, isis, yaml, bgp)")] = None,
    watcher: Annotated[Optional[bool], Field(description="true for watcher-uploaded graphs, false for manually parsed")] = None,
    area: Annotated[Optional[str], Field(description="Only return if graph contains this area, in any spelling: \"0\", \"0.0.0.0\", \"49.0001\"")] = None,
    abr: Annotated[Optional[bool], Field(description="OSPF role filter: true returns only Area Border Routers (false: only non-ABRs)")] = None,
    asbr: Annotated[Optional[bool], Field(description="OSPF role filter: true returns only AS Boundary Routers (false: only non-ASBRs)")] = None,
    overload: Annotated[Optional[bool], Field(description="IS-IS filter: true returns only routers with the overload (OL) bit set")] = None,
    attached: Annotated[Optional[bool], Field(description="IS-IS filter: true returns only routers with the attached (ATT) bit set")] = None,
    maxmetric: Annotated[Optional[bool], Field(description="OSPF filter: true returns only routers in max-metric (RFC 3137 stub router) state")] = None,
    vni: Annotated[Optional[int], Field(description="protocol=\"bgp\" only: keep the routers that are a VTEP for this L2VNI")] = None,
    vrf: Annotated[Optional[str], Field(description="protocol=\"bgp\" only: keep the routers that are a VTEP for this VRF's L3VNI")] = None,
    rt: Annotated[Optional[str], Field(description="protocol=\"bgp\" only: keep the routers whose resolved RIB view carries this route target")] = None,
    page: Page = 1,
    per_page: PerPage = 50,
    at: At = None,
) -> dict:
    """
    Get a paginated list of nodes/routers from a graph.

    Description:
        Returns structured node data including hostname, system ID, network count,
        areas, IS-IS flag, and node_attributes (role flags). Supports pre-filtering by
        protocol, watcher origin, area, and node role flag before returning results.
        neighbors_count is the number of adjacent routers, parallel links to one
        router counted once; networks_count is the number of prefixes on a node.
        protocol="bgp" answers "which leaves carry VNI/VRF X" (vni/vrf/rt) and
        "which routers are BGP speakers" -- rows then carry can_build_path
        instead of the IGP node fields above.

    Output fields:
        dict with keys:
            items: list of node objects {type: node, node_id, display_name, systemid, router_id} with
                   hostname, systemid, neighbors_count, networks_count, areas, is_isis,
                   node_attributes (role flags: {"abr":1,"asbr":0,"maxmetric":0} for OSPF, {"overload":1,"attached":0} for IS-IS)
                   srv6_locators (IS-IS SRv6 only, absent when none: per level number, locators with prefix, mt_id, algorithm, metric and
                   end_sids, each with sid and behavior, the RFC 8986 code point, e.g. 1 End, 5 End.X, 18 End.DT6, 19 End.DT4, 20 End.DT46)
            pagination: page, per_page, total, total_pages

    Equivalent to GET /graph/{graph_time}/nodes.
    """
    url = f"{API_BASE}/graph/{graph_time}/nodes"
    params: dict = {"page": page, "per_page": per_page}
    if protocol:
        params["protocol"] = protocol
    if watcher is not None:
        params["watcher"] = str(watcher).lower()
    if area:
        params["area"] = area
    # Node role flags forwarded as node-attribute filters (e.g. ?abr=1); the API treats any
    # such query arg as an exact match on the node_attributes map.
    for flag_name, flag_value in (("abr", abr), ("asbr", asbr), ("overload", overload), ("attached", attached), ("maxmetric", maxmetric)):
        if flag_value is not None:
            params[flag_name] = int(flag_value)
    for name, value in (("vni", vni), ("vrf", vrf), ("rt", rt)):
        if value is not None:
            params[name] = value
    if at:
        params["at"] = at
    if protocol != "bgp":
        params["include"] = "neighbors"

    resp = requests.get(url, headers=get_auth_headers(), params=params)
    raise_for_status_with_context(resp, graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_edges(
    graph_time: GraphTimeOrWatcher,
    src_node: Annotated[Optional[str], Field(description="Filter edges by source node name")] = None,
    dst_node: Annotated[Optional[str], Field(description="Filter edges by destination node name")] = None,
    protocol: Annotated[Optional[str], Field(description="Graph-level filter (ospf, ospfv3, isis, yaml)")] = None,
    watcher: Annotated[Optional[bool], Field(description="Graph-level filter: watcher-uploaded vs manually parsed")] = None,
    area: Annotated[Optional[str], Field(description="Graph-level filter by area")] = None,
    edge_query_params: Annotated[Optional[dict], Field(description="Edge attribute filters as flat key=value pairs, exact match or range operators, e.g. {\"weight\": 10, \"temetric__gt\": 100}")] = None,
    include: Annotated[Optional[List[str]], Field(description="Extra MPLS-TE fields, hidden by default: \"lsp_left_bw\" (TE bandwidth left on each edge after placed LSP tunnels), \"lsps\" (LSP tunnels traversing the edge), \"is_te_link\" (true when the link advertises at least one optional TE value; a zero counts, interface and neighbor addresses do not); every link carries edge_key")] = None,
    page: Page = 1,
    per_page: PerPage = 50,
    is_te_link: Annotated[Optional[bool], Field(description="true keeps only TE links, false only links that are not; any other type is rejected with HTTP 400")] = None,
    admin_include_all: Annotated[Optional[List[str]], Field(description="Admin groups (affinity, colour) a link must carry, all of them: on an IS-IS or OSPF graph bit numbers, e.g. [\"5\"] finds every link with bit 5 set; on a YAML diagram affinity names")] = None,
    admin_include_any: Annotated[Optional[List[str]], Field(description="Admin groups, a link must carry at least one of them, e.g. [\"4\", \"6\"] for \"group 4 or 6\"")] = None,
    admin_exclude_any: Annotated[Optional[List[str]], Field(description="Admin groups, a link must carry none of them, e.g. [\"5\"] for \"links without group 5\"; a link without groups passes")] = None,
    srlg: Annotated[Optional[int], Field(description="SRLG id a link must be in")] = None,
    srlg_exclude: Annotated[Optional[List[int]], Field(description="SRLG ids a link must be in none of")] = None,
    mt_id: Annotated[Optional[int], Field(ge=0, le=4095, description="Links of this IS-IS topology: 0 the standard one (IPv4), 2 IPv6")] = None,
    at: At = None,
) -> dict:
    """
    Get edges from a graph with optional filtering.

    Description:
        Returns a paginated list of edges. Supports graph-level pre-filters (protocol,
        watcher, area) and per-edge attribute filters. Useful for queries like
        "all IS-IS L1 edges" or "edges with max_rsrv_link_bw < 10Gbps".
        Each link is listed once per direction. How many neighbors a router has is
        neighbors_count of get_nodes. Results are paginated; read all pages (see
        pagination.total_pages) before counting.

        Attribute filters use exact match or range operators:
          weight=10, temetric__gt=100, unreserved_bw_0__lt=1000000000
        TE attributes (when present): temetric, max_link_bw,
          max_rsrv_link_bw, unreserved_bw_0..7.
          Links of an admin group are found with admin_include_all,
          admin_include_any and admin_exclude_any, which combine; links of an
          SRLG with srlg and srlg_exclude.
        IS-IS: isis_level=1 or isis_level=2 (also matches a link in both levels)
        User-defined attributes (e.g. isp_provider=verizon) are also supported.

    Output fields:
        dict with keys:
            items: list of link objects {type: link, edge_key, src node, dst node,
                   local_ip_address, remote_ip_address (null when unknown), cost} with optional TE/IS-IS/user-defined attrs;
                   parallel links have different edge_key values
                   srv6_end_x (IS-IS SRv6 only, absent when the link has none): End.X SIDs of the link, each with sid, behavior,
                   neighbor (the LAN neighbor router as a node, null for point-to-point), mt_id and isis_level
                   isis_levels (IS-IS only: the levels the link is in, [1, 2] for both, null outside IS-IS)
                   admin_groups: the admin groups of the link, e.g. ["4", "5"]; absent when it advertises none
                   mt_metrics (IS-IS multi-topology only): metric per topology, 0 is the standard one (IPv4), 2 is IPv6. A link with
                   no key 0 carries no IPv4 traffic, and its cost is the metric of the topology it is in. Absent: topology 0 only
            pagination: page, per_page, total, total_pages

    Equivalent to GET /graph/{graph_time}/edges.
    """
    url = f"{API_BASE}/graph/{graph_time}/edges"
    params: dict = {"page": page, "per_page": per_page}
    if src_node:
        params["src_node"] = src_node
    if dst_node:
        params["dst_node"] = dst_node
    if protocol:
        params["protocol"] = protocol
    if watcher is not None:
        params["watcher"] = str(watcher).lower()
    if area:
        params["area"] = area
    if include:
        params["include"] = ",".join(include)
    if is_te_link is not None:
        params["is_te_link"] = str(is_te_link).lower()
    for name, values in (("admin_include_all", admin_include_all), ("admin_include_any", admin_include_any),
                         ("admin_exclude_any", admin_exclude_any), ("srlg_exclude", srlg_exclude)):
        if values:
            params[name] = ",".join(map(str, values))
    if srlg is not None:
        params["srlg"] = srlg
    if mt_id is not None:
        params["mt_id"] = mt_id
    if at:
        params["at"] = at
    if edge_query_params:
        params.update(edge_query_params)

    resp = requests.get(url, headers=get_auth_headers(), params=params)
    raise_for_status_with_context(resp, graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_lsps(
    graph_time: GraphTime,
    lsp_name: Annotated[Optional[str], Field(description="Get one tunnel by name instead of listing all")] = None,
    status: Annotated[Optional[str], Field(description="\"placed\" or \"unplaced\": keep only paths matching")] = None,
    via_node: Annotated[Optional[str], Field(description="Keep only paths whose CSPF-computed path visits this node (e.g. \"which tunnels cross router X\", pre-maintenance impact check)")] = None,
    via_edge: Annotated[Optional[str], Field(description="\"srcNode,dstNode\": keep only paths traversing this hop")] = None,
    via_edge_key: Annotated[Optional[str], Field(description="Exact stable edge_key (from get_edges(include=[\"edge_key\"])); disambiguates parallel/ECMP edges that via_edge alone cannot")] = None,
    include_path: Annotated[bool, Field(description="Also return each path's expanded node-name path in the list form")] = False,
) -> dict:
    """
    List MPLS TE LSP tunnels, or get one tunnel by name.

    Description:
        Each returned path already carries its last CSPF placement outcome:
        placed (bool), reason (human-readable explanation, null when placed),
        reason_code (machine-readable failure category, null when placed),
        binding_constraints (which constraints actually block it), cost (total
        path metric, null when unplaced).

        Act on reason_code, not on the wording of reason:
          disconnected -- no path exists even with every constraint lifted;
            the topology is severed and must be repaired.
          constraints_unsatisfiable -- a path DOES exist, but the request is
            too strict. Do not tell the user connectivity is broken; tell them
            which of binding_constraints to relax (bandwidth, affinity, srlg).
            More than one entry means they block only in combination, so
            relaxing just one will fail again.
          ero_strict_hop_unreachable -- a strict ERO hop has no direct edge.
          endpoint_not_found -- src or dst is not in the graph.

        Each tunnel is an lsp object {type: lsp, name, src, dst} (src and dst are nodes
        {type: node, node_id, display_name, systemid, router_id}) with its settings. A path's path is
        {cost, nodes, links} when include_path is set (always for one tunnel), null while
        unplaced; its cost stays beside it. observed_sessions[].head_end is a node.

        Getting a single tunnel by lsp_name always
        includes each path's expanded node-name path; the list form omits it
        by default (include_path=True to get it there too, since it can be
        large across many tunnels).

    Equivalent to GET /graph/{graph_time}/lsps[/{lsp_name}].
    """
    url = f"{API_BASE}/graph/{graph_time}/lsps"
    if lsp_name:
        url += f"/{lsp_name}"
        resp = requests.get(url, headers=get_auth_headers())
        raise_for_status_with_context(resp, graph_time)
        return resp.json()

    params: dict = {}
    if status:
        params["status"] = status
    if via_node:
        params["via_node"] = via_node
    if via_edge:
        params["via_edge"] = via_edge
    if via_edge_key:
        params["via_edge_key"] = via_edge_key
    if include_path:
        params["include"] = "path"

    resp = requests.get(url, headers=get_auth_headers(), params=params)
    raise_for_status_with_context(resp, graph_time)
    return resp.json()


@mcp.tool(
    tags={"write"},
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=True),
)
def add_lsp(
    graph_time: GraphTime,
    lsp: Annotated[dict, Field(description="LSP tunnel definition, sent as the JSON body of POST /graph/{graph_time}/lsps")],
) -> dict:
    """Add an MPLS TE LSP tunnel to a graph. The answer is the tunnel as an lsp object with its settings."""
    _require_write_enabled()
    url = f"{API_BASE}/graph/{graph_time}/lsps"
    resp = requests.post(url, headers=get_auth_headers(), json=lsp)
    raise_for_status_with_context(resp, graph_time)
    return resp.json()


@mcp.tool(
    tags={"write", "destructive"},
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True),
)
def update_lsp(
    graph_time: GraphTime,
    lsp_name: Annotated[str, Field(description="Name of the tunnel to update")],
    changes: Annotated[dict, Field(description="Fields to change, sent as the JSON body of the PATCH request; set a new name to rename the tunnel")],
) -> dict:
    """Update or rename an MPLS TE LSP tunnel. The answer is the tunnel as an lsp object with its settings."""
    _require_write_enabled()
    url = f"{API_BASE}/graph/{graph_time}/lsps/{lsp_name}"
    resp = requests.patch(url, headers=get_auth_headers(), json=changes)
    raise_for_status_with_context(resp, graph_time)
    return resp.json()


@mcp.tool(
    tags={"write", "destructive"},
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True),
)
def delete_lsp(
    graph_time: GraphTime,
    lsp_name: Annotated[Optional[str], Field(description="Name of the tunnel to delete; omit to delete all tunnels of the graph")] = None,
) -> dict:
    """Delete one MPLS TE LSP tunnel, or all tunnels when name is omitted."""
    _require_write_enabled()
    url = f"{API_BASE}/graph/{graph_time}/lsps"
    if lsp_name:
        url += f"/{lsp_name}"
    resp = requests.delete(url, headers=get_auth_headers())
    raise_for_status_with_context(resp, graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_shortest_path(
    graph_time: GraphTime,
    src_node: Annotated[Union[str, List[str]], Field(description="Source Router ID, e.g. \"10.10.10.1\"; a list of sources answers the union of all source-target paths (underlay)")],
    dst_node: Annotated[Optional[Union[str, List[str]]], Field(description="One destination Router ID, or several, e.g. [\"20.20.20.1\", \"30.30.30.1\"]. Optional only with sid_list, where it is the router the list should end at")] = None,
    with_lsps: Annotated[bool, Field(description="If true, account for autoroute-enabled MPLS-TE tunnels as forwarding shortcuts: the path traffic actually takes given the tunnels currently in the graph. Off by default (a signaled LSP does not redirect traffic without autoroute on the tunnel); keep it off unless the question is about MPLS TE autoroute. One dst_node only; the API rejects it with several. Not with at")] = False,
    at: Annotated[Optional[str], Field(description="ISO 8601 moment; state with watcher events applied up to it")] = None,
    sid_list: Annotated[Optional[Union[str, List[str]]], Field(description="SRv6 SID list to walk from src_node, as one string or a list; SIDs and NEXT-CSID addresses separated by spaces, commas or new lines, 1 to 64 entries. Takes one src_node; no with_lsps")] = None,
    mt_id: MtId = None,
    compression: Annotated[Optional[Literal["auto", "none", "next", "replace"]], Field(description="SRv6 SID list compression format of a single path or network path; auto keeps every list and then picks the fewest entries, absent means next. The format used is compressed.compression")] = None,
) -> dict:
    """
    Calculate the shortest path from one node to one or several destinations.

    Description:
        Plain IGP shortest path by default. For "what if this link is down" or "if I change this
        cost", use get_what_if with src_node and dst_node: it answers the paths
        before and after together with the whole-network reaction. Several dst_node values run one SPF from src_node and
        return a cost/path per target plus the union of every target's edges
        (MST-style, for colouring several VTEPs' underlay at once); with_lsps
        takes one destination only.

    Routing of the request:
      - src_node or dst_node containing "/" is an IP or network; a host is
        given as x.x.x.x/32, since a bare IP is read as an OSPF Router ID
      - src_node as a list: underlay; not with with_lsps
      - sid_list set: walks the SRv6 SID list from src_node (dst_node optional)
        instead of computing a path; use it to check an SR policy or a SID list
        from the path answer, e.g. whether it reaches dst_node

    Output fields:
        Routers, links and networks are objects with "type": node {node_id,
        display_name, systemid, router_id}, link {edge_key, src node, dst node,
        local_ip_address, remote_ip_address, cost}, network {prefix}; a path is
        {cost, nodes, links} and equal-cost paths are a list of them.
        One dst_node: dict with from, to (nodes), cost, paths, and
          links_without_backup (links on the paths with no backup). Parallel
          equal-cost links of one hop follow each other in a path's links; take
          edge_key values for get_what_if from there. Decide whether a path crosses
          a router by node_id. With with_lsps a tunnel hop is {type: lsp, name, src,
          dst, cost}. On a graph with SRv6 each path also has sid_list {mt_id,
          minimal, strict, compressed}: SIDs are {type: sid, sid, behavior, kind
          node/link, nodes: [Node]}; compressed has compression (the format used),
          offered_formats and per address the SID objects it carries; a list is
          read in the path's mt_id and is null when a SID it needs is not advertised
          there, e.g. no locators in that topology: pass mt_id of the locators (2 when
          IPv6 runs as its own topology).
        Several dst_node: dict with from and targets, a list in the order sent of
          {to, cost, paths, links_without_backup}, or {to, error} when unresolved.
        A network or address end: from/to are networks and each path has matched,
          the advertised prefix it followed.
        src_node as a list (underlay): result {from, to (node lists), paths (every
          source-target pair's paths), unreachable ([{from, to}] pairs with no path)}.
        sid_list set: dict with result {from, segments, cost, failure}. A segment has sid,
          behavior, kind, entry (list position), address, cost and paths (path objects). A list that stops
          early is an answer: failure is {entry, address, reason, at (node), owner (node)}, null when the whole
          list was walked. reason is one of not_an_address (entry is no IPv6 address), unknown_sid
          (no advertised SID matches), unreachable (the router owning the next SID cannot be
          reached), ends_before_to (the list ends elsewhere than dst_node).

    Equivalent to GET /graph/{graph_time}/path/{src_node}/{dst_node}, or with the rules above
    POST /graph/{graph_time}/srv6-path, GET /graph/{graph_time}/path/network
    or POST /graph/{graph_time}/analyse/underlay.
    """
    if sid_list:
        if mt_id is not None:
            raise ValueError("mt_id does not apply to sid_list")
        if not isinstance(src_node, str) or with_lsps or (isinstance(dst_node, list) and len(dst_node) != 1):
            raise ValueError("sid_list takes one src_node and at most one dst_node, not with_lsps")
        body = {"head": src_node, "sid_list": sid_list if isinstance(sid_list, str) else " ".join(sid_list)}
        if dst_node:
            body["to"] = dst_node[0] if isinstance(dst_node, list) else dst_node
        resp = requests.post(f"{API_BASE}/graph/{graph_time}/srv6-path", json=body,
                             params={"at": at} if at else {}, headers=get_auth_headers())
        raise_for_status_with_context(resp, graph_time)
        return resp.json()
    if not dst_node:
        raise ValueError("dst_node is required without sid_list")
    several_sources = isinstance(src_node, list)
    is_network = isinstance(src_node, str) and isinstance(dst_node, str) and "/" in src_node + dst_node
    if with_lsps and (several_sources or is_network or at):
        raise ValueError("with_lsps cannot be combined with several sources, a network or at")
    if isinstance(dst_node, list) and not dst_node:
        raise ValueError("dst_node must not be an empty list")
    if any("/" in name for name in (dst_node if isinstance(dst_node, list) else [])):
        raise ValueError("a network goes in dst_node as a string, not in a list")
    base = f"{API_BASE}/graph/{graph_time}"
    if several_sources:
        targets = dst_node if isinstance(dst_node, list) else [dst_node]
        body = {"from": src_node, "to": targets, **({"mt_id": mt_id} if mt_id is not None else {})}
        resp = requests.post(f"{base}/analyse/underlay", json=body, params={"at": at} if at else {}, headers=get_auth_headers())
        raise_for_status_with_context(resp, graph_time)
        return resp.json()
    if is_network:
        params = {"src_ip_or_network": src_node, "dst_ip_or_network": dst_node}
        if at:
            params["at"] = at
        if mt_id is not None:
            params["mt_id"] = mt_id
        if compression:
            params["compression"] = compression
        resp = requests.get(f"{base}/path/network", params=params, headers=get_auth_headers())
        raise_for_status_with_context(resp, graph_time)
        return resp.json()
    dst = ",".join(dst_node) if isinstance(dst_node, list) else dst_node
    url = f"{base}/path/{src_node}/{dst}"
    params: dict = {}
    if with_lsps:
        params["with_lsps"] = "true"
    if at:
        params["at"] = at
    if mt_id is not None:
        params["mt_id"] = mt_id
    if compression:
        params["compression"] = compression

    resp = requests.get(url, params=params, headers=get_auth_headers())
    raise_for_status_with_context(resp, graph_time)
    return resp.json()


def _get_changed_costs(changed_edge_costs: Optional[dict]) -> list[dict]:
    return [{"edge_key": key, "cost": cost} for key, cost in (changed_edge_costs or {}).items()]


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_what_if(
    graph_time: GraphTime,
    failed_edges: Annotated[Optional[List[str]], Field(description="edge_key values from get_edges for links that go down in both directions; parallel links have different edge_key values")] = None,
    failed_nodes: Annotated[Optional[List[str]], Field(description="Router names, hostnames or IS-IS System IDs of routers that fail")] = None,
    changed_edge_costs: Annotated[Optional[dict], Field(description="edge_key -> new cost of that one direction; changing both directions requires both edge_key values from get_edges(src_node, dst_node)")] = None,
    shared_media: Annotated[bool, Field(description="If true, failing one link on a multi-access segment fails every adjacency on that segment")] = False,
    at: Annotated[Optional[str], Field(description="ISO 8601 moment whose watcher-derived graph state is the simulation baseline")] = None,
    src_node: Annotated[Optional[str], Field(description="Router ID or hostname a path starts at; with dst_node the answer adds that path before and after the change")] = None,
    dst_node: Annotated[Optional[str], Field(description="Router ID, hostname, prefix or address (e.g. 0.0.0.0/0) the path goes to; for a prefix the path ends at the router the route leaves through")] = None,
    change: Annotated[str, Field(description="increase lists the links that gain shortest paths, decrease the links that lose them")] = "increase",
    page: Annotated[int, Field(description="Page of the links of each topology, from 1")] = 1,
    per_page: Annotated[int, Field(description="Links per page; the biggest changes come first")] = 50,
    mt_id: Annotated[Optional[int], Field(ge=0, le=4095, description="IS-IS topology to answer for, 0 IPv4 or 2 IPv6; omit it to get every topology of the graph, which is right unless the user names one")] = None,
) -> dict:
    """
    Predict how the network and one path react to topology or link-cost changes.

    Description:
        Use this for routers failing, links failing, or directed link costs
        changing, alone or together. "What happens if R5 fails" uses
        failed_nodes; "if link R1-R2 goes down" uses failed_edges; "if I set
        the cost of R1-R2 to 1" uses changed_edge_costs. A link is named by
        edge_key from get_edges(src_node, dst_node). An edge_key names one
        direction: "the cost between A and B" means both directions, so pass
        both keys; one direction only for "from A to B". Parallel links have
        different keys. Add src_node and dst_node when the question is about
        one path, e.g. "where will the default route of R1 leave if ...".
        Which paths get longer is told by path costs, not by the links that carry
        more paths: when a link fails or its cost grows, pass its two routers as
        src_node and dst_node; the cost of their path before and after is what every
        path that used the link gains at most.
        This is a simulation only and does not mutate the graph.

    Output fields:
        dict with result and pagination. Routers, links and networks are objects
        with "type": node {node_id, display_name, systemid, router_id}, link {edge_key,
        src node, dst node, local_ip_address, remote_ip_address, cost},
        network {prefix}.
        result.topologies answers the same failure for every IS-IS topology on its
        own: report each, as the network can split for IPv4 and stay whole for IPv6.
        OSPF and IS-IS without multi-topology have one. Each has
            - mt_id: 0 the standard topology (IPv4), 2 IPv6
            - connected; subgraphs: the routers of each piece this topology falls
              into, largest first, empty while it stays connected
            - links: links of the chosen change plus paths_before and
              paths_after (shortest paths between all router pairs through the
              link; a count of paths, not a percentage), biggest change first
            - links_total: {increase: how many links carry more shortest
              paths after the change, decrease: how many carry fewer}; both
              counts come in every answer, whatever change asks for
            - with src_node and dst_node: paths_before (the paths now; report
              them next to paths_after) and paths_after, each a list of equal-cost
              paths {cost, nodes, links}; for a network the last node is the
              router the route leaves through, cost the cost to reach it;
              paths_after is empty when the change leaves no path
        result.from (node) and result.to (node or network) name the two ends.
        pagination: page, per_page, total, total_pages of the longest links list.

    Equivalent to POST /graph/{graph_time}/analyse/what-if.
    """
    changed_costs = _get_changed_costs(changed_edge_costs)
    changes = {
        name: value for name, value in {
            "failed_edges": failed_edges,
            "failed_nodes": failed_nodes,
            "changed_costs": changed_costs,
        }.items() if value
    }
    if not changes:
        raise ValueError("at least one of failed_edges, failed_nodes or changed_edge_costs must be non-empty")
    if bool(src_node) != bool(dst_node):
        raise ValueError("src_node and dst_node go together")

    url = f"{API_BASE}/graph/{graph_time}/analyse/what-if"
    body = {**changes, "shared_media": shared_media, **({"from": src_node, "to": dst_node} if src_node else {}),
            **({"mt_id": mt_id} if mt_id is not None else {})}
    resp = requests.post(
        url,
        json=body,
        params={"change": change, "page": page, "per_page": per_page, **({"at": at} if at else {})},
        headers=get_auth_headers(),
    )
    raise_for_status_with_context(resp, graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_cspf_path(
    graph_time: GraphTime,
    node_a: Annotated[str, Field(description="Source node name")],
    node_b: Annotated[str, Field(description="Destination node name")],
    bandwidth: Annotated[Optional[str], Field(description="Required bandwidth, e.g. \"2G\", \"500M\", or a raw bps number")] = None,
    metric_type: Annotated[str, Field(description="\"igp\" (default) or \"te\"")] = 'igp',
    admin_exclude_any: Annotated[Optional[List[str]], Field(description="Admin groups to exclude. On an IS-IS graph a group is the number of a bit of the link's admin group mask (bit 0 is the least significant; \"2\" avoids mask 0x00000004); on a YAML diagram it is an affinity name")] = None,
    admin_include_any: Annotated[Optional[List[str]], Field(description="Admin groups, at least one required")] = None,
    admin_include_all: Annotated[Optional[List[str]], Field(description="Admin groups, all required")] = None,
    srlg_exclude: Annotated[Optional[List[int]], Field(description="SRLG ids to exclude")] = None,
    setup_priority: Annotated[int, Field(description="RSVP-TE setup priority (0-7, default 7); selects which advertised Unreserved Bandwidth pool the bandwidth check runs against")] = 7,
    isis_level: Annotated[Optional[int], Field(description="IS-IS level, 1 or 2. Restricts the path to links that advertised their TE data at that level; omit for no level restriction. No effect on a non-IS-IS graph. Fails with isis_level_calculation_unavailable on a graph stored before per-level IS-IS data existed (re-upload the LSDB), and with isis_level_unavailable_for_yaml_diagram on a YAML diagram")] = None,
) -> CspfPathResponse:
    """
    Constrained-shortest-path (CSPF) query between two nodes.

    Description:
        Answers "will an LSP with these constraints fit, and which path would
        it take" -- an on-demand computation, exactly like get_shortest_path,
        just over a graph pre-filtered by the given TE constraints instead of
        the plain one. No tunnel is created or persisted; this never mutates
        the graph. Use this before calling add_lsp when you want to check
        feasibility first.

    Output fields:
        CspfPathResponse: dict with keys:
            - from: the source as a node; when the graph has no such router there is no `from` and
              `requested_from` holds the source as sent
            - to: the target as a node; when the graph has no such router there is no `to` and
              `requested` holds the target as sent
            - paths: list of {cost, nodes, links} (empty if no path satisfies the constraints)
            - cost: total path metric (null if there is no path)
            - reason: why placement failed, e.g. which constraint removed the only path
              (empty string on success)

    Equivalent to GET /graph/{graph_time}/cspf-path/{node_a}/{node_b}.
    """
    url = f"{API_BASE}/graph/{graph_time}/cspf-path/{node_a}/{node_b}"
    params: dict = {"metric_type": metric_type, "setup_priority": setup_priority}
    if isis_level is not None:
        params["isis_level"] = isis_level
    if bandwidth:
        params["bandwidth"] = bandwidth
    if admin_exclude_any:
        params["admin_exclude_any"] = ",".join(admin_exclude_any)
    if admin_include_any:
        params["admin_include_any"] = ",".join(admin_include_any)
    if admin_include_all:
        params["admin_include_all"] = ",".join(admin_include_all)
    if srlg_exclude:
        params["srlg_exclude"] = ",".join(str(value) for value in srlg_exclude)

    resp = requests.get(url, params=params, headers=get_auth_headers())
    # 200 even when path is empty -- no path satisfying the constraints is a
    # valid, successful answer (like a search with zero results); 404 is
    # reserved for "the graph itself doesn't exist".
    raise_for_status_with_context(resp, graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_graph_analysis(
    graph_time: GraphTime,
    kind: Annotated[str, Field(description="central-nodes, most-loaded, single-point-of-failure, fault-tolerant, heatmap, unsym-paths, unidir-edges, asymmetric-edges, backup-paths-in-ecmp, duplicated-terminated-networks, duplicated-sids or network-score")],
    at: At = None,
    page: Annotated[int, Field(description="Page of the report's lists, from 1; check pagination.total_pages")] = 1,
    per_page: Annotated[int, Field(description="Items per page, at most 200")] = 200,
) -> dict:
    """
    Whole-graph report: central routers, most loaded links, single points of failure and more.

    Output fields:
        dict with result and pagination. Routers and links are objects with "type": node
        {node_id, display_name, systemid, router_id}, link {edge_key, src node, dst node,
        local_ip_address, remote_ip_address, cost}. result holds typed lists:
            - central-nodes, fault-tolerant: nodes
            - single-point-of-failure: nodes, each with cut_off_nodes (routers cut off), most first
            - most-loaded: nodes and links, each with rank (0 is the busiest) and percentage
              (share of router pairs whose shortest paths cross it)
            - heatmap: nodes with backuped_hosts and not_backuped_hosts
            - unidir-edges: links that have no reverse
            - asymmetric-edges: links: every directed link whose cost differs from its reverse,
              parallel links included; the reverse of a link has src/dst and the two
              addresses swapped
            - unsym-paths: outbound_only_links and inbound_only_links (links a router uses only
              on its outgoing, or only on its incoming, shortest paths)
            - backup-paths-in-ecmp: ecmp_neighbors [{src, dst}]
            - duplicated-terminated-networks: networks (as get_network_by_graph_time items) and
              their neighbor_groups
            - duplicated-sids: sid_problems [{problem, sid, nodes}]
            - network-score: total, max, percentage and details
        Lists are paged together; read every page (pagination.total_pages) before stating a count.

    Equivalent to GET /graph/{graph_time}/analyse/{kind}.
    """
    params = {"page": page, "per_page": per_page, **({"at": at} if at else {})}
    resp = requests.get(f"{API_BASE}/graph/{graph_time}/analyse/{kind}", params=params, headers=get_auth_headers())
    raise_for_status_with_context(resp, graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_path_tree(
    graph_time: GraphTime,
    node: Annotated[str, Field(description="Node name, hostname or IS-IS System ID")],
    direction: Annotated[str, Field(description="\"out\" for paths from the node (default), \"in\" for paths to it")] = 'out',
    at: At = None,
    mt_id: MtId = None,
) -> dict:
    """
    The shortest-path tree rooted at one router, equal-cost paths included.

    Output fields:
        dict with result {root (node), direction, links (link objects of the tree)}.

    Equivalent to GET /graph/{graph_time}/path/{node}.
    """
    params = {"direction": direction}
    if at:
        params["at"] = at
    if mt_id is not None:
        params["mt_id"] = mt_id
    resp = requests.get(f"{API_BASE}/graph/{graph_time}/path/{node}", params=params, headers=get_auth_headers())
    raise_for_status_with_context(resp, graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def list_bgp_graphs(page: Page = 1, per_page: PerPage = 50) -> dict:
    """
    List BGP graph epochs (one per BMP collection cycle), newest first.

    Equivalent to GET /bgp-graphs.
    """
    url = f"{API_BASE}/bgp-graphs"
    resp = requests.get(url, headers=get_auth_headers(), params={"page": page, "per_page": per_page})
    raise_for_status_with_context(resp)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_bgp_graph(bgp_graph_time: BgpGraphTime) -> BgpGraph:
    """
    Fetch one BGP graph epoch by bgp_graph_time.

    Equivalent to GET /bgp-graph/{bgp_graph_time}.
    """
    url = f"{API_BASE}/bgp-graph/{bgp_graph_time}"
    resp = requests.get(url, headers=get_auth_headers())
    raise_for_status_with_context(resp, bgp_graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def list_bgp_nodes(
    bgp_graph_time: BgpGraphTime,
    role: Annotated[Optional[str], Field(description="Filter by node role")] = None,
    asn: Annotated[Optional[str], Field(description="Filter by autonomous system number")] = None,
    page: Page = 1,
    per_page: PerPage = 50,
) -> BgpNodesResponse:
    """
    List the BGP speakers of a BGP graph epoch.

    Output fields:
        dict with keys: items (list of BgpNode: a node {type: node, node_id, display_name, systemid, router_id}
        with asn, rib_view, can_build_path, observed_by as a list of nodes), pagination

    Equivalent to GET /bgp-graph/{bgp_graph_time}/nodes.
    """
    url = f"{API_BASE}/bgp-graph/{bgp_graph_time}/nodes"
    params: dict = {"page": page, "per_page": per_page}
    if role:
        params["role"] = role
    if asn:
        params["asn"] = asn
    resp = requests.get(url, headers=get_auth_headers(), params=params)
    raise_for_status_with_context(resp, bgp_graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def list_bgp_sessions(
    bgp_graph_time: BgpGraphTime,
    igp_relation: Annotated[Optional[str], Field(description="Filter by relation to the IGP topology (intra-domain, inter-domain, external)")] = None,
    bgp_session_type: Annotated[Optional[str], Field(description="Filter by session type (ibgp, ebgp)")] = None,
    page: Page = 1,
    per_page: PerPage = 50,
) -> BgpSessionsResponse:
    """
    List BGP peering sessions of a BGP graph epoch.

    Output fields:
        dict with keys: items (list of BgpSession; src and dst are nodes
        {type: node, node_id, display_name, systemid, router_id}), pagination

    Equivalent to GET /bgp-graph/{bgp_graph_time}/sessions.
    """
    url = f"{API_BASE}/bgp-graph/{bgp_graph_time}/sessions"
    params: dict = {"page": page, "per_page": per_page}
    if igp_relation:
        params["igp_relation"] = igp_relation
    if bgp_session_type:
        params["bgp_session_type"] = bgp_session_type
    resp = requests.get(url, headers=get_auth_headers(), params=params)
    raise_for_status_with_context(resp, bgp_graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def search_bgp_routes(
    bgp_graph_time: BgpGraphTime,
    router_id: Annotated[Optional[str], Field(description="Scope the search to one speaker's resolved RIB view")] = None,
    prefix: Prefix = None,
    vrf: Annotated[Optional[str], Field(description="VPN identifier: VRF name")] = None,
    rd: Annotated[Optional[str], Field(description="VPN identifier: route distinguisher")] = None,
    rt: Annotated[Optional[str], Field(description="VPN identifier: route target")] = None,
    afi: Annotated[Optional[int], Field(description="Address family filter")] = None,
    safi: Annotated[Optional[int], Field(description="Subsequent address family filter")] = None,
    bmp_rib: Annotated[Optional[str], Field(description="Filter by RIB tag (e.g. adj-rib-in-pre, loc-rib)")] = None,
    evidence: Annotated[Optional[str], Field(description="pre_policy, post_policy, loc_rib, or fib")] = None,
    as_path_contains: Annotated[Optional[str], Field(description="Substring match over the AS path")] = None,
    origin: Annotated[Optional[str], Field(description="Filter by BGP origin attribute")] = None,
    local_pref: Annotated[Optional[int], Field(description="Filter by LOCAL_PREF")] = None,
    med: Annotated[Optional[int], Field(description="Filter by MED")] = None,
    community: Annotated[Optional[str], Field(description="Filter by standard community")] = None,
    large_community: Annotated[Optional[str], Field(description="Filter by large community")] = None,
    extended_community: Annotated[Optional[str], Field(description="Filter by extended community")] = None,
    label: Annotated[Optional[int], Field(description="Filter by MPLS label")] = None,
    originator_id: Annotated[Optional[str], Field(description="Filter by ORIGINATOR_ID")] = None,
    peer_ip: Annotated[Optional[str], Field(description="Filter by peer IP address")] = None,
    nexthop: Annotated[Optional[str], Field(description="Filter by next hop")] = None,
    bmp_source: Annotated[Optional[str], Field(description="Ignored when router_id is set")] = None,
    ribs: Annotated[Optional[str], Field(description="Comma-separated exact RIB-tag set to match against the folded policy set, e.g. \"loc-rib,post\"")] = None,
    sort: Annotated[Optional[str], Field(description="Route column to order by: afi, safi, prefix_len, local_pref, med, prefix, nexthop or peer_ip")] = None,
    order: Annotated[str, Field(description="asc or desc")] = 'asc',
    page: Page = 1,
    per_page: PerPage = 50,
) -> BgpRoutesResponse:
    """
    Search BGP routes, one row per distinct RFC 4271 9.1 path.

    Description:
        Without router_id, searches the whole BGP graph's route table
        (GET /routes). With router_id, scopes the search to that speaker's
        own resolved RIB view (GET /node/{router_id}/routes) -- the routes
        that speaker actually holds, folded on the same path definition; that
        scoped form does not accept bmp_source (rib_view is
        already a single table). bmp_source is a list of nodes {type: node, node_id,
        display_name, systemid, router_id}, bmp_ribs a list of strings; originator is a node or null.

    Equivalent to GET /bgp-graph/{bgp_graph_time}/routes or
    GET /bgp-graph/{bgp_graph_time}/node/{router_id}/routes.
    """
    if router_id:
        url = f"{API_BASE}/bgp-graph/{bgp_graph_time}/node/{router_id}/routes"
    else:
        url = f"{API_BASE}/bgp-graph/{bgp_graph_time}/routes"

    params: dict = {"order": order, "page": page, "per_page": per_page}
    for key, value in (
        ("prefix", prefix), ("vrf", vrf), ("rd", rd), ("rt", rt),
        ("afi", afi), ("safi", safi), ("bmp_rib", bmp_rib), ("evidence", evidence),
        ("as_path_contains", as_path_contains), ("origin", origin),
        ("local_pref", local_pref), ("med", med), ("community", community),
        ("large_community", large_community), ("extended_community", extended_community),
        ("label", label), ("originator_id", originator_id), ("peer_ip", peer_ip),
        ("nexthop", nexthop), ("sort", sort),
    ):
        if value is not None:
            params[key] = value
    if ribs:
        params["ribs"] = ribs
    if not router_id:
        if bmp_source:
            params["bmp_source"] = bmp_source

    resp = requests.get(url, headers=get_auth_headers(), params=params)
    raise_for_status_with_context(resp, bgp_graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_bgp_node_route_summary(
    bgp_graph_time: BgpGraphTime,
    router_id: Annotated[str, Field(description="Router ID of the BGP speaker")],
) -> BgpRouteSummary:
    """
    Route totals for one BGP speaker: its resolved RIB view size, a
    per-RIB-tag histogram, and how many routes it advertised (Adj-RIB-Out).

    Equivalent to GET /bgp-graph/{bgp_graph_time}/node/{router_id}/routes/summary.
    """
    url = f"{API_BASE}/bgp-graph/{bgp_graph_time}/node/{router_id}/routes/summary"
    resp = requests.get(url, headers=get_auth_headers())
    raise_for_status_with_context(resp, bgp_graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_bgp_route_state(
    bgp_graph_time: BgpGraphTime,
    at: Annotated[Optional[str], Field(description="ISO 8601 timestamp; defaults to now")] = None,
) -> dict:
    """
    Point-in-time BGP route state, reconstructed from stored events.

    Equivalent to GET /bgp-graph/{bgp_graph_time}/routes/state.
    """
    url = f"{API_BASE}/bgp-graph/{bgp_graph_time}/routes/state"
    params: dict = {}
    if at:
        params["at"] = at
    resp = requests.get(url, headers=get_auth_headers(), params=params)
    raise_for_status_with_context(resp, bgp_graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def compare_bgp_routes(
    bgp_graph_time: Annotated[str, Field(description="The BGP graph epoch to query (the t1 epoch)")],
    t0: Annotated[str, Field(description="ISO 8601 timestamp, the earlier instant")],
    t1: Annotated[str, Field(description="ISO 8601 timestamp, the later instant")],
    router_id: Annotated[Optional[str], Field(description="Scope the diff to one reporting speaker")] = None,
    t0_graph_time: Annotated[Optional[str], Field(description="Epoch of t0 when it differs from bgp_graph_time (collector restart); must be the same collector")] = None,
) -> BgpRouteCompareResponse:
    """
    Diff BGP routes between two instants: one row per differing route.

    Output fields:
        dict with key: items (list of BgpRouteDiffRow; diff_status is
        added|withdrawn|changed, a changed row also carries diff_prev, whose originator
        and bmp_source are nodes like in a route row).
        There is no total: count the rows per diff_status and quote those counts.

    Equivalent to GET /bgp-graph/{bgp_graph_time}/routes/compare.
    """
    url = f"{API_BASE}/bgp-graph/{bgp_graph_time}/routes/compare"
    params: dict = {"t0": t0, "t1": t1}
    if router_id:
        params["router_id"] = router_id
    if t0_graph_time:
        params["t0_graph_time"] = t0_graph_time
    resp = requests.get(url, headers=get_auth_headers(), params=params)
    raise_for_status_with_context(resp, bgp_graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_bgp_events(
    bgp_graph_time: BgpGraphTime,
    start_time: StartTime = None,
    end_time: EndTime = None,
    last_minutes: Annotated[Optional[int], Field(description="Look back this many minutes from end_time (default now); overrides start_time")] = None,
    event_name: Annotated[Optional[str], Field(description="Filter by event name")] = None,
    event_status: Annotated[Optional[str], Field(description="Filter by event status")] = None,
    page: Page = 1,
    per_page: PerPage = 50,
) -> dict:
    """
    BGP monitoring events (session up/down, route churn), newest first.

    A peer row names its two routers as src and dst (nodes
    {type: node, node_id, display_name, systemid, router_id}); a route row carries bmp_source as a list of nodes.
    Quote pagination.total for a count of events, never the length of one page.

    Equivalent to GET /bgp-graph/{bgp_graph_time}/events.
    """
    url = f"{API_BASE}/bgp-graph/{bgp_graph_time}/events"
    params: dict = {"page": page, "per_page": per_page}
    if last_minutes:
        params["last_minutes"] = last_minutes
        if end_time:
            params["end_time"] = end_time
    else:
        if start_time:
            params["start_time"] = start_time
        if end_time:
            params["end_time"] = end_time
    if event_name:
        params["event_name"] = event_name
    if event_status:
        params["event_status"] = event_status
    resp = requests.get(url, headers=get_auth_headers(), params=params)
    raise_for_status_with_context(resp, bgp_graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def list_bgp_bindings(bgp_graph_time: BgpGraphTime) -> BgpBindingsResponse:
    """
    List the BGP-to-IGP graph bindings known for a BGP graph epoch.

    Output fields:
        dict with key: items (list of BgpBinding; matched_nodes is a list of nodes)

    Equivalent to GET /bgp-graph/{bgp_graph_time}/bindings.
    """
    url = f"{API_BASE}/bgp-graph/{bgp_graph_time}/bindings"
    resp = requests.get(url, headers=get_auth_headers())
    raise_for_status_with_context(resp, bgp_graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_bgp_binding(
    bgp_graph_time: BgpGraphTime,
    graph_time: Annotated[str, Field(description="The IGP graph the BGP epoch is bound to")],
) -> BgpBinding:
    """
    Fetch one BGP-to-IGP graph binding: which IGP graph this BGP epoch is
    correlated with, and how confidently (matched_nodes, source_coverage, state).
    matched_nodes is a list of nodes {type: node, node_id, display_name, systemid, router_id}.

    Equivalent to GET /bgp-graph/{bgp_graph_time}/{graph_time}/binding.
    """
    url = f"{API_BASE}/bgp-graph/{bgp_graph_time}/{graph_time}/binding"
    resp = requests.get(url, headers=get_auth_headers())
    raise_for_status_with_context(resp, bgp_graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def resolve_route(
    graph_time: Annotated[str, Field(description="The IGP graph to resolve against")],
    start_node: Annotated[str, Field(description="Router ID the resolution starts from")],
    destination: Annotated[str, Field(description="Router ID or free-typed prefix")],
    rt: Annotated[Optional[str], Field(description="Names the VPN; the only one of rt, vrf and rd that identifies it across PEs")] = None,
    vrf: Annotated[Optional[str], Field(description="Names the VPN by VRF name")] = None,
    rd: Annotated[Optional[str], Field(description="Names the VPN by route distinguisher")] = None,
    evidence: Annotated[str, Field(description="pre_policy, post_policy, loc_rib, or fib: what the answer rests on when start_node's table is not observed directly")] = 'loc_rib',
    with_lsps: Annotated[bool, Field(description="Let MPLS TE LSPs override the plain IGP path")] = True,
    mt_id: MtId = None,
) -> dict:
    """
    Resolve the path a router would take to a destination, one row per
    routing decision -- hands off between static/BGP/IGP/LSP whenever one of
    them overrides the plain SPF path. A destination address no specific
    prefix covers follows the default route (0.0.0.0/0).

    One call covers every source the graph has: static routes, routes of the BGP
    graph bound to it, IGP prefixes and the default route. status is "delivered", or
    "no_route" when none of them covers the destination or its router cannot be
    reached: that is the answer, not an error, and no other tool has to confirm it.
    warning then names the topology (mt_id) that does advertise it.

    Output fields:
        from (node), to (node, or network exactly as asked), rows (routing
        decisions: router node, matched network or lsp, nexthop (a node when
        the next hop is a router of the graph, else null) and nexthop_address (the
        address when it is not, else null), route_source, admin_distance), paths (equal-cost path
        objects {cost, nodes, links}; toward a network each has matched, the
        prefix it followed; the last node is where the route leaves), overload,
        status, warning. Routers, links and networks are objects with "type".

    Equivalent to POST /graph/{graph_time}/route-resolution/{start_node}.
    """
    url = f"{API_BASE}/graph/{graph_time}/route-resolution/{start_node}"
    body: dict = {"destination": destination, "evidence": evidence, "with_lsps": with_lsps}
    if rt:
        body["rt"] = rt
    if vrf:
        body["vrf"] = vrf
    if rd:
        body["rd"] = rd
    if mt_id is not None:
        body["mt_id"] = mt_id

    resp = requests.post(url, json=body, headers=get_auth_headers())
    raise_for_status_with_context(resp, graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_vrf_inventory(
    graph_time: GraphTime,
    router_id: Annotated[Optional[str], Field(description="Filter by router ID")] = None,
    rd: Annotated[Optional[str], Field(description="Filter by route distinguisher")] = None,
) -> VrfInventoryResponse:
    """
    Router-scoped VRF inventory as of an IGP graph: names, route
    distinguishers, and per-address-family import/export route targets.

    Output fields:
        dict with key: items (list of Vrf; node is the router {type: node, node_id, display_name, systemid, router_id})

    Equivalent to GET /graph/{graph_time}/vrfs.
    """
    url = f"{API_BASE}/graph/{graph_time}/vrfs"
    params: dict = {}
    if router_id:
        params["router_id"] = router_id
    if rd:
        params["rd"] = rd
    resp = requests.get(url, headers=get_auth_headers(), params=params)
    raise_for_status_with_context(resp, graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def list_vpns(
    graph_time: GraphTime,
    router_id: Annotated[Optional[str], Field(description="Scope to one router's resolved RIB view; omit for the fabric-wide list")] = None,
    page: Page = 1,
    per_page: PerPage = 25,
) -> VpnsResponse:
    """
    Answers "which VNI/VRF exists on which leaf": the fabric-wide VPN/VRF/VNI
    inventory of the BGP epochs bound to this graph, or one router's own view.

    Output fields:
        VpnsResponse: dict with items (VpnRow: name, route_targets,
        route_distinguishers, vni, l3vni, prefix_count), pagination, and,
        router-scoped only, evidence/can_build_path/assumptions.

    Equivalent to GET /graph/{graph_time}/vpns or
    GET /graph/{graph_time}/node/{router_id}/vpns.
    """
    if router_id:
        url = f"{API_BASE}/graph/{graph_time}/node/{router_id}/vpns"
    else:
        url = f"{API_BASE}/graph/{graph_time}/vpns"
    params = {"page": page, "per_page": per_page}
    resp = requests.get(url, headers=get_auth_headers(), params=params)
    raise_for_status_with_context(resp, graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_routes(
    graph_time: Annotated[str, Field(description="The IGP graph time, or the name of your OSPF/IS-IS watcher (Enterprise): the snapshot alive at `at` (or now) is read and named in the answer's graph_time")],
    router_id: Annotated[Optional[str], Field(description="Scope to one router's resolved RIB view; omit for the whole bound epoch")] = None,
    vni: Vni = None,
    vrf: Vrf = None,
    rt: RouteTarget = None,
    rd: RouteDistinguisher = None,
    vtep: Annotated[Optional[str], Field(description="EVPN originating IP or next-hop")] = None,
    prefix: Prefix = None,
    mac: Mac = None,
    at: Annotated[Optional[str], Field(description="Point in time (ISO 8601) instead of current state")] = None,
    page: Page = 1,
    per_page: PerPage = 50,
) -> dict:
    """
    Answers "where is MAC/IP X", VRF/VNI contents, and hosts behind a leaf:
    routes of the BGP epochs bound to this graph (the latest of every source), current state by default.

    Output fields:
        dict with items (route rows, current state carries the winning
        nexthop: the router that holds the address in a session of the same BGP graph, or null, with nexthop_address, the address) and pagination. An EVPN row's evpn.route_type is the EVPN
        route type: RT-1 Ethernet A-D, RT-2 MAC/IP, RT-3 IMET, RT-4 Ethernet
        Segment, RT-5 IP prefix.

    Equivalent to GET /graph/{graph_time}/routes or
    GET /graph/{graph_time}/node/{router_id}/routes.
    """
    if router_id:
        url = f"{API_BASE}/graph/{graph_time}/node/{router_id}/routes"
    else:
        url = f"{API_BASE}/graph/{graph_time}/routes"
    params: dict = {"page": page, "per_page": per_page}
    for key, value in (
        ("vni", vni), ("vrf", vrf), ("rt", rt), ("rd", rd),
        ("vtep", vtep), ("prefix", prefix), ("mac", mac), ("at", at),
    ):
        if value is not None:
            params[key] = value

    resp = requests.get(url, headers=get_auth_headers(), params=params)
    raise_for_status_with_context(resp, graph_time)
    return resp.json()


@mcp.tool(
    tags={"read"},
    annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True),
)
def get_route_events(
    graph_time: GraphTime,
    start_time: StartTime = None,
    end_time: Annotated[Optional[str], Field(description="End of the ISO 8601 window")] = None,
    last_minutes: LastMinutes = None,
    vni: Vni = None,
    vrf: Vrf = None,
    rt: RouteTarget = None,
    rd: RouteDistinguisher = None,
    prefix: Prefix = None,
    mac: Mac = None,
    page: Page = 1,
    per_page: PerPage = 50,
) -> dict:
    """
    Answers "did MAC/IP X move, from where, when": route event history
    (add/withdraw/MAC-move) of the BGP epochs bound to this graph.

    Output fields:
        dict: route and peer events interleaved by time; a route row carries
        moved_from_vtep when it is a MAC's arrival on a new VTEP.

    Equivalent to GET /events/{graph_time}/routes.
    """
    url = f"{API_BASE}/events/{graph_time}/routes"
    params: dict = {"page": page, "per_page": per_page}
    if last_minutes:
        params["last_minutes"] = last_minutes
    else:
        if start_time:
            params["start_time"] = start_time
        if end_time:
            params["end_time"] = end_time
    for key, value in (
        ("vni", vni), ("vrf", vrf), ("rt", rt), ("rd", rd),
        ("prefix", prefix), ("mac", mac),
    ):
        if value is not None:
            params[key] = value

    resp = requests.get(url, headers=get_auth_headers(), params=params)
    raise_for_status_with_context(resp, graph_time)
    return resp.json()


@mcp.prompt
def ask_about_connected_graphs() -> str:
    """Generates a user message asking about connected graphs."""
    return "Can you please say what graphs are connected?"


@mcp.prompt
def ask_about_ospf(area: str) -> str:
    """Generates a user message asking for an explanation of a OSPF state."""
    return f"Can you please explain the status of OSPF in area {area}?"


@mcp.prompt
def ask_about_isis(area: str) -> str:
    """Generates a user message asking for an explanation of a IS-IS state."""
    return f"Can you please explain the status of IS-IS in area {area}?"


@mcp.prompt
def ask_about_events() -> str:
    """Generates a user message asking for an explanation of a events happened for the last 10 minutes."""
    return "Can you please explain the status of events happened for the last 10 minutes in the area?"


# Read-only mode is the primary boundary: it removes write/destructive tools
# from the advertised tool surface (tools/list) so an agent never even sees
# them as an option, rather than relying solely on the runtime guard in
# _require_write_enabled() above.
if READ_ONLY:
    mcp.exclude_tags = {"write"}
    logging.info("TOPOLOGRAPH_MCP_READ_ONLY is enabled: mutation tools are hidden from tools/list")
else:
    logging.info("TOPOLOGRAPH_MCP_READ_ONLY is disabled: mutation tools are exposed")


if __name__ == "__main__":
    # Debug: Print FastMCP attributes
    logging.info(f"FastMCP attributes: {dir(mcp)}")
    if hasattr(mcp, 'server'):
        logging.info(f"FastMCP server attributes: {dir(mcp.server)}")

    # https://github.com/jlowin/fastmcp/issues/855
    mcp.run(
        transport="http", host=BIND_HOST, port=8000, path="/mcp", stateless_http=True
    )
