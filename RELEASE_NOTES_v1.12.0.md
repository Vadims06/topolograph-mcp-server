# Topolograph MCP v1.12.0

**Requires Topolograph 3.2.0.** Earlier servers answer in another format.

- Every tool answers with the same four objects: node, link, network and path.
- `get_shortest_path`, `get_path_tree`, `get_what_if` and `resolve_route` take the IS-IS topology (`mt_id`, 0 by default).
- `get_network_by_graph_time` takes a moment (`at`).

| Removed tool | Use instead |
|---|---|
| `get_node_failure_reaction`, `get_edge_failure_reaction` | `get_what_if` |
| `get_events_timeline` | `get_events_summary`: what is down, what flaps, the longest calm |
| `get_bgp_events_timeline` | `get_bgp_events`, newest first, paged |
