# Topolograph MCP v1.14.0

**Requires Topolograph 3.3.3.** Update both together: with an earlier server `get_events_summary` fails, and an earlier MCP fails on it with Topolograph 3.3.3.

## What to change in scripts

- `get_all_graphs(latest_only=true)` returns the newest graph of each network, not one graph of all.
- `get_events_summary` returns `down_count`, `up_count` and `change_count` instead of `count`.
- `get_what_if` returns `result.topologies`, one entry per IS-IS topology (`mt_id`). `connected`, `subgraphs`, `links`, `links_total` and the paths moved into it. OSPF and YAML graphs have one entry, `mt_id` 0.
- `resolve_route` answers `status: no_route` when the destination has no route, instead of an error.

## New

- `get_edges(admin_include_all=["5"])` finds links by admin group. Links list `admin_groups` and `mt_metrics`, the metric in each IS-IS topology.
- `get_nodes` always returns `neighbors_count`.
