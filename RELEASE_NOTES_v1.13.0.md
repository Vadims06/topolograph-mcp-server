# Topolograph MCP v1.13.0

**Requires Topolograph 3.2.2.** Earlier servers do not know the arguments below.

- `get_adjacency_events` takes `node`: one router, or the two ends of a link.
- `get_network_events` takes `prefix` and `node` (the router that reported the event).
- Tool descriptions: `get_edges` lists `srlg` and the form of `admin_group`; `get_adjacency_events` explains `te_changes`, where `after: null` means removed.
