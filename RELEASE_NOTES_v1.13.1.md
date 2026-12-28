# Topolograph MCP v1.13.1

**Graph names and slugs require Topolograph 3.3.0.** With an earlier server the tools work as before, by `graph_time`.

- Tools for OSPF and IS-IS graphs take the graph's slug as well as `graph_time`, for example `k7f3m9qa`. The slug stays the same when the graph is refreshed or renamed.
- `get_all_graphs` returns `name` and `slug` of each graph, and its `name` filter also searches the name you gave the graph.
