# Topolograph MCP v1.11.0

- `get_shortest_path` takes `sid_list`: where an SRv6 SID list leads from `src_node`, segment by segment, and the entry where it stops. `dst_node` is optional with `sid_list` and checks where the list ends.
- `get_shortest_path` describes the compressed (NEXT-CSID) SID list of a path.

Requires Topolograph 3.0.24 or later.
