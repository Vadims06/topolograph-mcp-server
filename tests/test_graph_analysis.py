"""The analysis tools call the public analysis paths."""
import pytest


@pytest.mark.parametrize("tool, args, method, url, expected", [
    ("get_graph_analysis", ("g1", "heatmap", "2026-11-01T10:00:00Z"), "get", "/graph/g1/analyse/heatmap",
     {"params": {"page": 1, "per_page": 200, "at": "2026-11-01T10:00:00Z"}}),
    ("get_shortest_path", ("g1", "10.0.0.1/32", "192.168.1.0/24"), "get", "/graph/g1/path/network",
     {"params": {"src_ip_or_network": "10.0.0.1/32", "dst_ip_or_network": "192.168.1.0/24"}}),
    ("get_shortest_path", ("g1", ["R1", "R2"], ["R3", "R4"]), "post", "/graph/g1/analyse/underlay",
     {"json": {"from": ["R1", "R2"], "to": ["R3", "R4"]}, "params": {}}),
    ("get_shortest_path", ("g1", "10.0.0.1/32", "192.168.1.0/24", False, "2026-11-01T10:00:00Z", None, 2), "get",
     "/graph/g1/path/network",
     {"params": {"src_ip_or_network": "10.0.0.1/32", "dst_ip_or_network": "192.168.1.0/24",
                 "at": "2026-11-01T10:00:00Z", "mt_id": 2}}),
    ("get_shortest_path", ("g1", ["R1", "R2"], ["R3"], False, None, None, 2), "post", "/graph/g1/analyse/underlay",
     {"json": {"from": ["R1", "R2"], "to": ["R3"], "mt_id": 2}, "params": {}}),
    ("get_shortest_path", ("g1", "R1", "R6", False, None, None, 0), "get", "/graph/g1/path/R1/R6",
     {"params": {"mt_id": 0}}),
    ("get_path_tree", ("g1", "R1", "out", None, 3), "get", "/graph/g1/path/R1",
     {"params": {"direction": "out", "mt_id": 3}}),
    ("resolve_route", ("g1", "R1", "10.6.0.0/24", None, None, None, "loc_rib", True, 4), "post",
     "/graph/g1/route-resolution/R1",
     {"json": {"destination": "10.6.0.0/24", "evidence": "loc_rib", "with_lsps": True, "mt_id": 4}}),
    ("get_shortest_path", ("g1", ["R1", "R2"], "R3"), "post", "/graph/g1/analyse/underlay",
     {"json": {"from": ["R1", "R2"], "to": ["R3"]}, "params": {}}),
    ("get_shortest_path", ("g1", "R1", "R6", False, "2026-11-01T10:00:00Z",
                           ["fc00:0:3:4::", "fc00:0:6::"]), "post", "/graph/g1/srv6-path",
     {"json": {"head": "R1", "sid_list": "fc00:0:3:4:: fc00:0:6::", "to": "R6"},
      "params": {"at": "2026-11-01T10:00:00Z"}}),
    ("get_shortest_path", ("g1", "R1", None, False, None, "fc00:0:6::"), "post",
     "/graph/g1/srv6-path", {"json": {"head": "R1", "sid_list": "fc00:0:6::"}, "params": {}}),
    ("get_path_tree", ("g1", "R1", "in"), "get", "/graph/g1/path/R1", {"params": {"direction": "in"}}),
    ("get_nodes", ("g1",), "get", "/graph/g1/nodes", {"params": {"page": 1, "per_page": 50, "include": "neighbors"}}),
    ("get_nodes", ("g1", "bgp"), "get", "/graph/g1/nodes", {"params": {"page": 1, "per_page": 50, "protocol": "bgp"}}),
    ("resolve_route", ("g1", "R1", "0.0.0.0/0", None, None, None, "loc_rib", True), "post",
     "/graph/g1/route-resolution/R1",
     {"json": {"destination": "0.0.0.0/0", "evidence": "loc_rib", "with_lsps": True}}),
])
def test_an_analysis_tool_calls_its_public_path(server, stub_response, monkeypatch, tool, args, method, url, expected):
    sent = {}

    def fake_call(url, **kwargs):
        sent.update(url=url, **{key: value for key, value in kwargs.items() if key != "headers"})
        return stub_response

    monkeypatch.setattr(server.requests, method, fake_call)
    monkeypatch.setattr(server, "get_auth_headers", lambda: {})
    getattr(server, tool).fn(*args)

    assert sent == {"url": "http://topolograph.test/api" + url, **expected}


@pytest.mark.parametrize("filters, expected", [
    ({"admin_include_all": ["4", "5"]}, {"admin_include_all": "4,5"}),
    ({"admin_include_any": ["4", "6"]}, {"admin_include_any": "4,6"}),
    ({"admin_include_all": ["5"], "admin_exclude_any": ["4"]}, {"admin_include_all": "5", "admin_exclude_any": "4"}),
    ({"srlg": 100}, {"srlg": 100}),
    ({"srlg_exclude": [100, 200]}, {"srlg_exclude": "100,200"}),
    ({"mt_id": 0}, {"mt_id": 0}),
])
def test_links_are_asked_for_by_groups_srlgs_and_topology(server, stub_response, monkeypatch, filters, expected):
    sent = {}
    monkeypatch.setattr(server.requests, "get", lambda url, **kwargs: sent.update(kwargs["params"]) or stub_response)
    monkeypatch.setattr(server, "get_auth_headers", lambda: {})
    server.get_edges.fn("g1", **filters)

    assert sent == {"page": 1, "per_page": 50, **expected}


@pytest.mark.parametrize("kwargs, expected", [
    (
        {"failed_nodes": ["R5"], "changed_edge_costs": {"k1": 10, "k2": 20}},
        {
            "json": {
                "failed_nodes": ["R5"],
                "changed_costs": [{"edge_key": "k1", "cost": 10}, {"edge_key": "k2", "cost": 20}],
                "shared_media": False,
            },
            "params": {"change": "increase", "page": 1, "per_page": 50},
        },
    ),
    (
        {"failed_edges": ["k1"], "at": "2026-11-01T10:00:00Z", "change": "decrease", "per_page": 3},
        {"json": {"failed_edges": ["k1"], "shared_media": False},
         "params": {"change": "decrease", "page": 1, "per_page": 3, "at": "2026-11-01T10:00:00Z"}},
    ),
    (
        {"failed_nodes": ["R5"], "mt_id": 2},
        {"json": {"failed_nodes": ["R5"], "shared_media": False, "mt_id": 2},
         "params": {"change": "increase", "page": 1, "per_page": 50}},
    ),
    (
        {"changed_edge_costs": {"k1": 30}, "src_node": "R1", "dst_node": "0.0.0.0/0"},
        {"json": {"changed_costs": [{"edge_key": "k1", "cost": 30}], "shared_media": False,
                  "from": "R1", "to": "0.0.0.0/0"},
         "params": {"change": "increase", "page": 1, "per_page": 50}},
    ),
])
def test_get_what_if_calls_the_whole_network_analysis(server, stub_response, monkeypatch, kwargs, expected):
    sent = {}

    def fake_post(url, **call_kwargs):
        sent.update(url=url, **{key: value for key, value in call_kwargs.items() if key != "headers"})
        return stub_response

    monkeypatch.setattr(server.requests, "post", fake_post)
    monkeypatch.setattr(server, "get_auth_headers", lambda: {})
    server.get_what_if.fn(graph_time="g1", **kwargs)

    assert sent == {
        "url": "http://topolograph.test/api/graph/g1/analyse/what-if",
        **expected,
    }


def test_get_what_if_takes_both_path_ends_or_none(server, monkeypatch):
    monkeypatch.setattr(server.requests, "post", lambda *_args, **_kwargs: pytest.fail("request must not be sent"))

    with pytest.raises(ValueError, match="together"):
        server.get_what_if.fn(graph_time="g1", failed_edges=["k1"], src_node="R1")


def test_get_what_if_refuses_an_empty_change(server, monkeypatch):
    def unexpected_post(*_args, **_kwargs):
        pytest.fail("request must not be sent")

    monkeypatch.setattr(server.requests, "post", unexpected_post)

    with pytest.raises(ValueError, match="at least one"):
        server.get_what_if.fn(graph_time="g1")


@pytest.mark.parametrize("kwargs", [
    {"src_node": "R1", "dst_node": "R4", "with_lsps": True, "at": "2026-11-01T10:00:00Z"},
    {"src_node": "R1", "dst_node": ["192.168.1.0/24"]},
    {"src_node": "R1"},
    {"src_node": ["R1", "R2"], "sid_list": "fc00:0:6::"},
    {"src_node": "R1", "dst_node": ["R4", "R5"], "sid_list": "fc00:0:6::"},
    {"src_node": "R1", "dst_node": "R4", "sid_list": "fc00:0:6::", "with_lsps": True},
    {"src_node": "R1", "sid_list": "fc00:0:6::", "mt_id": 2},
])
def test_a_shortest_path_mix_of_modes_is_refused(server, monkeypatch, kwargs):
    monkeypatch.setattr(server, "get_auth_headers", lambda: {})

    with pytest.raises(ValueError):
        server.get_shortest_path.fn(graph_time="g1", **kwargs)
