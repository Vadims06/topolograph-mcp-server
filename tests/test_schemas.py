import pytest
from pydantic import TypeAdapter, ValidationError

from schemas import AdjacencyEventsResponse, CspfPathResponse, EventsSummaryItem

NODE = {"type": "node", "node_id": "10.0.0.1", "display_name": "R1", "systemid": None, "router_id": "10.0.0.1"}
LINK = {"type": "link", "edge_key": "10.0.0.1|10.0.0.2|ip:10.1.2.1", "src": NODE, "dst": {**NODE, "node_id": "10.0.0.2", "display_name": "R2", "router_id": "10.0.0.2"},
        "local_ip_address": "10.1.2.1", "remote_ip_address": "10.1.2.2", "cost": 10}


def get_host_event(**names) -> dict:
    return {"event_detected_by": NODE, "graph_time": "g", "timestamp": "t", "watcher_time": "t", "event_status": "down", "watcher_name": "w",
            "event_name": "adjacency", "event_object": LINK, "asn": "", "new_cost": None, "old_cost": 10, "protocol": "ospf",
            "object_status": "down", **names}


def get_answer(events) -> dict:
    return {"items": events, "pagination": {"page": 1, "per_page": 50, "total": len(events), "total_pages": 1}}


def test_an_ospf_and_an_isis_event_both_validate_with_the_level_as_a_number_or_null():
    answer = get_answer([get_host_event(isis_level=None, area="0.0.0.0"), get_host_event(isis_level=2, area="49.0001")])

    assert TypeAdapter(AdjacencyEventsResponse).validate_python(answer) == answer


@pytest.mark.parametrize("names", [{"level_number": 2, "area_num": "49.0001"}, {"isis_level": 2}, {"area": "49.0001"},
                                   {"isis_level": 2, "area": "49.0001", "event_object": NODE}])
def test_an_event_under_the_stored_names_or_without_its_level_area_or_link_is_refused(names):
    with pytest.raises(ValidationError):
        TypeAdapter(AdjacencyEventsResponse).validate_python(get_answer([get_host_event(**names)]))


CSPF_SOURCE = NODE


@pytest.mark.parametrize("answer", [
    {"from": CSPF_SOURCE, "to": CSPF_SOURCE, "cost": 20, "paths": [{"cost": 20, "nodes": [CSPF_SOURCE], "links": []}], "reason": ""},
    {"from": CSPF_SOURCE, "requested": "pe-99", "cost": None, "paths": [], "reason": "Node pe-99 not found"},
    {"requested_from": "pe-98", "to": CSPF_SOURCE, "cost": None, "paths": [], "reason": "Node pe-98 not found"},
])
def test_a_cspf_answer_names_the_ends_or_what_was_requested(answer):
    TypeAdapter(CspfPathResponse).validate_python(answer)


@pytest.mark.parametrize("counts, is_valid", [
    ({"down_count": 1, "up_count": 1, "change_count": 0}, True), ({"count": 1}, False)])
def test_a_summary_item_tells_downs_from_ups(counts, is_valid):
    item = {"event_object": {"type": "network", "prefix": "10.0.0.0/24"}, "event_status": "up", "start_time": "2027-01-01T10:00:00Z",
            "end_time": "2027-01-01T10:00:20Z", "longest_calm_sec": None, **counts}
    adapter = TypeAdapter(EventsSummaryItem)
    if is_valid:
        assert adapter.validate_python(item) == item
        return
    with pytest.raises(ValidationError):
        adapter.validate_python(item)
