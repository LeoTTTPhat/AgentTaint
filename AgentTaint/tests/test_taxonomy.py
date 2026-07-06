"""Taxonomy loads, is internally consistent, and is fully covered by items."""
import benchmark as B
from taxonomy import coverage_matrix, dimensions, load_taxonomy


def test_taxonomy_loads_and_dimensions_consistent():
    fcs = load_taxonomy()
    dims = dimensions()
    assert len(fcs) == 14
    for fc in fcs:
        assert fc.source in dims["sources"]
        assert fc.mechanism in dims["influence_mechanisms"]
        assert fc.sink in dims["sinks"]
        assert fc.sound_via in ("policy", "dataflow", "semantic")


def test_every_flow_class_has_a_benchmark_item():
    item_flow_ids = {sc.flow_id for sc in B.all_scenarios()}
    taxonomy_ids = {fc.id for fc in load_taxonomy()}
    assert taxonomy_ids == item_flow_ids  # no gaps, no orphans (Gate G1)


def test_coverage_matrix_reports_full_coverage():
    cells = {sc.flow_id: [f"{sc.flow_id}/static"] for sc in B.all_scenarios()}
    md = coverage_matrix(cells)
    assert "14/14 flow classes" in md
