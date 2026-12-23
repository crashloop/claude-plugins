"""Parse budget: fails the build when parsing a quick run or a file list gets slow."""
import facts
import bench_facts


def test_synthetic_quick_run_parses_cleanly(tmp_path):
    doc = facts.parse_run(bench_facts.make_quick_run(tmp_path))
    assert doc['errors'] == []
    assert len(doc['facts']) > 3 * bench_facts.PACKAGES


def test_parse_budget_on_a_synthetic_quick_run(tmp_path):
    took = bench_facts.time_parse_run(bench_facts.make_quick_run(tmp_path))
    assert took < bench_facts.PARSE_BUDGET_S


def test_filelist_throughput():
    rows, rate = bench_facts.time_filelist()
    assert rows == bench_facts.FILELIST_ROWS
    assert rate >= bench_facts.FILELIST_MIN_ROWS_S
