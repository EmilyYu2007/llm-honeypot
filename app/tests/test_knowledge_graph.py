"""TTP 知识图谱引擎单元测试。"""
import math
import pytest
from engines.knowledge_graph import TTPKnowledgeGraph


@pytest.fixture
def kg():
    return TTPKnowledgeGraph()


def test_add_node_increments_count(kg):
    kg.add_event("s1", "T1594", "Search Victim-Owned Websites", "Reconnaissance", "2024-01-01T00:00:00")
    kg.add_event("s1", "T1594", "Search Victim-Owned Websites", "Reconnaissance", "2024-01-01T00:00:01")
    assert kg.nodes["T1594"]["count"] == 2
    assert "s1" in kg.nodes["T1594"]["sessions"]


def test_edge_created_between_consecutive_techniques(kg):
    kg.add_event("s1", "T1594", "Recon", "Reconnaissance", "2024-01-01T00:00:00")
    kg.add_event("s1", "T1190", "Exploit", "Initial Access", "2024-01-01T00:00:01")
    assert len(kg.edges) == 1
    assert kg.edges[0]["source"] == "T1594"
    assert kg.edges[0]["target"] == "T1190"


def test_no_self_loop_edge(kg):
    kg.add_event("s1", "T1594", "Recon", "Reconnaissance", "2024-01-01T00:00:00")
    kg.add_event("s1", "T1594", "Recon", "Reconnaissance", "2024-01-01T00:00:01")
    assert len(kg.edges) == 0


def test_pagerank_non_negative_and_sums_to_one(kg):
    kg.add_event("s1", "T1594", "Recon", "Reconnaissance", "2024-01-01T00:00:00")
    kg.add_event("s1", "T1190", "Exploit", "Initial Access", "2024-01-01T00:00:01")
    kg.add_event("s1", "T1059", "Exec", "Execution", "2024-01-01T00:00:02")
    pr = kg.pagerank(iterations=50)
    assert len(pr) == 3
    assert all(v >= 0 for v in pr.values())
    assert math.isclose(sum(pr.values()), 1.0, rel_tol=1e-6)


def test_cluster_attack_chains(kg):
    kg.add_event("s1", "T1594", "Recon", "Reconnaissance", "2024-01-01T00:00:00")
    kg.add_event("s1", "T1190", "Exploit", "Initial Access", "2024-01-01T00:00:01")
    kg.add_event("s2", "T1594", "Recon", "Reconnaissance", "2024-01-01T00:00:00")
    kg.add_event("s2", "T1190", "Exploit", "Initial Access", "2024-01-01T00:00:01")
    clusters = kg.cluster_attack_chains(min_similarity=0.5)
    assert len(clusters) >= 1
    assert clusters[0]["size"] == 2


def test_top_techniques_sorting(kg):
    kg.add_event("s1", "T1594", "Recon", "Reconnaissance", "2024-01-01T00:00:00")
    kg.add_event("s1", "T1594", "Recon", "Reconnaissance", "2024-01-01T00:00:01")
    kg.add_event("s1", "T1190", "Exploit", "Initial Access", "2024-01-01T00:00:02")
    top = kg.top_techniques(n=2, sort_by="count")
    assert top[0]["id"] == "T1594"
    assert top[0]["count"] == 2
