"""威胁情报富化引擎单元测试。"""
from engines.enrichment import is_known_scanner, enrich_ip, reputation_score


def test_censys_scanner_detected():
    assert is_known_scanner("162.142.125.10") == "censys scanner"


def test_shadowserver_scanner_detected():
    assert is_known_scanner("141.212.1.1") == "shadowserver scanner"


def test_shodan_scanner_detected():
    assert is_known_scanner("45.55.10.10") == "shodan scanner"


def test_non_scanner_returns_empty():
    assert is_known_scanner("192.168.1.1") == ""


def test_hostname_signature():
    assert is_known_scanner("8.8.8.8", hostnames=["scanner.shodan.io."]) == "shodan scanner"


def test_enrich_ip_structure():
    info = enrich_ip("127.0.0.1")
    assert info["ip"] == "127.0.0.1"
    assert "known_scanner" in info
    assert "is_scanner" in info


def test_reputation_score_low_for_localhost():
    rep = reputation_score("127.0.0.1")
    assert rep["risk_level"] == "low"
    assert rep["score"] == 0.0


def test_reputation_score_high_for_scanner():
    rep = reputation_score("162.142.125.10")
    assert rep["risk_level"] == "high"
    assert rep["score"] > 0
    assert "censys scanner" in rep["reasons"][0]
