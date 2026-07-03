"""galah 导入器单元测试。"""
import json
import tempfile
from pathlib import Path

import galah_importer


def test_extract_techniques_static_resource_filtered():
    assert galah_importer.extract_techniques("/favicon.ico") == []


def test_extract_techniques_admin_login():
    techs = galah_importer.extract_techniques("/admin/login.php")
    assert "T1078" in techs
    assert "T1190" in techs


def test_extract_techniques_credentials():
    techs = galah_importer.extract_techniques("/.env")
    assert "T1552" in techs
    assert "T1552.001" in techs


def test_model_credibility_scaling():
    assert galah_importer.model_credibility("gpt-4o", "llm") > galah_importer.model_credibility("gemma2", "llm")
    assert galah_importer.model_credibility("gpt-4o", "cache") < galah_importer.model_credibility("gpt-4o", "llm")


def test_import_galah_events_creates_events_and_nodes(temp_db, monkeypatch):
    """构造两条模拟 galah 事件并验证导入结果。"""
    with tempfile.TemporaryDirectory() as tmpdir:
        galah_dir = Path(tmpdir)
        log_file = galah_dir / "event_log_testmodel.json"
        events = [
            {
                "eventTime": "2024-01-01T00:00:00Z",
                "srcIP": "162.142.125.10",
                "httpRequest": {"request": "/admin", "method": "GET", "sessionID": "sess-1", "body": ""},
                "responseMetadata": {"generationSource": "llm", "info": {"model": "testmodel"}},
            },
            {
                "eventTime": "2024-01-01T00:00:01Z",
                "srcIP": "192.168.1.1",
                "httpRequest": {"request": "/.env", "method": "GET", "sessionID": "sess-1", "body": ""},
                "responseMetadata": {"generationSource": "llm", "info": {"model": "testmodel"}},
            },
        ]
        log_file.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")

        monkeypatch.setattr(galah_importer, "GALAH_DATA_DIR", galah_dir)
        monkeypatch.setattr(galah_importer, "DB_PATH", Path(temp_db))

        galah_importer.import_galah_events(limit_per_file=1000)

        import persistence
        evs = persistence.get_events(limit=100)
        galah_events = [e for e in evs if e["kind"] == "galah_http_request"]
        assert len(galah_events) == 2
        assert galah_events[0]["data"]["known_scanner"] == "censys scanner"

        nodes, edges = persistence.load_graph(temp_db)
        node_ids = {n["id"] for n in nodes}
        assert "T1078" in node_ids or "T1190" in node_ids
        assert "T1552" in node_ids or "T1552.001" in node_ids
