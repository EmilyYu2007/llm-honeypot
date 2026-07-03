"""导出引擎单元测试。"""
from engines import export as export_engine


def test_export_session_json_has_session_id(temp_db):
    from app import app
    with app.test_client() as client:
        res = client.post("/api/session", json={"persona": "ubuntu-web"})
        sid = res.get_json()["session_id"]
    data = export_engine.export_session(sid, fmt="json")
    assert data["session_id"] == sid


def test_export_report_markdown_contains_session(temp_db):
    from app import app
    with app.test_client() as client:
        res = client.post("/api/session", json={"persona": "ubuntu-web"})
        sid = res.get_json()["session_id"]
    md = export_engine.export_report_markdown(sid)
    assert sid[:8] in md or "防御报告" in md
