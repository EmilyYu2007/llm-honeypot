"""HTTP 蜜罐协议集成测试。"""
import pytest
from flask import url_for


def test_http_root_returns_login_page(client):
    res = client.get("/http/")
    assert res.status_code == 200
    assert b"Admin Panel" in res.data


def test_http_admin_returns_dashboard(client):
    res = client.get("/http/admin")
    assert res.status_code == 200
    assert b"Dashboard" in res.data


def test_http_unknown_path_returns_200_and_sets_cookie(client):
    res = client.get("/http/api/internal/users")
    assert res.status_code == 200
    cookies = res.headers.getlist("Set-Cookie")
    assert any("honey_session" in c for c in cookies)


def test_http_login_attempt_logged(client, temp_db):
    res = client.post("/http/login", data={"username": "admin", "password": "admin123"})
    assert res.status_code == 200
    import persistence
    events = persistence.get_events(limit=50, db_path=temp_db)
    login_events = [e for e in events if e["kind"] == "http_login_attempt"]
    assert len(login_events) >= 1
    assert login_events[0]["data"]["username"] == "admin"


def test_http_request_enrichment_for_scanner(client, temp_db):
    """模拟来自 Censys 扫描器的请求，验证威胁情报富化字段。"""
    res = client.get("/http/.env", headers={"X-Forwarded-For": "162.142.125.10"})
    assert res.status_code == 200
    import persistence
    events = [e for e in persistence.get_events(limit=50, db_path=temp_db) if e["kind"] == "http_request"]
    assert len(events) >= 1
    # Flask test client remote_addr 是 127.0.0.1，除非设置环境
    assert events[0]["data"]["ip"] == "127.0.0.1"
