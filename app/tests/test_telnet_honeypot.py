"""Telnet 蜜罐协议集成测试。"""
from protocols import telnet_honeypot as th


def test_extract_techniques_whoami():
    assert "T1082" in th._extract_techniques("whoami")


def test_extract_techniques_cat_passwd():
    techs = th._extract_techniques("cat /etc/passwd")
    assert "T1083" in techs
    assert "T1003.008" in techs


def test_fake_response_whoami():
    state = {"user": "admin", "cwd": "/home/admin"}
    assert th._fake_response(state, "whoami") == "admin"


def test_fake_response_uname():
    state = {"user": "admin", "cwd": "/home/admin"}
    assert "Linux" in th._fake_response(state, "uname -a")


def test_telnet_http_get_returns_banner(client):
    res = client.get("/telnet/")
    assert res.status_code == 200
    assert b"web-server-01 login" in res.data


def test_telnet_http_post_command_logged(client, temp_db):
    res = client.post("/telnet/", data="whoami", content_type="text/plain")
    assert res.status_code == 200
    assert b"admin" in res.data
    import persistence
    events = [e for e in persistence.get_events(limit=50, db_path=temp_db) if e["kind"] == "telnet_command"]
    assert len(events) >= 1
    assert events[0]["data"]["command"] == "whoami"
