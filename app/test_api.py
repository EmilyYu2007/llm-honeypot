"""简单的 API 测试脚本。"""
import requests

BASE = "http://127.0.0.1:8080"


def test_health():
    r = requests.get(f"{BASE}/api/health")
    print("health:", r.json())


def test_interact():
    r = requests.post(f"{BASE}/api/interact", json={"command": "whoami"})
    data = r.json()
    print("interact response:", data["response"])
    print("strategy:", data["decision"]["strategy"])
    print("phase:", data["analysis"]["kill_chain_phase"])
    return data["session_id"]


def test_session(sid):
    r = requests.get(f"{BASE}/api/session/{sid}")
    print("session cwd:", r.json()["state"]["cwd"])


def test_simulate():
    r = requests.post(f"{BASE}/api/simulate", json={"scenario": "ai_agent"})
    data = r.json()
    print("simulate report summary:", data["report"]["summary"])
    print("simulate result count:", len(data["results"]))
    return data["session_id"]


def test_report(sid):
    r = requests.get(f"{BASE}/api/report/{sid}")
    print("report:", r.json()["summary"])


def test_graph():
    r = requests.get(f"{BASE}/api/graph")
    print("graph nodes:", len(r.json()["nodes"]))


if __name__ == "__main__":
    test_health()
    sid = test_interact()
    test_session(sid)
    sid2 = test_simulate()
    test_report(sid2)
    test_graph()
    print("All tests passed.")
