"""持久化层单元测试。"""
import json
import persistence


def test_init_db_creates_tables(temp_db):
    import sqlite3
    conn = sqlite3.connect(temp_db)
    cur = conn.cursor()
    cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
    tables = {r[0] for r in cur.fetchall()}
    conn.close()
    assert "events" in tables
    assert "ttp_nodes" in tables
    assert "ttp_edges" in tables


def test_save_and_get_events(temp_db):
    rid = persistence.save_event("test_kind", {"key": "value"}, session_id="s1", narrative="test", db_path=temp_db)
    assert rid > 0
    events = persistence.get_events(limit=10, db_path=temp_db)
    assert len(events) == 1
    assert events[0]["kind"] == "test_kind"
    assert events[0]["data"]["key"] == "value"


def test_save_and_load_ttp_node(temp_db):
    persistence.save_ttp_node("T1594", "Recon", "Reconnaissance", 3, {"s1", "s2"},
                              credibility=0.8, sources={"http": 2, "galah": 1}, db_path=temp_db)
    nodes, _ = persistence.load_graph(temp_db)
    ids = {n["id"]: n for n in nodes}
    assert "T1594" in ids
    assert ids["T1594"]["credibility"] == 0.8
    assert ids["T1594"]["sources"]["http"] == 2


def test_save_and_load_ttp_edge(temp_db):
    persistence.save_ttp_edge("T1594", "T1190", "s1", "2024-01-01T00:00:00",
                              weight=2.0, credibility=0.75, db_path=temp_db)
    _, edges = persistence.load_graph(temp_db)
    assert len(edges) == 1
    assert edges[0]["source"] == "T1594"
    assert edges[0]["weight"] == 2.0


def test_old_database_migration(temp_db):
    """验证旧数据库能自动添加新列。"""
    import sqlite3
    conn = sqlite3.connect(temp_db)
    cur = conn.cursor()
    # 删除新列模拟旧结构（保留主键）
    cur.execute("CREATE TABLE old_ttp_nodes AS SELECT node_id, name, phase, count, sessions, updated_at FROM ttp_nodes")
    cur.execute("DROP TABLE ttp_nodes")
    cur.execute("""
        CREATE TABLE ttp_nodes (
            node_id TEXT PRIMARY KEY,
            name TEXT,
            phase TEXT,
            count INTEGER DEFAULT 0,
            sessions TEXT,
            updated_at TEXT
        )
    """)
    cur.execute("INSERT INTO ttp_nodes SELECT * FROM old_ttp_nodes")
    cur.execute("DROP TABLE old_ttp_nodes")
    conn.commit()
    conn.close()

    persistence.init_db(temp_db)
    persistence.save_ttp_node("T1594", "Recon", "Reconnaissance", 1, {"s1"},
                              credibility=0.7, sources={"http": 1}, db_path=temp_db)
    nodes, _ = persistence.load_graph(temp_db)
    assert any(n["id"] == "T1594" and n["credibility"] == 0.7 for n in nodes)
