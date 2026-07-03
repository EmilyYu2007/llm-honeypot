"""持久化层：基于 SQLite 存储事件、会话、配置、插件与知识图谱。"""
import json
import os
import sqlite3
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple


DEFAULT_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "aadth.db")


def _now() -> str:
    return datetime.now().isoformat()


def init_db(db_path: Optional[str] = None) -> str:
    """初始化数据库文件与表结构，返回实际使用的数据库路径。"""
    db_path = db_path or DEFAULT_DB_PATH
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path, check_same_thread=False)
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            kind TEXT NOT NULL,
            session_id TEXT,
            data TEXT NOT NULL,
            narrative TEXT
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            session_id TEXT PRIMARY KEY,
            persona TEXT NOT NULL,
            state_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS ttp_nodes (
            node_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            phase TEXT NOT NULL,
            count INTEGER NOT NULL DEFAULT 0,
            sessions TEXT NOT NULL DEFAULT '[]',
            credibility REAL DEFAULT 0.0,
            sources TEXT DEFAULT '{}',
            updated_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS ttp_edges (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL,
            target TEXT NOT NULL,
            session_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            weight REAL DEFAULT 1.0,
            credibility REAL DEFAULT 0.0
        )
    """)

    # 兼容旧数据库结构
    for col, sql in [
        ("credibility", "ALTER TABLE ttp_nodes ADD COLUMN credibility REAL DEFAULT 0.0"),
        ("sources", "ALTER TABLE ttp_nodes ADD COLUMN sources TEXT DEFAULT '{}'"),
    ]:
        try:
            cur.execute(f"SELECT {col} FROM ttp_nodes LIMIT 1")
        except sqlite3.OperationalError:
            cur.execute(sql)

    for col, sql in [
        ("weight", "ALTER TABLE ttp_edges ADD COLUMN weight REAL DEFAULT 1.0"),
        ("credibility", "ALTER TABLE ttp_edges ADD COLUMN credibility REAL DEFAULT 0.0"),
    ]:
        try:
            cur.execute(f"SELECT {col} FROM ttp_edges LIMIT 1")
        except sqlite3.OperationalError:
            cur.execute(sql)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS plugins (
            plugin_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            status TEXT NOT NULL,
            meta_json TEXT NOT NULL DEFAULT '{}',
            updated_at TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS config (
            id INTEGER PRIMARY KEY CHECK(id = 1),
            base_url TEXT NOT NULL DEFAULT '',
            api_key TEXT NOT NULL DEFAULT '',
            model TEXT NOT NULL DEFAULT 'gpt-3.5-turbo',
            local_mode INTEGER NOT NULL DEFAULT 0,
            cors_origins TEXT NOT NULL DEFAULT 'http://localhost:8080,http://127.0.0.1:8080',
            api_token TEXT NOT NULL DEFAULT '',
            host TEXT NOT NULL DEFAULT '127.0.0.1',
            port TEXT NOT NULL DEFAULT '8080',
            updated_at TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()
    return db_path


def _conn(db_path: Optional[str] = None):
    path = db_path or DEFAULT_DB_PATH
    return sqlite3.connect(path, check_same_thread=False)


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------
def save_event(kind: str, data: Dict[str, Any], session_id: Optional[str] = None,
               narrative: Optional[str] = None, timestamp: Optional[str] = None,
               db_path: Optional[str] = None) -> int:
    ts = timestamp or _now()
    conn = _conn(db_path)
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO events (timestamp, kind, session_id, data, narrative) VALUES (?, ?, ?, ?, ?)",
        (ts, kind, session_id, json.dumps(data, ensure_ascii=False), narrative),
    )
    row_id = cur.lastrowid
    conn.commit()
    conn.close()
    return row_id


def get_events(limit: int = 200, session_id: Optional[str] = None,
               db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    conn = _conn(db_path)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    if session_id:
        cur.execute(
            "SELECT id, timestamp, kind, session_id, data, narrative FROM events WHERE session_id = ? ORDER BY id DESC LIMIT ?",
            (session_id, limit),
        )
    else:
        cur.execute(
            "SELECT id, timestamp, kind, session_id, data, narrative FROM events ORDER BY id DESC LIMIT ?",
            (limit,),
        )
    rows = cur.fetchall()
    conn.close()
    events = []
    for r in reversed(rows):
        try:
            data = json.loads(r["data"])
        except Exception:
            data = {}
        events.append({
            "id": r["id"],
            "ts": r["timestamp"],
            "kind": r["kind"],
            "session_id": r["session_id"],
            "data": data,
            "narrative": r["narrative"],
        })
    return events


# ---------------------------------------------------------------------------
# Sessions
# ---------------------------------------------------------------------------
def save_session(session, db_path: Optional[str] = None):
    from engines.cognitive_consistency import SessionState
    if not isinstance(session, SessionState):
        raise TypeError("session must be a SessionState instance")
    conn = _conn(db_path)
    cur = conn.cursor()
    now = _now()
    state_json = json.dumps(session.to_dict(), ensure_ascii=False)
    cur.execute(
        "INSERT OR REPLACE INTO sessions (session_id, persona, state_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
        (session.session_id, session.persona, state_json, session.start_time or now, now),
    )
    conn.commit()
    conn.close()


def get_session(session_id: str, db_path: Optional[str] = None) -> Optional[Any]:
    from engines.cognitive_consistency import SessionState
    conn = _conn(db_path)
    cur = conn.cursor()
    cur.execute("SELECT state_json FROM sessions WHERE session_id = ?", (session_id,))
    row = cur.fetchone()
    conn.close()
    if not row:
        return None
    try:
        data = json.loads(row[0])
        return SessionState.from_dict(data)
    except Exception:
        return None


def list_sessions(db_path: Optional[str] = None) -> List[Dict[str, str]]:
    conn = _conn(db_path)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT session_id, persona, updated_at FROM sessions ORDER BY updated_at DESC")
    rows = cur.fetchall()
    conn.close()
    return [{"session_id": r["session_id"], "persona": r["persona"], "updated_at": r["updated_at"]} for r in rows]


# ---------------------------------------------------------------------------
# Plugins
# ---------------------------------------------------------------------------
def save_plugin(plugin_id: str, name: str, status: str, meta: Optional[Dict[str, Any]] = None,
                db_path: Optional[str] = None):
    conn = _conn(db_path)
    cur = conn.cursor()
    cur.execute(
        "INSERT OR REPLACE INTO plugins (plugin_id, name, status, meta_json, updated_at) VALUES (?, ?, ?, ?, ?)",
        (plugin_id, name, status, json.dumps(meta or {}, ensure_ascii=False), _now()),
    )
    conn.commit()
    conn.close()


def get_plugins(db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    conn = _conn(db_path)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT plugin_id, name, status, meta_json FROM plugins")
    rows = cur.fetchall()
    conn.close()
    plugins = []
    for r in rows:
        try:
            meta = json.loads(r["meta_json"])
        except Exception:
            meta = {}
        plugins.append({
            "plugin_id": r["plugin_id"],
            "name": r["name"],
            "status": r["status"],
            "meta": meta,
        })
    return plugins


# ---------------------------------------------------------------------------
# TTP Knowledge Graph
# ---------------------------------------------------------------------------
def save_ttp_node(node_id: str, name: str, phase: str, count: int, sessions: set,
                  credibility: float = 0.0, sources: Optional[Dict[str, int]] = None,
                  db_path: Optional[str] = None):
    conn = _conn(db_path)
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO ttp_nodes (node_id, name, phase, count, sessions, credibility, sources, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(node_id) DO UPDATE SET
            name=excluded.name,
            phase=excluded.phase,
            count=excluded.count,
            sessions=excluded.sessions,
            credibility=excluded.credibility,
            sources=excluded.sources,
            updated_at=excluded.updated_at
        """,
        (node_id, name, phase, count,
         json.dumps(list(sessions), ensure_ascii=False),
         credibility,
         json.dumps(sources or {}, ensure_ascii=False),
         _now()),
    )
    conn.commit()
    conn.close()


def save_ttp_edge(source: str, target: str, session_id: str, timestamp: str,
                  weight: float = 1.0, credibility: float = 0.0,
                  db_path: Optional[str] = None):
    conn = _conn(db_path)
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO ttp_edges (source, target, session_id, timestamp, weight, credibility)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (source, target, session_id, timestamp, weight, credibility),
    )
    conn.commit()
    conn.close()


def load_graph(db_path: Optional[str] = None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    conn = _conn(db_path)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT node_id, name, phase, count, sessions, credibility, sources FROM ttp_nodes")
    nodes = []
    for r in cur.fetchall():
        try:
            sessions = set(json.loads(r["sessions"]))
        except Exception:
            sessions = set()
        try:
            sources = json.loads(r["sources"] or "{}")
        except Exception:
            sources = {}
        nodes.append({
            "id": r["node_id"],
            "name": r["name"],
            "phase": r["phase"],
            "count": r["count"],
            "sessions": sessions,
            "credibility": r["credibility"] or 0.0,
            "sources": sources,
        })
    cur.execute("SELECT source, target, session_id, timestamp, weight, credibility FROM ttp_edges ORDER BY id")
    edges = [{
        "source": r["source"],
        "target": r["target"],
        "session": r["session_id"],
        "ts": r["timestamp"],
        "weight": r["weight"] or 1.0,
        "credibility": r["credibility"] or 0.0,
    } for r in cur.fetchall()]
    conn.close()
    return nodes, edges


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
def save_config(cfg: Dict[str, Any], db_path: Optional[str] = None):
    conn = _conn(db_path)
    cur = conn.cursor()
    cur.execute(
        """
        INSERT OR REPLACE INTO config
        (id, base_url, api_key, model, local_mode, cors_origins, api_token, host, port, updated_at)
        VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            cfg.get("base_url", ""),
            cfg.get("api_key", ""),
            cfg.get("model", "gpt-3.5-turbo"),
            1 if cfg.get("local_mode") else 0,
            cfg.get("cors_origins", "http://localhost:8080,http://127.0.0.1:8080"),
            cfg.get("api_token", ""),
            cfg.get("host", "127.0.0.1"),
            str(cfg.get("port", "8080")),
            _now(),
        ),
    )
    conn.commit()
    conn.close()


def load_config(db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    path = db_path or DEFAULT_DB_PATH
    if not os.path.exists(path):
        return None
    conn = _conn(db_path)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM config WHERE id = 1")
    row = cur.fetchone()
    conn.close()
    if not row:
        return None
    return {
        "base_url": row["base_url"],
        "api_key": row["api_key"],
        "model": row["model"],
        "local_mode": bool(row["local_mode"]),
        "cors_origins": row["cors_origins"],
        "api_token": row["api_token"],
        "host": row["host"],
        "port": row["port"],
    }
