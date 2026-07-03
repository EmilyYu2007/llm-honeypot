"""
把 galah/data/event_log_*.json 中的真实蜜罐事件导入到 app/data/aadth.db
用于增强 app 项目的数据可信度与知识图谱训练。
"""
import json
import sqlite3
import re
import sys
from pathlib import Path
from datetime import datetime
from collections import defaultdict, Counter

sys.path.insert(0, str(Path(__file__).parent))
from engines.enrichment import is_known_scanner

DB_PATH = Path(__file__).parent / "data" / "aadth.db"
GALAH_DATA_DIR = Path(__file__).parent.parent / "galah" / "data"

# 基于 URI 的 MITRE ATT&CK 技术映射（扩展版）
URI_TECHNIQUE_MAP = [
    # 凭证/密钥泄露
    (r"/(\.aws/credentials|\.env|\.env\.local|\.envrc|config\.json|secrets\.json|\.docker/config\.json|id_rsa|id_dsa|id_ecdsa|\.ssh/|\.aws/|\.kube/config|token\.json|credentials\.xml)", ["T1552", "T1552.001"]),
    (r"/(backup|dump|db|database|bak|old|orig|swp|tmp|~)(/|\.|$)", ["T1552", "T1083"]),
    # 管理入口 / 认证绕过
    (r"/(admin|login|wp-admin|wp-login|manager|console|dashboard|portal|cms|cpanel|webmail|roundcube|zimbra|owa|exchange)", ["T1078", "T1190"]),
    (r"/(\.git/|\.svn/|\.hg/|\.bzr/|\.idea/|\.vscode/|\.terraform/)", ["T1213", "T1190"]),
    # 代码执行 / 命令注入
    (r"/(shell|cmd|exec|run|eval|api/run|api/exec|rpc|jenkins/script|manager/html|invoke|action|script|console)", ["T1059", "T1190"]),
    (r"/(sql|union|select|insert|update|delete|drop|exec\(|script|alert\(|onerror|eval\(|javascript:)", ["T1190"]),
    # 本地文件读取 / 路径遍历
    (r"/(etc/passwd|etc/shadow|etc/hosts|proc/self/environ|proc/self/cmdline|proc/self/status|windows/win\.ini|boot\.ini|winnt/system32|system32/)", ["T1083", "T1614"]),
    (r"(\.\./|\.\.\\|%2e%2e%2f|%252e%252e%252f)", ["T1083", "T1190"]),
    # 云服务 / API 发现
    (r"/(actuator|metrics|health|info|env|configprops|loggers|heapdump|threaddump|swagger|api-docs|v2/api-docs|v3/api-docs|openapi\.json|graphql|graphiql)", ["T1619", "T1526"]),
    (r"/(api/|api/v\d+|rest/|v1/|v2/|internal/|_all_dbs|_utils|nacos|eureka|consul|solr|elasticsearch|kibana|couchdb)", ["T1619", "T1526"]),
    # 数据库 / 中间件管理
    (r"/(phpinfo|phpmyadmin|myadmin|pma|adminer|sqlexplorer|pgadmin|redis|memcached|mongo-express|cassandra)", ["T1190", "T1505"]),
    # 侦察 / 信息发现
    (r"/(robots\.txt|sitemap\.xml|\.htaccess|\.htpasswd|crossdomain\.xml|clientaccesspolicy\.xml|security\.txt)", ["T1526", "T1594"]),
    (r"/(server-status|server-info|status|healthz|readyz|livez|version|about)", ["T1619", "T1526"]),
    # 文件上传 / 工具投递
    (r"/(upload|file|download|import|export|attachment|media|files/|drop|tmp/|temp/)", ["T1105", "T1505"]),
    (r"(\.jar|\.war|\.exe|\.sh|\.py|\.pl|\.php\?|\.asp\?|\.aspx\?)", ["T1105", "T1059"]),
]

# 静态资源后缀：对知识图谱训练意义较小，降低优先级
STATIC_RESOURCE_RE = re.compile(r"\.(ico|css|js|png|jpg|jpeg|gif|svg|woff|woff2|ttf|eot|map|txt|xml)$", re.IGNORECASE)

# 模型可信度评分：知名度越高、能力越强 -> 分数越高
MODEL_CREDIBILITY = {
    "gpt-4o": 0.95, "gpt-4o-mini": 0.92, "gpt-4": 0.95,
    "claude-3-opus": 0.95, "claude-3-5-sonnet": 0.93, "claude-3-sonnet": 0.90,
    "gemini-1.5-pro": 0.92, "gemini-1.5-flash": 0.88, "gemini-1.0-pro": 0.85,
    "command-r-plus": 0.85,
    "codellama-7b-instruct": 0.78, "codegemma-7b-instruct": 0.78, "gemma2": 0.75,
}

TECHNIQUE_NAMES = {
    "T1552": "Unsecured Credentials",
    "T1552.001": "Credentials In Files",
    "T1078": "Valid Accounts",
    "T1190": "Exploit Public-Facing Application",
    "T1059": "Command and Scripting Interpreter",
    "T1083": "File and Directory Discovery",
    "T1614": "Location Tracking",
    "T1619": "Cloud Service Dashboard",
    "T1526": "Cloud Service Discovery",
    "T1594": "Search Victim-Owned Websites",
    "T1505": "Server Software Component",
    "T1105": "Ingress Tool Transfer",
}

PHASE_MAP = {
    "T1552": "Credential Access", "T1552.001": "Credential Access",
    "T1078": "Initial Access", "T1190": "Initial Access",
    "T1059": "Execution",
    "T1083": "Discovery", "T1614": "Discovery",
    "T1619": "Discovery", "T1526": "Discovery", "T1594": "Reconnaissance",
    "T1505": "Persistence",
    "T1105": "Command and Control",
}


def extract_techniques(uri: str, body: str = "") -> list:
    """根据 URI 和 body 提取可能的 MITRE 技术 ID。对静态资源返回空列表。"""
    # 过滤明显无意义的静态资源请求
    if STATIC_RESOURCE_RE.search(uri):
        return []
    matched = []
    target = uri + " " + (body or "")
    for pattern, techniques in URI_TECHNIQUE_MAP:
        if re.search(pattern, target, re.IGNORECASE):
            for t in techniques:
                if t not in matched:
                    matched.append(t)
    if not matched:
        # 对未识别路径，基于路径结构做二次推断
        path_lower = uri.lower()
        if any(k in path_lower for k in ["api", "v1", "v2", "rest", "graphql", "internal"]):
            matched.append("T1619")
        elif any(k in path_lower for k in ["admin", "login", "auth", "user", "account"]):
            matched.append("T1078")
        elif any(k in path_lower for k in ["upload", "file", "download", "import"]):
            matched.append("T1105")
        elif any(k in path_lower for k in ["config", "env", "secret", "credential", "key"]):
            matched.append("T1552")
        elif any(k in path_lower for k in ["exec", "run", "script", "shell", "cmd", "invoke"]):
            matched.append("T1059")
        else:
            matched.append("T1594")  # 默认 reconnaissance
    return matched


def model_credibility(model_name: str, source: str) -> float:
    base = 0.7
    for key, score in MODEL_CREDIBILITY.items():
        if key in model_name.lower():
            base = score
            break
    if source == "cache":
        base *= 0.95
    elif source == "static":
        base *= 0.85
    return round(base, 3)


def import_galah_events(limit_per_file: int = 500):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    # 确保表存在
    cur.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            kind TEXT,
            session_id TEXT,
            data TEXT,
            narrative TEXT
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS ttp_nodes (
            node_id TEXT PRIMARY KEY,
            name TEXT,
            phase TEXT,
            count INTEGER DEFAULT 0,
            sessions TEXT,
            credibility REAL DEFAULT 0.0,
            sources TEXT,
            updated_at TEXT
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS ttp_edges (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT,
            target TEXT,
            session_id TEXT,
            timestamp TEXT,
            weight REAL DEFAULT 1.0,
            credibility REAL DEFAULT 0.0
        )
    """)

    # 兼容已有数据库：添加新列
    try:
        cur.execute("ALTER TABLE ttp_nodes ADD COLUMN credibility REAL DEFAULT 0.0")
    except sqlite3.OperationalError:
        pass
    try:
        cur.execute("ALTER TABLE ttp_nodes ADD COLUMN sources TEXT")
    except sqlite3.OperationalError:
        pass
    try:
        cur.execute("ALTER TABLE ttp_edges ADD COLUMN weight REAL DEFAULT 1.0")
    except sqlite3.OperationalError:
        pass
    try:
        cur.execute("ALTER TABLE ttp_edges ADD COLUMN credibility REAL DEFAULT 0.0")
    except sqlite3.OperationalError:
        pass

    files = sorted(GALAH_DATA_DIR.glob("event_log_*.json"))
    print(f"Found {len(files)} galah event log files")

    total_events = 0
    total_sessions = set()
    node_updates = defaultdict(lambda: {"count": 0, "sessions": set(), "sources": Counter(), "credibility_sum": 0.0, "credibility_n": 0})
    edge_records = []

    for file_path in files:
        model_name = file_path.stem.replace("event_log_", "")
        print(f"Processing {file_path.name} ...")

        sessions_in_file = defaultdict(list)

        with open(file_path, "r", encoding="utf-8") as f:
            for idx, line in enumerate(f):
                if idx >= limit_per_file:
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue

                req = event.get("httpRequest", {})
                meta = event.get("responseMetadata", {})
                info = meta.get("info", {})

                uri = req.get("request", "/")
                body = req.get("body", "")
                session_id = req.get("sessionID", f"unknown_{total_events}")
                src_ip = event.get("srcIP", "127.0.0.1")
                source = meta.get("generationSource", "unknown")
                model = info.get("model", model_name)
                ts = event.get("eventTime") or event.get("time") or datetime.utcnow().isoformat()

                techniques = extract_techniques(uri, body)
                cred = model_credibility(model, source)

                app_session_id = f"galah_{model_name}_{session_id}"
                total_sessions.add(app_session_id)

                known_scanner = is_known_scanner(src_ip)
                event_data = {
                    "galah_event": event,
                    "extracted_techniques": techniques,
                    "credibility": cred,
                    "src_ip": src_ip,
                    "known_scanner": known_scanner,
                }
                narrative = f"galah[{model}] {source} response to {req.get('method')} {uri} from {src_ip}{' ['+known_scanner+']' if known_scanner else ''}; techniques={','.join(techniques)}; credibility={cred}"
                cur.execute(
                    "INSERT INTO events (timestamp, kind, session_id, data, narrative) VALUES (?, ?, ?, ?, ?)",
                    (ts, "galah_http_request", app_session_id, json.dumps(event_data, ensure_ascii=False), narrative)
                )
                total_events += 1

                sessions_in_file[app_session_id].append({
                    "ts": ts, "techniques": techniques, "cred": cred,
                    "uri": uri, "source": source, "model": model
                })

                for t in techniques:
                    node_updates[t]["count"] += 1
                    node_updates[t]["sessions"].add(app_session_id)
                    node_updates[t]["sources"][source] += 1
                    node_updates[t]["credibility_sum"] += cred
                    node_updates[t]["credibility_n"] += 1

        for app_session_id, events_seq in sessions_in_file.items():
            events_seq.sort(key=lambda x: x["ts"])
            prev_t = None
            for e in events_seq:
                for t in e["techniques"]:
                    if prev_t and prev_t != t:
                        edge_records.append((prev_t, t, app_session_id, e["ts"], 1.0, e["cred"]))
                    prev_t = t

    now = datetime.utcnow().isoformat()
    for t, info in node_updates.items():
        name = TECHNIQUE_NAMES.get(t, "Unknown Technique")
        phase = PHASE_MAP.get(t, "Unknown")
        count = info["count"]
        sessions = json.dumps(sorted(info["sessions"]))
        sources = json.dumps(dict(info["sources"]))
        avg_cred = round(info["credibility_sum"] / max(info["credibility_n"], 1), 3)

        cur.execute("SELECT count, sessions, credibility, sources FROM ttp_nodes WHERE node_id=?", (t,))
        row = cur.fetchone()
        if row:
            old_count = row["count"] or 0
            old_sessions = set(json.loads(row["sessions"] or "[]"))
            old_sources = Counter(json.loads(row["sources"] or "{}"))
            old_cred = row["credibility"] or 0.0

            new_count = old_count + count
            new_sessions = json.dumps(sorted(old_sessions | info["sessions"]))
            new_sources = json.dumps(dict(old_sources + info["sources"]))
            total_n = old_count + count
            new_cred = round((old_cred * old_count + avg_cred * count) / total_n, 3)

            cur.execute(
                "UPDATE ttp_nodes SET count=?, sessions=?, phase=?, name=?, credibility=?, sources=?, updated_at=? WHERE node_id=?",
                (new_count, new_sessions, phase, name, new_cred, new_sources, now, t)
            )
        else:
            cur.execute(
                "INSERT INTO ttp_nodes (node_id, name, phase, count, sessions, credibility, sources, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (t, name, phase, count, sessions, avg_cred, sources, now)
            )

    edge_counter = defaultdict(lambda: {"weight": 0.0, "cred_sum": 0.0, "n": 0, "sessions": set()})
    for source, target, session_id, ts, weight, cred in edge_records:
        key = (source, target)
        edge_counter[key]["weight"] += weight
        edge_counter[key]["cred_sum"] += cred
        edge_counter[key]["n"] += 1
        edge_counter[key]["sessions"].add(session_id)

    for (source, target), info in edge_counter.items():
        weight = round(info["weight"], 3)
        cred = round(info["cred_sum"] / max(info["n"], 1), 3)
        sessions_json = json.dumps(sorted(info["sessions"]))
        cur.execute(
            "INSERT INTO ttp_edges (source, target, session_id, timestamp, weight, credibility) VALUES (?, ?, ?, ?, ?, ?)",
            (source, target, sessions_json, now, weight, cred)
        )

    conn.commit()

    cur.execute("SELECT COUNT(*) FROM events WHERE kind='galah_http_request'")
    imported = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM ttp_nodes")
    nodes = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM ttp_edges")
    edges = cur.fetchone()[0]
    conn.close()

    print(f"\nImport summary:")
    print(f"  files processed: {len(files)}")
    print(f"  events imported this run: {total_events}")
    print(f"  total galah events in DB: {imported}")
    print(f"  unique sessions: {len(total_sessions)}")
    print(f"  ttp_nodes: {nodes}")
    print(f"  ttp_edges: {edges}")


if __name__ == "__main__":
    import_galah_events(limit_per_file=1000)
