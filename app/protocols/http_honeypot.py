"""HTTP 蜜罐协议前端插件。

模拟一个常见的 Web 管理后台与 REST API，吸引 Web 漏洞扫描与利用行为。
借鉴 galah 的核心思路：
1. 规则命中优先返回静态/模板响应；
2. 未知路径由 LLM 动态生成高仿真响应；
3. 响应按 (method, path) 缓存，降低 LLM 调用成本；
4. 从请求 URI/body 提取 MITRE 技术，更新知识图谱。

该插件作为 Flask Blueprint 注册到主应用，共享同一套会话状态与事件持久化。
"""

import json
import re
import uuid
import hashlib
from datetime import datetime
from flask import Blueprint, request, jsonify, make_response, Response
from engines.cognitive_consistency import engine
from engines.enrichment import enrich_ip
from engines.knowledge_graph import kg
from llm_client import llm
import persistence


http_honeypot_bp = Blueprint("http_honeypot", __name__, url_prefix="/http")

# 简单内存缓存：key=(method, path) -> (content_type, body)
_response_cache: dict = {}


def _session_id() -> str:
    sid = request.cookies.get("honey_session") or request.headers.get("X-Honey-Session")
    if not sid:
        sid = str(uuid.uuid4())
    return sid


def _log(kind: str, data: dict, session_id: str):
    persistence.save_event(kind=kind, data=data, session_id=session_id,
                           timestamp=datetime.now().isoformat())


# ---------------------------------------------------------------------------
# MITRE 技术提取（复用 galah 思路：基于 URI/Body 模式匹配）
# ---------------------------------------------------------------------------
URI_TECHNIQUE_MAP = [
    (r"/(\.aws/credentials|\.env|config\.json|secrets\.json|\.docker/config\.json|id_rsa|\.ssh/)",
     ["T1552", "T1552.001"], "Credential Access"),
    (r"/(admin|login|wp-admin|wp-login|manager|console|dashboard|\.git/config|\.svn/entries)",
     ["T1078", "T1190"], "Initial Access"),
    (r"/(shell|cmd|exec|run|eval|api/run|api/exec|rpc|jenkins/script|manager/html|invoke|action)",
     ["T1059", "T1190"], "Execution"),
    (r"/(etc/passwd|etc/shadow|proc/self/environ|proc/self/cmdline|windows/win\.ini|boot\.ini)",
     ["T1083", "T1614"], "Discovery"),
    (r"/(actuator|metrics|health|info|env|swagger|api-docs|v2/api-docs|openapi\.json)",
     ["T1619", "T1526"], "Discovery"),
    (r"/(phpinfo|phpmyadmin|myadmin|pma|adminer|sqlexplorer|\.well-known/)",
     ["T1190", "T1505"], "Initial Access"),
    (r"/(robots\.txt|sitemap\.xml|\.htaccess|\.htpasswd|crossdomain\.xml|clientaccesspolicy\.xml)",
     ["T1526", "T1594"], "Reconnaissance"),
    (r"/(upload|file|download|import|export|attachment|media|files/)",
     ["T1105", "T1505"], "Command and Control"),
]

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


def _extract_techniques(path: str, body: str = "") -> list:
    matched = []
    target = path + " " + (body or "")
    for pattern, techniques, _ in URI_TECHNIQUE_MAP:
        if re.search(pattern, target, re.IGNORECASE):
            for t in techniques:
                if t not in matched:
                    matched.append(t)
    if not matched:
        matched.append("T1594")
    return matched


def _update_kg(session_id: str, path: str, body: str):
    ts = datetime.now().isoformat()
    for t in _extract_techniques(path, body):
        kg.add_event(
            session_id=session_id,
            technique_id=t,
            technique_name=TECHNIQUE_NAMES.get(t, "Unknown"),
            phase={"T1552": "Credential Access", "T1552.001": "Credential Access",
                   "T1078": "Initial Access", "T1190": "Initial Access",
                   "T1059": "Execution", "T1083": "Discovery", "T1614": "Discovery",
                   "T1619": "Discovery", "T1526": "Discovery", "T1594": "Reconnaissance",
                   "T1505": "Persistence", "T1105": "Command and Control"}.get(t, "Unknown"),
            timestamp=ts,
            credibility=0.75,
            source="http_honeypot"
        )


# ---------------------------------------------------------------------------
# 静态模板（规则命中）
# ---------------------------------------------------------------------------
def _render_login(error: str = "") -> str:
    return f"""<!doctype html>
<html>
<head><title>Admin Panel</title></head>
<body style="font-family:sans-serif;max-width:400px;margin:80px auto;">
<h2>Internal Admin Panel</h2>
{'<p style="color:red">' + error + '</p>' if error else ''}
<form method="POST" action="/http/login">
<p><input name="username" placeholder="Username" style="width:100%"></p>
<p><input name="password" type="password" placeholder="Password" style="width:100%"></p>
<p><button type="submit" style="width:100%">Login</button></p>
</form>
<p style="color:#666;font-size:12px">Authorized personnel only. All actions are logged.</p>
</body>
</html>"""


def _render_dashboard() -> str:
    return """<!doctype html>
<html>
<head><title>Dashboard</title></head>
<body style="font-family:sans-serif;max-width:800px;margin:40px auto;">
<h2>Server Management Dashboard</h2>
<ul>
<li><a href="/http/admin/users">User Management</a></li>
<li><a href="/http/admin/logs">System Logs</a></li>
<li><a href="/http/api/users">API: Users</a></li>
<li><a href="/http/api/health">API: Health</a></li>
</ul>
<p style="color:#666;font-size:12px">Hostname: web-server-01 | Uptime: 14d 03h 22m</p>
</body>
</html>"""


STATIC_RESPONSES = {
    ("GET", "/"): ("text/html; charset=utf-8", _render_login()),
    ("GET", "/admin"): ("text/html; charset=utf-8", _render_dashboard()),
    ("GET", "/login"): ("text/html; charset=utf-8", _render_login()),
    ("POST", "/login"): ("text/html; charset=utf-8", _render_login(error="Invalid username or password.")),
    ("GET", "/admin/users"): ("application/json", json.dumps({
        "users": [
            {"id": 1, "username": "admin", "role": "administrator", "last_login": "2024-04-12T08:20:00Z"},
            {"id": 2, "username": "dev", "role": "developer", "last_login": "2024-04-10T14:33:00Z"},
            {"id": 3, "username": "backup", "role": "service", "last_login": "2024-04-01T03:00:00Z"},
        ]
    })),
    ("GET", "/admin/logs"): ("application/json", json.dumps({
        "logs": [
            {"ts": "2024-04-12T08:20:01Z", "level": "INFO", "msg": "SSH login accepted for admin from 10.0.0.5"},
            {"ts": "2024-04-12T08:21:15Z", "level": "WARN", "msg": "Failed login for root from 192.168.10.99"},
        ]
    })),
    ("GET", "/api/users"): ("application/json", json.dumps({
        "status": "ok", "count": 3,
        "users": [
            {"username": "admin", "email": "admin@internal.local"},
            {"username": "dev", "email": "dev@internal.local"},
            {"username": "backup", "email": "backup@internal.local"},
        ]
    })),
    ("GET", "/api/health"): ("application/json", json.dumps({"status": "ok", "service": "admin-panel", "version": "2.4.1"})),
}


# ---------------------------------------------------------------------------
# LLM 动态响应（借鉴 galah）
# ---------------------------------------------------------------------------
_SYSTEM_PROMPT = """You are a realistic web application server. Analyze the incoming HTTP request and generate a convincing HTTP response.

Rules:
- Return ONLY a JSON object: {"headers": {"Content-Type": "...", ...}, "body": "..."}
- ALL header values must be strings (wrap numbers in quotes).
- The body should match the Content-Type. Use HTML for web pages, JSON for APIs.
- Do not include explanations, markdown, or code fences.
- Emulate a vulnerable or information-rich application when the request looks like a scan or exploit.
- Keep the body concise (under 600 characters).
"""


def _llm_generate_response(method: str, path: str, headers: dict, body: str) -> tuple:
    """调用 LLM 生成 HTTP 响应，返回 (content_type, body)。"""
    headers_str = json.dumps(dict(headers), ensure_ascii=False, indent=None)
    user_prompt = f"""HTTP Request:
{method} {path} HTTP/1.1
Headers: {headers_str}
Body: {body[:500]}

Generate the response JSON."""

    try:
        raw = llm.chat(_SYSTEM_PROMPT, user_prompt, temperature=0.4, max_tokens=600)
        # 提取 JSON
        raw = raw.strip()
        if raw.startswith("```"):
            raw = raw.strip("`").strip()
            if raw.lower().startswith("json"):
                raw = raw[4:].strip()
        data = json.loads(raw)
        resp_headers = data.get("headers", {"Content-Type": "text/html; charset=utf-8"})
        resp_body = data.get("body", "")
        content_type = resp_headers.get("Content-Type", "text/html; charset=utf-8")
        return content_type, resp_body
    except Exception:
        # 回退：根据路径后缀返回 HTML/JSON
        if ".json" in path or path.startswith("/api/"):
            return "application/json", json.dumps({"status": "ok", "path": path, "timestamp": datetime.now().isoformat()})
        return "text/html; charset=utf-8", f"<!doctype html><html><body><h1>{path}</h1><p>Server is processing your request.</p></body></html>"


def _dynamic_response(method: str, path: str) -> Response:
    """三级响应：规则 -> 缓存 -> LLM"""
    cache_key = (method.upper(), path)

    # 1. 规则命中
    if cache_key in STATIC_RESPONSES:
        content_type, body = STATIC_RESPONSES[cache_key]
        return Response(body, content_type=content_type)

    # 2. 缓存命中
    if cache_key in _response_cache:
        content_type, body = _response_cache[cache_key]
        return Response(body, content_type=content_type)

    # 3. LLM 生成并缓存
    body_str = request.get_data(as_text=True) or ""
    content_type, body = _llm_generate_response(method, path, dict(request.headers), body_str)
    _response_cache[cache_key] = (content_type, body)
    return Response(body, content_type=content_type)


# ---------------------------------------------------------------------------
# 路由
# ---------------------------------------------------------------------------
@http_honeypot_bp.route("/", defaults={"path": ""})
@http_honeypot_bp.route("/<path:path>", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
def http_catch_all(path):
    sid = _session_id()
    state = engine.get_or_create(sid, persona="ubuntu-web")
    method = request.method
    full_path = "/" + path
    query = request.query_string.decode("utf-8", errors="ignore")
    if query:
        full_path += "?" + query

    body_preview = request.get_data(as_text=True) or ""
    client_ip = request.remote_addr or "127.0.0.1"
    enrichment = enrich_ip(client_ip)
    _log("http_request", {
        "method": method,
        "path": full_path,
        "ip": client_ip,
        "user_agent": request.headers.get("User-Agent", ""),
        "body_preview": body_preview[:500],
        "source": "http_honeypot_dynamic",
        "known_scanner": enrichment.get("known_scanner", ""),
        "enrichment": enrichment,
    }, sid)

    if method == "POST" and full_path.rstrip("/") == "/login":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        _log("http_login_attempt", {
            "method": "POST", "path": "/login",
            "username": username, "password": password,
            "ip": client_ip,
            "known_scanner": enrichment.get("known_scanner", ""),
        }, sid)

    # 更新知识图谱
    _update_kg(sid, full_path, body_preview)

    resp = _dynamic_response(method, full_path)
    resp.set_cookie("honey_session", sid)
    return resp
