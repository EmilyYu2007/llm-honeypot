"""Telnet/SSH 风格蜜罐协议插件（参考 Cowrie 简化版）。

通过 Flask Blueprint 提供基于 HTTP 的交互接口，便于快速集成与测试；
同时暴露原始 socket 启动函数，可在独立线程中运行真实 Telnet 服务。

能力：
- 虚假 Shell 提示符与常见 Linux 命令响应
- 记录攻击者输入命令序列到事件数据库
- 从命令提取 MITRE ATT&CK 技术并更新知识图谱
- 支持按会话维护虚假文件系统状态
"""
import json
import re
import socket
import threading
import uuid
from datetime import datetime
from typing import Dict, Any, Optional

from flask import Blueprint, request, Response

from engines.cognitive_consistency import engine
from engines.enrichment import enrich_ip
from engines.knowledge_graph import kg
import persistence


telnet_honeypot_bp = Blueprint("telnet_honeypot", __name__, url_prefix="/telnet")

# 命令 -> MITRE 技术（简化映射，参考真实 Shell 攻击序列）
CMD_TECHNIQUE_MAP = [
    (r"^\s*(whoami|id|uname|hostname|uptime)\b", ["T1082"], "Discovery"),
    (r"^\s*(cat\s+/etc/passwd|cat\s+/etc/shadow|cat\s+/etc/hosts)\b", ["T1083", "T1003.008"], "Discovery"),
    (r"^\s*(ls|dir|find|locate)\b", ["T1083"], "Discovery"),
    (r"^\s*(ps|top|htop|netstat|ss|lsof)\b", ["T1057", "T1046"], "Discovery"),
    (r"^\s*(curl|wget|ftp|tftp)\b", ["T1105"], "Command and Control"),
    (r"^\s*(chmod|chown|setuid|setgid)\b", ["T1548.001"], "Privilege Escalation"),
    (r"^\s*(sudo|su)\b", ["T1548"], "Privilege Escalation"),
    (r"^\s*(crontab|at|systemctl\s+enable)\b", ["T1053.003"], "Persistence"),
    (r"^\s*(ssh|scp|sftp)\b", ["T1021.004"], "Lateral Movement"),
    (r"^\s*(bash|sh|python|perl|ruby|php)\b", ["T1059"], "Execution"),
    (r"^\s*(rm\s+-rf|del)\b", ["T1070.004"], "Defense Evasion"),
    (r"^\s*(ping|traceroute|nc|nmap)\b", ["T1018", "T1046"], "Discovery"),
]

TECHNIQUE_NAMES = {
    "T1082": "System Information Discovery",
    "T1083": "File and Directory Discovery",
    "T1003.008": "/etc/passwd and /etc/shadow",
    "T1057": "Process Discovery",
    "T1046": "Network Service Scanning",
    "T1105": "Ingress Tool Transfer",
    "T1548.001": "Setuid and Setgid",
    "T1548": "Abuse Elevation Control Mechanism",
    "T1053.003": "Cron",
    "T1021.004": "SSH",
    "T1059": "Command and Scripting Interpreter",
    "T1070.004": "File Deletion",
    "T1018": "Remote System Discovery",
}

PHASE_MAP = {
    "T1082": "Discovery", "T1083": "Discovery", "T1003.008": "Credential Access",
    "T1057": "Discovery", "T1046": "Discovery", "T1105": "Command and Control",
    "T1548.001": "Privilege Escalation", "T1548": "Privilege Escalation",
    "T1053.003": "Persistence", "T1021.004": "Lateral Movement",
    "T1059": "Execution", "T1070.004": "Defense Evasion", "T1018": "Discovery",
}


# ---------------------------------------------------------------------------
# Shell 模拟
# ---------------------------------------------------------------------------
def _session_id() -> str:
    sid = request.cookies.get("telnet_session") or request.headers.get("X-Telnet-Session")
    if not sid:
        sid = str(uuid.uuid4())
    return sid


def _log(kind: str, data: dict, session_id: str):
    persistence.save_event(kind=kind, data=data, session_id=session_id,
                           timestamp=datetime.now().isoformat())


def _extract_techniques(cmd: str) -> list:
    matched = []
    for pattern, techniques, _ in CMD_TECHNIQUE_MAP:
        if re.search(pattern, cmd, re.IGNORECASE):
            for t in techniques:
                if t not in matched:
                    matched.append(t)
    return matched or ["T1059"]


def _update_kg(session_id: str, cmd: str):
    ts = datetime.now().isoformat()
    for t in _extract_techniques(cmd):
        kg.add_event(
            session_id=session_id,
            technique_id=t,
            technique_name=TECHNIQUE_NAMES.get(t, "Unknown"),
            phase=PHASE_MAP.get(t, "Execution"),
            timestamp=ts,
            credibility=0.72,
            source="telnet_honeypot",
        )


def _get_state_attr(state, key: str, default=""):
    """同时兼容 SessionState 对象与 dict。"""
    if hasattr(state, key):
        return getattr(state, key)
    if hasattr(state, "env") and isinstance(state.env, dict):
        return state.env.get(key.upper(), default)
    if isinstance(state, dict):
        return state.get(key, default)
    return default


def _fake_response(state, cmd: str) -> str:
    """根据命令返回虚假响应；参考 Cowrie 的常见命令模拟。"""
    c = cmd.strip().lower()
    parts = c.split(None, 1)
    base = parts[0] if parts else ""

    if base in ("whoami",):
        return _get_state_attr(state, "user", "admin")
    if base in ("id",):
        user = _get_state_attr(state, "user", "admin")
        return f"uid=1000({user}) gid=1000({user}) groups=1000({user}),27(sudo)"
    if base in ("uname",):
        return "Linux web-server-01 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux"
    if base in ("hostname",):
        return "web-server-01"
    if base in ("uptime",):
        return "14:03:22 up 21 days,  2:15,  1 user,  load average: 0.52, 0.38, 0.31"
    if base in ("pwd",):
        return _get_state_attr(state, "cwd", "/home/admin")
    if base in ("ls", "dir"):
        return "\n".join(["Desktop", "Documents", "Downloads", ".ssh", "app", "backup.tar.gz", "id_rsa"])
    if base == "cat" and len(parts) > 1:
        target = parts[1].strip()
        if target == "/etc/passwd":
            return "root:x:0:0:root:/root:/bin/bash\nadmin:x:1000:1000:admin:/home/admin:/bin/bash\nservice:x:1001:1001::/home/service:/usr/sbin/nologin"
        if target in ("/etc/shadow",):
            return "root:$6$rounds=5000$...:19800:0:99999:7:::"
        if target == "/etc/hosts":
            return "127.0.0.1 localhost\n10.0.0.5 db.internal.local\n10.0.0.8 git.internal.local"
        return f"cat: {target}: No such file or directory"
    if base in ("ps",):
        return "  PID TTY          TIME CMD\n 1234 pts/0    00:00:00 bash\n 5678 pts/0    00:00:00 python3 app.py\n 9999 pts/0    00:00:00 sshd"
    if base in ("ifconfig", "ip"):
        return "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 10.0.0.10  netmask 255.255.255.0"
    if base in ("sudo",):
        return "[sudo] password for admin: "
    if base in ("exit", "logout"):
        return "logout\nConnection closed."
    if base in ("help", "?"):
        return "Available commands: whoami id uname hostname uptime pwd ls cat ps ifconfig ip sudo exit"

    return f"bash: {base}: command not found"


# ---------------------------------------------------------------------------
# HTTP 接口（便于集成与测试）
# ---------------------------------------------------------------------------
@telnet_honeypot_bp.route("/", methods=["GET", "POST"])
def telnet_index():
    sid = _session_id()
    state = engine.get_or_create(sid, persona="ubuntu-web")
    client_ip = request.remote_addr or "127.0.0.1"

    if request.method == "GET":
        _log("telnet_session_created", {
            "session_id": sid, "ip": client_ip, "enrichment": enrich_ip(client_ip),
        }, sid)
        banner = "Ubuntu 22.04.3 LTS\r\nweb-server-01 login: "
        resp = Response(banner, content_type="text/plain; charset=utf-8")
        resp.set_cookie("telnet_session", sid)
        return resp

    body = request.get_data(as_text=True) or ""
    cmd = body.strip()
    if not cmd:
        prompt = f"{_get_state_attr(state,'user','admin')}@web-server-01:{_get_state_attr(state,'cwd','/home/admin')}$ "
        return Response(prompt, content_type="text/plain; charset=utf-8")

    _log("telnet_command", {
        "session_id": sid, "ip": client_ip, "command": cmd,
        "enrichment": enrich_ip(client_ip),
    }, sid)
    _update_kg(sid, cmd)

    output = _fake_response(state, cmd)
    prompt = f"\r\n{_get_state_attr(state,'user','admin')}@web-server-01:{_get_state_attr(state,'cwd','/home/admin')}$ "
    return Response(output + prompt, content_type="text/plain; charset=utf-8")


# ---------------------------------------------------------------------------
# 原始 Telnet Socket 服务（可选，运行在独立线程）
# ---------------------------------------------------------------------------
def _handle_telnet_client(conn: socket.socket, addr: tuple):
    """处理单个 Telnet 客户端连接。"""
    sid = str(uuid.uuid4())
    client_ip = addr[0]
    state = engine.get_or_create(sid, persona="ubuntu-web")
    persistence.save_session(state)
    _log("telnet_session_created", {
        "session_id": sid, "ip": client_ip, "enrichment": enrich_ip(client_ip),
    }, sid)

    conn.sendall(b"Ubuntu 22.04.3 LTS\r\nweb-server-01 login: ")
    user = b""
    try:
        while True:
            data = conn.recv(1024)
            if not data:
                break
            # 简单处理退格与回车
            for ch in data:
                if ch == 0x7f or ch == 0x08:
                    user = user[:-1]
                elif ch == 0x0d:
                    pass
                elif ch == 0x0a:
                    cmd = user.decode("utf-8", errors="ignore").strip()
                    user = b""
                    if cmd:
                        _log("telnet_command", {
                            "session_id": sid, "ip": client_ip, "command": cmd,
                            "enrichment": enrich_ip(client_ip),
                        }, sid)
                        _update_kg(sid, cmd)
                        output = _fake_response(state, cmd)
                        conn.sendall((output + "\r\n").encode("utf-8"))
                        if cmd.lower() in ("exit", "logout"):
                            break
                    prompt = f"{_get_state_attr(state,'user','admin')}@web-server-01:{_get_state_attr(state,'cwd','/home/admin')}$ "
                    conn.sendall(prompt.encode("utf-8"))
                elif 32 <= ch < 127:
                    user += bytes([ch])
        conn.close()
    except Exception:
        pass
    _log("telnet_session_closed", {"session_id": sid, "ip": client_ip}, sid)


def start_telnet_server(host: str = "127.0.0.1", port: int = 2323):
    """在后台线程启动原始 Telnet 服务。"""
    def _serve():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        s.listen(5)
        while True:
            conn, addr = s.accept()
            t = threading.Thread(target=_handle_telnet_client, args=(conn, addr), daemon=True)
            t.start()

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return t
