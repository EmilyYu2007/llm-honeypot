"""数据导出引擎：将蜜罐会话、事件、TTP 攻击链导出为 JSON 或 STIX 2.1。"""

import json
import uuid
from datetime import datetime
from typing import Dict, Any, List
from engines.cognitive_consistency import engine
from engines.knowledge_graph import kg
import persistence


def _now() -> str:
    return datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


def export_session_json(session_id: str) -> Dict[str, Any]:
    """导出完整会话数据（会话状态 + 事件 + TTP 节点）。"""
    state = engine.get_or_create(session_id)
    events = persistence.get_events(session_id=session_id, limit=1000)
    # 过滤出本会话的 TTP 节点
    session_nodes = set()
    for edge in kg.edges:
        if edge.get("session") == session_id:
            session_nodes.add(edge.get("source"))
            session_nodes.add(edge.get("target"))
    ttp_nodes = [kg.nodes[n] for n in session_nodes if n in kg.nodes]

    return {
        "format": "aadth-json",
        "version": "1.0",
        "exported_at": _now(),
        "session_id": session_id,
        "persona": state.persona,
        "state": state.snapshot(),
        "events": events,
        "ttp_nodes": [
            {"id": n["id"], "name": n["name"], "phase": n["phase"], "count": n["count"]}
            for n in ttp_nodes
        ],
    }


def export_session_stix(session_id: str) -> Dict[str, Any]:
    """导出为 STIX 2.1 Bundle，便于与 MISP/OpenCTI 等威胁情报平台交换。"""
    bundle_id = f"bundle--{uuid.uuid4()}"
    objects: List[Dict[str, Any]] = []

    # 攻击者 (Threat Actor)
    threat_actor_id = f"threat-actor--{session_id}"
    objects.append({
        "type": "threat-actor",
        "id": threat_actor_id,
        "created": _now(),
        "modified": _now(),
        "name": f"Attacker-{session_id[:8]}",
        "description": f"从蜜罐会话 {session_id} 捕获的攻击者行为画像。",
        "sophistication": "medium",
    })

    # 事件 (Incident)
    objects.append({
        "type": "incident",
        "id": f"incident--{session_id}",
        "created": _now(),
        "modified": _now(),
        "name": f"Honeypot Session {session_id[:8]}",
        "description": "蜜罐捕获的攻击会话",
    })

    # ATT&CK Pattern
    session_nodes = set()
    for edge in kg.edges:
        if edge.get("session") == session_id:
            session_nodes.add(edge.get("source"))
            session_nodes.add(edge.get("target"))
    for node_id in session_nodes:
        node = kg.nodes.get(node_id)
        if not node:
            continue
        objects.append({
            "type": "attack-pattern",
            "id": f"attack-pattern--{node_id}",
            "created": _now(),
            "modified": _now(),
            "name": node["name"],
            "external_references": [{
                "source_name": "mitre-attack",
                "url": f"https://attack.mitre.org/techniques/{node_id}/",
                "external_id": node_id,
            }],
        })

    # Observable: 命令序列作为 Indicator（简化示例）
    events = persistence.get_events(session_id=session_id, limit=1000)
    commands = [e["data"].get("command", "") for e in events if e.get("kind") == "response" and e.get("data", {}).get("command")]
    if commands:
        objects.append({
            "type": "indicator",
            "id": f"indicator--{session_id}",
            "created": _now(),
            "modified": _now(),
            "name": f"Command sequence for {session_id[:8]}",
            "pattern": "[process:command_line MATCHES '" + "|".join(commands[:5]) + "']",
            "pattern_type": "stix",
            "valid_from": _now(),
        })

    return {
        "type": "bundle",
        "id": bundle_id,
        "objects": objects,
    }


def export_session(session_id: str, fmt: str = "json") -> Dict[str, Any]:
    fmt = fmt.lower()
    if fmt == "stix":
        return export_session_stix(session_id)
    return export_session_json(session_id)


def export_report_markdown(session_id: str) -> str:
    """将会话数据导出为 Markdown 格式防御报告。"""
    data = export_session_json(session_id)
    lines = [
        f"# 蜜罐防御报告：{session_id}",
        "",
        f"- **导出时间**: {data['exported_at']}",
        f"- **场景人格**: {data['persona']}",
        f"- **总事件数**: {len(data['events'])}",
        "",
        "## 会话状态快照",
        "",
        f"- 当前目录: `{data['state']['cwd']}`",
        f"- 用户: `{data['state']['env'].get('USER', 'unknown')}`",
        f"- 进程数: {len(data['state']['processes'])}",
        "",
        "## 识别的 MITRE ATT&CK 技术",
        "",
    ]
    for n in data["ttp_nodes"]:
        lines.append(f"- **{n['id']}** {n['name']} (阶段: {n['phase']}, 命中: {n['count']} 次)")
    lines += ["", "## 关键事件", ""]
    for e in data["events"][-20:]:
        lines.append(f"- `[{e['ts']}] {e['kind']}` {e.get('narrative') or ''}")
    return "\n".join(lines)
