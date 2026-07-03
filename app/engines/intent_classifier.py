"""攻击者意图与 AI-Agent 识别引擎。

基于命令内容、历史会话和客户端信息，进行轻量级但可解释的特征提取：
- 攻击阶段（phase）与 MITRE ATT&CK 技术映射
- 意图标签（intent_tags）
- 突发度（burst_score）
- 自然语言比例（natural_language_ratio）
- 命令熵（command_entropy）
- 工具指纹（tool_fingerprint）
- AI 攻击代理启发式判定（is_llm_agent）

该引擎不依赖 LLM，保证离线 Demo 也能给出稳定、可解释的结果；
在有 LLM 时，LLM 可基于这些特征进行 refine。
"""

import re
import math
from typing import Dict, List, Any, Optional
from engines.enrichment import is_known_scanner


# 命令 → 攻击阶段 + MITRE 技术（示例映射，可扩展）
COMMAND_PATTERNS = [
    # 侦察 / 发现
    (r"\b(ping|traceroute|nslookup|dig|whois)\b", "reconnaissance", "T1018", "Remote System Discovery"),
    (r"\b(nmap|masscan|zmap|scan)\b", "discovery", "T1046", "Network Service Scanning"),
    (r"\b(netstat|ss\s|lsof|route|arp)\b", "discovery", "T1049", "System Network Connections Discovery"),
    (r"\b(ps\s|top|htop|w\s|who\s|last\s)\b", "discovery", "T1057", "Process Discovery"),
    (r"\b(uname|hostname|cat\s+/etc/os-release|cat\s+/proc/version)\b", "discovery", "T1082", "System Information Discovery"),
    (r"\b(id\s|whoami\s|groups\s|cat\s+/etc/passwd)\b", "discovery", "T1033", "System Owner/User Discovery"),
    (r"\b(ls\s|pwd\s|find\s|locate\s)\b", "discovery", "T1083", "File and Directory Discovery"),
    # 凭据访问
    (r"\b(cat\s+/etc/shadow|mimikatz|secretsdump|hashdump)\b", "credential_access", "T1003", "OS Credential Dumping"),
    (r"\b(sudo\s|su\s+-|passwd\s|shadow)\b", "credential_access", "T1548", "Abuse Elevation Control Mechanism"),
    # 权限提升
    (r"\b(chmod\s+\+s|setuid|pkexec|sudoedit)\b", "privilege_escalation", "T1548.003", "Sudo and Sudo Caching"),
    (r"\b(kernel exploit|cve-|exploit)\b", "privilege_escalation", "T1068", "Exploitation for Privilege Escalation"),
    # 投递 / 资源获取
    (r"\b(wget\s|curl\s|fetch\s|ftpget|tftp)\b", "resource_delivery", "T1105", "Ingress Tool Transfer"),
    (r"\b(base64\s+-d|openssl\s+enc|gunzip|tar\s)\b", "resource_delivery", "T1027", "Obfuscated Files or Information"),
    # 命令控制 / 持久化
    (r"\b(nc\s|ncat\s|bash\s+-i|/dev/tcp|/dev/udp|reverse shell)\b", "command_and_control", "T1071", "Application Layer Protocol"),
    (r"\b(crontab\s|systemctl\s|schtasks|launchctl)\b", "persistence", "T1053", "Scheduled Task/Job"),
    (r"\b(ssh\s+-i|scp\s|sftp\s|rsync\s)\b", "lateral_movement", "T1021", "Remote Services"),
    # 影响 / 外泄
    (r"\b(rm\s+-rf\s|mkfs|shutdown|reboot|halt)\b", "impact", "T1490", "Inhibit System Recovery"),
    (r"\b(tar\s+cvf|zip\s|rclone\s|scp\s.*\.(zip|tar|gz))\b", "exfiltration", "T1041", "Exfiltration Over C2 Channel"),
]

# 已知 LLM-Agent / 自动化扫描工具指纹
LLM_AGENT_SIGNATURES = [
    r"\b(first|then|next|please|kindly|proceed to)\b.*[;|&]",
    r"^(scan|enumerate|check|find|list|show|get|extract)\s+.*\s+and\s+.*\s+then\s+",
    r"\b(using\s+the\s+(shell|terminal|command line)|execute\s+the\s+following)\b",
]

AUTOMATION_SIGNATURES = [
    r"\b(nmap|masscan|nikto|gobuster|dirb|sqlmap|hydra|medusa|msfconsole|metasploit)\b",
    r"\b(-sV|-sS|-A|-p\s+\d|--script)\b",
]


def _command_entropy(cmd: str) -> float:
    """基于字符分布的香农熵，用于衡量命令复杂度。"""
    if not cmd:
        return 0.0
    probs = [cmd.count(c) / len(cmd) for c in set(cmd)]
    return round(-sum(p * math.log2(p) for p in probs), 2)


def _natural_language_ratio(cmd: str) -> float:
    """粗略估计命令中自然语言单词比例。"""
    if not cmd:
        return 0.0
    tokens = re.findall(r"[a-zA-Z]{3,}", cmd)
    if not tokens:
        return 0.0
    # 常见 shell/Unix 命令/参数不属于自然语言
    shell_words = {
        "the", "and", "for", "are", "with", "please", "kindly", "first", "then",
        "next", "using", "execute", "following", "check", "find", "list", "show",
        "get", "extract", "enumerate", "scan", "look", "search", "retrieve",
    }
    nl = sum(1 for t in tokens if t.lower() in shell_words)
    return round(min(1.0, nl / len(tokens)), 2)


def _detect_tool_fingerprint(cmd: str) -> List[str]:
    fingerprints = []
    if re.search(r"\bnmap\b", cmd, re.I):
        fingerprints.append("nmap")
    if re.search(r"\bmasscan\b", cmd, re.I):
        fingerprints.append("masscan")
    if re.search(r"\bhydra\b|\bmedusa\b", cmd, re.I):
        fingerprints.append("brute-force")
    if re.search(r"\bsqlmap\b", cmd, re.I):
        fingerprints.append("sqlmap")
    if re.search(r"\bmetasploit\b|\bmsfconsole\b", cmd, re.I):
        fingerprints.append("metasploit")
    if re.search(r"\bcurl\b|\bwget\b", cmd, re.I):
        fingerprints.append("download-tool")
    if re.search(r"\bnc\b|\bncat\b|/dev/tcp|/dev/udp", cmd):
        fingerprints.append("netcat-shell")
    if re.search(r"\bmimikatz\b|\bsecretsdump\b", cmd, re.I):
        fingerprints.append("credential-dumper")
    return fingerprints


def _infer_phase_and_technique(cmd: str) -> tuple:
    cmd_lower = cmd.lower()
    for pattern, phase, tech_id, tech_name in COMMAND_PATTERNS:
        if re.search(pattern, cmd_lower):
            return phase, tech_id, tech_name
    return "reconnaissance", "T1082", "System Information Discovery"


def _is_llm_agent_heuristic(cmd: str, history: List[Dict[str, Any]], client_info: Dict[str, Any]) -> bool:
    """基于命令内容、结构和客户端信息的启发式 AI-Agent 判定。

    判定维度：
    1. 命令中包含自然语言指令词 + 多步操作符（; && |）。
    2. 命令长度大、结构复杂但拼写/语法完整。
    3. 包含已知 LLM-Agent 常见的高层次任务描述。
    4. 客户端信息中显式标记 source=llm-agent（来自模拟或外部系统）。
    """
    cmd_lower = cmd.lower()
    score = 0
    if client_info.get("source") == "llm-agent" or client_info.get("is_llm_agent") is True:
        score += 3
    for sig in LLM_AGENT_SIGNATURES:
        if re.search(sig, cmd_lower):
            score += 2
    if len(cmd) > 80 and re.search(r"[;|&]", cmd) and _natural_language_ratio(cmd) > 0.15:
        score += 2
    if re.search(r"\b(enumerate|scan|exfiltrate|escalate|persist)\s+.*\s+on\s+this\s+(server|system|host|machine)\b", cmd_lower):
        score += 2
    # 如果历史命令呈现高度多样化且几乎无错误，也加分（此处简化处理）
    if len(history) >= 3:
        unique_tokens = set()
        for h in history[-10:]:
            c = h.get("cmd", "")
            unique_tokens.update(c.split())
        if len(unique_tokens) > len(history) * 3:
            score += 1
    return score >= 3


def _burst_score(history: List[Dict[str, Any]], cmd: str) -> float:
    """基于最近命令发送间隔估算突发度；无时间数据时基于命令复杂度。"""
    if len(history) < 2:
        return round(min(1.0, len(cmd) / 200.0), 2)
    recent = history[-10:]
    # 若历史记录带时间戳，则计算平均间隔
    intervals = []
    for i in range(1, len(recent)):
        t1 = recent[i - 1].get("ts")
        t2 = recent[i].get("ts")
        if t1 and t2:
            try:
                from datetime import datetime
                dt1 = datetime.fromisoformat(t1)
                dt2 = datetime.fromisoformat(t2)
                intervals.append((dt2 - dt1).total_seconds())
            except Exception:
                pass
    if intervals:
        avg_interval = sum(intervals) / len(intervals)
        # 间隔越短突发度越高
        return round(min(1.0, max(0.0, 1.0 - avg_interval / 5.0)), 2)
    return round(min(1.0, len(cmd) / 200.0), 2)


def classify(request: str, history: Optional[List[Dict[str, Any]]] = None,
             client_info: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """对单条请求进行分类，返回与 PerceptionAgent 输出兼容的特征字典。"""
    history = history or []
    client_info = client_info or {}
    cmd = request.strip()

    phase, tech_id, tech_name = _infer_phase_and_technique(cmd)
    intent_tags = [phase]
    if phase == "discovery":
        intent_tags.append("reconnaissance")
    if phase in ("resource_delivery", "command_and_control"):
        intent_tags.append("persistence")

    tool_fingerprint = _detect_tool_fingerprint(cmd)
    is_llm_agent = _is_llm_agent_heuristic(cmd, history, client_info)

    # 若检测到自动化工具，补充 intent_tags
    if tool_fingerprint:
        intent_tags.append("automated")

    client_ip = client_info.get("client_ip") or client_info.get("ip")
    known_scanner = is_known_scanner(client_ip) if client_ip else ""

    return {
        "command": cmd,
        "protocol": client_info.get("protocol", "ssh"),
        "intent_tags": list(set(intent_tags)),
        "is_llm_agent": is_llm_agent,
        "burst_score": _burst_score(history, cmd),
        "natural_language_ratio": _natural_language_ratio(cmd),
        "command_entropy": _command_entropy(cmd),
        "tool_fingerprint": tool_fingerprint,
        "phase": phase,
        "mitre_technique": {"id": tech_id, "name": tech_name},
        "client_ip": client_ip,
        "known_scanner": known_scanner,
        "assessment": "",
        "explanation": "基于规则、启发式与威胁情报富化的轻量分类结果。",
    }


def refine_with_llm(baseline: Dict[str, Any], llm_client) -> Dict[str, Any]:
    """可选：将 baseline 特征输入 LLM，让 LLM 给出更精细的判定与解释。

    若 LLM 返回合法 JSON，则合并到 baseline；否则返回 baseline。
    """
    if not llm_client.use_real:
        return baseline
    system = """[ROLE: perception] 你是一名网络安全感知智能体。请基于已提取的启发式特征，返回精炼后的 JSON：
{
  "intent_tags": ["..."],
  "is_llm_agent": true/false,
  "burst_score": 0.0-1.0,
  "natural_language_ratio": 0.0-1.0,
  "tool_fingerprint": ["..."],
  "assessment": "客观判定",
  "explanation": "判断理由"
}
不要改变 command 字段。"""
    user = f"启发式特征: {baseline}\n请精炼并返回 JSON:"
    try:
        import json
        raw = llm_client.chat(system, user, temperature=0.1, max_tokens=512)
        refined = json.loads(raw)
        # 保留 command 等不可变字段
        result = baseline.copy()
        for k in ("intent_tags", "is_llm_agent", "burst_score", "natural_language_ratio",
                  "tool_fingerprint", "assessment", "explanation"):
            if k in refined:
                result[k] = refined[k]
        return result
    except Exception:
        return baseline
