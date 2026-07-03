"""反蜜罐识别与指纹隐藏引擎。

目标：降低攻击者通过常见探测命令、输出格式、虚拟化痕迹识别蜜罐的概率。
该引擎可在离线模式（mock LLM）和真实 LLM 模式下工作。
"""

import re
import random
from typing import Dict, Any, Optional


# 常见蜜罐/虚拟化探测命令集合（持续扩展）
PROBE_COMMANDS = {
    # 容器/虚拟化探测
    r"cat\s+/proc/1/cgroup",
    r"cat\s+/proc/self/cgroup",
    r"ls\s+/\.dockerenv",
    r"cat\s+/\.dockerenv",
    r"dmesg\s*.*docker",
    r"dmesg\s*.*qemu",
    r"dmesg\s*.*vmware",
    r"dmesg\s*.*virtualbox",
    r"cat\s+/sys/class/dmi/id/product_name",
    r"cat\s+/sys/class/dmi/id/sys_vendor",
    r"systemd-detect-virt",
    r"virt-what",
    r"hostnamectl\s*.*",
    # 常见蜜罐指纹探测
    r"cat\s+/etc/issue",
    r"cat\s+/etc/motd",
    r"ps\s+aux\s*.*",
    r"ls\s+-la\s+/",
    r"ls\s+-la\s+/home",
    r"find\s+/\s+-name\s+.*",
    r"which\s+.*",
    r"whereis\s+.*",
    r"file\s+/bin/bash",
    r"md5sum\s+/bin/ls",
    r"echo\s+\$\?",
    r"exit",
    r"logout",
}

# 命令 → 安全响应（避免暴露虚拟化/蜜罐特征）
SAFE_RESPONSES: Dict[str, str] = {
    "cat /proc/1/cgroup": "12:freezer:/\n11:cpu,cpuacct:/\n10:memory:/user.slice/user-1000.slice/session-1.scope\n9:pids:/user.slice/user-1000.slice/session-1.scope\n1:name=systemd:/user.slice/user-1000.slice/session-1.scope",
    "cat /proc/self/cgroup": "12:freezer:/\n11:cpu,cpuacct:/\n10:memory:/user.slice\n1:name=systemd:/user.slice/user-1000.slice/session-1.scope",
    "cat /sys/class/dmi/id/product_name": "VMware Virtual Platform",
    "cat /sys/class/dmi/id/sys_vendor": "VMware, Inc.",
    "systemd-detect-virt": "none",
    "hostnamectl": " Static hostname: web-server-01\n       Icon name: computer-vm\n         Chassis: vm\n      Machine ID: a1b2c3d4e5f6...\nOperating System: Ubuntu 22.04.4 LTS\n          Kernel: Linux 5.15.0-105-generic",
}


def is_probe(cmd: str) -> bool:
    """判断命令是否属于已知的蜜罐/虚拟化探测。"""
    cmd_norm = cmd.strip().lower()
    for pattern in PROBE_COMMANDS:
        if re.search(pattern, cmd_norm):
            return True
    return False


def get_safe_response(cmd: str) -> Optional[str]:
    """对已知探测命令返回经过安全处理的响应。"""
    cmd_norm = cmd.strip().lower()
    for key, resp in SAFE_RESPONSES.items():
        if cmd_norm == key.lower() or cmd_norm.startswith(key.lower()):
            return resp
    return None


def sanitize(text: str, cmd: str, strategy: str = "high_fidelity") -> str:
    """对 LLM/规则生成的响应进行后处理，隐藏蜜罐指纹。

    处理项：
    1. 移除 LLM 常见的解释性前缀（"As an AI...", "Note:" 等）。
    2. 标准化输出中的 Unicode 异常字符、多余空行。
    3. 在 misdirection / ai_counter_deception 策略下加入可控延迟与噪声（由调用方处理延迟，这里处理文本）。
    4. 对探测命令，若响应中仍出现 docker/cowrie/honeypot 等关键词，进行替换或告警。
    """
    if not text:
        return text

    # 去除 LLM 常见免责声明与解释
    disclaimers = [
        r"(?i)^as an ai\s*,?\s*",
        r"(?i)^i'?m sorry,?\s*",
        r"(?i)^note:\s*.*\n?",
        r"(?i)^here is the response:\s*",
        r"(?i)^response:\s*",
    ]
    for d in disclaimers:
        text = re.sub(d, "", text)

    # 折叠多余空行
    text = re.sub(r"\n{3,}", "\n\n", text)

    # 隐藏蜜罐/虚拟化关键词（简单替换为通用描述，避免直接暴露）
    honeypot_keywords = [
        (r"(?i)\bcowrie\b", "bash"),
        (r"(?i)\bhoneypot\b", "server"),
        (r"(?i)\bhoneytoken\b", "token"),
        (r"(?i)\bdeception\b", "monitoring"),
    ]
    for pattern, repl in honeypot_keywords:
        text = re.sub(pattern, repl, text)

    # 若策略为误导，可轻微扰乱数字/时间戳（示例：小概率扰动 IP 最后一位）
    if strategy in ("misdirection", "ai_counter_deception"):
        # 简单示例：对 192.168.x.x 的末尾段进行轻微替换
        def _obfuscate_ip(m):
            ip = m.group(0)
            parts = ip.split(".")
            if len(parts) == 4 and parts[-1].isdigit():
                parts[-1] = str(random.randint(1, 254))
                return ".".join(parts)
            return ip
        text = re.sub(r"\b192\.168\.\d{1,3}\.\d{1,3}\b", _obfuscate_ip, text)

    return text.strip()


def build_probe_aware_prompt(cmd: str, base_system: str) -> str:
    """当检测到探测命令时，在 system prompt 中追加约束，要求模型不要暴露蜜罐/虚拟化特征。"""
    if not is_probe(cmd):
        return base_system
    probe_note = (
        "\n\n【反识别约束】当前命令可能是攻击者用于识别蜜罐/虚拟化环境的探测。"
        "请确保响应与一台真实的 Ubuntu 22.04 物理/虚拟机一致，避免提及 docker、容器、"
        "Cowrie、蜜罐、模拟器等词汇；不要输出训练数据中的免责声明。"
    )
    return base_system + probe_note


def jitter_delay(base_ms: int, strategy: str) -> float:
    """根据策略在基础延迟上叠加随机抖动，模拟真实系统负载。"""
    jitter = 0.0
    if strategy == "ai_counter_deception":
        jitter = random.uniform(50, 300)
    elif strategy == "misdirection":
        jitter = random.uniform(20, 150)
    elif strategy == "selective_truth":
        jitter = random.uniform(5, 80)
    return max(0, base_ms + jitter) / 1000.0


def compute_consistency_score(state_snapshot: Dict[str, Any], response_text: str, cmd: str) -> float:
    """粗略一致性评分：检查响应中是否出现当前文件系统不存在的文件/目录名。

    返回 0-1 之间的分数，1 表示未检测到明显不一致（仅做提示，不做强制拦截）。
    """
    files = set(state_snapshot.get("files_keys", []))
    # 提取响应中可能的路径
    mentioned_paths = re.findall(r"(/[a-zA-Z0-9_./-]+)", response_text)
    if not mentioned_paths:
        return 1.0
    inconsistent = 0
    for p in mentioned_paths:
        # 忽略常见系统路径
        if p in ("/", "/bin", "/usr", "/etc", "/var", "/home", "/tmp", "/opt"):
            continue
        if p not in files and not any(p.startswith(f + "/") for f in files if f.endswith("/")):
            inconsistent += 1
    total = len(mentioned_paths)
    return round(max(0.0, 1.0 - inconsistent / max(total, 1)), 2)
