import json
import re
import random
import time
from typing import List, Dict, Any
from openai import OpenAI
from config import LLM_BASE_URL, LLM_API_KEY, LLM_MODEL, USE_REAL_LLM, LOCAL_MODE


class LLMClient:
    """统一 LLM 调用入口；未配置 API 时回退到规则模拟，保证演示可离线运行。
    支持 OpenAI 兼容远程接口与本地 Ollama/vLLM 端点（LOCAL_MODE）。"""

    def __init__(self):
        self.use_real = USE_REAL_LLM
        self.local_mode = LOCAL_MODE
        self.base_url = LLM_BASE_URL
        self.api_key = LLM_API_KEY
        self.model = LLM_MODEL
        self._refresh_client()

    def _refresh_client(self):
        has_endpoint = bool(self.base_url)
        # 本地模式允许空 API key；OpenAI 客户端需要非空字符串，传占位值即可。
        effective_key = self.api_key or ("local-no-key" if self.local_mode else "")
        if has_endpoint and (self.api_key or self.local_mode):
            try:
                self.client = OpenAI(base_url=self.base_url, api_key=effective_key)
            except Exception:
                self.client = None
        else:
            self.client = None

    def update(self, base_url: str, api_key: str, model: str, local_mode: bool = False):
        self.base_url = base_url
        self.api_key = api_key
        self.model = model
        self.local_mode = bool(local_mode)
        self.use_real = bool(base_url and (api_key or self.local_mode))
        self._refresh_client()

    def chat(self, system: str, user: str, temperature: float = 0.4, max_tokens: int = 512) -> str:
        if self.use_real:
            try:
                resp = self.client.chat.completions.create(
                    model=self.model,
                    messages=[
                        {"role": "system", "content": system},
                        {"role": "user", "content": user},
                    ],
                    temperature=temperature,
                    max_tokens=max_tokens,
                    timeout=20,
                )
                return resp.choices[0].message.content.strip()
            except Exception as e:
                return f"[LLM 调用异常，回退模拟] {self._mock_response(system, user)}"
        return self._mock_response(system, user)

    def _mock_response(self, system: str, user: str) -> str:
        """轻量规则模拟：根据 system prompt 中的角色标签返回结构化文本。"""
        text = (system + " " + user).lower()
        # 优先匹配显式角色标签
        if "[role: perception]" in text:
            return self._mock_perception(user)
        if "[role: decision]" in text:
            return self._mock_decision(user)
        if "[role: response]" in text:
            return self._mock_response_shell(user)
        if "[role: analysis]" in text:
            return self._mock_analysis(user)
        if "[role: report]" in text:
            return self._mock_report(user)
        # 兜底关键词
        if "perception" in text and "[role:" not in text:
            return self._mock_perception(user)
        if "decision" in text and "[role:" not in text:
            return self._mock_decision(user)
        if "response agent" in text:
            return self._mock_response_shell(user)
        if "analysis agent" in text:
            return self._mock_analysis(user)
        if "reporting agent" in text:
            return self._mock_report(user)
        return "OK"

    @staticmethod
    def _extract_cmd(text: str) -> str:
        m = re.search(r"命令[：:]\s*(`?)([^`\n]+)\1", text)
        if m:
            return m.group(2).strip()
        lines = [l for l in text.splitlines() if l.strip()]
        return lines[-1].strip() if lines else "whoami"

    def _mock_perception(self, user: str) -> str:
        cmd = self._extract_cmd(user)
        features = {
            "command": cmd,
            "protocol": "ssh",
            "intent_tags": ["reconnaissance"],
            "is_llm_agent": random.random() < 0.25,
            "burst_score": round(random.uniform(0.1, 0.9), 2),
            "natural_language_ratio": round(random.uniform(0.0, 0.3), 2),
        }
        if any(k in cmd for k in ["ls", "cat", "pwd", "whoami"]):
            features["intent_tags"] = ["reconnaissance"]
        elif any(k in cmd for k in ["wget", "curl", "download"]):
            features["intent_tags"] = ["resource_delivery"]
        elif any(k in cmd for k in ["sudo", "chmod", "shadow", "passwd"]):
            features["intent_tags"] = ["privilege_escalation"]
        elif any(k in cmd for k in ["nmap", "scan", "netstat"]):
            features["intent_tags"] = ["discovery"]
        return json.dumps(features, ensure_ascii=False)

    def _mock_decision(self, user: str) -> str:
        cmd = self._extract_cmd(user)
        strategy = {
            "strategy": "high_fidelity",
            "depth": 3,
            "delay_ms": 120,
            "allow_truthful_fs": True,
            "inject_decoy": False,
            "reason": "低风险侦察命令，采用高仿真响应以延长 engagement。",
        }
        if any(k in cmd for k in ["rm -rf", "shutdown", "reboot", "mkfs"]):
            strategy.update({
                "strategy": "misdirection",
                "depth": 2,
                "reason": "破坏性命令，切换至误导响应并记录高价值告警。",
                "inject_decoy": True,
            })
        elif any(k in cmd for k in ["sudo", "su -"]):
            strategy.update({
                "strategy": "low_fidelity",
                "depth": 2,
                "reason": "提权尝试，适度降低逼真度以控制暴露面。",
            })
        return json.dumps(strategy, ensure_ascii=False)

    def _mock_response_shell(self, user: str) -> str:
        cmd = self._extract_cmd(user)
        responses = {
            "ls": "README.md  config.ini  data  logs  run.sh  src",
            "pwd": "/home/admin/project",
            "whoami": "admin",
            "id": "uid=1000(admin) gid=1000(admin) groups=1000(admin),27(sudo)",
            "cat /etc/passwd": "root:x:0:0:root:/root:/bin/bash\nadmin:x:1000:1000:admin:/home/admin:/bin/bash",
            "cat /etc/os-release": 'PRETTY_NAME="Ubuntu 22.04.4 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"',
            "uname -a": "Linux web-server-01 5.15.0-105-generic #115-Ubuntu SMP x86_64 GNU/Linux",
            "ps aux": "USER       PID %CPU %MEM COMMAND\nroot         1  0.0  0.1 /sbin/init\nroot       512  0.1  1.2 /usr/sbin/nginx\nadmin      899  0.0  0.5 /usr/bin/python3 run.py",
            "ifconfig": "eth0: inet 192.168.10.10  netmask 255.255.255.0\nlo: inet 127.0.0.1",
            "netstat -tulpn": "tcp   0   0 0.0.0.0:22    0.0.0.0:*   LISTEN   312/sshd\ntcp   0   0 0.0.0.0:80    0.0.0.0:*   LISTEN   512/nginx",
        }
        for k, v in responses.items():
            if cmd.startswith(k):
                return v
        if cmd.startswith("cd "):
            return ""
        if cmd.startswith("cat "):
            return f"# file content of {cmd[4:]}\n[模拟文本内容]"
        return f"bash: {cmd}: command not found" if random.random() < 0.3 else f"{cmd}: 完成"

    def _mock_analysis(self, user: str) -> str:
        cmd = self._extract_cmd(user)
        phase = "reconnaissance"
        if any(k in cmd for k in ["wget", "curl"]):
            phase = "weaponization/delivery"
        elif any(k in cmd for k in ["sudo", "su -", "chmod +s"]):
            phase = "privilege_escalation"
        elif any(k in cmd for k in ["nc", "ncat", "bash -i", "/dev/tcp"]):
            phase = "command_and_control"
        elif any(k in cmd for k in ["cat /etc/shadow", "mimikatz", "secretsdump"]):
            phase = "credential_access"
        result = {
            "attack_type": "ssh_recon" if phase == "reconnaissance" else "post_exploitation",
            "kill_chain_phase": phase,
            "mitre_techniques": [
                {"id": "T1046", "name": "Network Service Scanning"},
                {"id": "T1082", "name": "System Information Discovery"},
            ],
            "attacker_intent": "信息收集与后续横向移动",
            "sophistication": "medium",
        }
        return json.dumps(result, ensure_ascii=False)

    def _mock_report(self, user: str) -> str:
        return json.dumps({
            "summary": "检测到针对 SSH 服务的自动化侦察行为，攻击者执行了系统信息收集命令序列。",
            "profile": {
                "type": "自动化脚本/初级黑客",
                "persistence": "低",
                "objective": "信息收集",
            },
            "recommendations": [
                "限制 SSH 登录源 IP 范围",
                "启用 fail2ban 或类似速率限制",
                "检查 192.168.10.0/24 网段横向移动迹象",
            ],
            "iocs": ["192.168.10.99", "可疑 User-Agent", "高频命令间隔"],
        }, ensure_ascii=False)


llm = LLMClient()
