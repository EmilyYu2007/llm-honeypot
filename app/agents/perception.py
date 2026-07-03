"""感知智能体：提取请求特征并识别 AI 攻击者。"""
import json
from datetime import datetime
from llm_client import llm
from engines.intent_classifier import classify, refine_with_llm


SYSTEM = """[ROLE: perception] 你是一名网络安全感知智能体（Perception Agent）。请分析用户输入的攻击请求，提取以下特征并返回 JSON：
{
  "command": "命令字符串",
  "protocol": "ssh|http|mysql|pop3",
  "intent_tags": ["reconnaissance|discovery|resource_delivery|privilege_escalation|credential_access|lateral_movement|command_and_control|impact|persistence|exfiltration"],
  "is_llm_agent": true/false,
  "burst_score": 0.0-1.0,
  "natural_language_ratio": 0.0-1.0,
  "tool_fingerprint": ["可能的工具或脚本特征"],
  "assessment": "客观判定：该命令属于何种攻击行为、是否呈现自动化或 AI 代理特征、对后续防御的意义",
  "explanation": "判断理由"
}
判断 is_llm_agent 时请考虑：命令是否高度结构化、是否几乎没有拼写错误、是否按固定节奏发送、是否包含自然语言解释。"""


def _build_assessment(data: dict, cmd: str) -> str:
    tags = data.get("intent_tags", [])
    is_ai = data.get("is_llm_agent", False)
    tag_names = {
        "reconnaissance": "系统侦察",
        "discovery": "环境发现",
        "resource_delivery": "载荷投递",
        "privilege_escalation": "权限提升",
        "credential_access": "凭据窃取",
        "lateral_movement": "横向移动",
        "command_and_control": "命令控制",
        "impact": "破坏性影响",
        "persistence": "持久化",
        "exfiltration": "数据外泄",
        "automated": "自动化工具",
    }
    intents = "/".join([tag_names.get(t, t) for t in tags])
    ai_note = "检测到 AI 攻击代理特征：" if is_ai else ""
    return f"{ai_note}命令 `{cmd[:40]}{'...' if len(cmd) > 40 else ''}` 属于 {intents}，用于收集目标信息或推进攻击链。"


class PerceptionAgent:
    def perceive(self, request: str, session_id: str, client_info: dict) -> dict:
        # 1. 先用规则/启发式引擎提取稳定、可解释的特征
        baseline = classify(request, history=client_info.get("history", []), client_info=client_info)

        # 2. 若配置了真实 LLM，则用 LLM 精炼判定与解释
        if llm.use_real:
            baseline = refine_with_llm(baseline, llm)
        # mock 模式下不再调用随机模拟，直接使用规则/启发式基线，保证离线 Demo 结果稳定可解释

        if not baseline.get("assessment"):
            baseline["assessment"] = _build_assessment(baseline, request)
        baseline["timestamp"] = datetime.now().isoformat()
        baseline["session_id"] = session_id
        return baseline


perception_agent = PerceptionAgent()
