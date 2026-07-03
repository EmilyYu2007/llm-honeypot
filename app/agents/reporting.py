"""报告智能体：生成攻击摘要、画像和防御建议。"""
import json
from datetime import datetime
from llm_client import llm
from engines.cognitive_consistency import engine
from engines.knowledge_graph import kg


SYSTEM = """[ROLE: report] 你是一名网络安全报告智能体（Reporting Agent）。请根据一次或多次攻击会话数据生成结构化防御报告，返回 JSON：
{
  "summary": "攻击摘要（用非技术语言说明发生了什么）",
  "technical_summary": "技术摘要（面向安全分析师）",
  "profile": {
    "type": "攻击者类型",
    "sophistication": "low|medium|high|apt",
    "persistence": "低/中/高",
    "objective": "主要目的",
    "likely_tool": "可能使用的工具或框架"
  },
  "attack_chain": ["阶段1", "阶段2"],
  "recommendations": ["防御建议1", "防御建议2"],
  "iocs": ["IOC1", "IOC2"],
  "priority": "low|medium|high|critical"
}
要求简洁、可操作、符合中文安全报告风格。"""


class ReportingAgent:
    def report(self, session_id: str) -> dict:
        state = engine.get_or_create(session_id)
        graph_data = kg.to_graph_data()
        user_prompt = (
            f"会话: {session_id}\n"
            f"历史命令: {[h['cmd'] for h in state.history]}\n"
            f"TTP 图谱节点: {json.dumps(graph_data.get('nodes', [])[:20], ensure_ascii=False)}\n"
            f"请生成该会话的攻击报告。"
        )
        raw = llm.chat(SYSTEM, user_prompt, temperature=0.3, max_tokens=1024)
        try:
            result = json.loads(raw)
        except Exception:
            result = {
                "summary": f"会话 {session_id[-6:]} 检测到针对 SSH 服务的侦察行为。",
                "technical_summary": "检测到系统信息收集命令序列，攻击者正在评估目标价值。",
                "profile": {"type": "未知", "sophistication": "low", "persistence": "低", "objective": "信息收集", "likely_tool": "未知"},
                "attack_chain": ["reconnaissance"],
                "recommendations": ["继续监控", "限制 SSH 源地址"],
                "iocs": [],
                "priority": "low",
            }
        result["generated_at"] = datetime.now().isoformat()
        result["session_id"] = session_id
        return result


reporting_agent = ReportingAgent()
