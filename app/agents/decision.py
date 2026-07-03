"""决策智能体：基于感知特征和风险引擎选择欺骗策略。"""
import json
from llm_client import llm
from engines.risk_adaptive import risk_engine
from engines.cognitive_consistency import engine


SYSTEM = """[ROLE: decision] 你是一名网络安全决策智能体（Decision Agent）。你已获得感知智能体提取的攻击特征和风险引擎的初步评估。
请综合判断，输出 JSON：
{
  "strategy": "high_fidelity|selective_truth|misdirection|ai_counter_deception|delay|alert",
  "depth": 1-5,
  "delay_ms": 整数,
  "allow_truthful_fs": true/false,
  "inject_decoy": true/false,
  "alert_level": "none|low|medium|high|critical",
  "assessment": "客观判定：基于当前风险与攻击阶段，系统选择何种响应策略及其防御目的",
  "reason": "策略选择的理由"
}
策略含义：
- high_fidelity：高仿真，尽量满足攻击者请求以延长 engagement。
- selective_truth：选择性真实，只返回部分真实信息并投放诱饵。
- misdirection：误导，返回虚假信息或错误结果。
- ai_counter_deception：针对 AI 攻击者的反欺骗，加入延迟、非预期响应、蜜标。
- delay：仅延迟不响应或极慢响应。
- alert：触发高优先级告警。"""


def _build_assessment(decision: dict) -> str:
    strategy_names = {
        "high_fidelity": "高仿真响应",
        "selective_truth": "选择性真实",
        "misdirection": "误导响应",
        "ai_counter_deception": "AI 反欺骗",
        "delay": "延迟响应",
        "alert": "触发告警",
    }
    strategy = strategy_names.get(decision.get("strategy"), decision.get("strategy", "未知"))
    risk = decision.get("risk_score", 0)
    alert = decision.get("alert_level", "none")
    alert_text = f"；告警级别：{alert}" if alert and alert != "none" else ""
    return f"当前风险评分 {risk}，系统选择【{strategy}】，在保护真实资产的同时诱导攻击者暴露意图{alert_text}。"


class DecisionAgent:
    def decide(self, features: dict, session_id: str) -> dict:
        state = engine.get_or_create(session_id)
        risk = risk_engine.assess(features, len(state.history), features.get("is_llm_agent", False))
        user_prompt = f"攻击特征: {json.dumps(features, ensure_ascii=False)}\n风险引擎初评: {json.dumps(risk, ensure_ascii=False)}\n历史命令数: {len(state.history)}"
        raw = llm.chat(SYSTEM, user_prompt, temperature=0.2, max_tokens=512)
        try:
            decision = json.loads(raw)
        except Exception:
            decision = risk
        decision["risk_score"] = risk.get("risk_score", 0)
        decision["phase"] = risk.get("phase", "reconnaissance")
        decision["known_scanner"] = risk.get("known_scanner", "")
        if decision.get("known_scanner") and "扫描器" not in decision.get("reason", ""):
            decision["reason"] = f"[已知扫描器: {decision['known_scanner']}] " + decision.get("reason", "")
        if not decision.get("assessment"):
            decision["assessment"] = _build_assessment(decision)
        return decision


decision_agent = DecisionAgent()
