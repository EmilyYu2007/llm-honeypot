"""风险自适应引擎：基于攻击阶段、攻击者画像和轻量博弈模型选择欺骗策略。"""
import json
from typing import Dict, Any


class RiskAdaptiveEngine:
    """轻量规则-博弈混合引擎。"""

    PHASE_WEIGHT = {
        "reconnaissance": 1.0,
        "discovery": 1.2,
        "weaponization": 2.0,
        "delivery": 2.2,
        "exploitation": 3.0,
        "installation": 3.2,
        "command_and_control": 3.5,
        "privilege_escalation": 3.8,
        "credential_access": 4.0,
        "lateral_movement": 4.2,
        "exfiltration": 4.5,
        "impact": 4.8,
    }

    def assess(self, features: Dict[str, Any], history_len: int, is_llm_agent: bool) -> Dict[str, Any]:
        tags = features.get("intent_tags", [])
        burst = features.get("burst_score", 0.5)
        phase = self._infer_phase(tags)
        phase_score = self.PHASE_WEIGHT.get(phase, 1.0)
        history_factor = min(history_len / 20.0, 1.0)
        ai_agent_factor = 1.5 if is_llm_agent else 1.0
        scanner_factor = 1.4 if features.get("known_scanner") else 1.0
        risk_score = round(min(10, phase_score * (1 + burst) * (1 + history_factor) * ai_agent_factor * scanner_factor), 2)

        strategy = self._select_strategy(risk_score, is_llm_agent)
        strategy["risk_score"] = risk_score
        strategy["phase"] = phase
        strategy["is_llm_agent"] = is_llm_agent
        strategy["known_scanner"] = features.get("known_scanner", "")
        return strategy

    def _infer_phase(self, tags: list) -> str:
        mapping = {
            "reconnaissance": "reconnaissance",
            "discovery": "discovery",
            "resource_delivery": "delivery",
            "privilege_escalation": "privilege_escalation",
            "credential_access": "credential_access",
            "lateral_movement": "lateral_movement",
            "command_and_control": "command_and_control",
            "impact": "impact",
        }
        for t in tags:
            if t in mapping:
                return mapping[t]
        return "reconnaissance"

    def _select_strategy(self, risk_score: float, is_llm_agent: bool) -> Dict[str, Any]:
        if is_llm_agent:
            return {
                "strategy": "ai_counter_deception",
                "depth": 4,
                "delay_ms": int(300 + risk_score * 50),
                "allow_truthful_fs": risk_score < 4,
                "inject_decoy": risk_score >= 3,
                "reason": "识别到 AI 攻击者，启用高阶反欺骗：延迟响应、注入蜜标、控制信息泄露。",
            }
        if risk_score < 2.5:
            return {
                "strategy": "high_fidelity",
                "depth": 3,
                "delay_ms": 80,
                "allow_truthful_fs": True,
                "inject_decoy": False,
                "reason": "低风险侦察，采用高仿真响应延长 engagement 并收集更多情报。",
            }
        if risk_score < 5.0:
            return {
                "strategy": "selective_truth",
                "depth": 2,
                "delay_ms": 200,
                "allow_truthful_fs": False,
                "inject_decoy": True,
                "reason": "中等风险，适度降低逼真度并投放诱饵，诱导攻击者暴露意图。",
            }
        return {
            "strategy": "misdirection",
            "depth": 1,
            "delay_ms": 500,
            "allow_truthful_fs": False,
            "inject_decoy": True,
            "reason": "高风险行为，切换至误导策略，拖延时间并触发告警。",
        }


risk_engine = RiskAdaptiveEngine()
