"""分析智能体：判断攻击类型、阶段、意图，更新 TTP 知识图谱。"""
import json
from datetime import datetime
from llm_client import llm
from engines.knowledge_graph import kg
from engines.cognitive_consistency import engine


SYSTEM = """[ROLE: analysis] 你是一名网络安全分析智能体（Analysis Agent）。请根据攻击者的命令序列和上下文，输出 JSON：
{
  "attack_type": "攻击类型",
  "kill_chain_phase": "reconnaissance|weaponization|delivery|exploitation|installation|command_and_control|actions_on_objective|privilege_escalation|credential_access|lateral_movement|exfiltration|impact|persistence",
  "mitre_techniques": [
    {"id": "Txxxx", "name": "技术名称"}
  ],
  "attacker_intent": "攻击者意图",
  "sophistication": "low|medium|high|apt",
  "progression": "对攻击链推进的评估",
  "anomaly_flags": ["异常行为标记"],
  "assessment": "客观判定：当前攻击链所处阶段、识别的关键技术、最值得关注的异常点"
}
请尽量引用 MITRE ATT&CK 技术 ID。"""


def _build_assessment(analysis: dict) -> str:
    phase_names = {
        "reconnaissance": "侦察阶段",
        "weaponization": "武器化阶段",
        "delivery": "投递阶段",
        "exploitation": "利用阶段",
        "installation": "安装阶段",
        "command_and_control": "命令与控制阶段",
        "actions_on_objective": "目标行动阶段",
        "privilege_escalation": "权限提升阶段",
        "credential_access": "凭据访问阶段",
        "lateral_movement": "横向移动阶段",
        "exfiltration": "数据外泄阶段",
        "impact": "影响阶段",
        "persistence": "持久化阶段",
    }
    phase = phase_names.get(analysis.get("kill_chain_phase"), analysis.get("kill_chain_phase", "未知阶段"))
    intent = analysis.get("attacker_intent", "未知")
    techs = ", ".join([f"{t.get('id')} {t.get('name')}" for t in analysis.get("mitre_techniques", [])[:3]])
    return f"攻击目前处于 {phase}，意图为 {intent}；已识别 MITRE 技术：{techs or '暂无'}。"


class AnalysisAgent:
    def analyze(self, features: dict, decision: dict, response: dict, session_id: str) -> dict:
        state = engine.get_or_create(session_id)
        user_prompt = (
            f"会话: {session_id}\n"
            f"当前命令: {features.get('command')}\n"
            f"历史命令: {[h['cmd'] for h in state.history]}\n"
            f"感知特征: {json.dumps(features, ensure_ascii=False)}\n"
            f"决策策略: {json.dumps(decision, ensure_ascii=False)}\n"
        )
        raw = llm.chat(SYSTEM, user_prompt, temperature=0.2, max_tokens=1024)
        try:
            result = json.loads(raw)
        except Exception:
            result = {
                "attack_type": "unknown",
                "kill_chain_phase": "reconnaissance",
                "mitre_techniques": [],
                "attacker_intent": "unknown",
                "sophistication": "low",
                "progression": "initial",
                "anomaly_flags": [],
                "assessment": "",
            }
        if not result.get("assessment"):
            result["assessment"] = _build_assessment(result)
        result["timestamp"] = datetime.now().isoformat()
        result["session_id"] = session_id

        # 更新知识图谱（带可信度与来源）
        for tech in result.get("mitre_techniques", []):
            kg.add_event(
                session_id=session_id,
                technique_id=tech.get("id", "T0000"),
                technique_name=tech.get("name", "unknown"),
                phase=result.get("kill_chain_phase", "unknown"),
                timestamp=result["timestamp"],
                credibility=0.75,
                source="analysis_agent"
            )
        return result


analysis_agent = AnalysisAgent()
