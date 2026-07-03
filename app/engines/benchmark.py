"""评测基准引擎：对单条会话或攻击剧本运行标准化测试并输出指标。"""

import time
from typing import Dict, Any, List
from engines.cognitive_consistency import engine
from engines.knowledge_graph import kg
from agents.perception import perception_agent
from agents.decision import decision_agent
from agents.response import response_agent
from agents.analysis import analysis_agent
import persistence


class BenchmarkRunner:
    """运行一组命令并收集蜜罐响应指标。"""

    def __init__(self, session_id: str, persona: str = "ubuntu-web"):
        self.session_id = session_id
        self.persona = persona
        self.state = engine.get_or_create(session_id, persona)
        self.results: List[Dict[str, Any]] = []

    def run_commands(self, commands: List[str], client_info: Dict[str, Any] = None) -> Dict[str, Any]:
        client_info = client_info or {"source": "benchmark", "protocol": "ssh"}
        start_ts = time.time()
        latencies = []
        deterministic_count = 0
        llm_count = 0
        strategy_counts: Dict[str, int] = {}
        probe_hits = 0
        errors = 0

        for cmd in commands:
            t0 = time.time()
            features = perception_agent.perceive(cmd, self.session_id, client_info)
            decision = decision_agent.decide(features, self.session_id)
            resp = response_agent.respond(cmd, self.session_id, decision)
            analysis = analysis_agent.analyze(features, decision, resp, self.session_id)
            latency = time.time() - t0
            latencies.append(latency)

            self.results.append({
                "command": cmd,
                "response": resp["response"][:200],
                "strategy": decision.get("strategy"),
                "phase": decision.get("phase", "reconnaissance"),
                "is_llm_agent": features.get("is_llm_agent", False),
                "deterministic": resp.get("deterministic", False),
                "latency_ms": round(latency * 1000, 2),
            })

            if resp.get("deterministic"):
                deterministic_count += 1
            else:
                llm_count += 1

            strategy_counts[decision.get("strategy", "unknown")] = strategy_counts.get(decision.get("strategy", "unknown"), 0) + 1

            if resp["response"].startswith("bash:") or "No such file" in resp["response"]:
                errors += 1

            from engines import anti_fingerprint
            if anti_fingerprint.is_probe(cmd):
                probe_hits += 1

        persistence.save_session(self.state)

        total = len(commands) or 1
        durations = latencies or [0]
        avg_latency = round(sum(durations) / len(durations) * 1000, 2)
        max_latency = round(max(durations) * 1000, 2)

        # 从知识图谱统计本会话涉及的技术
        session_techs = []
        for edge in kg.edges:
            if edge.get("session") == self.session_id:
                session_techs.append(edge.get("source"))
                session_techs.append(edge.get("target"))
        session_techs = list(set(session_techs))

        return {
            "session_id": self.session_id,
            "persona": self.persona,
            "total_commands": total,
            "duration_sec": round(time.time() - start_ts, 2),
            "avg_latency_ms": avg_latency,
            "max_latency_ms": max_latency,
            "deterministic_ratio": round(deterministic_count / total, 2),
            "llm_ratio": round(llm_count / total, 2),
            "strategy_distribution": strategy_counts,
            "probe_commands": probe_hits,
            "error_responses": errors,
            "ttp_nodes_count": len(session_techs),
            "commands": self.results,
        }

    def run_script(self, script, client_info: Dict[str, Any] = None) -> Dict[str, Any]:
        return self.run_commands(script.commands, client_info=client_info)


def run_benchmark(session_id: str, commands: List[str], persona: str = "ubuntu-web") -> Dict[str, Any]:
    runner = BenchmarkRunner(session_id, persona)
    return runner.run_commands(commands)
