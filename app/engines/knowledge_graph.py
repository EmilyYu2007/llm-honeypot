"""自进化 TTP 知识图谱引擎（SQLite 持久化，可替换为 Neo4j）。

增强能力：
- 节点可信度（credibility）与来源多样性（sources）
- 边权重（weight）与可信度（credibility）
- PageRank 中心性计算
- 基于会话路径相似度的攻击链聚类
"""
import json
import math
from collections import defaultdict
from typing import List, Dict, Any, Set, Optional

import persistence


class TTPKnowledgeGraph:
    def __init__(self):
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.edges: List[Dict[str, Any]] = []
        self.session_paths: Dict[str, List[Dict[str, str]]] = defaultdict(list)

    def add_event(self, session_id: str, technique_id: str, technique_name: str,
                  phase: str, timestamp: str, credibility: float = 0.7,
                  source: str = "internal"):
        key = technique_id
        if key not in self.nodes:
            self.nodes[key] = {
                "id": technique_id,
                "name": technique_name,
                "phase": phase,
                "count": 0,
                "sessions": set(),
                "credibility": 0.0,
                "sources": defaultdict(int),
            }
        node = self.nodes[key]
        node["count"] += 1
        node["sessions"].add(session_id)
        node["sources"][source] += 1
        # 可信度：做加权平均，每次事件的可信度按 1 计数
        n = node["count"]
        node["credibility"] = round(((node["credibility"] * (n - 1)) + credibility) / n, 3)

        self.session_paths[session_id].append({"id": key, "ts": timestamp})

        # 持久化节点
        persistence.save_ttp_node(
            node["id"], node["name"], node["phase"], node["count"],
            node["sessions"], node["credibility"], dict(node["sources"])
        )

        # 添加时序边
        path = self.session_paths[session_id]
        if len(path) >= 2 and path[-2]["id"] != key:
            edge_cred = round((self.nodes[path[-2]["id"]]["credibility"] + credibility) / 2, 3)
            edge = {
                "source": path[-2]["id"],
                "target": key,
                "session": session_id,
                "ts": timestamp,
                "weight": 1.0,
                "credibility": edge_cred,
            }
            self.edges.append(edge)
            persistence.save_ttp_edge(
                edge["source"], edge["target"], session_id, timestamp,
                weight=edge["weight"], credibility=edge["credibility"]
            )

    def restore_node(self, technique_id: str, technique_name: str, phase: str,
                     count: int, sessions: Set[str], credibility: float = 0.0,
                     sources: Optional[Dict[str, int]] = None):
        self.nodes[technique_id] = {
            "id": technique_id,
            "name": technique_name,
            "phase": phase,
            "count": count,
            "sessions": set(sessions),
            "credibility": credibility,
            "sources": defaultdict(int, sources or {}),
        }

    def restore_edge(self, source: str, target: str, session: str, ts: str,
                     weight: float = 1.0, credibility: float = 0.0):
        self.edges.append({
            "source": source,
            "target": target,
            "session": session,
            "ts": ts,
            "weight": weight,
            "credibility": credibility,
        })

    def add_manual_node(self, technique_id: str, technique_name: str, phase: str):
        if technique_id not in self.nodes:
            self.nodes[technique_id] = {
                "id": technique_id,
                "name": technique_name,
                "phase": phase,
                "count": 0,
                "sessions": set(),
                "credibility": 0.0,
                "sources": defaultdict(int),
            }
        node = self.nodes[technique_id]
        persistence.save_ttp_node(
            node["id"], node["name"], node["phase"], node["count"],
            node["sessions"], node["credibility"], dict(node["sources"])
        )

    def _build_weighted_graph(self) -> Dict[str, Dict[str, float]]:
        """把 edges 聚合为有向加权邻接表。"""
        g = defaultdict(lambda: defaultdict(float))
        for e in self.edges:
            w = e.get("weight", 1.0) * e.get("credibility", 0.5)
            g[e["source"]][e["target"]] += max(w, 0.01)
        return g

    def pagerank(self, damping: float = 0.85, iterations: int = 30) -> Dict[str, float]:
        """计算节点 PageRank，考虑边权重与可信度。"""
        g = self._build_weighted_graph()
        if not g or not self.nodes:
            return {}
        nodes = list(self.nodes.keys())
        n = len(nodes)
        pr = {node: 1.0 / n for node in nodes}

        # 计算每个节点的出边权重和
        out_weights = {node: sum(g[node].values()) for node in nodes}

        for _ in range(iterations):
            new_pr = {}
            dangling = sum(pr[src] for src in nodes if out_weights[src] == 0)
            for node in nodes:
                s = 0.0
                for src in nodes:
                    if node in g[src] and out_weights[src] > 0:
                        s += pr[src] * (g[src][node] / out_weights[src])
                # 处理悬挂节点：把它们的 PR 均匀分配给所有节点
                new_pr[node] = (1 - damping) / n + damping * (s + dangling / n)
            pr = new_pr
        return {k: round(v, 5) for k, v in pr.items()}

    def _extract_session_sets(self) -> Dict[str, Set[str]]:
        """从 session_paths 和 edges 中提取每个会话涉及的技术集合。"""
        session_techs = defaultdict(set)
        # 1. 运行时内存中的路径
        for sid, steps in self.session_paths.items():
            for s in steps:
                session_techs[sid].add(s["id"])
        # 2. 从持久化 edges 中恢复（edges 的 session 字段可能是 JSON 数组字符串）
        import json
        for e in self.edges:
            raw = e.get("session", "")
            sids = []
            if isinstance(raw, str):
                try:
                    parsed = json.loads(raw)
                    if isinstance(parsed, list):
                        sids = parsed
                    else:
                        sids = [raw]
                except Exception:
                    sids = [raw]
            elif isinstance(raw, list):
                sids = raw
            for sid in sids:
                session_techs[sid].add(e["source"])
                session_techs[sid].add(e["target"])
        return session_techs

    def cluster_attack_chains(self, min_similarity: float = 0.3) -> List[Dict[str, Any]]:
        """基于会话路径的 Jaccard 相似度进行攻击链聚类。"""
        session_techs = self._extract_session_sets()
        paths = {sid: techs for sid, techs in session_techs.items() if len(techs) >= 2}

        sessions = list(paths.keys())
        clusters = []
        visited = set()

        def jaccard(a: Set[str], b: Set[str]) -> float:
            if not a or not b:
                return 0.0
            return len(a & b) / len(a | b)

        for i, sid in enumerate(sessions):
            if sid in visited:
                continue
            cluster = {"representative": sid, "sessions": [sid], "techniques": paths[sid]}
            visited.add(sid)
            for other in sessions[i + 1:]:
                if other in visited:
                    continue
                sim = jaccard(paths[sid], paths[other])
                if sim >= min_similarity:
                    cluster["sessions"].append(other)
                    cluster["techniques"] |= paths[other]
                    visited.add(other)
            clusters.append({
                "size": len(cluster["sessions"]),
                "sessions": cluster["sessions"][:10],
                "techniques": sorted(cluster["techniques"]),
            })

        clusters.sort(key=lambda x: x["size"], reverse=True)
        return clusters

    def to_graph_data(self) -> Dict[str, Any]:
        pr = self.pagerank()
        clusters = self.cluster_attack_chains()
        nodes = []
        for k, v in self.nodes.items():
            nodes.append({
                "id": k,
                "name": v["name"],
                "phase": v["phase"],
                "value": v["count"],
                "sessions": len(v["sessions"]),
                "credibility": v.get("credibility", 0.0),
                "sources": dict(v.get("sources", {})),
                "pagerank": pr.get(k, 0.0),
            })
        return {
            "nodes": nodes,
            "edges": self.edges,
            "clusters": clusters,
            "stats": {
                "node_count": len(nodes),
                "edge_count": len(self.edges),
                "cluster_count": len(clusters),
            }
        }

    def top_techniques(self, n: int = 10, sort_by: str = "count") -> List[Dict[str, Any]]:
        """支持按 count 或 credibility 排序。"""
        if sort_by == "credibility":
            key_fn = lambda x: (x.get("credibility", 0.0), x["count"])
        else:
            key_fn = lambda x: x["count"]
        items = sorted(self.nodes.values(), key=key_fn, reverse=True)
        return [{
            "id": i["id"],
            "name": i["name"],
            "count": i["count"],
            "phase": i["phase"],
            "credibility": i.get("credibility", 0.0),
            "sources": dict(i.get("sources", {})),
        } for i in items[:n]]

    def get_technique_credibility(self, technique_id: str) -> float:
        node = self.nodes.get(technique_id)
        if not node:
            return 0.0
        return node.get("credibility", 0.0)


kg = TTPKnowledgeGraph()
