"""RAG 业务上下文引擎。

将蜜罐会话中的文件内容、命令历史、进程信息等构建为向量知识库，
在响应生成时检索最相关的上下文片段，提升 LLM 响应的业务一致性。

设计目标：
- 依赖可选：未安装 sentence-transformers / chromadb 时自动降级为关键词检索。
- 轻量持久：使用 Chroma 持久化客户端（如可用），数据存于 data/rag_chroma。
- 按需索引：会话创建时索引 persona 文件；交互过程中可增量索引命令与响应。
"""

import os
import re
from typing import Dict, Any, List, Optional


DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data")
CHROMA_PATH = os.path.join(DATA_DIR, "rag_chroma")


class SimpleKeywordStore:
    """无外部依赖时的降级检索存储。"""

    def __init__(self):
        self.docs: List[Dict[str, Any]] = []

    def add(self, docs: List[Dict[str, Any]]):
        for d in docs:
            self.docs.append({
                "content": d.get("content", ""),
                "metadata": d.get("metadata", {}),
            })

    def query(self, q: str, n: int = 3) -> List[Dict[str, Any]]:
        if not self.docs:
            return []
        q_tokens = set(_tokenize(q))
        scored = []
        for d in self.docs:
            tokens = set(_tokenize(d["content"]))
            score = len(q_tokens & tokens)
            if score > 0:
                scored.append((score, d))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [x[1] for x in scored[:n]]

    def clear(self):
        self.docs.clear()


def _tokenize(text: str) -> List[str]:
    return re.findall(r"[a-zA-Z0-9_\u4e00-\u9fff]{2,}", text.lower())


class RAGContext:
    def __init__(self):
        self._available = False
        self._backend: Any = None
        self._mode = "simple"
        self._collection = None
        self._init()

    def _init(self):
        os.makedirs(DATA_DIR, exist_ok=True)
        # 尝试 Chroma + sentence-transformers
        try:
            import chromadb
            from chromadb.utils.embedding_functions import SentenceTransformerEmbeddingFunction
            self._client = chromadb.PersistentClient(path=CHROMA_PATH)
            self._embed_fn = SentenceTransformerEmbeddingFunction(model_name="BAAI/bge-small-zh-v1.5")
            self._collection = self._client.get_or_create_collection(
                name="honeypot_context",
                embedding_function=self._embed_fn,
                metadata={"hnsw:space": "cosine"},
            )
            self._available = True
            self._mode = "chroma"
        except Exception:
            self._backend = SimpleKeywordStore()
            self._mode = "simple"
            self._available = True  # simple backend 总是可用

    def is_available(self) -> bool:
        return self._available

    def add_documents(self, docs: List[Dict[str, Any]], session_id: Optional[str] = None):
        """添加文档到知识库。

        docs: list of {"content": str, "metadata": dict}
        """
        if not docs:
            return
        if self._mode == "chroma":
            ids = []
            texts = []
            metas = []
            for i, d in enumerate(docs):
                content = d.get("content", "").strip()
                if not content:
                    continue
                meta = dict(d.get("metadata", {}))
                if session_id:
                    meta["session_id"] = session_id
                ids.append(f"{session_id or 'global'}_{i}_{hash(content) & 0xFFFFFFFF}")
                texts.append(content[:2000])  # 限制单段长度
                metas.append(meta)
            if texts:
                self._collection.add(ids=ids, documents=texts, metadatas=metas)
        else:
            self._backend.add(docs)

    def index_persona(self, state):
        """索引一个 SessionState 的文件系统与进程信息。"""
        docs = []
        # 索引所有文件内容
        def walk(node):
            if node.get("type") == "file":
                content = node.get("content", "")
                if content:
                    docs.append({
                        "content": f"文件 {node['path']}:\n{content}",
                        "metadata": {"path": node["path"], "type": "file"},
                    })
            elif node.get("type") == "dir":
                for child in node.get("children", {}).values():
                    walk(child)
        walk(state.fs)
        # 索引进程列表
        if state.processes:
            proc_text = "\n".join(f"PID {p['pid']}: {p['cmd']} (user={p['user']})" for p in state.processes)
            docs.append({
                "content": f"运行进程:\n{proc_text}",
                "metadata": {"type": "processes"},
            })
        # 索引环境变量
        if state.env:
            env_text = "\n".join(f"{k}={v}" for k, v in state.env.items())
            docs.append({
                "content": f"环境变量:\n{env_text}",
                "metadata": {"type": "env"},
            })
        self.add_documents(docs, session_id=state.session_id)

    def index_interaction(self, session_id: str, cmd: str, response: str):
        """增量索引交互历史（可选，避免知识库膨胀可按需调用）。"""
        content = f"命令: {cmd}\n响应摘要: {response[:500]}"
        self.add_documents([{"content": content, "metadata": {"type": "history"}}], session_id=session_id)

    def retrieve(self, query: str, session_id: Optional[str] = None, n_results: int = 3) -> List[Dict[str, Any]]:
        """检索与 query 最相关的上下文片段。"""
        if not self._available:
            return []
        if self._mode == "chroma":
            try:
                where = {"session_id": session_id} if session_id else None
                results = self._collection.query(
                    query_texts=[query],
                    n_results=n_results,
                    where=where,
                )
                out = []
                docs = results.get("documents", [[]])[0] or []
                metas = results.get("metadatas", [[]])[0] or []
                for doc, meta in zip(docs, metas):
                    out.append({"content": doc, "metadata": meta or {}})
                return out
            except Exception:
                return []
        else:
            return self._backend.query(query, n=n_results)

    def build_prompt_context(self, query: str, session_id: Optional[str] = None, n_results: int = 3) -> str:
        """将检索结果格式化为可插入 LLM prompt 的字符串。"""
        snippets = self.retrieve(query, session_id=session_id, n_results=n_results)
        if not snippets:
            return ""
        parts = ["【业务上下文】"]
        for i, s in enumerate(snippets, 1):
            meta = s.get("metadata", {})
            source = meta.get("path") or meta.get("type", "unknown")
            parts.append(f"片段{i} (来源: {source}):\n{s['content']}")
        return "\n\n".join(parts)


# 全局单例
rag_context = RAGContext()
