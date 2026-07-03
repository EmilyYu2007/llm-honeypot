# AADTH 智能蜜罐演示系统

面向 AI 攻击者的自适应数字孪生蜜罐多智能体演示平台。每个攻击者会话都拥有独立的虚拟文件系统、进程与环境变量，命令会依次经过感知、决策、响应、分析、报告五个智能体，并自动构建 MITRE ATT&CK TTP 知识图谱。

## 快速启动

```bash
# 安装依赖
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
pip install -r requirements.txt

# 启动服务
python app.py
```

服务默认监听 `http://127.0.0.1:8080`，打开浏览器访问即可。

## 配置

系统配置优先级：**SQLite 数据库 > `.env` 文件 > 默认配置**。

- 在 UI 的「模型配置」面板或调用 `POST /api/config` 修改配置后，会同时写入数据库与 `.env` 文件。
- 支持的字段包括：`base_url`、`api_key`、`model`、`local_mode`、`cors_origins`、`api_token`、`host`、`port`。
- API Key 在接口返回时会被掩码，且不会打印到日志。
- 配置本地 Ollama / vLLM 等 OpenAI 兼容端点时，可开启 `local_mode`，无需填写 API Key。

`.env` 示例：

```env
LLM_BASE_URL=https://api.deepseek.com/v1
LLM_API_KEY=sk-xxxxxxxx
LLM_MODEL=deepseek-chat
LOCAL_MODE=0
CORS_ORIGINS=http://localhost:8080,http://127.0.0.1:8080
API_TOKEN=
HOST=127.0.0.1
PORT=8080
```

## 持久化

Phase 1 引入 SQLite 持久化，默认数据库文件为 `data/aadth.db`。

持久化内容包括：

- **events**：所有智能体事件与系统事件。
- **sessions**：会话状态（序列化后的 `SessionState`），支持进程重启后恢复。
- **ttp_nodes / ttp_edges**：知识图谱节点与边。
- **plugins**：插件启用/停用状态。
- **config**：运行时配置。

数据库目录 `data/` 与 `*.db` 文件已加入 `.gitignore`，不会被提交。

## 会话隔离

`SessionState.DEFAULT_FS` 已改为只作为模板；每个会话实例都会深拷贝为独立的嵌套文件系统树，彻底解决会话间共享目录结构的问题。`cd`、`mkdir -p`、`rm -rf`、`cat` 等命令行为更贴近真实 Linux Shell：

- `cd` 到不存在的目录会报错且不改变当前目录。
- `mkdir -p` 会递归创建父目录。
- `cat <directory>` 返回 "Is a directory"。
- `rm -rf <dir>` 递归删除目录。

## 科研能力（Phase 2）

### 1. 规则化意图识别与 AI-Agent 检测

新增 `engines/intent_classifier.py`：

- 基于命令关键词映射到 MITRE ATT&CK 技术与攻击阶段。
- 提取命令熵、自然语言比例、突发度、工具指纹。
- 启发式判定是否为 LLM 攻击代理（高结构化、自然语言指令、多步操作）。
- 离线 Demo 不再依赖随机 mock，结果稳定可解释。

### 2. RAG 业务上下文增强

新增 `engines/rag_context.py`：

- 使用 Chroma + `sentence-transformers` 构建向量知识库（未安装依赖时自动降级为关键词检索）。
- 会话创建时自动索引 persona 文件、进程、环境变量。
- 响应生成时检索最相关文件片段，提升 LLM 响应的业务一致性。
- 提供 `POST /api/rag/query` 调试接口。

### 3. 反蜜罐识别与指纹隐藏

新增 `engines/anti_fingerprint.py`：

- 维护常见蜜罐/虚拟化探测命令库（`cat /proc/1/cgroup`、`dmesg | grep docker` 等）。
- 探测命令追加反识别约束，返回安全响应模板。
- 响应后处理：去除 LLM 免责声明、隐藏 honeypot/cowrie 关键词、标准化输出格式。
- 策略性延迟抖动，模拟真实系统负载。

### 4. 评测基准

新增 `engines/benchmark.py` 与 `POST /api/benchmark`：

- 输入命令列表，输出平均/最大延迟、确定性响应比例、策略分布、探测命令命中数、错误响应数、TTP 节点数等。
- 便于论文实验与能力对比。

### 5. 数据导出

新增 `engines/export.py` 与 `GET /api/export/<session_id>?format=json|stix|md`：

- JSON：完整会话、事件、TTP 节点。
- STIX 2.1：威胁行为者、事件、攻击模式、指示器，可与 MISP/OpenCTI 对接。
- Markdown：一键生成防御报告。

### 6. HTTP 蜜罐插件

新增 `protocols/http_honeypot.py`：

- 以 Flask Blueprint 注册于 `/http/*`。
- 模拟 Admin Panel 登录页、Dashboard、用户管理 API、系统日志 API。
- 捕获登录尝试与访问事件，写入同一 SQLite 事件库。

## API 概述

- `GET  /api/health` — 健康检查与 LLM 配置状态
- `GET/POST /api/config` — 读取/更新配置
- `POST /api/session` — 创建新会话
- `GET  /api/sessions` — 列出所有会话
- `GET  /api/session/<id>` — 获取会话状态与事件
- `GET/POST /api/session/<id>/file` — 读取/写入文件
- `POST /api/interact` — 单条命令交互
- `POST /api/simulate` — 运行攻击剧本
- `GET  /api/events` — 事件流
- `GET  /api/graph` — TTP 知识图谱
- `POST /api/graph/node` — 手动添加节点
- `GET  /api/plugins` / `POST /api/plugins/<id>/toggle` — 插件管理
- `POST /api/benchmark` — 运行评测基准
- `GET  /api/export/<session_id>?format=json|stix|md` — 导出数据
- `POST /api/rag/query` — RAG 上下文检索调试
- `GET  /http/` — HTTP 蜜罐入口

## 推荐参考仓库

用于深入学习/复用的开源项目：

- `git clone https://github.com/cowrie/cowrie.git`
- `git clone https://github.com/0x4D31/galah.git`
- `git clone https://github.com/mariocandela/beelzebub.git`
- `git clone https://github.com/PalisadeResearch/llm-honeypot.git`
- `git clone https://github.com/telekom-security/tpotce.git`
- `git clone https://github.com/redcanaryco/atomic-red-team.git`
- `git clone https://github.com/mitre/caldera.git`

## 免责声明

本系统仅用于专利演示、安全研究与授权测试环境，请勿用于未授权的真实网络环境。
