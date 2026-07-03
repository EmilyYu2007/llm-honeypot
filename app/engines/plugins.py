"""插件中心：定义可扩展的蜜罐能力插件。"""
from typing import List, Dict, Any


PLUGINS: List[Dict[str, Any]] = [
    {
        "id": "ssh-honeypot",
        "name": "SSH 蜜罐插件",
        "status": "active",
        "description": "模拟 SSH 登录后的 Shell 交互。攻击者每输入一条命令，都会经过感知、决策、响应、分析、报告五个智能体，并更新蜜罐内部状态。",
        "endpoints": ["POST /api/interact"],
        "capabilities": ["命令解析", "状态跟踪", "AI 攻击者识别"],
        "test": {
            "method": "POST",
            "endpoint": "/api/interact",
            "body": {"command": "whoami"},
            "note": "发送一条真实命令，观察蜜罐如何返回高仿真响应并记录事件。",
        },
    },
    {
        "id": "web-honeypot",
        "name": "Web 蜜罐插件",
        "status": "active",
        "description": "模拟 Web 管理后台与 API 端点，吸引 Web 漏洞扫描与利用行为。已作为 Flask Blueprint 注册于 /http/*，共享会话状态与事件持久化。",
        "endpoints": ["GET/POST /http/*"],
        "capabilities": ["HTTP 请求解析", "登录诱饵", "路径枚举响应", "凭据捕获"],
        "test": {
            "method": "GET",
            "endpoint": "/http/",
            "note": "访问 Web 蜜罐登录页，观察事件日志与会话状态。",
        },
    },
    {
        "id": "mysql-honeypot",
        "name": "MySQL 蜜罐插件",
        "status": "planned",
        "description": "模拟 MySQL 协议握手与查询响应，捕获数据库爆破与 SQL 注入尝试。",
        "endpoints": [],
        "capabilities": ["协议仿真", "SQL 解析", "凭据捕获"],
        "test": None,
    },
    {
        "id": "ttp-knowledge-graph",
        "name": "TTP 知识图谱插件",
        "status": "active",
        "description": "自动从交互中抽取 MITRE ATT&CK 技术，构建可查询的攻击者能力图谱。节点可点击，查看学到的攻击路径。",
        "endpoints": ["GET /api/graph", "POST /api/graph/node"],
        "capabilities": ["技术抽取", "时序边构建", "手动节点扩展"],
        "test": {
            "method": "GET",
            "endpoint": "/api/graph",
            "note": "获取当前学到的 TTP 节点与攻击转移边。",
        },
    },
    {
        "id": "reporting-plugin",
        "name": "智能报告插件",
        "status": "active",
        "description": "基于会话数据自动生成攻击摘要、画像、IOC 与防御建议。在“智能报告”页可查看完整输出。",
        "endpoints": ["GET /api/report/<session_id>"],
        "capabilities": ["攻击摘要", "画像生成", "防御建议"],
        "test": {
            "method": "GET",
            "endpoint": "/api/report/{session_id}",
            "note": "使用当前会话 ID 拉取最新防御报告。",
        },
    },
    {
        "id": "browser-agent-bridge",
        "name": "浏览器 / Agent 桥接插件",
        "status": "experimental",
        "description": "提供通用 HTTP API，使浏览器扩展、SIEM、SOAR 或 LLM-Agent 可直接调用蜜罐能力。测试方法见下方“真实测试方法”。",
        "endpoints": ["GET /api/health", "POST /api/interact", "POST /api/simulate"],
        "capabilities": ["REST API", "Function Call", "流式响应"],
        "test": {
            "method": "GET",
            "endpoint": "/api/health",
            "note": "测试 API 连通性与 LLM 配置状态。",
        },
    },
]


def get_plugins() -> List[Dict[str, Any]]:
    return PLUGINS
