# 面向 AI 攻击者的自适应数字孪生蜜罐系统

本项目是同名专利的可视化演示系统，展示 LLM 驱动多智能体蜜罐的完整流程：
**感知 → 决策 → 响应 → 分析 → 报告**，并集成认知一致性引擎、风险自适应引擎与自进化 TTP 知识图谱。

## 主要改进

相比初版，本次更新聚焦三件事：

1. **意义明确**：每个智能体的输出都以“人话解释”呈现，原始 JSON 折叠在“查看原始数据”中，门外汉也能看懂。
2. **真实攻击剧本**：内置 9 套基于 MITRE ATT&CK、真实蜜罐事件（SANS ISC、Cowrie 分析）与红队手册的攻击脚本。
3. **LLM 配置面板**：右上角可一键配置 DeepSeek / OpenAI / SiliconFlow / 本地 vLLM 等任意 OpenAI 兼容接口，并自动测试连接。

## 项目结构

```
.
├── app/                          # 可视化演示系统
│   ├── app.py                    # Flask 主入口
│   ├── config.py                 # LLM 配置（支持运行时更新）
│   ├── llm_client.py             # LLM 统一调用（支持真实 API / 离线模拟）
│   ├── agents/                   # 五类智能体（已增加 human_summary）
│   │   ├── perception.py
│   │   ├── decision.py
│   │   ├── response.py
│   │   ├── analysis.py
│   │   └── reporting.py
│   ├── engines/                  # 核心引擎
│   │   ├── cognitive_consistency.py
│   │   ├── risk_adaptive.py
│   │   ├── knowledge_graph.py
│   │   └── attack_scripts.py     # 真实攻击剧本库
│   ├── templates/index.html      # 前端主页面
│   ├── static/css/style.css      # 样式
│   └── static/js/app.js          # 前端逻辑
├── docs/
│   ├── 专利报告_LLM智能蜜罐.md   # 完整专利报告
│   └── 参考文献.md               # 引用资料
└── screenshots/                  # 架构/攻击链/TTP 图谱 SVG
```

## 快速开始

### 1. 创建虚拟环境并安装依赖

```bash
cd app
python -m venv venv
source venv/Scripts/activate   # Windows Git Bash
pip install -r requirements.txt
```

### 2. 配置 LLM（可选）

点击右上角 **⚙ 模型配置**，输入任意 OpenAI 兼容接口：

- **DeepSeek**：Base URL `https://api.deepseek.com/v1`，Model `deepseek-chat`
- **OpenAI**：Base URL `https://api.openai.com/v1`，Model `gpt-3.5-turbo` 或 `gpt-4`
- **SiliconFlow**：Base URL `https://api.siliconflow.cn/v1`，Model `Qwen/Qwen2.5-7B-Instruct`
- **本地 vLLM**：Base URL `http://localhost:8000/v1`

未配置时，系统自动使用内置规则模拟 LLM，无需联网即可演示。

### 3. 启动服务

```bash
python app.py
```

访问 http://127.0.0.1:8080

## 功能模块

- **总览**：叙事化攻击事件时间线，系统说明卡片。
- **蜜罐终端**：模拟 SSH 交互，输入命令观察动态响应、策略切换与风险评分。
- **真实攻击剧本**：9 套剧本，覆盖侦察、发现、持久化、载荷投递、提权、挖矿、AI 代理、横向移动、数据外泄。
- **智能体决策**：每个命令的五智能体判断以“人话解释”卡片呈现，原始数据可折叠查看。
- **数字孪生状态**：虚拟文件系统树、会话状态卡片、认知一致性说明。
- **TTP 知识图谱**：基于 ECharts 的动态 MITRE ATT&CK 技术关系图。
- **智能报告**：自动生成攻击摘要、技术摘要、攻击者画像、攻击链、IOC、防御建议。

## 内置真实攻击剧本

| 剧本 ID | 名称 | 类别 | 来源 |
|--------|------|------|------|
| ssh_recon_basic | SSH 登录后基础侦察 | Reconnaissance | MITRE ATT&CK T1082 |
| ssh_discovery | 内网与权限发现 | Discovery | MITRE ATT&CK T1083 |
| real_ssh_persistence | 真实 SSH 持久化 | Persistence | SANS ISC Diary #32024 |
| malware_staging | 恶意软件投递与执行 | Execution | MITRE ATT&CK T1105 |
| privilege_escalation | 权限提升探测 | Privilege Escalation | LinPEAS / MITRE TA0004 |
| crypto_miner | 加密货币挖矿活动 | Impact | 常见 IoT 僵尸网络 |
| ai_agent_attack | AI 攻击代理自动化链 | AI Agent | ARACNE / PentestGPT 研究 |
| lateral_movement | 横向移动准备 | Lateral Movement | MITRE T1021.004 |
| data_exfiltration | 数据收集与外泄 | Exfiltration | MITRE T1041 / T1005 |

## 核心创新点

1. **认知一致性引擎**：跨会话维护数字孪生状态，避免 LLM 响应“幻觉”。
2. **AI 攻击者识别与反欺骗**：识别 LLM-Agent 行为特征并动态调整策略。
3. **风险自适应引擎**：基于攻击阶段、突发度、历史行为与 AI 因子计算风险评分。
4. **自进化 TTP 知识图谱**：自动抽取 MITRE ATT&CK 技术并构建可增长的攻击者能力模型。
5. **数字孪生影子同步**：与被保护真实资产状态同步，提升初始欺骗可信度。

## 免责声明

本系统仅供专利演示、安全研究与授权测试使用。内置的攻击命令均为教育用途，请勿用于未授权的真实网络环境。
