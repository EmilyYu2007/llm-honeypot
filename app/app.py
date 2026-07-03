"""Flask 主入口：LLM 智能蜜罐多智能体演示系统。"""
import os
import uuid
from datetime import datetime
from flask import Flask, request, jsonify, render_template, g
from flask_cors import CORS

from agents.perception import perception_agent
from agents.decision import decision_agent
from agents.response import response_agent
from agents.analysis import analysis_agent
from agents.reporting import reporting_agent
from engines.cognitive_consistency import engine
from engines.knowledge_graph import kg
from engines.attack_scripts import get_all_scripts, get_script, import_user_script
from engines.plugins import get_plugins, PLUGINS
from engines.rag_context import rag_context
from protocols.http_honeypot import http_honeypot_bp
from protocols.telnet_honeypot import telnet_honeypot_bp, start_telnet_server
import config
from llm_client import llm
import persistence
from engines import benchmark as benchmark_engine
from engines import export as export_engine

app = Flask(__name__, static_folder="static", template_folder="templates")


def _bootstrap():
    """启动时初始化数据库、加载持久化配置与状态。"""
    persistence.init_db()
    config.reload()
    llm.update(config.LLM_BASE_URL, config.LLM_API_KEY, config.LLM_MODEL, local_mode=config.LOCAL_MODE)

    # 同步插件状态
    persisted_plugins = {p["plugin_id"]: p for p in persistence.get_plugins()}
    for p in PLUGINS:
        if p["id"] in persisted_plugins:
            p["status"] = persisted_plugins[p["id"]]["status"]
        else:
            persistence.save_plugin(p["id"], p["name"], p["status"], {"description": p.get("description", "")})

    # 恢复知识图谱（支持 credibility / sources / weight）
    try:
        nodes, edges = persistence.load_graph()
        for n in nodes:
            kg.restore_node(
                n["id"], n["name"], n["phase"], n["count"], n["sessions"],
                credibility=n.get("credibility", 0.0),
                sources=n.get("sources", {})
            )
        kg.edges = []
        for e in edges:
            kg.restore_edge(
                e["source"], e["target"], e["session"], e["ts"],
                weight=e.get("weight", 1.0),
                credibility=e.get("credibility", 0.0)
            )
    except Exception:
        import traceback
        traceback.print_exc()


_bootstrap()

# 在配置加载完成后再启用 CORS，保证 origins 来自持久化配置
CORS(app, resources={r"/api/*": {"origins": config.CORS_ORIGINS_LIST}})
app.register_blueprint(http_honeypot_bp)
app.register_blueprint(telnet_honeypot_bp)
# 可选：启动原始 Telnet 服务（默认不占用常用端口，避免与开发服务器冲突）
if os.environ.get("ENABLE_RAW_TELNET"):
    start_telnet_server(host=config.HOST, port=int(os.environ.get("TELNET_PORT", "2323")))


def log_event(kind: str, data: dict, session_id: str = None, narrative: str = None):
    """所有事件写入 SQLite，替代内存 EVENTS 列表。"""
    if session_id is None and isinstance(data, dict):
        session_id = data.get("session_id")
    persistence.save_event(kind=kind, data=data, session_id=session_id, narrative=narrative,
                           timestamp=datetime.now().isoformat())


@app.before_request
def _check_api_token():
    """若配置了 API_TOKEN，则对非只读请求进行校验。"""
    if not config.API_TOKEN:
        return None
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return None
    token = request.headers.get("X-API-Token") or ""
    if token != config.API_TOKEN:
        return jsonify({"error": "Unauthorized"}), 401
    return None


@app.route("/")
def index():
    return render_template(
        "index.html",
        use_real_llm=config.USE_REAL_LLM,
        model=config.LLM_MODEL,
        base_url=config.LLM_BASE_URL,
    )


@app.route("/api/health")
def health():
    return jsonify({
        "status": "ok",
        "use_real_llm": config.USE_REAL_LLM,
        "model": config.LLM_MODEL,
        "base_url": config.LLM_BASE_URL,
        "local_mode": config.LOCAL_MODE,
    })


@app.route("/api/config", methods=["GET", "POST"])
def llm_config():
    if request.method == "GET":
        return jsonify({
            "use_real_llm": config.USE_REAL_LLM,
            "model": config.LLM_MODEL,
            "base_url": config.LLM_BASE_URL,
            "local_mode": config.LOCAL_MODE,
            "cors_origins": config.CORS_ORIGINS,
            "api_key_masked": "*" * min(len(config.LLM_API_KEY), 8) if config.LLM_API_KEY else "",
        })

    body = request.get_json(silent=True) or {}
    base_url = (body.get("base_url") or "").strip()
    api_key = (body.get("api_key") or "").strip()
    model = (body.get("model") or "gpt-3.5-turbo").strip()
    local_mode = bool(body.get("local_mode", False))
    cors_origins = (body.get("cors_origins") or config.CORS_ORIGINS).strip()
    api_token = (body.get("api_token") or config.API_TOKEN).strip()
    host = (body.get("host") or config.HOST).strip()
    port = str(body.get("port") or config.PORT).strip()

    # 测试连接
    test_ok = False
    test_msg = ""
    if base_url:
        try:
            from openai import OpenAI
            effective_key = api_key or ("local-no-key" if local_mode else "")
            client = OpenAI(base_url=base_url, api_key=effective_key)
            client.models.list()
            test_ok = True
            test_msg = "连接成功"
        except Exception as e:
            test_msg = f"连接测试失败：{str(e)}"

    config.update_config(
        base_url=base_url,
        api_key=api_key,
        model=model,
        local_mode=local_mode,
        cors_origins=cors_origins,
        api_token=api_token,
        host=host,
        port=port,
    )
    llm.update(base_url, api_key, model, local_mode=local_mode)
    log_event("config_update", {
        "use_real_llm": config.USE_REAL_LLM,
        "model": model,
        "local_mode": local_mode,
        "test_ok": test_ok,
    })
    return jsonify({
        "use_real_llm": config.USE_REAL_LLM,
        "model": config.LLM_MODEL,
        "base_url": config.LLM_BASE_URL,
        "local_mode": config.LOCAL_MODE,
        "test_ok": test_ok,
        "message": test_msg,
    })


@app.route("/api/session", methods=["POST"])
def create_session():
    session_id = str(uuid.uuid4())
    body = request.get_json(silent=True) or {}
    persona = body.get("persona", "ubuntu-web")
    state = engine.get_or_create(session_id, persona)
    try:
        rag_context.index_persona(state)
    except Exception:
        pass
    persistence.save_session(state)
    log_event("session_created", {"session_id": session_id, "persona": persona}, session_id=session_id)
    return jsonify({"session_id": session_id, "persona": persona})


@app.route("/api/interact", methods=["POST"])
def interact():
    body = request.get_json(silent=True) or {}
    session_id = body.get("session_id") or str(uuid.uuid4())
    cmd = (body.get("command") or "").strip()
    if not cmd:
        return jsonify({"error": "command required"}), 400

    client_info = body.get("client_info", {})
    if not client_info.get("client_ip"):
        client_info["client_ip"] = request.remote_addr

    # 1. 感知
    features = perception_agent.perceive(cmd, session_id, client_info)
    log_event("perception", features, session_id=session_id)

    # 2. 决策
    decision = decision_agent.decide(features, session_id)
    log_event("decision", decision, session_id=session_id)

    # 3. 响应
    resp = response_agent.respond(cmd, session_id, decision)
    log_event("response", resp, session_id=session_id)

    # 4. 分析
    analysis = analysis_agent.analyze(features, decision, resp, session_id)
    log_event("analysis", analysis, session_id=session_id)

    # 持久化会话状态
    state = engine.get_or_create(session_id)
    persistence.save_session(state)

    try:
        rag_context.index_interaction(session_id, cmd, resp["response"])
    except Exception:
        pass

    result = {
        "session_id": session_id,
        "command": cmd,
        "features": features,
        "decision": decision,
        "response": resp["response"],
        "analysis": analysis,
        "timestamp": datetime.now().isoformat(),
    }
    return jsonify(result)


@app.route("/api/session/<session_id>")
def get_session(session_id):
    state = engine.get_or_create(session_id)
    events = persistence.get_events(session_id=session_id, limit=100)
    return jsonify({
        "session_id": session_id,
        "state": state.snapshot(),
        "events": events,
    })


@app.route("/api/session/<session_id>/file")
def get_session_file(session_id):
    path = request.args.get("path", "").strip()
    state = engine.get_or_create(session_id)
    content = state.read_file(path)
    if content is None:
        return jsonify({"error": "file not found"}), 404
    return jsonify({"path": path, "content": content})


@app.route("/api/session/<session_id>/file", methods=["POST"])
def update_session_file(session_id):
    body = request.get_json(silent=True) or {}
    path = body.get("path", "").strip()
    content = body.get("content", "")
    if not path:
        return jsonify({"error": "path required"}), 400
    state = engine.get_or_create(session_id)
    ok, err = state.write_file(path, content, mkdir=True)
    if not ok:
        return jsonify({"error": err or "write failed"}), 400
    persistence.save_session(state)
    log_event("file_modified", {"session_id": session_id, "path": path}, session_id=session_id)
    return jsonify({"status": "ok", "path": path})


@app.route("/api/events")
def get_events():
    return jsonify(persistence.get_events(limit=200))


@app.route("/api/graph")
def get_graph():
    return jsonify(kg.to_graph_data())


@app.route("/api/graph/node", methods=["POST"])
def add_graph_node():
    body = request.get_json(silent=True) or {}
    technique_id = body.get("id", "").strip().upper()
    technique_name = body.get("name", "").strip()
    phase = body.get("phase", "reconnaissance").strip()
    if not technique_id or not technique_name:
        return jsonify({"error": "id and name required"}), 400
    kg.add_manual_node(technique_id, technique_name, phase)
    log_event("graph_node_added", {"id": technique_id, "name": technique_name, "phase": phase})
    return jsonify({"status": "ok", "node": {"id": technique_id, "name": technique_name, "phase": phase}})


@app.route("/api/scripts")
def get_scripts():
    return jsonify(get_all_scripts())


@app.route("/api/plugins")
def plugins():
    return jsonify(get_plugins())


@app.route("/api/plugins/<plugin_id>/toggle", methods=["POST"])
def toggle_plugin(plugin_id):
    for p in get_plugins():
        if p["id"] == plugin_id:
            new_status = "inactive" if p["status"] == "active" else "active"
            p["status"] = new_status
            persistence.save_plugin(p["id"], p["name"], new_status, {"description": p.get("description", "")})
            log_event("plugin_toggled", {"plugin_id": plugin_id, "status": new_status})
            return jsonify({"status": "ok", "plugin": p})
    return jsonify({"status": "error", "error": "plugin not found"}), 404


@app.route("/api/scripts/import", methods=["POST"])
def import_script():
    body = request.get_json(silent=True) or {}
    name = body.get("name", "").strip()
    category = body.get("category", "utility").strip()
    source = body.get("source", "").strip()
    commands = body.get("commands", [])
    if not name or not commands:
        return jsonify({"status": "error", "error": "name and commands required"}), 400
    script = import_user_script(name, category, source, commands)
    log_event("script_imported", {"id": script.id, "name": script.name})
    return jsonify({"status": "ok", "script": script.to_dict()})


@app.route("/api/report/<session_id>")
def get_report(session_id):
    report = reporting_agent.report(session_id)
    return jsonify(report)


@app.route("/api/sessions")
def list_sessions():
    return jsonify(persistence.list_sessions())


@app.route("/api/benchmark", methods=["POST"])
def benchmark():
    body = request.get_json(silent=True) or {}
    commands = body.get("commands", [])
    if not commands:
        return jsonify({"error": "commands list required"}), 400
    session_id = body.get("session_id") or str(uuid.uuid4())
    persona = body.get("persona", "ubuntu-web")
    result = benchmark_engine.run_benchmark(session_id, commands, persona)
    log_event("benchmark_completed", {"session_id": session_id, "commands": len(commands)}, session_id=session_id)
    return jsonify(result)


@app.route("/api/export/<session_id>")
def export_session(session_id):
    fmt = request.args.get("format", "json").lower()
    if fmt == "md":
        md = export_engine.export_report_markdown(session_id)
        return md, 200, {"Content-Type": "text/markdown; charset=utf-8"}
    data = export_engine.export_session(session_id, fmt=fmt)
    return jsonify(data)


@app.route("/api/rag/query", methods=["POST"])
def rag_query():
    body = request.get_json(silent=True) or {}
    query = body.get("query", "").strip()
    session_id = body.get("session_id")
    if not query:
        return jsonify({"error": "query required"}), 400
    if not rag_context.is_available():
        return jsonify({"error": "RAG not available"}), 503
    snippets = rag_context.retrieve(query, session_id=session_id, n_results=body.get("n", 3))
    return jsonify({"query": query, "snippets": snippets})


@app.route("/api/simulate", methods=["POST"])
def simulate():
    """运行预置真实攻击剧本。"""
    body = request.get_json(silent=True) or {}
    session_id = body.get("session_id") or str(uuid.uuid4())
    script_id = body.get("scenario") or body.get("script_id") or "ssh_recon_basic"
    script = get_script(script_id)
    commands = script.commands
    results = []
    for cmd in commands:
        features = perception_agent.perceive(cmd, session_id, {"scenario": script_id, "source": script.source})
        decision = decision_agent.decide(features, session_id)
        resp = response_agent.respond(cmd, session_id, decision)
        analysis = analysis_agent.analyze(features, decision, resp, session_id)
        results.append({
            "command": cmd,
            "response": resp["response"],
            "features": features,
            "decision": decision,
            "analysis": analysis,
        })
        log_event("simulation_step", {"session_id": session_id, "command": cmd, "script": script_id}, session_id=session_id)

    persistence.save_session(engine.get_or_create(session_id))
    report = reporting_agent.report(session_id)
    return jsonify({
        "session_id": session_id,
        "script": script.to_dict(),
        "results": results,
        "report": report,
    })


if __name__ == "__main__":
    app.run(host=config.HOST, port=int(config.PORT), debug=False)
