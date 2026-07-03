import os
from typing import Dict, Any
from dotenv import load_dotenv
import persistence

load_dotenv()

# 默认配置
DEFAULTS = {
    "LLM_BASE_URL": "",
    "LLM_API_KEY": "",
    "LLM_MODEL": "gpt-3.5-turbo",
    "LOCAL_MODE": False,
    "CORS_ORIGINS": "http://localhost:8080,http://127.0.0.1:8080",
    "API_TOKEN": "",
    "HOST": "127.0.0.1",
    "PORT": "8080",
}

# 模块级变量（保持向后兼容）
LLM_BASE_URL = ""
LLM_API_KEY = ""
LLM_MODEL = ""
USE_REAL_LLM = False
LOCAL_MODE = False
CORS_ORIGINS = ""
CORS_ORIGINS_LIST: list = []
API_TOKEN = ""
HOST = ""
PORT = ""


def _apply(cfg: Dict[str, Any]):
    """将配置字典应用到本模块的全局变量。"""
    global LLM_BASE_URL, LLM_API_KEY, LLM_MODEL, USE_REAL_LLM
    global LOCAL_MODE, CORS_ORIGINS, CORS_ORIGINS_LIST, API_TOKEN, HOST, PORT
    LLM_BASE_URL = cfg.get("LLM_BASE_URL", DEFAULTS["LLM_BASE_URL"])
    LLM_API_KEY = cfg.get("LLM_API_KEY", DEFAULTS["LLM_API_KEY"])
    LLM_MODEL = cfg.get("LLM_MODEL", DEFAULTS["LLM_MODEL"])
    LOCAL_MODE = bool(cfg.get("LOCAL_MODE", DEFAULTS["LOCAL_MODE"]))
    CORS_ORIGINS = cfg.get("CORS_ORIGINS", DEFAULTS["CORS_ORIGINS"])
    CORS_ORIGINS_LIST = [o.strip() for o in CORS_ORIGINS.split(",") if o.strip()]
    API_TOKEN = cfg.get("API_TOKEN", DEFAULTS["API_TOKEN"])
    HOST = cfg.get("HOST", DEFAULTS["HOST"])
    PORT = str(cfg.get("PORT", DEFAULTS["PORT"]))
    USE_REAL_LLM = bool((LLM_BASE_URL and LLM_API_KEY) or (LLM_BASE_URL and LOCAL_MODE))


def _load() -> Dict[str, Any]:
    """加载配置：数据库 > .env > 默认。"""
    cfg = DEFAULTS.copy()
    # 1. 环境变量
    for key in DEFAULTS:
        env_val = os.getenv(key)
        if env_val is not None:
            if key in ("LOCAL_MODE",):
                cfg[key] = env_val.lower() in ("1", "true", "yes", "on")
            else:
                cfg[key] = env_val
    # 2. 数据库覆盖
    try:
        db_cfg = persistence.load_config()
    except Exception:
        db_cfg = None
    if db_cfg:
        key_map = {
            "base_url": "LLM_BASE_URL",
            "api_key": "LLM_API_KEY",
            "model": "LLM_MODEL",
            "local_mode": "LOCAL_MODE",
            "cors_origins": "CORS_ORIGINS",
            "api_token": "API_TOKEN",
            "host": "HOST",
            "port": "PORT",
        }
        for db_key, cfg_key in key_map.items():
            val = db_cfg.get(db_key)
            if val is not None:
                if cfg_key == "LOCAL_MODE":
                    cfg[cfg_key] = bool(val)
                else:
                    cfg[cfg_key] = val
    return cfg


def reload():
    """从持久化与 .env 重新加载配置。"""
    _apply(_load())


def update_config(base_url: str, api_key: str, model: str,
                  local_mode: bool = False,
                  cors_origins: str = "",
                  api_token: str = "",
                  host: str = "",
                  port: str = ""):
    """运行时更新配置：写入数据库与 .env（如可写），并更新全局变量。"""
    global LLM_BASE_URL, LLM_API_KEY, LLM_MODEL, USE_REAL_LLM
    global LOCAL_MODE, CORS_ORIGINS, CORS_ORIGINS_LIST, API_TOKEN, HOST, PORT
    LLM_BASE_URL = (base_url or "").strip()
    LLM_API_KEY = (api_key or "").strip()
    LLM_MODEL = (model or DEFAULTS["LLM_MODEL"]).strip()
    LOCAL_MODE = bool(local_mode)
    CORS_ORIGINS = (cors_origins or DEFAULTS["CORS_ORIGINS"]).strip()
    CORS_ORIGINS_LIST = [o.strip() for o in CORS_ORIGINS.split(",") if o.strip()]
    API_TOKEN = (api_token or "").strip()
    HOST = (host or DEFAULTS["HOST"]).strip()
    PORT = str(port or DEFAULTS["PORT"]).strip()
    USE_REAL_LLM = bool((LLM_BASE_URL and LLM_API_KEY) or (LLM_BASE_URL and LOCAL_MODE))

    cfg = {
        "base_url": LLM_BASE_URL,
        "api_key": LLM_API_KEY,
        "model": LLM_MODEL,
        "local_mode": LOCAL_MODE,
        "cors_origins": CORS_ORIGINS,
        "api_token": API_TOKEN,
        "host": HOST,
        "port": PORT,
    }
    try:
        persistence.save_config(cfg)
    except Exception:
        pass

    # 同步回写 .env，方便外部工具读取
    try:
        env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
        lines = []
        if os.path.exists(env_path):
            with open(env_path, "r", encoding="utf-8") as f:
                lines = f.readlines()
        keys = {
            "LLM_BASE_URL": LLM_BASE_URL,
            "LLM_API_KEY": LLM_API_KEY,
            "LLM_MODEL": LLM_MODEL,
            "LOCAL_MODE": "1" if LOCAL_MODE else "",
            "CORS_ORIGINS": CORS_ORIGINS,
            "API_TOKEN": API_TOKEN,
            "HOST": HOST,
            "PORT": PORT,
        }
        existing = set()
        for i, line in enumerate(lines):
            if "=" in line and not line.strip().startswith("#"):
                k = line.split("=", 1)[0].strip()
                if k in keys:
                    lines[i] = f"{k}={keys[k]}\n"
                    existing.add(k)
        for k, v in keys.items():
            if k not in existing:
                lines.append(f"{k}={v}\n")
        with open(env_path, "w", encoding="utf-8") as f:
            f.writelines(lines)
    except Exception:
        pass


# 模块导入时自动加载一次
_apply(_load())
