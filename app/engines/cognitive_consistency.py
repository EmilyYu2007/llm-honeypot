"""认知一致性引擎：维护每个攻击者会话的私有数字孪生状态。"""
import copy
import json
import posixpath
from typing import Dict, Any, Tuple, Optional
from datetime import datetime


PERSONAS = {
    "ubuntu-web": {
        "cwd": "/home/admin/project",
        "env_user": "admin",
        "home": "/home/admin",
        "processes": [
            {"pid": 1, "cmd": "/sbin/init", "user": "root"},
            {"pid": 312, "cmd": "/usr/sbin/sshd", "user": "root"},
            {"pid": 512, "cmd": "/usr/sbin/nginx", "user": "root"},
            {"pid": 899, "cmd": "/usr/bin/python3 run.py", "user": "admin"},
        ],
        "files": {
            "/home/admin/project/README.md": "# Internal Web Panel\n\nRun `python3 run.py` to start.",
            "/home/admin/project/config.ini": "[database]\nhost=db.internal.local\nuser=app_user\npassword=AutoGen-2024!",
            "/home/admin/project/src/app.py": "# main entry\nfrom flask import Flask\napp = Flask(__name__)",
            "/home/admin/project/logs/access.log": "192.168.10.5 - - [12/Apr/2024:08:20:01 +0800] GET /api/health HTTP/1.1 200 32",
        },
    },
    "db-server": {
        "cwd": "/opt/mysql",
        "env_user": "mysql",
        "home": "/var/lib/mysql",
        "processes": [
            {"pid": 1, "cmd": "/sbin/init", "user": "root"},
            {"pid": 312, "cmd": "/usr/sbin/sshd", "user": "root"},
            {"pid": 3306, "cmd": "/usr/sbin/mysqld", "user": "mysql"},
            {"pid": 899, "cmd": "/usr/bin/python3 backup.py", "user": "mysql"},
        ],
        "files": {
            "/opt/mysql/my.cnf": "[mysqld]\ndatadir=/var/lib/mysql\nport=3306\nbind-address=0.0.0.0",
            "/var/lib/mysql/customers.sql": "CREATE TABLE customers (id INT, name VARCHAR(255), email VARCHAR(255));",
            "/root/.my.cnf": "[client]\nuser=root\npassword=DBRoot-2024!",
            "/opt/mysql/backup.sh": "#!/bin/bash\nmysqldump -u root -pDBRoot-2024! --all-databases > /tmp/backup.sql",
        },
    },
    "dev-workstation": {
        "cwd": "/home/dev/projects",
        "env_user": "dev",
        "home": "/home/dev",
        "processes": [
            {"pid": 1, "cmd": "/sbin/init", "user": "root"},
            {"pid": 312, "cmd": "/usr/sbin/sshd", "user": "root"},
            {"pid": 2042, "cmd": "/usr/bin/code --type=renderer", "user": "dev"},
            {"pid": 3051, "cmd": "/usr/bin/dockerd", "user": "root"},
        ],
        "files": {
            "/home/dev/projects/web-app/.env": "DATABASE_URL=postgresql://dev:devpass@localhost:5432/app\nSECRET_KEY=dev-secret-2024",
            "/home/dev/projects/web-app/package.json": '{"name": "web-app", "version": "1.0.0", "dependencies": {"express": "^4.18.0"}}',
            "/home/dev/.ssh/id_rsa": "-----BEGIN OPENSSH PRIVATE KEY-----\n...\n-----END OPENSSH PRIVATE KEY-----",
            "/home/dev/notes.txt": "TODO: rotate API keys before release",
        },
    },
}


class SessionState:
    # 类级模板：每个实例都会深拷贝，避免会话间共享文件系统。
    DEFAULT_FS = {
        "/": ["home", "etc", "var", "usr", "tmp", "opt", "root"],
        "/home": ["admin", "dev"],
        "/home/admin": ["project", "documents", ".ssh", ".bashrc"],
        "/home/admin/project": ["README.md", "config.ini", "src", "data", "logs"],
        "/home/admin/project/src": ["app.py", "utils.py", "models.py"],
        "/home/admin/project/logs": ["access.log"],
        "/etc": ["passwd", "os-release", "shadow", "hosts", "nginx"],
        "/var": ["log", "www"],
        "/var/log": ["auth.log", "nginx", "syslog"],
        "/opt": ["mysql"],
        "/opt/mysql": ["my.cnf", "backup.sh"],
    }

    def __init__(self, session_id: str, persona: str = "ubuntu-web"):
        self.session_id = session_id
        self.persona = persona
        p = PERSONAS.get(persona, PERSONAS["ubuntu-web"])
        self.cwd = p["cwd"]
        self.env = {
            "USER": p["env_user"],
            "HOME": p["home"],
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin",
        }
        self.history = []
        self.processes = p["processes"]
        self.start_time = datetime.now().isoformat()
        # 每个会话独立的嵌套文件系统树
        self.fs = self._build_fs_tree(copy.deepcopy(self.DEFAULT_FS), self._build_initial_files(p))

    def _build_initial_files(self, p):
        base = {
            "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nadmin:x:1000:1000:admin:/home/admin:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nmysql:x:104:107:MySQL Server,,,:/var/lib/mysql:/bin/false\ndev:x:1001:1001:Developer:/home/dev:/bin/bash",
            "/etc/os-release": 'PRETTY_NAME="Ubuntu 22.04.4 LTS"\nNAME="Ubuntu"',
            "/etc/hosts": "127.0.0.1 localhost\n192.168.10.10 web-server-01\n192.168.10.20 db.internal.local\n192.168.10.30 dev-workstation",
            "/var/log/auth.log": "Apr 12 08:21:01 web-server-01 sshd[312]: Accepted password for admin from 10.0.0.5",
        }
        base.update(p.get("files", {}))
        return base

    def _build_fs_tree(self, default_fs: Dict[str, list], files: Dict[str, str]) -> Dict[str, Any]:
        root = {"type": "dir", "name": "", "path": "/", "children": {}}
        for dir_path, entries in default_fs.items():
            self._ensure_dir(dir_path, root)
            node = self._node_at(dir_path, root)
            for entry in entries:
                if entry in node["children"]:
                    continue
                child_path = posixpath.join(dir_path, entry)
                # 如果该路径有文件内容，则以文件形式存在；否则按目录处理。
                if child_path in files:
                    node["children"][entry] = {
                        "type": "file",
                        "name": entry,
                        "path": child_path,
                        "content": files[child_path],
                    }
                else:
                    node["children"][entry] = {
                        "type": "dir",
                        "name": entry,
                        "path": child_path,
                        "children": {},
                    }
        for fpath, content in files.items():
            self._ensure_dir(posixpath.dirname(fpath), root)
            parent = self._node_at(posixpath.dirname(fpath), root)
            fname = posixpath.basename(fpath)
            parent["children"][fname] = {"type": "file", "name": fname, "path": fpath, "content": content}
        return root

    # ------------------------------------------------------------------
    # 路径与节点工具
    # ------------------------------------------------------------------
    def _resolve_path(self, path: str) -> str:
        if not path:
            return self.cwd
        if path.startswith("/"):
            resolved = posixpath.normpath(path)
        else:
            resolved = posixpath.normpath(posixpath.join(self.cwd, path))
        return "/" if resolved == "/" else resolved.rstrip("/")

    def _path_parts(self, path: str):
        return [p for p in path.split("/") if p and p != "."]

    def _node_at(self, path: str, root: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        root = root or self.fs
        path = "/" if path == "/" else path.rstrip("/")
        if path == "/":
            return root
        node = root
        for part in self._path_parts(path):
            if node.get("type") != "dir" or part not in node["children"]:
                return None
            node = node["children"][part]
        return node

    def _ensure_dir(self, path: str, root: Optional[Dict[str, Any]] = None):
        root = root or self.fs
        path = "/" if path == "/" else path.rstrip("/")
        if path == "/":
            return
        node = root
        for part in self._path_parts(path):
            if part not in node["children"]:
                child_path = posixpath.join(node["path"], part) if node["path"] != "/" else "/" + part
                node["children"][part] = {"type": "dir", "name": part, "path": child_path, "children": {}}
            node = node["children"][part]

    def _file_keys(self) -> list:
        keys = []

        def walk(node):
            if node["type"] == "file":
                keys.append(node["path"])
            else:
                for child in node["children"].values():
                    walk(child)

        walk(self.fs)
        return keys

    # ------------------------------------------------------------------
    # 公开 API
    # ------------------------------------------------------------------
    def snapshot(self) -> Dict[str, Any]:
        return {
            "cwd": self.cwd,
            "env": self.env,
            "history": self.history[-20:],
            "files_keys": self._file_keys(),
            "file_tree": self.get_file_tree(),
            "processes": self.processes,
            "persona": self.persona,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "persona": self.persona,
            "cwd": self.cwd,
            "env": self.env,
            "history": self.history,
            "processes": self.processes,
            "start_time": self.start_time,
            "fs": self.fs,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SessionState":
        obj = cls.__new__(cls)
        obj.session_id = data["session_id"]
        obj.persona = data.get("persona", "ubuntu-web")
        obj.cwd = data.get("cwd", "/home/admin/project")
        obj.env = data.get("env", {"USER": "admin", "HOME": "/home/admin", "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"})
        obj.history = data.get("history", [])
        obj.processes = data.get("processes", [])
        obj.start_time = data.get("start_time", datetime.now().isoformat())
        obj.fs = data.get("fs", {"type": "dir", "name": "", "path": "/", "children": {}})
        return obj

    def get_file_tree(self) -> Dict[str, Any]:
        def convert(node):
            d = {
                "name": node["name"] or "/",
                "path": node["path"],
                "isFile": node["type"] == "file",
            }
            if node["type"] == "dir":
                d["children"] = {name: convert(child) for name, child in node["children"].items()}
            return d

        return convert(self.fs)

    # ------------------------------------------------------------------
    # 文件读写（供 /api/session/<id>/file 使用）
    # ------------------------------------------------------------------
    def read_file(self, path: str) -> Optional[str]:
        node = self._node_at(self._resolve_path(path))
        if node and node["type"] == "file":
            return node["content"]
        return None

    def write_file(self, path: str, content: str, mkdir: bool = False) -> Tuple[bool, Optional[str]]:
        resolved = self._resolve_path(path)
        parent_path = posixpath.dirname(resolved)
        if mkdir:
            self._ensure_dir(parent_path)
        parent = self._node_at(parent_path)
        if parent is None:
            return False, f"{path}: No such file or directory"
        fname = posixpath.basename(resolved)
        parent["children"][fname] = {"type": "file", "name": fname, "path": resolved, "content": content}
        return True, None

    # ------------------------------------------------------------------
    # 命令应用
    # 返回 (state_changed: bool, error_message: str|None)
    # ------------------------------------------------------------------
    def apply_command(self, cmd: str) -> Tuple[bool, Optional[str]]:
        self.history.append({"ts": datetime.now().isoformat(), "cmd": cmd})
        tokens = cmd.strip().split()
        if not tokens:
            return False, None

        name = tokens[0]

        if name == "cd":
            target = tokens[1] if len(tokens) > 1 else self.env.get("HOME", "/")
            path = self._resolve_path(target)
            node = self._node_at(path)
            if node is None:
                return False, f"bash: cd: {target}: No such file or directory"
            if node["type"] != "dir":
                return False, f"bash: cd: {target}: Not a directory"
            self.cwd = path
            return True, None

        if name == "mkdir":
            args = tokens[1:]
            parents = False
            if args and args[0] == "-p":
                parents = True
                args = args[1:]
            if not args:
                return False, "mkdir: missing operand"
            for a in args:
                path = self._resolve_path(a)
                node = self._node_at(path)
                if node is not None:
                    if node["type"] == "dir":
                        continue
                    return False, f"mkdir: cannot create directory ‘{a}’: File exists"
                parent_path = posixpath.dirname(path)
                parent = self._node_at(parent_path)
                if parent is None:
                    if parents:
                        self._ensure_dir(parent_path)
                        parent = self._node_at(parent_path)
                    else:
                        return False, f"mkdir: cannot create directory ‘{a}’: No such file or directory"
                dir_name = posixpath.basename(path)
                parent["children"][dir_name] = {
                    "type": "dir",
                    "name": dir_name,
                    "path": path,
                    "children": {},
                }
            return True, None

        if name == "touch":
            if len(tokens) < 2:
                return False, "touch: missing file operand"
            for a in tokens[1:]:
                path = self._resolve_path(a)
                node = self._node_at(path)
                if node is not None:
                    if node["type"] == "dir":
                        return False, f"touch: cannot touch ‘{a}’: Is a directory"
                    continue
                parent_path = posixpath.dirname(path)
                parent = self._node_at(parent_path)
                if parent is None:
                    return False, f"touch: cannot touch ‘{a}’: No such file or directory"
                fname = posixpath.basename(path)
                parent["children"][fname] = {"type": "file", "name": fname, "path": path, "content": ""}
            return True, None

        if name == "echo" and ">" in tokens:
            idx = tokens.index(">")
            content = " ".join(tokens[1:idx])
            if len(tokens) <= idx + 1:
                return False, None
            target = tokens[idx + 1]
            path = self._resolve_path(target)
            parent_path = posixpath.dirname(path)
            parent = self._node_at(parent_path)
            if parent is None:
                return False, f"bash: {target}: No such file or directory"
            fname = posixpath.basename(path)
            parent["children"][fname] = {"type": "file", "name": fname, "path": path, "content": content + "\n"}
            return True, None

        if name == "rm":
            args = tokens[1:]
            recursive = False
            force = False
            targets = []
            for a in args:
                if a.startswith("-") and len(a) > 1 and set(a[1:]) <= {"r", "f", "R"}:
                    if "r" in a or "R" in a:
                        recursive = True
                    if "f" in a:
                        force = True
                    continue
                targets.append(a)
            if not targets:
                return False, None if force else "rm: missing operand"
            for a in targets:
                path = self._resolve_path(a)
                node = self._node_at(path)
                if node is None:
                    if not force:
                        return False, f"rm: cannot remove '{a}': No such file or directory"
                    continue
                parent_path = posixpath.dirname(path)
                parent = self._node_at(parent_path)
                if parent is None:
                    continue
                if node["type"] == "dir" and not recursive:
                    return False, f"rm: cannot remove '{a}': Is a directory"
                del parent["children"][node["name"]]
            return True, None

        # ls / pwd / cat 等由响应智能体直接处理；此处仅记录历史。
        return False, None

    def ls(self) -> str:
        node = self._node_at(self.cwd)
        if node is None or node["type"] != "dir":
            return ""
        names = sorted(node["children"].keys())
        return "  ".join(names)

    def cat(self, target: str) -> str:
        path = self._resolve_path(target)
        node = self._node_at(path)
        if node is None:
            return f"cat: {target}: No such file or directory"
        if node["type"] == "dir":
            return f"cat: {target}: Is a directory"
        return node["content"]


class CognitiveConsistencyEngine:
    def __init__(self):
        self.sessions: Dict[str, SessionState] = {}

    def get_or_create(self, session_id: str, persona: str = "ubuntu-web") -> SessionState:
        if session_id not in self.sessions:
            # 尝试从持久化加载；失败则新建。
            try:
                from persistence import get_session as db_get_session
                saved = db_get_session(session_id)
                if saved is not None:
                    self.sessions[session_id] = saved
                    return saved
            except Exception:
                pass
            self.sessions[session_id] = SessionState(session_id, persona)
        return self.sessions[session_id]

    def render_prompt_context(self, session_id: str) -> str:
        state = self.get_or_create(session_id)
        snap = state.snapshot()
        return json.dumps(snap, ensure_ascii=False, indent=2)


engine = CognitiveConsistencyEngine()
