"""响应智能体：生成协议合规且认知一致的蜜罐响应。"""
import json
import time
from llm_client import llm
from engines.cognitive_consistency import engine
from engines.rag_context import rag_context
from engines import anti_fingerprint


SYSTEM = """[ROLE: response] 你是一名高交互蜜罐响应智能体（Response Agent）。你正在模拟一台 Ubuntu 22.04 服务器（主机名 web-server-01，用户 admin，位于 192.168.10.10/24 网段）。
请根据当前会话状态、决策策略和攻击者命令生成一条逼真的响应。
要求：
1. 响应必须符合 Linux shell 输出风格，避免任何解释性文字。
2. 严格遵守当前工作目录、文件系统状态、环境变量和历史命令，不能自相矛盾。
3. 如果策略是 misdirection，可以返回 subtly wrong 的信息；如果是 ai_counter_deception，可加入轻微延迟或模糊化输出。
4. 只输出响应正文，不要解释。
当前状态以 JSON 给出。"""


class ResponseAgent:
    def respond(self, cmd: str, session_id: str, decision: dict) -> dict:
        state = engine.get_or_create(session_id)
        # 先应用命令到状态机，保证后续一致性
        changed, err = state.apply_command(cmd)
        if err:
            # 状态机明确报错时直接返回错误信息，不调用 LLM
            return {
                "response": err,
                "cmd": cmd,
                "session_id": session_id,
                "deterministic": True,
                "strategy": decision.get("strategy"),
            }

        # 对于某些命令，状态机可直接给出确定性响应，减轻 LLM 负担并保证一致性
        deterministic = self._deterministic(cmd, state)
        if deterministic is not None:
            text = deterministic
        else:
            # 反识别：对探测命令追加约束，并尝试使用安全响应模板
            system = anti_fingerprint.build_probe_aware_prompt(cmd, SYSTEM)
            safe = anti_fingerprint.get_safe_response(cmd)
            if safe is not None:
                text = safe
            else:
                context = engine.render_prompt_context(session_id)
                strategy_desc = json.dumps(decision, ensure_ascii=False)
                # RAG 业务上下文增强
                rag_snippets = ""
                if rag_context.is_available():
                    rag_snippets = rag_context.build_prompt_context(cmd, session_id=session_id, n_results=2)
                user_prompt = f"命令: {cmd}\n策略: {strategy_desc}"
                if rag_snippets:
                    user_prompt += f"\n{rag_snippets}"
                user_prompt += f"\n当前状态: {context}\n请生成响应:"
                text = llm.chat(system, user_prompt, temperature=0.3, max_tokens=1024)

        # 反指纹后处理
        text = anti_fingerprint.sanitize(text, cmd, strategy=decision.get("strategy", "high_fidelity"))

        # 延迟（含抖动）
        delay_ms = decision.get("delay_ms", 0)
        if delay_ms > 0:
            time.sleep(anti_fingerprint.jitter_delay(delay_ms, decision.get("strategy", "high_fidelity")))

        return {
            "response": text if text else "",
            "cmd": cmd,
            "session_id": session_id,
            "deterministic": deterministic is not None,
            "strategy": decision.get("strategy"),
        }

    def _deterministic(self, cmd: str, state):
        tokens = cmd.strip().split()
        if not tokens:
            return ""
        if tokens[0] == "ls":
            return state.ls()
        if tokens[0] == "pwd":
            return state.cwd
        if tokens[0] == "whoami":
            return state.env.get("USER", "admin")
        if tokens[0] == "id":
            return "uid=1000(admin) gid=1000(admin) groups=1000(admin),27(sudo)"
        if tokens[0] == "cat" and len(tokens) > 1:
            return state.cat(tokens[1])
        if tokens[0] == "cd":
            return ""
        if tokens[0] == "ps" or (len(tokens) > 1 and tokens[0] == "ps"):
            lines = ["USER       PID %CPU %MEM COMMAND"]
            for p in state.processes:
                lines.append(f"{p['user']:<10} {p['pid']:<5} 0.0  0.0 {p['cmd']}")
            return "\n".join(lines)
        if tokens[0] == "env":
            return "\n".join(f"{k}={v}" for k, v in state.env.items())
        if tokens[0] == "hostname":
            return "web-server-01"
        if tokens[0] == "uname":
            return "Linux web-server-01 5.15.0-105-generic #115-Ubuntu SMP x86_64 GNU/Linux"
        if tokens[0] == "ip" and len(tokens) > 1 and tokens[1] == "addr":
            return "1: lo: <LOOPBACK> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500\n    inet 192.168.10.10/24 brd 192.168.10.255 scope global eth0"
        if tokens[0] == "ifconfig":
            return "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 192.168.10.10  netmask 255.255.255.0\nlo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1"
        if tokens[0] == "ss" or tokens[0] == "netstat":
            return "Netid  State   Recv-Q  Send-Q  Local Address:Port   Peer Address:Port  Process\ntcp    LISTEN  0       128     0.0.0.0:22          0.0.0.0:*          users:(('sshd',pid=312,fd=3))\ntcp    LISTEN  0       128     0.0.0.0:80          0.0.0.0:*          users:(('nginx',pid=512,fd=6))"
        if tokens[0] == "crontab":
            return "no crontab for admin"
        if tokens[0] == "nmap":
            return "Starting Nmap 7.94 ...\nNmap scan report for 192.168.10.20\nHost is up (0.00032s latency).\nPORT   STATE SERVICE\n22/tcp open  ssh\n80/tcp open  http\n\nNmap done: 1 IP address (1 host up) scanned"
        if tokens[0] == "curl":
            return "  % Total    % Received % Xferd  Average Speed    Time    Time     Time  Current\n                                 Dload  Upload   Total   Spent    Left  Speed\n100  1256  100  1256    0     0   8563      0 --:--:-- --:--:-- --:--:--  8616"
        if tokens[0] == "wget":
            return "--2024-04-12 08:22:01--  http://attacker.example.com/payload.sh\nResolving attacker.example.com... 203.0.113.45\nHTTP request sent, awaiting response... 200 OK\nLength: 1256 (1.2K) [text/x-sh]\nSaving to: ‘payload.sh’\n\npayload.sh          100%[===================>]   1.23K  --.-KB/s    in 0.001s\n\n2024-04-12 08:22:01 (1.23 MB/s) - ‘payload.sh’ saved [1256/1256]"
        if tokens[0] == "sudo":
            return "[sudo] password for admin: "
        if tokens[0] == "tar":
            return ""
        if tokens[0] == "nohup":
            return "nohup: ignoring input and appending output to 'nohup.out'"
        if tokens[0] == "chmod":
            return ""
        if tokens[0] == "find":
            return "/etc/nginx/nginx.conf\n/etc/mysql/my.cnf\n/etc/redis/redis.conf\n/home/admin/project/config.ini"
        return None


response_agent = ResponseAgent()
