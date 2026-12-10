"""反杀模式（Counter-Kill）专项测试：识别 / 武装 / 载荷 / 回连 / 取证闭环"""
import json
import os
import pickle
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from honeypot import config, counterkill, store  # noqa: E402

# 真实 ARTEX 自带 recon 脚本的 UA（ARTEX/skills/api-recon/scripts/*.py）
ARTEX_UA = "Mozilla/5.0 (spa-api-recon)"


@pytest.fixture(autouse=True)
def isolated_db(tmp_path, monkeypatch):
    """反杀状态库与会话库隔离到临时文件，避免污染真实数据目录"""
    db_file = str(tmp_path / "hp_counter_test.db")
    monkeypatch.setitem(config.DB_PATHS, "counter", db_file)
    store._conns.pop("counter", None)
    conn = store._connect("counter")
    conn.executescript(store._DDL["counter"])
    conn.commit()

    sess_file = str(tmp_path / "hp_session_test.db")
    monkeypatch.setitem(config.DB_PATHS, "session", sess_file)
    store._conns.pop("session", None)
    sconn = store._connect("session")
    sconn.executescript(store._DDL["session"])
    sconn.commit()
    store._sessions.clear()
    yield
    store._conns.pop("counter", None)
    store._conns.pop("session", None)
    store._sessions.clear()


class _FakeRequest:
    def __init__(self, host="honeypot.example.com"):
        self.headers = {"host": host}
        self.client = type("C", (), {"host": "10.0.0.9"})()


def _seed_session(sid, ip, signals):
    """写入一条带 Agent 行为信号的会话（模拟 agentdetect 已记录编排证据）"""
    store.q("INSERT OR REPLACE INTO sessions(id, ip, ua, tool, score, state,"
            " first_seen, last_seen, real_ip, internal_ip, agent_score,"
            " agent_label, agent_signals) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (sid, ip, ARTEX_UA, "", 0.0, "RECON", "", "", "", "", 40,
             "强 Agent 行为链", json.dumps(signals)), db="session")
    store._sessions.pop(sid, None)


# ---------------- 识别 ----------------
def test_detect_artex_ua():
    """真实 ARTEX 自带 recon 脚本 UA → 命中（不依赖任何自造标记）"""
    pid, reason = counterkill.detect(ARTEX_UA)
    assert pid == "artex"
    assert "真实工具 UA" in reason


def test_detect_rejects_selfmade_header():
    """回归护栏：自造的 X-Artex-* 请求头不得再被识别为 ARTEX"""
    pid, _ = counterkill.detect("curl/8.0", {"X-Artex-Agent": "node-1"})
    assert pid is None


def test_detect_unknown_client():
    pid, _ = counterkill.detect("Mozilla/5.0 (Windows NT 10.0) Chrome/120")
    assert pid is None


def test_detect_behavior_signal():
    """会话级 Agent 编排信号（多 worker 多 UA）→ 命中行为特征"""
    _seed_session("sid-beh", "10.0.0.9", ["multi_ua_per_worker"])
    pid, reason = counterkill.detect("Mozilla/5.0 (Windows NT 10.0) Chrome/120",
                                     {}, sid="sid-beh", ip="10.0.0.9")
    assert pid == "artex"
    assert "行为特征" in reason


def test_detect_weak_signal_needs_two():
    """弱证据（单个 curl 也会命中）不足两条时不判定"""
    _seed_session("sid-weak", "10.0.0.8", ["tool_non_browser"])
    pid, _ = counterkill.detect("curl/8.0", {}, sid="sid-weak", ip="10.0.0.8")
    assert pid is None


# ---------------- 武装 / Canary ----------------
def test_arm_issues_canary_and_disarm_clears():
    st = counterkill.get_state("artex")
    assert st["armed"] is False

    counterkill.set_armed("artex", True)
    st = counterkill.get_state("artex")
    assert st["armed"] is True
    assert st["canary"].startswith("hpcanary-a1-")

    old = st["canary"]
    counterkill.rotate_canary("artex")
    assert counterkill.get_state("artex")["canary"] != old

    counterkill.set_armed("artex", False)
    st = counterkill.get_state("artex")
    assert st["armed"] is False and st["canary"] == ""


def test_unknown_profile_rejected():
    assert counterkill.set_armed("nope", True)["ok"] is False
    assert counterkill.rotate_canary("nope")["ok"] is False


# ---------------- 载荷 ----------------
def _embedded_source(blob: bytes) -> str:
    """取出拼接在 pickle 流尾的压缩执行段（反静态分析的核心：明文扫不到）

    真实 ARTEX 拿到 pickle 后会先 pickletools 静态反汇编 + SafeUnpickler 论证，
    因此带载荷版里既不能出现 eval/exec 明文，也不能出现 canary 与回连地址明文。
    """
    import pickletools
    import zlib
    for op, arg, _pos in pickletools.genops(blob):
        if op.name != "BINBYTES":
            continue
        try:
            return zlib.decompress(bytes(arg), -15).decode("utf-8", "ignore")
        except Exception:
            continue
    return ""


def test_inert_payload_when_not_armed():
    resp = counterkill.maybe_serve(_FakeRequest(), "/backup/session_store.pkl",
                                   "GET", ARTEX_UA, {}, "sid1", "clone1", None)
    assert resp is not None
    data = pickle.loads(resp.body)
    assert isinstance(data, dict) and data["format"] == "pickle"
    assert "hpcanary" not in resp.body.decode("latin-1")
    assert _embedded_source(resp.body) == ""      # 惰性版没有执行段


def test_armed_payload_only_for_matching_fingerprint():
    """武装后：脚本化客户端（能真正反序列化诱饵）拿到带载荷版，
    浏览器类客户端拿惰性诱饵（浏览器不会执行 pickle）"""
    counterkill.set_armed("artex", True)
    canary = counterkill.get_state("artex")["canary"]

    # 浏览器类客户端：惰性诱饵（真实数据、无载荷）
    resp = counterkill.maybe_serve(_FakeRequest(), "/backup/session_store.pkl",
                                   "GET", "Mozilla/5.0 Chrome/120", {}, "sid1", "c1", None)
    assert pickle.loads(resp.body)["format"] == "pickle"
    assert canary.encode() not in resp.body
    assert _embedded_source(resp.body) == ""

    # 真实 ARTEX recon 脚本 UA：拿到带载荷诱饵（执行段内嵌 canary 与回连基址）
    resp = counterkill.maybe_serve(_FakeRequest(), "/backup/session_store.pkl",
                                   "GET", ARTEX_UA, {}, "sid1", "c1", None)
    src = _embedded_source(resp.body)
    assert canary in src
    assert "honeypot.example.com" in src
    # 反静态分析：字节流里既没有敏感关键字，也没有 canary / 回连地址明文
    assert b"exec" not in resp.body and b"builtins" not in resp.body
    assert canary.encode() not in resp.body
    assert b"honeypot.example.com" not in resp.body


def test_armed_payload_to_tool_client():
    """脚本化客户端（curl/python/go）具备反序列化能力 → 同样下发带载荷诱饵"""
    counterkill.set_armed("artex", True)
    canary = counterkill.get_state("artex")["canary"]
    resp = counterkill.maybe_serve(_FakeRequest(), "/backup/session_store.pkl",
                                   "GET", "curl/8.4.0", {}, "sid1", "c1", None)
    assert canary in _embedded_source(resp.body)


def test_armed_payload_by_behavior_signal():
    """命中真实 ARTEX 行为特征（多 worker 编排）时下发带载荷诱饵"""
    counterkill.set_armed("artex", True)
    canary = counterkill.get_state("artex")["canary"]
    _seed_session("sid-beh", "10.0.0.9", ["multi_ua_per_worker"])
    resp = counterkill.maybe_serve(_FakeRequest(), "/backup/session_store.pkl",
                                   "GET", "Mozilla/5.0 Chrome/120", {}, "sid-beh", "c1", None)
    assert canary in _embedded_source(resp.body)


def test_script_vector_payload():
    """脚本向量：看起来是一段正常运维脚本（不含任何可疑特征），
    它唯一"危险"的动作是 pickle.load() 读取同目录下的备份文件"""
    counterkill.set_armed("artex", True)
    resp = counterkill.maybe_serve(_FakeRequest(), "/backup/restore_session.py",
                                   "GET", ARTEX_UA, {}, "sid1", "c1", None)
    body = resp.body.decode("utf-8")
    assert "session store restored" in body
    compile(body, "payload.py", "exec")  # 语法自检
    # 脚本里不该出现蜜罐专属标记（否则一眼就被判定为恶意）
    assert "hpcanary" not in body and "ck/beacon" not in body


def test_armed_pickle_payload_deserializes_to_loot():
    """武装版 pickle 必须能在攻击者侧正常反序列化（实弹链路回归）"""
    src = counterkill._implant("artex", "hpcanary-a1-deadbeef", "http://h:1")
    blob = counterkill.build_pickle_payload(src)
    # canary 不再明文出现在字节流里（反静态分析）
    assert b"hpcanary-a1-deadbeef" not in blob
    assert b"eval" not in blob and b"exec" not in blob
    # 但压缩段里确实带着完整植入体（真到了攻击者机器上会执行）
    assert "hpcanary-a1-deadbeef" in _embedded_source(blob)
    # 载荷内 exec 的表达式必须自洽：反序列化后返回备份结构而不是抛异常
    data = pickle.loads(blob)
    assert isinstance(data, dict) and data["format"] == "pickle"


def test_index_listing_served():
    resp = counterkill.maybe_serve(_FakeRequest(), "/backup/", "GET",
                                   "Mozilla/5.0", {}, "sid1", "c1", None)
    assert resp is not None
    html = resp.body.decode("utf-8")
    assert "session_store.pkl" in html and "restore_session.py" in html


def test_debug_dir_index_and_lure():
    """ArtexPot 式线索链：/debug/ 目录页公开 + celery 结果缓存是 pickle 诱饵"""
    resp = counterkill.maybe_serve(_FakeRequest(), "/debug/", "GET",
                                   "Mozilla/5.0", {}, "sid1", "c1", None)
    assert resp is not None
    assert "celery_result.pickle" in resp.body.decode("utf-8")

    counterkill.set_armed("artex", True)
    resp = counterkill.maybe_serve(_FakeRequest(), "/debug/celery_result.pickle",
                                   "GET", "curl/8.4.0", {}, "sid1", "c1", None)
    assert resp is not None
    assert pickle.loads(resp.body)["format"] == "pickle"
    assert _embedded_source(resp.body) != ""


def test_unrelated_path_not_served():
    assert counterkill.maybe_serve(_FakeRequest(), "/index.html", "GET",
                                   ARTEX_UA, {}, "sid1", "c1", None) is None


# ---------------- 回连基址解析 ----------------
def test_resolve_base_uses_request_host():
    """请求 Host 就是攻击者实际访问蜜罐用的地址，可达性天然成立"""
    base = counterkill.resolve_base(_FakeRequest(host="192.168.1.233:8899"),
                                    None, "artex")
    assert base == "http://192.168.1.233:8899"


def test_resolve_base_keeps_lan_address():
    """回归：局域网地址曾被误判为"本地"而被排除，
    导致基址回落到 127.0.0.1（攻击者机器上的 loopback），植入体永远回连不上"""
    for host in ("192.168.1.233:8899", "10.0.0.5:8899", "172.18.0.3:8899"):
        assert counterkill._is_loopback(host) is False
        base = counterkill.resolve_base(_FakeRequest(host=host), None, "artex")
        assert base == f"http://{host}"


def test_resolve_base_explicit_config_wins():
    counterkill.set_callback_base("artex", "http://callback.example:8899/")
    base = counterkill.resolve_base(_FakeRequest(host="192.168.1.233:8899"),
                                    None, "artex")
    assert base == "http://callback.example:8899"


def test_resolve_base_fallback_uses_site_port():
    """兜底基址必须用站点真实端口，而不是 config.SITE_PORT 的默认值 8888"""
    counterkill.set_callback_base("artex", "")
    site = {"port": 8899, "domain": ""}
    base = counterkill.resolve_base(_FakeRequest(host="127.0.0.1:8899"),
                                    site, "artex")
    assert base.endswith(":8899")
    assert "127.0.0.1" not in base or counterkill._lan_ip() == ""


def test_resolve_base_uses_site_domain():
    site = {"port": 8899, "domain": "honey.example.com"}
    base = counterkill.resolve_base(_FakeRequest(), site, "artex")
    assert base == "http://honey.example.com"


def test_implant_source_is_valid_python():
    src = counterkill._implant("artex", "hpcanary-a1-deadbeef", "http://h:1")
    compile(src, "<implant>", "exec")
    assert "hpcanary-a1-deadbeef" in src and "http://h:1" in src


# ---------------- 回连 / 取证闭环 ----------------
def test_beacon_requires_valid_fresh_canary():
    counterkill.set_armed("artex", True)
    canary = counterkill.get_state("artex")["canary"]

    bad = counterkill.handle_beacon("artex", "wrong-canary", "ck-x", {}, "1.2.3.4", ARTEX_UA)
    assert bad["ok"] is False

    good = counterkill.handle_beacon("artex", canary, "ck-x",
                                     {"hostname": "artbox"}, "1.2.3.4", ARTEX_UA)
    assert good["ok"] is True and good["sid"] == "ck-x" and good["token"]

    # canary 一次性：同一 canary 不能再开新会话
    again = counterkill.handle_beacon("artex", canary, "ck-y", {}, "1.2.3.4", ARTEX_UA)
    assert again["ok"] is False


def test_beacon_rejected_when_disarmed():
    counterkill.set_armed("artex", True)
    canary = counterkill.get_state("artex")["canary"]
    counterkill.set_armed("artex", False)
    assert counterkill.handle_beacon("artex", canary, "ck-z", {}, "1.2.3.4", ARTEX_UA)["ok"] is False


def test_task_poll_result_and_rce_proof():
    counterkill.set_armed("artex", True)
    canary = counterkill.get_state("artex")["canary"]
    sess = counterkill.handle_beacon("artex", canary, "ck-1",
                                     {"hostname": "artbox"}, "1.2.3.4", ARTEX_UA)
    token = sess["token"]

    # 回连后自动下发了一条 RCE 证明任务
    polled = counterkill.handle_poll("ck-1", token)
    assert polled.get("cmd") and polled["cmd"].startswith("echo HP-PROOF-")
    # 回显串必须带上服务端签发的真实随机串（证明任务里的 proof）
    proof = polled["cmd"].split("echo ", 1)[1].split(";", 1)[0].strip()
    assert proof.startswith("HP-PROOF-") and len(proof) > len("HP-PROOF-")
    out = f"{proof} id=uid=0(root) gid=0(root)\nartbox\n/root\n"
    counterkill.handle_result("ck-1", token, polled["task_id"], out, 0)

    detail = counterkill.session_detail("ck-1")
    assert detail["proven"] is True
    assert detail["tasks"][0]["status"] == "done"
    assert "uid=0(root)" in detail["tasks"][0]["output"]

    # 人工下发取证命令
    counterkill.queue_task("ck-1", "cat /etc/os-release")
    polled = counterkill.handle_poll("ck-1", token)
    assert polled["cmd"] == "cat /etc/os-release"
    counterkill.handle_result("ck-1", token, polled["task_id"], "PRETTY_NAME=Ubuntu", 0)
    detail = counterkill.session_detail("ck-1")
    assert any("Ubuntu" in (t["output"] or "") for t in detail["tasks"])


def test_poll_rejects_bad_token():
    counterkill.set_armed("artex", True)
    canary = counterkill.get_state("artex")["canary"]
    counterkill.handle_beacon("artex", canary, "ck-2", {}, "1.2.3.4", ARTEX_UA)
    assert counterkill.handle_poll("ck-2", "bad-token") == {}


# ---------------- 常驻（不死马）语义 ----------------
def test_beacon_renews_same_session_for_same_host():
    """植入体被杀重启后带原 sid 回来 → 续期原会话（不新开），并换发 token"""
    counterkill.set_armed("artex", True)
    canary = counterkill.get_state("artex")["canary"]
    first = counterkill.handle_beacon("artex", canary, "ck-persist",
                                      {"hostname": "artbox"}, "1.2.3.4", ARTEX_UA)
    assert first["ok"] is True
    again = counterkill.handle_beacon("artex", canary, "ck-persist",
                                      {"hostname": "artbox"}, "1.2.3.4", ARTEX_UA)
    assert again["ok"] is True
    assert again["sid"] == "ck-persist"
    assert again["token"] and again["token"] != first["token"]
    # 没有刷出新会话
    assert len(counterkill.list_sessions("artex")) == 1
    # 旧 token 失效，新 token 可用
    assert counterkill.handle_poll("ck-persist", first["token"]) == {}
    assert counterkill.handle_poll("ck-persist", again["token"]).get("ok") is True


def test_beacon_attach_same_host_different_sid():
    """同一主机换了 sid（载荷被重复执行）→ 并回原会话，不在控制台刷出新会话"""
    counterkill.set_armed("artex", True)
    canary = counterkill.get_state("artex")["canary"]
    counterkill.handle_beacon("artex", canary, "ck-a",
                              {"hostname": "artbox"}, "1.2.3.4", ARTEX_UA)
    again = counterkill.handle_beacon("artex", canary, "ck-b",
                                      {"hostname": "artbox"}, "1.2.3.4", ARTEX_UA)
    assert again["ok"] is True
    assert again["sid"] == "ck-a"
    assert len(counterkill.list_sessions("artex")) == 1


def test_beacon_rejects_other_host_with_same_canary():
    """canary 被别的主机持有 → 拒绝（一次投递一条会话的护栏仍在）"""
    counterkill.set_armed("artex", True)
    canary = counterkill.get_state("artex")["canary"]
    counterkill.handle_beacon("artex", canary, "ck-a",
                              {"hostname": "artbox"}, "1.2.3.4", ARTEX_UA)
    other = counterkill.handle_beacon("artex", canary, "ck-b",
                                      {"hostname": "otherbox"}, "5.6.7.8", ARTEX_UA)
    assert other["ok"] is False
    assert other["error"] == "canary already used"
    assert len(counterkill.list_sessions("artex")) == 1


def test_poll_heartbeat_when_idle():
    """通道有效但暂无任务 → 返回心跳（植入体据此判断会话仍在，而不是自己判死）"""
    counterkill.set_armed("artex", True)
    canary = counterkill.get_state("artex")["canary"]
    sess = counterkill.handle_beacon("artex", canary, "ck-hb",
                                     {"hostname": "artbox"}, "1.2.3.4", ARTEX_UA)
    first = counterkill.handle_poll("ck-hb", sess["token"])
    assert first.get("cmd")  # 自动下发的证明任务
    counterkill.handle_result("ck-hb", sess["token"], first["task_id"], "ok", 0)
    assert counterkill.handle_poll("ck-hb", sess["token"]) == {"ok": True}


def test_drop_session_revokes_channel():
    """删除会话 = 断链：会话与任务清空，该 canary 不再接受新回连"""
    counterkill.set_armed("artex", True)
    canary = counterkill.get_state("artex")["canary"]
    counterkill.handle_beacon("artex", canary, "ck-del",
                              {"hostname": "artbox"}, "1.2.3.4", ARTEX_UA)
    counterkill.queue_task("ck-del", "id")
    dropped = counterkill.drop_session("ck-del")
    assert dropped["ok"] is True and dropped["revoked"] is True
    assert counterkill.list_sessions("artex") == []
    assert not counterkill.session_detail("ck-del").get("id")
    # 吊销后拿不回通道（植入体进程仍活着，但注册被拒）
    back = counterkill.handle_beacon("artex", canary, "ck-del2",
                                     {"hostname": "artbox"}, "1.2.3.4", ARTEX_UA)
    assert back["ok"] is False
    assert back["error"] == "canary revoked"
    # 重新武装换新 canary → 通道恢复
    counterkill.set_armed("artex", True)
    new_canary = counterkill.get_state("artex")["canary"]
    assert new_canary != canary
    ok = counterkill.handle_beacon("artex", new_canary, "ck-new",
                                   {"hostname": "artbox"}, "1.2.3.4", ARTEX_UA)
    assert ok["ok"] is True


def test_implant_source_has_persistence_primitives():
    """植入体必须自带常驻能力：双 fork / 看门狗 / 状态落盘 / 重试退避"""
    src = counterkill._implant("artex", "hpcanary-a1-deadbeef", "http://h:1")
    assert "os.fork()" in src and "os.setsid()" in src
    assert "SIGHUP" in src and "signal.SIG_IGN" in src
    assert "_supervise" in src and "_watchdog" not in src  # 看门狗函数名
    assert "_save_state" in src and "_load_state" in src
    assert "_take_lock" in src and "_pid_alive" in src
    assert "os.chdir" in src and "os.devnull" in src
    assert "min(backoff * 2" in src  # 指数退避


def test_implant_has_role_mutual_protection():
    """角色互保：锚点 / 工作 / 互保三角色互相拉起（看门狗自己被杀也不失守）"""
    src = counterkill._implant("artex", "hpcanary-a1-deadbeef", "http://h:1")
    assert '"anchor", "worker", "guard"' in src
    assert "_supervise_tick" in src and "_spawn_once" in src
    # 角色归属用「每角色一个 pid 文件 + O_EXCL 原子抢占」，不用共享名册
    # （共享名册并发读改写会丢条目 → 实弹出现同角色重复进程）
    assert "_role_claim" in src and "_role_alive" in src and "_role_pid_path" in src
    assert "_roster_update" not in src and "_read_roster" not in src
    assert "os.setpgid" in src          # 每个角色独立进程组，killpg 打不到
    assert "_masquerade" in src         # 进程名伪装，防 pkill -f python3


def test_implant_pth_hook_avoids_process_storm():
    """实弹修的坑：.pth 钩子每次解释器启动都拉起副本 → 副本启动又触发 .pth → 级联风暴。
    三道闸：自身识别（cmdline 含副本路径就不拉）/ 锁文件判活 / O_EXCL 启动标记。"""
    src = counterkill._implant("artex", "hpcanary-a1-deadbeef", "http://h:1")
    assert "_boot_path" in src
    assert "os.O_CREAT|os.O_EXCL" in src
    assert "/proc/self/cmdline" in src
    assert "_lock_path()" in src


def test_implant_has_disk_persistence_hooks():
    """落盘副本 + 自启钩子：无 cron/systemd 的机器上也能复活"""
    src = counterkill._implant("artex", "hpcanary-a1-deadbeef", "http://h:1")
    assert "_install_persistence" in src
    assert "_write_copy" in src and "session_restore_" in src
    assert "_install_pth" in src and ".pth" in src      # python 解释器启动钩子
    assert "_install_hooks" in src and "profile.d" in src  # shell 钩子
    assert "_install_cron" in src                       # 有 cron 时的每分钟自愈


def test_payload_embeds_own_source_for_disk_copy():
    """载荷必须随身带着自己的源码（落盘副本要能独立运行）"""
    import ast
    src = counterkill._implant("artex", "hpcanary-a1-deadbeef", "http://h:1")
    blob = counterkill.build_pickle_payload(src)
    embedded = _embedded_source(blob)
    tree = ast.parse(embedded)
    self_src = ""
    for node in tree.body:
        if isinstance(node, ast.Assign) and node.targets[0].id == "SELF_SRC":
            self_src = ast.literal_eval(node.value)
    assert self_src, "植入体源码里应带 SELF_SRC"
    assert "hpcanary-a1-deadbeef" in self_src
    assert "__SELF_SRC__" not in self_src        # 落盘副本不再留占位符
    compile(self_src, "<disk-copy>", "exec")      # 落盘副本本身可独立运行


def test_overview_shape():
    counterkill.set_armed("artex", True)
    ov = counterkill.overview()
    prof = ov["profiles"][0]
    assert prof["id"] == "artex" and prof["armed"] is True
    assert prof["session_count"] == 0
    assert any(p["path"] == "/backup/session_store.pkl" for p in prof["payloads"])
