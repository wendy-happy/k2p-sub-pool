#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
source_rank.py —— 免费订阅源「打分 / 分级 / 淘汰」+ 按等级产出节点池

干什么
  1) 拉一遍 sources.txt 里所有订阅源，解析出 ss 节点（只取路由主链路能跑的 SS）
  2) 每个源抽样若干节点，用本地 xray 起 socks 真机实测能不能出网
  3) 按「通了的节点数」给源定级：S/A/B/C/D
  4) 按等级配额把验证通过的节点写进 pool_nodes.txt（高等级源优先、配额更大）
  5) 连续 N 轮 0 通过的源降级并最终移入 retired.txt（淘汰）

为什么在云端跑
  路由器是 MIPS + 124MB 内存，测几百个节点要几小时；GitHub Actions 一次十几分钟就够，
  而且路由 7×24 靠云端补货，不需要用户电脑开机。

用法
  python3 source_rank.py            # 完整跑
  python3 source_rank.py --probe 12 # 每源只测 12 个（调试用）
  python3 source_rank.py --no-probe # 只拉取解析、不测速（快速看源规模）
"""
import argparse, base64, hashlib, json, os, re, shutil, ssl, subprocess, sys, tempfile, time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit, parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCES = os.path.join(HERE, "sources.txt")
STATE = os.path.join(HERE, "sources.json")
RETIRED = os.path.join(HERE, "retired.txt")
POOL_OUT = os.path.join(HERE, "pool_nodes.txt")
SUB_OUT = os.path.join(HERE, "sub_pool_ranked.txt")

UA = "v2rayN/6.0"
GH_MIRROR = "https://gh-proxy.com/"          # 国内直连时用；云端可直接走 raw
CTX = ssl._create_unverified_context()

PER_SOURCE_TEST = 24      # 每源抽样测试数
CONCURRENCY = 32          # 同时测几个
TIMEOUT = 8               # 单节点超时（秒）
GRADE_CUT = [("S", 12), ("A", 7), ("B", 4), ("C", 1), ("D", 0)]
GRADE_QUOTA = {"S": 45, "A": 28, "B": 14, "C": 6, "D": 0}
POOL_MAX = 220
ZERO_STREAK_RETIRE = 4    # 连续几轮 0 通过就淘汰

# 路由固件 Xray 1.4.2 支持的 ss 加密方式
SS_METHODS = {
    "aes-256-gcm", "aes-128-gcm", "chacha20-poly1305", "chacha20-ietf-poly1305",
    "none", "plain",
}

SS_RE = re.compile(r"(?<![A-Za-z0-9])ss://([^\s\"'<>`|]+)")
CLASH_BLOCK = re.compile(r"\n\s*-\s+\{?([^\n]*(?:\n\s{2,}[^\n]*){0,12})")


def log(*a):
    print(*a, flush=True)


# ---------------- 拉取 & 解析 ----------------
def fetch(url, timeout=25):
    for base in ("", GH_MIRROR):
        try:
            req = urllib.request.Request(base + url, headers={"User-Agent": UA})
            d = urllib.request.urlopen(req, timeout=timeout, context=CTX).read()
            if len(d) > 100:
                return d
        except Exception:
            continue
    return None


def b64fix(s):
    s = re.sub(r"\s+", "", s).replace("-", "+").replace("_", "/")
    return s + "=" * (-len(s) % 4)


def maybe_unb64(text):
    s = re.sub(r"\s+", "", text)
    if "://" in text:
        return text
    if re.fullmatch(r"[A-Za-z0-9+/=_\-]+", s or "x"):
        try:
            return base64.b64decode(b64fix(s)).decode("utf-8", "ignore")
        except Exception:
            return text
    return text


def parse_ss(link):
    """ss://xxx -> dict(method,password,host,port,raw)"""
    body = link.split("#")[0]
    body = body.split("?")[0]
    try:
        if "@" in body:                      # SIP002
            head, tail = body.split("@", 1)
            head = head.rstrip("/")
            if ":" not in head:
                head = base64.b64decode(b64fix(head)).decode("utf-8", "ignore")
            if ":" not in head:
                return None
            method, pw = head.split(":", 1)
            host, port = tail.rsplit(":", 1)
        else:                                # 老式：整体 base64
            dec = base64.b64decode(b64fix(body)).decode("utf-8", "ignore")
            if "@" not in dec:
                return None
            head, tail = dec.rsplit("@", 1)
            method, pw = head.split(":", 1)
            host, port = tail.rsplit(":", 1)
        host = host.strip("[]").strip()
        port = int(re.sub(r"\D", "", port) or 0)
        method = method.strip().lower()
        if not host or not (0 < port < 65536):
            return None
        if method not in SS_METHODS:
            return None
        return {"method": method, "password": pw.strip(), "host": host, "port": port,
                "raw": "ss://" + link}
    except Exception:
        return None


def parse_clash_ss(text):
    """clash / v2ray 的 yaml 里 type: ss 的节点"""
    out = []
    for m in CLASH_BLOCK.finditer(text):
        blk = m.group(1)
        if not re.search(r"type\s*:\s*[\"']?ss[\"']?\s*$", blk, re.M):
            continue
        g = lambda k: (re.search(k + r"\s*:\s*[\"']?([^\"'\n,}]+)", blk) or [None, None])[1]
        srv, port, cipher, pw = g("server"), g("port"), g("cipher"), g("password")
        if not (srv and port and cipher and pw):
            continue
        try:
            port = int(re.sub(r"\D", "", port))
        except Exception:
            continue
        cipher = cipher.strip().lower()
        if cipher not in SS_METHODS:
            continue
        out.append({"method": cipher, "password": pw.strip(), "host": srv.strip(" '\""),
                    "port": port, "raw": ""})
    return out


def nodes_of(text):
    ns = [parse_ss(m.group(1)) for m in SS_RE.finditer(text)]
    ns = [n for n in ns if n]
    ns += parse_clash_ss(text)
    seen, out = set(), []
    for n in ns:
        k = (n["host"], n["port"], n["password"])
        if k in seen:
            continue
        seen.add(k)
        out.append(n)
    return out


def sample(nodes, limit):
    """抽样：优先不同 /24 段，同段最多 2 个，避免抽到一家的一堆门牌"""
    bucket, out, cnt = {}, [], {}
    for n in nodes:
        h = n["host"]
        net = ".".join(h.split(".")[:3]) if re.fullmatch(r"[\d\.]+", h) else h
        bucket.setdefault(net, []).append(n)
    keys = list(bucket.keys())
    i = 0
    while len(out) < limit and keys:
        k = keys[i % len(keys)]
        lst = bucket[k]
        if lst and cnt.get(k, 0) < 2:
            out.append(lst.pop(0))
            cnt[k] = cnt.get(k, 0) + 1
        elif not lst:
            keys.remove(k)
            i -= 1
        i += 1
        if i > 10000:
            break
    return out


# ---------------- 实测 ----------------
def find_xray():
    for p in ("xray", "xray.exe", os.path.join(HERE, "xray"), os.path.join(HERE, "xray.exe")):
        if shutil.which(p) or os.path.isfile(p):
            return shutil.which(p) or p
    return None


def build_cfg(nodes, base_port):
    inb, outb, rules = [], [], []
    for i, n in enumerate(nodes):
        lp = base_port + i
        inb.append({"tag": "in%d" % i, "listen": "127.0.0.1", "port": lp,
                    "protocol": "socks", "settings": {"auth": "noauth", "udp": False}})
        outb.append({"tag": "out%d" % i, "protocol": "shadowsocks",
                     "settings": {"servers": [{"address": n["host"], "port": n["port"],
                                               "method": n["method"], "password": n["password"]}]}})
        rules.append({"type": "field", "inboundTag": ["in%d" % i], "outboundTag": "out%d" % i})
    return {"log": {"loglevel": "none"}, "inbounds": inb, "outbounds": outb,
            "routing": {"domainStrategy": "AsIs", "rules": rules}}


def test_batch(xray, nodes, base_port):
    """返回 [(ok, ms, kbps)]，与 nodes 一一对应"""
    res = [(False, 0, 0.0)] * len(nodes)
    if not nodes:
        return res
    cfg = build_cfg(nodes, base_port)
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    proc = subprocess.Popen([xray, "run", "-c", path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(2.5)                      # 等 inbound 起来
        def one(i):
            port = base_port + i
            base_url = "--socks5-hostname=127.0.0.1:%d" % port
            # 第一步：能不能出网（204）
            cmd = ["curl", "-s", "-o", os.devnull, "-m", str(TIMEOUT), base_url,
                   "-w", "%{http_code} %{time_total}",
                   "https://www.gstatic.com/generate_204"]
            try:
                out = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT + 4).stdout.strip()
                code, t = (out.split() + ["0", "0"])[:2]
                if code != "204":
                    return (False, 0, 0.0)
            except Exception:
                return (False, 0, 0.0)
            # 第二步：拉 200KB 量真实速度（204 的响应体是空的，测不出速度）
            kbps = 0.0
            try:
                cmd2 = ["curl", "-s", "-o", os.devnull, "-m", str(TIMEOUT), base_url,
                        "-w", "%{speed_download}",
                        "https://speed.cloudflare.com/__down?bytes=200000"]
                sp = subprocess.run(cmd2, capture_output=True, text=True,
                                    timeout=TIMEOUT + 4).stdout.strip()
                kbps = float(sp) / 1024.0
            except Exception:
                kbps = 0.0
            return (True, int(float(t) * 1000), round(kbps, 1))
        with ThreadPoolExecutor(max_workers=min(CONCURRENCY, len(nodes))) as ex:
            res = list(ex.map(one, range(len(nodes))))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        os.unlink(path)
    return res


# ---------------- 评分 ----------------
def grade_of(passed):
    for g, cut in GRADE_CUT:
        if passed >= cut:
            return g
    return "D"


def load_state():
    if os.path.isfile(STATE):
        try:
            return json.load(open(STATE, encoding="utf-8"))
        except Exception:
            pass
    return {"sources": {}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--probe", type=int, default=PER_SOURCE_TEST)
    ap.add_argument("--no-probe", action="store_true")
    ap.add_argument("--xray", default=None)
    a = ap.parse_args()

    if not os.path.isfile(SOURCES):
        log("找不到 sources.txt")
        return 1
    urls = [l.strip() for l in open(SOURCES, encoding="utf-8") if l.strip() and not l.startswith("#")]
    xray = a.xray or find_xray()
    if not a.no_probe and not xray:
        log("找不到 xray 可执行文件，退回 --no-probe 模式")
        a.no_probe = True

    state = load_state()
    prev = state.get("sources", {})
    rows, pool = [], []

    # 第一阶段：拉取 + 解析 + 抽样
    plan = []
    for u in urls:
        raw = fetch(u)
        if not raw:
            rows.append({"url": u, "status": "FETCH_FAIL", "tested": 0, "passed": 0,
                         "grade": "D", "zero_streak": prev.get(u, {}).get("zero_streak", 0) + 1,
                         "nets": 0, "total": 0})
            continue
        text = maybe_unb64(raw.decode("utf-8", "ignore"))
        nodes = nodes_of(text)
        nets = len({".".join(n["host"].split(".")[:3]) if re.fullmatch(r"[\d\.]+", n["host"]) else n["host"]
                    for n in nodes})
        s = sample(nodes, a.probe)
        plan.append({"url": u, "nodes": nodes, "sample": s, "nets": nets, "total": len(nodes)})
        log("拉取 %-4d 节点 / %-3d 段  抽样 %-2d  %s" % (len(nodes), nets, len(s), u))

    # 第二阶段：实测
    passed_map = {}
    if not a.no_probe:
        allpairs = []
        for p in plan:
            for n in p["sample"]:
                allpairs.append((p["url"], n))
        log("待测 %d 个节点，并发 %d，单批 %d" % (len(allpairs), CONCURRENCY, CONCURRENCY))
        base = 20000
        idx = 0
        while idx < len(allpairs):
            batch = allpairs[idx:idx + CONCURRENCY]
            r = test_batch(xray, [n for _, n in batch], base)
            base += CONCURRENCY
            if base > 40000:
                base = 20000
            for (u, n), (ok, ms, kbps) in zip(batch, r):
                if ok:
                    passed_map.setdefault(u, []).append(
                        dict(n, ms=ms, kbps=round(kbps, 1)))
            idx += CONCURRENCY
            log("  进度 %d/%d  已通过 %d" % (min(idx, len(allpairs)), len(allpairs),
                                            sum(len(v) for v in passed_map.values())))

    # 第三阶段：定级 + 配额
    for p in plan:
        u = p["url"]
        good = passed_map.get(u, [])
        passed = len(good)
        tested = len(p["sample"]) if not a.no_probe else 0
        g = grade_of(passed) if not a.no_probe else "-"
        zs = 0 if passed > 0 else prev.get(u, {}).get("zero_streak", 0) + 1
        rows.append({"url": u, "status": "OK", "tested": tested, "passed": passed,
                     "rate": round(passed / tested, 3) if tested else 0,
                     "grade": g, "zero_streak": zs, "nets": p["nets"], "total": p["total"]})
        good.sort(key=lambda x: (-x["kbps"], x["ms"]))
        pool.append({"url": u, "grade": g, "good": good, "nets": p["nets"]})

    rows.sort(key=lambda r: ({"S": 0, "A": 1, "B": 2, "C": 3, "D": 4, "-": 5}.get(r["grade"], 9),
                             -r["passed"], -r["nets"]))

    # 第四阶段：按等级配额汇总节点池
    lines, seen = [], set()
    acct_cnt = {}
    if not a.no_probe:
        for g in ("S", "A", "B", "C"):
            quota_left = POOL_MAX - len(lines)
            if quota_left <= 0:
                break
            for item in pool:
                if item["grade"] != g:
                    continue
                take = min(GRADE_QUOTA[g], quota_left, len(item["good"]))
                for n in item["good"][:take]:
                    key = (n["host"], n["port"], n["password"])
                    if key in seen or not n.get("raw"):
                        continue
                    # 同一账号（同密码）最多进 3 个：否则池子又变成"一家机场的很多门牌"
                    ak = (n["method"], n["password"])
                    if acct_cnt.get(ak, 0) >= 3:
                        continue
                    acct_cnt[ak] = acct_cnt.get(ak, 0) + 1
                    seen.add(key)
                    sid = hashlib.md5(item["url"].encode()).hexdigest()[:8]
                    lines.append("%s|%sK|%sms|src=%s" % (n["raw"], int(n["kbps"]), n["ms"], sid))
                    quota_left -= 1
                    if quota_left <= 0:
                        break

    # 第五阶段：落盘
    with open(POOL_OUT, "w", encoding="utf-8") as f:
        f.write("# pool_nodes.txt —— 由 source_rank.py 自动生成，勿手改\n")
        f.write("# 格式：ss://...|实测速度K|延迟ms|src=源指纹；按源等级 S>A>B>C 排序\n")
        for l in lines:
            f.write(l + "\n")

    with open(SUB_OUT, "w", encoding="utf-8") as f:
        f.write("# sub_pool_ranked.txt —— 按源等级排序的订阅地址（高等级优先，D 级不列）\n")
        for r in rows:
            if r.get("grade") in ("S", "A", "B", "C"):
                f.write(r["url"] + "\n")

    retired = set()
    if os.path.isfile(RETIRED):
        retired = {l.strip() for l in open(RETIRED, encoding="utf-8") if l.strip()}
    for r in rows:
        if r["zero_streak"] >= ZERO_STREAK_RETIRE and r["grade"] in ("D", "-"):
            retired.add(r["url"])
    with open(RETIRED, "w", encoding="utf-8") as f:
        for u in sorted(retired):
            f.write(u + "\n")

    state["sources"] = {r["url"]: {k: r[k] for k in ("grade", "passed", "tested", "nets",
                                                      "total", "zero_streak", "status")}
                        for r in rows}
    state["updated"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    json.dump(state, open(STATE, "w", encoding="utf-8"), ensure_ascii=False, indent=1)

    log("\n==== 源评级 ====")
    log("%-3s %-6s %-6s %-5s %-5s %-4s %s" % ("等级", "通过", "测试", "段数", "总节点", "零连", "源"))
    for r in rows:
        log("%-3s %-6d %-6d %-5d %-5d %-4d %s" % (r["grade"], r["passed"], r["tested"],
                                                  r["nets"], r["total"], r["zero_streak"], r["url"][:64]))
    log("\n节点池 %d 条 → %s" % (len(lines), POOL_OUT))
    log("退役源 %d 个 → %s" % (len(retired), RETIRED))
    return 0


if __name__ == "__main__":
    sys.exit(main())
