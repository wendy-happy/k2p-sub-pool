#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
云端订阅源收集器 —— 运行在 GitHub Actions 上。

职责边界（重要）：
  只做"粗筛"：地址能否拉到、内容是否像订阅、节点数是否达标。
  不做"质量判断"：节点能否真正代理上网，交给 K2P 上的
  k2p_autoswitch.sh probe_node 用真实 Xray 实例验证。

输出：
  sub_pool.txt  —— 候选订阅地址清单，一行一个，按实测拉取情况排序。
                  这个文件 push 回仓库，K2P 经 raw.githubusercontent.com 直连拉取。
"""

import base64
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

# 85LA 全网测速源动态发现（2026-12-08）
try:
    import la85
except Exception:
    la85 = None

# 全网订阅源发现：GitHub 之外的日更站 / TG 频道（2026-12-09）
try:
    import hunter
except Exception:
    hunter = None

PROTO_RE = re.compile(r"\b(ss|ssr|vmess|vless|trojan|hysteria2?|tuic)://", re.I)

# ---------- 可调参数 ----------
MIN_NODES = 5          # 一个源最少要有几个节点才算合格
MAX_NODES = 500        # 节点数上限：超过的源不进池（K2P 128MB RAM 扛不住超大订阅）
MAX_BYTES = 2 * 1024 * 1024  # 源文件大小上限 2MB
MAX_POOL = 30          # 输出的候选池最多保留多少个地址
MAX_PER_SOURCE = 2     # 同一个源最多占几条，避免一个站塞满整个池子
FETCH_TIMEOUT = 20     # 单个源拉取超时（秒）
SEARCH_PAGES = 3       # GitHub 仓库搜索页数（每页 10 条）
UA = "v2rayN/6.0"

# GitHub token：Actions 里用 secrets.GITHUB_TOKEN，本地运行可留空（有速率限制）
TOKEN = os.environ.get("GITHUB_TOKEN", "")

# 种子清单：千问已实测能拉到的 6 条为"核心池"，
# 其余为 GitHub 上常见的免费节点聚合仓库（作为候选观察池）。
SEEDS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "seeds.txt")
OUTPUT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sub_pool.txt")

# GitHub 搜索关键词（找仓库，不找订阅本身）
SEARCH_QUERIES = [
    "free proxy nodes",
    "免费节点 subscribe",
    "clash free nodes",
    "v2ray free",
]

# 已知会触发 Padavan 插件 dlink.lua:53 崩溃的仓库关键字，直接拉黑
BLACKLIST = ["ermaozi"]


def gh_auth_headers():
    h = {"User-Agent": UA, "Accept": "application/vnd.github+json"}
    if TOKEN:
        h["Authorization"] = "Bearer " + TOKEN
    return h


def fetch_text(url, timeout=FETCH_TIMEOUT):
    """拉取 URL 文本，失败返回 None。"""
    if not url or not url.startswith(("http://", "https://")):
        return None
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read(MAX_BYTES + 1)  # 多读 1 字节用于判断是否超限
        if len(data) > MAX_BYTES:
            return None
        return data.decode("utf-8", "ignore")
    except Exception:
        return None


def decode_maybe_base64(text):
    """订阅内容可能是 base64，尝试解码；失败则原样返回。"""
    t = re.sub(r"\s+", "", text)
    # 去掉 URL-safe 差异并补 padding
    pad = "=" * (-len(t) % 4)
    try:
        raw = base64.b64decode(t + pad, validate=False)
        decoded = raw.decode("utf-8", "ignore")
        # 解码后若包含可读节点特征，则认为解码成功
        if re.search(r"(ss|ssr|vmess|vless|trojan|hysteria2?)://", decoded):
            return decoded
    except Exception:
        pass
    return text


def count_nodes(text):
    """统计文本里的节点条数。"""
    body = decode_maybe_base64(text)
    # 匹配常见节点协议头
    hits = re.findall(r"(?:ss|ssr|vmess|vless|trojan|hysteria2?)://", body)
    n = len(hits)
    # Clash YAML 里的 proxies: 后面跟 - {name:...} 或 - name:
    if n == 0 and re.search(r"proxies\s*:", body):
        n = len(re.findall(r"^\s*-\s*(?:\{|name\s*:)", body, re.M))
    return n


def looks_like_sub(text):
    """粗筛：内容是否像一份订阅。"""
    if not text or len(text) < 64:
        return False
    n = count_nodes(text)
    return MIN_NODES <= n <= MAX_NODES


def proto_of(text):
    """识别源里第一个节点的协议。K2P 只能用 ss/ssr，排序时优先。"""
    body = decode_maybe_base64(text)
    m = PROTO_RE.search(body)
    return (m.group(1) or "").lower() if m else ""


def source_key(url):
    """同一个来源的身份。GitHub 用 owner/repo（否则所有 raw 链接会并成一条），
    其它站点用主域。用于同源配额，防止一个站占满池子。"""
    m = re.search(r"(?:raw\.)?githubusercontent\.com/([^/]+/[^/]+)", url)
    if m:
        return "gh:" + m.group(1).lower()
    m = re.search(r"github\.com/([^/]+/[^/]+)", url)
    if m:
        return "gh:" + m.group(1).lower()
    m = re.search(r"qilan\.de/api/subscription/([a-f0-9]{16,})", url)
    if m:
        return "85la:" + m.group(1)[:16]
    h = urllib.parse.urlsplit(url).hostname or url
    parts = h.split(".")
    return "dom:" + (".".join(parts[-2:]) if len(parts) >= 2 else h)


def ss_c_segments(text):
    """统计 SS/SSR 节点分布在多少个不同 C 段。

    免费源最常见的问题是"同一个机场换十几个域名卖"：按 C 段统计才能看出
    真实多样性。全挤在 202.50.253.x 的源即使有 255 个节点，也只有一家供应商。
    """
    body = decode_maybe_base64(text)
    segs = set()
    for line in body.splitlines():
        line = line.strip()
        if not line.startswith(("ss://", "ssr://")):
            continue
        b = line[5:].split("#")[0] if line.startswith("ss://") else line[6:].split("#")[0]
        try:
            if "@" in b:
                hp = b.split("@", 1)[1]
            else:
                hp = base64.b64decode(b + "=" * (-len(b) % 4)).decode("utf-8", "ignore").split("@")[1]
            host = re.split(r"[/?]", hp)[0].rsplit(":", 1)[0]
            if re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
                segs.add(".".join(host.split(".")[:3]))
        except Exception:
            continue
    return len(segs)


def check_one(url):
    """返回 (url, ok, node_count, note, proto, c_segments)。"""
    # README / 说明页不是订阅，即使里面含有节点示例链接也要排除
    if re.search(r"(README|readme|\.md|\.html?|\.rst)$", url, re.I):
        return (url, False, 0, "说明文档，非订阅文件", "", 0)
    text = fetch_text(url)
    if text is None:
        return (url, False, 0, "拉取失败", "", 0)
    proto = proto_of(text)
    n = count_nodes(text)
    segs = ss_c_segments(text)
    if n > MAX_NODES:
        return (url, False, n, "节点数超上限(%d>%d)，会撑爆 K2P 内存" % (n, MAX_NODES), proto, segs)
    if not looks_like_sub(text):
        return (url, False, n, "节点数不足或格式不符", proto, segs)
    return (url, True, n, "ok", proto, segs)


def load_seeds():
    seeds = []
    if not os.path.exists(SEEDS_FILE):
        return seeds
    with open(SEEDS_FILE, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if any(b.lower() in line.lower() for b in BLACKLIST):
                continue
            seeds.append(line)
    return seeds


def github_api(path, params=None):
    """调用 GitHub API，返回 dict/list，失败返回 None。"""
    url = "https://api.github.com" + path
    if params:
        url += "?" + urllib.parse.urlencode(params)
    try:
        req = urllib.request.Request(url, headers=gh_auth_headers())
        with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as resp:
            return json.loads(resp.read().decode("utf-8", "ignore"))
    except Exception:
        return None


def discover_from_github():
    """
    通过 GitHub 搜索 API 找候选仓库，再从仓库 README / 根目录里
    提取 raw 订阅链接，以 raw 直连地址做粗筛。
    注意：这一步只产出"候选"，不保证质量。
    """
    found = set()
    repos = []
    for q in SEARCH_QUERIES:
        for page in range(1, SEARCH_PAGES + 1):
            data = github_api("/search/repositories", {
                "q": q, "sort": "updated", "order": "desc",
                "per_page": 10, "page": page,
            })
            if not data or "items" not in data:
                break
            for item in data["items"]:
                full = item.get("full_name", "")
                if any(b.lower() in full.lower() for b in BLACKLIST):
                    continue
                repos.append((full, item.get("default_branch", "main")))
            if len(data["items"]) < 10:
                break

    # 去重，限制总量，避免 API 调用过多
    seen = set()
    repos = [r for r in repos if not (r[0] in seen or seen.add(r[0]))][:20]

    def extract_from_repo(full, branch):
        """从仓库 README 和根目录文件里找可疑订阅链接。"""
        candidates = set()
        # 1) 读 README，抽 raw.githubusercontent.com 链接
        for readme_name in ("README.md", "readme.md", "README.rst"):
            txt = fetch_text(
                "https://raw.githubusercontent.com/%s/%s/%s" % (full, branch, readme_name),
                timeout=12,
            )
            if txt:
                for m in re.findall(r"https://raw\.githubusercontent\.com/[^\s\)\"\'`]+", txt):
                    if re.search(r"\.(txt|yaml|yml|json|conf|base64)\b", m):
                        candidates.add(m.rstrip(".,;"))
        # 2) 读仓库根目录文件列表，挑常见订阅文件名
        tree = github_api("/repos/%s/contents/" % full)
        if isinstance(tree, list):
            for f in tree:
                name = f.get("name", "")
                dl = f.get("download_url")
                if dl and re.search(r"(sub|node|free|proxy|clash|v2ray|pool).*\.(txt|yaml|yml|json|conf)$", name, re.I):
                    candidates.add(dl)
        # 直接用 raw 直连（2026-12-06 实测：ghfast 镜像已失效，raw 可达）
        mirrored = set()
        for c in candidates:
            if "raw.githubusercontent.com" in c:
                mirrored.add(c)
        return mirrored

    with ThreadPoolExecutor(max_workers=5) as ex:
        futs = [ex.submit(extract_from_repo, full, branch) for full, branch in repos]
        for fut in as_completed(futs):
            try:
                found |= fut.result()
            except Exception:
                pass
    return found


def main():
    print("[collect] 云端订阅源收集器启动")

    # 1) 种子清单
    seeds = load_seeds()
    print("[collect] 种子地址 %d 条" % len(seeds))

    # 2) GitHub 发现候选（失败不影响核心池，仅记日志）
    discovered = discover_from_github()
    print("[collect] GitHub 发现候选 %d 条%s" % (
        len(discovered),
        "" if discovered else "（可能是 API 速率限制或搜索无结果，核心池不受影响）",
    ))

    # 2b) 全网 hunter：GitHub 之外的日更站 / TG 频道 / sitemap 站
    hunter_hits = {}
    if hunter:
        try:
            for h in hunter.discover():
                hunter_hits[h["url"]] = h
        except Exception as e:
            print("[collect] hunter 异常：%s" % e)
    print("[collect] hunter 命中 %d 条（已验证是订阅，无需重新粗筛）" % len(hunter_hits))

    # 合并去重；种子优先（已验证核心池排前面）
    la85_subs = la85.discover() if la85 else []
    all_urls = []
    seen = set()
    for u in seeds + sorted(discovered) + la85_subs + list(hunter_hits):
        if u in seen:
            continue
        seen.add(u)
        all_urls.append(u)

    # 3) 并发粗筛。hunter 已经验过内容，直接采信，省一轮拉取
    results = [(u, True, h["nodes"], "hunter:%s" % str(h.get("site", ""))[:40],
                h.get("proto", ""), h.get("segs", 0))
               for u, h in hunter_hits.items()]
    todo = [u for u in all_urls if u not in hunter_hits]
    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(check_one, u): u for u in todo}
        for fut in as_completed(futs):
            try:
                results.append(fut.result())
            except Exception:
                pass

    ok = [(u, n, p, s) for u, passed, n, note, p, s in results if passed]
    # 排序：SS/SSR 优先（K2P 只吃这两种），再看 C 段多样性（防同一机场伪装多源），
    # 最后看节点数。否则 vmess 源动辄几百节点，会把真正能用的 SS 源挤出池子。
    ok.sort(key=lambda x: (x[2] in ("ss", "ssr"), x[3], x[1]), reverse=True)

    # 同源配额：单个源最多 MAX_PER_SOURCE 条
    picked, per = [], {}
    for u, n, p, s in ok:
        k = source_key(u)
        if per.get(k, 0) >= MAX_PER_SOURCE:
            continue
        per[k] = per.get(k, 0) + 1
        picked.append((u, n, p, s))
        if len(picked) >= MAX_POOL:
            break
    ok = picked

    # 4) 写输出。
    # 关键：若本次一个合格源都没有，绝不覆盖上一版池子，避免把 K2P 的池清空。
    if not ok:
        print("[collect] 警告：本次无合格源，保留上一版池子不动")
        if not os.path.exists(OUTPUT_FILE):
            # 连旧文件都没有，写一个仅含注释的空池，保证文件始终存在
            with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
                f.write("# 云端粗筛候选订阅池 —— 暂无合格源\n")
        return

    content = "# 云端粗筛候选订阅池 —— 由 GitHub Actions 自动生成，请勿手动编辑\n"
    content += "# 生成时间见 commit 历史。真实可用性由 K2P 侧 probe_node 验证。\n"
    content += "# 排序：SS/SSR 优先，其次看 C 段多样性，最后看节点数；同一来源最多 %d 条。\n" % MAX_PER_SOURCE
    for u, n, p, s in ok:
        content += u + "\n"

    # 先把上一版存为 .bak，再写新版
    if os.path.exists(OUTPUT_FILE):
        with open(OUTPUT_FILE, "r", encoding="utf-8") as src, \
             open(OUTPUT_FILE + ".bak", "w", encoding="utf-8") as dst:
            dst.write(src.read())
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        f.write(content)

    print("[collect] 粗筛通过 %d 条，已写入 %s" % (len(ok), OUTPUT_FILE))
    for u, n, p, s in ok[:12]:
        print("  %3d 节点 %-8s C段%-3d %s" % (n, p or "-", s, u))


if __name__ == "__main__":
    main()
