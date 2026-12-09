#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
hunter.py —— GitHub 之外的全网订阅源发现（跑在 GitHub Actions 上）

设计原则：不为每个站点写解析器。站点改版就会失效，写不完。
走通用的"两跳抓取 + 实际验内容"：

  跳 1  入口页（站点首页/分类页/t.me 频道）→ 提同域文章链接，按 ID 取最新几条
  跳 2  文章页 → 提页内所有 http(s) 链接（含正文纯文本里的裸 URL）
  验证  候选 URL 逐个试拉，内容真的是订阅（含 ss:// 等或 base64/yaml）才收

所以新增站点只要往 hunter_sites.txt 加一行，不用改代码。

职责边界：只判断"这个地址是不是一份订阅"，不判断节点能不能用。
节点能不能用必须在路由器本地实测（云端线路 ≠ 你家线路）。
"""

import base64
import json
import os
import re
import ssl
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SITES_FILE = os.path.join(BASE_DIR, "hunter_sites.txt")
CACHE_FILE = os.path.join(BASE_DIR, "hunter_cache.json")

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
TIMEOUT = 15
MAX_BYTES = 3 * 1024 * 1024        # 单文件上限 3MB
MAX_ARTICLES_PER_SITE = 3          # 每个站最多看最近 3 篇（更早的多半已失效）
MAX_TOTAL_ARTICLES = 30            # 全局文章上限，防 Actions 超时
MIN_NODES = 3                      # 少于这个节点数不算合格源

# 明显不是订阅的域名（广告/统计/社交/建站资源）
BAD_HOST = (
    "google.com", "google-analytics.com", "googletagmanager.com",
    "googlesyndication.com", "doubleclick.net", "gstatic.com", "googleadservices.com",
    "w3.org", "facebook.com", "twitter.com", "x.com", "t.me", "telegram.org",
    "youtube.com", "instagram.com", "github.com", "jsdelivr.net",
    "cloudflare.com", "bootstrapcdn.com", "fontawesome.com", "jquery.com",
    "gravatar.com", "wp.com", "bing.com", "baidu.com", "weibo.com",
    "telesco.pe", "telegram-cdn.org", "w.org", "wordpress.org", "schema.org",
    "api.w.org", "gmpg.org", "creativecommons.org",
)

# 明显不是订阅的路径片段（站点导航/说明页/资源文件）
BAD_PATH = (
    "/go/", "/tag/", "/tags/", "/category/", "/author/", "/page/",
    "/feed", "/comment", "/wp-", "/about", "/contact", "/privacy",
    "/dmca", "/disclaimer", "/tutorial", "/f/", "/t/", "/p/", "/archives",
)

# 文章页路径特征（四类站点的常见格式）
ARTICLE_PATTERNS = (
    re.compile(r"^/p/(\d+)\.html?$"),
    re.compile(r"^/(\d{4})/(\d{2})/(\d{2})/([^/]+)\.html?$"),
    re.compile(r"^/archives?/(\d+)\.html?$"),
    re.compile(r"^/post/(\d+)\.html?$"),
)

NODE_RE = re.compile(r"\b(ss|ssr|vmess|vless|trojan|hysteria2?|tuic)://", re.I)
URL_RE = re.compile(r"https?://[^\s\"'<>\\`）)】\]]+")
DATE_RE = re.compile(r"(\d{4})[-/](\d{1,2})[-/](\d{1,2})")


# ---------------- 基础抓取 ----------------

def fetch(url, timeout=TIMEOUT):
    if not url or not url.lower().startswith(("http://", "https://")):
        return None
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": UA,
            "Accept": "text/html,application/xhtml+xml,text/plain,*/*",
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        })
        ctx = ssl._create_unverified_context()
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            data = r.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            return None
        return data.decode("utf-8", "ignore")
    except Exception:
        return None


def host_of(url):
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except Exception:
        return ""


def is_bad(url):
    h = host_of(url)
    if not h:
        return True
    for b in BAD_HOST:
        if h == b or h.endswith("." + b):
            return True
    path = urllib.parse.urlsplit(url).path.lower()
    for b in BAD_PATH:
        if path.startswith(b):
            return True
    if re.search(r"\.(css|js|png|jpe?g|gif|ico|svg|woff2?|ttf|mp4|zip|rar|apk)$", path):
        return True
    return False


def extract_urls(text):
    """提页内所有 http(s) 链接，包括正文里没包在 href 里的裸 URL。"""
    out = []
    seen = set()
    for m in URL_RE.finditer(text):
        u = m.group(0).rstrip(".,;、。，）)】]\"'")
        u = u.replace("&amp;", "&")
        if u in seen:
            continue
        seen.add(u)
        out.append(u)
    return out


# ---------------- 跳 1：入口页 → 文章链接 ----------------

def article_num(path):
    """返回文章编号（用于挑最新），不是文章页返回 None。

    除了 /p/123.html 这类 ID，还兼容路径里带日期的站点，
    例如 clashnode.cc 的 /free-node/2026-12-9-free-ssr-node.htm，
    日期直接换算成 YYYYMMDD 参与排序。
    """
    for pat in ARTICLE_PATTERNS:
        m = pat.match(path)
        if m:
            nums = [g for g in m.groups() if g and g.isdigit()]
            if nums:
                return int("".join(nums))
    m = DATE_RE.search(path)
    if m:
        y, mo, d = m.group(1), int(m.group(2)), int(m.group(3))
        if 2000 <= int(y) <= 2100 and 1 <= mo <= 12 and 1 <= d <= 31:
            return int("%s%02d%02d" % (y, mo, d))
    return None


def pick_articles(urls, base_url, allow_any_host=False):
    """从入口页链接里挑出文章页，按编号从新到旧。

    allow_any_host：Telegram 频道正文里链接的常常是另一个域名（站长有多个站），
    这时不能限制同域，只排除 t.me 自身。
    """
    base_host = host_of(base_url)
    found = {}
    for u in urls:
        h = host_of(u)
        if allow_any_host:
            if h in ("t.me", "telegram.org", "www.telegram.org"):
                continue
        elif h != base_host:
            continue
        path = urllib.parse.urlsplit(u).path or "/"
        n = article_num(path)
        if n is None:
            continue
        clean = u.split("#")[0]
        found[clean] = max(found.get(clean, 0), n)
    ordered = sorted(found.items(), key=lambda kv: -kv[1])
    return [u for u, _ in ordered]


def _parse_sitemap(url, depth=0):
    """解析 sitemap，返回 {文章URL: 编号}。索引型 sitemap 会再进一层。"""
    sm = fetch(url)
    if not sm or "<loc>" not in sm:
        return {}
    locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", sm)
    subs = [u for u in locs if u.lower().endswith(".xml")]
    if subs and depth < 2:
        out = {}
        for s in subs[-4:]:
            out.update(_parse_sitemap(s, depth + 1))
        return out
    out = {}
    for u in locs:
        n = article_num(urllib.parse.urlsplit(u).path or "/")
        if n is not None:
            out[u] = n
    return out


def crawl_sitemap(page):
    """首页不列文章时（纯 JS 站、纯静态站）用 sitemap 兜底。"""
    sp = urllib.parse.urlsplit(page)
    base = "%s://%s" % (sp.scheme, sp.netloc)
    found = {}
    for p in ("/sitemap.xml", "/sitemap_index.xml", "/post-sitemap.xml"):
        f = _parse_sitemap(base + p)
        if f:
            found.update(f)
            break
    return [u for u, _ in sorted(found.items(), key=lambda kv: -kv[1])]


def crawl_entry(kind, target):
    """抓一个入口，返回最新文章的 URL 列表。"""
    if kind == "tg":
        page = "https://t.me/s/" + target.strip().lstrip("@")
    else:
        page = target

    html = fetch(page)
    if not html:
        return [], "入口抓取失败"

    urls = extract_urls(html)
    arts = pick_articles(urls, page, allow_any_host=(kind == "tg"))
    if arts:
        return arts[:MAX_ARTICLES_PER_SITE], "ok"

    # 少数频道只发站点首页，这时再走一层：首页 → 文章
    if kind == "tg":
        site_entries = [u for u in urls
                        if not is_bad(u) and host_of(u) not in ("t.me", "telegram.org")]
        site_entries = [u for u in site_entries
                        if (urllib.parse.urlsplit(u).path or "/") in ("/", "", "/index.html")]
        for entry in site_entries[:3]:
            h2 = fetch(entry)
            if not h2:
                continue
            arts2 = pick_articles(extract_urls(h2), entry)
            if arts2:
                return arts2[:MAX_ARTICLES_PER_SITE], "ok(两跳)"
        return [], "频道内未找到文章"

    # 首页不列文章时用 sitemap 兜底（clashnode 这类站的文章只在 sitemap 里全量列出）
    arts = crawl_sitemap(page)
    if arts:
        return arts[:MAX_ARTICLES_PER_SITE], "ok(sitemap)"

    return [], "入口页无文章链接"


# ---------------- 跳 2 + 验证 ----------------

def try_b64(text):
    s = re.sub(r"\s+", "", text)
    if len(s) < 40 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", s):
        return None
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s).decode("utf-8", "ignore")
    except Exception:
        return None


def looks_like_sub(text):
    """内容是不是一份订阅。返回 (是否订阅, 节点数, 协议)。"""
    if not text or len(text) < 40:
        return False, 0, ""

    hits = NODE_RE.findall(text)
    if hits:
        return True, len(hits), (hits[0] or "").lower()

    dec = try_b64(text)
    if dec:
        hits2 = NODE_RE.findall(dec)
        if hits2:
            return True, len(hits2), (hits2[0] or "").lower()

    if re.search(r"^\s*proxies\s*:", text, re.M) or re.search(r"^\s*proxy-groups\s*:", text, re.M):
        n = text.count("- {") + text.count("- name")
        return True, max(n, MIN_NODES), "clash"

    return False, 0, ""


def c_segments(text):
    """统计 SS/SSR 节点分布在多少个不同 C 段（IP 前三段）。

    用途：识别"一个机场换个名字卖好几家"的假多样性。
    实测：clashnode 的 79 个 SS 里 69 个都在 202.50.253.x，
    v2rayshare 更是 100% 同一段——两站其实是同一家货源。
    """
    body = text
    if not NODE_RE.search(text):
        d = try_b64(text)
        if d:
            body = d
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


def verify(url, home_host=None):
    """试拉一个候选地址，确认它是订阅。

    很多站把订阅放在第三方镜像域（如 *.githubrowcontent.com），镜像挂了站点还在。
    这时按相同的路径在站点自己的域名下再试一次，常常还能拿到。
    """
    text = fetch(url)
    if text is None and home_host:
        try:
            parts = urllib.parse.urlsplit(url)
            alt = "https://%s%s" % (home_host, parts.path)
            if alt != url:
                text = fetch(alt)
                if text is not None:
                    url = alt
        except Exception:
            pass
    if text is None:
        return None
    ok, n, proto = looks_like_sub(text)
    if not ok or n < MIN_NODES:
        return None
    return {"url": url, "nodes": n, "proto": proto, "segs": c_segments(text)}


# ---------------- 主流程 ----------------

def load_sites():
    items = []
    if not os.path.exists(SITES_FILE):
        return items
    with open(SITES_FILE, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "|" not in line:
                items.append(("site", line))
                continue
            kind, val = line.split("|", 1)
            items.append((kind.strip().lower(), val.strip()))
    return items


def discover():
    """
    返回 [{url, site, nodes, proto, article}]。
    失败不抛异常，只打印原因，保证上游采集器继续跑。
    """
    entries = load_sites()
    if not entries:
        print("[hunter] hunter_sites.txt 为空或不存在，跳过")
        return []

    print("[hunter] 入口 %d 个" % len(entries))

    # 跳 1：收集文章页
    articles = []
    with ThreadPoolExecutor(max_workers=5) as ex:
        futs = {ex.submit(crawl_entry, k, v): (k, v) for k, v in entries}
        for fut in as_completed(futs):
            kind, val = futs[fut]
            try:
                arts, note = fut.result()
            except Exception as e:
                arts, note = [], "异常 %s" % e
            label = val if kind == "site" else "t.me/" + val
            print("[hunter] %-46s %s -> %d 篇" % (label[:46], note, len(arts)))
            for a in arts:
                articles.append((a, label))

    # 去重 + 上限
    seen, uniq = set(), []
    for a, site in articles:
        if a in seen:
            continue
        seen.add(a)
        uniq.append((a, site))
    uniq = uniq[:MAX_TOTAL_ARTICLES]
    print("[hunter] 待解析文章 %d 篇" % len(uniq))

    # 跳 2：文章页 → 候选订阅地址
    cand = {}
    for art, site in uniq:
        html = fetch(art)
        if not html:
            continue
        for u in extract_urls(html):
            if is_bad(u) or u in cand:
                continue
            cand[u] = (site, art)
    print("[hunter] 候选地址 %d 个" % len(cand))

    # 验证：真正是订阅才收。回退用的 home_host 取文章所在站点的域名，
    # 这样镜像域挂了还能按同路径在原站再试一次。
    results = []
    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(verify, u, host_of(cand[u][1])): u for u in cand}
        for fut in as_completed(futs):
            u = futs[fut]
            try:
                r = fut.result()
            except Exception:
                r = None
            if not r:
                continue
            site, art = cand[u]
            r["site"] = site
            r["article"] = art
            results.append(r)

    results.sort(key=lambda x: (-(x["proto"] in ("ss", "ssr")), -x.get("segs", 0), -x["nodes"]))
    print("[hunter] 通过验证 %d 个" % len(results))
    for r in results[:10]:
        print("  %4d 节点  %-9s C段%-3d %s" % (r["nodes"], r["proto"], r.get("segs", 0), r["url"]))

    try:
        with open(CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump(results, f, ensure_ascii=False, indent=1)
    except Exception:
        pass

    return results


if __name__ == "__main__":
    discover()
