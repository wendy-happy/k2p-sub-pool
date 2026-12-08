#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
85LA 全网测速源动态发现模块（2026-12-08）

被 collect.py 导入调用。职责：从 85LA 每日《免费节点每日更新》文章里
自动发现「Shadowsocks 订阅地址」对应的 qilan.de 纯 SS 测速订阅。

站点规律（已验证历史 6 期全部命中，12/2~12/7）：
  - 首页列出文章，每天一篇，文章 ID 递增
  - 每篇固定 7 条 qilan.de/api/subscription/<64位hash>
  - 第 3 条「Shadowsocks 订阅地址」后面紧跟的就是纯 SS 订阅
  - 历史各期 URL 长期有效（实测全部 HTTP 200，节点 15~57 个）
  - v2rayN UA 会 403，必须用浏览器 UA；RSS/feed 也 403，只能抓首页

每次运行抓最新 2 期（新旧各占一，保证过渡期不丢节点），缓存用于限流兜底。
"""

import html as html_mod
import os
import re
import ssl
import urllib.request

LA85_ENABLED = True
LA85_HOME = "https://www.85la.com/"
LA85_BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                   "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36")
LA85_MAX_PAGES = 7
LA85_KEEP = 2            # 最多返回最近 2 期，避免同源堆砌
LA85_SS_LABEL = "Shadowsocks 订阅地址"
LA85_CACHE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "85la_subs.cache")


def _fetch(url, timeout=15):
    """浏览器 UA 抓页面；85LA 对 v2rayN UA 返回 403，且部分环境证书链握手失败。"""
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": LA85_BROWSER_UA,
            "Accept": "text/html,application/xhtml+xml",
        })
        ctx = ssl._create_unverified_context()
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.read(2 * 1024 * 1024).decode("utf-8", "ignore")
    except Exception:
        return None


def load_cache():
    out = []
    if not os.path.exists(LA85_CACHE):
        return out
    try:
        with open(LA85_CACHE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    out.append(line)
    except Exception:
        pass
    return out


def save_cache(subs):
    try:
        with open(LA85_CACHE, "w", encoding="utf-8") as f:
            f.write("# 85LA 动态发现的 SS 测速订阅缓存 —— 自动生成，勿手改\n")
            f.write("# 首页抓取失败（限流/网络）时用此缓存兜底，避免池子被清空。\n")
            for u in subs:
                f.write(u + "\n")
    except Exception:
        pass


def discover():
    """返回最近 LA85_KEEP 期 SS 订阅 URL 列表；失败返回缓存。"""
    if not LA85_ENABLED:
        return []
    home = _fetch(LA85_HOME)
    if not home:
        cached = load_cache()
        print("[85LA] 首页抓取失败（可能被限流），用缓存兜底 %d 条" % len(cached))
        return cached[:LA85_KEEP]

    ids = set()
    for m in re.finditer(r'href="https?://www\.85la\.com/(\d+)\.html"[^>]*>([^<]{0,160})', home):
        if "免费节点" in m.group(2) or "节点每日更新" in m.group(2):
            ids.add(int(m.group(1)))
    if not ids:
        for aid in re.findall(r'https?://www\.85la\.com/(\d+)\.html', home):
            ids.add(int(aid))
    pages = sorted(ids, reverse=True)[:LA85_MAX_PAGES]

    subs = []
    for aid in pages:
        art = _fetch("https://www.85la.com/%d.html" % aid)
        if not art:
            continue
        art = html_mod.unescape(art)
        i = art.find(LA85_SS_LABEL)
        if i < 0:
            continue
        m = re.search(r"https://www\.qilan\.de/api/subscription/([a-f0-9]{32,})",
                      art[i:i + 1200])
        if m:
            url = "https://www.qilan.de/api/subscription/" + m.group(1)
            if url not in subs:
                subs.append(url)
    if not subs:
        cached = load_cache()
        print("[85LA] 本期未解析到 SS 订阅，用缓存兜底 %d 条" % len(cached))
        return cached[:LA85_KEEP]

    save_cache(subs)
    keep = subs[:LA85_KEEP]
    print("[85LA] 动态发现：扫描 %d 期，得到 %d 条，入池 %d 条（最新优先）"
          % (len(pages), len(subs), len(keep)))
    for u in keep:
        print("    %s" % u)
    return keep
