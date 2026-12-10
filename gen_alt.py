#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 vless/vmess/trojan 链接转成 Xray 配置（路由自带 v2ray 1.4.2 能吃的格式）

用途：在 K2P 上实测这些节点到底能不能用。
1.4.2 不支持 reality / xhttp，所以这两种直接跳过。
每个配置只含一个 socks 入站(1097) + 一个出站，互不干扰，便于逐条单测。
"""
import base64
import json
import os
import sys
from urllib.parse import unquote, urlparse, parse_qs

OUT = "/tmp/xpt"


def b64d(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "replace")


def stream(net, sec, q):
    st = {"network": net or "tcp"}
    if sec == "tls":
        st["security"] = "tls"
        sni = q.get("sni", [""])[0] or q.get("host", [""])[0]
        tls = {"allowInsecure": True}
        if sni:
            tls["serverName"] = sni
        if q.get("alpn"):
            tls["alpn"] = unquote(q["alpn"][0]).split(",")
        st["tlsSettings"] = tls
    if net == "ws":
        ws = {"path": unquote(q.get("path", ["/"])[0]) or "/"}
        host = q.get("host", [""])[0]
        if host:
            ws["headers"] = {"Host": host}
        st["wsSettings"] = ws
    elif net == "grpc":
        st["grpcSettings"] = {"serviceName": unquote(q.get("serviceName", [""])[0])}
    elif net == "h2":
        st["network"] = "h2"
        hs = {"path": unquote(q.get("path", ["/"])[0]) or "/"}
        if q.get("host"):
            hs["host"] = [q["host"][0]]
        st["httpSettings"] = hs
    return st


def parse(link):
    """返回 (tag, outbound) 或 (None, 原因)"""
    if link.startswith("vless://"):
        u = urlparse("http://" + link[9:])
        q = parse_qs(u.query)
        sec = q.get("security", ["none"])[0]
        net = q.get("type", ["tcp"])[0]
        if sec == "reality" or net == "xhttp":
            return None, "reality/xhttp"
        ob = {"protocol": "vless",
              "settings": {"vnext": [{"address": u.hostname, "port": u.port or 443,
                                      "users": [{"id": u.username, "encryption": "none",
                                                 "flow": q.get("flow", [""])[0]}]}]},
              "streamSettings": stream(net, sec, q)}
        return "vless", ob
    if link.startswith("trojan://"):
        u = urlparse("http://" + link[9:])
        q = parse_qs(u.query)
        net = q.get("type", ["tcp"])[0]
        ob = {"protocol": "trojan",
              "settings": {"servers": [{"address": u.hostname, "port": u.port or 443,
                                        "password": unquote(u.username or "")}]},
              "streamSettings": stream(net, "tls", q)}
        return "trojan", ob
    if link.startswith("vmess://"):
        d = json.loads(b64d(link[8:]))
        net = d.get("net") or "tcp"
        ob = {"protocol": "vmess",
              "settings": {"vnext": [{"address": d.get("add"), "port": int(d.get("port") or 443),
                                      "users": [{"id": d.get("id"), "alterId": int(d.get("aid") or 0),
                                                 "security": d.get("scy") or "auto"}]}]},
              "streamSettings": stream(net, d.get("tls") or "none",
                                       {"host": [d.get("host") or ""],
                                        "path": [d.get("path") or "/"],
                                        "sni": [d.get("sni") or ""]})}
        return "vmess", ob
    return None, "proto?"


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else "yt_nodes.txt"
    global OUT
    if len(sys.argv) > 2:
        OUT = sys.argv[2]
    os.makedirs(OUT, exist_ok=True)
    for f in os.listdir(OUT):
        os.remove(os.path.join(OUT, f))
    idx = 0
    meta = []
    for line in open(src, encoding="utf-8", errors="replace"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        proto, ob = parse(line)
        if not proto:
            continue
        idx += 1
        cfg = {"log": {"loglevel": "none"},
               "inbounds": [{"listen": "127.0.0.1", "port": 1097, "protocol": "socks",
                             "settings": {"auth": "noauth", "udp": False}}],
               "outbounds": [ob]}
        p = os.path.join(OUT, "%02d.json" % idx)
        json.dump(cfg, open(p, "w"))
        host = ob["settings"].get("vnext", ob["settings"].get("servers"))[0]
        meta.append("%02d|%s|%s|%s" % (idx, proto, host.get("address"), host.get("port")))
    open(os.path.join(OUT, "index.txt"), "w").write("\n".join(meta) + "\n")
    print("生成 %d 个配置（跳过 reality/xhttp）" % idx)


if __name__ == "__main__":
    main()
