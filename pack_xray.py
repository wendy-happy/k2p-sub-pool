#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把非 SS 节点（vless/vmess/trojan）打包成路由可用的 Xray 兜底配置

输出 xray_pool.txt，每行：
  proto|host|port|<base64(完整配置)>

配置形状与 vpool 一致（dokodemo-door 1080 透明代理 + socks 1099 自检口），
路由端只需 base64 解码落盘 → 实测 → 入池，不需要在 BusyBox 里拼 JSON。

1.4.2 不支持 reality / xhttp，这两类直接丢弃。
"""
import base64
import json
import sys

sys.path.insert(0, ".")
from gen_alt import parse  # 复用链接解析


def rescue_cfg(ob):
    return {
        "log": {"loglevel": "error"},
        "inbounds": [
            {"tag": "redir", "port": 1080, "listen": "0.0.0.0", "protocol": "dokodemo-door",
             "settings": {"network": "tcp", "followRedirect": True,
                          "address": "1.1.1.1", "port": 53}},
            {"tag": "chk", "port": 1099, "listen": "127.0.0.1", "protocol": "socks",
             "settings": {"auth": "noauth", "udp": False}},
        ],
        "outbounds": [ob],
    }


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else "yt_nodes.txt"
    out = sys.argv[2] if len(sys.argv) > 2 else "xray_pool.txt"
    seen = set()
    rows = []
    for line in open(src, encoding="utf-8", errors="replace"):
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("ss://"):
            continue
        try:
            proto, ob = parse(line)
        except Exception:
            continue
        if not proto:
            continue
        host = ob["settings"].get("vnext", ob["settings"].get("servers"))[0]
        h, p = host.get("address"), host.get("port")
        if not h or not p or (h, p) in seen:
            continue
        seen.add((h, p))
        b = base64.b64encode(json.dumps(rescue_cfg(ob), separators=(",", ":")).encode()).decode()
        rows.append("%s|%s|%s|%s" % (proto, h, p, b))
    # 实测存活率：trojan > vmess > vless（vless 大量是 reality/xhttp 已被跳过）。
    # 路由每次只测一批，把它们排前面能更快摸到能用的。
    order = {"trojan": 0, "vmess": 1, "vless": 2}
    rows.sort(key=lambda r: order.get(r.split("|", 1)[0], 9))

    with open(out, "w", encoding="utf-8", newline="\n") as w:
        w.write("# xray rescue pool, %d nodes, generated %s\n" % (len(rows), __import__("time").strftime("%Y-%m-%dT%H:%M:%SZ", __import__("time").gmtime())))
        for r in rows:
            w.write(r + "\n")
    print("xray_pool: %d 个非SS节点" % len(rows))


if __name__ == "__main__":
    main()
