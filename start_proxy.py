#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""在 GitHub Actions 里按 proxy_pool.txt 依次起 ss-local，选第一个能通的。

动机：runner 是 Azure 机房 IP，YouTube 直接判定 bot。用 proxy_pool.txt 里的
节点做出口，把来源 IP 换成普通机场 IP 就能正常访问。
"""
import base64, json, subprocess, sys, time

LOCAL_PORT = 1080


def parse_ss(line):
    b = line[5:].split("#")[0].split("?")[0]
    if "@" not in b:
        b = base64.urlsafe_b64decode(b + "=" * (-len(b) % 4)).decode("utf-8", "replace")
    ui, hp = b.split("@", 1)
    if ":" in ui:
        mp = ui
    else:
        mp = base64.urlsafe_b64decode(ui + "=" * (-len(ui) % 4)).decode("utf-8", "replace")
    method, password = mp.split(":", 1)
    host, port = hp.rsplit(":", 1)
    return host, int(port), method, password


def probe():
    r = subprocess.run(["curl", "-s", "-m", "15", "--socks5-hostname",
                        "127.0.0.1:%d" % LOCAL_PORT,
                        "https://www.cloudflare.com/cdn-cgi/trace"],
                       capture_output=True)
    return r.stdout.decode("utf-8", "replace")


def main():
    for line in open("proxy_pool.txt", encoding="utf-8"):
        line = line.strip()
        if not line.startswith("ss://"):
            continue
        try:
            host, port, method, password = parse_ss(line)
        except Exception as e:
            print("PARSE_FAIL", e)
            continue
        cfg = {"server": host, "server_port": port, "local_address": "127.0.0.1",
               "local_port": LOCAL_PORT, "password": password, "method": method,
               "timeout": 60}
        with open("/tmp/ss.json", "w") as f:
            json.dump(cfg, f)
        subprocess.run(["pkill", "-f", "ss-local"], check=False)
        time.sleep(1)
        subprocess.Popen(["ss-local", "-c", "/tmp/ss.json", "-u"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(3)
        txt = probe()
        if "ip=" in txt:
            print("PROXY_OK %s:%s" % (host, port))
            for l in txt.splitlines():
                if l.startswith(("ip=", "loc=")):
                    print("   ", l)
            return 0
        print("PROXY_BAD %s:%s" % (host, port))
    print("NO_PROXY_WORKS")
    return 1


if __name__ == "__main__":
    sys.exit(main())
