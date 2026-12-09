#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""YouTube 24h 直播二维码节点采集 —— 云端版（GitHub Actions 直连）

与本地 harvest.py 的区别：
  1) 默认不走 SOCKS（runner 在海外，直连 youtube / googlevideo，正好绕开"要翻墙才能抓节点"的死结）
  2) 每轮取最后 2 个分片、2fps 抽帧，二维码命中率更高
  3) 输出 yt_nodes.txt（带时间戳，滚动保留 24h），供 K2P 侧拉取实测
  4) 支持 master playlist 再解析一层，避免把子清单当分片下

用法:
    python yt_harvest.py --sec 210
    python yt_harvest.py --videos FS7IPxmfEms --sec 60 --out /tmp/t.txt
"""
import argparse, base64, json, os, re, shutil, subprocess, sys, tempfile, time

SOCKS = os.environ.get("YTPROXY", "").strip()
SOCKS_HP = SOCKS.split("://", 1)[-1] if SOCKS else ""

DEFAULT_VIDEOS = ["epaQ9FmRooc", "FS7IPxmfEms", "85KdjldI8pc", "bE0gcW3cbkc", "DizsZUwoYPA"]

ITAGS = [269, 230, 229, 231]
# 数据中心 IP 上 yt-dlp 默认 client 容易被 403/bot 检测，优先试宽松的客户端
CLIENTS = ["mweb", "tv", "android_vr", None, "web_safari", "visionos"]


def _curl(url, out=None, timeout=35):
    cmd = ["curl", "-sL", "-m", str(timeout), "-A",
           "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
           "(KHTML, like Gecko) Chrome/131.0 Safari/537.36", url]
    if SOCKS_HP:
        cmd[3:3] = ["--socks5-hostname", SOCKS_HP]
    if out:
        subprocess.run(cmd + ["-o", out], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return os.path.getsize(out) if os.path.exists(out) else 0
    r = subprocess.run(cmd, capture_output=True, check=False)
    return r.stdout


def get_manifest(vid, itag):
    for client in CLIENTS:
        cmd = [sys.executable, "-m", "yt_dlp", "-g", "-f", str(itag),
               "--no-warnings", "--socket-timeout", "20", "--retries", "1"]
        if client:
            cmd += ["--extractor-args", "youtube:player_client=" + client]
        if SOCKS:
            cmd += ["--proxy", SOCKS]
        cmd.append("https://www.youtube.com/watch?v=" + vid)
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=70)
        except Exception:
            continue
        for line in r.stdout.decode("utf-8", "replace").splitlines():
            if line.startswith("http") and "manifest" in line:
                return line.strip()
    return None


def _abs(base_manifest, line):
    if line.startswith("http"):
        return line
    if line.startswith("/"):
        return base_manifest.split("/api/")[0] + line
    return base_manifest.rsplit("/", 1)[0] + "/" + line


def list_segments(manifest, workdir, depth=0):
    """取分片列表；若拿到的是 master playlist，再往里解析一层"""
    pl = os.path.join(workdir, "pl%d.m3u8" % depth)
    n = _curl(manifest, pl, 35)
    if not n:
        return []
    txt = open(pl, encoding="utf-8", errors="replace").read()
    lines = [l.strip() for l in txt.splitlines() if l.strip()]
    if not txt.lstrip().startswith("#EXTM3U"):
        return []
    is_master = any(l.startswith("#EXT-X-STREAM-INF") for l in lines)
    items = [l for l in lines if not l.startswith("#")]
    if is_master:
        if depth >= 1 or not items:
            return []
        # 选码率最低的变体（二维码不需要高码率，省流量也更快）
        return list_segments(_abs(manifest, items[0]), workdir, depth + 1)
    return [_abs(manifest, l) for l in items]


def frames_from(ts_list, workdir, fps=2):
    ff = shutil.which("ffmpeg")
    if not ff:
        try:
            import imageio_ffmpeg
            ff = imageio_ffmpeg.get_ffmpeg_exe()
        except Exception:
            return []
    cat = os.path.join(workdir, "c.ts")
    with open(cat, "wb") as w:
        for f in ts_list:
            if os.path.exists(f) and os.path.getsize(f) > 2000:
                w.write(open(f, "rb").read())
    if not os.path.exists(cat) or os.path.getsize(cat) < 5000:
        return []
    outdir = os.path.join(workdir, "fr")
    shutil.rmtree(outdir, ignore_errors=True)
    os.makedirs(outdir, exist_ok=True)
    subprocess.run([ff, "-hide_banner", "-loglevel", "quiet", "-i", cat,
                    "-vf", "fps=%d" % fps, "-q:v", "2",
                    os.path.join(outdir, "%03d.jpg")],
                   check=False, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=120)
    return sorted(os.path.join(outdir, x) for x in os.listdir(outdir)) if os.path.isdir(outdir) else []


def decode_qr(frame_paths):
    import zxingcpp
    from PIL import Image
    got = []
    for p in frame_paths:
        try:
            im = Image.open(p)
            im.load()
        except Exception:
            continue
        for scale in (1, 2):
            try:
                src = im if scale == 1 else im.resize(
                    (im.width * scale, im.height * scale), Image.LANCZOS)
                for r in zxingcpp.read_barcodes(src):
                    t = (r.text or "").strip()
                    if t:
                        got.append(t)
            except Exception:
                continue
    return got


LINK_RE = re.compile(r"^(ss|ssr|vmess|vless|trojan)://")


def classify(text):
    out = []
    for tok in re.split(r"[\s,;|]+", text):
        tok = tok.strip()
        if not tok:
            continue
        if LINK_RE.match(tok):
            out.append(("node", tok))
        elif tok.startswith("http://") or tok.startswith("https://"):
            out.append(("sub", tok))
    return out


def node_key(link):
    try:
        if link.startswith("ss://"):
            body = link[5:].split("#")[0].split("?")[0]
            if "@" not in body:
                pad = body + "=" * (-len(body) % 4)
                body = base64.urlsafe_b64decode(pad).decode("utf-8", "replace")
            hp = body.split("@")[-1]
            host, _, port = hp.partition(":")
            return ("ss", host, port.split("/")[0])
        if link.startswith("vmess://"):
            raw = link[8:]
            pad = raw + "=" * (-len(raw) % 4)
            d = json.loads(base64.b64decode(pad).decode("utf-8", "replace"))
            return ("vmess", d.get("add"), str(d.get("port")))
        if link.startswith(("vless://", "trojan://")):
            body = link.split("://", 1)[1]
            hp = body.split("@")[-1].split("?")[0].split("#")[0]
            host, _, port = hp.partition(":")
            return (link.split("://")[0], host, port.split("/")[0])
    except Exception:
        pass
    return ("raw", link[:80])


def grab_once(vid, workdir, itag, segs_n=2):
    manifest = get_manifest(vid, itag)
    if not manifest:
        return [], "no-manifest"
    segs = list_segments(manifest, workdir)
    if not segs:
        return [], "no-segments"
    ts = []
    for i, s in enumerate(segs[-segs_n:]):
        f = os.path.join(workdir, "s%d.ts" % i)
        _curl(s, f, 45)
        if os.path.exists(f) and os.path.getsize(f) > 2000:
            ts.append(f)
    if not ts:
        return [], "no-ts"
    return decode_qr(frames_from(ts, workdir)), "ok"


def load_prev(path, keep_hours=24):
    """读取上一版 yt_nodes.txt，丢弃过期行"""
    rows = []
    if not os.path.exists(path):
        return rows
    cutoff = time.time() - keep_hours * 3600
    cur_ts = 0
    for line in open(path, encoding="utf-8", errors="replace"):
        line = line.strip()
        if not line:
            continue
        if line.startswith("#"):
            try:
                cur_ts = time.mktime(time.strptime(line[1:], "%Y-%m-%dT%H:%M:%SZ")) - time.timezone
            except Exception:
                cur_ts = 0
            continue
        if cur_ts >= cutoff:
            rows.append((cur_ts, line))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--videos", default=",".join(DEFAULT_VIDEOS))
    ap.add_argument("--sec", type=int, default=210)
    ap.add_argument("--interval", type=int, default=6)
    ap.add_argument("--out", default="yt_nodes.txt")
    ap.add_argument("--state", default="yt_seen.json")
    ap.add_argument("--keep-hours", type=int, default=24)
    ap.add_argument("--max-lines", type=int, default=60)
    args = ap.parse_args()

    seen = {}
    if os.path.exists(args.state):
        try:
            raw = json.load(open(args.state, encoding="utf-8"))
            for k, v in raw.items():
                seen[tuple(k.split("\x1f")) if "\x1f" in k else k] = v
        except Exception:
            seen = {}

    prev = load_prev(args.out, args.keep_hours)
    fresh = {}
    videos = [v.strip() for v in args.videos.split(",") if v.strip()]
    t0 = time.time()
    itag_idx = {v: 0 for v in videos}
    miss = {v: 0 for v in videos}
    rounds = 0

    while time.time() - t0 < args.sec:
        rounds += 1
        for vid in videos:
            wd = tempfile.mkdtemp(prefix="hv_")
            try:
                texts, why = grab_once(vid, wd, ITAGS[itag_idx[vid]])
            finally:
                shutil.rmtree(wd, ignore_errors=True)
            got = 0
            for t in texts:
                for kind, payload in classify(t):
                    if kind != "node":
                        continue
                    try:
                        k = node_key(payload)
                    except Exception:
                        continue
                    if k in seen:
                        continue
                    seen[k] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                    fresh[payload] = time.time()
                    got += 1
            if got == 0:
                miss[vid] += 1
                if miss[vid] >= 2 and itag_idx[vid] < len(ITAGS) - 1:
                    itag_idx[vid] += 1
                    miss[vid] = 0
            else:
                miss[vid] = 0
            print("[%s] r%d %-12s %-12s 新 %d 累计 %d itag=%d" %
                  (time.strftime("%H:%M:%S"), rounds, vid, why, got, len(fresh),
                   ITAGS[itag_idx[vid]]), flush=True)
        if time.time() - t0 + args.interval < args.sec:
            time.sleep(args.interval)

    # 合并：本轮新采 + 历史未过期，最多 max_lines 条
    merged = [(ts, l) for ts, l in prev if l not in fresh]
    merged += [(ts, l) for l, ts in fresh.items()]
    merged.sort(key=lambda x: -x[0])
    merged = merged[:args.max_lines]

    with open(args.out, "w", encoding="utf-8", newline="\n") as w:
        w.write("#github-actions harvest, %d lines, rounds=%d\n" % (len(merged), rounds))
        for ts, l in merged:
            w.write("#" + time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)) + "\n")
            w.write(l + "\n")

    json.dump({"\x1f".join(str(x) for x in k) if isinstance(k, tuple) else k: v
               for k, v in list(seen.items())[-4000:]},
              open(args.state, "w", encoding="utf-8"), ensure_ascii=False)
    print("TOTAL 本轮新增 %d, 保留 %d, 总轮次 %d" % (len(fresh), len(merged), rounds))
    return 0


if __name__ == "__main__":
    sys.exit(main())
