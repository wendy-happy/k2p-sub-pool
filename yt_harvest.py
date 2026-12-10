#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""YouTube 24h 直播二维码节点采集 —— 云端版（GitHub Actions 直连）

v2 变更：
  - get_manifest 返回具体失败原因，写 yt_debug.txt 供远端排查（GitHub 日志
    需要认证才能下载，把诊断落到仓库文件里最省事）
  - 启动时先逐频道探测 live_status，区分"频道没在播"和"被反爬"
  - 客户端候选收敛到 4 个，单次超时 45s，避免一轮被拖到几分钟
"""
import argparse, base64, json, os, re, shutil, subprocess, sys, tempfile, time

SOCKS = os.environ.get("YTPROXY", "").strip()
SOCKS_HP = SOCKS.split("://", 1)[-1] if SOCKS else ""

DEFAULT_VIDEOS = ["epaQ9FmRooc", "FS7IPxmfEms", "85KdjldI8pc", "bE0gcW3cbkc", "DizsZUwoYPA"]

ITAGS = [269, 230, 229, 231, 300]
CLIENTS = ["tv_embedded", "web_embedded", "ios", "android", "mweb", "tv"]

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0 Safari/537.36")

DIAG = []


def _curl(url, out=None, timeout=35):
    cmd = ["curl", "-sL", "-m", str(timeout), "-A", UA]
    if SOCKS_HP:
        cmd += ["--socks5-hostname", SOCKS_HP]
    cmd.append(url)
    if out:
        subprocess.run(cmd + ["-o", out], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return os.path.getsize(out) if os.path.exists(out) else 0
    r = subprocess.run(cmd, capture_output=True, check=False)
    return r.stdout


def _tail(err, n=160):
    lines = [l for l in (err or "").strip().splitlines() if l.strip()]
    if not lines:
        return ""
    for l in reversed(lines):
        if "ERROR" in l or "error" in l:
            return l.strip()[:n]
    return lines[-1].strip()[:n]


def probe_live(vid):
    """判断直播状态 + 标题，用于区分'频道没播'和'被反爬'"""
    cmd = [sys.executable, "-m", "yt_dlp", "--no-warnings", "--no-playlist",
           "--print", "%(live_status)s|%(title)s", "--socket-timeout", "20"]
    if SOCKS:
        cmd += ["--proxy", SOCKS]
    cmd.append("https://www.youtube.com/watch?v=" + vid)
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=60)
    except Exception as e:
        return "probe-timeout(%s)" % e
    if r.returncode != 0:
        return "probe-fail:" + (_tail(r.stderr.decode("utf-8", "replace")) or "rc=%d" % r.returncode)
    out = r.stdout.decode("utf-8", "replace").strip().splitlines()
    return out[0] if out else "probe-empty"


def get_manifest(vid, itag):
    """返回 (manifest_url, err)"""
    last = "no-client-tried"
    for client in CLIENTS:
        cmd = [sys.executable, "-m", "yt_dlp", "-g", "-f", str(itag),
               "--no-warnings", "--no-playlist", "--socket-timeout", "20",
               "--retries", "1"]
        if client:
            cmd += ["--extractor-args", "youtube:player_client=" + client]
        if SOCKS:
            cmd += ["--proxy", SOCKS]
        cmd.append("https://www.youtube.com/watch?v=" + vid)
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=45)
        except subprocess.TimeoutExpired:
            last = "%s:timeout" % client
            continue
        except Exception as e:
            last = "%s:exc %s" % (client, e)
            continue
        out = r.stdout.decode("utf-8", "replace")
        if r.returncode != 0:
            last = "%s:rc%d %s" % (client, r.returncode,
                                   _tail(r.stderr.decode("utf-8", "replace")))
            continue
        for line in out.splitlines():
            if line.startswith("http") and "manifest" in line:
                return line.strip(), ""
        last = "%s:/no-manifest(out=%d)" % (client, len(out))
    return None, last


def _abs(base_manifest, line):
    if line.startswith("http"):
        return line
    if line.startswith("/"):
        return base_manifest.split("/api/")[0] + line
    return base_manifest.rsplit("/", 1)[0] + "/" + line


def list_segments(manifest, workdir, depth=0):
    pl = os.path.join(workdir, "pl%d.m3u8" % depth)
    n = _curl(manifest, pl, 35)
    if not n:
        return [], "pl-dl-fail"
    txt = open(pl, encoding="utf-8", errors="replace").read()
    if not txt.lstrip().startswith("#EXTM3U"):
        return [], "pl-not-m3u8:%s" % txt[:40].replace("\n", " ")
    lines = [l.strip() for l in txt.splitlines() if l.strip()]
    is_master = any(l.startswith("#EXT-X-STREAM-INF") for l in lines)
    items = [l for l in lines if not l.startswith("#")]
    if is_master:
        if depth >= 1 or not items:
            return [], "master-too-deep"
        return list_segments(_abs(manifest, items[0]), workdir, depth + 1)
    return [_abs(manifest, l) for l in items], ""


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
    """返回 (二维码文本列表, 原因, 帧数)"""
    manifest, err = get_manifest(vid, itag)
    if not manifest:
        return [], "no-manifest|" + err, 0
    segs, err = list_segments(manifest, workdir)
    if not segs:
        return [], "no-seg|" + err, 0
    ts = []
    for i, s in enumerate(segs[-segs_n:]):
        f = os.path.join(workdir, "s%d.ts" % i)
        _curl(s, f, 45)
        if os.path.exists(f) and os.path.getsize(f) > 2000:
            ts.append(f)
    if not ts:
        return [], "no-ts|segs=%d" % len(segs), 0
    frames = frames_from(ts, workdir)
    if not frames:
        return [], "no-frame|ts=%d" % len(ts), 0
    return decode_qr(frames), "ok", len(frames)


def load_prev(path, keep_hours=24):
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


def write_outputs(args, prev, fresh, rounds, seen):
    """把本轮结果落盘；长跑期间会被反复调用，保证仓库里的数据始终新鲜"""
    merged = [(ts, l) for ts, l in prev if l not in fresh]
    merged += [(ts, l) for l, ts in fresh.items()]
    merged.sort(key=lambda x: -x[0])
    merged = merged[:args.max_lines]
    with open(args.out, "w", encoding="utf-8", newline="\n") as w:
        w.write("#github-actions harvest, %d lines, rounds=%d\n" % (len(merged), rounds))
        for ts, l in merged:
            w.write("#" + time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)) + "\n")
            w.write(l + "\n")
    with open(args.debug, "w", encoding="utf-8", newline="\n") as w:
        w.write("\n".join(DIAG[:120]) + "\n")
    json.dump({"\x1f".join(str(x) for x in k) if isinstance(k, tuple) else k: v
               for k, v in list(seen.items())[-4000:]},
              open(args.state, "w", encoding="utf-8"), ensure_ascii=False)
    return len(merged)


def git_publish(msg):
    """长跑中途把结果推回仓库，让路由随时能拉到最新（失败不致命，下次再试）"""
    def run(*a):
        return subprocess.run(a, capture_output=True).returncode
    run("git", "add", "yt_nodes.txt", "yt_seen.json", "yt_debug.txt")
    if subprocess.run(["git", "diff", "--cached", "--quiet"]).returncode == 0:
        return False
    run("git", "config", "user.name", "yt-feeder-bot")
    run("git", "config", "user.email", "bot@users.noreply.github.com")
    if run("git", "commit", "-m", msg) != 0:
        return False
    if run("git", "push") != 0:
        subprocess.run(["git", "pull", "--rebase", "--quiet",
                        "--strategy-option=ours"], capture_output=True)
        return run("git", "push") == 0
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--videos", default=",".join(DEFAULT_VIDEOS))
    ap.add_argument("--sec", type=int, default=210)
    ap.add_argument("--interval", type=int, default=5)
    ap.add_argument("--out", default="yt_nodes.txt")
    ap.add_argument("--state", default="yt_seen.json")
    ap.add_argument("--debug", default="yt_debug.txt")
    ap.add_argument("--keep-hours", type=int, default=24)
    ap.add_argument("--max-lines", type=int, default=150)
    ap.add_argument("--push-every", type=int, default=1200,
                    help="长跑期间每隔多少秒把结果推回仓库（0=只在结束时推）")
    args = ap.parse_args()

    seen = {}
    if os.path.exists(args.state):
        try:
            raw = json.load(open(args.state, encoding="utf-8"))
            for k, v in raw.items():
                seen[tuple(k.split("\x1f")) if "\x1f" in k else k] = v
        except Exception:
            seen = {}

    DIAG.append("# yt_harvest debug  %s" % time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    try:
        import yt_dlp
        DIAG.append("# yt-dlp %s / py %s" % (yt_dlp.version.__version__, sys.version.split()[0]))
    except Exception as e:
        DIAG.append("# yt-dlp import fail: %s" % e)
    code = _curl("https://www.youtube.com/", timeout=15)
    DIAG.append("# youtube reachable: %s" % ("yes(%dB)" % len(code) if code else "NO"))

    videos = [v.strip() for v in args.videos.split(",") if v.strip()]
    for vid in videos:
        DIAG.append("# live[%s] = %s" % (vid, probe_live(vid)))

    prev = load_prev(args.out, args.keep_hours)
    fresh = {}
    t0 = time.time()
    itag_idx = {v: 0 for v in videos}
    miss = {v: 0 for v in videos}
    rounds = 0
    last_why = {}
    last_push = t0

    while time.time() - t0 < args.sec:
        rounds += 1
        # 长跑期间免费节点可能失效：定期确认代理还活着，死了就重选
        if SOCKS_HP and rounds % 15 == 0:
            chk = _curl("https://www.cloudflare.com/cdn-cgi/trace", timeout=12)
            if b"ip=" not in (chk or b""):
                DIAG.append("[%s] proxy dead at round %d -> reselecting" %
                            (time.strftime("%H:%M:%S"), rounds))
                sp = os.path.join(os.path.dirname(os.path.abspath(__file__)), "start_proxy.py")
                subprocess.run([sys.executable, sp], check=False)
        for vid in videos:
            wd = tempfile.mkdtemp(prefix="hv_")
            try:
                texts, why, nfr = grab_once(vid, wd, ITAGS[itag_idx[vid]])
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
            why_short = why if len(why) < 150 else why[:150]
            if last_why.get(vid) != why_short:
                DIAG.append("[%s] r%d %s itag=%d frames=%d why=%s" %
                            (time.strftime("%H:%M:%S"), rounds, vid,
                             ITAGS[itag_idx[vid]], nfr, why_short))
                last_why[vid] = why_short
            print("[%s] r%d %-12s itag=%d frames=%d 新 %d why=%s" %
                  (time.strftime("%H:%M:%S"), rounds, vid, ITAGS[itag_idx[vid]],
                   nfr, got, why[:80]), flush=True)
        # 长跑期间定期落盘并推回仓库：路由随时能拉到最新节点
        if rounds % 3 == 0:
            write_outputs(args, prev, fresh, rounds, seen)
        if args.push_every and time.time() - last_push >= args.push_every and fresh:
            n = write_outputs(args, prev, fresh, rounds, seen)
            ok = git_publish("yt: %s periodic, nodes=%d, fresh=%d" %
                             (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), n, len(fresh)))
            last_push = time.time()
            print("[%s] 中期发布 %s (%d 行)" %
                  (time.strftime("%H:%M:%S"), "OK" if ok else "SKIP", n), flush=True)

        if time.time() - t0 + args.interval < args.sec:
            time.sleep(args.interval)

    total = write_outputs(args, prev, fresh, rounds, seen)
    print("TOTAL 本轮新增 %d, 保留 %d, 总轮次 %d" % (len(fresh), total, rounds))
    return 0


if __name__ == "__main__":
    sys.exit(main())
