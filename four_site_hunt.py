#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cloud concurrent hunt for nodes passing ALL FOUR sites:
Google + YouTube + X + Wikipedia. Uses Xray to expose one SOCKS port per node.
Reads mihomo/raw.txt (or sub.txt), writes four_ok.txt."""
import base64, json, os, re, shutil, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs, unquote, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
BATCH = 80
CONCURRENCY = 40
BASE_PORT = 20000
OUT_FILE = os.path.join(HERE, 'four_ok.txt')
LOG_FILE = os.path.join(HERE, 'four_hunt.log')

SITES = [
    ('google',  'https://www.google.com/search?q=test', 3),
    ('youtube', 'https://www.youtube.com/', 5),
    ('x',       'https://x.com/', 5),
    ('wiki',    'https://en.wikipedia.org/wiki/Main_Page', 5),
]
SS_METHODS = {
    'aes-256-gcm', 'aes-128-gcm', 'chacha20-poly1305', '2022-blake3-aes-128-gcm',
    '2022-blake3-aes-256-gcm', '2022-blake3-chacha20-poly1305',
    'aes-256-cfb', 'aes-128-cfb', 'rc4-md5', 'salsa20', 'chacha20-ietf',
}


def log(*a):
    line = time.strftime('%H:%M:%S ') + ' '.join(str(x) for x in a)
    print(line, flush=True)
    with open(LOG_FILE, 'a', encoding='utf-8') as f:
        f.write(line + '\n')


def bfix(s):
    return s.strip().replace('-', '+').replace('_', '/')


def b64d(s):
    return base64.b64decode(bfix(s) + '=' * (-len(bfix(s)) % 4)).decode('utf-8', 'replace')


def parse_ss(link):
    try:
        body = link[5:].split('#')[0].split('?')[0]
        if '@' not in body:
            body = b64d(body)
        head, tail = body.rsplit('@', 1)
        if ':' in head:
            method, pw = head.split(':', 1)
        else:
            method, pw = b64d(head).split(':', 1)
        host, port = tail.rsplit(':', 1)
        host = host.strip('[]').strip()
        port = int(re.sub(r'\D', '', port) or 0)
        method = method.strip().lower()
        if not host or not (0 < port < 65536) or method not in SS_METHODS:
            return None
        return {'protocol': 'shadowsocks', 'settings': {'servers': [
            {'address': host, 'port': port, 'method': method, 'password': pw.strip()}]},
            'streamSettings': {'network': 'tcp'}}
    except Exception:
        return None


def stream(net, sec, q):
    st = {'network': net or 'tcp'}
    if sec == 'tls':
        sni = q.get('sni', [''])[0] or q.get('host', [''])[0]
        tls = {'allowInsecure': True}
        if sni:
            tls['serverName'] = sni
        if q.get('alpn'):
            tls['alpn'] = unquote(q['alpn'][0]).split(',')
        st['security'] = 'tls'
        st['tlsSettings'] = tls
    if net == 'ws':
        ws = {'path': unquote(q.get('path', ['/'])[0]) or '/'}
        host = q.get('host', [''])[0]
        if host:
            ws['headers'] = {'Host': host}
        st['wsSettings'] = ws
    elif net == 'grpc':
        st['grpcSettings'] = {'serviceName': unquote(q.get('serviceName', [''])[0])}
    elif net == 'h2':
        st['network'] = 'h2'
        st['httpSettings'] = {'path': unquote(q.get('path', ['/'])[0]) or '/'}
        if q.get('host'):
            st['httpSettings']['host'] = [q['host'][0]]
    return st


def parse_uri(link):
    if link.startswith('ss://'):
        return parse_ss(link)
    try:
        if link.startswith('vless://'):
            u = urlparse('http://' + link[9:])
            q = parse_qs(u.query)
            sec = q.get('security', ['none'])[0]
            net = q.get('type', ['tcp'])[0]
            if sec == 'reality' or net == 'xhttp':
                return None
            return {'protocol': 'vless', 'settings': {'vnext': [{
                'address': u.hostname, 'port': u.port or 443,
                'users': [{'id': u.username, 'encryption': 'none',
                           'flow': q.get('flow', [''])[0]}]}]},
                'streamSettings': stream(net, sec, q)}
        if link.startswith('trojan://'):
            u = urlparse('http://' + link[9:])
            q = parse_qs(u.query)
            net = q.get('type', ['tcp'])[0]
            return {'protocol': 'trojan', 'settings': {'servers': [{
                'address': u.hostname, 'port': u.port or 443,
                'password': unquote(u.username or '')}]},
                'streamSettings': stream(net, 'tls', q)}
        if link.startswith('vmess://'):
            d = json.loads(b64d(link[8:]))
            net = d.get('net') or 'tcp'
            return {'protocol': 'vmess', 'settings': {'vnext': [{
                'address': d.get('add'), 'port': int(d.get('port') or 443),
                'users': [{'id': d.get('id'), 'alterId': int(d.get('aid') or 0),
                           'security': d.get('scy') or 'auto'}]}]},
                'streamSettings': stream(net, d.get('tls') or 'none',
                                         {'host': [d.get('host') or ''],
                                          'path': [d.get('path') or '/'],
                                          'sni': [d.get('sni') or '']})}
    except Exception:
        return None
    return None


def load_uris():
    out, seen = [], set()
    for fn in ('mihomo/raw.txt', 'mihomo/sub.txt', 'yt_nodes.txt', 'sub_pool.txt'):
        p = os.path.join(HERE, fn)
        if not os.path.exists(p):
            continue
        raw = open(p, 'rb').read().strip()
        try:
            text = base64.b64decode(raw).decode('utf-8', 'replace')
        except Exception:
            text = raw.decode('utf-8', 'replace')
        for l in text.splitlines():
            l = l.strip()
            if '://' not in l or l.startswith('#'):
                continue
            if l not in seen:
                seen.add(l)
                out.append(l)
    return out


def curl(port, url, timeout):
    cmd = ['curl', '-s', '-L', '-o', os.devnull, '--socks5-hostname',
           '127.0.0.1:%d' % port, '-m', str(timeout),
           '-w', '%{http_code} %{size_download} %{time_total}', url]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 3).stdout.strip().split()
        return (out[0] if len(out) > 0 else '000',
                int(out[1]) if len(out) > 1 and out[1].isdigit() else 0,
                float(out[2]) if len(out) > 2 else 0.0)
    except Exception:
        return '000', 0, 0.0


def test_batch(xray, items, base_port):
    inb, outb, rules = [], [], []
    for i, (_, ob) in enumerate(items):
        p = base_port + i
        inb.append({'tag': 'in%d' % i, 'listen': '127.0.0.1', 'port': p,
                    'protocol': 'socks', 'settings': {'auth': 'noauth', 'udp': False}})
        outb.append({'tag': 'out%d' % i, **ob})
        rules.append({'type': 'field', 'inboundTag': ['in%d' % i], 'outboundTag': 'out%d' % i})
    cfg = {'log': {'loglevel': 'none'}, 'inbounds': inb, 'outbounds': outb,
           'routing': {'domainStrategy': 'AsIs', 'rules': rules}}
    fd, path = tempfile.mkstemp(suffix='.json')
    with os.fdopen(fd, 'w') as f:
        json.dump(cfg, f)
    proc = subprocess.Popen([xray, 'run', '-c', path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1.8)
        def one(i):
            port = base_port + i
            total = 0.0
            for k, url, to in SITES:
                code, size, t = curl(port, url, to)
                if code != '200':
                    return None
                if k == 'google':
                    if size <= 3000:
                        return None
                    body = subprocess.run(
                        ['curl', '-s', '-L', '--socks5-hostname', '127.0.0.1:%d' % port,
                         '-m', '3', url], capture_output=True, timeout=6
                    ).stdout.decode('utf-8', 'replace').lower()
                    if 'sorry/index' in body or 'unusual traffic' in body or 'consent.google' in body:
                        return None
                elif size <= (2000 if k == 'youtube' else 1000):
                    return None
                total += t
            return round(total, 2)
        with ThreadPoolExecutor(max_workers=min(CONCURRENCY, len(items))) as ex:
            return list(ex.map(one, range(len(items))))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except Exception:
            proc.kill()
        os.unlink(path)


def main():
    xray = shutil.which('xray') or os.path.join(HERE, 'xray')
    if not os.path.isfile(xray):
        log('NO XRAY BINARY')
        sys.exit(1)
    uris = load_uris()
    log('loaded uris=%d' % len(uris))
    items = []
    for u in uris:
        ob = parse_uri(u)
        if ob:
            items.append((u, ob))
    log('parsed=%d' % len(items))
    found = []
    for start in range(0, len(items), BATCH):
        chunk = items[start:start + BATCH]
        r = test_batch(xray, chunk, BASE_PORT)
        for (u, _), ms in zip(chunk, r):
            if ms is not None:
                found.append((u, ms))
                log('OK %5.2fs %s' % (ms, u[:110]))
        log('batch %d/%d  total_ok=%d' % (min(start + BATCH, len(items)), len(items), len(found)))
        with open(OUT_FILE, 'w', encoding='utf-8') as f:
            for u, ms in found:
                f.write('%s  #four_ok_%.2fs\n' % (u, ms))
    log('DONE all4=%d / %d' % (len(found), len(items)))


if __name__ == '__main__':
    main()
