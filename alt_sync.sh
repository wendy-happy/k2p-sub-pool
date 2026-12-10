#!/bin/sh
# alt_sync.sh — 非SS节点（vless/vmess/trojan）同步 + 实测入池
#
# 为什么要它：主链路 ss-redir 只吃 SS。采集到的 vless/trojan 若不能变成
# 「可在路由器上直接跑的透明代理」，就只是躺在文件里的垃圾。
# 本脚本把这些节点变成 Xray 配置，真机测速，只留能用的，供 xray_rescue 在
# SS 全挂时接替 1080。
#
# 云侧已生成 xray_pool.txt（proto|host|port|base64配置），这里不做 JSON 解析。
#
# 用法: alt_sync.sh [sync|status|test <n>]
#   sync     下载 → 解码 → 实测 → 入池（cron 用）
#   status   看池里有什么
#   test N   强制重测前 N 个（忽略"已测过"记录）

BASE=/etc/storage/k2p_auto
AP=$BASE/vpool   # 直接并入 Xray 兜底池，xray_rescue 无需改动就能用到
WORK=/tmp/altwork
TRIED=$BASE/state/alt_tried.txt
LOG=/tmp/alt_sync.log
V2=/usr/bin/v2ray
RESCUE_FLAG=/tmp/xray_rescue.on
KEEP=3
BATCH=10

GH_USER=wendy-happy
GH_REPO=k2p-sub-pool
GH_BRANCH=main
RAW="https://raw.githubusercontent.com/$GH_USER/$GH_REPO/$GH_BRANCH/xray_pool.txt"
URLS="
https://gh-proxy.com/$RAW
$RAW
https://raw.bgithub.xyz/$GH_USER/$GH_REPO/$GH_BRANCH/xray_pool.txt
"

log() { echo "$(date '+%m-%d %H:%M') $*" >> "$LOG"; }

fetch_pool() {
    for _u in $URLS; do
        curl -sk -L -m 30 "$_u" -o "$WORK/pool.txt" </dev/null 2>/dev/null
        _n=$(grep -c '|' "$WORK/pool.txt" 2>/dev/null)
        if [ "${_n:-0}" -gt 0 ]; then
            log "池文件来自 $_u ($_n 条)"
            return 0
        fi
    done
    _n=$(grep -c '|' "$WORK/pool.txt" 2>/dev/null)
    log "下载失败或为空（本地 $_n 条）"
    return 1
}

# 节点 IP 必须免于 nat OUTPUT 劫持，否则 Xray 出站被打回 1080 回环
add_exempt() {
    _h=$1
    case "$_h" in
        *[!0-9.]*)
            _r=$(nslookup "$_h" 223.5.5.5 2>/dev/null)
            case "$_r" in
                *"Name:"*)
                    for _i in $(echo "$_r" | awk '/^Address [0-9]*: /{print $3}'); do
                        ipset add ss_spec_wan_ac "$_i" 2>/dev/null
                    done ;;
                *) return 1 ;;
            esac ;;
        *) [ -n "$_h" ] && ipset add ss_spec_wan_ac "$_h" 2>/dev/null ;;
    esac
    return 0
}

xstop() {
    [ -f /tmp/alt_test.pid ] && kill "$(cat /tmp/alt_test.pid)" 2>/dev/null
    rm -f /tmp/alt_test.pid
}

# 单节点实测：socks 1099 出口 + 速度
try_one() {
    _id=$1; _cfg=$2
    # 测试时把透明代理口改成 1098，避免和正在跑的 ss-redir 抢 1080
    sed 's/"port":1080/"port":1098/' "$_cfg" > "$WORK/t.json"
    xstop
    "$V2" -config "$WORK/t.json" </dev/null >/dev/null 2>&1 &
    echo $! > /tmp/alt_test.pid
    sleep 3
    _ip=$(curl -sk -m 10 --socks5-hostname 127.0.0.1:1099 \
         https://www.cloudflare.com/cdn-cgi/trace </dev/null 2>/dev/null | sed -n 's/^ip=//p')
    [ -z "$_ip" ] && { xstop; echo "0||"; return 1; }
    _loc=$(curl -sk -m 8 --socks5-hostname 127.0.0.1:1099 \
          https://www.cloudflare.com/cdn-cgi/trace </dev/null 2>/dev/null | sed -n 's/^loc=//p')
    _sp=$(curl -sk -m 20 -o /dev/null -w '%{speed_download}' --socks5-hostname 127.0.0.1:1099 \
         'https://speed.cloudflare.com/__down?bytes=400000' </dev/null 2>/dev/null)
    _sp=${_sp%%.*}; [ -z "$_sp" ] && _sp=0
    xstop
    echo "$_sp|$_ip|$_loc"
    return 0
}

do_sync() {
    [ -f "$RESCUE_FLAG" ] && { log "兜底模式运行中，跳过"; return 0; }
    mkdir -p "$WORK" "$WORK/rec" "$AP" "$BASE/state"
    fetch_pool || { log "无可测节点"; return 1; }

    _batch=$BATCH
    [ -n "$ALT_BATCH" ] && _batch=$ALT_BATCH
    if [ "$1" = "force" ]; then
        _batch=40          # 强制模式：整批重测一遍
    fi

    # 先测没测过的（最多 BATCH 个），避免每次重复消耗 CPU
    _n=0
    _ok=0
    while IFS='|' read -r proto host port b64; do
        case "$proto" in ''|'#'*) continue ;; esac
        [ -z "$b64" ] && continue
        _key="$proto-$host-$port"
        grep -q "^$_key$" "$TRIED" 2>/dev/null && [ "$1" != "force" ] && continue
        [ "$_n" -ge "$_batch" ] && break
        _n=$((_n + 1))

        echo "$b64" > "$WORK/b64.txt"
        # BusyBox base64 需要补 padding
        awk '{l=length($0)%4; if(l==2)print $0"=="; else if(l==3)print $0"="; else print $0}' \
            "$WORK/b64.txt" > "$WORK/b64p.txt"
        base64 -d "$WORK/b64p.txt" > "$WORK/$_key.json" 2>/dev/null
        if [ ! -s "$WORK/$_key.json" ]; then
            log "解码失败 $_key"; echo "$_key" >> "$TRIED"; continue
        fi
        echo "$_key" >> "$TRIED"

        add_exempt "$host"
        _r=$(try_one "$_key" "$WORK/$_key.json")
        _sp=${_r%%|*}
        _rest=${_r#*|}
        _ip=${_rest%%|*}
        _loc=${_rest#*|}
        if [ -n "$_ip" ] && [ "${_sp:-0}" -gt 0 ]; then
            log "PASS $_key 速度=${_sp}B/s 出口=$_ip $_loc"
            echo "$_sp|$_key|$proto|$host|$port|$_ip|$_loc" >> "$WORK/pass.txt"
            mkdir -p "$WORK/rec/$_key"
            cp "$WORK/$_key.json" "$WORK/rec/$_key/cfg.json"
            echo "$_sp|$_key|$proto|$host|$port|$_ip|$_loc" > "$WORK/rec/$_key/meta"
            _ok=$((_ok + 1))
        else
            log "FAIL $_key"
        fi
    done < "$WORK/pool.txt"

    # 汇总历史通过 + 本轮通过，只留最快的 KEEP 个（其余删掉，省空间）
    _all="$WORK/allpass.txt"
    : > "$_all"
    for _d in "$WORK"/rec/*; do
        [ -d "$_d" ] || continue
        [ -f "$_d/meta" ] && cat "$_d/meta" >> "$_all"
    done
    sort -rn "$_all" | head -"$KEEP" > "$WORK/top.txt"

    # 重建 A 条目：配置文件 A1..A3，列表保留原有 SS 条目
    rm -f "$AP"/A[0-9].json
    grep -v '^A[0-9]' "$AP/list.txt" > "$WORK/list.new" 2>/dev/null
    : > "$WORK/list.add"
    _i=0
    while IFS='|' read -r sp key proto host port ip loc; do
        [ -z "$key" ] && continue
        _i=$((_i + 1))
        cp "$WORK/rec/$key/cfg.json" "$AP/A$_i.json" 2>/dev/null
        printf '%s|%s|%s|%s\n' "A$_i" "$proto" "$host" "$port" >> "$WORK/list.add"
    done < "$WORK/top.txt"
    cat "$WORK/list.add" >> "$WORK/list.new"
    mv "$WORK/list.new" "$AP/list.txt"

    log "本轮测 $_n 个，通过 $_ok 个；A池保留 $(wc -l < "$WORK/list.add" 2>/dev/null) 个"

    # 已测记录只留最近 400 条
    tail -400 "$TRIED" > "$WORK/t" 2>/dev/null && mv "$WORK/t" "$TRIED"
    return 0
}

case "$1" in
sync)   do_sync ;;
force)  do_sync force ;;
status)
    echo "池: $(wc -l < "$AP/list.txt" 2>/dev/null || echo 0) 个"
    cat "$AP/list.txt" 2>/dev/null
    echo "已测记录: $(wc -l < "$TRIED" 2>/dev/null || echo 0) 条"
    echo "--- 最近日志 ---"; tail -8 "$LOG" 2>/dev/null
    ;;
*) echo "用法: $0 [sync|force|status]" ;;
esac
