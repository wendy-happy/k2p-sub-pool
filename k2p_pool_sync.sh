#!/bin/sh
# k2p_pool_sync.sh —— K2P 侧：从 GitHub 云端同步候选订阅池
#
# 设计原则：
#   1) 不碰千问现有的 k2p_autoswitch.sh（订阅切换 / 节点探测都不改）
#   2) 本脚本只做一件事：把云端粗筛出的候选订阅地址，经预检后合并进
#      /etc/storage/ss_dlink.sh，保证池子里始终有足够多条地址。
#   3) 合并是"追加"不是"覆盖"：云端地址加在现有地址后面，
#      第一条（当前主用）永远不动，避免打断正在使用的订阅。
#   4) 每个新地址都先 fetch + 内容校验（复用 autoswitch 的判据），
#      通不过的不写入 —— 这就是防 dlink.lua 崩溃的导入闸门。
#
# 部署路径：/etc/storage/k2p_auto/k2p_pool_sync.sh

BASE=/etc/storage/k2p_auto
SUB_FILE=/etc/storage/ss_dlink.sh
LOG=/tmp/k2p_pool_sync.log
STATE=$BASE/cloud_sync_state
PROG=k2p-pool-sync

# ============ 部署时改成你自己的仓库 ============
# GitHub 用户名 / 仓库名 / 分支
GH_USER="wendy-happy"
GH_REPO="k2p-sub-pool"
GH_BRANCH="main"
# 你的网络只有 ghfast.top 镜像可用，raw 被封，所以固定走镜像
POOL_URL="https://ghfast.top/https://raw.githubusercontent.com/${GH_USER}/${GH_REPO}/${GH_BRANCH}/sub_pool.txt"
# ================================================

# 池中至少保留多少条有效地址（不足时尝试从云端补）
MIN_POOL=5
# 池子最多多少条，防止无限膨胀
MAX_POOL=15

log() {
    printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >>"$LOG"
    logger -t "$PROG" "$*"
}

mkdir -p "$STATE" 2>/dev/null

# 校验订阅内容：与 autoswitch 的 sub_content_ok 同判据
sub_content_ok() {
    _f=$1
    [ -s "$_f" ] || return 1
    _size=$(wc -c <"$_f" | tr -d ' ')
    [ "$_size" -ge 64 ] || return 1
    if grep -q -E 'vmess://|vless://|ss://|ssr://|trojan://|"type"[[:space:]]*:' "$_f" 2>/dev/null; then
        return 0
    fi
    tr -d '\r\n \t' <"$_f" | base64 -d 2>/dev/null | \
        grep -q -E 'vmess://|vless://|ss://|ssr://|trojan://|"type"[[:space:]]*:'
}

# 规范化本地订阅池：去注释、去空行
norm_pool() {
    grep -v '^[[:space:]]*#' "$SUB_FILE" 2>/dev/null | grep -v '^[[:space:]]*$'
}

pool_count() {
    norm_pool | wc -l | tr -d ' '
}

add_url() {
    _u="$1"
    # 已在池中则跳过
    norm_pool | grep -q -x -F "$_u" && return 1
    # 预检：能否拉到 & 是否真订阅（导入闸门）
    _tmp=/tmp/k2p_pool_probe.$$
    if curl -k -L --max-time 25 -A "v2rayN/6.0" -o "$_tmp" "$_u" 2>/dev/null && \
       sub_content_ok "$_tmp"; then
        echo "$_u" >>"$SUB_FILE"
        rm -f "$_tmp"
        return 0
    fi
    rm -f "$_tmp"
    return 1
}

sync_from_cloud() {
    _list=/tmp/k2p_cloud_pool.$$
    log "开始从云端拉取候选池：$POOL_URL"
    if ! curl -k -L --max-time 40 -o "$_list" "$POOL_URL" 2>/dev/null; then
        log "云端池拉取失败，保持现状"
        rm -f "$_list"
        return 1
    fi
    if ! grep -q 'raw.githubusercontent.com\|ghfast.top' "$_list" 2>/dev/null; then
        log "云端池内容异常（无订阅地址），保持现状"
        rm -f "$_list"
        return 1
    fi

    _before=$(pool_count)
    _added=0
    while IFS= read -r _u; do
        case "$_u" in
            ''|\#*) continue ;;
        esac
        [ "$(pool_count)" -ge "$MAX_POOL" ] && break
        if add_url "$_u"; then
            _added=$((_added + 1))
            log "新增候选订阅：$(echo "$_u" | sed 's#\(https\?://[^/]*\).*#\1/...#')"
        fi
    done <"$_list"
    rm -f "$_list"

    _after=$(pool_count)
    log "同步完成：新增 $_added 条，池子 $_before -> $_after"
    if [ "$_added" -gt 0 ]; then
        mtd_storage.sh save >/dev/null 2>&1
        log "已落盘（mtd_storage.sh save）"
    fi
    return 0
}

case "${1:-sync}" in
    sync)
        sync_from_cloud
        ;;
    status)
        echo "订阅池条数：$(pool_count)"
        echo "当前主用：$(norm_pool | sed -n '1p')"
        echo "云端地址：$POOL_URL"
        ;;
    *)
        echo "用法: $0 {sync|status}"
        ;;
esac
