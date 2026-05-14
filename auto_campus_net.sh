#!/bin/bash
# ============================================================
# auto_campus_net.sh
# macOS 校园网自动认证包装脚本
#
# 流程:
#   1. 连接指定校园 Wi-Fi
#   2. 检测是否真实联网 (captive.apple.com)
#   3. 未联网 → 调用 srun_login.py 执行 SRun 认证
#   4. 认证失败 → 依次尝试 DHCP 刷新 / DNS 清理 / Wi-Fi 重启
#   5. 全部失败 → 打开认证页面
#
# 依赖: uv, python3, srun_login.py (同目录)
# ============================================================

set -euo pipefail

# ---- 定位项目根目录（pyproject.toml 所在目录） ----
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

# ============================================================
# 用户配置（按需修改）
# ============================================================

# 校园网 Wi-Fi SSID，请修改为实际名称
CAMPUS_SSID="${CAMPUS_SSID:-stu-xdwlan}"

# 认证脚本（同目录下）
AUTH_SCRIPT="./srun_login.py"

# 最大重试次数
MAX_RETRIES=2

# Python 运行器：优先 uv run，回退 python3
if command -v uv &>/dev/null && [[ -f pyproject.toml ]]; then
    PYTHON_RUNNER="uv run python"
else
    PYTHON_RUNNER="python3"
fi

# ============================================================
# 颜色输出
# ============================================================

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

info()    { echo -e "${BLUE}[INFO]${NC} $*"; }
ok()      { echo -e "${GREEN}[OK]${NC} $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC} $*"; }
err()     { echo -e "${RED}[ERROR]${NC} $*"; }
banner()  { echo -e "\n${BLUE}━━━ $* ━━━${NC}"; }

# ============================================================
# 网络工具函数
# ============================================================

get_wifi_device() {
    # 获取 Wi-Fi 硬件设备名（如 en0）
    networksetup -listallhardwareports \
        | grep -A1 "Wi-Fi" \
        | grep "Device" \
        | awk '{print $2}'
}

get_wifi_service_name() {
    # 根据设备名反查网络服务名（如 "Wi-Fi"），用于 networksetup 命令
    local dev="${1:-}"
    if [[ -z "$dev" ]]; then
        return 1
    fi
    # -listallhardwareports 输出格式（字段名始终为英文）:
    #   Hardware Port: Wi-Fi
    #   Device: en0
    networksetup -listallhardwareports \
        | grep -B1 "Device: $dev" \
        | head -1 \
        | sed 's/.*: //'
}

get_wifi_ssid() {
    local dev="$1"
    networksetup -getairportnetwork "$dev" 2>/dev/null \
        | awk -F': ' '{print $2}'
}

get_wifi_ip() {
    local dev="$1"
    ipconfig getifaddr "$dev" 2>/dev/null || true
}

check_online() {
    # 多源检测是否真实联网，任一成功即视为联网
    # 校园网环境下单一检测源可能不可靠，故同时检测多个
    local urls=(
        "http://captive.apple.com/hotspot-detect.html"
        "http://www.baidu.com"
    )
    for url in "${urls[@]}"; do
        local result
        result=$(curl -sS --max-time 5 --connect-timeout 3 "$url" 2>/dev/null || true)
        # Apple Captive Portal 正常返回 "Success"
        # 百度首页可通过关键字判断
        if [[ "$result" == *"Success"* ]] || [[ "$result" == *"baidu"* ]]; then
            return 0
        fi
    done
    return 1
}

wait_for_ip() {
    local dev="$1"
    local max_wait="${2:-15}"
    local waited=0
    while [[ $waited -lt $max_wait ]]; do
        local ip
        ip=$(get_wifi_ip "$dev")
        if [[ -n "$ip" && ! "$ip" =~ ^169\.254\. ]]; then
            echo "$ip"
            return 0
        fi
        sleep 1
        ((waited++))
    done
    return 1
}

# ============================================================
# 认证函数
# ============================================================

do_auth() {
    # 调用 Python 认证脚本，传递当前 IP
    local ip
    ip=$(get_wifi_ip "$WIFI_DEV")
    if [[ -z "$ip" ]]; then
        err "无法获取 IP 地址"
        return 1
    fi
    info "当前 IP: $ip"

    if $PYTHON_RUNNER "$AUTH_SCRIPT" --ip "$ip" 2>&1; then
        return 0
    else
        return 1
    fi
}

# ============================================================
# 恢复步骤
# ============================================================

recover_dhcp() {
    banner "恢复步骤 1: 刷新 DHCP 租约"
    local svc_name
    svc_name=$(get_wifi_service_name "$WIFI_DEV")
    if [[ -z "$svc_name" ]]; then
        svc_name="Wi-Fi"
    fi
    info "执行: networksetup -setdhcp $svc_name"
    networksetup -setdhcp "$svc_name" 2>/dev/null || true
    sleep 3

    # 等待获取新 IP
    local ip
    ip=$(wait_for_ip "$WIFI_DEV" 10)
    if [[ -z "$ip" ]]; then
        warn "DHCP 刷新后仍未获取到 IP"
        return 1
    fi
    info "新 IP: $ip"
    return 0
}

recover_dns() {
    banner "恢复步骤 2: 清理 DNS 缓存"
    # dscacheutil 和 killall mDNSResponder 在某些 macOS 版本需要 sudo
    # 先尝试无 sudo，失败则跳过（不影响主流程）
    if dscacheutil -flushcache 2>/dev/null; then
        info "DNS 缓存已清理"
    else
        info "尝试 sudo 清理 DNS 缓存..."
        sudo dscacheutil -flushcache 2>/dev/null || true
    fi
    if killall -HUP mDNSResponder 2>/dev/null; then
        info "mDNSResponder 已重启"
    else
        sudo killall -HUP mDNSResponder 2>/dev/null || true
    fi
    sleep 2
}

recover_wifi_restart() {
    banner "恢复步骤 3: 重启 Wi-Fi"
    info "关闭 Wi-Fi ($WIFI_DEV)..."
    networksetup -setairportpower "$WIFI_DEV" off
    sleep 3

    info "开启 Wi-Fi ($WIFI_DEV)..."
    networksetup -setairportpower "$WIFI_DEV" on
    sleep 5

    info "重新连接 $CAMPUS_SSID..."
    networksetup -setairportnetwork "$WIFI_DEV" "$CAMPUS_SSID" 2>/dev/null || true
    sleep 3

    # 等待获取 IP
    local ip
    ip=$(wait_for_ip "$WIFI_DEV" 15)
    if [[ -z "$ip" ]]; then
        warn "Wi-Fi 重启后仍未获取到 IP"
        return 1
    fi
    info "当前 IP: $ip"
    return 0
}

open_captive_portal() {
    banner "打开认证页面"
    info "尝试打开 Captive Portal 检测页面（通常会触发弹出认证窗口）..."
    open "http://captive.apple.com/hotspot-detect.html"
    sleep 1
    info "尝试打开 HTTP 页面（部分认证系统需要 HTTP 触发）..."
    open "http://neverssl.com"
}

# ============================================================
# 主流程
# ============================================================

main() {
    echo "============================================"
    echo "  校园网自动认证脚本"
    echo "  SSID: $CAMPUS_SSID"
    echo "  $(date '+%Y-%m-%d %H:%M:%S')"
    echo "============================================"

    # ---- 检查运行环境 ----
    if [[ "$(uname)" != "Darwin" ]]; then
        err "此脚本仅支持 macOS"
        exit 1
    fi

    if [[ ! -f "$AUTH_SCRIPT" ]]; then
        err "找不到认证脚本: $AUTH_SCRIPT"
        exit 1
    fi

    # ---- Step 1: 获取 Wi-Fi 设备 ----
    WIFI_DEV=$(get_wifi_device)
    if [[ -z "$WIFI_DEV" ]]; then
        err "未找到 Wi-Fi 设备"
        exit 1
    fi
    info "Wi-Fi 设备: $WIFI_DEV"

    # ---- Step 2: 确保 Wi-Fi 已开启 ----
    WIFI_POWER=$(networksetup -getairportpower "$WIFI_DEV" 2>/dev/null | awk '{print $NF}')
    if [[ "$WIFI_POWER" != "On" ]]; then
        info "开启 Wi-Fi 电源..."
        networksetup -setairportpower "$WIFI_DEV" on
        sleep 3
    fi

    # ---- Step 3: 检测联网状态（已有网络则无需任何操作）----
    if check_online; then
        ok "已联网，无需认证"
        exit 0
    fi

    # ---- Step 4: 连接到校园 Wi-Fi 并获取 IP ----
    # 注意: macOS 26.x 上获取当前 SSID 受限，因此总是尝试连接
    info "连接到 $CAMPUS_SSID ..."
    networksetup -setairportnetwork "$WIFI_DEV" "$CAMPUS_SSID" 2>/dev/null || {
        warn "无法通过 networksetup 连接 $CAMPUS_SSID（可能已连接或命令不支持）"
    }
    IP=$(wait_for_ip "$WIFI_DEV" 15)
    if [[ -z "$IP" ]]; then
        err "未获取到 IP 地址，请确认 Wi-Fi 已连接校园网"
        exit 1
    fi
    info "当前 IP: $IP"

    # ---- Step 5: 优先 DHCP 刷新（多数情况刷新租约即可联网）----
    warn "未联网，优先刷新 DHCP 租约..."

    recover_dhcp
    if check_online; then
        ok "DHCP 刷新后已联网"
        exit 0
    fi

    recover_dns
    if check_online; then
        ok "DNS 清理后已联网"
        exit 0
    fi

    # ---- Step 6: DHCP/DNS 无效，尝试 SRun 认证 ----
    warn "DHCP/DNS 刷新无效，尝试 SRun 认证..."

    if do_auth; then
        sleep 2
        if check_online; then
            ok "SRun 认证成功，已联网！"
            exit 0
        fi
    fi

    # 认证后再次 DHCP 刷新（认证可能触发新的 DHCP 响应）
    recover_dhcp
    if check_online; then
        ok "认证后 DHCP 刷新成功，已联网"
        exit 0
    fi

    # ---- Step 7: 仍然不通，Wi-Fi 重启作为最后手段 ----
    warn "常规手段无效，重启 Wi-Fi..."

    recover_wifi_restart
    IP=$(wait_for_ip "$WIFI_DEV" 15)
    if [[ -z "$IP" ]]; then
        err "Wi-Fi 重启后仍未获取到 IP"
        open_captive_portal
        exit 1
    fi

    recover_dhcp
    if check_online; then
        ok "Wi-Fi 重启后已联网"
        exit 0
    fi

    # Wi-Fi 重启后再试一次认证
    banner "最终 SRun 认证尝试"
    if do_auth; then
        sleep 2
        recover_dhcp
        if check_online; then
            ok "Wi-Fi 重启后 SRun 认证成功，已联网！"
            exit 0
        fi
    fi

    # ---- Step 8: 全部失败，打开认证页面 ----
    err "自动修复失败，请手动在浏览器中完成认证"
    open_captive_portal
    exit 1
}

# ---- 信号处理 ----
trap 'err "脚本被中断"; exit 130' INT TERM

main "$@"
