#!/usr/bin/env python3
"""
SRun 深澜校园网认证脚本 (macOS)
适配西电校园网 https://w.xidian.edu.cn

SRun BX1 编码认证流程:
  1. GET get_challenge → 获取 challenge token
  2. HMAC-MD5(password, token) → hmd5
  3. XEncode(JSON信息, token) → Base64 → info 参数
  4. SHA1(token+username+token+hmd5+...+info) → chksum
  5. GET srun_portal → 完成登录

依赖: 仅 Python 3 标准库，无需额外安装。
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
import urllib.parse
import urllib.request

# ============================================================
# 配置常量
# ============================================================

BASE_URL = "https://w.xidian.edu.cn"
CHALLENGE_URL = f"{BASE_URL}/cgi-bin/get_challenge"
PORTAL_URL = f"{BASE_URL}/cgi-bin/srun_portal"

# DNS 回退：当校园网认证前 DNS 被拦截时，可通过环境变量指定认证服务器 IP
# export SRUN_AUTH_IP=10.255.44.33
AUTH_SERVER_IP = os.environ.get("SRUN_AUTH_IP", "")

AC_ID = "8"
N = "200"
TYPE = "1"
ENC_VER = "srun_bx1"

# Keychain 服务名
KC_USERNAME_SVC = "campus_net_username"
KC_PASSWORD_SVC = "campus_net_password"


# ============================================================
# 辅助函数
# ============================================================

def ordat(s: str, idx: int) -> int:
    """安全获取字符串中某位置的字符编码，越界返回 0"""
    return ord(s[idx]) if idx < len(s) else 0


# ============================================================
# XEncode 算法（SRun BX1）
# ============================================================

def sencode(msg: str, key: str) -> list:
    """
    短密钥编码：每个 4 字节块始终使用 key 的前 4 字节异或。
    当 key 长度 <= 4 时使用。
    """
    l = len(msg)
    pwd = []
    for i in range(0, l, 4):
        pwd.append(
            ordat(msg, i) ^ ordat(key, 0)
            | (ordat(msg, i + 1) ^ ordat(key, 1)) << 8
            | (ordat(msg, i + 2) ^ ordat(key, 2)) << 16
            | (ordat(msg, i + 3) ^ ordat(key, 3)) << 24
        )
    return pwd


def lencode(msg: str, key: str) -> list:
    """
    长密钥编码：每个 4 字节块使用 key 的不同偏移量异或，
    按块循环使用 key 的所有字节。当 key 长度 > 4 时使用。
    """
    l = len(msg)
    pwd = []
    key_len = len(key)
    for i in range(0, l, 4):
        ki = i % key_len
        if ki + 3 < key_len:
            # key 中连续 4 字节足够，直接索引
            pwd.append(
                ord(msg[i]) ^ ord(key[ki])
                | (ord(msg[i + 1]) ^ ord(key[ki + 1])) << 8
                | (ord(msg[i + 2]) ^ ord(key[ki + 2])) << 16
                | (ord(msg[i + 3]) ^ ord(key[ki + 3])) << 24
            )
        else:
            # key 不够 4 字节，安全访问（越界返回 0）
            pwd.append(
                ordat(msg, i) ^ ordat(key, ki)
                | (ordat(msg, i + 1) ^ ordat(key, ki + 1)) << 8
                | (ordat(msg, i + 2) ^ ordat(key, ki + 2)) << 16
                | (ordat(msg, i + 3) ^ ordat(key, ki + 3)) << 24
            )
    return pwd


def xencode(message: str, key: str) -> bytes:
    """
    SRun XEncode 编码。

    将 message 用 key 进行异或编码：
    1. message 按 UTF-8 编码后填充 \x00 至 4 的倍数
    2. 每个 4 字节块与 key 异或，打包为 uint32
    3. 所有 uint32 按小端序连接为字节串
    """
    if not message:
        return b""

    msg = message
    pad = (4 - len(msg) % 4) % 4
    msg += "\x00" * pad

    result_ints = lencode(msg, key) if len(key) > 4 else sencode(msg, key)

    result = b""
    for v in result_ints:
        result += struct.pack("<I", v & 0xFFFFFFFF)
    return result


# ============================================================
# Keychain 操作（macOS）
# ============================================================

def _run_security(args: list) -> str:
    """调用 security 命令并返回 stdout，失败返回空字符串"""
    try:
        proc = subprocess.run(
            ["security"] + args,
            capture_output=True, text=True, timeout=10
        )
        return proc.stdout.strip() if proc.returncode == 0 else ""
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return ""


def keychain_read(service: str) -> str:
    """从 macOS Keychain 读取密码"""
    return _run_security([
        "find-generic-password",
        "-a", os.environ.get("USER", ""),
        "-s", service,
        "-w",
    ])


def keychain_save(service: str, account: str, value: str) -> bool:
    """保存密码到 macOS Keychain"""
    try:
        subprocess.run(
            [
                "security", "add-generic-password",
                "-a", account,
                "-s", service,
                "-w", value,
                "-U",  # 允许更新已存在的条目
            ],
            check=True, capture_output=True, timeout=10
        )
        return True
    except subprocess.CalledProcessError:
        return False


# ============================================================
# 网络工具
# ============================================================

def get_wifi_device() -> str:
    """获取当前 Wi-Fi 网卡名称（如 en0）"""
    try:
        proc = subprocess.run(
            ["networksetup", "-listallhardwareports"],
            capture_output=True, text=True, timeout=5
        )
        # 匹配 "Wi-Fi" 端口对应的 Device 行
        match = re.search(
            r"Hardware Port: Wi-Fi\n.*?Device: (\S+)",
            proc.stdout, re.DOTALL
        )
        if match:
            return match.group(1)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    # 回退：尝试常见设备名
    for dev in ["en0", "en1"]:
        try:
            subprocess.run(
                ["ifconfig", dev], capture_output=True, timeout=3, check=True
            )
            return dev
        except subprocess.CalledProcessError:
            continue
    return "en0"


def get_wifi_ip(device: str = None) -> str:
    """获取当前 Wi-Fi 接口的 IP 地址"""
    if device is None:
        device = get_wifi_device()
    try:
        proc = subprocess.run(
            ["ipconfig", "getifaddr", device],
            capture_output=True, text=True, timeout=5
        )
        ip = proc.stdout.strip()
        if ip:
            return ip
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    # 回退：从 ifconfig 解析
    try:
        proc = subprocess.run(
            ["ifconfig", device],
            capture_output=True, text=True, timeout=5
        )
        match = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", proc.stdout)
        if match:
            return match.group(1)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    return ""


ONLINE_CHECK_URLS = [
    "http://captive.apple.com/hotspot-detect.html",
    "http://www.baidu.com",
]


def check_online(timeout: int = 5) -> bool:
    """
    多源检测是否真实联网，任一成功即视为联网。
    校园网环境下单一检测源可能不可靠，故同时检测多个。
    """
    for url in ONLINE_CHECK_URLS:
        try:
            req = urllib.request.Request(url)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                if "Success" in body or "baidu" in body.lower():
                    return True
        except Exception:
            continue
    return False


def get_wifi_ssid(device: str) -> str:
    """
    获取当前连接的 Wi-Fi SSID。

    注意: macOS 26.x (Trona) 起，系统出于隐私保护会遮蔽 SSID，
    networksetup -getairportnetwork 和 ipconfig getsummary 均返回 <redacted>。
    此函数会尝试多种方法，最终可能返回空字符串。
    """
    # 方法 1: networksetup -getairportnetwork（macOS 25 以下可用）
    try:
        proc = subprocess.run(
            ["networksetup", "-getairportnetwork", device],
            capture_output=True, text=True, timeout=5
        )
        match = re.search(r": (.+)$", proc.stdout.strip())
        if match and match.group(1) != "<redacted>":
            return match.group(1)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    # 方法 2: ipconfig getsummary（部分版本可用，26.x 返回 <redacted>）
    try:
        proc = subprocess.run(
            ["ipconfig", "getsummary", device],
            capture_output=True, text=True, timeout=5
        )
        match = re.search(r"SSID\s*:\s*(\S+)", proc.stdout)
        if match and match.group(1) != "<redacted>":
            return match.group(1)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    # 方法 3: system_profiler（26.x 返回 <redacted>）
    try:
        proc = subprocess.run(
            ["system_profiler", "SPAirPortDataType"],
            capture_output=True, text=True, timeout=10
        )
        # 匹配 Current Network Information 下的 SSID
        match = re.search(
            r"Current Network Information:\n\s*(\S+?):",
            proc.stdout
        )
        if match and "<redacted>" not in match.group(1):
            return match.group(1)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    return ""


# ============================================================
# SRun 认证核心
# ============================================================

def http_get_json(url: str, timeout: int = 10) -> dict:
    """
    GET 请求并解析 JSON（兼容 JSONP）。

    优先使用 curl：在 macOS captive portal 环境下，Python urllib 的 socket DNS
    在认证前会被校园网拦截（[Errno 8] nodename nor servname provided），
    而 curl 使用系统级 DNS 解析可以正常工作。
    """
    ua = (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    )

    # ---- 方法 1: curl（macOS captive portal 兼容）----
    if shutil.which("curl"):
        try:
            curl_cmd = ["curl", "-sS"]
            # 使用 IP 直连时需要跳过 SSL 证书校验（证书与 IP 不匹配）
            if AUTH_SERVER_IP:
                curl_cmd.append("-k")
            curl_cmd += [
                "--max-time", str(timeout),
                "--connect-timeout", "5",
                "-H", f"User-Agent: {ua}",
                url,
            ]
            proc = subprocess.run(
                curl_cmd,
                capture_output=True, text=True, timeout=timeout + 5,
            )
            if proc.returncode == 0:
                text = proc.stdout
                match = re.search(r"\{.*\}", text, re.DOTALL)
                if match:
                    try:
                        return json.loads(match.group())
                    except json.JSONDecodeError:
                        pass
                return {"_error": "parse_failed", "_raw": text[:500]}
            # curl 返回非 0：可能是网络错误
            return {"_error": f"curl error: {proc.stderr[:200]}", "_raw": proc.stdout[:200]}
        except subprocess.TimeoutExpired:
            return {"_error": "curl timeout", "_raw": ""}
        except FileNotFoundError:
            pass

    # ---- 方法 2: urllib 回退 ----
    req = urllib.request.Request(url, headers={"User-Agent": ua})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            text = resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8")
    except Exception as e:
        return {"_error": str(e), "_raw": ""}

    match = re.search(r"\{.*\}", text, re.DOTALL)
    if match:
        try:
            return json.loads(match.group())
        except json.JSONDecodeError:
            pass
    return {"_error": "parse_failed", "_raw": text[:500]}


def get_challenge(username: str, ip: str, timeout: int = 10) -> str:
    """
    请求 get_challenge 接口，获取 challenge token。

    Raises:
        RuntimeError: 无法获取 token
    """
    ts = int(time.time() * 1000)
    callback = f"jsonp{ts}"
    params = urllib.parse.urlencode({
        "callback": callback,
        "username": username,
        "ip":       ip,
        "_":        ts,
    })
    base = f"https://{AUTH_SERVER_IP}" if AUTH_SERVER_IP else BASE_URL
    url = f"{base}/cgi-bin/get_challenge?{params}"

    data = http_get_json(url, timeout=timeout)

    if data.get("_error"):
        raise RuntimeError(
            f"get_challenge 请求失败: {data.get('_error')}\n"
            f"原始返回: {data.get('_raw', '')[:200]}"
        )

    # challenge token 可能在 "challenge" 或 "token" 字段
    token = data.get("challenge") or data.get("token")
    if not token:
        raise RuntimeError(
            f"get_challenge 返回中未找到 challenge token\n"
            f"返回内容: {json.dumps(data, ensure_ascii=False)[:300]}"
        )

    return token


def login(username: str, password: str, ip: str, timeout: int = 10) -> dict:
    """
    执行 SRun BX1 认证登录。

    返回服务器响应（dict），调用方根据响应字段判断成功/失败。
    """
    # ---- Step 1: 获取 challenge token ----
    token = get_challenge(username, ip, timeout)

    # ---- Step 2: 计算 HMAC-MD5(password, token) ----
    # password 参数格式: {MD5}<hmac_md5_hex>
    hmd5 = hmac.new(
        token.encode("utf-8"),
        password.encode("utf-8"),
        hashlib.md5,
    ).hexdigest()
    password_param = f"{{MD5}}{hmd5}"

    # ---- Step 3: 构建 info JSON 并 XEncode → Base64 ----
    info_data = {
        "username": username,
        "password": password,
        "ip":       ip,
        "acid":     AC_ID,
        "enc_ver":  ENC_VER,
    }
    info_json = json.dumps(info_data, separators=(",", ":"), ensure_ascii=False)
    info_encoded = xencode(info_json, token)
    info_b64 = base64.b64encode(info_encoded).decode("ascii")
    info_param = f"{{SRBX1}}{info_b64}"

    # ---- Step 4: 计算 chksum (SHA1) ----
    # chksum = SHA1(token + username + token + hmd5 + token + ac_id
    #               + token + ip + token + n + token + type + token + info)
    chkstr = (
        f"{token}{username}"
        f"{token}{hmd5}"
        f"{token}{AC_ID}"
        f"{token}{ip}"
        f"{token}{N}"
        f"{token}{TYPE}"
        f"{token}{info_param}"
    )
    chksum = hashlib.sha1(chkstr.encode("utf-8")).hexdigest()

    # ---- Step 5: 发起登录请求 ----
    ts = int(time.time() * 1000)
    callback = f"jsonp{ts}"
    params = urllib.parse.urlencode({
        "callback":     callback,
        "action":       "login",
        "username":     username,
        "password":     password_param,
        "os":           "macOS",
        "name":         "macOS",
        "double_stack": "0",
        "chksum":       chksum,
        "info":         info_param,
        "ac_id":        AC_ID,
        "ip":           ip,
        "n":            N,
        "type":         TYPE,
    })
    base = f"https://{AUTH_SERVER_IP}" if AUTH_SERVER_IP else BASE_URL
    url = f"{base}/cgi-bin/srun_portal?{params}"

    data = http_get_json(url, timeout=timeout)
    return data


def interpret_result(result: dict) -> tuple:
    """
    解析登录返回结果。
    返回 (success: bool, message: str)
    """
    if result.get("_error"):
        return False, f"网络请求失败: {result['_error']}"

    # 常见成功标志
    res = result.get("res") or result.get("error") or ""
    succ = result.get("succ") or result.get("suc_msg") or ""

    if res in ("ok", "login_ok") or succ in ("ok", "login_ok"):
        return True, "登录成功"

    # 已知错误码适配
    error_map = {
        "ip_already_online_error": "该 IP 已在线，无需重复登录",
        "password_error":          "密码错误，请检查 Keychain 中的密码",
        "user_not_exist_error":    "用户名不存在，请检查账号",
        "ac_id_error":             "ac_id 配置错误",
        "ip_not_in_network_error": "IP 不在校园网范围内，请确认已连接校园 Wi-Fi",
    }
    for key, msg in error_map.items():
        if key in str(result):
            return False, msg

    # 未知响应
    brief = json.dumps(result, ensure_ascii=False)[:300]
    return False, f"认证失败，服务器返回: {brief}"


# ============================================================
# 凭据获取（优先级：CLI > 环境变量 > Keychain）
# ============================================================

def resolve_credentials(cli_user=None, cli_pass=None):
    """
    按优先级解析用户名和密码。
    返回 (username, password, source)
    """
    username = cli_user or os.environ.get("SRUN_USERNAME")
    password = cli_pass or os.environ.get("SRUN_PASSWORD")

    if username and password:
        return username, password, "命令行/环境变量"

    # 从 Keychain 读取
    kc_user = keychain_read(KC_USERNAME_SVC)
    kc_pass = keychain_read(KC_PASSWORD_SVC)

    if kc_user and kc_pass:
        return kc_user, kc_pass, "macOS Keychain"

    return None, None, "none"


# ============================================================
# 命令行接口
# ============================================================

def cmd_save_keychain():
    """交互式保存账号密码到 Keychain"""
    import getpass

    print("将账号密码保存到 macOS Keychain")
    print("-" * 40)

    username = input("用户名（如 学号@yd）: ").strip()
    if not username:
        print("[ERROR] 用户名不能为空"); sys.exit(1)

    password = getpass.getpass("密码: ").strip()
    if not password:
        print("[ERROR] 密码不能为空"); sys.exit(1)

    account = os.environ.get("USER", "")
    ok1 = keychain_save(KC_USERNAME_SVC, account, username)
    ok2 = keychain_save(KC_PASSWORD_SVC, account, password)

    if ok1 and ok2:
        print("[OK] 已保存到 Keychain")
    else:
        print("[ERROR] 保存失败，请检查 Keychain 权限")
        sys.exit(1)


def cmd_login(args):
    """执行认证登录"""
    # 获取 IP
    ip = args.ip or get_wifi_ip()
    if not ip or ip.startswith("169.254"):
        print("[ERROR] 无法获取有效的 Wi-Fi IP 地址，请确认已连接校园 Wi-Fi")
        sys.exit(1)
    print(f"[INFO] Wi-Fi IP: {ip}")

    # 获取凭据
    username, password, source = resolve_credentials(args.username, args.password)
    if not username or not password:
        print("[ERROR] 无法获取账号密码。请使用以下方式之一提供凭据：")
        print("  1. 保存到 Keychain:  uv run python srun_login.py save-keychain")
        print("  2. 环境变量:        export SRUN_USERNAME=... SRUN_PASSWORD=...")
        print("  3. 命令行参数:      --username ... --password ...")
        sys.exit(1)
    print(f"[INFO] 凭据来源: {source}")
    print(f"[INFO] 用户名: {username}")

    # 执行认证
    try:
        result = login(username, password, ip)
    except RuntimeError as e:
        print(f"[ERROR] {e}")
        sys.exit(1)
    except Exception as e:
        print(f"[ERROR] 认证过程异常: {e}")
        sys.exit(1)

    success, msg = interpret_result(result)
    if success:
        print(f"[OK] {msg}")
        sys.exit(0)
    else:
        print(f"[FAIL] {msg}")
        sys.exit(1)


def cmd_check(_args):
    """检测网络连通性"""
    device = get_wifi_device()
    ip = get_wifi_ip(device)
    ssid = get_wifi_ssid(device)
    online = check_online()

    print(f"Wi-Fi 设备:  {device}")
    print(f"SSID:        {ssid or '未连接'}")
    print(f"IP 地址:     {ip or '无'}")
    print(f"联网状态:    {'已联网' if online else '未联网 / 需要认证'}")
    sys.exit(0 if online else 1)


def main():
    parser = argparse.ArgumentParser(
        description="SRun 深澜校园网认证脚本（西电校园网）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  uv run python srun_login.py                # 自动读取 Keychain，检测 IP，执行认证
  uv run python srun_login.py check          # 仅检测网络连通状态
  uv run python srun_login.py save-keychain  # 交互式保存账号密码到 Keychain
  uv run python srun_login.py --ip 10.1.2.3  # 指定 IP 执行认证
        """,
    )
    sub = parser.add_subparsers(dest="command")

    # 子命令: login (默认行为)
    p_login = sub.add_parser("login", help="执行认证登录（默认行为）")
    p_login.add_argument("--ip", help="Wi-Fi IP 地址（默认自动获取）")
    p_login.add_argument("--username", help="用户名（默认从 Keychain 读取）")
    p_login.add_argument("--password", help="密码（默认从 Keychain 读取）")
    p_login.set_defaults(func=cmd_login)

    # 为了兼容直接传参数（不用子命令）
    parser.add_argument("--ip", help=argparse.SUPPRESS)
    parser.add_argument("--username", help=argparse.SUPPRESS)
    parser.add_argument("--password", help=argparse.SUPPRESS)

    # 子命令: check
    p_check = sub.add_parser("check", help="仅检测网络连通状态")
    p_check.set_defaults(func=cmd_check)

    # 子命令: save-keychain
    p_save = sub.add_parser("save-keychain", help="保存账号密码到 Keychain")
    p_save.set_defaults(func=lambda _: cmd_save_keychain())

    args = parser.parse_args()

    if args.command == "login" or (args.command is None and (args.ip or args.username)):
        cmd_login(args)
    elif args.command == "check":
        cmd_check(args)
    elif args.command == "save-keychain":
        cmd_save_keychain()
    elif args.command is None:
        # 默认行为: 执行登录
        cmd_login(args)
    else:
        args.func(args)


if __name__ == "__main__":
    main()
