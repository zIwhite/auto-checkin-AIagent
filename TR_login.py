#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TR_login.py — Trae 一键登录, 自动取设备号并生成 GitHub Secret 账号行。

原 get_device_id.py + login.py 合并版, 用法:
    python TR_login.py                # 自动读设备号 -> 打开登录链接 -> 输出账号行
    python TR_login.py --refresh      # 输出 refreshToken 行(默认 accessToken)
    python TR_login.py --device-id 1234567890123456

流程:
  1. 从本机 Trae 客户端 storage.json 读真实设备号(客户端注册过的才有效)
  2. 打印登录链接, 浏览器打开并用手机号登录
  3. 登录后跳到打不开的 127.0.0.1 地址属正常, 复制地址栏完整链接粘回来
  4. 脚本换取 accessToken 并验证, 输出 TOKEN#设备号#UID#备注

注意: 一个设备号一天只能签一个账号。
"""
import argparse
import base64
import json
import os
import secrets
import socket
import subprocess
import sys
import urllib.parse
import urllib.request
from urllib.error import HTTPError, URLError

CLIENT_ID = "en1oxy7wnw8j9n"
APP_VERSION = "0.1.43"
PLUGIN_VERSION = "2.3.62834"
UA = "Trae/" + APP_VERSION
LOGIN_PAGE = "https://www.trae.cn/authorization"
UG_HOST = "https://api.trae.cn"
OAUTH_HOST = "https://api.trae.com.cn"
EP_STATUS = UG_HOST + "/trae/api/v2/ug/checkin_credits/status"
EP_EXCHANGE = OAUTH_HOST + "/cloudide/api/v3/trae/oauth/ExchangeToken"
CALLBACK_PORT = 18080

DC_PREFIX = "iCubeAuthInfo://icube-dc:"
DEVICE_MIN_LEN = 12
DEVICE_MAX_LEN = 20


# ---------- 设备号 ----------

def is_device_id(value):
    value = str(value or "").strip()
    return value.isdigit() and DEVICE_MIN_LEN <= len(value) <= DEVICE_MAX_LEN


def storage_files():
    home = os.path.expanduser("~")
    bases = []
    for base in (os.environ.get("APPDATA"), os.environ.get("LOCALAPPDATA"),
                 os.path.join(home, "Library", "Application Support"),
                 os.path.join(home, ".config")):
        if base and os.path.isdir(base) and base not in bases:
            bases.append(base)

    known = ("TRAE SOLO CN", "Trae CN", "TRAE SOLO", "Trae", "TraeWork", "TraeWork CN")
    found = []
    for base in bases:
        for name in known:
            path = os.path.join(base, name, "User", "globalStorage", "storage.json")
            if os.path.isfile(path) and path not in found:
                found.append(path)
        try:
            for entry in sorted(os.listdir(base)):
                if "trae" in entry.lower():
                    path = os.path.join(base, entry, "User", "globalStorage", "storage.json")
                    if os.path.isfile(path) and path not in found:
                        found.append(path)
        except OSError:
            pass
    return found


def device_ids_in(path):
    ids = []
    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
            data = json.load(fh)
    except Exception as exc:  # noqa: BLE001
        print("  ⚠️ 读取失败: %s" % exc)
        return ids
    if not isinstance(data, dict):
        return ids
    for key, value in data.items():
        key = str(key or "")
        if key.rstrip(":") == DC_PREFIX.rstrip(":") and value is not None:
            candidate = str(value).strip()
        elif key.startswith(DC_PREFIX):
            candidate = key[len(DC_PREFIX):].strip()
        else:
            continue
        if is_device_id(candidate) and candidate not in ids:
            ids.append(candidate)
    return ids


def collect_device_ids():
    ids = []
    for path in storage_files():
        for item in device_ids_in(path):
            if item not in ids:
                ids.append(item)
    return ids


def pick_device(cli_value):
    """优先级: 命令行 > 环境变量 > 自动读取(唯一则直接用, 多个让用户选)。"""
    if cli_value:
        return cli_value.strip()
    env = (os.environ.get("TRAE_DEVICE_ID") or "").strip()
    if env:
        return env

    print("正在从本机 Trae 客户端读取设备号...")
    ids = collect_device_ids()
    if len(ids) == 1:
        print("  自动识别: %s" % ids[0])
        return ids[0]
    if len(ids) > 1:
        print("  找到多个设备号:")
        for index, item in enumerate(ids, 1):
            print("    %d) %s" % (index, item))
        try:
            choice = input("  选择第几个(回车=1): ").strip() or "1"
            return ids[int(choice) - 1]
        except (ValueError, IndexError):
            return ids[0]

    print("  没找到, 请确认客户端已安装并登录过。")
    return input("  手动输入设备号(12~20 位数字): ").strip()


# ---------- 登录 ----------

def http_post(url, headers, body_obj):
    data = json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except URLError as exc:
        return 0, "URLError: %s" % exc


def build_login_url(machine_id, device_id, port=CALLBACK_PORT):
    params = {
        "login_version": "1",
        "auth_from": "solo",
        "login_channel": "native_ide",
        "plugin_version": PLUGIN_VERSION,
        "auth_type": "local",
        "client_id": CLIENT_ID,
        "redirect": "0",
        "login_trace_id": secrets.token_hex(8),
        "auth_callback_url": "http://127.0.0.1:%d/authorize" % port,
        "machine_id": machine_id,
        "device_id": device_id,
        "x_device_id": device_id,
        "x_machine_id": machine_id,
        "x_device_brand": "PC",
        "x_device_type": "PC",
        "x_os_version": "1.0",
        "x_app_version": APP_VERSION,
        "x_app_type": "stable",
    }
    return LOGIN_PAGE + "?" + urllib.parse.urlencode(params)


def json_param(raw):
    if not raw:
        return {}
    for value in (raw, urllib.parse.unquote(raw)):
        try:
            obj = json.loads(value)
            return obj if isinstance(obj, dict) else {}
        except Exception:  # noqa: BLE001
            continue
    return {}


def jwt_payload(token):
    try:
        part = token.split(".")[1]
        part += "=" * (-len(part) % 4)
        return json.loads(base64.urlsafe_b64decode(part).decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001
        return {}


def parse_callback(raw):
    raw = (raw or "").strip()
    if not raw:
        return {}
    if not raw.lower().startswith(("http://", "https://")):
        return {"refresh": raw}

    query = urllib.parse.parse_qs(urllib.parse.urlparse(raw).query)
    one = lambda key: (query.get(key) or [""])[0]  # noqa: E731
    user_info = json_param(one("userInfo"))
    user_jwt = json_param(one("userJwt"))
    refresh = (one("refreshToken") or one("refresh_token")
               or user_jwt.get("RefreshToken") or "")
    if not refresh and one("data") and not one("data").lstrip().startswith("{"):
        refresh = one("data")
    access = user_jwt.get("Token") or ""
    uid = str(user_info.get("UserID") or user_jwt.get("UserID") or "")
    if not uid and access:
        uid = str(jwt_payload(access).get("sub") or "")
    return {"refresh": refresh, "access": access, "uid": uid}


def exchange(refresh, uid):
    status, text = http_post(EP_EXCHANGE, {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": UA,
    }, {"ClientID": CLIENT_ID, "RefreshToken": refresh, "ClientSecret": "-", "UserID": uid or ""})
    try:
        obj = json.loads(text)
    except Exception:  # noqa: BLE001
        return None, "换 token 响应异常 (HTTP %s)" % status
    res = obj.get("Result") or obj.get("data") or obj
    token = res.get("Token") or res.get("AccessToken") or ""
    if not token:
        return None, "refreshToken 被拒 (HTTP %s): %s" % (status, text[:120])
    return {
        "access": token,
        "refresh": res.get("RefreshToken") or refresh,
        "uid": str(res.get("UserID") or uid or ""),
    }, "ok"


def verify(access, device):
    status, text = http_post(EP_STATUS, {
        "Authorization": "Cloud-IDE-JWT " + access,
        "X-User-Region": "CN",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": UA,
        "x-device-id": device,
    }, {"req_source": 2})
    print("状态接口 HTTP %s: %s" % (status, text[:200]))
    return status


def port_busy(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.5)
    try:
        sock.connect(("127.0.0.1", port))
        return True
    except Exception:  # noqa: BLE001
        return False
    finally:
        sock.close()


def copy_to_clipboard(text):
    try:
        import tkinter
        root = tkinter.Tk()
        root.withdraw()
        root.clipboard_clear()
        root.clipboard_append(text)
        root.update()
        root.destroy()
        return True
    except Exception:  # noqa: BLE001
        pass
    for cmd in (["clip"], ["pbcopy"]):
        try:
            subprocess.run(cmd, input=text.encode("utf-8"), check=True)
            return True
        except Exception:  # noqa: BLE001
            continue
    return False


def main():
    parser = argparse.ArgumentParser(description="Trae 一键登录并生成账号行")
    parser.add_argument("--device-id", dest="device", default="", help="手动指定设备号")
    parser.add_argument("--remark", default="主号")
    parser.add_argument("--refresh", action="store_true",
                        help="输出 refreshToken 行(默认输出 accessToken)")
    parser.add_argument("--port", type=int, default=CALLBACK_PORT)
    args = parser.parse_args()

    device = pick_device(args.device)
    if not is_device_id(device):
        print("❌ 设备号格式不对: 应为 12~20 位十进制数字, 实际是 %r" % device)
        return 1

    if port_busy(args.port):
        print("⚠️ 端口 %d 已被占用, 浏览器回调可能被它接走; 可以换 --port 18081" % args.port)

    url = build_login_url(secrets.token_hex(16), device, args.port)
    print()
    print("=" * 66)
    print("用浏览器打开下面的链接, 手机号/验证码登录 Trae:")
    print()
    print(url)
    print()
    print("登录后会跳到打不开的 127.0.0.1 地址(正常),")
    print("把地址栏里那一整串完整链接复制下来, 粘到下面。")
    print("=" * 66)
    raw = input("\n粘贴回调链接(或直接粘贴 refreshToken): ").strip()
    info = parse_callback(raw)
    if not info.get("refresh") and not info.get("access"):
        print("❌ 没有解析到 token, 请确认粘贴的是完整回调链接。")
        return 1

    access = info.get("access") or ""
    refresh = info.get("refresh") or ""
    uid = info.get("uid") or ""

    if not access and refresh:
        print("\n用 refreshToken 换 accessToken...")
        data, msg = exchange(refresh, uid)
        if data:
            access, refresh = data["access"], data["refresh"]
            uid = uid or data.get("uid", "")
        else:
            print("⚠️ %s" % msg)

    if access:
        status = verify(access, device)
        if status in (401, 403):
            print("⚠️ 状态接口返回 %s, token 可能无效。" % status)
    if not uid and access:
        uid = str(jwt_payload(access).get("sub") or "")

    token = refresh if args.refresh else access
    if not token:
        print("❌ 没有可用的 token, 无法生成账号行。")
        return 1

    line = "%s#%s#%s#%s" % (token, device, uid, args.remark)
    kind = "refreshToken" if args.refresh else "accessToken(约 10~14 天, 需定期更新)"
    print()
    print("=" * 66)
    print("复制下面这一整行, 填入 GitHub Secret TRAE_ACCOUNTS:")
    print()
    print(line)
    print()
    print("类型: %s" % kind)
    if copy_to_clipboard(line):
        print("(已复制到剪贴板)")
    print("=" * 66)
    return 0


if __name__ == "__main__":
    code = 1
    try:
        code = main()
    except Exception as exc:  # noqa: BLE001
        print("脚本异常: %s" % exc)
    if sys.stdin and sys.stdin.isatty():
        try:
            input("\n按回车键退出...")
        except EOFError:
            pass
    sys.exit(code)
