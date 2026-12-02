#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TR_probe.py — 打印 Trae 签到状态接口的原始返回, 用来确认"总可用积分"字段。

用法(本机运行):
    python TR_probe.py
按提示粘贴 accessToken(不会回显), 再输入设备号。
输出里只有积分/签到相关的 JSON, 不含令牌。
"""
import getpass
import json
import sys
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

EP_STATUS = "https://api.trae.cn/trae/api/v2/ug/checkin_credits/status"
UA = "Trae/0.1.43"
REQ_BODY = {"req_source": 2}


def post(url, token, device, body):
    req = Request(url, data=json.dumps(body).encode("utf-8"), method="POST", headers={
        "Authorization": "Cloud-IDE-JWT " + token,
        "X-User-Region": "CN",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": UA,
        "x-device-id": device,
    })
    try:
        with urlopen(req, timeout=20) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except URLError as exc:
        return 0, "网络错误: %s" % exc


def walk(node, path=""):
    """列出所有数值型叶子, 方便挑出总积分字段。"""
    out = []
    if isinstance(node, dict):
        for key, value in node.items():
            out.extend(walk(value, "%s.%s" % (path, key) if path else key))
    elif isinstance(node, list):
        for i, value in enumerate(node):
            out.extend(walk(value, "%s[%d]" % (path, i)))
    elif isinstance(node, (int, float)) and not isinstance(node, bool):
        out.append((path, node))
    return out


def main():
    print("粘贴 accessToken(输入不回显):")
    try:
        token = getpass.getpass("token: ").strip()
    except Exception:
        token = sys.stdin.readline().strip()
    device = input("设备号(x-device-id): ").strip()
    if not token or not device:
        print("token 和设备号都不能为空")
        return 1

    status, text = post(EP_STATUS, token, device, REQ_BODY)
    print("\nHTTP %s" % status)
    try:
        obj = json.loads(text)
    except ValueError:
        print("非 JSON 返回:", text[:500])
        return 1

    print("\n---- 原始返回 ----")
    print(json.dumps(obj, ensure_ascii=False, indent=2)[:4000])

    print("\n---- 所有数值字段 ----")
    for path, value in walk(obj):
        print("  %-40s = %s" % (path, value))
    return 0


if __name__ == "__main__":
    sys.exit(main())
