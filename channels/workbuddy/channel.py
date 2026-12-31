#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
WorkBuddy 每日积分签到渠道 (纯标准库, 无第三方依赖, 支持多账号)。

账号来源(优先级):
  1. 任务配置 accounts: 每行一条 "ACCESS_TOKEN#UID#备注"
  2. 本机 WorkBuddy 客户端登录文件 workbuddy-desktop.info (自动探测)

说明:
  - accessToken 是 JWT, 有效期 28 天; 过期后对应账号报 401, 重新登录客户端取新值
  - 签到接口幂等, 重复执行不会重复发积分
  - 详细说明见 docs/WorkBuddy自动签到配置说明.md
"""
import base64
import datetime
import json
import math
import os
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

ENDPOINT_CHECKIN = "https://copilot.tencent.com/v2/billing/meter/daily-checkin"
ENDPOINT_RESOURCE = "https://copilot.tencent.com/v2/billing/meter/get-user-resource"
DEFAULT_API_BASE = "https://copilot.tencent.com"
RESOURCE_BODY = {"PageNumber": 1, "PageSize": 100, "ProductCode": "p_tcaca",
                 "Status": [0, 3], "OnlyValidPeriod": True}
WXPUSHER_API = "https://wxpusher.zjiecode.com/api/send/message"
# refreshToken 换 accessToken 的官方接口(请求头 X-Refresh-Token, 返回会轮换 refreshToken)
REFRESH_URL = "https://www.workbuddy.cn/v2/plugin/auth/token/refresh"
REFRESH_ORIGIN = "https://www.workbuddy.cn"
# 轮换后的 refreshToken 落盘路径(由工作流通过缓存还原/保存)
TOKEN_STORE_ENV = "WB_TOKEN_STORE"
# 令牌剩余天数小于等于该值时, 在推送里提醒更新 Secret
EXPIRY_WARN_DAYS = 3

META = {
    "name": "WorkBuddy 每日积分签到",
    "version": "1.5.0",
    "author": "xuwangcheng",
    "description": "WorkBuddy(腾讯 CodeBuddy) 每日签到领积分。支持多账号; 支持 refreshToken 自动续期; 留空账号配置时自动读取本机客户端登录文件。",
    "config_schema": [
        {
            "key": "accounts", "label": "账号列表", "type": "textarea", "required": False,
            "placeholder": "rt:REFRESH_TOKEN#UID#备注\nACCESS_TOKEN#UID#备注",
            "help": "每行一个账号: TOKEN#UID#备注(备注可省略)。TOKEN 填 rt: 开头的是 refreshToken(90 天, 每次自动换新并轮换), 否则按 accessToken 处理。留空则自动读取本机 WorkBuddy 客户端登录文件。",
        },
        {"key": "dry_run", "label": "仅测试(不实际请求)", "type": "bool", "default": False},
        {"key": "wxpusher_app_token", "label": "WxPusher AppToken(可选)", "type": "password",
         "required": False, "help": "配置后签到结果推送到微信"},
        {"key": "wxpusher_uid", "label": "WxPusher UID(可选)", "type": "password", "required": False},
    ],
}


def log(msg):
    print("[%s] %s" % (datetime.datetime.now().strftime("%H:%M:%S"), msg), flush=True)


def read_token_store():
    """读取轮换后的 refreshToken 存储: {uid: refreshToken}。"""
    path = os.environ.get(TOKEN_STORE_ENV)
    if not path or not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            store = json.load(f)
        return {str(k): str(v) for k, v in store.items() if v}
    except (OSError, ValueError):
        return {}


def write_token_store(store):
    path = os.environ.get(TOKEN_STORE_ENV)
    if not path or not store:
        return
    try:
        folder = os.path.dirname(path)
        if folder:
            os.makedirs(folder, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(store, f, ensure_ascii=False)
    except OSError as e:
        log("写入令牌存储失败: %s" % e)


def apply_token_store(accounts):
    """存储里的 refreshToken 优先(轮换后配置那份已失效), 但保留配置值做回退。"""
    store = read_token_store()
    for acc in accounts:
        if acc.get("mode") != "refresh":
            continue
        newer = store.get(acc["uid"])
        if newer and newer != acc["token"]:
            acc["config_token"] = acc["token"]   # Secret 里的值, 存储失效时回退用它
            acc["token"] = newer
            acc["store_used"] = True


def exchange_refresh_token(refresh_token):
    """用 refreshToken 换 accessToken, 返回 (access, new_refresh, error)。"""
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-Refresh-Token": refresh_token,
        "Origin": REFRESH_ORIGIN,
        "Referer": REFRESH_ORIGIN + "/",
        "User-Agent": "WorkBuddyCheckin/1.5",
    }
    req = Request(REFRESH_URL, data=b"{}", headers=headers, method="POST")
    try:
        with urlopen(req, timeout=25) as resp:
            status, body = resp.status, resp.read().decode("utf-8", "replace")
    except HTTPError as e:
        status, body = e.code, e.read().decode("utf-8", "replace")
    except URLError as e:
        return None, None, "刷新请求失败: %s" % e

    try:
        obj = json.loads(body)
    except ValueError:
        return None, None, "刷新返回非 JSON(status=%s)" % status
    data = obj.get("data") if isinstance(obj.get("data"), dict) else obj
    access = data.get("access_token") or data.get("accessToken")
    new_refresh = data.get("refresh_token") or data.get("refreshToken")
    if status == 200 and access:
        return access, new_refresh, None
    msg = obj.get("msg") or obj.get("message") or body[:120]
    if "session revoked" in str(msg).lower():
        # 该账号在客户端里退出登录/被别处登入, 整个会话被吊销, refreshToken 一并失效
        return None, None, ("会话已被吊销(session revoked): 该账号在客户端退出登录或被其他设备登入, "
                            "需在一个独立环境重新登录该账号后用 WB_extract.py --refresh 重新提取")
    return None, None, "刷新失败 status=%s code=%s msg=%s" % (status, obj.get("code"), msg)


def token_file_candidates():
    env = os.environ
    return [c for c in [
        os.path.join(env.get("LOCALAPPDATA", ""), "CodeBuddyExtension", "Data", "Public", "auth",
                     "workbuddy-desktop.info"),
        os.path.join(env.get("APPDATA", ""), "CodeBuddyExtension", "Data", "Public", "auth",
                     "workbuddy-desktop.info"),
        os.path.expanduser("~/Library/Application Support/CodeBuddyExtension/Data/Public/auth/"
                           "workbuddy-desktop.info"),
        os.path.expanduser("~/.config/CodeBuddyExtension/Data/Public/auth/workbuddy-desktop.info"),
    ] if c]


def parse_account_line(line):
    """解析单行: TOKEN#UID#备注 -> dict。备注可省略, 可含 '#'。

    TOKEN 支持两种:
      - accessToken (JWT, 28 天): 直接用
      - refreshToken (90 天, 会自动续期): 写 "rt:xxxx" 前缀, 或不带点的字符串(自动识别)
    """
    line = (line or "").strip()
    if not line:
        return None
    parts = line.split("#")
    token = parts[0].strip()
    uid = parts[1].strip() if len(parts) > 1 else ""
    remark = "#".join(parts[2:]).strip() if len(parts) > 2 else ""
    if not token or not uid:
        return None
    mode = "refresh" if token.count(".") != 2 else "access"
    if token.lower().startswith("rt:"):
        token, mode = token[3:].strip(), "refresh"
        if not token:
            return None
    return {"token": token, "uid": uid, "remark": remark or "(未备注)", "mode": mode}


def load_accounts(config, notes=None):
    accounts = []
    for line in str(config.get("accounts") or "").splitlines():
        acc = parse_account_line(line)
        if acc:
            acc["src"] = "<任务配置>"
            accounts.append(acc)
    if accounts:
        apply_token_store(accounts)
        return accounts

    for path in token_file_candidates():
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception as e:
            log("读取登录文件失败 %s: %s" % (path, e))
            continue
        auth = data.get("auth", {}) or {}
        token = auth.get("accessToken")
        uid = (data.get("account", {}) or {}).get("uid")
        if isinstance(token, dict):
            log("登录文件令牌已被客户端加密(%s), 无法自动读取。" % path)
            log("请在任务配置「账号列表」中手动填写, 每行: ACCESS_TOKEN#UID#备注 (获取方法见渠道配置获取指南)")
            if notes is not None:
                notes.append("本机登录文件令牌已被客户端加密, 需手动填写账号")
            continue
        if token and uid:
            log("从本机登录文件加载账号: %s" % path)
            return [{"token": token, "uid": uid, "remark": "(本机文件)", "src": path}]
    return []


def decode_payload(token):
    """解析 JWT payload, 失败返回空字典。"""
    try:
        part = token.split(".")[1]
        part += "=" * (-len(part) % 4)
        payload = json.loads(base64.urlsafe_b64decode(part).decode("utf-8", "replace"))
        return payload if isinstance(payload, dict) else {}
    except Exception:
        return {}


def decode_exp(token):
    """从 JWT 解析 exp 字段, 失败返回 None。"""
    return decode_payload(token).get("exp")


def api_base(token):
    """接口域名以令牌 issuer 为准(如 www.workbuddy.cn), 缺省回落到 copilot.tencent.com。"""
    iss = str(decode_payload(token).get("iss") or "")
    if "://" in iss:
        host = urlparse(iss).netloc
        if host:
            return "https://" + host
    return DEFAULT_API_BASE


def endpoints(token):
    base = api_base(token)
    return base + "/v2/billing/meter/daily-checkin", base + "/v2/billing/meter/get-user-resource"


def post_json(url, token, uid, body_obj=None):
    data = b"{}" if body_obj is None else json.dumps(body_obj).encode("utf-8")
    headers = {
        "Authorization": "Bearer " + token,
        "Content-Type": "application/json",
        "X-User-Id": uid,
        "User-Agent": "WorkBuddyCheckin/1.4",
    }
    req = Request(url, data=data, headers=headers, method="POST")
    try:
        with urlopen(req, timeout=25) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except URLError as e:
        return 0, "URLError: %s" % e


def parse_result(status, body):
    code = None
    msg = ""
    awarded = None
    streak = None
    try:
        obj = json.loads(body)
        code = obj.get("code")
        msg = obj.get("msg") or obj.get("message") or ""
        data = obj.get("data") or {}
        if isinstance(data, dict):
            if data.get("credit") is not None:
                try:
                    awarded = int(data.get("credit"))
                except (TypeError, ValueError):
                    awarded = None
            if data.get("streak_days") is not None:
                try:
                    streak = int(data.get("streak_days"))
                except (TypeError, ValueError):
                    streak = None
    except ValueError:
        pass

    if status == 200 and code in (0, None):
        extra = (" (连续 %d 天)" % streak) if streak is not None else ""
        return True, "签到成功" + extra + ((" | " + msg) if msg else ""), awarded
    if code == 10001 or "已签到" in body or "already" in body.lower():
        return True, "今日已签到(幂等命中)", 0
    if status == 401:
        return False, "令牌失效(401), 请重新登录 WorkBuddy 客户端并更新账号配置", None
    return False, "签到失败 status=%s code=%s msg=%s" % (status, code, msg), None


def _find_bool(obj, keys):
    """在嵌套响应里找第一个布尔字段(兼容不同版本的 data 结构)。"""
    if isinstance(obj, dict):
        for key in keys:
            if isinstance(obj.get(key), bool):
                return obj[key]
        for value in obj.values():
            found = _find_bool(value, keys)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for value in obj:
            found = _find_bool(value, keys)
            if found is not None:
                return found
    return None


def query_checked(token, uid):
    """查询今日是否已签到。返回 True/False, 查询失败返回 None。"""
    checkin_url, _ = endpoints(token)
    status_url = checkin_url.rsplit("/", 1)[0] + "/checkin-activity-status"
    status, body = post_json(status_url, token, uid)
    if status == 0 or not body:
        return None
    try:
        obj = json.loads(body)
    except ValueError:
        return None
    return _find_bool(obj, ("today_checked_in", "todayCheckedIn", "checked_in"))


def query_balance(token, uid, url):
    status, body = post_json(url, token, uid, RESOURCE_BODY)
    if status != 200:
        return None
    try:
        obj = json.loads(body)
        accts = (obj.get("data", {}) or {}).get("Response", {}) or {}
        accts = (accts.get("Data", {}) or {}).get("Accounts", []) or []
        total = 0.0
        for a in accts:
            v = a.get("CycleCapacityRemainPrecise")
            for fallback in ("CycleCapacityRemain", "CapacityRemainPrecise", "CapacityRemain"):
                if v is None:
                    v = a.get(fallback)
            try:
                total += float(v)
            except (TypeError, ValueError):
                pass
        return int(round(total))
    except (ValueError, AttributeError):
        return None


def run_account(acc, dry):
    remark, token, uid = acc["remark"], acc["token"], acc["uid"]
    mode = acc.get("mode", "access")
    new_refresh = None

    if mode == "refresh" and not dry:
        # 依次尝试: 轮换存储里的值 -> 配置(Secret)里的值。
        # 存储值可能因为该账号在别处重新登录而被吊销, 这时必须回退到 Secret 的新值
        candidates = []
        if acc.get("store_used"):
            candidates.append(("轮换存储", token))
        secret_value = acc.get("config_token")
        if secret_value and secret_value != token:
            candidates.append(("Secret", secret_value))
        if not candidates:
            candidates.append(("配置", token))

        access, new_refresh, error = None, None, None
        for source, value in candidates:
            log("账号[%s] 使用 refreshToken 换新 accessToken(来源: %s)" % (remark, source))
            access, new_refresh, err = exchange_refresh_token(value)
            if access:
                if source != candidates[0][0] and len(candidates) > 1:
                    log("账号[%s] 存储里的 refreshToken 已失效, 已回退到配置并覆盖存储" % remark)
                break
            error = err
            log("账号[%s] %s 的 refreshToken 不可用: %s" % (remark, source, err))
        if not access:
            if "401" in str(error):
                error = "%s (refreshToken 已失效, 请用 WB_extract.py --refresh 重新提取)" % error
            log("账号[%s] ❌ %s" % (remark, error))
            return {"remark": remark, "ok": False, "msg": error, "before": None, "after": None,
                    "gained": None, "expires_at": None, "mode": mode,
                    "rotated": False}
        token = access
        if new_refresh and new_refresh != acc["token"]:
            log("账号[%s] refreshToken 已轮换, 将写入存储" % remark)

    if dry:
        log("账号[%s] [dry-run] 跳过实际请求" % remark)
        return {"remark": remark, "ok": None, "msg": "[dry-run] 未执行",
                "before": None, "after": None, "gained": None,
                "expires_at": (datetime.datetime.fromtimestamp(decode_exp(token)).strftime(
                    "%Y-%m-%d %H:%M:%S") if mode == "access" and decode_exp(token) else None),
                "mode": mode}

    exp = decode_exp(token)
    expires_at = (datetime.datetime.fromtimestamp(exp).strftime("%Y-%m-%d %H:%M:%S")
                  if exp else None)
    if exp:
        remain = datetime.datetime.fromtimestamp(exp) - datetime.datetime.now()
        log("账号[%s] 已加载(uid=%s, 令牌剩余 ~%s)" % (remark, uid, str(remain).split(".")[0]))

    checkin_url, resource_url = endpoints(token)
    log("账号[%s] 接口域名: %s" % (remark, urlparse(checkin_url).netloc))

    before = query_balance(token, uid, resource_url)
    log("账号[%s] 签到前总积分: %s" % (remark, "未知" if before is None else before))

    status, body = post_json(checkin_url, token, uid)
    ok, msg, awarded = parse_result(status, body)
    log("账号[%s] %s %s" % (remark, "✅" if ok else "❌", msg))

    after = query_balance(token, uid, resource_url)
    log("账号[%s] 签到后总积分: %s" % (remark, "未知" if after is None else after))

    if awarded is not None:
        gained = awarded
    elif before is not None and after is not None:
        gained = after - before
    else:
        gained = None
    result = {"remark": remark, "ok": ok, "msg": msg, "before": before, "after": after,
              "gained": gained, "expires_at": expires_at, "mode": mode}
    if new_refresh:
        result["new_refresh"] = new_refresh
        result["access_expires_at"] = expires_at
    return result


def wxpusher_send(config, title, content):
    """推送通知, 返回是否真的发出(没配 AppToken/UID 时返回 False)。"""
    app_token = str(config.get("wxpusher_app_token") or "").strip()
    uid = str(config.get("wxpusher_uid") or "").strip()
    if not app_token or not uid:
        log("未配置 WxPusher, 跳过推送")
        return False
    try:
        payload = {"appToken": app_token, "uids": [uid], "topicIds": [],
                   "summary": title, "content": content.replace("\n", "<br>"),
                   "contentType": 1, "verifyPay": False}
        req = Request(WXPUSHER_API, data=json.dumps(payload).encode("utf-8"),
                      headers={"Content-Type": "application/json;charset=utf-8"}, method="POST")
        with urlopen(req, timeout=10) as resp:
            rj = json.loads(resp.read().decode("utf-8", "replace"))
        ok = rj.get("code") == 1000
        log("WxPusher 推送%s" % ("成功" if ok else "失败: %s" % rj.get("msg")))
        return ok
    except Exception as e:  # noqa: BLE001
        log("WxPusher 推送异常: %s" % e)
        return False


def expiry_warning(expires_at):
    """返回提醒文案; 剩余天数 > EXPIRY_WARN_DAYS 时返回 None。"""
    if not expires_at:
        return None
    try:
        expire = datetime.datetime.strptime(expires_at, "%Y-%m-%d %H:%M:%S")
    except (ValueError, TypeError):
        return None
    days = int(math.ceil((expire - datetime.datetime.now()).total_seconds() / 86400))
    if days < 0:
        return "令牌已于 %s 过期, 请重新登录客户端并用 WB_extract.py 更新 WORKBUDDY_ACCOUNTS" % \
            expires_at[:10]
    if days <= EXPIRY_WARN_DAYS:
        return "令牌将在 %d 天后到期(%s), 请提前用 WB_extract.py 更新 WORKBUDDY_ACCOUNTS" % \
            (days, expires_at[:10])
    return None


def run(config):
    dry = bool(config.get("dry_run"))
    notes = []
    accounts = load_accounts(config, notes)
    if not accounts:
        message = "未找到任何账号"
        if notes:
            message += ": " + "; ".join(notes)
        else:
            message += ": 请在任务配置中填写账号列表, 或在本机登录 WorkBuddy 客户端"
        return {"success": False, "message": message}

    if config.get("status_only"):
        # 供 GitHub Actions 随机时间门控使用: 只查今日是否已签到, 不发签到请求
        results = []
        for acc in accounts:
            token = acc["token"]
            if acc.get("mode") == "refresh":
                token, _new, error = exchange_refresh_token(token)
                if not token:
                    log("账号[%s] %s" % (acc["remark"], error))
                    results.append({"remark": acc["remark"], "checked_in": None})
                    continue
            checked = query_checked(token, acc["uid"])
            state = "已签到" if checked is True else "未签到" if checked is False else "未知"
            log("账号[%s] 今日签到状态: %s" % (acc["remark"], state))
            results.append({"remark": acc["remark"], "checked_in": checked})
        all_checked = all(r["checked_in"] is True for r in results)
        return {
            "success": True,
            "message": "今日已签到" if all_checked else "今日未签到",
            "data": {"checked_in": all_checked, "accounts": results},
        }

    log("共加载 %d 个账号, 开始签到%s" % (len(accounts), " [dry-run]" if dry else ""))
    results = [run_account(acc, dry) for acc in accounts]

    # refreshToken 每次刷新都会轮换, 必须落盘, 否则下次运行就掉线
    if not dry:
        store = read_token_store()
        rotated = 0
        for acc, result in zip(accounts, results):
            if result.get("new_refresh"):
                store[acc["uid"]] = result["new_refresh"]
                rotated += 1
        if rotated:
            write_token_store(store)
            log("已保存 %d 个账号的新 refreshToken" % rotated)

    ok_count = sum(1 for r in results if r.get("ok") is True)
    fail_count = sum(1 for r in results if r.get("ok") is False)

    date_str = datetime.date.today().strftime("%Y-%m-%d")
    if dry:
        title = "WorkBuddy 签到 [dry-run] (%d个账号)" % len(results)
    elif fail_count == 0:
        title = "WorkBuddy 签到全部成功 (%d/%d)" % (ok_count, len(results))
    else:
        title = "WorkBuddy 签到 %d成功 %d失败" % (ok_count, fail_count)

    if not dry and all(acc.get("mode") == "refresh" for acc in accounts):
        title += " [自动续期]"

    # 状态消息附带各账号当前积分(签到后), 界面任务列表直接可见
    if not dry:
        if len(results) == 1:
            after = results[0]["after"]
            title += " | 当前积分 %s" % ("未知" if after is None else after)
        else:
            bal = " · ".join("%s: %s" % (r["remark"], "未知" if r["after"] is None else r["after"])
                             for r in results)
            title += " | " + bal

    lines = ["📅 %s 每日签到 (共 %d 个账号)" % (date_str, len(results)), "─" * 28]
    for r in results:
        mark = "✅" if r.get("ok") is True else "➖" if r.get("ok") is None else "❌"
        if r.get("ok") is True:
            # 成功项压成一行, 积分仍保留
            tail = ""
            if not r.get("dry") and r.get("after") is not None:
                tail = " · 积分 %s→%s" % (
                    "?" if r["before"] is None else r["before"], r["after"])
                if r["gained"]:
                    tail += " (+%d)" % r["gained"]
            lines.append("【%s】%s %s%s" % (r["remark"], mark, r["msg"], tail))
            continue
        lines.append("【%s】%s %s" % (r["remark"], mark, r["msg"]))
        if not r.get("dry"):
            lines.append("  积分: %s" % ("未知" if r["after"] is None else r["after"]))

    # 自动续期状态: 哪些账号这轮换到了新 refreshToken
    renew = []
    for r, acc in zip(results, accounts):
        if acc.get("mode") != "refresh" or r.get("dry"):
            continue
        if r.get("new_refresh"):
            renew.append("%s ✅已换新%s" % (r["remark"], "(存储命中)" if acc.get("store_used") else ""))
        elif r.get("ok") is False:
            renew.append("%s ❌中断" % r["remark"])
    if renew:
        lines.append("续期: " + " · ".join(renew))

    # 401 = 令牌失效, 属于必须人工处理的情况, 按令牌模式给不同指引
    failed_modes = {acc.get("mode") for r, acc in zip(results, accounts) if r.get("ok") is False}
    auth_words = ("401", "令牌失效", "会话已被吊销", "refreshToken")
    auth_failed = [r["remark"] for r in results
                   if r.get("ok") is False and any(w in str(r.get("msg")) for w in auth_words)]
    if auth_failed:
        title = "⚠ " + title
        lines.append("")
        if "refresh" in failed_modes:
            lines += [
                "⚙ 自动续期中断(refreshToken 已失效):",
                "1. 登录该账号的 WorkBuddy 客户端",
                "2. 运行 WB_extract.py --refresh --label <备注>",
                "3. 更新 GitHub secret WORKBUDDY_ACCOUNTS",
                "4. 顺带检查 Actions → Caches 里 wb-tokens-* 是否丢失",
            ]
        if "access" in failed_modes:
            lines += [
                "🔑 令牌已失效(快照模式):",
                "1. 重新登录 WorkBuddy 客户端",
                "2. 运行 WB_extract.py 重新提取",
                "3. 更新 GitHub secret WORKBUDDY_ACCOUNTS",
            ]

    # 到期提醒: 只对快照(accessToken)账号有意义; 自动续期账号的令牌每轮都会换新
    warns = []
    for r, acc in zip(results, accounts):
        if acc.get("mode") == "refresh":
            continue
        tip = expiry_warning(r.get("expires_at"))
        if tip:
            warns.append("【%s】%s" % (r["remark"], tip))
    if warns:
        lines += [""] + warns
        if not auth_failed:
            title = "⏰ " + title

    content = "\n".join(lines)
    log("\n" + content)
    # 只在"签到失败"或"令牌临近到期"时推送, 正常成功不打扰; 且每天最多一条
    pushed = False
    if not dry and (fail_count > 0 or warns):
        if str(os.environ.get("ALERT_SUPPRESS") or "").strip() == "1":
            log("今日已推送过通知, 本次跳过推送")
        else:
            pushed = wxpusher_send(config, title, content)
    elif not dry:
        log("签到正常且令牌有效期充足, 按配置不推送")

    # 上报各账号令牌有效期与积分余额, 平台在任务列表对应列展示
    expires_info = []
    for r, acc in zip(results, accounts):
        if not r.get("expires_at"):
            continue
        label = r["remark"] + ("·自动续期" if acc.get("mode") == "refresh" else "")
        expires_info.append({"label": label, "expires_at": r["expires_at"]})
    balance_info = [{"label": r["remark"], "value": r["after"]}
                    for r in results if not r.get("dry") and r.get("after") is not None]

    return {
        "success": fail_count == 0,
        "message": title,
        "data": {"total": len(results), "ok": ok_count, "fail": fail_count,
                 "expires_info": expires_info, "balance_info": balance_info,
                 "pushed": pushed,
                 "accounts": [{"label": r["remark"], "mode": acc.get("mode"),
                               "ok": r.get("ok"), "expires_at": r.get("expires_at"),
                               "rotated": bool(r.get("new_refresh")),
                               "store_used": bool(acc.get("store_used"))}
                              for r, acc in zip(results, accounts)]},
    }


# ==================== 平台引导代码, 无需修改 ====================
if __name__ == "__main__":
    import json as _json
    import sys as _sys

    try:
        _config = _json.loads(_sys.stdin.read() or "{}")
    except Exception:
        _config = {}
    try:
        _result = run(_config)
        if not isinstance(_result, dict):
            _result = {"success": False, "message": "run() 未返回字典"}
    except Exception as _exc:  # noqa: BLE001
        _result = {"success": False, "message": "脚本异常: %s" % _exc}
    print("__CHECKIN_RESULT__" + _json.dumps(_result, ensure_ascii=False))
