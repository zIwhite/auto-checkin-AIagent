#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""WB_extract.py — 从本机 WorkBuddy 客户端提取 ACCESS_TOKEN#UID#备注。

WorkBuddy 5.x 起把 accessToken 存成 AES-256-GCM 信封({"$wbEncrypted":1,"envelope":...}),
密钥由客户端进程保管。本脚本调用安装目录里真正的 Electron 主程序
(versions\<版本>\WorkBuddy-app.exe) 以 node 模式取到 atRestSecretKey 再解密;
根目录那个几 MB 的 WorkBuddy.exe 只是激活器, 不能用。

用法:
    python WB_extract.py
    set WORKBUDDY_HOME=D:\WB\WorkBuddy && python WB_extract.py
输出的一整行就是 GitHub Secret WORKBUDDY_ACCOUNTS 需要的值(会自动复制到剪贴板)。
"""
import base64
import datetime
import glob
import hashlib
import json
import os
import subprocess
import sys
import tempfile

DEFAULT_HOME = r"D:\WB\WorkBuddy"
AUTH_REL = os.path.join("CodeBuddyExtension", "Data", "Public", "auth", "workbuddy-desktop.info")

SMOKE_JS = "console.log('NODE_OK')"

DECRYPT_JS = r"""
const fs = require('fs');
const crypto = require('crypto');
function out(){ console.log(Array.prototype.join.call(arguments, ' ')); }
function lp(t){ const r = Buffer.from(String(t), 'utf8'); const l = Buffer.alloc(4);
  l.writeUInt32BE(r.length, 0); return Buffer.concat([l, r]); }
function buildAad(keyId){ return Buffer.concat([
  Buffer.from('WB-AAD\x00\x01', 'binary'), lp('WBEV1'), lp('sym-v1'),
  Buffer.from([0,0,0,1]), lp(keyId), Buffer.from([2,0,0]) ]); }

let payload = null;
for (const name of ['electron_browser_workbuddy_storage', 'electron_browser_codebuddy_storage']) {
  let binding;
  try { binding = process._linkedBinding(name); } catch (e) { continue; }
  if (typeof binding.loggerGet !== 'function') continue;
  try {
    const parsed = JSON.parse(binding.loggerGet());
    if (parsed && typeof parsed.atRestSecretKey === 'string') { payload = parsed; break; }
  } catch (e) {}
}
if (!payload) { out('ERROR=客户端没有返回 atRestSecretKey'); process.exit(2); }

const key = crypto.createHash('sha256').update(payload.atRestSecretKey, 'utf8').digest();
const data = JSON.parse(fs.readFileSync(process.env.WB_AUTH_FILE, 'utf8').replace(/^\uFEFF/, ''));
const token = (data.auth || {}).accessToken;
const accounts = data.accounts || [];
const account = accounts.find((a) => a.lastLogin) || accounts[0] || data.account || {};

function decrypt(value) {
  const env = JSON.parse(Buffer.from(value.envelope, 'base64').toString('utf8'));
  const keyId = crypto.createHash('sha256').update(key).digest('hex').slice(0, 16);
  if (env.keyId && env.keyId !== keyId) throw new Error('密钥与登录态不匹配');
  const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(env.nonce, 'base64'));
  d.setAAD(buildAad(keyId));
  d.setAuthTag(Buffer.from(env.authTag, 'base64'));
  return Buffer.concat([d.update(Buffer.from(env.ciphertext, 'base64')), d.final()]).toString('utf8');
}

try {
  const plain = typeof token === 'string' ? token : decrypt(token);
  if (!account.uid) throw new Error('登录态里没有 uid');
  out('RESULT=' + plain + '#' + account.uid + '#主号');
} catch (e) {
  out('ERROR=' + e.message);
  process.exit(1);
}
"""


def auth_file():
    if os.environ.get("WORKBUDDY_AUTH_FILE"):
        return os.environ["WORKBUDDY_AUTH_FILE"]
    for base in (os.environ.get("LOCALAPPDATA"), os.environ.get("APPDATA")):
        if base:
            path = os.path.join(base, AUTH_REL)
            if os.path.isfile(path):
                return path
    return None


def run(exe, js, env):
    handle, path = tempfile.mkstemp(prefix="wb_", suffix=".js")
    with os.fdopen(handle, "w", encoding="utf-8") as f:
        f.write(js)
    kwargs = {"capture_output": True, "encoding": "utf-8", "errors": "replace", "timeout": 60}
    if sys.platform == "win32":
        kwargs["creationflags"] = 0x08000000  # 不弹黑框
    try:
        return subprocess.run([exe, "-e", 'require("%s")' % path.replace("\\", "/")],
                              env=env, **kwargs)
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def find_app_exe(home):
    """优先 versions\\<ver>\\WorkBuddy-app.exe, 再逐个 smoke test 确认进得了 node 模式。"""
    candidates = []
    if os.environ.get("WORKBUDDY_CLIENT_EXE"):
        candidates.append(os.environ["WORKBUDDY_CLIENT_EXE"])
    candidates.extend(sorted(glob.glob(os.path.join(home, "versions", "*", "WorkBuddy-app.exe")),
                             reverse=True))
    candidates.extend(glob.glob(os.path.join(home, "versions", "*", "*.exe")))
    candidates.extend(glob.glob(os.path.join(home, "*.exe")))

    env = os.environ.copy()
    env["ELECTRON_RUN_AS_NODE"] = "1"
    env.pop("NODE_OPTIONS", None)
    for path in candidates:
        if not os.path.isfile(path):
            continue
        lower = path.lower()
        if "uninstall" in lower or "update" in lower or "repair" in lower:
            continue
        try:
            proc = run(path, SMOKE_JS, env)
        except Exception:
            continue
        if "NODE_OK" in (proc.stdout or ""):
            return path
    return None


def jwt_payload(token):
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        obj = json.loads(base64.urlsafe_b64decode(payload))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def jwt_expire(token):
    exp = jwt_payload(token).get("exp")
    try:
        return datetime.datetime.fromtimestamp(exp) if exp else None
    except (TypeError, ValueError, OSError):
        return None


def jwt_identity(token):
    """从 JWT 里取账号标识(不含敏感长串), 用于判断两个 token 是不是同一个号。"""
    payload = jwt_payload(token)
    for key in ("sub", "uid", "userId", "user_id", "userName", "username", "email", "phone"):
        value = payload.get(key)
        if isinstance(value, str) and value:
            if key in ("email", "phone") and len(value) > 6:
                value = value[:3] + "***" + value[-4:]
            return "%s=%s" % (key, value)
    return None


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
    except Exception:
        pass
    for cmd in (["clip"], ["pbcopy"]):
        try:
            subprocess.run(cmd, input=text.encode("utf-8"), check=True)
            return True
        except Exception:
            continue
    return False


def main():
    path = auth_file()
    if not path or not os.path.isfile(path):
        print("未找到 workbuddy-desktop.info, 请确认本机登录过 WorkBuddy 客户端")
        return 1
    print("登录文件:", path)

    with open(path, "r", encoding="utf-8-sig") as f:
        data = json.load(f)
    auth = data.get("auth") or {}
    token = auth.get("accessToken")
    accounts = data.get("accounts") or []
    account = next((a for a in accounts if a.get("lastLogin")), None)
    if account is None:
        account = accounts[0] if accounts else (data.get("account") or {})
    uid = account.get("uid")

    line = None
    if isinstance(token, str) and token and uid:
        line = "%s#%s#主号" % (token, uid)
    elif isinstance(token, dict):
        home = os.environ.get("WORKBUDDY_HOME", DEFAULT_HOME)
        print("accessToken 是加密信封, 正在定位客户端主程序...")
        exe = find_app_exe(home)
        if not exe:
            print("没找到能进 node 模式的客户端主程序。")
            print(r"通常位于 %s\versions\<版本>\WorkBuddy-app.exe" % home)
            print("可用 WORKBUDDY_CLIENT_EXE 指定完整路径后重试。")
            return 1
        print("使用客户端:", exe)
        env = os.environ.copy()
        env["ELECTRON_RUN_AS_NODE"] = "1"
        env.pop("NODE_OPTIONS", None)
        env["WB_AUTH_FILE"] = path
        proc = run(exe, DECRYPT_JS, env)
        for out in (proc.stdout or "").splitlines():
            if out.startswith("RESULT="):
                line = out[len("RESULT="):]
            elif out.startswith("ERROR="):
                print("解密失败:", out[len("ERROR="):])
        if not line:
            for err in (proc.stderr or "").splitlines()[:3]:
                if err.strip():
                    print("客户端:", err.strip())
            return 1
    else:
        print("登录态里没有可用的 accessToken")
        return 1

    expire = jwt_expire(line.split("#")[0])
    if expire:
        days = (expire - datetime.datetime.now()).days
        print("令牌过期: %s (%s)" % (expire.strftime("%Y-%m-%d %H:%M"),
                                    "剩余 %d 天" % days if days >= 0 else "已过期 %d 天" % -days))

    # 指纹 + 文件时间: 换账号后重复运行时, 用来判断客户端有没有真正写盘
    token = line.split("#")[0]
    fingerprint = hashlib.sha256(token.encode("utf-8")).hexdigest()[:8]
    mtime = datetime.datetime.fromtimestamp(os.path.getmtime(path))
    print("令牌指纹: %s (换账号后如果指纹没变, 说明客户端还没写新登录态)" % fingerprint)
    ident = jwt_identity(token)
    if ident:
        print("令牌内账号标识: %s" % ident)
    print("文件更新时间: %s" % mtime.strftime("%Y-%m-%d %H:%M:%S"))
    last_refresh = auth.get("lastRefreshTime")
    if isinstance(last_refresh, (int, float)):
        if last_refresh > 10 ** 12:
            last_refresh //= 1000
        print("上次刷新时间: %s" % datetime.datetime.fromtimestamp(last_refresh)
              .strftime("%Y-%m-%d %H:%M:%S"))
    uids = [str(a.get("uid")) for a in accounts if a.get("uid")]
    if uids:
        print("文件内账号 uid: %s" % ", ".join(uids))
    for item in accounts:
        keys = ",".join(sorted(item.keys()))
        print("  - uid=%s%s 字段: %s" % (item.get("uid"), " (当前登录)" if item.get("lastLogin") else "",
                                       keys))
    print("当前 uid: %s" % uid)

    print("\n复制下面这一整行, 填入 GitHub Secret WORKBUDDY_ACCOUNTS:")
    print(line)
    if copy_to_clipboard(line):
        print("\n(已复制到剪贴板)")
    return 0


if __name__ == "__main__":
    try:
        code = main()
    except Exception as exc:
        print("脚本异常:", exc)
        code = 1
    if sys.stdin and sys.stdin.isatty():
        try:
            input("\n按回车键退出...")
        except EOFError:
            pass
    sys.exit(code)
