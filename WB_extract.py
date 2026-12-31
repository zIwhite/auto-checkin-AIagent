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
import re
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

DEFAULT_HOME = r"D:\WB\WorkBuddy"
VERSION = "1.6.0"
AUTH_REL = os.path.join("CodeBuddyExtension", "Data", "Public", "auth", "workbuddy-desktop.info")
# 5.13 起的新位置: %USERPROFILE%\.workbuddy\auth\workbuddy-desktop.info
NEW_AUTH_REL = os.path.join(".workbuddy", "auth", "workbuddy-desktop.info")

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

function walk(obj, prefix, acc) {
  if (!obj || typeof obj !== 'object') return;
  if (Array.isArray(obj)) { obj.forEach((v, i) => walk(v, prefix + '[' + i + ']', acc)); return; }
  for (const k of Object.keys(obj)) {
    const v = obj[k];
    const p = prefix ? prefix + '.' + k : k;
    if (v && typeof v === 'object' && v.$wbEncrypted) { acc.push(p); continue; }
    walk(v, p, acc);
  }
}
const envs = [];
walk(data, '', envs);
out('ENVELOPES=' + envs.join(','));

function soft(value) {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object' && value.$wbEncrypted) {
    try { return decrypt(value); } catch (e) { return ''; }
  }
  return '';
}
const prof = data.account || (accounts[0] || {});
out('PROFILE=' + [soft(prof.nickname), soft(prof.phoneNumber), prof.uin || '', prof.oneidAccountId || '']
  .map((x) => String(x === null || x === undefined ? '' : x)).join('\u0001'));

try {
  const plain = typeof token === 'string' ? token : decrypt(token);
  if (!account.uid) throw new Error('登录态里没有 uid');
  out('RESULT=' + plain + '#' + account.uid);
} catch (e) {
  out('ERROR=' + e.message);
  process.exit(1);
}
out('REFRESH=' + soft((data.auth || {}).refreshToken));
out('DOMAIN=' + String((data.auth || {}).domain || ''));
out('EXPIRESIN=' + String((data.auth || {}).expiresIn || ''));
out('REFRESHEXPIRESIN=' + String((data.auth || {}).refreshExpiresIn || ''));
"""


def auth_candidates():
    r"""列出所有可能存在的登录文件, 顺序即优先级。

    5.13+ 把登录态迁到了用户目录 ~/.workbuddy/auth/, 旧的 AppData\Local\CodeBuddyExtension
    会保留但不再更新, 所以新路径必须排在前面。
    """
    paths = [os.environ["WORKBUDDY_AUTH_FILE"]] if os.environ.get("WORKBUDDY_AUTH_FILE") else []
    home_dir = os.path.expanduser("~")
    paths.append(os.path.join(home_dir, NEW_AUTH_REL))
    for base in (os.environ.get("LOCALAPPDATA"), os.environ.get("APPDATA")):
        if base:
            paths.append(os.path.join(base, AUTH_REL))
    # 兜底: 用户目录与 AppData 下任何带 buddy 的 auth 目录
    for base in (home_dir, os.environ.get("LOCALAPPDATA"), os.environ.get("APPDATA")):
        if not base or not os.path.isdir(base):
            continue
        try:
            names = os.listdir(base)
        except OSError:
            continue
        for name in names:
            if "buddy" not in name.lower():
                continue
            for rel in (("auth",), ("Data", "Public", "auth"), ("Data", "auth")):
                folder = os.path.join(base, name, *rel)
                if not os.path.isdir(folder):
                    continue
                try:
                    files = os.listdir(folder)
                except OSError:
                    continue
                for item in files:
                    if item.lower().endswith((".info", ".json")) and ".observation" not in item.lower():
                        paths.append(os.path.join(folder, item))
    seen, out = set(), []
    for path in paths:
        key = os.path.normcase(os.path.abspath(path))
        if key not in seen:
            seen.add(key)
            out.append(path)
    return out


def pick_auth_file():
    """返回 (选中的文件, 所有存在的候选文件列表)。按优先级取第一个存在的:
    新路径 ~/.workbuddy/auth/ -> 旧路径 AppData\\...\\CodeBuddyExtension -> 兜底扫描结果。
    """
    found = []
    for path in auth_candidates():
        if os.path.isfile(path):
            try:
                found.append((path, os.path.getmtime(path), os.path.getsize(path)))
            except OSError:
                pass
    if not found:
        return None, []
    if os.environ.get("WORKBUDDY_AUTH_FILE"):
        return os.environ["WORKBUDDY_AUTH_FILE"], found
    return found[0][0], found


def sha8(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:8]


def fmt_ts(value):
    """把 epoch 秒/毫秒或 ISO 字符串统一格式化为本地时间文本, 认不出就返回 None。"""
    if isinstance(value, (int, float)) and value > 0:
        if value > 10 ** 12:
            value /= 1000.0
        try:
            return datetime.datetime.fromtimestamp(value).strftime("%Y-%m-%d %H:%M:%S")
        except (OSError, ValueError, OverflowError):
            return None
    if isinstance(value, str) and value.strip():
        try:
            return datetime.datetime.fromisoformat(value.strip().replace("Z", "")).strftime(
                "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None
    return None


SNAPSHOT = os.path.join(tempfile.gettempdir(), "wb_extract_snapshot.json")


def compare_snapshot(current):
    """与上次运行对比, 直接给出「客户端有没有写盘 / 令牌有没有变」的结论。"""
    prev = None
    if os.path.isfile(SNAPSHOT):
        try:
            with open(SNAPSHOT, "r", encoding="utf-8") as f:
                prev = json.load(f)
        except Exception:
            prev = None
    if prev:
        print("\n=== 与上次运行对比 ===")
        if prev.get("file") and prev.get("file") != current.get("file"):
            print("登录文件: 换了路径 %s -> %s" % (prev.get("file"), current.get("file")))
        for label, key in (("登录文件内容", "file_sha"), ("accessToken 信封", "envelope_sha"),
                           ("解密出的令牌", "token_sha"), ("当前 uid", "uid")):
            before, after = prev.get(key), current.get(key)
            if before == after:
                print("%s: 未变化 (%s)" % (label, after))
            else:
                print("%s: 已变化 (%s -> %s)" % (label, before, after))
        if prev.get("file_sha") == current.get("file_sha"):
            print("结论: ⚠ 登录文件自上次运行以来一字未改 → 客户端没有写盘, 读到的还是旧账号")
        elif prev.get("token_sha") == current.get("token_sha"):
            print("结论: ⚠ 文件变了但令牌没变 → 两个账号对应同一个令牌(很可能是同一个号)")
        else:
            print("结论: ✅ 令牌已变化 → 这次读到的是新登录的账号")
    try:
        with open(SNAPSHOT, "w", encoding="utf-8") as f:
            json.dump(current, f, ensure_ascii=False)
    except OSError:
        pass


SCAN_STATE = os.path.join(tempfile.gettempdir(), "wb_scan_state.json")
SCAN_EXT = (".info", ".json", ".db", ".ldb", ".sqlite", ".sqlite3", ".dat", ".bin", ".log")
SCAN_SKIP = {"node_modules", "cache", "cacheddata", "gpucache", "blob_storage", "logs",
             "crashpad", "temp", "tmp", "packages", "installer"}


def scan_roots():
    roots = []
    if os.environ.get("WORKBUDDY_SCAN_ROOTS"):
        roots.extend([p.strip() for p in os.environ["WORKBUDDY_SCAN_ROOTS"].split(";") if p.strip()])
    for base in (os.environ.get("LOCALAPPDATA"), os.environ.get("APPDATA")):
        if base:
            roots.append(base)
    home = os.environ.get("WORKBUDDY_HOME", DEFAULT_HOME)
    if os.path.isdir(home):
        roots.append(home)
    dot = os.path.join(os.path.expanduser("~"), ".workbuddy")
    if os.path.isdir(dot):
        roots.append(dot)
    return [r for r in roots if os.path.isdir(r)]


def scan_files(days=3):
    """扫描候选目录里近 N 天写过的数据文件, 返回 {路径: [mtime, 字节数]}。"""
    cutoff = time.time() - days * 86400
    state, started = {}, time.time()
    for root in scan_roots():
        for dirpath, dirnames, filenames in os.walk(root):
            if time.time() - started > 40:
                print("(扫描超时, 已提前结束; 可用 WORKBUDDY_SCAN_ROOTS 指定更小的目录)")
                return state
            depth = dirpath[len(root):].count(os.sep)
            dirnames[:] = [d for d in dirnames if d.lower() not in SCAN_SKIP and depth < 6]
            for name in filenames:
                if not name.lower().endswith(SCAN_EXT):
                    continue
                full = os.path.join(dirpath, name)
                try:
                    st = os.stat(full)
                except OSError:
                    continue
                if st.st_mtime >= cutoff:
                    state[full] = [int(st.st_mtime), st.st_size]
    return state


def do_scan():
    """记录/对比客户端数据目录的文件变化, 用来证明切换账号时到底写了哪些文件。"""
    current = scan_files()
    prev = {}
    if os.path.isfile(SCAN_STATE):
        try:
            with open(SCAN_STATE, "r", encoding="utf-8") as f:
                prev = json.load(f)
        except Exception:
            prev = {}
    print("扫描目录: %s" % ", ".join(scan_roots()))
    print("近 3 天改动过的数据文件: %d 个" % len(current))
    if prev:
        changed = [p for p in current if prev.get(p, [None])[0] != current[p][0]]
        added = [p for p in changed if p not in prev]
        deleted = [p for p in prev if p not in current]
        print("\n=== 自上次扫描以来的变化 ===")
        for path in sorted(changed, key=lambda p: -current[p][0])[:25]:
            tag = "新增" if path in added else "改写"
            print("  %s %s (%s)" % (tag, path, datetime.datetime.fromtimestamp(
                current[path][0]).strftime("%Y-%m-%d %H:%M:%S")))
        for path in deleted[:10]:
            print("  删除 %s" % path)
        if not changed and not deleted:
            print("  (没有任何文件变化 → 这次切号客户端什么都没落盘)")
        if not any(os.path.basename(p).lower() == "workbuddy-desktop.info" for p in changed):
            print("\n结论: ⚠ workbuddy-desktop.info 不在变化列表里 → 是否有另一个账号目录/另一份客户端?")
    else:
        print("\n已记录基线。现在去客户端里切换到另一个账号, 然后重新运行:")
        print("  python WB_extract.py --scan")
    try:
        with open(SCAN_STATE, "w", encoding="utf-8") as f:
            json.dump(current, f, ensure_ascii=False)
    except OSError:
        pass
    return 0


REFRESH_PATHS = (
    "/api/v1/auth/refresh", "/api/auth/refresh", "/v1/auth/refresh", "/v2/auth/refresh",
    "/api/v1/oauth/refresh", "/oauth/token", "/api/v1/oauth/token", "/api/v1/login/refresh",
    "/api/v1/user/refresh-token", "/v2/billing/auth/refresh",
)
REFRESH_HOSTS = ("https://www.workbuddy.cn", "https://copilot.tencent.com")


def http_post(url, payload, timeout=8):
    body = json.dumps(payload).encode("utf-8")
    req = Request(url, data=body, method="POST",
                  headers={"Content-Type": "application/json",
                           "User-Agent": "WorkBuddyCheckin/1.4"})
    try:
        with urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except URLError as e:
        return 0, "URLError: %s" % e
    except Exception as e:  # noqa: BLE001
        return 0, "ERROR: %s" % e


def redact(text, limit=180):
    """把响应里的长 token 打码, 避免把凭证贴到聊天里。"""
    text = re.sub(r"[A-Za-z0-9_\-]{60,}", lambda m: "%s...(len=%d)" % (m.group(0)[:8], len(m.group(0))),
                  text)
    return text.replace("\n", " ")[:limit]


def discover_client_strings(home):
    """扫客户端资源包, 找出刷新接口线索。

    返回 (refresh_urls, auth_urls, contexts):
      refresh_urls  带 refresh/token 的完整 URL
      auth_urls     带 auth/login/oauth 的完整 URL(用于判断鉴权域名与路径风格)
      contexts      出现 "refresh" 字样处的上下文片段(常能直接看出接口地址)
    """
    roots = glob.glob(os.path.join(home, "versions", "*", "resources"))
    roots.append(os.path.join(home, "resources"))
    pattern = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,200}")
    keyword = re.compile(rb"refresh", re.I)
    refresh_urls, auth_urls, contexts = [], [], []
    seen_url, seen_ctx, total = set(), set(), 0
    for root in roots:
        for dirpath, _dirs, files in os.walk(root):
            for name in files:
                path = os.path.join(dirpath, name)
                if not name.lower().endswith((".js", ".mjs", ".cjs", ".json", ".asar")):
                    continue
                try:
                    if os.path.getsize(path) > 40 * 1024 * 1024 or total > 400 * 1024 * 1024:
                        continue
                    with open(path, "rb") as f:
                        blob = f.read()
                except OSError:
                    continue
                total += len(blob)
                for match in pattern.findall(blob):
                    url = match.decode("utf-8", "replace").strip("\",')")
                    low = url.lower()
                    if url in seen_url or "logout" in low:
                        continue
                    seen_url.add(url)
                    if "refresh" in low or "token" in low:
                        refresh_urls.append(url)
                    elif "auth" in low or "login" in low or "oauth" in low:
                        auth_urls.append(url)
                for hit in keyword.finditer(blob):
                    start = max(0, hit.start() - 130)
                    window = blob[start:hit.end() + 130]
                    text = "".join(chr(b) if 32 <= b < 127 else " " for b in window)
                    text = " ".join(text.split())
                    if text in seen_ctx:
                        continue
                    if not any(k in text for k in ("/", "url", "Url", "URL", "path", "api")):
                        continue
                    seen_ctx.add(text)
                    if len(contexts) < 40:
                        contexts.append(text)
    return refresh_urls[:30], auth_urls[:40], contexts


def do_probe():
    """探测 refreshToken 换 accessToken 的官方端点, 成功与否都打印证据。"""
    path, _found = pick_auth_file()
    if not path or not os.path.isfile(path):
        print("未找到 workbuddy-desktop.info")
        return 1
    with open(path, "rb") as fb:
        data = json.loads(fb.read().decode("utf-8-sig"))
    auth = data.get("auth") or {}
    refresh = auth.get("refreshToken")
    domain = str(auth.get("domain") or "")
    refresh_span = auth.get("refreshExpiresIn")
    if isinstance(refresh, dict):
        print("登录文件:", path)
        print("refreshToken 是加密信封, 正在解密...")
        fields, err = client_dump(path)
        if err:
            print(err)
            return 1
        refresh = fields.get("REFRESH") or ""
        domain = fields.get("DOMAIN") or domain
        if fields.get("REFRESHEXPIRESIN"):
            refresh_span = fields["REFRESHEXPIRESIN"]
    if not refresh:
        print("登录文件里没有 refreshToken, 无法自动续期")
        return 1

    print("登录文件:", path)
    print("auth.domain:", domain or "(空)")
    if isinstance(refresh_span, (int, float, str)) and str(refresh_span).isdigit():
        print("refreshToken 有效期: %d 天" % round(int(refresh_span) / 86400.0, 1))
    print("refreshToken: %s...(共 %d 字符)" % (refresh[:8], len(refresh)))

    home = os.environ.get("WORKBUDDY_HOME", DEFAULT_HOME)
    print("\n在客户端资源里搜索刷新接口...")
    refresh_urls, auth_urls, contexts = discover_client_strings(home)
    for url in refresh_urls:
        print("  refresh:", url)
    for url in auth_urls[:12]:
        print("  auth   :", url)
    if contexts:
        print("  含 refresh 的代码片段(前 8 条):")
        for text in contexts[:8]:
            print("    ...", text[:220])
    if not (refresh_urls or auth_urls or contexts):
        print("   (没搜到任何线索, 改用内置候选)")

    hosts = []
    if domain:
        hosts.append(domain if domain.startswith("http") else "https://" + domain)
    hosts.extend(REFRESH_HOSTS)
    # 代码片段里的相对路径(如 "/v2/user/auth/refresh")拼上域名, 往往就是真接口
    hint_paths = []
    for text in contexts:
        for path in re.findall(r"/[/A-Za-z0-9._\-]{2,90}refresh[A-Za-z0-9._/\-]{0,60}", text,
                               re.I):
            if path.startswith("//") or "http" in path.lower():
                continue
            if path not in hint_paths:
                hint_paths.append(path)
    for path in hint_paths[:10]:
        print("  路径线索:", path)
    candidates = list(refresh_urls)
    for host in hosts:
        for path in hint_paths:
            candidates.append(host.rstrip("/") + path)
    for host in hosts:
        for api in REFRESH_PATHS:
            candidates.append(host.rstrip("/") + api)
    seen, ordered = set(), []
    for url in candidates:
        if url not in seen:
            seen.add(url)
            ordered.append(url)

    bodies = ({"refreshToken": refresh},
              {"grant_type": "refresh_token", "refresh_token": refresh})
    print("\n逐个尝试 %d 个候选端点(每个最多 8 秒)..." % len(ordered))
    for url in ordered[:40]:
        for index, body in enumerate(bodies):
            status, text = http_post(url, body)
            if status == 0:
                print("  网络错误 %s -> %s" % (url, text[:80]))
                break
            print("  [%s] %s  %s" % (status, url, redact(text)))
            if status == 200 and ("accessToken" in text or "access_token" in text):
                print("\n✅ 可用端点: %s" % url)
                print("   请求体字段: %s" % ", ".join(sorted(body.keys())))
                return 0
            if status not in (400, 404, 405, 415):
                break
            if index == 0 and status == 400:
                continue  # 换一种请求体再试
            break
    print("\n❌ 没找到可用端点")
    return 1


def client_dump(path):
    """用客户端 node 模式解密登录文件, 返回 (字段字典, 错误信息)。"""
    home = os.environ.get("WORKBUDDY_HOME", DEFAULT_HOME)
    exe = find_app_exe(home)
    if not exe:
        return None, (r"没找到能进 node 模式的客户端主程序, 通常位于 %s\versions\<版本>\WorkBuddy-app.exe"
                      % home)
    env = os.environ.copy()
    env["ELECTRON_RUN_AS_NODE"] = "1"
    env.pop("NODE_OPTIONS", None)
    env["WB_AUTH_FILE"] = path
    proc = run(exe, DECRYPT_JS, env)
    fields = {"_exe": exe}
    for line in (proc.stdout or "").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            fields[key] = value
    return fields, None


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


def account_label():
    """账号备注, 用于通知/任务列表里区分多个账号: --label 小号 或环境变量 WORKBUDDY_LABEL。"""
    for index, arg in enumerate(sys.argv):
        if arg == "--label" and index + 1 < len(sys.argv):
            return sys.argv[index + 1].strip() or "主号"
        if arg.startswith("--label="):
            return arg.split("=", 1)[1].strip() or "主号"
    return (os.environ.get("WORKBUDDY_LABEL") or "").strip() or "主号"


def main():
    print("WB_extract v%s (Python %s, %s)" % (VERSION, sys.version.split()[0], sys.platform))
    print("支持参数: --refresh(输出 rt: 开头的 refreshToken) --label 备注 --scan --probe")
    if "--version" in sys.argv:
        return 0
    if "--scan" in sys.argv:
        return do_scan()
    if "--probe" in sys.argv:
        return do_probe()
    label = account_label()
    path, found = pick_auth_file()
    if not path or not os.path.isfile(path):
        print("未找到 workbuddy-desktop.info, 请确认本机登录过 WorkBuddy 客户端")
        print("已检查以下路径:")
        for item in auth_candidates():
            print("  -", item)
        return 1
    print("登录文件:", path)
    if len(found) > 1:
        print("发现多个候选登录文件(按优先级选用第一个存在的; 旧路径可能已停止更新):")
        for item, mtime, size in sorted(found, key=lambda x: -x[1]):
            print("  - %s (%s, %d 字节)%s" % (
                item, datetime.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M:%S"),
                size, "  <= 当前使用" if item == path else ""))

    with open(path, "rb") as fb:
        raw = fb.read()
    file_sha = hashlib.sha256(raw).hexdigest()[:8]
    data = json.loads(raw.decode("utf-8-sig"))
    auth = data.get("auth") or {}
    token = auth.get("accessToken")
    accounts = data.get("accounts") or []
    account = next((a for a in accounts if a.get("lastLogin")), None)
    if account is None:
        account = accounts[0] if accounts else (data.get("account") or {})
    uid = account.get("uid")

    line = None
    profile = None
    fields = None
    if isinstance(token, str) and token and uid:
        line = "%s#%s#%s" % (token, uid, label)
    elif isinstance(token, dict):
        print("accessToken 是加密信封, 正在定位客户端主程序...")
        fields, err = client_dump(path)
        if err:
            print(err)
            print("可用 WORKBUDDY_CLIENT_EXE 指定完整路径后重试。")
            return 1
        print("使用客户端:", fields.get("_exe"))
        if "ENVELOPES" in fields:
            print("文件内加密字段:", fields.get("ENVELOPES") or "(无)")
        if fields.get("PROFILE"):
            profile = fields["PROFILE"].split("\x01")
        if fields.get("ERROR"):
            print("解密失败:", fields["ERROR"])
        parts = (fields.get("RESULT") or "").split("#")
        if len(parts) >= 2:
            line = "%s#%s#%s" % (parts[0], parts[1], label)
        if not line:
            return 1
    else:
        print("登录态里没有可用的 accessToken")
        return 1

    output_line = None
    if "--refresh" in sys.argv:
        refresh_value = auth.get("refreshToken")
        if isinstance(refresh_value, dict):
            if fields is None:
                fields, err = client_dump(path)
                if err:
                    print(err)
                    return 1
            refresh_value = fields.get("REFRESH") or ""
        if not refresh_value:
            print("登录文件里没有 refreshToken")
            return 1
        output_line = "rt:%s#%s#%s" % (refresh_value, uid, label)
        print("已改用 refreshToken 模式(有效期 90 天, 每次刷新会自动轮换)")
        print("提示: 用这种方式后, 客户端那份登录态在下次刷新时可能失效, 需要时重新登录即可")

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
    print("登录文件指纹: %s (整个文件的内容哈希)" % file_sha)
    env_value = auth.get("accessToken")
    if isinstance(env_value, dict):
        print("accessToken 信封指纹: %s (密钥+密文, 客户端写盘就会变)" % sha8(
            str(env_value.get("envelope", ""))))
    print("auth 字段: %s" % ", ".join(sorted(auth.keys())))
    for label_key, lifetime_key in (("expiresAt", "expiresIn"), ("refreshExpiresAt", "refreshExpiresIn")):
        moment = fmt_ts(auth.get(label_key))
        span = auth.get(lifetime_key)
        if moment or isinstance(span, (int, float)):
            print("%s: %s (有效期 %s)" % (
                label_key, moment or "?", "%d 天" % round(span / 86400.0, 1)
                if isinstance(span, (int, float)) and span else "?"))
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
    if profile:
        nick = profile[0] if profile else ""
        phone = profile[1] if len(profile) > 1 else ""
        if len(phone) >= 7:
            phone = phone[:3] + "****" + phone[-4:]
        print("登录账号: 昵称=%s 手机=%s uin=%s" % (nick or "?", phone or "?",
                                                (profile[2] if len(profile) > 2 else "") or "?"))

    compare_snapshot({
        "file": os.path.normcase(os.path.abspath(path)),
        "file_sha": file_sha,
        "envelope_sha": (sha8(str(env_value.get("envelope", ""))) if isinstance(env_value, dict)
                         else sha8(str(env_value or ""))),
        "token_sha": fingerprint,
        "uid": str(uid),
        "at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    })

    output_line = output_line or line
    is_refresh = output_line.startswith("rt:")
    print("\n这一行是: %s" % ("refreshToken (rt: 开头, 90 天, 可自动续期)"
                          if is_refresh else "accessToken (28 天快照, 到期需重新提取)"))
    print("\n复制下面这一整行, 填入 GitHub Secret WORKBUDDY_ACCOUNTS:")
    print(output_line)
    if copy_to_clipboard(output_line):
        print("\n(已复制到剪贴板)")
    print("(当前备注「%s」; 要给另一个账号换备注: python WB_extract.py --label 小号)" % label)
    if not is_refresh:
        print("(想要 90 天且自动续期的那一行: 加 --refresh, 即 python WB_extract.py --refresh)")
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
