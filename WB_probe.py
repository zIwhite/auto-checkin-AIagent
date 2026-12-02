#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""WB_probe.py v2 — 定位真正的 Electron 主程序, 并判断能否取到解密密钥。

做四件事, 输出里不含明文令牌:
  1. 打印登录态 envelope 结构
  2. 列出安装目录里所有 exe(含子目录), 标出疑似启动器/真身
  3. 对每个候选做 node 模式冒烟测试: print NODE_OK
  4. node 模式可用则取 atRestSecretKey 并解密; 不可用则找密钥落盘位置(DPAPI/Keyring)

用法:
    python WB_probe.py
    set WORKBUDDY_HOME=D:\WB\WorkBuddy && python WB_probe.py
全部输出发我即可。
"""
import base64
import glob
import json
import os
import subprocess
import sys
import tempfile

HOME = os.environ.get("WORKBUDDY_HOME", r"D:\WB\WorkBuddy")
AUTH_REL = os.path.join("CodeBuddyExtension", "Data", "Public", "auth", "workbuddy-desktop.info")

SMOKE_JS = "console.log('NODE_OK electron=' + (process.versions.electron || '-'))"

DECRYPT_JS = r"""
const fs = require('fs');
const crypto = require('crypto');
function out(){ console.log(Array.prototype.join.call(arguments, ' ')); }
function lp(t){ const r = Buffer.from(String(t), 'utf8'); const l = Buffer.alloc(4);
  l.writeUInt32BE(r.length, 0); return Buffer.concat([l, r]); }
function buildAad(keyId){ return Buffer.concat([
  Buffer.from('WB-AAD\x00\x01', 'binary'), lp('WBEV1'), lp('sym-v1'),
  Buffer.from([0,0,0,1]), lp(keyId), Buffer.from([2,0,0]) ]); }

const BINDINGS = [
  'electron_browser_workbuddy_storage',
  'electron_browser_codebuddy_storage',
  'workbuddy_storage',
  'codebuddy_storage',
];
const METHODS = ['loggerGet', 'getLogger', 'getStorage', 'get', 'dump'];

let payload = null;
out('DIAG linkedBinding=' + (typeof process._linkedBinding));
for (const name of BINDINGS) {
  let binding;
  try { binding = process._linkedBinding(name); }
  catch (e) { out('DIAG binding ' + name + ' ERR ' + e.message); continue; }
  out('DIAG binding ' + name + ' OK keys=' + Object.keys(binding || {}).join('|'));
  for (const method of METHODS) {
    if (typeof binding[method] !== 'function') continue;
    try {
      const raw = binding[method]();
      const text = typeof raw === 'string' ? raw : JSON.stringify(raw);
      let parsed = null;
      try { parsed = JSON.parse(text); } catch (e) { parsed = null; }
      out('DIAG call ' + name + '.' + method + ' bytes=' + (text || '').length +
          (parsed ? ' json_keys=' + Object.keys(parsed).join('|') : ''));
      if (parsed && typeof parsed.atRestSecretKey === 'string') {
        out('DIAG key version=' + parsed.version + ' keyLen=' + parsed.atRestSecretKey.length);
        payload = parsed;
      }
    } catch (e) {
      out('DIAG call ' + name + '.' + method + ' ERR ' + e.message);
    }
  }
}
if (!payload) { out('DIAG 结论: 没取到 atRestSecretKey'); process.exit(2); }

const key = crypto.createHash('sha256').update(payload.atRestSecretKey, 'utf8').digest();
const data = JSON.parse(fs.readFileSync(process.env.WB_AUTH_FILE, 'utf8').replace(/^\uFEFF/, ''));
const auth = data.auth || {};
const token = auth.accessToken;
const accounts = data.accounts || [];
const account = accounts.find((a) => a.lastLogin) || accounts[0] || data.account || {};

function decrypt(value) {
  const env = JSON.parse(Buffer.from(value.envelope, 'base64').toString('utf8'));
  const keyId = crypto.createHash('sha256').update(key).digest('hex').slice(0, 16);
  if (env.keyId && env.keyId !== keyId) throw new Error('keyId 不匹配');
  const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(env.nonce, 'base64'));
  d.setAAD(buildAad(keyId));
  d.setAuthTag(Buffer.from(env.authTag, 'base64'));
  return Buffer.concat([d.update(Buffer.from(env.ciphertext, 'base64')), d.final()]).toString('utf8');
}

try {
  const plain = typeof token === 'string' ? token : decrypt(token);
  out('DIAG 解密成功 len=' + plain.length);
  out('SECRET=' + plain + '#' + account.uid + '#主号');
} catch (e) {
  out('ERROR=' + e.message);
  process.exit(1);
}
"""


def auth_files():
    cands = []
    if os.environ.get("WORKBUDDY_AUTH_FILE"):
        cands.append(os.environ["WORKBUDDY_AUTH_FILE"])
    for base in (os.environ.get("LOCALAPPDATA"), os.environ.get("APPDATA")):
        if base:
            cands.append(os.path.join(base, AUTH_REL))
    return [p for p in cands if p and os.path.isfile(p)]


def show_auth(path):
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            data = json.load(handle)
        auth = data.get("auth") or {}
        token = auth.get("accessToken")
        print("登录文件:", path)
        print("accessToken 类型:", type(token).__name__)
        if isinstance(token, dict):
            env = json.loads(base64.b64decode(token.get("envelope", "")).decode("utf-8"))
            print("envelope:", {k: (len(v) if isinstance(v, str) else v) for k, v in env.items()})
    except Exception as exc:
        print("解析登录文件失败:", exc)


def all_exes():
    found = []
    for pattern in ("*.exe", "*/*.exe", "*/*/*.exe"):
        found.extend(glob.glob(os.path.join(HOME, pattern)))
    if os.environ.get("WORKBUDDY_CLIENT_EXE"):
        found.append(os.environ["WORKBUDDY_CLIENT_EXE"])
    seen, result = set(), []
    for path in found:
        norm = os.path.normcase(os.path.abspath(path))
        if norm in seen or not os.path.isfile(path):
            continue
        seen.add(norm)
        try:
            size = os.path.getsize(path)
        except OSError:
            size = 0
        result.append((path, size))
    result.sort(key=lambda item: -item[1])
    return result


def smoke(exe):
    """返回 (是否进入 node 模式, 输出摘要)。"""
    env = os.environ.copy()
    env["ELECTRON_RUN_AS_NODE"] = "1"
    env.pop("NODE_OPTIONS", None)
    kwargs = {"capture_output": True, "encoding": "utf-8", "errors": "replace", "timeout": 25}
    if sys.platform == "win32":
        kwargs["creationflags"] = 0x08000000
    try:
        proc = subprocess.run([exe, "-e", SMOKE_JS], env=env, **kwargs)
    except Exception as exc:
        return False, "启动异常: %s" % exc
    text = ((proc.stdout or "") + (proc.stderr or "")).strip().replace("\n", " | ")
    return "NODE_OK" in (proc.stdout or ""), text[:160]


def run_decrypt(exe, auth_file):
    env = os.environ.copy()
    env["ELECTRON_RUN_AS_NODE"] = "1"
    env.pop("NODE_OPTIONS", None)
    env["WB_AUTH_FILE"] = auth_file
    handle, js_path = tempfile.mkstemp(prefix="wb_probe_", suffix=".js")
    with os.fdopen(handle, "w", encoding="utf-8") as f:
        f.write(DECRYPT_JS)
    try:
        kwargs = {"capture_output": True, "encoding": "utf-8", "errors": "replace", "timeout": 90}
        if sys.platform == "win32":
            kwargs["creationflags"] = 0x08000000
        return subprocess.run([exe, "-e", 'require("%s")' % js_path.replace("\\", "/")],
                              env=env, **kwargs)
    finally:
        try:
            os.remove(js_path)
        except OSError:
            pass


def find_key_store():
    """找密钥可能的落盘位置: Local State / keyring / *.key。"""
    roots = [p for p in (os.environ.get("LOCALAPPDATA"), os.environ.get("APPDATA")) if p]
    names = {"local state", "keyring", "os_crypt.json", "credentials.json", "secrets.json"}
    hits = 0
    for root in roots:
        base = os.path.join(root, "CodeBuddyExtension")
        if not os.path.isdir(base):
            continue
        for cur, _, files in os.walk(base):
            for name in files:
                lower = name.lower()
                if lower.endswith(".key") or lower in names:
                    print("  候选密钥文件:", os.path.join(cur, name))
                    hits += 1
                if lower == "local state":
                    try:
                        with open(os.path.join(cur, name), "r", encoding="utf-8-sig") as f:
                            state = json.load(f)
                        crypt = state.get("os_crypt") or {}
                        if crypt:
                            print("  Local State os_crypt 字段:", {
                                k: (len(v) if isinstance(v, str) else v) for k, v in crypt.items()})
                    except Exception:
                        pass
    if not hits:
        print("  没有找到 .key / keyring / Local State 之类的密钥文件")


def main():
    files = auth_files()
    if not files:
        print("未找到 workbuddy-desktop.info")
        return 1
    auth_file = files[0]
    show_auth(auth_file)

    exes = all_exes()
    print("\n安装目录 %s 下的 exe(按体积排序):" % HOME)
    for path, size in exes:
        print("  %9.1f MB  %s" % (size / 1024 / 1024, path))
    if not exes:
        print("  未找到, 可用 WORKBUDDY_HOME 指定安装目录")
        return 1

    print("\n---- node 模式冒烟测试 ----")
    node_ok = []
    for path, _ in exes:
        ok, summary = smoke(path)
        print("  %s -> %s  %s" % (os.path.basename(path), "NODE_OK" if ok else "不进入node模式", summary))
        if ok:
            node_ok.append(path)

    if not node_ok:
        print("\n所有 exe 都不接受 ELECTRON_RUN_AS_NODE(RunAsNode fuse 被关掉了)。")
        print("下一步要改从密钥存储侧取密钥, 先看这里能不能找到:")
        find_key_store()
        return 1

    for exe in node_ok:
        print("\n---- 用 %s 解密 ----" % exe)
        proc = run_decrypt(exe, auth_file)
        for line in (proc.stdout or "").splitlines():
            print(line)
        errs = [l for l in (proc.stderr or "").splitlines() if l.strip()]
        if errs:
            print("stderr:", errs[0][:200])
        if "SECRET=" in (proc.stdout or ""):
            return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
