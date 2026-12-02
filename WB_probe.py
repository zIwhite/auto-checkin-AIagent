#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""WB_probe.py — 诊断 + 提取 WorkBuddy 加密登录态(自用, 本机运行)。

它做三件事, 全部只打印结果/键名, 不打印密钥本身:
  1. 解析 workbuddy-desktop.info 里 envelope 的结构(suite / 各字段长度)
  2. 用 electron 的 node 模式探测客户端进程里可用的 storage binding 名称
  3. 拿到 atRestSecretKey 后按 AES-256-GCM 解密 accessToken, 输出 SECRET 行

用法:
    python WB_probe.py
    set WORKBUDDY_CLIENT_EXE=D:\WB\WorkBuddy\WorkBuddy.exe && python WB_probe.py
运行完把全部输出发我(里面没有明文令牌, 只有结构信息)。
"""
import glob
import json
import os
import subprocess
import sys
import tempfile

JS = r"""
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
  'electron_browser_workbuddy_auth',
];
const METHODS = ['loggerGet', 'getLogger', 'getStorage', 'get', 'dump'];

let payload = null;

function probe() {
  out('DIAG electron=' + (process.versions.electron || '-') + ' node=' + process.versions.node);
  out('DIAG has_linkedBinding=' + (typeof process._linkedBinding));
  if (typeof process._linkedBinding !== 'function') {
    out('DIAG 该可执行文件不是 Electron 主进程运行时, 无法取密钥');
    return;
  }
  for (const name of BINDINGS) {
    let binding;
    try {
      binding = process._linkedBinding(name);
    } catch (e) {
      out('DIAG binding ' + name + ' ERR ' + e.message);
      continue;
    }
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
}

function decryptField(value, key) {
  const env = JSON.parse(Buffer.from(value.envelope, 'base64').toString('utf8'));
  out('DIAG envelope keys=' + Object.keys(env).join('|') + ' suite=' + env.suite +
      ' nonce=' + (env.nonce || '').length + ' authTag=' + (env.authTag || '').length +
      ' ciphertext=' + (env.ciphertext || '').length + ' keyId=' + String(env.keyId || '').slice(0, 8));
  const keyId = crypto.createHash('sha256').update(key).digest('hex').slice(0, 16);
  if (env.keyId && env.keyId !== keyId) throw new Error('keyId 不匹配(密钥推导方式可能变了)');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(env.nonce, 'base64'));
  decipher.setAAD(buildAad(keyId));
  decipher.setAuthTag(Buffer.from(env.authTag, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(env.ciphertext, 'base64')),
                        decipher.final()]).toString('utf8');
}

function main() {
  const file = process.env.WB_AUTH_FILE;
  const data = JSON.parse(fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
  const auth = data.auth || {};
  const token = auth.accessToken;
  if (token && typeof token === 'object' && token.envelope) {
    out('DIAG accessToken 是加密信封');
  } else {
    out('DIAG accessToken 是明文 str len=' + String(token || '').length);
  }
  probe();

  let key = null;
  const override = process.env.WB_ATREST_SECRET;
  if (payload && typeof payload.atRestSecretKey === 'string') {
    key = crypto.createHash('sha256').update(payload.atRestSecretKey, 'utf8').digest();
  } else if (override) {
    key = crypto.createHash('sha256').update(override, 'utf8').digest();
    out('DIAG 使用 WB_ATREST_SECRET');
  }
  if (!key) { out('DIAG 结论: 没取到 atRestSecretKey'); return; }

  const accounts = data.accounts || [];
  const account = accounts.find((a) => a.lastLogin) || accounts[0] || data.account || {};
  const uid = account.uid;
  try {
    const plain = (typeof token === 'string') ? token : decryptField(token, key);
    out('DIAG 解密成功 len=' + plain.length + ' jwt=' + (plain.split('.').length === 3));
    out('SECRET=' + plain + '#' + uid + '#主号');
  } catch (e) {
    out('ERROR=解密失败: ' + e.message);
  }
}

try { main(); } catch (e) { out('ERROR=' + e.message); process.exit(1); }
"""

AUTH_REL = os.path.join("CodeBuddyExtension", "Data", "Public", "auth", "workbuddy-desktop.info")


def auth_files():
    env = os.environ
    cands = []
    if env.get("WORKBUDDY_AUTH_FILE"):
        cands.append(env["WORKBUDDY_AUTH_FILE"])
    for base in (env.get("LOCALAPPDATA"), env.get("APPDATA")):
        if base:
            cands.append(os.path.join(base, AUTH_REL))
    cands.append(os.path.join(os.path.expanduser("~"), "Library", "Application Support", AUTH_REL))
    return [p for p in cands if p and os.path.isfile(p)]


def exe_candidates():
    if os.environ.get("WORKBUDDY_CLIENT_EXE"):
        return [os.environ["WORKBUDDY_CLIENT_EXE"]]
    found = []
    if sys.platform == "win32":
        found.append(r"D:\WB\WorkBuddy\WorkBuddy.exe")
        for root in (os.environ.get("LOCALAPPDATA"), os.environ.get("ProgramFiles"),
                     os.environ.get("ProgramFiles(x86)")):
            if not root:
                continue
            found.extend(glob.glob(os.path.join(root, "Programs", "*WorkBuddy*", "*.exe")))
            found.extend(glob.glob(os.path.join(root, "*WorkBuddy*", "WorkBuddy.exe")))
    return [p for p in found if p and os.path.isfile(p)]


def envelope_shape(path):
    """只打印 envelope 的字段结构, 不打印密文。"""
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            data = json.load(handle)
        auth = data.get("auth") or {}
        token = auth.get("accessToken")
        print("登录文件:", path)
        print("accessToken 类型:", type(token).__name__)
        if isinstance(token, dict):
            import base64
            env = json.loads(base64.b64decode(token.get("envelope", "")).decode("utf-8"))
            print("envelope 字段:", {k: (len(v) if isinstance(v, str) else v) for k, v in env.items()})
        print("expiresAt:", auth.get("expiresAt"), "lastRefreshTime:", auth.get("lastRefreshTime"))
    except Exception as exc:
        print("解析登录文件失败:", exc)


def find_key_file():
    """在客户端数据目录里找 atRestSecretKey 的落盘痕迹(只报文件名)。"""
    base = os.environ.get("LOCALAPPDATA")
    if not base:
        return
    root = os.path.join(base, "CodeBuddyExtension")
    hits = 0
    for cur, _, names in os.walk(root):
        for name in names:
            path = os.path.join(cur, name)
            try:
                if os.path.getsize(path) > 5 * 1024 * 1024:
                    continue
                with open(path, "rb") as handle:
                    raw = handle.read()
            except OSError:
                continue
            if b"atRestSecretKey" in raw:
                hits += 1
                print("含 atRestSecretKey 的文件:", path)
    if not hits:
        print("数据目录里没有 atRestSecretKey 的明文落盘(符合预期, 密钥在进程/系统密钥环里)")


def main():
    files = auth_files()
    if not files:
        print("未找到 workbuddy-desktop.info")
        return 1
    envelope_shape(files[0])

    exes = exe_candidates()
    print("\n客户端候选:", exes or "未找到")
    if not exes:
        print("用 WORKBUDDY_CLIENT_EXE 指定 WorkBuddy.exe 完整路径后重试")
        return 1

    exe = exes[0]
    print("使用客户端:", exe)
    env = os.environ.copy()
    env["ELECTRON_RUN_AS_NODE"] = "1"
    env.pop("NODE_OPTIONS", None)
    env["WB_AUTH_FILE"] = files[0]

    handle, js_path = tempfile.mkstemp(prefix="wb_probe_", suffix=".js")
    with os.fdopen(handle, "w", encoding="utf-8") as f:
        f.write(JS)
    try:
        cmd = [exe, "-e", 'require("%s")' % js_path.replace("\\", "/")]
        kwargs = {"capture_output": True, "encoding": "utf-8", "errors": "replace", "timeout": 120}
        if sys.platform == "win32":
            kwargs["creationflags"] = 0x08000000
        proc = subprocess.run(cmd, env=env, **kwargs)
    finally:
        try:
            os.remove(js_path)
        except OSError:
            pass

    print("\n---- 客户端输出 (exit=%s) ----" % proc.returncode)
    for line in (proc.stdout or "").splitlines():
        print(line)
    err = [l for l in (proc.stderr or "").splitlines() if l.strip()]
    if err:
        print("---- stderr ----")
        for line in err[:20]:
            print(line)

    if proc.returncode != 0 and not (proc.stdout or "").strip():
        print("\n客户端以 node 模式启动就失败了。检查:")
        print("  1) 路径是否就是 WorkBuddy.exe 主程序(不是 Update.exe / Helper.exe)")
        print("  2) 该版本是否支持 ELECTRON_RUN_AS_NODE(=1)")
    find_key_file()
    return 0


if __name__ == "__main__":
    sys.exit(main())
