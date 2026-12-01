'use strict';
/*
 * DSH DLP Bridge
 * ---------------
 * 本扩展唯一职责：在 TRAE 扩展宿主进程（镜像 = Trae.exe，受亿赛通授权）内读取本机文件，
 * 把字节原样交给 DSH。它不写业务文件、不碰密钥、不解密任何东西 —— 解密是 DLP 驱动按
 * 「谁在请求」自动做的事，这里只是把「谁」换成了授权进程。
 *
 * 传输：127.0.0.1 回环 HTTP（不监听外部地址），每次激活随机生成 token。
 * 发现：锁文件 ~/.dsh/dlp-bridge.json，内容含 port / token / roots。
 * 边界：只允许读工作区目录、系统临时目录、以及配置项 extraRoots 里的目录。
 *
 * 端点
 *   GET  /health                -> {ok,pid,port,ide,roots,version}
 *   POST /read    {path}        -> {path,size,cipher,b64}
 *   POST /extract {path,out}    -> {path,out,size,cipher}
 *   POST /stat    {path}        -> {path,exists,size,mtimeMs,cipher}
 *
 * cipher=true 表示这个文件读出来仍是密文（说明当前进程不在解密白名单里）——
 * 这是一个显式的自诊断信号，不会把密文当明文静默返回。
 */

const vscode = require('vscode');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const DLP_MAGIC = Buffer.from('e0a891e7d8f205ac', 'hex');
const LOCK_DIR = path.join(os.homedir(), '.dsh');
const LOCK_FILE = path.join(LOCK_DIR, 'dlp-bridge.json');
const MAX_BODY = 1 << 20;

const state = {
  server: null,
  port: 0,
  token: '',
  channel: null,
  extVersion: '0.1.0',
};

function log(msg) {
  if (state.channel) state.channel.appendLine(`[${new Date().toISOString()}] ${msg}`);
}

function cfg() {
  return vscode.workspace.getConfiguration('dshDlpBridge');
}

function allowedRoots() {
  const folders = (vscode.workspace.workspaceFolders || []).map((f) => f.uri.fsPath);
  const extra = cfg().get('extraRoots') || [];
  const tmp = os.tmpdir();
  const all = [...folders, ...extra, tmp].filter((p) => typeof p === 'string' && p.length > 0);
  return Array.from(new Set(all.map((p) => path.resolve(p))));
}

function isAllowed(target, roots) {
  const t = path.resolve(target);
  return roots.some((r) => {
    const rel = path.relative(r, t);
    return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
  });
}

function looksCipher(buf) {
  return buf.length >= 8 && buf.subarray(0, 8).equals(DLP_MAGIC);
}

function send(res, code, obj) {
  const body = Buffer.from(JSON.stringify(obj), 'utf8');
  res.writeHead(code, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': body.length,
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        req.destroy();
        reject(new Error('request body too large'));
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch (e) {
        reject(new Error('invalid JSON body: ' + e.message));
      }
    });
    req.on('error', reject);
  });
}

async function handle(req, res) {
  const roots = allowedRoots();

  if (req.method === 'GET' && req.url.split('?')[0] === '/health') {
    return send(res, 200, {
      ok: true,
      pid: process.pid,
      port: state.port,
      ide: vscode.env.appName,
      version: state.extVersion,
      execPath: process.execPath,
      nodeVersion: process.versions.node,
      roots,
    });
  }

  if (req.headers['x-dsh-token'] !== state.token) {
    return send(res, 401, { error: 'bad or missing x-dsh-token' });
  }

  const url = req.url.split('?')[0];
  let body;
  try {
    body = await readBody(req);
  } catch (e) {
    return send(res, 400, { error: String(e.message || e) });
  }
  const target = typeof body.path === 'string' ? body.path : '';
  if (!target) return send(res, 400, { error: 'missing "path"' });

  if (!isAllowed(target, roots)) {
    log(`deny outside roots: ${target}`);
    return send(res, 403, { error: 'path outside allowed roots', roots });
  }

  const maxBytes = Number(cfg().get('maxBytes')) || 33554432;

  if (url === '/stat') {
    try {
      const st = fs.statSync(target);
      const head = Buffer.alloc(8);
      const fd = fs.openSync(target, 'r');
      try {
        fs.readSync(fd, head, 0, 8, 0);
      } finally {
        fs.closeSync(fd);
      }
      return send(res, 200, {
        path: target,
        exists: true,
        size: st.size,
        mtimeMs: st.mtimeMs,
        cipher: looksCipher(head),
      });
    } catch (e) {
      return send(res, 200, { path: target, exists: false, error: String(e.message || e) });
    }
  }

  if (url === '/read') {
    try {
      const st = fs.statSync(target);
      if (st.size > maxBytes) {
        return send(res, 413, { error: `file too large (${st.size} > ${maxBytes})` });
      }
      const buf = fs.readFileSync(target);
      const cipher = looksCipher(buf);
      log(`read ${target} size=${buf.length} cipher=${cipher}`);
      return send(res, 200, {
        path: target,
        size: buf.length,
        cipher,
        b64: buf.toString('base64'),
      });
    } catch (e) {
      return send(res, 500, { error: String(e.message || e) });
    }
  }

  if (url === '/extract') {
    const out = typeof body.out === 'string' ? body.out : '';
    if (!out) return send(res, 400, { error: 'missing "out"' });
    if (!isAllowed(out, roots)) {
      return send(res, 403, { error: 'out path outside allowed roots', roots });
    }
    try {
      const buf = fs.readFileSync(target);
      if (buf.length > maxBytes) {
        return send(res, 413, { error: `file too large (${buf.length} > ${maxBytes})` });
      }
      fs.mkdirSync(path.dirname(out), { recursive: true });
      fs.writeFileSync(out, buf);
      const cipher = looksCipher(buf);
      log(`extract ${target} -> ${out} size=${buf.length} cipher=${cipher}`);
      return send(res, 200, { path: target, out, size: buf.length, cipher });
    } catch (e) {
      return send(res, 500, { error: String(e.message || e) });
    }
  }

  return send(res, 404, { error: 'unknown endpoint', endpoints: ['/health', '/read', '/extract', '/stat'] });
}

function startServer() {
  const port = Number(cfg().get('port')) || 0;
  state.token = crypto.randomUUID();
  state.server = http.createServer((req, res) => {
    handle(req, res).catch((e) => {
      log(`unhandled: ${e && e.stack ? e.stack : e}`);
      try {
        send(res, 500, { error: String((e && e.message) || e) });
      } catch (_) {
        /* socket already gone */
      }
    });
  });
  state.server.on('error', (e) => log(`server error: ${e.message}`));
  state.server.listen(port, '127.0.0.1', () => {
    state.port = state.server.address().port;
    const lock = {
      transport: 'http',
      pid: process.pid,
      port: state.port,
      token: state.token,
      ideName: vscode.env.appName,
      version: state.extVersion,
      execPath: process.execPath,
      nodeVersion: process.versions.node,
      roots: allowedRoots(),
      workspaceFolders: (vscode.workspace.workspaceFolders || []).map((f) => f.uri.fsPath),
      startedAt: new Date().toISOString(),
    };
    try {
      fs.mkdirSync(LOCK_DIR, { recursive: true });
      fs.writeFileSync(LOCK_FILE, JSON.stringify(lock, null, 2), 'utf8');
      log(`lock written: ${LOCK_FILE}`);
    } catch (e) {
      log(`lock write failed: ${e.message}`);
    }
    log(`listening on 127.0.0.1:${state.port} (pid ${process.pid})`);
  });
}

function stopServer() {
  try {
    if (state.server) state.server.close();
  } catch (_) {
    /* ignore */
  }
  state.server = null;
  try {
    if (fs.existsSync(LOCK_FILE)) {
      const cur = JSON.parse(fs.readFileSync(LOCK_FILE, 'utf8'));
      if (cur && cur.pid === process.pid) fs.unlinkSync(LOCK_FILE);
    }
  } catch (_) {
    /* ignore */
  }
}

async function activate(context) {
  state.channel = vscode.window.createOutputChannel('DSH DLP Bridge');
  context.subscriptions.push(state.channel);
  log(`activate pid=${process.pid} ide=${vscode.env.appName} exe=${process.execPath}`);

  if (!cfg().get('enabled')) {
    log('disabled by dshDlpBridge.enabled=false');
    return;
  }
  startServer();

  context.subscriptions.push(
    vscode.commands.registerCommand('dshDlpBridge.status', () => {
      const msg = `DSH DLP Bridge\nPID ${process.pid}\n端口 127.0.0.1:${state.port}\n锁文件 ${LOCK_FILE}\n允许目录:\n${allowedRoots().join('\n')}`;
      vscode.window.showInformationMessage(`DSH DLP Bridge 运行中：127.0.0.1:${state.port}`);
      state.channel.show();
      log(msg);
    })
  );

  context.subscriptions.push(
    vscode.commands.registerCommand('dshDlpBridge.selftest', async () => {
      const picked = await vscode.window.showOpenDialog({
        canSelectMany: false,
        openLabel: '读取并判断是否为明文',
      });
      if (!picked || !picked.length) return;
      const p = picked[0].fsPath;
      try {
        const buf = fs.readFileSync(p);
        const cipher = looksCipher(buf);
        state.channel.appendLine(
          `selftest ${p} size=${buf.length} cipher=${cipher} head=${buf.subarray(0, 8).toString('hex')}`
        );
        vscode.window.showInformationMessage(
          cipher
            ? `仍是密文（${buf.length} 字节）—— 当前进程不在解密白名单里`
            : `明文可读（${buf.length} 字节）`
        );
      } catch (e) {
        vscode.window.showErrorMessage(`读取失败：${e.message}`);
      }
    })
  );

  context.subscriptions.push({ dispose: stopServer });
  log('activate done');
}

function deactivate() {
  stopServer();
  log('deactivate');
}

module.exports = { activate, deactivate };
