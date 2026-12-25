// Claude Remote: drive Claude Code (Agent SDK) from a phone browser.
// One process: HTTP (login, folder browser, history) + WebSocket (live sessions).
import http from 'node:http';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';
import { query, listSessions, getSessionMessages } from '@anthropic-ai/claude-agent-sdk';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 8787);
// Loopback by default: a tunnel (Tailscale / cloudflared / ngrok) connects locally.
// Set HOST=0.0.0.0 only if you want direct LAN access.
const HOST = process.env.HOST || '127.0.0.1';
const MODES = ['default', 'acceptEdits', 'plan', 'auto', 'bypassPermissions'];
const EFFORTS = ['low', 'medium', 'high', 'xhigh', 'max'];
const MAX_EVENTS = 3000; // per-session replay buffer
const MAX_RESULT_CHARS = 20000; // tool output shown in the UI

// ---------- auth ----------
const PW_FILE = path.join(ROOT, '.password');
function loadPassword() {
  if (process.env.CLAUDE_REMOTE_PASSWORD) return process.env.CLAUDE_REMOTE_PASSWORD;
  if (fs.existsSync(PW_FILE)) return fs.readFileSync(PW_FILE, 'utf8').trim();
  const pw = crypto.randomBytes(18).toString('base64url');
  fs.writeFileSync(PW_FILE, pw + '\n', { mode: 0o600 });
  return pw;
}
const PASSWORD = loadPassword();
// Stateless cookie: survives server restarts, changes when the password changes.
const COOKIE = crypto.createHmac('sha256', PASSWORD).update('claude-remote-cookie-v1').digest('hex');
const sha = (s) => crypto.createHash('sha256').update(String(s)).digest();
const safeEqual = (a, b) => crypto.timingSafeEqual(sha(a), sha(b));

function authed(req) {
  const m = /(?:^|;\s*)cr=([a-f0-9]+)/.exec(req.headers.cookie || '');
  return !!m && safeEqual(m[1], COOKIE);
}
// Login throttle: after 5 bad passwords, lock out with doubling delay (max 1h).
let fails = 0;
let lockedUntil = 0;

// ---------- pinned history sessions (kept here, not in the browser, so every device sees them) ----------
const PINS_FILE = path.join(ROOT, '.pins.json');
const pins = new Set(fs.existsSync(PINS_FILE) ? JSON.parse(fs.readFileSync(PINS_FILE, 'utf8')) : []);

// ---------- helpers ----------
function send(res, code, body, headers = {}) {
  const data = typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body);
  res.writeHead(code, {
    'content-type': typeof body === 'object' && !Buffer.isBuffer(body) ? 'application/json' : 'text/plain; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    ...headers,
  });
  res.end(data);
}
function readJson(req, limit = 10_000) {
  return new Promise((resolve, reject) => {
    let buf = '';
    req.on('data', (c) => {
      buf += c;
      if (buf.length > limit) { reject(new Error('too large')); req.destroy(); }
    });
    req.on('end', () => { try { resolve(JSON.parse(buf || '{}')); } catch (e) { reject(e); } });
    req.on('error', reject);
  });
}
const STATIC = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/manifest.json': ['manifest.json', 'application/manifest+json'],
  '/icon.svg': ['icon.svg', 'image/svg+xml'],
};

async function listDir(p) {
  if (!p) {
    const roots = process.platform === 'win32'
      ? 'CDEFGHIJKLMNOPQRSTUVWXYZ'.split('').map((l) => `${l}:\\`).filter((d) => fs.existsSync(d))
      : ['/'];
    return { path: '', parent: null, dirs: [...new Set([os.homedir(), ...roots])], roots: true };
  }
  const abs = path.resolve(p);
  const ents = await fsp.readdir(abs, { withFileTypes: true });
  const dirs = ents.filter((e) => e.isDirectory() && !e.name.startsWith('$')).map((e) => e.name)
    .sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' }));
  const parent = path.dirname(abs);
  return { path: abs, parent: parent === abs ? '' : parent, dirs };
}

// ---------- HTTP ----------
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    if (req.method === 'GET' && STATIC[url.pathname]) {
      const [file, type] = STATIC[url.pathname];
      return send(res, 200, await fsp.readFile(path.join(ROOT, 'public', file)), { 'content-type': type });
    }
    if (req.method === 'POST' && url.pathname === '/api/login') {
      if (Date.now() < lockedUntil) return send(res, 429, { error: 'Too many attempts. Try again later.' });
      const { password } = await readJson(req);
      if (typeof password !== 'string' || !safeEqual(password, PASSWORD)) {
        if (++fails >= 5) lockedUntil = Date.now() + Math.min(3600_000, 60_000 * 2 ** (fails - 5));
        return send(res, 401, { error: 'Wrong password' });
      }
      fails = 0;
      const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
      return send(res, 200, { ok: true }, {
        'set-cookie': `cr=${COOKIE}; HttpOnly; SameSite=Strict; Path=/; Max-Age=2592000${secure}`,
      });
    }
    if (!url.pathname.startsWith('/api/')) return send(res, 404, 'Not found');
    if (!authed(req)) return send(res, 401, { error: 'Not signed in' });

    if (req.method === 'GET' && url.pathname === '/api/me') return send(res, 200, { ok: true, home: os.homedir() });
    if (req.method === 'POST' && url.pathname === '/api/logout') {
      return send(res, 200, { ok: true }, { 'set-cookie': 'cr=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' });
    }
    if (req.method === 'GET' && url.pathname === '/api/fs') {
      try { return send(res, 200, await listDir(url.searchParams.get('path') || '')); }
      catch (e) { return send(res, 400, { error: e.code === 'EPERM' || e.code === 'EACCES' ? 'No access to that folder' : 'Cannot open that folder' }); }
    }
    if (req.method === 'GET' && url.pathname === '/api/history') {
      const list = await listSessions(); // all of them, so search reaches old sessions
      return send(res, 200, list.map((s) => ({
        sessionId: s.sessionId, title: s.customTitle || s.summary || s.firstPrompt || '(untitled)',
        cwd: s.cwd || '', lastModified: s.lastModified, pinned: pins.has(s.sessionId),
      })));
    }
    if (req.method === 'GET' && url.pathname === '/api/models') return send(res, 200, await getModels());
    if (req.method === 'POST' && url.pathname === '/api/pin') {
      const { sessionId, pinned } = await readJson(req);
      if (!/^[0-9a-f-]{36}$/i.test(sessionId)) return send(res, 400, { error: 'Bad session id' });
      pins[pinned ? 'add' : 'delete'](sessionId);
      fs.writeFileSync(PINS_FILE, JSON.stringify([...pins]));
      return send(res, 200, { ok: true });
    }
    send(res, 404, { error: 'Not found' });
  } catch (e) {
    console.error('[http]', e);
    if (!res.headersSent) send(res, 500, { error: 'Server error' });
  }
});

// ---------- sessions ----------
/** @type {Map<string, any>} */
const sessions = new Map();
const clients = new Set();

function makeQueue() {
  const items = [];
  let wake = null;
  let done = false;
  return {
    push(x) { items.push(x); wake?.(); },
    end() { done = true; wake?.(); },
    async *[Symbol.asyncIterator]() {
      for (;;) {
        while (items.length) yield items.shift();
        if (done) return;
        await new Promise((r) => { wake = r; });
        wake = null;
      }
    },
  };
}

// Model list, shared by all sessions. Every session start refreshes it.
let models = null;
const setModels = (list) => {
  models = list.map((x) => ({ value: x.value, id: x.resolvedModel || x.value, name: x.displayName, efforts: x.supportedEffortLevels || [] }));
};
/** For the New session form: with no session yet, start Claude Code briefly just to ask. Sends no prompt. */
let modelsLoading = null;
function getModels() {
  if (models) return models;
  return modelsLoading ||= (async () => {
    const input = makeQueue();
    const q = query({ prompt: input, options: { cwd: os.homedir() } });
    try { setModels(await q.supportedModels()); return models; }
    finally { modelsLoading = null; input.end(); q.close(); }
  })();
}

const wsSend = (ws, obj) => { if (ws.readyState === 1) ws.send(JSON.stringify(obj)); };
const cast = (s, obj) => { for (const ws of s.subs) wsSend(ws, obj); };
function emit(s, ev) {
  ev.seq = ++s.seq;
  s.events.push(ev);
  if (s.events.length > MAX_EVENTS) s.events.shift();
  cast(s, { t: 'ev', id: s.id, ev });
}
const summary = (s) => ({
  id: s.id, cwd: s.cwd, title: s.title, state: s.state, pending: s.perms.size, updated: s.updated,
});
function broadcastSessions() {
  const list = [...sessions.values()].map(summary).sort((a, b) => b.updated - a.updated);
  for (const ws of clients) wsSend(ws, { t: 'sessions', list });
}
const meta = (s) => ({
  t: 'meta', id: s.id, cwd: s.cwd, title: s.title, model: s.model, effort: s.effort, mode: s.mode,
  models, commands: s.commands, modes: MODES,
});
function setState(s, state) {
  s.state = state;
  s.updated = Date.now();
  broadcastSessions();
}

function textOf(content) {
  if (typeof content === 'string') return content;
  if (!Array.isArray(content)) return content == null ? '' : JSON.stringify(content);
  return content.map((b) => (b.type === 'text' ? b.text : b.type === 'image' ? '[image]' : JSON.stringify(b))).join('\n');
}
/** Turn one API message (role + content blocks) into UI events. Used live and for resumed history. */
function toEvents(role, content, sub) {
  const out = [];
  const blocks = typeof content === 'string' ? [{ type: 'text', text: content }] : Array.isArray(content) ? content : [];
  let images = 0;
  for (const b of blocks) {
    if (b.type === 'text' && b.text) out.push({ k: role === 'user' ? 'user' : 'text', text: b.text, sub });
    else if (b.type === 'image') images++;
    else if (b.type === 'thinking' && b.thinking) out.push({ k: 'thinking', text: b.thinking, sub });
    else if (b.type === 'tool_use') out.push({ k: 'tool', id: b.id, name: b.name, input: b.input, sub });
    else if (b.type === 'tool_result') {
      const text = textOf(b.content);
      out.push({
        k: 'tool_result', id: b.tool_use_id, is_error: !!b.is_error,
        content: text.length > MAX_RESULT_CHARS ? text.slice(0, MAX_RESULT_CHARS) + `\n… (${text.length - MAX_RESULT_CHARS} more chars)` : text,
      });
    }
  }
  if (images && role === 'user') out.push({ k: 'user', text: `[${images} image${images > 1 ? 's' : ''}]`, sub });
  return out;
}

function handle(s, m) {
  const sub = !!m.parent_tool_use_id;
  switch (m.type) {
    case 'system':
      if (m.subtype === 'init') {
        s.sdkSessionId = m.session_id;
        s.model = m.model;
        s.mode = m.permissionMode;
        s.commands = m.slash_commands || [];
        cast(s, meta(s));
      } else if (m.subtype === 'status') {
        if (m.permissionMode && m.permissionMode !== s.mode) { s.mode = m.permissionMode; cast(s, meta(s)); }
        if (m.status === 'compacting') emit(s, { k: 'note', text: 'Compacting context…' });
      } else if (m.subtype === 'compact_boundary') emit(s, { k: 'note', text: 'Context compacted' });
      break;
    case 'stream_event': {
      if (sub) break;
      const d = m.event?.type === 'content_block_delta' ? m.event.delta : null;
      if (d?.type === 'text_delta') { s.live.text += d.text; cast(s, { t: 'live', id: s.id, kind: 'text', text: d.text }); }
      else if (d?.type === 'thinking_delta') { s.live.thinking += d.thinking; cast(s, { t: 'live', id: s.id, kind: 'thinking', text: d.thinking }); }
      break;
    }
    case 'assistant':
      for (const ev of toEvents('assistant', m.message?.content, sub)) {
        if (!sub && ev.k === 'text') s.live.text = '';
        if (!sub && ev.k === 'thinking') s.live.thinking = '';
        emit(s, ev);
      }
      if (m.error) {
        emit(s, {
          k: 'error',
          text: m.error === 'authentication_failed'
            ? 'Claude Code is not signed in on the server machine. In a terminal there, run "claude" then /login (or start this server with ANTHROPIC_API_KEY set), and send your message again.'
            : `API error: ${m.error}`,
        });
      }
      break;
    case 'user':
      // Only tool results come back on this channel; our own prompts are emitted when sent.
      for (const ev of toEvents('user', m.message?.content, sub)) if (ev.k === 'tool_result') emit(s, ev);
      break;
    case 'result':
      s.live = { text: '', thinking: '' };
      emit(s, {
        k: 'result', error: m.subtype === 'success' ? null : [m.subtype, ...(m.errors || [])].join(': '),
        cost: m.total_cost_usd, ms: m.duration_ms, turns: m.num_turns,
      });
      setState(s, 'idle');
      refreshApplied(s); // the turn may have been a /model or /effort command
      break;
  }
}

/** Read back the model and effort Claude Code will really use (settings, limits and model support applied). */
async function refreshApplied(s) {
  const q = s.q;
  const applied = (await q.getSettings?.().catch(() => null))?.applied;
  if (!applied || s.q !== q) return;
  s.model = applied.model;
  s.effort = applied.effort;
  cast(s, meta(s));
}

function startQuery(s, resume) {
  s.input = makeQueue();
  s.q = query({
    prompt: s.input,
    options: {
      cwd: s.cwd,
      resume,
      model: s.pickModel || undefined, // unset: the user's own Claude Code settings decide
      effort: s.pickEffort || undefined,
      permissionMode: s.mode,
      allowDangerouslySkipPermissions: true, // lets the UI switch to bypassPermissions; default mode still asks
      includePartialMessages: true,
      systemPrompt: { type: 'preset', preset: 'claude_code' },
      stderr: (d) => { s.stderr = (s.stderr + d).slice(-2000); },
      canUseTool: (tool, input, opts) => new Promise((resolve) => {
        const reqId = crypto.randomUUID();
        s.perms.set(reqId, { resolve, input, suggestions: opts.suggestions });
        emit(s, {
          k: 'perm', reqId, tool, input, title: opts.title, desc: opts.description,
          reason: opts.decisionReason, canAlways: !!opts.suggestions?.length,
        });
        broadcastSessions();
        opts.signal.addEventListener('abort', () => {
          if (!s.perms.delete(reqId)) return;
          emit(s, { k: 'perm_done', reqId, allow: false, aborted: true });
          broadcastSessions();
          resolve({ behavior: 'deny', message: 'Request cancelled' });
        });
      }),
    },
  });
  const q = s.q;
  q.supportedModels().then((list) => { setModels(list); cast(s, meta(s)); }).catch(() => {});
  refreshApplied(s);
  (async () => {
    try {
      for await (const m of q) handle(s, m);
    } catch (e) {
      emit(s, { k: 'error', text: `${e?.message || e}${s.stderr ? '\n' + s.stderr.trim() : ''}` });
    } finally {
      if (s.q !== q) return; // superseded by a restart
      for (const [reqId, p] of s.perms) {
        p.resolve({ behavior: 'deny', message: 'Session ended' });
        emit(s, { k: 'perm_done', reqId, allow: false, aborted: true });
      }
      s.perms.clear();
      s.live = { text: '', thinking: '' };
      if (!s.removed) { emit(s, { k: 'note', text: 'Session process ended. Send a message to resume it.' }); setState(s, 'closed'); }
    }
  })();
}

async function createSession({ cwd, model, effort, mode, resume }) {
  const abs = path.resolve(String(cwd || ''));
  const st = await fsp.stat(abs).catch(() => null);
  if (!st?.isDirectory()) throw new Error('Folder does not exist');
  const s = {
    id: crypto.randomUUID(), cwd: abs, title: 'New session', state: 'idle', updated: Date.now(),
    seq: 0, events: [], live: { text: '', thinking: '' }, perms: new Map(), subs: new Set(),
    pickModel: typeof model === 'string' && model ? model : null, // what the user chose
    pickEffort: EFFORTS.includes(effort) ? effort : null,
    model: null, effort: null, // what is in use
    mode: MODES.includes(mode) ? mode : 'default',
    commands: [], sdkSessionId: null, stderr: '', removed: false,
  };
  if (resume) {
    if (!/^[0-9a-f-]{36}$/i.test(resume)) throw new Error('Bad session id');
    s.sdkSessionId = resume;
    const msgs = await getSessionMessages(resume, { dir: abs }).catch(() => []);
    for (const m of msgs) {
      if (m.type !== 'user' && m.type !== 'assistant') continue;
      for (const ev of toEvents(m.type, m.message?.content, !!m.parent_tool_use_id)) {
        if (s.title === 'New session' && ev.k === 'user') s.title = ev.text.slice(0, 80);
        ev.seq = ++s.seq;
        s.events.push(ev);
      }
    }
    if (s.events.length > MAX_EVENTS) s.events = s.events.slice(-MAX_EVENTS);
  }
  sessions.set(s.id, s);
  startQuery(s, resume);
  broadcastSessions();
  return s;
}

function sendPrompt(s, text, images) {
  const content = [];
  for (const im of Array.isArray(images) ? images.slice(0, 6) : []) {
    if (!/^image\/(png|jpeg|gif|webp)$/.test(im?.media_type) || typeof im.data !== 'string') continue;
    content.push({ type: 'image', source: { type: 'base64', media_type: im.media_type, data: im.data } });
  }
  text = String(text || '').trim();
  if (text) content.push({ type: 'text', text });
  if (!content.length) return;
  if (s.state === 'closed') startQuery(s, s.sdkSessionId || undefined);
  if (s.title === 'New session' && text) s.title = text.slice(0, 80);
  const n = content.length - (text ? 1 : 0);
  emit(s, { k: 'user', text: text + (n ? `${text ? '\n' : ''}[${n} image${n > 1 ? 's' : ''}]` : '') });
  s.input.push({ type: 'user', message: { role: 'user', content }, parent_tool_use_id: null });
  cast(s, meta(s));
  setState(s, 'running');
}

function answerPerm(s, msg) {
  const p = s.perms.get(msg.reqId);
  if (!p) return;
  s.perms.delete(msg.reqId);
  if (msg.allow) {
    const r = { behavior: 'allow' };
    // AskUserQuestion: answers ride back inside the tool input.
    if (msg.answers && typeof msg.answers === 'object') r.updatedInput = { ...p.input, answers: msg.answers };
    if (msg.always && p.suggestions?.length) r.updatedPermissions = p.suggestions;
    p.resolve(r);
  } else {
    p.resolve({ behavior: 'deny', message: String(msg.message || '').slice(0, 2000) || 'The user denied this action.' });
  }
  emit(s, { k: 'perm_done', reqId: msg.reqId, allow: !!msg.allow, always: !!msg.always });
  broadcastSessions();
}

async function onMessage(ws, msg) {
  if (msg.t === 'new') {
    const s = await createSession(msg);
    return wsSend(ws, { t: 'created', id: s.id });
  }
  const s = sessions.get(msg.id);
  if (!s) return wsSend(ws, { t: 'gone', id: msg.id });
  switch (msg.t) {
    case 'open': {
      for (const o of sessions.values()) o.subs.delete(ws);
      s.subs.add(ws);
      const after = Number(msg.after) || 0;
      // If the client is further behind than the buffer reaches, it must redraw from scratch.
      const reset = after === 0 || after < (s.events[0]?.seq ?? 1) - 1 || after > s.seq;
      wsSend(ws, meta(s));
      wsSend(ws, {
        t: 'history', id: s.id, reset, state: s.state, live: s.live,
        events: reset ? s.events : s.events.filter((e) => e.seq > after),
      });
      break;
    }
    case 'send': sendPrompt(s, msg.text, msg.images); break;
    case 'perm': answerPerm(s, msg); break;
    case 'interrupt': await s.q.interrupt(); break;
    case 'mode':
      if (!MODES.includes(msg.mode)) break;
      s.mode = (await s.q.setPermissionMode(msg.mode))?.mode || msg.mode;
      cast(s, meta(s));
      break;
    case 'model':
      if (typeof msg.model !== 'string' || !msg.model) break;
      if (s.state !== 'closed') await s.q.setModel(msg.model); // closed: applies when the next message restarts it
      s.pickModel = s.model = msg.model;
      cast(s, meta(s));
      if (s.state !== 'closed') await refreshApplied(s);
      break;
    case 'effort':
      if (!EFFORTS.includes(msg.effort)) break;
      if (s.state !== 'closed') await s.q.applyFlagSettings({ effortLevel: msg.effort });
      s.pickEffort = s.effort = msg.effort;
      cast(s, meta(s));
      if (s.state !== 'closed') await refreshApplied(s);
      break;
    case 'close':
      s.removed = true;
      sessions.delete(s.id);
      s.input.end();
      s.q.close();
      cast(s, { t: 'gone', id: s.id });
      broadcastSessions();
      break;
  }
}

// ---------- WebSocket ----------
const wss = new WebSocketServer({ noServer: true, maxPayload: 40 * 1024 * 1024 });
server.on('upgrade', (req, socket, head) => {
  // Cookie auth + same-origin check (blocks cross-site WebSocket hijacking).
  let originOk = false;
  try { originOk = new URL(req.headers.origin).host === req.headers.host; } catch {}
  if (req.url !== '/ws' || !authed(req) || !originOk) {
    socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
    return socket.destroy();
  }
  wss.handleUpgrade(req, socket, head, (ws) => {
    clients.add(ws);
    ws.alive = true;
    ws.on('pong', () => { ws.alive = true; });
    ws.on('message', async (raw) => {
      try { await onMessage(ws, JSON.parse(raw)); }
      catch (e) { wsSend(ws, { t: 'error', text: String(e?.message || e) }); }
    });
    ws.on('close', () => {
      clients.delete(ws);
      for (const s of sessions.values()) s.subs.delete(ws);
    });
    broadcastSessions();
  });
});
// Keepalive: tunnels drop idle sockets; also reaps dead phone connections.
setInterval(() => {
  for (const ws of clients) {
    if (!ws.alive) { ws.terminate(); continue; }
    ws.alive = false;
    ws.ping();
  }
}, 30_000).unref();

function shutdown() {
  for (const s of sessions.values()) { s.removed = true; try { s.q.close(); } catch {} }
  process.exit(0);
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

server.listen(PORT, HOST, () => {
  console.log(`Claude Remote on http://${HOST}:${PORT}`);
  console.log(process.env.CLAUDE_REMOTE_PASSWORD ? 'Password: from CLAUDE_REMOTE_PASSWORD' : `Password: stored in ${PW_FILE}`);
});
