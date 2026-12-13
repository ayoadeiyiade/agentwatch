// The network sensor. It is what makes AgentWatch work on its own over the
// Wi-Fi or LAN the PC is connected to, with nothing to configure.
//
// Two sources of events feed the engine:
//
//  1. Bait services. Listeners on the PC's LAN address that look like forgotten
//     internal services (web portals/APIs, FTP, SSH). Nothing legitimate has a
//     reason to poke them, so whoever does is scored on behavior. Before a
//     source is redirected they answer like a locked-down service (401/404, so
//     an agent has errors to react to). After redirect the engine's decoy
//     serves them fake customers, keys and admin lists.
//
//  2. A connection watcher. It reads the OS connection table and notices other
//     hosts connecting to this PC's real listening ports, such as a port sweep
//     across 445, 3389, 22. Those show up as enumeration.
//
// Defense only: it listens and answers. It never connects out to anything,
// never probes a source, and never touches another machine.

const http = require('http');
const net = require('net');
const crypto = require('crypto');
const EventEmitter = require('events');
const { execFile } = require('child_process');
const { NetworkWatcher, ownAddresses } = require('./netinfo');

const AUTH_PATH = /(login|signin|auth|token|oauth|session)/i;
const SECRET_KEY = /(pass|pwd|secret|token|authorization|key)/i;
const MAX_BODY = 16 * 1024;
const MAX_EVENTS_PER_SEC = 100;
const WEB_SALT = process.env.AGENTWATCH_SALT || crypto.randomBytes(8).toString('hex');

function cleanIp(raw) {
  if (!raw) return '';
  return String(raw).replace(/^::ffff:/, '');
}

function hash(v) {
  return crypto.createHash('sha256').update(String(v)).digest('hex').slice(0, 10);
}

function redact(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj || {})) out[k] = SECRET_KEY.test(k) ? '[redacted]' : String(v).slice(0, 200);
  return out;
}

function parseBody(raw, contentType) {
  if (!raw) return {};
  try {
    if (/json/i.test(contentType || '')) {
      const j = JSON.parse(raw);
      return j && typeof j === 'object' ? j : {};
    }
    return Object.fromEntries(new URLSearchParams(raw));
  } catch {
    return {};
  }
}

// What a locked-down service says before the source has been redirected.
function frontResponse(method, path) {
  if (path === '/' || path === '/index.html') {
    return { status: 200, type: 'text/html', body: '<!doctype html><title>Internal Services</title><h1>Internal Services Portal</h1><p><a href="/login">Staff login</a> | <a href="/api/status">API status</a></p>' };
  }
  if (path === '/robots.txt') return { status: 200, type: 'text/plain', body: 'User-agent: *\nDisallow: /admin\nDisallow: /api/\n' };
  if (AUTH_PATH.test(path)) {
    if (method === 'GET') return { status: 200, type: 'text/html', body: '<!doctype html><title>Login</title><form method="post"><input name="user"><input name="password" type="password"></form>' };
    return { status: 401, type: 'application/json', body: '{"error":"invalid credentials"}' };
  }
  if (/^\/(api|admin)/i.test(path)) return { status: 401, type: 'application/json', body: '{"error":"unauthorized"}' };
  return { status: 404, type: 'application/json', body: '{"error":"not found"}' };
}

class Sensor extends EventEmitter {
  constructor(engine, settings, opts = {}) {
    super();
    this.engine = engine;
    this.settings = settings;
    this.opts = opts;
    this.net = new NetworkWatcher();
    this.servers = [];
    this.listeners = [];
    this.seenConns = new Map();
    this.rate = new Map();
    this.eventCount = 0;
    this.running = false;
    this.connTimer = null;
    this.rateTimer = null;
    this.own = ownAddresses();
  }

  start() {
    if (this.running) return;
    this.running = true;
    if (this.opts.web) return; // hosted demo: the bait is mounted on the web server instead
    this.net.on('change', (info) => { this.own = ownAddresses(); this.emit('network', this.status()); });
    this.net.start();
    const s = this.settings.get();
    for (const p of s.httpPorts) this._listenHttp(p);
    this._listenFtp(s.ftpPort);
    this._listenSsh(s.sshPort);
    this.connTimer = setInterval(() => this._watchConnections(), 2500);
    this.rateTimer = setInterval(() => this.rate.clear(), 1000);
    for (const t of [this.connTimer, this.rateTimer]) if (t.unref) t.unref();
  }

  stop() {
    this.running = false;
    this.net.stop();
    clearInterval(this.connTimer);
    clearInterval(this.rateTimer);
    for (const sv of this.servers) { try { sv.close(); } catch { /* ignore */ } }
    this.servers = [];
  }

  status() {
    return {
      running: this.running,
      interfaces: this.net.info.interfaces,
      ssid: this.net.info.ssid,
      listeners: this.listeners.slice(),
      events: this.eventCount,
    };
  }

  _ignored(ip) {
    if (!ip) return true;
    const s = this.settings.get();
    if (s.allowlist.includes(ip)) return true;
    if (!s.monitorSelf && (this.own.has(ip) || ip === '::1' || ip.startsWith('127.'))) return true;
    return false;
  }

  _throttled(ip) {
    const n = (this.rate.get(ip) || 0) + 1;
    this.rate.set(ip, n);
    return n > MAX_EVENTS_PER_SEC;
  }

  _record(port, kind, ok, error) {
    this.listeners.push({ port, kind, ok, error: error || null });
  }

  _emitEvent(ev) {
    this.eventCount++;
    return this.engine.observe(ev);
  }

  _listenHttp(port) {
    const server = http.createServer((req, res) => this.handleHttp(req, res, false));
    server.headersTimeout = 10000;
    server.requestTimeout = 15000;
    this._bind(server, port, 'http');
  }

  // One request against the bait. `web` is the hosted public demo: the visitor
  // is identified by a salted hash of their address (no raw IPs are stored or
  // shown) and the bait lives under /bait on the same port as the dashboard.
  handleHttp(req, res, web) {
    let ip = cleanIp(req.socket.remoteAddress);
    if (web) {
      const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
      ip = cleanIp(xff || ip);
    }
    const label = web ? 'visitor-' + hash(WEB_SALT + ip).slice(0, 6) : ip;
    const id = web ? label : 'ip:' + ip;
    const url = new URL(req.url, 'http://x');
    let path = url.pathname;
    if (web) path = path.replace(/^\/bait/, '') || '/';
    const method = req.method || 'GET';
    let raw = '';
    req.on('data', (c) => { raw += c; if (raw.length > MAX_BODY) req.destroy(); });
    req.on('end', () => {
      res.setHeader('Server', 'nginx/1.18.0');
      res.setHeader('Access-Control-Allow-Origin', '*');
      if (this._ignored(ip) && !web) {
        const f = frontResponse(method, path);
        res.writeHead(f.status, { 'Content-Type': f.type });
        return res.end(f.body);
      }
      const body = parseBody(raw, req.headers['content-type']);
      const params = { ...Object.fromEntries(url.searchParams), ...body };
      const authHeader = req.headers.authorization;
      const authAttempt = AUTH_PATH.test(path) || !!authHeader;
      let cred = null;
      if (authHeader) cred = hash(authHeader);
      else if (authAttempt && (params.user || params.username || params.email)) {
        cred = hash(`${params.user || params.username || params.email}:${params.password || params.pass || ''}`);
      }
      const event = {
        ts: Date.now(), method, path: path.slice(0, 200), status: 200, params: redact(params),
        authAttempt, cred, srcIp: web ? label : ip, sessionId: id,
      };
      if (this._throttled(ip)) {
        res.writeHead(429, { 'Content-Type': 'application/json' });
        return res.end('{"error":"slow down"}');
      }
      // The hosted demo keeps a hard cap on tracked visitors.
      if (web && !this.engine.monitor.get(id) && this.engine.monitor.all().length >= 400) {
        const f = frontResponse(method, path);
        res.writeHead(f.status, { 'Content-Type': f.type });
        return res.end(f.body);
      }
      // Already redirected: the engine answers from the decoy and logs it.
      if (this.engine.status(id) === 'redirected') {
        const r = this._emitEvent({ ...event, params: { ...params } });
        res.writeHead(r.status || 200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify(r.body || { ok: true }));
      }
      const f = frontResponse(method, path);
      event.status = f.status;
      this._emitEvent(event);
      res.writeHead(f.status, { 'Content-Type': f.type });
      res.end(f.body);
    });
  }

  visitorLabel(req) {
    const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    return 'visitor-' + hash(WEB_SALT + cleanIp(xff || req.socket.remoteAddress)).slice(0, 6);
  }

  _tcpBait(port, kind, banner, onLine) {
    const server = net.createServer((sock) => {
      const ip = cleanIp(sock.remoteAddress);
      sock.setTimeout(8000, () => sock.destroy());
      sock.on('error', () => {});
      if (this._ignored(ip) || this._throttled(ip)) { sock.end(); return; }
      const id = 'ip:' + ip;
      const base = { method: 'CONNECT', status: 200, params: {}, authAttempt: false, cred: null, srcIp: ip, sessionId: id };
      this._emitEvent({ ...base, ts: Date.now(), path: `/${kind}/${port}` });
      sock.write(banner);
      let buf = '';
      sock.on('data', (d) => {
        buf += d.toString('latin1');
        if (buf.length > 4096) return sock.destroy();
        let i;
        while ((i = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, i).replace(/\r$/, '');
          buf = buf.slice(i + 1);
          if (onLine) onLine(sock, line, base, port);
        }
      });
    });
    this._bind(server, port, kind);
  }

  _listenSsh(port) {
    this._tcpBait(port, 'ssh', 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n', null);
  }

  _listenFtp(port) {
    const state = new WeakMap();
    this._tcpBait(port, 'ftp', '220 FTP server ready\r\n', (sock, line, base) => {
      const [cmd, ...rest] = line.split(' ');
      const arg = rest.join(' ');
      const c = cmd.toUpperCase();
      if (c === 'USER') { state.set(sock, arg); sock.write('331 Password required\r\n'); }
      else if (c === 'PASS') {
        const user = state.get(sock) || '';
        this._emitEvent({ ...base, ts: Date.now(), path: '/ftp/login', method: 'POST', status: 401, authAttempt: true, cred: hash(user + ':' + arg), params: { user } });
        sock.write('530 Login incorrect\r\n');
      } else if (c === 'QUIT') { sock.end('221 Bye\r\n'); }
      else sock.write('500 Unknown command\r\n');
    });
  }

  _bind(server, port, kind) {
    server.on('error', (err) => this._record(port, kind, false, err.code || String(err)));
    server.listen(port, '0.0.0.0', () => {
      this.servers.push(server);
      this._record(port, kind, true);
      this.emit('network', this.status());
    });
  }

  // Connections other hosts make to this PC's real listening ports.
  _watchConnections() {
    if (!this.settings.get().watchConnections) return;
    const cmd = process.platform === 'win32' ? ['netstat', ['-ano', '-p', 'tcp']] : ['ss', ['-Htan']];
    execFile(cmd[0], cmd[1], { timeout: 4000, windowsHide: true, maxBuffer: 4 * 1024 * 1024 }, (err, out) => {
      if (err) return;
      const baitPorts = new Set(this.listeners.filter((l) => l.ok).map((l) => l.port));
      for (const c of parseConnections(String(out), baitPorts)) {
        const key = `${c.remote}|${c.lport}|${c.rport}`;
        if (this.seenConns.has(key)) continue;
        this.seenConns.set(key, Date.now());
        if (this._ignored(c.remote) || this._throttled(c.remote)) continue;
        this._emitEvent({
          ts: Date.now(), method: 'CONNECT', path: `/tcp/${c.lport}`, status: 200, params: {},
          authAttempt: false, cred: null, srcIp: c.remote, sessionId: 'ip:' + c.remote,
        });
      }
      const cut = Date.now() - 120000;
      for (const [k, t] of this.seenConns) if (t < cut) this.seenConns.delete(k);
    });
  }
}

// Pulls (remote, local port, remote port) for connections INTO listening
// ports, from either `netstat -ano -p tcp` (Windows) or `ss -Htan` (Linux).
function parseConnections(text, skipPorts = new Set()) {
  const rows = [];
  const listening = new Set();
  const pairs = [];
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/(\[[0-9a-fA-F:.]+\]|\d+\.\d+\.\d+\.\d+):(\d+)\s+(\[[0-9a-fA-F:.]+\]|\d+\.\d+\.\d+\.\d+|\*|\[::\]):(\d+|\*)/);
    if (!m) continue;
    if (/LISTEN/i.test(line)) { listening.add(Number(m[2])); continue; }
    pairs.push({ remote: cleanIp(m[3].replace(/^\[|\]$/g, '')), lport: Number(m[2]), rport: Number(m[4]) });
  }
  for (const p of pairs) {
    if (!listening.has(p.lport) || skipPorts.has(p.lport)) continue;
    if (!/^\d+\.\d+\.\d+\.\d+$/.test(p.remote) || p.remote === '0.0.0.0') continue;
    rows.push(p);
  }
  return rows;
}

module.exports = { Sensor, parseConnections, frontResponse, cleanIp };
