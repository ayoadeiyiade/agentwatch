// Token-protected ingest listener for gateway mode. A router, Raspberry Pi or
// mirror-port box that can really see the whole network runs the gateway
// sensor and posts what it sees here. Off by default; needs the token shown in
// Network & settings; accepts nothing but POST /ingest.

const http = require('http');
const crypto = require('crypto');

const MAX_BODY = 1024 * 1024;
const MAX_EVENTS = 500;

function safeEqual(a, b) {
  const x = Buffer.from(String(a)); const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function normalize(e) {
  if (!e || typeof e !== 'object') return null;
  const ip = String(e.srcIp || '');
  if (!/^[0-9a-fA-F:.]{3,45}$/.test(ip)) return null;
  const ts = Number.isFinite(e.ts) ? Math.min(e.ts, Date.now()) : Date.now();
  return {
    ts, sessionId: 'ip:' + ip, srcIp: ip,
    method: String(e.method || 'CONNECT').slice(0, 10),
    path: String(e.path || '/').slice(0, 200),
    status: Number.isFinite(e.status) ? e.status : 200,
    params: {}, authAttempt: false, cred: null,
  };
}

class IngestServer {
  constructor(engine, settings) {
    this.engine = engine;
    this.settings = settings;
    this.server = null;
    this.port = null;
    this.accepted = 0;
  }

  apply() {
    const s = this.settings.get();
    if (s.ingestEnabled && !this.server) this._open(s.ingestPort);
    if (!s.ingestEnabled && this.server) this._close();
  }

  status() { return { listening: !!this.server, port: this.port, accepted: this.accepted }; }

  _close() { try { this.server.close(); } catch { /* ignore */ } this.server = null; this.port = null; }

  _open(port) {
    const server = http.createServer((req, res) => {
      const send = (code, obj) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj)); };
      if (req.method !== 'POST' || req.url !== '/ingest') return send(404, { error: 'not found' });
      const auth = String(req.headers.authorization || '');
      if (!auth.startsWith('Bearer ') || !safeEqual(auth.slice(7), this.settings.get().ingestToken)) return send(401, { error: 'bad token' });
      let raw = '';
      req.on('data', (c) => { raw += c; if (raw.length > MAX_BODY) req.destroy(); });
      req.on('end', () => {
        let body;
        try { body = JSON.parse(raw); } catch { return send(400, { error: 'bad json' }); }
        const list = Array.isArray(body.events) ? body.events.slice(0, MAX_EVENTS) : [];
        let n = 0;
        for (const e of list) {
          const ev = normalize(e);
          if (!ev) continue;
          this.engine.observe(ev);
          n++;
        }
        this.accepted += n;
        send(200, { accepted: n });
      });
    });
    server.headersTimeout = 10000;
    server.requestTimeout = 15000;
    server.on('error', () => { this.server = null; this.port = null; });
    server.listen(port, '0.0.0.0', () => { this.server = server; this.port = port; });
  }
}

module.exports = { IngestServer, normalize };
