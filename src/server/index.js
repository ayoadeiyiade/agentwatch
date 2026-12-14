// Backend for AgentWatch. Runs the engine and the traffic simulator, serves
// the dashboard, pushes live updates over a WebSocket, and accepts real
// traffic events on POST /api/ingest for deployments that tap live traffic.

const http = require('http');
const fs = require('fs');
const path = require('path');
const { WebSocketServer } = require('ws');
const { Engine } = require('../engine/engine');
const { Simulator, AGENTS } = require('./simulator');
const profiler = require('../engine/profiler');

const WEB = process.env.AGENTWATCH_WEB === '1';
const PORT = Number(process.env.PORT || process.env.AGENTWATCH_PORT) || 7413;
const RENDERER = path.join(__dirname, '..', 'renderer');

const { Settings } = require('../sensor/settings');
const { Sensor } = require('../sensor/sensor');
const { DeviceScanner } = require('../sensor/devices');
const { IngestServer } = require('./ingest');

// In the packaged app the Electron shell points this at a writable per-user
// folder; when run from source it falls back to ./data.
const DATA_DIR = process.env.AGENTWATCH_DATA || path.join(__dirname, '..', '..', 'data');
const engine = new Engine({ dataDir: path.join(DATA_DIR, 'cases') });
const simulator = new Simulator(engine, WEB ? { minHumans: 0, spontaneous: false } : {});
const settings = new Settings(DATA_DIR);
const sensor = new Sensor(engine, settings, { web: WEB });
const devices = new DeviceScanner(DATA_DIR, settings, () => sensor.net.info);
const ingest = new IngestServer(engine, settings);
devices.on('update', () => broadcast('devices', devices.list()));

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8',
};

function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 1e6) req.destroy(); });
    req.on('end', () => {
      try { resolve(data ? JSON.parse(data) : {}); } catch { resolve({}); }
    });
  });
}

function serveStatic(req, res) {
  let rel = decodeURIComponent(req.url.split('?')[0]);
  if (rel === '/') rel = '/index.html';
  const file = path.join(RENDERER, path.normalize(rel).replace(/^(\.\.[/\\])+/, ''));
  if (!file.startsWith(RENDERER)) { res.writeHead(403); return res.end(); }
  fs.readFile(file, (err, buf) => {
    if (err) { res.writeHead(404); return res.end('not found'); }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream' });
    res.end(buf);
  });
}

// The dashboard API is local-only. Besides binding to 127.0.0.1 we check the
// Host and Origin headers, which stops a web page in your browser from talking
// to it through DNS rebinding or cross-site requests.
function localOnly(req) {
  if (WEB) return true; // hosted demo is public by design; write endpoints are disabled below
  const host = String(req.headers.host || '');
  if (!new RegExp('^(localhost|127\\.0\\.0\\.1)(:' + PORT + ')?$').test(host)) return false;
  const origin = req.headers.origin;
  if (origin && !new RegExp('^http://(localhost|127\\.0\\.0\\.1)(:' + PORT + ')?$').test(origin)) return false;
  return true;
}

let lastSpawn = 0;
const server = http.createServer(async (req, res) => {
  if (!localOnly(req)) { res.writeHead(403); return res.end('forbidden'); }
  const url = req.url.split('?')[0];

  if (WEB) {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (url.startsWith('/bait')) return sensor.handleHttp(req, res, true);
    if (url === '/api/me') return sendJson(res, 200, { id: sensor.visitorLabel(req) });
    if (url === '/healthz') return sendJson(res, 200, { ok: true });
    if (url === '/api/ingest' || url === '/api/settings') return sendJson(res, 403, { error: 'disabled on the public demo' });
  }

  if (url === '/api/sessions') return sendJson(res, 200, { sessions: engine.snapshotAll() });
  if (url.startsWith('/api/session/')) {
    const d = engine.detail(decodeURIComponent(url.slice('/api/session/'.length)));
    return d ? sendJson(res, 200, d) : sendJson(res, 404, { error: 'no such session' });
  }
  if (url === '/api/cases') return sendJson(res, 200, { cases: engine.store.listCases() });
  if (url.startsWith('/api/case/')) {
    const rest = url.slice('/api/case/'.length);
    const md = rest.endsWith('/markdown');
    const id = decodeURIComponent(md ? rest.slice(0, -'/markdown'.length) : rest);
    const cf = engine.store.getCase(id);
    if (!cf) return sendJson(res, 404, { error: 'no such case' });
    if (md) {
      const text = profiler.toMarkdown(cf);
      res.writeHead(200, { 'Content-Type': 'text/markdown; charset=utf-8' });
      return res.end(text);
    }
    return sendJson(res, 200, cf);
  }
  if (url === '/api/ingest' && req.method === 'POST') {
    // Real-traffic path: accept one event or a batch of normalized events.
    const body = await readBody(req);
    const events = Array.isArray(body) ? body : body.events || [body];
    let n = 0;
    for (const e of events) {
      if (!e || !e.sessionId || !e.path) continue;
      engine.observe({ ts: e.ts || Date.now(), method: e.method || 'GET', status: e.status ?? 200, params: e.params || {}, authAttempt: !!e.authAttempt, cred: e.cred ?? null, srcIp: e.srcIp, sessionId: e.sessionId, path: e.path });
      n++;
    }
    return sendJson(res, 200, { accepted: n });
  }
  if (url === '/api/control' && req.method === 'POST') {
    const body = await readBody(req);
    if (WEB) {
      const now = Date.now();
      if (now - lastSpawn < 2500) return sendJson(res, 429, { error: 'slow down' });
      lastSpawn = now;
      delete body.running;
    }
    if (typeof body.running === 'boolean') body.running ? simulator.start() : simulator.setRunning(false);
    if (body.spawnAgent) simulator.spawnAgent(body.spawnAgent);
    if (body.spawnHuman) simulator.spawnHuman();
    return sendJson(res, 200, { running: simulator.running, agents: Object.keys(AGENTS) });
  }
  if (WEB && (url.startsWith('/api/devices') || url === '/api/network/trust')) return sendJson(res, 403, { error: 'disabled on the public demo' });
  if (url === '/api/devices') return sendJson(res, 200, devices.list());
  if (url === '/api/devices/scan' && req.method === 'POST') { devices.scan().catch(() => {}); return sendJson(res, 200, devices.list()); }
  if (url === '/api/devices/known' && req.method === 'POST') {
    const body = await readBody(req);
    if (body.all) devices.markAllKnown(); else if (body.mac) devices.markKnown(body.mac, body.label);
    return sendJson(res, 200, devices.list());
  }
  if (url === '/api/network/trust' && req.method === 'POST') {
    const body = await readBody(req);
    const cur = devices.current();
    if (!cur.key) return sendJson(res, 400, { error: 'not connected' });
    const set = new Set(settings.get().trustedNetworks);
    if (body.trusted === true) set.add(cur.key); else set.delete(cur.key);
    settings.update({ trustedNetworks: [...set] });
    if (body.trusted === true) devices.scan().catch(() => {});
    broadcast('network', netPayload());
    broadcast('devices', devices.list());
    return sendJson(res, 200, netPayload());
  }
  if (url === '/api/ingest/token' && req.method === 'POST' && !WEB) { settings.regenerateToken(); return sendJson(res, 200, netPayload()); }
  if (url === '/api/network') return sendJson(res, 200, netPayload());
  if (url === '/api/settings' && req.method === 'POST') {
    const body = await readBody(req);
    const next = settings.update(body);
    if (typeof body.demoTraffic === 'boolean') applyDemo(next.demoTraffic);
    server.emit('settings', next);
    ingest.apply();
    setTimeout(() => broadcast('network', netPayload()), 400);
    broadcast('network', netPayload());
    return sendJson(res, 200, netPayload());
  }
  if (url === '/api/meta') {
    return sendJson(res, 200, {
      config: engine.config,
      agents: Object.keys(AGENTS),
      running: simulator.running,
      baselineHumanIntervalMs: Math.round(engine.monitor.baseline.humanIntervalMs),
    });
  }

  return serveStatic(req, res);
});

// --- live updates over WebSocket ---
const wss = new WebSocketServer({ server, path: '/ws' });
function broadcast(type, payload) {
  const msg = JSON.stringify({ type, ...payload });
  for (const c of wss.clients) if (c.readyState === 1) c.send(msg);
}
for (const ev of ['update', 'watchlist', 'redirect', 'decoy', 'forget']) {
  engine.on(ev, (payload) => broadcast(ev, payload));
}
wss.on('connection', (ws, req) => {
  const o = req.headers.origin;
  if (!localOnly(req)) return ws.close();
  ws.send(JSON.stringify({ type: 'snapshot', sessions: engine.snapshotAll(), cases: engine.store.listCases(), running: simulator.running, agents: Object.keys(AGENTS), web: WEB, sensor: sensor.status(), settings: netPayload().settings, trust: netPayload().trust, ingest: ingest.status() }));
});
function netPayload() {
  const cur = WEB ? { key: null, trusted: false } : devices.current();
  const st = settings.get();
  if (WEB) delete st.ingestToken;
  return { web: WEB, sensor: sensor.status(), settings: st, trust: { key: cur.key, trusted: cur.trusted }, ingest: ingest.status() };
}
sensor.on('network', () => broadcast('network', netPayload()));

function applyDemo(on) {
  if (on) simulator.start(); else simulator.setRunning(false);
}

function start() {
  // Real network sensing is the default. Synthetic traffic only runs when the
  // user turns on demo mode (or sets AGENTWATCH_DEMO=1 when running from source).
  if (!WEB && (settings.get().demoTraffic || process.env.AGENTWATCH_DEMO === '1')) simulator.start();
  if (WEB) simulator.start(); // ticks decay and plays simulated intruders on request
  else { sensor.start(); devices.start(); ingest.apply(); devices.on('new-device', (d) => server.emit('new-device', d)); }
  setInterval(() => engine.tick(), config_tick());
  // Desktop: 127.0.0.1 only, the bait services face the network and the dashboard never does.
  // Hosted demo: public, behind the platform's proxy.
  const host = WEB ? '0.0.0.0' : '127.0.0.1';
  server.listen(PORT, host, () => {
    console.log(`AgentWatch ${WEB ? 'public demo' : 'dashboard'} on http://${host}:${PORT}`);
  });
}

function config_tick() { return engine.config.DECAY_TICK_MS || 5000; }

if (require.main === module) start();

module.exports = { server, engine, simulator, sensor, settings, devices, ingest, start, PORT };
