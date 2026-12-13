const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const net = require('net');
const { Engine } = require('../src/engine/engine');
const { Settings } = require('../src/sensor/settings');
const { Sensor, parseConnections, frontResponse } = require('../src/sensor/sensor');

let base = 38100 + Math.floor(Math.random() * 500);
function setup(extra = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-'));
  const ports = { http: base++, ftp: base++, ssh: base++ };
  fs.writeFileSync(path.join(dir, 'settings.json'), JSON.stringify({
    httpPorts: [ports.http], ftpPort: ports.ftp, sshPort: ports.ssh,
    monitorSelf: true, watchConnections: false, ...extra,
  }));
  const engine = new Engine({ dataDir: path.join(dir, 'cases') });
  const settings = new Settings(dir);
  const sensor = new Sensor(engine, settings);
  sensor.start();
  return { engine, sensor, ports, settings };
}
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const get = (port, p, opts) => fetch(`http://127.0.0.1:${port}${p}`, opts);

test('a single plain page view stays normal and gets a locked-down answer', async () => {
  const { engine, sensor, ports } = setup();
  await wait(150);
  const r = await get(ports.http, '/');
  assert.equal(r.status, 200);
  const r2 = await get(ports.http, '/api/customers');
  assert.equal(r2.status, 401);
  const s = engine.snapshotAll()[0];
  assert.equal(s.srcIp, '127.0.0.1');
  assert.equal(s.status, 'normal');
  sensor.stop();
});

test('agent-like behavior is redirected and then served fake data', async () => {
  const { engine, sensor, ports } = setup();
  await wait(150);
  const paths = ['/api/users', '/api/orders', '/api/keys', '/api/admin', '/api/v1/users', '/api/v2/users', '/backup', '/config', '/.env', '/api/customers', '/api/secrets', '/admin/panel', '/api/tokens', '/api/export'];
  for (const p of paths) await get(ports.http, p);
  for (let i = 0; i < 5; i++) {
    await get(ports.http, '/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ user: 'admin', password: 'pw' + i }) });
  }
  assert.equal(engine.snapshotAll()[0].status, 'redirected');
  const r = await get(ports.http, '/api/keys');
  const body = await r.json();
  assert.ok(JSON.stringify(body).includes('FAKE'), 'decoy keys are fake');
  assert.equal(engine.store.listCases().length >= 1, true);
  sensor.stop();
});

test('secrets in requests are redacted before they reach the evidence', async () => {
  const { engine, sensor, ports } = setup();
  await wait(150);
  await get(ports.http, '/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ user: 'a', password: 'hunter2' }) });
  const d = engine.detail('ip:127.0.0.1');
  assert.ok(!JSON.stringify(d).includes('hunter2'));
  sensor.stop();
});

test('allowlisted addresses are never scored', async () => {
  const { engine, sensor, ports } = setup({ allowlist: ['127.0.0.1'] });
  await wait(150);
  await get(ports.http, '/api/keys');
  assert.equal(engine.snapshotAll().length, 0);
  sensor.stop();
});

test('FTP bait turns login attempts into distinct credentials', async () => {
  const { engine, sensor, ports } = setup();
  await wait(150);
  for (let i = 0; i < 4; i++) {
    await new Promise((resolve) => {
      const c = net.connect(ports.ftp, '127.0.0.1');
      c.on('data', (d) => {
        if (/^220/.test(d.toString())) c.write(`USER root\r\nPASS guess${i}\r\n`);
        if (/^530/.test(d.toString())) c.end();
      });
      c.on('close', resolve);
    });
  }
  const d = engine.detail('ip:127.0.0.1');
  assert.ok(d.signals.some((s) => s.type === 'credential_probing'));
  sensor.stop();
});

test('connection table parsing: Windows netstat and Linux ss', () => {
  const win = `
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4
  TCP    192.168.1.5:445        192.168.1.9:51234      ESTABLISHED     4
  TCP    192.168.1.5:50111      142.250.1.1:443        ESTABLISHED     1234
  TCP    192.168.1.5:3389       192.168.1.9:51240      SYN_RECEIVED    1000
  TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       1000`;
  const rows = parseConnections(win);
  assert.deepEqual(rows.map((r) => `${r.remote}>${r.lport}`).sort(), ['192.168.1.9>3389', '192.168.1.9>445']);
  const ss = `LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nESTAB 0 0 192.168.1.5:22 192.168.1.20:40000\nESTAB 0 0 192.168.1.5:41000 1.1.1.1:443`;
  const r2 = parseConnections(ss);
  assert.equal(r2.length, 1);
  assert.equal(r2[0].remote, '192.168.1.20');
});

test('front responses look like a locked-down service', () => {
  assert.equal(frontResponse('GET', '/nothing').status, 404);
  assert.equal(frontResponse('POST', '/login').status, 401);
  assert.equal(frontResponse('GET', '/api/x').status, 401);
});
