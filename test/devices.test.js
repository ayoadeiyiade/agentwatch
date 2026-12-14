const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const { parseNeighbors, vendorFor, sweepRange, networkKey } = require('../src/sensor/devices');
const { DeviceScanner } = require('../src/sensor/devices');
const { Settings } = require('../src/sensor/settings');
const { IngestServer, normalize } = require('../src/server/ingest');
const { Engine } = require('../src/engine/engine');
const { parseLine, inCidr, toEvent } = require('../src/gateway/gateway');

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'awd-'));

test('neighbor table parsing: Windows arp -a and Linux ip neigh', () => {
  const win = `Interface: 192.168.1.5 --- 0x7
  Internet Address      Physical Address      Type
  192.168.1.1           b8-27-eb-aa-bb-cc     dynamic
  192.168.1.9           da-a1-19-00-00-01     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static`;
  const rows = parseNeighbors(win);
  assert.deepEqual(rows.map((r) => r.ip), ['192.168.1.1', '192.168.1.9']);
  assert.equal(rows[0].mac, 'b8:27:eb:aa:bb:cc');
  const lin = ' 192.168.1.20 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n192.168.1.30 dev wlan0  FAILED';
  assert.equal(parseNeighbors(lin).length, 1);
});

test('vendor lookup and randomized-address detection', () => {
  assert.match(vendorFor('b8:27:eb:aa:bb:cc'), /Raspberry/i);
  assert.match(vendorFor('da:a1:19:00:00:01'), /randomized/i);
});

test('sweep range is private-only and never larger than a /24', () => {
  assert.equal(sweepRange('192.168.1.5', '255.255.255.0').hosts.length, 254);
  assert.equal(sweepRange('10.4.7.9', '255.0.0.0').hosts.length, 254);
  assert.equal(sweepRange('8.8.8.8', '255.255.255.0'), null);
  assert.equal(networkKey({ ssid: 'Home', interfaces: [{ name: 'Wi-Fi', address: '192.168.1.5', netmask: '255.255.255.0' }] }), 'Home|192.168.1.0/24');
});

test('an untrusted network is never scanned', async () => {
  const dir = tmp();
  const settings = new Settings(dir);
  const info = { ssid: 'Cafe', interfaces: [{ name: 'Wi-Fi', address: '192.168.8.20', netmask: '255.255.255.0' }] };
  const scanner = new DeviceScanner(dir, settings, () => info);
  const r = await scanner.scan();
  assert.equal(r.skipped, true);
  assert.equal(scanner.list().trusted, false);
  settings.update({ trustedNetworks: ['Cafe|192.168.8.0/24'] });
  assert.equal(scanner.list().trusted, true);
});

test('settings: token is generated and cannot be set from outside', () => {
  const dir = tmp();
  const s = new Settings(dir);
  const t = s.get().ingestToken;
  assert.ok(t && t.length >= 30);
  s.update({ ingestToken: 'evil', ingestEnabled: true });
  assert.equal(s.get().ingestToken, t);
  assert.equal(s.get().ingestEnabled, true);
  assert.notEqual(s.regenerateToken().ingestToken, t);
});

test('ingest: needs the token, takes events, rejects junk', async () => {
  const dir = tmp();
  const settings = new Settings(dir);
  settings.update({ ingestEnabled: true });
  const engine = new Engine({ dataDir: path.join(dir, 'cases') });
  const ing = new IngestServer(engine, settings);
  const port = 38900 + Math.floor(Math.random() * 90);
  ing._open(port);
  await new Promise((r) => setTimeout(r, 200));
  const send = (token, body) => new Promise((resolve) => {
    const req = http.request({ port, host: '127.0.0.1', path: '/ingest', method: 'POST', headers: token ? { Authorization: 'Bearer ' + token } : {} }, (res) => {
      let d = ''; res.on('data', (c) => (d += c)); res.on('end', () => resolve({ code: res.statusCode, body: d }));
    });
    req.end(JSON.stringify(body));
  });
  const good = { events: [{ srcIp: '192.168.1.9', path: '/192.168.1.5/tcp/445', ts: Date.now() }, { srcIp: 'not an ip!!' }] };
  assert.equal((await send(null, good)).code, 401);
  assert.equal((await send('wrong', good)).code, 401);
  const ok = await send(settings.get().ingestToken, good);
  assert.equal(ok.code, 200);
  assert.equal(JSON.parse(ok.body).accepted, 1);
  assert.equal(engine.snapshotAll()[0].srcIp, '192.168.1.9');
  ing._close();
});

test('gateway: tcpdump SYN lines parse, LAN filter works', () => {
  const p = parseLine('1702550000.123456 IP 192.168.1.9.51234 > 192.168.1.5.445: Flags [S], seq 1, win 64240');
  assert.equal(p.src, '192.168.1.9'); assert.equal(p.dst, '192.168.1.5'); assert.equal(p.dport, 445);
  assert.equal(parseLine('1702550000.1 IP 192.168.1.5.445 > 192.168.1.9.51234: Flags [S.], seq 1'), null);
  assert.equal(inCidr('192.168.1.9', '192.168.1.0/24'), true);
  assert.equal(inCidr('8.8.8.8', '192.168.1.0/24'), false);
  assert.equal(toEvent(p).path, '/192.168.1.5/tcp/445');
  assert.equal(normalize({ srcIp: '1.2.3.4', path: '/x' }).sessionId, 'ip:1.2.3.4');
});
