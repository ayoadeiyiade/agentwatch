#!/usr/bin/env node
// AgentWatch gateway sensor. Run this on the machine that can actually see the
// whole network: your router (OpenWrt), a Raspberry Pi on a mirror/SPAN port,
// or a Linux box acting as the gateway. It needs tcpdump and permission to
// capture (root). It reports which internal device is starting connections to
// which address and port, so port sweeps and host sweeps by any device on your
// network show up in the AgentWatch dashboard.
//
//   sudo node gateway.js --url http://192.168.1.5:7414/ingest --token <token> \
//        --iface eth0 --lan 192.168.1.0/24
//
// It only watches and reports. It never replies to, scans, or touches the
// devices it sees. Use it only on a network you administer.

const http = require('http');
const { spawn } = require('child_process');

const LINE = /^(\d+(?:\.\d+)?)\s+IP\s+(\d+\.\d+\.\d+\.\d+)\.(\d+)\s+>\s+(\d+\.\d+\.\d+\.\d+)\.(\d+):\s+Flags\s+\[S\]/;

function parseLine(line) {
  const m = LINE.exec(line);
  if (!m) return null;
  return { ts: Math.round(Number(m[1]) * 1000), src: m[2], dst: m[4], dport: Number(m[5]) };
}

function ipToInt(ip) { return ip.split('.').reduce((a, o) => (a << 8) + Number(o), 0) >>> 0; }
function inCidr(ip, cidr) {
  if (!cidr) return true;
  const [base, bits] = cidr.split('/');
  const mask = bits === '0' ? 0 : (~0 << (32 - Number(bits))) >>> 0;
  return (ipToInt(ip) & mask) >>> 0 === (ipToInt(base) & mask) >>> 0;
}

function toEvent(p) {
  return { ts: p.ts, srcIp: p.src, method: 'CONNECT', path: `/${p.dst}/tcp/${p.dport}`, status: 200 };
}

function post(url, token, events) {
  return new Promise((resolve) => {
    const u = new URL(url);
    const body = JSON.stringify({ events });
    const req = http.request({ host: u.hostname, port: u.port, path: u.pathname, method: 'POST', timeout: 5000,
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), Authorization: 'Bearer ' + token } },
    (res) => { res.resume(); res.on('end', () => resolve(res.statusCode)); });
    req.on('error', () => resolve(0));
    req.on('timeout', () => { req.destroy(); resolve(0); });
    req.end(body);
  });
}

function main() {
  const a = process.argv.slice(2);
  const arg = (k, d) => { const i = a.indexOf('--' + k); return i >= 0 ? a[i + 1] : d; };
  const url = arg('url'); const token = arg('token'); const iface = arg('iface', 'any'); const lan = arg('lan', '');
  if (!url || !token) {
    console.error('usage: node gateway.js --url http://HOST:7414/ingest --token TOKEN [--iface eth0] [--lan 192.168.1.0/24]');
    process.exit(2);
  }
  const filter = 'tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack = 0';
  const td = spawn('tcpdump', ['-l', '-nn', '-tt', '-i', iface, filter], { stdio: ['ignore', 'pipe', 'inherit'] });
  const seen = new Map();
  let queue = [];
  let buf = '';
  td.stdout.on('data', (d) => {
    buf += d.toString();
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i); buf = buf.slice(i + 1);
      const p = parseLine(line);
      if (!p || !inCidr(p.src, lan)) continue;
      const key = `${p.src}|${p.dst}|${p.dport}`;
      const last = seen.get(key) || 0;
      if (p.ts - last < 5000) continue; // same flow within 5 s counts once
      seen.set(key, p.ts);
      queue.push(toEvent(p));
    }
  });
  setInterval(async () => {
    const cut = Date.now() - 60000;
    for (const [k, t] of seen) if (t < cut) seen.delete(k);
    while (queue.length) {
      const batch = queue.splice(0, 200);
      const code = await post(url, token, batch);
      if (code !== 200) { console.error('ingest returned', code); break; }
    }
  }, 1000);
  td.on('exit', (c) => { console.error('tcpdump exited', c); process.exit(1); });
  console.log(`AgentWatch gateway sensor on ${iface}, reporting to ${url}`);
}

if (require.main === module) main();
module.exports = { parseLine, inCidr, toEvent };
