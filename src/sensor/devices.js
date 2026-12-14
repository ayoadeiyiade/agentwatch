// Device discovery for networks the user has marked as their own.
//
// This is deliberately gated. A device list needs a light sweep of the local
// range, and that is only appropriate on a network you own or are authorized to
// administer, so nothing here runs until the user ticks "this network is mine".
// What it does: asks every address in the local /24 to answer (which fills the
// operating system's neighbor table), reads that table, looks up the maker from
// the MAC address, tries a reverse name lookup, and checks a short list of
// common ports. It never sends anything that exploits or logs in to a device,
// and it never reads another device's traffic.

const fs = require('fs');
const path = require('path');
const net = require('net');
const dns = require('dns');
const dgram = require('dgram');
const EventEmitter = require('events');
const { execFile } = require('child_process');
const { interfaces } = require('./netinfo');

let OUI = null;
function oui() {
  if (!OUI) {
    try { OUI = JSON.parse(fs.readFileSync(path.join(__dirname, 'oui.json'), 'utf8')); } catch { OUI = {}; }
  }
  return OUI;
}

const PORTS = [22, 23, 53, 80, 135, 139, 443, 445, 3389, 8080];
const PORT_NAMES = { 22: 'ssh', 23: 'telnet', 53: 'dns', 80: 'http', 135: 'rpc', 139: 'netbios', 443: 'https', 445: 'smb', 3389: 'rdp', 8080: 'http-alt' };

function normMac(m) {
  const hex = String(m).toLowerCase().replace(/[^0-9a-f]/g, '');
  if (hex.length !== 12) return null;
  return hex.match(/../g).join(':');
}

function isUsableMac(mac) {
  if (!mac) return false;
  if (mac === 'ff:ff:ff:ff:ff:ff') return false;
  if (mac.startsWith('01:00:5e') || mac.startsWith('33:33')) return false;
  return true;
}

function vendorFor(mac) {
  const first = parseInt(mac.slice(0, 2), 16);
  if (first & 2) return 'Private (randomized) address, typical of a phone or laptop';
  return oui()[mac.slice(0, 8).replace(/:/g, '').toUpperCase()] || 'Unknown maker';
}

// Windows `arp -a` and Linux `ip neigh` / `arp -n` formats.
function parseNeighbors(text) {
  const rows = [];
  for (const line of String(text).split(/\r?\n/)) {
    const ipm = line.match(/(\d+\.\d+\.\d+\.\d+)/);
    const macm = line.match(/([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}/);
    if (!ipm || !macm) continue;
    if (/FAILED|INCOMPLETE/i.test(line)) continue;
    const mac = normMac(macm[0]);
    if (!isUsableMac(mac)) continue;
    if (/^2(2[4-9]|3\d)\./.test(ipm[1]) || ipm[1].endsWith('.255')) continue;
    rows.push({ ip: ipm[1], mac });
  }
  return rows;
}

function ipToInt(ip) { return ip.split('.').reduce((a, o) => (a << 8) + Number(o), 0) >>> 0; }
function intToIp(n) { return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.'); }

function isPrivate(ip) {
  const [a, b] = ip.split('.').map(Number);
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

// The /24 around our address (never larger), private ranges only.
function sweepRange(address, netmask) {
  if (!isPrivate(address)) return null;
  const mask = ipToInt(netmask);
  const prefixMask = mask >= 0xffffff00 ? mask : 0xffffff00; // a /24 or narrower stays; anything wider is capped to the /24 around us
  const base = (ipToInt(address) & prefixMask) >>> 0;
  const size = (~prefixMask >>> 0) + 1;
  const hosts = [];
  for (let i = 1; i < size - 1; i++) hosts.push(intToIp(base + i));
  return { base: intToIp(base), hosts, label: `${intToIp(base)}/${32 - Math.log2(size)}` };
}

function networkKey(info) {
  const i = (info.interfaces || [])[0];
  if (!i) return null;
  const range = sweepRange(i.address, i.netmask);
  return `${info.ssid || i.name}|${range ? range.label : i.cidr}`;
}

function run(cmd, args) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: 5000, windowsHide: true, maxBuffer: 2 * 1024 * 1024 }, (err, out) => resolve(err ? '' : String(out)));
  });
}

function readNeighbors() {
  if (process.platform === 'win32') return run('arp', ['-a']);
  return run('ip', ['neigh']).then((o) => o || run('arp', ['-an']));
}

function poke(hosts) {
  return new Promise((resolve) => {
    const s = dgram.createSocket('udp4');
    s.on('error', () => {});
    let i = 0;
    const msg = Buffer.from('\0');
    const step = () => {
      for (let n = 0; n < 40 && i < hosts.length; n++, i++) s.send(msg, 9, hosts[i], () => {});
      if (i < hosts.length) setTimeout(step, 20);
      else setTimeout(() => { try { s.close(); } catch { /* ignore */ } resolve(); }, 1500);
    };
    step();
  });
}

function checkPort(ip, port) {
  return new Promise((resolve) => {
    const s = net.connect({ host: ip, port, timeout: 500 });
    s.on('connect', () => { s.destroy(); resolve(port); });
    s.on('timeout', () => { s.destroy(); resolve(null); });
    s.on('error', () => resolve(null));
  });
}

async function openPorts(ip) {
  const found = [];
  for (let i = 0; i < PORTS.length; i += 5) {
    const r = await Promise.all(PORTS.slice(i, i + 5).map((p) => checkPort(ip, p)));
    for (const p of r) if (p) found.push(p);
  }
  return found;
}

function reverseName(ip) {
  return new Promise((resolve) => {
    const t = setTimeout(() => resolve(null), 800);
    dns.reverse(ip, (err, names) => { clearTimeout(t); resolve(!err && names && names[0] ? names[0] : null); });
  });
}

class DeviceScanner extends EventEmitter {
  constructor(dir, settings, getInfo) {
    super();
    this.file = path.join(dir, 'devices.json');
    this.settings = settings;
    this.getInfo = getInfo;
    this.state = { networks: {} };
    try { this.state = JSON.parse(fs.readFileSync(this.file, 'utf8')); } catch { /* first run */ }
    this.timer = null;
    this.scanning = false;
  }

  _save() {
    try { fs.mkdirSync(path.dirname(this.file), { recursive: true }); fs.writeFileSync(this.file, JSON.stringify(this.state)); } catch { /* ignore */ }
  }

  current() {
    const info = this.getInfo();
    const key = networkKey(info);
    const trusted = !!key && this.settings.get().trustedNetworks.includes(key);
    return { key, trusted, info };
  }

  _net(key) {
    if (!this.state.networks[key]) this.state.networks[key] = { baselined: false, devices: {} };
    return this.state.networks[key];
  }

  list() {
    const { key, trusted } = this.current();
    const n = key ? this._net(key) : { baselined: false, devices: {} };
    const devices = Object.values(n.devices).sort((a, b) => ipToInt(a.ip) - ipToInt(b.ip));
    return { network: key, trusted, baselined: n.baselined, scanning: this.scanning, devices };
  }

  start() {
    this.timer = setInterval(() => this.scan().catch(() => {}), 60000);
    if (this.timer.unref) this.timer.unref();
    setTimeout(() => this.scan().catch(() => {}), 4000);
  }

  stop() { clearInterval(this.timer); }

  async scan() {
    const { key, trusted, info } = this.current();
    if (!key || !trusted || this.scanning) return { skipped: true };
    const iface = info.interfaces[0];
    const range = sweepRange(iface.address, iface.netmask);
    if (!range) return { skipped: true };
    this.scanning = true;
    this.emit('update');
    try {
      await poke(range.hosts);
      const found = parseNeighbors(await readNeighbors()).filter((r) => r.ip !== iface.address && ipToInt(r.ip) >= ipToInt(range.base) && ipToInt(r.ip) < ipToInt(range.base) + range.hosts.length + 2);
      const n = this._net(key);
      const now = Date.now();
      const fresh = [];
      for (const r of found) {
        let d = n.devices[r.mac];
        if (!d) {
          d = { mac: r.mac, ip: r.ip, vendor: vendorFor(r.mac), name: null, ports: [], portsAt: 0, firstSeen: now, lastSeen: now, known: false, label: '' };
          n.devices[r.mac] = d;
          fresh.push(d);
        }
        d.ip = r.ip;
        d.lastSeen = now;
      }
      await Promise.all(found.map(async (r) => {
        const d = n.devices[r.mac];
        if (!d.name) d.name = await reverseName(r.ip);
        if (now - d.portsAt > 600000) { d.ports = await openPorts(r.ip); d.portsAt = now; }
      }));
      this._save();
      if (n.baselined) for (const d of fresh) this.emit('new-device', d);
      return { found: found.length, fresh: fresh.length };
    } finally {
      this.scanning = false;
      this.emit('update');
    }
  }

  markKnown(mac, label) {
    const { key } = this.current();
    if (!key) return false;
    const d = this._net(key).devices[normMac(mac)];
    if (!d) return false;
    d.known = true;
    if (typeof label === 'string') d.label = label.slice(0, 60);
    this._save();
    this.emit('update');
    return true;
  }

  // "I recognize everything on this list": the baseline. After this, any
  // device that appears and is not on it is reported as new.
  markAllKnown() {
    const { key } = this.current();
    if (!key) return false;
    const n = this._net(key);
    for (const d of Object.values(n.devices)) d.known = true;
    n.baselined = true;
    this._save();
    this.emit('update');
    return true;
  }
}

module.exports = { DeviceScanner, parseNeighbors, vendorFor, sweepRange, networkKey, normMac, PORT_NAMES };
