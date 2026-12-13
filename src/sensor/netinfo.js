// Reads what network the PC is on and notices when it changes (joined another
// Wi-Fi, plugged in a cable, VPN up or down). Nothing here touches the network;
// it only reads the operating system's own interface table.

const os = require('os');
const EventEmitter = require('events');
const { execFile } = require('child_process');

function interfaces() {
  const out = [];
  for (const [name, list] of Object.entries(os.networkInterfaces())) {
    for (const a of list || []) {
      if (a.family !== 'IPv4' || a.internal || a.address.startsWith('169.254.')) continue;
      out.push({ name, address: a.address, netmask: a.netmask, cidr: a.cidr });
    }
  }
  return out;
}

function ownAddresses() {
  const set = new Set(['127.0.0.1', '::1']);
  for (const list of Object.values(os.networkInterfaces())) {
    for (const a of list || []) set.add(a.address);
  }
  return set;
}

function ssid() {
  return new Promise((resolve) => {
    const done = (v) => resolve(v || null);
    try {
      if (process.platform === 'win32') {
        execFile('netsh', ['wlan', 'show', 'interfaces'], { timeout: 3000, windowsHide: true }, (err, out) => {
          if (err) return done(null);
          const m = /^\s*SSID\s*:\s*(.+)$/m.exec(String(out));
          done(m ? m[1].trim() : null);
        });
      } else if (process.platform === 'linux') {
        execFile('iwgetid', ['-r'], { timeout: 3000 }, (err, out) => done(err ? null : String(out).trim()));
      } else {
        done(null);
      }
    } catch {
      done(null);
    }
  });
}

class NetworkWatcher extends EventEmitter {
  constructor(intervalMs = 5000) {
    super();
    this.intervalMs = intervalMs;
    this.timer = null;
    this.sig = '';
    this.info = { interfaces: [], ssid: null };
  }

  async refresh() {
    const ifs = interfaces();
    const sig = JSON.stringify(ifs);
    if (sig === this.sig) return false;
    this.sig = sig;
    this.info = { interfaces: ifs, ssid: ifs.length ? await ssid() : null };
    this.emit('change', this.info);
    return true;
  }

  start() {
    this.refresh();
    this.timer = setInterval(() => this.refresh(), this.intervalMs);
    if (this.timer.unref) this.timer.unref();
  }

  stop() {
    clearInterval(this.timer);
    this.timer = null;
  }
}

module.exports = { NetworkWatcher, interfaces, ownAddresses, ssid };
