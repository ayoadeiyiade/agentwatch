// Small JSON settings file kept next to the case files. Changes apply live.

const fs = require('fs');
const path = require('path');

const DEFAULTS = {
  httpPorts: [8080, 8000, 3000, 5000, 9000],
  ftpPort: 2121,
  sshPort: 2222,
  watchConnections: true,
  allowlist: [],          // source IPs that are never scored (router, your phone, a scanner you run)
  monitorSelf: false,     // include this PC's own addresses (for testing)
  startAtLogin: true,
  notify: true,
  demoTraffic: false,     // synthetic traffic, for demos only
};

class Settings {
  constructor(dir) {
    this.file = path.join(dir, 'settings.json');
    this.values = { ...DEFAULTS };
    try {
      this.values = { ...DEFAULTS, ...JSON.parse(fs.readFileSync(this.file, 'utf8')) };
    } catch { /* first run */ }
  }

  get() { return { ...this.values }; }

  update(patch) {
    const v = { ...this.values };
    if (Array.isArray(patch.allowlist)) {
      v.allowlist = [...new Set(patch.allowlist.map(String).map((s) => s.trim()).filter((s) => /^[0-9a-fA-F:.]+$/.test(s)))].slice(0, 200);
    }
    for (const k of ['watchConnections', 'monitorSelf', 'startAtLogin', 'notify', 'demoTraffic']) {
      if (typeof patch[k] === 'boolean') v[k] = patch[k];
    }
    this.values = v;
    try {
      fs.mkdirSync(path.dirname(this.file), { recursive: true });
      fs.writeFileSync(this.file, JSON.stringify(v, null, 2));
    } catch { /* read-only location: keep in memory */ }
    return this.get();
  }
}

module.exports = { Settings, DEFAULTS };
