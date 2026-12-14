// Small JSON settings file kept next to the case files. Changes apply live.

const fs = require('fs');
const crypto = require('crypto');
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
  trustedNetworks: [],    // networks the user has said they own or are authorized to administer
  ingestEnabled: false,   // lets a gateway/router box send events to this PC
  ingestPort: 7414,
  ingestToken: '',        // generated, never set from the UI
};

class Settings {
  constructor(dir) {
    this.file = path.join(dir, 'settings.json');
    this.values = { ...DEFAULTS };
    try {
      this.values = { ...DEFAULTS, ...JSON.parse(fs.readFileSync(this.file, 'utf8')) };
    } catch { /* first run */ }
    if (!this.values.ingestToken) { this.values.ingestToken = crypto.randomBytes(18).toString('hex'); this._write(); }
  }

  _write() {
    try {
      fs.mkdirSync(path.dirname(this.file), { recursive: true });
      fs.writeFileSync(this.file, JSON.stringify(this.values, null, 2));
    } catch { /* read-only location: keep in memory */ }
  }

  regenerateToken() {
    this.values.ingestToken = crypto.randomBytes(18).toString('hex');
    this._write();
    return this.get();
  }

  get() { return { ...this.values }; }

  update(patch) {
    const v = { ...this.values };
    if (Array.isArray(patch.allowlist)) {
      v.allowlist = [...new Set(patch.allowlist.map(String).map((s) => s.trim()).filter((s) => /^[0-9a-fA-F:.]+$/.test(s)))].slice(0, 200);
    }
    if (Array.isArray(patch.trustedNetworks)) v.trustedNetworks = [...new Set(patch.trustedNetworks.map(String))].slice(0, 100);
    for (const k of ['watchConnections', 'monitorSelf', 'startAtLogin', 'notify', 'demoTraffic', 'ingestEnabled']) {
      if (typeof patch[k] === 'boolean') v[k] = patch[k];
    }
    this.values = v;
    this._write();
    return this.get();
  }
}

module.exports = { Settings, DEFAULTS };
