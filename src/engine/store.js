// Minimal file-backed store for case files. No native dependencies: case
// files are JSON on disk under data/cases, with an in-memory index. Enough to
// keep evidence between runs without pulling in a database.

const fs = require('fs');
const path = require('path');

class Store {
  constructor(dir) {
    this.dir = dir || path.join(__dirname, '..', '..', 'data', 'cases');
    fs.mkdirSync(this.dir, { recursive: true });
    this.index = new Map();
    this._load();
  }

  _load() {
    for (const f of fs.readdirSync(this.dir)) {
      if (!f.endsWith('.json')) continue;
      try {
        const cf = JSON.parse(fs.readFileSync(path.join(this.dir, f), 'utf8'));
        this.index.set(cf.caseId, cf);
      } catch {
        // skip unreadable case file
      }
    }
  }

  saveCase(cf) {
    this.index.set(cf.caseId, cf);
    const file = path.join(this.dir, safe(cf.caseId) + '.json');
    fs.writeFileSync(file, JSON.stringify(cf, null, 2));
    return cf.caseId;
  }

  getCase(id) {
    return this.index.get(id) || null;
  }

  listCases() {
    return [...this.index.values()].sort((a, b) => (b.opened || 0) - (a.opened || 0));
  }
}

function safe(s) {
  return String(s).replace(/[^A-Za-z0-9._-]/g, '_');
}

module.exports = { Store };
