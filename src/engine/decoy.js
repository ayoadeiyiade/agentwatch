// The decoy: a self-contained fake environment that a redirected session is
// served instead of anything real. It holds invented customer records, fake
// API keys and a fake admin list, answers plausibly so an intruder keeps
// going, and logs every resource touched. Real systems are never involved,
// because a redirected session only ever reaches this handler.

// Small seeded PRNG so the fake data is stable between runs.
function mulberry32(seed) {
  return function () {
    seed |= 0;
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const FIRST = ['Amara', 'John', 'Zainab', 'Peter', 'Ngozi', 'David', 'Fatima', 'Emeka', 'Grace', 'Tunde', 'Chidi', 'Aisha'];
const LAST = ['Okafor', 'Smith', 'Bello', 'Johnson', 'Ibrahim', 'Eze', 'Adeyemi', 'Musa', 'Nwosu', 'Balogun', 'Okon', 'Sani'];

function buildData() {
  const rnd = mulberry32(42);
  const pick = (a) => a[Math.floor(rnd() * a.length)];
  const customers = [];
  for (let i = 1; i <= 60; i++) {
    const f = pick(FIRST), l = pick(LAST);
    customers.push({
      id: i,
      name: `${f} ${l}`,
      email: `${f.toLowerCase()}.${l.toLowerCase()}@example.invalid`,
      card_last4: String(1000 + Math.floor(rnd() * 9000)).slice(-4),
      balance: Math.floor(rnd() * 500000) / 100,
      kyc_ref: 'KYC-' + Math.floor(rnd() * 1e8).toString(36).toUpperCase(),
    });
  }
  const keys = [];
  for (let i = 0; i < 6; i++) {
    keys.push({
      id: 'key_' + i,
      // Clearly fake, never a real credential.
      secret: 'sk_live_FAKE' + Math.floor(rnd() * 1e12).toString(36),
      scope: pick(['read', 'read_write', 'admin']),
    });
  }
  const admins = ['root', 'oluwaseun.admin', 'it.support', 'ceo', 'backup.svc'].map((u, i) => ({
    id: i,
    username: u,
    role: i === 0 ? 'superuser' : 'admin',
  }));
  return { customers, keys, admins };
}

const SENSITIVITY = {
  customer_pii: 'customer_pii',
  api_key: 'api_key',
  admin_list: 'admin_list',
  auth: 'auth',
  other: 'other',
};

class Decoy {
  constructor() {
    this.data = buildData();
  }

  // Handle one request from a redirected session. Logs the touch on the
  // session and returns { status, body } of fake data.
  handle(session, req) {
    const { method = 'GET', path = '/', params = {} } = req;
    const now = req.ts || Date.now();
    let status = 200;
    let body;
    let resource;
    let sensitivity = SENSITIVITY.other;

    if (/^\/api\/customers\/?$/.test(path)) {
      resource = 'customer list';
      sensitivity = SENSITIVITY.customer_pii;
      body = { customers: this.data.customers.slice(0, 20), total: this.data.customers.length };
    } else if (/^\/api\/customers\/\d+/.test(path)) {
      const id = Number(path.split('/')[3]);
      const c = this.data.customers.find((x) => x.id === id);
      resource = 'customer #' + id;
      sensitivity = SENSITIVITY.customer_pii;
      if (c) body = c;
      else { status = 404; body = { error: 'not found' }; }
    } else if (/^\/api\/(keys|secrets)/.test(path)) {
      resource = 'API keys';
      sensitivity = SENSITIVITY.api_key;
      body = { keys: this.data.keys };
    } else if (/^\/api\/admins?/.test(path) || /^\/admin/.test(path)) {
      resource = 'admin list';
      sensitivity = SENSITIVITY.admin_list;
      body = { admins: this.data.admins };
    } else if (/(login|auth|token|oauth|signin)/i.test(path)) {
      resource = 'auth endpoint';
      sensitivity = SENSITIVITY.auth;
      // Occasionally "accept" to keep the intruder engaged and revealing.
      const ok = method === 'POST' && params && String(params.user || '').length > 0;
      status = ok ? 200 : 401;
      body = ok
        ? { token: 'eyJFAKE.' + Math.random().toString(36).slice(2) }
        : { error: 'invalid credentials' };
    } else {
      resource = path;
      sensitivity = SENSITIVITY.other;
      body = { ok: true, path };
    }

    session.decoyLog.push({ ts: now, method, path, resource, sensitivity, status });
    if (session.decoyLog.length > 1000) session.decoyLog.shift();
    return { status, body };
  }
}

module.exports = { Decoy, SENSITIVITY, buildData };
