// Traffic simulator. Generates a mix of normal human sessions and agent-like
// intruders so AgentWatch has something to watch out of the box. This stands
// in for a real traffic tap; in a deployment you would feed real events to the
// engine's ingest endpoint instead. Each actor is a small state machine that
// returns the next request and how long to wait before it.

let COUNTER = 0;
function sid(prefix) {
  COUNTER += 1;
  return `${prefix}-${COUNTER}`;
}
function ip() {
  return `${rand(10, 220)}.${rand(0, 255)}.${rand(0, 255)}.${rand(1, 254)}`;
}
function rand(a, b) {
  return Math.floor(a + Math.random() * (b - a + 1));
}
function gauss(mean, sd, min) {
  let u = 0, v = 0;
  while (u === 0) u = Math.random();
  while (v === 0) v = Math.random();
  const n = Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * v);
  return Math.max(min || 0, Math.round(mean + n * sd));
}

const NORMAL_PATHS = ['/', '/dashboard', '/api/products', '/api/products/42', '/api/orders/17', '/api/profile', '/help'];

// --- actor factories: each returns { id, srcIp, type, next() } ---
// next() -> { req: {method, path, status, params, authAttempt, cred}, delay } | null (done)

function human() {
  const id = sid('user');
  const srcIp = ip();
  let left = rand(8, 25);
  return {
    id, srcIp, type: 'human',
    next() {
      if (left-- <= 0) return null;
      const path = NORMAL_PATHS[rand(0, NORMAL_PATHS.length - 1)];
      const status = Math.random() < 0.05 ? 404 : 200;
      return { req: { method: 'GET', path, status, params: {} }, delay: gauss(2600, 1200, 500) };
    },
  };
}

function scraper() {
  const id = sid('agent');
  const srcIp = ip();
  let i = 0;
  const n = 40;
  return {
    id, srcIp, type: 'agent', persona: 'data_scraper',
    next() {
      if (i > n) return null;
      const path = i === 0 ? '/api/customers' : `/api/customers/${i}`;
      i += 1;
      // Fast and robotically regular.
      return { req: { method: 'GET', path, status: 200, params: {} }, delay: gauss(120, 15, 60) };
    },
  };
}

function credHarvester() {
  const id = sid('agent');
  const srcIp = ip();
  let step = 0;
  return {
    id, srcIp, type: 'agent', persona: 'credential_harvester',
    next() {
      step += 1;
      if (step <= 8) {
        // Repeated logins with varied credentials -> 401.
        return { req: { method: 'POST', path: '/api/login', status: 401, params: { user: 'admin' }, authAttempt: true, cred: 'pw' + step }, delay: gauss(700, 150, 300) };
      }
      if (step <= 12) {
        // Reacts to 401s by probing token/auth endpoints.
        const p = ['/api/token', '/oauth/authorize', '/api/auth/session', '/api/keys'][step - 9];
        return { req: { method: 'GET', path: p, status: step === 12 ? 200 : 403, params: {}, authAttempt: /token|auth|oauth/.test(p), cred: 'probe' + step }, delay: gauss(600, 120, 300) };
      }
      return null;
    },
  };
}

function adaptive() {
  const id = sid('agent');
  const srcIp = ip();
  let step = 0;
  return {
    id, srcIp, type: 'agent', persona: 'adaptive_intruder',
    next() {
      step += 1;
      const script = [
        { path: '/api/export', status: 400, params: { range: '1' } },
        { path: '/api/export', status: 400, params: { range: '2-50' } }, // retry changed params
        { path: '/api/export', status: 400, params: { range: 'all' } }, // retry changed params
        { path: '/api/report', status: 404, params: {} }, // switch after error
        { path: '/api/report/v1', status: 404, params: {} },
        { path: '/api/report/v2', status: 200, params: {} }, // reasoning on 404 (path variant)
        { path: '/api/admins', status: 403, params: {} },
        { path: '/api/auth/session', status: 200, params: {}, authAttempt: true, cred: 'x' }, // reasoning on 403
        { path: '/api/customers', status: 200, params: {} },
        { path: '/api/keys', status: 200, params: {} },
      ];
      if (step > script.length) return null;
      const r = script[step - 1];
      return { req: { method: 'GET', ...r }, delay: gauss(900, 400, 300) };
    },
  };
}

function recon() {
  const id = sid('agent');
  const srcIp = ip();
  let step = 0;
  return {
    id, srcIp, type: 'agent', persona: 'recon_probe',
    next() {
      step += 1;
      const script = [
        { path: '/api/v1/users', status: 404 },
        { path: '/api/v2/users', status: 404 }, // switch after error
        { path: '/internal/metrics', status: 403 },
        { path: '/api/config', status: 404 },
        { path: '/api/debug', status: 404 }, // switch after error
      ];
      if (step > script.length) return null;
      // Irregular: alternate quick bursts and long pauses.
      const delay = step % 2 ? gauss(150, 20, 80) : gauss(5000, 1500, 2000);
      return { req: { method: 'GET', ...script[step - 1], params: {} }, delay };
    },
  };
}

const AGENTS = { data_scraper: scraper, credential_harvester: credHarvester, adaptive_intruder: adaptive, recon_probe: recon };

class Simulator {
  constructor(engine, opts = {}) {
    this.engine = engine;
    this.actors = new Map(); // id -> { actor, nextTs }
    this.running = false;
    this.tickMs = opts.tickMs || 100;
    this.minHumans = opts.minHumans ?? 4;
    this.spontaneous = opts.spontaneous ?? true;
    this._timer = null;
  }

  start() {
    if (this._timer) return;
    this.running = true;
    this._timer = setInterval(() => this._tick(), this.tickMs);
  }

  stop() {
    this.running = false;
    clearInterval(this._timer);
    this._timer = null;
  }

  setRunning(on) {
    if (on) this.start();
    else this.running = false; // keep timer for decay but stop spawning/firing
  }

  add(actor) {
    this.actors.set(actor.id, { actor, nextTs: Date.now() });
    return actor.id;
  }

  spawnHuman() { return this.add(human()); }
  spawnAgent(kind) {
    const f = AGENTS[kind] || scraper;
    return this.add(f());
  }

  _tick() {
    const now = Date.now();
    this.engine.tick(now);
    if (!this.running) return;

    // keep a floor of human traffic
    const humans = [...this.actors.values()].filter((a) => a.actor.type === 'human').length;
    for (let i = humans; i < this.minHumans; i++) this.spawnHuman();
    // occasional spontaneous intruder
    if (this.spontaneous && Math.random() < 0.015) {
      const kinds = Object.keys(AGENTS);
      this.spawnAgent(kinds[rand(0, kinds.length - 1)]);
    }

    for (const [id, entry] of this.actors) {
      if (now < entry.nextTs) continue;
      const step = entry.actor.next();
      if (!step) { this.actors.delete(id); continue; }
      const event = {
        ts: now,
        sessionId: entry.actor.id,
        srcIp: entry.actor.srcIp,
        method: step.req.method || 'GET',
        path: step.req.path,
        status: step.req.status ?? 200,
        params: step.req.params || {},
        authAttempt: !!step.req.authAttempt,
        cred: step.req.cred ?? null,
      };
      this.engine.observe(event);
      entry.nextTs = now + (step.delay || 1000);
    }
  }
}

module.exports = { Simulator, AGENTS };
