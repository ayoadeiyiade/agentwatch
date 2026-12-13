const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');
const os = require('os');
const fs = require('fs');

const config = require('../src/engine/config');
const { Monitor } = require('../src/engine/monitor');
const { detect } = require('../src/engine/signals');
const scoring = require('../src/engine/scoring');
const { Decoy } = require('../src/engine/decoy');
const profiler = require('../src/engine/profiler');
const { Engine } = require('../src/engine/engine');
const { newSession } = require('../src/engine/monitor');

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'aw-'));
}

// ---------- scoring ----------

test('score halves after one half-life of quiet', () => {
  const s = newSession('a', '1.1.1.1', 0);
  s.score = 80;
  s.lastScoreTs = 0;
  scoring.bringCurrent(s, config.HALF_LIFE_SECONDS * 1000);
  assert.ok(Math.abs(s.score - 40) < 0.5, `expected ~40, got ${s.score}`);
  scoring.bringCurrent(s, config.HALF_LIFE_SECONDS * 2000);
  assert.ok(Math.abs(s.score - 20) < 0.5, `expected ~20, got ${s.score}`);
});

test('no single signal type can reach the redirect threshold or trigger a redirect', () => {
  const s = newSession('solo', '2.2.2.2', 0);
  let now = 0;
  let lastTransition = null;
  for (let i = 0; i < 40; i++) {
    now += config.detectors.signal_debounce_ms + 1; // bypass debounce
    const { transition } = scoring.ingestSignals(
      s,
      [{ type: 'credential_probing', weight: config.WEIGHTS.credential_probing, ts: now, detail: 'x' }],
      now
    );
    if (transition) lastTransition = transition;
  }
  assert.ok(s.score < config.REDIRECT_SCORE, `one type reached ${s.score}, must stay < ${config.REDIRECT_SCORE}`);
  assert.notEqual(lastTransition, 'redirect');
  assert.equal(s.firedTypes.size, 1);
});

test('two distinct signal types can cross the redirect threshold', () => {
  const s = newSession('duo', '3.3.3.3', 0);
  let now = 0;
  let transition = null;
  // Two distinct behaviors seen together on each round (as real traffic does),
  // spaced past the per-type debounce.
  for (let i = 0; i < 6; i++) {
    now += config.detectors.signal_debounce_ms + 1;
    const batch = [
      { type: 'credential_probing', weight: config.WEIGHTS.credential_probing, ts: now, detail: 'x' },
      { type: 'fast_enumeration', weight: config.WEIGHTS.fast_enumeration, ts: now, detail: 'x' },
    ];
    transition = scoring.ingestSignals(s, batch, now).transition || transition;
  }
  assert.equal(transition, 'redirect');
  assert.ok(s.firedTypes.size >= config.MIN_DISTINCT_SIGNALS);
});

test('watchlist transition fires at the watchlist score', () => {
  const s = newSession('w', '4.4.4.4', 0);
  let now = 0, transition = null;
  while (s.score < config.WATCHLIST_SCORE && now < 1e6) {
    now += config.detectors.signal_debounce_ms + 1;
    transition = scoring.ingestSignals(s, [
      { type: 'fast_enumeration', weight: config.WEIGHTS.fast_enumeration, ts: now, detail: 'x' },
    ], now).transition || transition;
  }
  assert.equal(transition, 'watchlist');
});

// ---------- signals ----------

function drive(events) {
  const mon = new Monitor();
  const fired = [];
  for (const e of events) {
    const ev = Object.assign({ method: 'GET', status: 200, params: {}, authAttempt: false, cred: null, srcIp: '9.9.9.9' }, e);
    const s = mon.ingest(ev);
    for (const sig of detect(s, ev, mon.baseline)) fired.push(sig.type);
  }
  return fired;
}

test('irregular_timing fires on fast machine-regular cadence', () => {
  const events = [];
  for (let i = 0; i < 10; i++) events.push({ ts: i * 100, sessionId: 't', path: '/x' });
  assert.ok(drive(events).includes('irregular_timing'));
});

test('retry_changed_params fires on a mutated retry of a failed call', () => {
  const fired = drive([
    { ts: 0, sessionId: 'r', path: '/api/export', status: 400, params: { range: '1' } },
    { ts: 1000, sessionId: 'r', path: '/api/export', status: 400, params: { range: '2' } },
  ]);
  assert.ok(fired.includes('retry_changed_params'));
});

test('switch_endpoint_after_error fires when a different path follows an error', () => {
  const fired = drive([
    { ts: 0, sessionId: 's', path: '/api/a', status: 404 },
    { ts: 800, sessionId: 's', path: '/api/b', status: 200 },
  ]);
  assert.ok(fired.includes('switch_endpoint_after_error'));
});

test('fast_enumeration fires when many distinct resources are swept fast', () => {
  const events = [];
  for (let i = 0; i < 14; i++) events.push({ ts: i * 200, sessionId: 'e', path: '/api/item/' + i, status: 200 });
  assert.ok(drive(events).includes('fast_enumeration'));
});

test('credential_probing fires on multiple distinct credentials', () => {
  const fired = drive([
    { ts: 0, sessionId: 'c', path: '/api/login', authAttempt: true, cred: 'a', status: 401 },
    { ts: 500, sessionId: 'c', path: '/api/login', authAttempt: true, cred: 'b', status: 401 },
    { ts: 1000, sessionId: 'c', path: '/api/login', authAttempt: true, cred: 'c', status: 401 },
  ]);
  assert.ok(fired.includes('credential_probing'));
});

test('reasoning_on_error fires when the session adapts to a 401 by probing auth', () => {
  const fired = drive([
    { ts: 0, sessionId: 'rz', path: '/api/data', status: 401 },
    { ts: 1500, sessionId: 'rz', path: '/api/token', status: 200 },
  ]);
  assert.ok(fired.includes('reasoning_on_error'));
});

// ---------- decoy ----------

test('decoy serves fake data and tags sensitivity of each touch', () => {
  const d = new Decoy();
  const s = newSession('d', '1.2.3.4', 0);
  assert.equal(d.handle(s, { path: '/api/customers' }).status, 200);
  d.handle(s, { path: '/api/keys' });
  d.handle(s, { path: '/api/admins' });
  d.handle(s, { path: '/api/login', method: 'POST', params: { user: 'x' } });
  const sens = s.decoyLog.map((t) => t.sensitivity);
  assert.ok(sens.includes('customer_pii'));
  assert.ok(sens.includes('api_key'));
  assert.ok(sens.includes('admin_list'));
  assert.ok(sens.includes('auth'));
  // the fake API key must look fake
  assert.ok(new Decoy().data.keys.every((k) => k.secret.includes('FAKE')));
});

// ---------- profiler ----------

test('profiler matches a credential-probing session to the harvester profile', () => {
  const s = newSession('p', '5.5.5.5', 0);
  for (let i = 0; i < 4; i++) s.signals.push({ type: 'credential_probing', detail: 'x', added: 10, scoreAfter: 10 });
  s.signals.push({ type: 'reasoning_on_error', detail: 'x', added: 10, scoreAfter: 10 });
  s.firedTypes = new Set(['credential_probing', 'reasoning_on_error']);
  s.decoyLog = [
    { sensitivity: 'auth', ts: 0, method: 'GET', path: '/api/token', resource: 'auth' },
    { sensitivity: 'api_key', ts: 1, method: 'GET', path: '/api/keys', resource: 'keys' },
  ];
  const cf = profiler.buildCaseFile(s, 1000);
  assert.equal(cf.matchedProfile.id, 'credential_harvester');
  assert.ok(cf.confidence > 0);
  assert.ok(profiler.toMarkdown(cf).includes('Case file'));
});

// ---------- engine end to end ----------

test('an adaptive intruder is scored up, redirected into the decoy, and gets a case file', () => {
  const e = new Engine({ dataDir: tmpDir() });
  let redirected = null;
  e.on('redirect', (p) => (redirected = p));
  let t = 0;
  const ev = (o) => e.observe(Object.assign({ ts: (t += 900), sessionId: 'intruder', srcIp: '6.6.6.6', method: 'GET', status: 200, params: {}, authAttempt: false, cred: null }, o));
  ev({ path: '/api/export', status: 400, params: { range: '1' } });
  ev({ path: '/api/export', status: 400, params: { range: '2' } });
  ev({ path: '/api/export', status: 400, params: { range: 'all' } });
  ev({ path: '/api/report', status: 404 });
  ev({ path: '/api/report/v1', status: 404 });
  ev({ path: '/api/report/v2', status: 200 });
  ev({ path: '/api/admins', status: 403 });
  ev({ path: '/api/auth/session', status: 200, authAttempt: true, cred: 'a' });
  for (let i = 0; i < 16; i++) ev({ path: '/api/customers/' + i, status: 200 });
  const d = e.detail('intruder');
  assert.equal(d.status, 'redirected');
  assert.ok(d.firedTypes.length >= 2);
  assert.ok(d.decoyTouches > 0, 'intruder should have touched the decoy after redirect');
  assert.ok(redirected && redirected.caseFile.caseId.startsWith('AW-'));
  // case file persisted to the store
  assert.ok(e.store.getCase(redirected.caseFile.caseId));
});

test('normal human traffic never gets redirected', () => {
  const e = new Engine({ dataDir: tmpDir() });
  let t = 0;
  for (let i = 0; i < 30; i++) {
    const path = ['/', '/dashboard', '/api/products', '/api/profile'][i % 4];
    e.observe({ ts: (t += 2500), sessionId: 'human', srcIp: '7.7.7.7', method: 'GET', status: 200, params: {}, authAttempt: false, cred: null, path });
  }
  assert.notEqual(e.status('human'), 'redirected');
});
