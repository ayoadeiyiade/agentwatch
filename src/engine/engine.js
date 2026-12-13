// The orchestrator. It wires the monitor, detectors, scorer, decoy, profiler
// and store together behind a small event-emitting API that a server or the
// Electron app can drive. It is transport-agnostic: feed it normalized events
// and subscribe to what it emits.
//
// Events emitted:
//   'update'   { session }                  a session's state changed
//   'watchlist'{ session }                  crossed the watchlist threshold
//   'redirect' { session, caseFile }        moved into the decoy
//   'decoy'    { session, touch }           a redirected session touched the decoy
//   'forget'   { id }                        an idle session was dropped

const EventEmitter = require('events');
const config = require('./config');
const { Monitor } = require('./monitor');
const { detect } = require('./signals');
const scoring = require('./scoring');
const { Decoy } = require('./decoy');
const profiler = require('./profiler');
const { Store } = require('./store');

class Engine extends EventEmitter {
  constructor(opts = {}) {
    super();
    this.monitor = new Monitor();
    this.decoy = new Decoy();
    this.store = opts.store || new Store(opts.dataDir);
    this.config = config;
  }

  status(sessionId) {
    const s = this.monitor.get(sessionId);
    return s ? s.status : null;
  }

  // Feed one normalized monitored event. Returns a response the gateway can
  // relay to the client: real traffic passes through, redirected traffic is
  // transparently served fake data from the decoy.
  observe(event) {
    const existing = this.monitor.get(event.sessionId);
    if (existing && existing.status === 'redirected') {
      return this.decoyRequest(event.sessionId, event);
    }

    const s = this.monitor.ingest(event);
    const signals = detect(s, event, this.monitor.baseline);
    const { transition } = scoring.ingestSignals(s, signals, event.ts);

    if (transition === 'redirect') {
      this._redirect(s, event.ts);
    } else if (transition === 'watchlist') {
      s.status = 'watchlist';
      this.emit('watchlist', { session: this.snapshot(s) });
    }

    this.emit('update', { session: this.snapshot(s) });
    return { routedTo: s.status === 'redirected' ? 'decoy' : 'real', status: 200 };
  }

  // A request from an already-redirected session. Served by the decoy and
  // logged; never reaches anything real.
  decoyRequest(sessionId, req) {
    const s = this.monitor.get(sessionId);
    if (!s) return { routedTo: 'drop', status: 404 };
    const res = this.decoy.handle(s, req);
    const touch = s.decoyLog[s.decoyLog.length - 1];
    // Keep the case file current as the intruder reveals intent.
    s.caseFile = profiler.buildCaseFile(s);
    this.store.saveCase(s.caseFile);
    this.emit('decoy', { session: this.snapshot(s), touch });
    this.emit('update', { session: this.snapshot(s) });
    return { routedTo: 'decoy', status: res.status, body: res.body };
  }

  _redirect(s, ts) {
    s.status = 'redirected';
    s.redirectTs = ts;
    s.caseFile = profiler.buildCaseFile(s, ts);
    this.store.saveCase(s.caseFile);
    this.emit('redirect', { session: this.snapshot(s), caseFile: s.caseFile });
  }

  // Decay idle sessions, drop dead ones. Call periodically.
  tick(now = Date.now()) {
    for (const s of this.monitor.all()) {
      if (s.status === 'redirected') continue;
      const idleSec = (now - s.lastTs) / 1000;
      const before = s.score;
      scoring.decayTick(s, now);
      if (idleSec > config.SESSION_TTL_SECONDS && s.score < config.WATCHLIST_SCORE) {
        this.monitor.forget(s.id);
        this.emit('forget', { id: s.id });
        continue;
      }
      if (Math.abs(before - s.score) > 0.01) {
        this.emit('update', { session: this.snapshot(s) });
      }
    }
  }

  // Compact view for the dashboard.
  snapshot(s) {
    return {
      id: s.id,
      srcIp: s.srcIp,
      status: s.status,
      score: scoring.round(s.score),
      firedTypes: [...s.firedTypes],
      signalCount: s.signals.length,
      events: s.events.length,
      firstTs: s.firstTs,
      lastTs: s.lastTs,
      decoyTouches: s.decoyLog.length,
      caseId: s.caseFile ? s.caseFile.caseId : null,
      scoreHistory: s.scoreHistory.slice(-60),
    };
  }

  // Full detail for a session, for the detail pane.
  detail(sessionId) {
    const s = this.monitor.get(sessionId);
    if (!s) return null;
    return {
      ...this.snapshot(s),
      baselineHumanIntervalMs: Math.round(this.monitor.baseline.humanIntervalMs),
      signals: s.signals.slice(-200),
      decoyLog: s.decoyLog.slice(-200),
      caseFile: s.caseFile,
    };
  }

  snapshotAll() {
    return this.monitor.all().map((s) => this.snapshot(s));
  }
}

module.exports = { Engine };
