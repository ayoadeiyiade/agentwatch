// The monitor ingests a normalized stream of traffic events, keeps a bounded
// per-session history, and maintains a learned baseline of what "normal"
// (human) timing looks like. Detectors read the session state it builds.
//
// Normalized event shape (produced by the gateway/simulator or an ingest POST):
//   { ts, sessionId, srcIp, method, path, status, params, authAttempt, cred }

const config = require('./config');

const MAX_EVENTS = 200;
const MAX_INTERVALS = 40;

function newSession(id, srcIp, ts) {
  return {
    id,
    srcIp: srcIp || 'unknown',
    firstTs: ts,
    lastTs: ts,
    events: [],
    intervals: [], // inter-arrival gaps in ms
    status: 'normal', // normal | watchlist | redirected
    score: 0,
    perType: {}, // type -> { count, contribution }
    firedTypes: new Set(),
    signals: [], // full signal log for the case file
    lastSignalTs: null,
    scoreHistory: [], // [{ ts, score }]
    lastError: null, // { ts, status, path }
    recentPaths: [], // [{ ts, path }] within the enumeration window
    credWindow: [], // [{ ts, cred }]
    reactedToError: null, // bookkeeping for the reasoning detector
    decoyLog: [], // resources touched after redirect
    redirectTs: null,
    caseFile: null,
  };
}

class Monitor {
  constructor() {
    this.sessions = new Map();
    this.baseline = {
      humanIntervalMs: config.baseline.seed_human_interval_ms,
    };
  }

  get(id) {
    return this.sessions.get(id);
  }

  all() {
    return [...this.sessions.values()];
  }

  // Attach an event to its session, update rolling windows, and learn the
  // baseline from sessions that still look human. Returns the session state.
  ingest(event) {
    let s = this.sessions.get(event.sessionId);
    if (!s) {
      s = newSession(event.sessionId, event.srcIp, event.ts);
      this.sessions.set(event.sessionId, s);
    }

    const gap = event.ts - s.lastTs;
    if (s.events.length > 0 && gap >= 0) {
      s.intervals.push(gap);
      if (s.intervals.length > MAX_INTERVALS) s.intervals.shift();
      // Learn the human baseline only from sessions not yet suspected, so an
      // attacker cannot drag "normal" toward its own machine rhythm.
      if (s.status === 'normal' && s.score < config.WATCHLIST_SCORE) {
        const a = config.baseline.ema_alpha;
        this.baseline.humanIntervalMs =
          (1 - a) * this.baseline.humanIntervalMs + a * gap;
      }
    }

    s.lastTs = event.ts;
    s.events.push(event);
    if (s.events.length > MAX_EVENTS) s.events.shift();

    // Enumeration window: distinct recent paths.
    s.recentPaths.push({ ts: event.ts, path: event.path });
    const enumCut = event.ts - config.detectors.enum_window_ms;
    s.recentPaths = s.recentPaths.filter((p) => p.ts >= enumCut);

    // Credential window.
    if (event.authAttempt && event.cred != null) {
      s.credWindow.push({ ts: event.ts, cred: event.cred });
      const credCut = event.ts - config.detectors.cred_window_ms;
      s.credWindow = s.credWindow.filter((c) => c.ts >= credCut);
    }

    return s;
  }

  forget(id) {
    this.sessions.delete(id);
  }
}

module.exports = { Monitor, newSession };
