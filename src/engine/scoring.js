// The scoring engine. It turns a stream of signals into a single per-session
// score, decays that score during quiet periods, and decides when a session
// crosses the watchlist and redirect thresholds.
//
// Two independent guards enforce "no single signal can trigger a redirect
// alone": a redirect requires at least MIN_DISTINCT_SIGNALS distinct signal
// types, and each type's standing contribution is capped below the redirect
// threshold, so no amount of one behavior can reach it by itself.

const config = require('./config');

// Bring a session's score up to `now` by applying exponential decay since the
// last time it was made current. Exponential decay composes, so stepping in
// ticks matches decaying in one jump.
function bringCurrent(session, now) {
  if (session.lastScoreTs == null) {
    session.lastScoreTs = now;
    return;
  }
  const dtSec = (now - session.lastScoreTs) / 1000;
  if (dtSec > 0 && session.score > 0) {
    const factor = Math.pow(0.5, dtSec / config.HALF_LIFE_SECONDS);
    session.score *= factor;
    if (session.score < 0.01) session.score = 0;
  }
  session.lastScoreTs = now;
}

// Add one signal to the score, honoring debounce, per-firing diminishing
// returns, and the per-type cap. Returns the amount actually added.
function addSignal(session, signal, now) {
  bringCurrent(session, now);

  const pt = session.perType[signal.type] || { count: 0, contribution: 0, lastTs: null };
  if (pt.lastTs != null && now - pt.lastTs < config.detectors.signal_debounce_ms) {
    return 0; // debounced: behavior noted elsewhere, but no fresh points
  }

  const increment = signal.weight * Math.pow(config.DIMINISH, pt.count);
  const cap = signal.weight * config.PER_TYPE_CAP_FACTOR;
  const added = Math.max(0, Math.min(pt.contribution + increment, cap) - pt.contribution);

  session.score += added;
  pt.count += 1;
  pt.contribution += added;
  pt.lastTs = now;
  session.perType[signal.type] = pt;
  session.firedTypes.add(signal.type);
  session.lastSignalTs = now;

  session.signals.push({ ...signal, added: round(added), scoreAfter: round(session.score) });
  session.scoreHistory.push({ ts: now, score: round(session.score) });
  if (session.scoreHistory.length > 500) session.scoreHistory.shift();
  return added;
}

// Decide whether this batch of signals moves the session across a threshold.
// Returns 'redirect', 'watchlist', or null. Redirect is terminal.
function evaluate(session) {
  if (session.status === 'redirected') return null;

  if (
    session.score >= config.REDIRECT_SCORE &&
    session.firedTypes.size >= config.MIN_DISTINCT_SIGNALS
  ) {
    return 'redirect';
  }
  if (session.status === 'normal' && session.score >= config.WATCHLIST_SCORE) {
    return 'watchlist';
  }
  // Hysteresis: a cooled-off watchlist session returns to normal.
  if (session.status === 'watchlist' && session.score < config.WATCHLIST_SCORE * 0.5) {
    session.status = 'normal';
  }
  return null;
}

// Apply a set of signals to a session and report any threshold transition.
function ingestSignals(session, signals, now) {
  let added = 0;
  for (const sig of signals) added += addSignal(session, sig, now);
  const transition = evaluate(session);
  return { added: round(added), transition };
}

// Decay-only tick for sessions that produced no signals this round.
function decayTick(session, now) {
  bringCurrent(session, now);
  return evaluate(session);
}

function round(n) {
  return Math.round(n * 100) / 100;
}

module.exports = { bringCurrent, addSignal, evaluate, ingestSignals, decayTick, round };
