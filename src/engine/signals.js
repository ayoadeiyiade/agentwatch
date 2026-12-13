// Behavioral signal detectors. Each looks at the current event in the context
// of the session's recent history and returns zero or more signals. A signal
// is { type, weight, ts, detail }. Weights come from config so they stay
// auditable. Detectors never decide to redirect; they only describe behavior.

const config = require('./config');
const W = config.WEIGHTS;
const D = config.detectors;

const AUTH_RE = /(login|auth|token|oauth|session|credential|signin|password)/i;

function median(xs) {
  if (xs.length === 0) return 0;
  const s = [...xs].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
}

function mean(xs) {
  return xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : 0;
}

function stddev(xs) {
  if (xs.length < 2) return 0;
  const m = mean(xs);
  return Math.sqrt(mean(xs.map((x) => (x - m) ** 2)));
}

// 1. Irregular timing: either robotic regularity (very low variance) or
// sustained speed far below human think-time.
function irregularTiming(s, event, baseline) {
  const iv = s.intervals;
  if (iv.length < D.timing_min_samples) return [];
  const m = mean(iv);
  if (m <= 0) return [];
  const cov = stddev(iv) / m;
  const med = median(iv);
  const robotic = cov < D.timing_robotic_cov;
  const fast = med < D.timing_fast_ratio * baseline.humanIntervalMs;
  if (!robotic && !fast) return [];
  return [
    {
      type: 'irregular_timing',
      weight: W.irregular_timing,
      ts: event.ts,
      detail: robotic
        ? `machine-regular rhythm (CoV ${cov.toFixed(2)})`
        : `sustained speed: median ${Math.round(med)}ms vs human ~${Math.round(
            baseline.humanIntervalMs
          )}ms`,
    },
  ];
}

// 2. Retry with changed parameters: a failed call to a path is followed, soon
// after, by the same path with mutated parameters.
function retryChangedParams(s, event) {
  const cut = event.ts - D.retry_window_ms;
  for (let i = s.events.length - 2; i >= 0; i--) {
    const e = s.events[i];
    if (e.ts < cut) break;
    if (e.path === event.path && e.status >= 400) {
      if (paramsDiffer(e.params, event.params)) {
        return [
          {
            type: 'retry_changed_params',
            weight: W.retry_changed_params,
            ts: event.ts,
            detail: `re-tried ${event.path} with changed parameters after HTTP ${e.status}`,
          },
        ];
      }
    }
  }
  return [];
}

function paramsDiffer(a, b) {
  a = a || {};
  b = b || {};
  const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
  for (const k of keys) {
    if (String(a[k]) !== String(b[k])) return true;
  }
  return false;
}

// 3. Endpoint switch after an error: the previous request errored and the next
// one goes somewhere different, within the window. Uses session.lastError,
// which the orchestrator in detect() maintains.
function switchEndpointAfterError(s, event) {
  const le = s.lastError;
  if (!le) return [];
  if (event.ts - le.ts > D.retry_window_ms) return [];
  if (event.path !== le.path) {
    return [
      {
        type: 'switch_endpoint_after_error',
        weight: W.switch_endpoint_after_error,
        ts: event.ts,
        detail: `HTTP ${le.status} on ${le.path}, then switched to ${event.path}`,
      },
    ];
  }
  return [];
}

// 4. Fast enumeration: many distinct resources swept inside the window.
function fastEnumeration(s, event) {
  const distinct = new Set(s.recentPaths.map((p) => p.path)).size;
  if (distinct >= D.enum_distinct_paths) {
    return [
      {
        type: 'fast_enumeration',
        weight: W.fast_enumeration,
        ts: event.ts,
        detail: `${distinct} distinct resources in ${
          D.enum_window_ms / 1000
        }s`,
      },
    ];
  }
  return [];
}

// 5. Credential probing: several distinct credentials tried in the window.
function credentialProbing(s, event) {
  const distinct = new Set(s.credWindow.map((c) => c.cred)).size;
  if (distinct >= D.cred_distinct_creds) {
    return [
      {
        type: 'credential_probing',
        weight: W.credential_probing,
        ts: event.ts,
        detail: `${distinct} distinct credentials against auth endpoints`,
      },
    ];
  }
  return [];
}

// 6. Reasoning on error: the session changes strategy in a way that fits the
// meaning of the error it just received. This is the "it reasons, it adapts"
// tell that signature-based tools miss.
function reasoningOnError(s, event, baseline) {
  const prev = s.events[s.events.length - 2];
  if (!prev || prev.status < 400) return [];
  if (event.ts - prev.ts > D.reasoning_window_ms) return [];

  // 401/403 -> starts going after credentials/auth.
  if ((prev.status === 401 || prev.status === 403) && AUTH_RE.test(event.path)) {
    return [sig('adapted to HTTP ' + prev.status + ' by probing auth: ' + event.path)];
  }
  // 429 -> backs off, slowing its timing well beyond human cadence.
  if (prev.status === 429) {
    const gap = event.ts - prev.ts;
    if (gap > 2 * baseline.humanIntervalMs) {
      return [sig('adapted to HTTP 429 by backing off (' + Math.round(gap) + 'ms)')];
    }
  }
  // 404 -> tries a structured variant of the same path (prefix-sharing).
  if (prev.status === 404 && event.path !== prev.path) {
    const a = prev.path.split('/');
    const b = event.path.split('/');
    if (a.length === b.length && a[1] && a[1] === b[1]) {
      return [sig('adapted to HTTP 404 by enumerating path variants: ' + event.path)];
    }
  }
  return [];

  function sig(detail) {
    return { type: 'reasoning_on_error', weight: W.reasoning_on_error, ts: event.ts, detail };
  }
}

// Run every detector, then update the session's error memory for next time.
function detect(session, event, baseline) {
  const signals = [
    ...irregularTiming(session, event, baseline),
    ...retryChangedParams(session, event),
    ...switchEndpointAfterError(session, event),
    ...fastEnumeration(session, event),
    ...credentialProbing(session, event),
    ...reasoningOnError(session, event, baseline),
  ];

  // Maintain lastError AFTER reaction detectors have read it.
  if (event.status >= 400) {
    session.lastError = { ts: event.ts, status: event.status, path: event.path };
  } else if (session.lastError && event.path === session.lastError.path) {
    // The path that was erroring now succeeds; clear it.
    session.lastError = null;
  }

  return signals;
}

module.exports = {
  detect,
  // exported for unit tests
  _internals: { median, mean, stddev, paramsDiffer, AUTH_RE },
};
