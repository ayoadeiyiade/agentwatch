// Central, auditable configuration for AgentWatch.
// Every number a security team might want to tune lives here, not scattered
// through the code. These are deliberately conservative defaults.

const config = {
  // --- scoring thresholds ---
  WATCHLIST_SCORE: 35, // a session at/above this is flagged for a human to watch
  REDIRECT_SCORE: 70, // a session at/above this is moved into the decoy

  // "No single signal can trigger a redirect alone." Two independent guards
  // enforce this:
  //  1. MIN_DISTINCT_SIGNALS distinct signal *types* must have fired, and
  //  2. each type's standing contribution is capped (see PER_TYPE_CAP_FACTOR),
  //     so even a type firing forever cannot reach REDIRECT_SCORE by itself.
  MIN_DISTINCT_SIGNALS: 2,

  // Repeated firings of the same signal type give diminishing returns:
  // contribution of the n-th firing = weight * DIMINISH^(n-1).
  DIMINISH: 0.6,
  // Hard cap on the cumulative standing contribution of any one signal type,
  // as a multiple of its base weight. 2.2 * (max weight 20) = 44 < 70.
  PER_TYPE_CAP_FACTOR: 2.2,

  // --- decay ---
  // A session's score halves for every HALF_LIFE_SECONDS of quiet (no new
  // signals). Quiet attackers cool off; sustained ones heat up.
  HALF_LIFE_SECONDS: 90,
  // How often the engine re-applies decay to idle sessions, in ms.
  DECAY_TICK_MS: 5000,
  // Sessions idle longer than this (seconds) with a score below WATCHLIST are
  // forgotten, to bound memory.
  SESSION_TTL_SECONDS: 1800,

  // --- signal weights ---
  // Fixed, documented weights. None is >= REDIRECT_SCORE, by design.
  WEIGHTS: {
    irregular_timing: 10, // machine-regular or burst timing unlike a human
    retry_changed_params: 15, // re-tries a failed call with mutated parameters
    switch_endpoint_after_error: 12, // errors, then immediately probes elsewhere
    fast_enumeration: 18, // sweeps many distinct resources very fast
    credential_probing: 20, // repeated auth attempts / varied credentials
    reasoning_on_error: 15, // changes strategy in response to error contents
  },

  // --- detector tuning ---
  detectors: {
    // irregular_timing: window of recent intervals to judge rhythm
    timing_min_samples: 6,
    timing_robotic_cov: 0.15, // coefficient of variation below this = robotic
    timing_fast_ratio: 0.25, // median interval < 25% of human baseline = fast

    // retry_changed_params / switch_endpoint_after_error
    retry_window_ms: 8000,

    // fast_enumeration
    enum_window_ms: 10000,
    enum_distinct_paths: 12, // distinct paths within the window to trip it

    // credential_probing
    cred_window_ms: 20000,
    cred_distinct_creds: 3, // distinct credentials tried within the window

    // reasoning_on_error: how long after an error an adaptive reaction counts
    reasoning_window_ms: 6000,

    // Minimum gap before the same signal type can add to a session's score
    // again, so one repeated behavior doesn't spam points.
    signal_debounce_ms: 3000,
  },

  // --- baseline model of "normal" ---
  baseline: {
    // Exponential moving average factor for global human-timing baseline.
    ema_alpha: 0.05,
    // A sane starting assumption for human median think-time (ms) before the
    // monitor has learned the real baseline.
    seed_human_interval_ms: 2500,
  },
};

module.exports = config;
