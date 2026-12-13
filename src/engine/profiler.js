// The profiler matches a redirected session's behavior against known attacker
// profiles and writes a case file. It reasons over two things: which signal
// types dominated, and what the session reached for once inside the decoy.
// It describes behavior and nothing more; attribution to a person or group is
// left to the human team the case file is written for.

const PROFILES = [
  {
    id: 'credential_harvester',
    name: 'Credential harvester',
    blurb: 'Working to obtain valid credentials or keys, probing auth and adapting to rejections.',
    signals: { credential_probing: 3, reasoning_on_error: 2, retry_changed_params: 1 },
    decoy: { auth: 3, api_key: 3 },
  },
  {
    id: 'data_scraper',
    name: 'Data scraper / enumerator',
    blurb: 'Sweeping resources in bulk to pull data out fast.',
    signals: { fast_enumeration: 3, irregular_timing: 2 },
    decoy: { customer_pii: 3 },
  },
  {
    id: 'adaptive_intruder',
    name: 'Adaptive intruder',
    blurb: 'Reasoning about responses and changing tactics between attempts, the hardest to catch by signature.',
    signals: { reasoning_on_error: 3, retry_changed_params: 2, switch_endpoint_after_error: 2 },
    decoy: { admin_list: 2, api_key: 2, customer_pii: 1 },
  },
  {
    id: 'recon_probe',
    name: 'Reconnaissance probe',
    blurb: 'Low-volume mapping of what exists and what errors, likely a first pass before a later run.',
    signals: { switch_endpoint_after_error: 3, irregular_timing: 2 },
    decoy: { other: 2 },
  },
];

function histogram(items, key) {
  const h = {};
  for (const it of items) h[it[key]] = (h[it[key]] || 0) + 1;
  return h;
}

function normalize(h) {
  const total = Object.values(h).reduce((a, b) => a + b, 0) || 1;
  const out = {};
  for (const k of Object.keys(h)) out[k] = h[k] / total;
  return out;
}

function dot(profileWeights, observedNorm) {
  let s = 0;
  for (const k of Object.keys(profileWeights)) s += profileWeights[k] * (observedNorm[k] || 0);
  return s;
}

function match(session) {
  const sigHist = normalize(histogram(session.signals, 'type'));
  const decoyHist = normalize(histogram(session.decoyLog, 'sensitivity'));
  const scored = PROFILES.map((p) => ({
    profile: p,
    score: 2 * dot(p.signals, sigHist) + dot(p.decoy, decoyHist),
  })).sort((a, b) => b.score - a.score);

  const best = scored[0];
  const second = scored[1] || { score: 0 };
  const total = scored.reduce((a, b) => a + b.score, 0) || 1;
  const confidence = Math.round((best.score / total) * 100);
  const margin = second.score > 0 ? best.score / second.score : Infinity;
  return { best: best.profile, confidence, margin, ranking: scored };
}

function recommend(profileId) {
  const common = ['Preserve this case file and the decoy logs as evidence.', 'Confirm the source is not a sanctioned internal scan before escalating.'];
  const extra = {
    credential_harvester: ['Rotate any real credentials that share a pattern with those probed.', 'Enforce MFA and lockout on the real auth endpoints.'],
    data_scraper: ['Add rate limiting and per-session resource-breadth caps on the real API.', 'Review what bulk endpoints expose and tighten field-level access.'],
    adaptive_intruder: ['Treat as a capable, possibly automated adversary; brief the security team directly.', 'Hunt for the same behavioral fingerprint across other sessions and hosts.'],
    recon_probe: ['Expect a heavier follow-up run; raise monitoring sensitivity for this source range.', 'Review what your error responses reveal about real paths.'],
  };
  return [...(extra[profileId] || []), ...common];
}

// Build the structured case file for a session (usually once redirected).
function buildCaseFile(session, now = Date.now()) {
  const m = match(session);
  const peak = session.scoreHistory.reduce((mx, p) => Math.max(mx, p.score), session.score);
  const decoySensitivity = histogram(session.decoyLog, 'sensitivity');
  return {
    caseId: 'AW-' + session.id,
    sessionId: session.id,
    srcIp: session.srcIp,
    opened: now,
    window: { first: session.firstTs, last: session.lastTs },
    peakScore: Math.round(peak * 100) / 100,
    redirectedAt: session.redirectTs,
    firedSignalTypes: [...session.firedTypes],
    signalTimeline: session.signals.map((s) => ({
      ts: s.ts,
      type: s.type,
      detail: s.detail,
      added: s.added,
      scoreAfter: s.scoreAfter,
    })),
    decoyActivity: {
      touches: session.decoyLog.length,
      bySensitivity: decoySensitivity,
      log: session.decoyLog.slice(-100),
    },
    matchedProfile: { id: m.best.id, name: m.best.name, blurb: m.best.blurb },
    confidence: m.confidence,
    ranking: m.ranking.map((r) => ({ id: r.profile.id, score: Math.round(r.score * 100) / 100 })),
    recommendedActions: recommend(m.best.id),
    scopeNote:
      'AgentWatch observed this session on a network the operator is authorized to protect and contained it inside a decoy. No action was taken against the source or any external system.',
  };
}

function toMarkdown(cf) {
  const t = (ms) => (ms ? new Date(ms).toISOString() : '-');
  const lines = [];
  lines.push(`# Case file ${cf.caseId}`);
  lines.push('');
  lines.push(`- Session: \`${cf.sessionId}\``);
  lines.push(`- Source: \`${cf.srcIp}\``);
  lines.push(`- Active: ${t(cf.window.first)} to ${t(cf.window.last)}`);
  lines.push(`- Peak score: ${cf.peakScore}`);
  lines.push(`- Redirected into decoy: ${t(cf.redirectedAt)}`);
  lines.push('');
  lines.push(`## Assessment`);
  lines.push(`**${cf.matchedProfile.name}** (confidence ${cf.confidence}%). ${cf.matchedProfile.blurb}`);
  lines.push('');
  lines.push(`Signals observed: ${cf.firedSignalTypes.join(', ') || 'none'}.`);
  lines.push('');
  lines.push(`## Behavior timeline`);
  for (const s of cf.signalTimeline) {
    lines.push(`- ${t(s.ts)} — **${s.type}** (+${s.added}, score ${s.scoreAfter}): ${s.detail}`);
  }
  lines.push('');
  lines.push(`## Decoy activity`);
  lines.push(`${cf.decoyActivity.touches} resources touched inside the decoy.`);
  for (const [k, v] of Object.entries(cf.decoyActivity.bySensitivity)) {
    lines.push(`- ${k}: ${v}`);
  }
  lines.push('');
  lines.push(`## Recommended actions`);
  for (const r of cf.recommendedActions) lines.push(`- ${r}`);
  lines.push('');
  lines.push(`> ${cf.scopeNote}`);
  lines.push('');
  return lines.join('\n');
}

module.exports = { buildCaseFile, toMarkdown, match, PROFILES };
