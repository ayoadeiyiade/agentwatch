# AgentWatch

Behavioral intrusion detection and deception for autonomous AI agents, as a
desktop application.

Old antivirus looks for known signatures. An AI agent that reasons and adapts
has no fixed signature, so AgentWatch catches it by **behavior** instead: it
watches traffic on a network you are authorized to protect, scores each session
as agent-like behavior accumulates, quietly moves a session that crosses the
line into a **decoy** copy of your environment, records everything it does
there, and writes a case file your security team can act on.

It runs as a real PC application (Windows, macOS, Linux) via Electron, and the
same dashboard also runs in a browser.

![flow](docs/overview.svg)

## Public web demo

Set `AGENTWATCH_WEB=1` and the same engine runs as a hosted demo: the dashboard at `/` and a live decoy API at `/bait`. Visitors are labelled by a salted hash of their address (no raw IPs stored or shown), the write endpoints are disabled, and anyone can click Act like an AI agent to watch themselves get scored and moved into the decoy. It cannot watch anyone's network; that is what the desktop app is for.

```
npm ci --omit=dev
AGENTWATCH_WEB=1 node src/server/index.js
```

## Any network, every device (what is and is not possible)

On any network you join, AgentWatch protects this PC: bait services plus watching what touches the PC's own ports. That is safe on public wifi too.

On a network you mark as yours (Network & settings, "This network is mine"), it also lists the devices: a light sweep of the local /24 fills the neighbor table, then it reads that table, looks up the maker from the MAC address, tries a reverse name, and checks ten common ports. You mark devices known once, and after that any new device raises a notification. It never logs in to or exploits anything, and it never reads another device's traffic.

Seeing every device's traffic needs a vantage point a normal PC does not have, so that is gateway mode. Run `src/gateway/gateway.js` on the router, a Raspberry Pi on a mirror port, or a Linux gateway (needs `tcpdump` and root), switch on "Accept events from a gateway sensor" on the PC, and paste the command the settings screen shows. Port and host sweeps by any internal device then appear on the dashboard. The ingest listener is off by default, needs a bearer token, and takes nothing but `POST /ingest`.

Deliberately not included: ARP spoofing or any other way of pulling other people's traffic through your PC. That is interception, it is illegal on networks you do not administer, and it breaks networks.

## Install on Windows (runs by itself)

Run `AgentWatch-Setup-1.1.0.exe`. It installs for all users, adds a Start menu and desktop shortcut, and opens an inbound firewall rule for AgentWatch so the bait services can accept connections from your local network.

From first launch, with no setup, AgentWatch:

- reads which network the PC is on (Wi-Fi name and address) and follows it when you change networks,
- opens bait services on that address: web portals and APIs on ports 8080, 8000, 3000, 5000, 9000, an FTP bait on 2121 and an SSH banner on 2222,
- watches other hosts connecting to this PC's real open ports (port sweeps across 445, 3389 and so on),
- scores every source address on behavior, moves agent-like ones into the decoy, and opens a case file,
- keeps running in the system tray when you close the window, starts when you sign in to Windows, and shows a desktop notification on a redirect.

Case files and settings are stored in `%APPDATA%\agentwatch\data` and survive uninstall.

To test it, open `http://<this PC's address>:8080/` from a phone on the same Wi-Fi.

What it can and cannot see. It sees hosts that touch the PC it runs on: the bait services and the PC's own open ports. It does not capture other devices' traffic on the Wi-Fi, because a normal PC never receives that. To watch a whole network, run it on a machine behind a mirror port or at the gateway and feed events to `/api/ingest`.

Allowlist your router, your phone and any scanner you run on purpose under Network & settings, or they will be scored like anyone else.

## What it does, in five steps

1. **Monitor** — ingests a normalized stream of traffic events and learns a
   baseline of normal (human) timing. It learns that baseline only from
   sessions that still look human, so an attacker cannot drag "normal" toward
   its own machine rhythm.
2. **Score** — six behavioral detectors raise weighted signals: irregular
   timing, retrying a failed call with changed parameters, switching endpoints
   after an error, fast enumeration of many resources, credential probing, and
   reasoning on error contents (changing tactics in a way that fits the error
   just received). Each signal has a fixed, documented weight. Scores halve for
   every 90 seconds of quiet. **No single signal can trigger a redirect alone.**
3. **Watch and redirect** — at **35** points a session is flagged on the
   watchlist; at **70** points (across at least two distinct behaviors) it is
   redirected into the decoy.
4. **Decoy** — a self-contained fake environment with fake customer data, fake
   API keys and a fake admin list. It answers plausibly so the intruder keeps
   going, and logs every resource touched. Your real systems are never involved.
5. **Profile and report** — the behavior and what the intruder reached for are
   matched against known attacker profiles, and a case file (JSON + Markdown) is
   produced for your team or law enforcement.

## Scope: defense only

AgentWatch is built for the blue team. It watches a network you are authorized
to protect and contains intruders inside a decoy you control. **It does not
"hack back"** — it never reaches into, probes, or retaliates against the
source or any external system. Reaching into an attacker's machine is illegal
in most jurisdictions regardless of how contained the test is, and the attacker
is often running from a compromised third party who would be the real victim.
The decoy already gives you identification and evidence without any of that.

## Run it

Requires Node.js 18+.

```bash
npm install          # installs ws, and Electron for the desktop build
npm start            # launches the AgentWatch desktop app
```

Prefer the browser, or on a headless box:

```bash
npm run server       # starts the backend
# open http://localhost:7413
```

It starts with simulated traffic — normal users plus occasional intruders — so
you can see it work immediately. Use the **inject intruder** buttons to spawn a
scraper, credential harvester, adaptive intruder or recon probe on demand, and
**Pause** to freeze the simulator.

## Feeding real traffic

The simulator stands in for a real traffic tap. In a deployment, stop relying
on it and POST normalized events from your gateway, proxy or log pipeline to
the ingest endpoint:

```bash
curl -X POST http://localhost:7413/api/ingest \
  -H 'Content-Type: application/json' \
  -d '{"sessionId":"sess-42","srcIp":"203.0.113.9","method":"GET",
       "path":"/api/customers/7","status":200,"params":{},
       "authAttempt":false,"cred":null,"ts":1733860000000}'
```

Send one event or a batch (`{"events":[...]}`). The fields are: `sessionId`,
`srcIp`, `method`, `path`, `status`, `params`, `authAttempt`, `cred`, `ts`.
Everything downstream — scoring, redirect, decoy, case files — works the same
on real events as on simulated ones.

## Tuning

Every threshold, weight and detector window lives in
[`src/engine/config.js`](src/engine/config.js) with comments, so a security
team can tune AgentWatch without touching the logic. The two guarantees that
enforce "no single signal alone" are `MIN_DISTINCT_SIGNALS` (a redirect needs
at least this many distinct signal types) and `PER_TYPE_CAP_FACTOR` (each
signal type's standing contribution is capped below the redirect threshold).

## Layout

```
src/engine/        the brain, with no transport or UI dependencies
  config.js        all thresholds, weights, detector windows
  monitor.js       session state + learned human baseline
  signals.js       the six behavioral detectors
  scoring.js       weighting, decay, thresholds, the no-single-signal guards
  decoy.js         the fake environment and its touch log
  profiler.js      attacker-profile matching + case files (JSON/Markdown)
  store.js         file-backed case-file persistence
  engine.js        orchestrator; emits update/watchlist/redirect/decoy events
src/server/        HTTP + WebSocket backend, traffic simulator, ingest API
src/renderer/      the dashboard (plain HTML/CSS/JS, no framework)
src/electron/      the desktop shell
test/              node:test suite for the engine, decoy and profiler
```

## Tests

```bash
npm test
```

Covers score decay, the per-type cap and the no-single-signal guarantee, each
detector, the decoy's sensitivity tagging, profile matching, and an end-to-end
run where an adaptive intruder is scored up, redirected and given a case file —
plus a check that normal human traffic is never redirected.

## Honest limitations

- The simulator and the in-process decoy make this a complete, runnable
  prototype. A production deployment needs two things this does not ship: a real
  tap that turns your live traffic into ingest events, and a decoy isolated from
  your real network (a separate host or container), with the gateway actually
  rerouting a redirected session's connections to it.
- The detectors are heuristic. Expect to tune weights and windows against your
  own traffic, and expect some legitimate automation (health checks, your own
  scanners) to score — allowlist those sources.
- Profiles describe behavior. Attribution to a person or group is for the human
  team the case file is written for, not for AgentWatch.

## License

MIT. Built by Ayoade Victor Iyiade.
