# Changelog

All notable changes to OniOps are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). OniOps is pre-1.0 beta software, so
behaviour may still change between releases.

## [Unreleased]

## [0.9.0-beta] — 2026-12-02

### Added

- **Purple Team page & scheduled test packs** (`oniops/purple_runs.py`, `oniops purple`):
  dedicated Purple Team view with a first-run setup checklist, preset ATT&CK-mapped test packs
  (ssh-login, recon, services, web with TLS audit, baseline), exact start/end/source-IP timing,
  once/daily/weekly built-in schedules, per-test scorecards (`case`, `alert`, `source`, `logged`,
  `missed`, `unknown`), ATT&CK Navigator export, and history trend.
- **Actaeon MCP connector** (`oniops/actaeon_link.py`, Settings > SIEM Connection > Actaeon):
  connect Actaeon over MCP with a pairing token (write-only in `.env`) to register authorised
  test windows automatically before running, score each test with Actaeon's layered
  `detection_check` (including background-alert filtering and triage verdicts), and draft Sigma
  detection rules (`draft_detection`) for missed techniques.

- **SIEM authentication like other tools use** — `integrations.siem.auth`: `api_key` (Elastic
  `ApiKey`, OpenSearch 3.x API tokens, Splunk tokens; `api_key_header`/`api_key_prefix` for other
  SIEMs), `oauth_client` (Sentinel app registration, token fetched and refreshed automatically),
  `cert` (client certificate, e.g. for the Wazuh indexer), `basic` (dedicated read-only user) or
  `none`. Secrets come from `.env` (`ONIOPS_SIEM_API_KEY`, `ONIOPS_SIEM_CLIENT_SECRET`,
  `ONIOPS_SIEM_PASSWORD`). `siem-check` and the UI show the method and whether its credential is
  present, never the value. Asking for an API key on Wazuh gives a clear error, since its indexer
  has no API keys.
- **SIEM Connection in Settings** — admins connect a SIEM from the web UI: the form shows only the
  fields and sign-in methods each SIEM supports, with a hint on where to create the key; *Test*
  checks the unsaved values; *Save* writes the settings to `config.yaml` and the key to `.env`
  (mode 600, write-only, never returned). `GET/POST /api/siem/settings`, `POST /api/siem/test`
  (admin only). The UI cannot change which environment variable a key is read from.
- An unexpected reply from a SIEM (e.g. a URL that is not its API) is reported as a clear error
  instead of a server error.

## [0.8.0-beta] — 2026-12-02

PyPI version `0.8.0b1` (`0.8.0b0` belonged to a withdrawn pre-release and cannot be reused).

### Added

- **SIEM connectors for purple-team checks** — `oniops/siem.py`: Wazuh indexer, Elasticsearch /
  Elastic Security, OpenSearch, Splunk (REST export), Microsoft Sentinel (Log Analytics API) and
  JSON/NDJSON/CSV files, with `field_map` for other schemas. Read-only; credentials from `.env`.
  Wazuh queries name only the daily indices in the window, to stay light on small indexers.
- **`oniops purple-report` pulls alerts itself** — `--since/--until` window, tests from OniOps'
  assessment history by default (tool → ATT&CK technique), `--alerts` for offline exports,
  `--window`, `--no-host-match`, `--output`. Matching now uses technique (sub-technique = parent),
  time window and host; reports rules fired and time to first alert. `oniops siem-check` tests the
  connection. Web: `GET /api/purple/siem`, `POST /api/purple/siem/test`, `POST /api/purple/run` and
  an Intelligence panel with a Navigator-layer download.
- **Wired up the 0.7.0 library-only modules** — `oniops web-audit` + `POST /api/webaudit` + UI
  (JWT, OIDC, SAML, GraphQL, gRPC, HAR, captured evidence); `oniops sla` + `GET /api/sla` + Reports
  line; `oniops snapshot` / `oniops drift`; `oniops engage-status` (phase gates against recorded
  data); `identity-audit --footholds` and `footholds` in `/api/identity/audit` (attack chains);
  live planner steering (`GET /api/plan/<job>/steering`, `POST /api/plan/<job>/steer`, Agent view);
  per-model counter-check tally in plan results.
- **Account-lockout guard** — playbook steps running `hydra` must declare
  `max_attempts_per_account` and `lockout_threshold` and are refused when unsafe.

- **Live-tested against Wazuh 4.14**: an SSH login as a non-existent user from the OniOps host was
  matched to Wazuh rule 5710 (T1110.001) by `purple-report` within a second of the attempt.

### Changed

- Connectors only request alerts that carry an ATT&CK technique, and `purple-report` asks for the
  tests' techniques, hosts and time span on the server side. Before this, a busy SIEM (about 100k
  Wazuh alerts a day in the test lab) filled `max_alerts` with unrelated alerts from the start of
  the window.
- `LoopDetector` and `RunBudget` were removed from `engagement_engine.py`: the agent already
  refuses repeated identical calls and has a step limit, so they were unused duplicates.

### Fixed

- Remediation deadlines ignored ledger findings (it read `created`; the ledger uses `first_seen`).
- Alert files whose documents had a top-level `data` key (all Wazuh alerts) were misread.
- Elastic alert fields stored as flattened dotted keys (`kibana.alert.rule.threat`) were not found.

## [0.7.0-beta] — 2026-12-02

One release for everything since 0.6.0. It replaces the 0.7.0 to 1.2.2 pre-releases that were
published on the same day: those were withdrawn (GitHub releases removed, PyPI versions yanked)
because they split two features into ten version numbers and shipped some features that did not
work. The PyPI version is `0.7.0b1` because `0.7.0b0` was already used.

### Added

- **Agentic AI, MCP and RAG security** — `oniops agentic-sec` (offline audits and live canary
  probes): agent tool manifests (missing approval guards, unconstrained parameters, wildcard scopes,
  risky capability pairs), MCP tool poisoning and rug-pull fingerprints, MCP server config audit, RAG
  corpus hygiene and cross-tenant probes, memory and multi-agent delegation audits, image/SVG
  injection canaries. Detection pack additions: `detections/sigma/oniops_agentic_probes.yml`,
  Suricata `sid:9200020–9200023`, new IOC rows.
- **`oniops mcp-audit`** — audits a live streamable-HTTP MCP server, optionally against a saved
  baseline; `--header NAME=env:VAR` for auth.
- **`oniops validate`** — read-only validation templates (cross-principal read, CORS reflection with
  credentials, canary callback) with `--param KEY=VALUE` (`env:` / `@file` values), `--insecure` and
  `--dry-run`; also `POST /api/validation/run` and a run form in the Intelligence view.
- **`oniops har-import`** — imports in-scope requests from a browser HAR file as redacted, hashed
  HTTP evidence; `--storage-state` audits Playwright session cookies and localStorage tokens.
- **`oniops identity-audit`** — one graph for BloodHound-style AD, Kubernetes RBAC and cloud IAM,
  with risky-grant findings and shortest escalation paths.
- **`oniops purple-report`** — matches executed tests with SIEM alerts by ATT&CK technique and
  writes an ATT&CK Navigator layer.
- **`oniops triage-gate`** — seven report-readiness checks per finding with Bugcrowd VRT (`P1–P5`)
  and CWE mapping; also in the Reports view, plus an attack-narrative generator.
- **`oniops engage-init` / `oniops export-skills`** — engagement folder scaffold and `SKILL.md`
  files for Claude Code, Codex CLI and Antigravity. `oniops agentic-bench` runs the checks against a
  bundled toy target.
- **Web UI** — Intelligence view: severity and proven-vs-unproven SVG charts, validation run form,
  and an analysis panel that takes your own JSON for the identity graph, purple-team coverage and
  attack-surface ranking. AI testing view: agentic static audit and benchmark. New APIs:
  `/api/validation/templates`, `/api/validation/run`, `/api/agentic/audit-static`,
  `/api/agentic/bench`, `/api/identity/audit`, `/api/purple/evaluate`, `/api/triage/gate`,
  `/api/surface/rank`, `/api/narrative/latest`, `/api/charts/overview`.
- **Library-only modules** (importable and tested, not yet used by the CLI or UI): passive JWT,
  OAuth/OIDC, SAML, GraphQL and traffic checks (`webapp_checks.py`), operator steering
  (`steering.py`), surface drift and remediation deadlines (`continuous.py`), credential/foothold
  chaining (`attack_chains.py`), model scorecards and phase gates (`engagement_engine.py`).

### Fixed (compared with the withdrawn 0.7.0–1.2.2 pre-releases)

- `mcp-audit` connected to any URL without checking the scope; it now refuses out-of-scope hosts
  before sending anything.
- `mcp-audit` failed with HTTP 406 against servers built with the official MCP SDK; it now sends the
  required `Accept` header, reads event-stream responses, keeps the session id and protocol version
  and sends `notifications/initialized`. It reports errors instead of a traceback.
- `validate` could never run a template (no HTTP client and no way to pass parameters) and did not
  check scope; it now uses a scope-checked, redirect-free GET client and takes `--param`.
- The triage gate's "target in scope" question only checked that a target was filled in; it now
  checks the finding's host against the configured scope. "CWE/VRT mapping" passed for any
  category; it now needs a specific mapping, and common OniOps categories (XSS, command injection,
  path traversal, BFLA, TLS, CVE matches, AI tool-auth bypass) were added.
- `engage-init` wrote invalid YAML when the engagement name contained `:`; it now uses a YAML
  serializer and states that OniOps enforces `config.yaml`, not `scope.yaml`.
- The Intelligence charts counted FIXED findings as unverified and used purple-team labels.
- Identity, purple-team and surface panels only ran built-in demo data; they now take your input.
- Identity graph labels were cut from the front (`c_web@CORP.LOCAL`); they now keep the start and
  show the full name on hover.
- README screenshots showed made-up findings; they now come from `oniops demo`. The README no
  longer describes library-only modules as CLI or UI features.

## [0.6.0-beta] — 2026-12-02

### Added

- **Counter-investigator** — before OniOps trusts a conclusion that was not
  deterministically proven, a second model pass tries to *disprove* it (benign
  explanation, missing evidence, false-positive pattern). It can only lower
  confidence or mark a hypothesis unproven; deterministic proof stays the only
  path to a verified finding, and proven findings are never second-guessed. It
  runs on a `verifier` role, so it can use a different provider than produced the
  claim. Disable with `oniops plan --no-challenge`.
- **Hypothesis lifecycle** — the planner records a hypothesis node per intent
  (proposed / investigating / supported / disproven / inconclusive), carrying the
  counter-investigator's verdict, so an assessment shows not just findings but how
  it reasoned toward or away from them.
- **Information-gain planning** — intents carry an expected information-gain
  score and the planner runs the highest-gain open intent first, so a valuable
  intent queued late can still jump ahead.
- **Contradiction detection** — an assessment flags where its own evidence
  disagrees with itself (a disproven hypothesis that still has a verified finding,
  or verified findings claiming opposite outcomes on one target).
- **Cross-assessment memory** — the planner seeds its decomposition with what
  earlier assessments verified or disproved on the same target, to reuse what
  worked and avoid re-proving solved issues.


## [0.5.1-beta] — 2026-12-02

### Fixed

- `oniops plan --auth-header` was accepted but never passed to the planner's workers, so planned runs against
  authenticated targets went in without credentials. The header now reaches every worker, including the failover
  retry, and the Investigation Planner panel and `/api/plan/start` accept it too.

### Changed

- `oniops plan --target` is optional, matching the planner panel in the web UI.
- The README describes the 0.5.0 features (planner, exploration graph, HTTP evidence and replay, noise governor,
  approval log, MCP server, detection pack) and their limits.


## [0.5.0-beta] — 2026-12-02

### Added

- Defensive detection pack (`detections/`): Sigma and Suricata rules, a MITRE ATT&CK Navigator layer and an indicator
  list so a blue team can detect an OniOps assessment on a network it defends.
- An exploration graph alongside the attack-surface graph: investigation nodes (goal, intent, fact, hypothesis,
  finding, hint) joined by typed edges and anchored to the assets and ledger findings they concern, populated as an
  assessment runs.
- Cross-worker trace memory: every agent step is recorded, and a `search_traces` tool lets one worker reuse another
  worker's earlier observations without repeating the work.
- An event-driven investigation planner (`oniops plan`, and an Investigation Planner panel in the web UI): it
  decomposes a goal into persistent intents, runs a worker per intent, reasons from the new evidence after each, and
  completes only when a finding is independently verified.
- Evidence-gated goal completion: the agent marks a goal proven only when the ledger holds a verified finding for it.
- A scope-gated HTTP traffic evidence engine: redacted, content-hashed exchanges bound to findings, with idempotent
  (GET/HEAD) replay that re-checks scope, launchable per capture from the UI.
- A read-only Model Context Protocol server (`oniops mcp`) exposing findings, the graphs, coverage, jobs, traces,
  captured evidence and approval decisions.
- Proof-of-exploit scoring on each finding, and an offline benchmark detection score (precision / recall / F1) against
  known ground truth.
- An adaptive target noise governor that paces down or pauses an assessment on sustained 429/503, WAF blocks, timeouts
  or latency, subordinate to the engagement rate limit.
- Per-intent LLM provider rotation with one-shot failover to the default provider.
- Interception-approval records: a risk classifier and a tamper-evident decision ledger, written whenever a replay
  issues or refuses a request.
- An Assessment Intelligence view in the web UI (coverage, exploration lineage, captured evidence and the interception
  log), plus launching the planner and replaying captures from the frontend.

### Changed

- Verification stays deterministic (a scope-checked replay), so proof is independent of which model a worker ran on.


## [0.4.13-beta] — 2026-11-24

### Added

- Column sorting, a loading bar, a skip link, and keyboard access to rows that open something.
- Every view has its own address, so Back, reload and shared links keep the view.

### Changed

- The web UI has the same frame in OniOps, Actaeon and Zarqa: an icon sidebar that opens on hover and can be pinned, a
  title bar, dark and light themes, and on phones a bottom bar and tables shown as labelled records. New logo.

### Fixed

- Text from tools, hostnames and the server is escaped before it is shown in tables, the graph and the port list.
- The findings count on the overview comes from the ledger (two requests wrote it, and the slower one won). The
  assessment list calls its own number tool matches.
- Report text: list bullets are visible and headings have no empty lines around them.
- Attack host and settings rows fit a phone screen; controls have accessible names and readable contrast.

## [0.4.12-beta] — 2026-11-23

### Added

- `oniops assess --record FILE`: appends what ran, from where and when, to check afterwards what was detected.
- CI: a UI smoke test opens every view in headless Chromium (desktop and phone width), fails on script errors,
  failed requests or "undefined" on screen, and checks the Settings attack-host row fits its card.

### Fixed

- AI assessment report: it now uses the computed risk rating (from open ports and verified findings) instead of
  setting its own, and treats Exploit-DB title matches as unverified leads (they match on product name and may not
  apply to the detected version). Before, a fast recon of an up-to-date OpenSSH 10.0 host was reported as
  "High: OpenSSH has known vulnerabilities" because of title matches for versions below 7.7.

### Security

- Cross-origin state-changing requests are refused in every auth mode (before: only local and OIDC). Behind a proxy
  that does not pass the public host name, set the external URL.
- A non-ASCII username or password at login is refused instead of failing.

## [0.4.11-beta] — 2026-11-20

### Fixed

- Settings, Attack Hosts: the row of fields was wider than its card, which pushed the Test and Del buttons out
  of sight, so a host could not be tested from the UI. The fields now shrink to fit, and on a phone they wrap
  to two per line so addresses are not cut.

## [0.4.10-beta] — 2026-11-20

### Security
- The command scope guard now checks every IPv4 address in every command, in every form the system resolver
  accepts. Before, it inspected only commands that started with one of 15 listed tools, so `ping`, `nc`,
  `ssh`, `socat` and wrapped commands (`bash -c '...'`, `timeout 30 nmap ...`, `env nmap ...`) were not checked,
  and it skipped address forms it could not parse, so `nmap 0x08080808`, `nmap 134744072` and
  `curl 010.0.0.1` (octal: 8.0.0.1) got through. The agent and chat paths were not exposed (they resolve every
  target through `scope.resolve()` first, which handles these forms); the guard is the second line and the only
  check on a retest command replayed from the database. A four-part number such as a version string `1.2.3.4`
  in a command is now read as an address too.
- The web UI no longer loads fonts from an external font service, so opening it makes no request
  outside the server (it uses the system fonts). A test checks that no template loads anything from
  the internet.
- CI runs bandit (medium and high severity fail the build) and pip-audit over every extra. The
  findings that are by design (trust-on-first-use host keys, the SSH command runner, fixed API URLs)
  are marked with a `# nosec` comment giving the reason. Invisible characters in the injection filter's
  source are now written as escapes.

### Changed
- The icon font ships only the 81 icons the UI uses (6 KB instead of about 3.6 MB of font files);
  `scripts/build_icons.py` rebuilds it and `tests/test_icons.py` catches a missing icon. The wheel is
  about 240 KB.
- Docs file names are lower case (`docs/install.md`, `docs/benchmarks.md`, `docs/security-packs.md`,
  `docs/target-auth.md`). The threat model moved from `SECURITY.md` to `docs/threat-model.md`;
  `SECURITY.md` now holds the reporting policy only.
- `pip install -e '.[dev]'` installs the test and lint tools. CI checks that the core install stays at
  seven packages and that the wheel stays small.
- `docs/project-standard.md`: the naming, versioning, packaging and release rules shared with the
  author's other tools.

## [0.4.9-beta] — 2026-11-12

### Added
- **`pip install oniops` / `pipx install oniops` now gives a working install**, including the web UI.
  The wheel bundles `webui.py`, `templates/`, `static/`, `playbooks/` and `config.example.yaml`
  under `oniops/_app/` (copied at build time by `setup.py`; the checkout layout is unchanged).
- **`oniops init`** creates `config.yaml`, `.env` (with a random `ONIOPS_SECRET_KEY`, mode 600) and
  `data/` in the OniOps home folder. It never overwrites existing files and never prints the key.
- **`ONIOPS_HOME`** sets where an installed OniOps keeps `config.yaml`, `.env` and `data/`
  (default `~/.oniops`). In a source checkout nothing moves: they stay in the checkout root.
- CI job that builds the wheel, installs it outside the checkout, and runs `init`, `demo` and the
  web UI.
- Release workflow that publishes to PyPI with trusted publishing (no stored API token).

### Changed
- README: plainer description, a "Where OniOps fits" section that points to more mature tools, and a
  "Known limitations" section. All links now use `github.com/ares-369/oniops`.
- Packaging metadata: SPDX license string, more keywords and classifiers, Changelog URL.

## [0.4.8-beta] — 2026-11-12

### Security
- **Reverse-proxy identity header could be forged.** The web UI runs behind
  Werkzeug's `ProxyFix`, which rewrites `REMOTE_ADDR` from `X-Forwarded-For`.
  In `auth.mode: proxy` the trusted-proxy check compared that rewritten value,
  so a client able to reach the port directly could send
  `X-Forwarded-For: <trusted proxy>` plus the identity header and authenticate
  as any user. The check now validates the real socket peer
  (`werkzeug.proxy_fix.orig`), not the forgeable header.
- **`python webui.py` ran the unhardened Flask dev server** and skipped the
  startup security check. The entry point now routes through `oniops.server.main()`
  (Waitress + the exposure/auth checks), the same as `python -m oniops`.

### Added
- **Authenticated target sessions with refresh.** A `target_auth` config block
  logs in to a target per role (`primary`/`low_priv`/`peer`): `json_login`
  (token APIs such as VAmPI and Juice Shop) or `form_login` (form logins such as
  DVWA). A role's session is re-minted and the request retried once on a 401/403,
  so short-lived tokens (for example VAmPI's ~60s JWTs) no longer collapse the
  access-control differential into anonymous requests. Credentials are referenced
  only as `${ENV_VAR}` and never reach findings, logs or reports. See
  `docs/target-auth.md`.
- **One-command install** (`scripts/install.sh`): creates a virtualenv, installs
  OniOps, seeds `config.yaml`/`.env` from the examples without overwriting them,
  and generates a random `ONIOPS_SECRET_KEY` when missing. Idempotent.
- Public-app benchmark harness: `oniops benchmark --suite <crapi|juice_shop|vampi> --target <ip>`
  scores an assessment's findings against labeled known bugs. Only verified findings
  count, matching is one-to-one, and verified findings outside the labels are listed for triage, so
  precision is reported as a range until they are classified with `--triage`. See `docs/benchmarks.md`.

### Fixed
- The web UI now honours `ONIOPS_DB_PATH`, so it reads and writes the same ledger
  as the CLI instead of always using `<checkout>/data/oniops.sqlite`.
- Browser discovery redacts bare `jwt`/`bearer`/`credential` query values (not
  only `*token*`-style keys) and pins the start host to its scope-validated IP at
  launch, closing the DNS re-resolution window between the scope check and
  navigation for that host.
- The labeled-benchmark scorer only lets a VERIFIED finding satisfy a label; an
  unverified match is no longer consumed, so it stays visible for triage and
  false-positive accounting.
- AWS region validation accepts GovCloud, China and ISO partition names
  (`us-gov-east-1`, `cn-north-1`, `us-iso-east-1`), not only commercial regions.

### Changed
- **Easier, safer install and deploy.** The Docker image now ships `playbooks/`
  and `curl`; the worker image ships `katana` and a wordlist; the `.dockerignore`
  no longer excludes files the controller image needs; Docker Compose requires a
  login (the unauthenticated-network opt-in is a commented, clearly labelled
  block). The systemd unit runs as a dedicated non-root user from `/opt/oniops`, and
  the README and `docs/install.md` document that path. The Proxmox LXC script
  points at the real repository. `known_hosts` defaults to the writable `./data`
  directory so trust-on-first-use host keys persist.
- CLI hardening: `oniops assess` rejects an unknown `--profile` instead of silently
  starting the autonomous LLM loop; `assess`, `diff`, `backup`, `restore`, `doctor`
  and others print a clean error and a nonzero exit instead of a traceback;
  `oniops doctor --check-runner` fails when the runner is unreachable; `oniops serve` is
  listed in `--help`. The README gains a Quick start, a naming-and-layout note and
  a configuration/environment table.

## [0.4.7-beta] — 2026-11-12

### Added
- A labeled, loopback-only live fixture benchmark: `oniops benchmark --demo-evaluation`. It reports
  precision, recall, F1, negative checks, one-to-one finding matching and its explicit fixture-only
  limitations. Unverified detections do not count as true positives; duplicate alerts count as FPs.
- Optional Playwright browser discovery (`oniops crawl`) with bounded page/time budgets, in-scope
  request routing, read-only navigation and start-origin-only credential forwarding.
- Browser discovery now reports observed XHR/fetch status and content type plus value-free form
  metadata, and flags credential-like fields on GET or cleartext forms as observations.
- AWS password-policy findings now use an explicitly selected baseline. The AWS CIS-style profile
  checks composition and rotation; the NIST 800-63B-4 profile checks its single-factor length rule
  without requiring composition or periodic rotation.
- Disposable Docker worker mode for scanner commands with a non-root user, read-only filesystem,
  dropped Linux capabilities, resource limits and command timeouts; sample image in `Dockerfile.worker`.
- Docker workers now apply a fail-closed egress firewall using effective scope CIDRs, drop bootstrap
  capabilities before scanner execution, and reject built-in Docker network modes. They require a
  user-defined bridge so DNS stays on Docker's embedded resolver; IPv4-only kernels are handled
  explicitly while IPv6 scopes fail closed if IPv6 is unavailable. The bootstrap receives only the
  temporary network, UID/GID, and capability-management permissions needed before dropping them all.
- CI builds the worker image, exercises the firewall against allowed and denied container targets,
  and runs Nmap/Nuclei as a non-root user with a read-only filesystem; `.dockerignore` prevents
  unrelated workspace files from entering its build context.
- Offline Trivy scan of images already loaded on the attack host (`oniops container-scan`) and optional
  read-only AWS account/IAM, security-group, EKS endpoint and S3 policy/ACL/encryption checks
  (`oniops cloud-audit aws`).
- Semantic versions, pack metadata, nested discovery and SHA-256 source hashes for network playbooks
  and AI probe packs. See `docs/security-packs.md`.
- OpenAPI BOPLA analysis now follows nested local references, composition and arrays, and reads
  OpenAPI 2 body/form parameters plus OpenAPI 3 vendor JSON schemas without fetching external refs.
- Playbook tool requirements now include every executed binary. `sqlmap` and `hydra` packs require
  `safety: intrusive`, which remains disabled at assessment endpoints unless explicitly enabled in
  scope configuration.
- Scope enforcement now checks the full IPv4 CIDR and address range in nmap target arguments,
  including explicit exclusions, rather than checking only the first address.
- Network playbook steps are restricted to supported scanner commands and must include the assessed
  `{target}`, preventing a custom YAML pack from invoking arbitrary commands on the attack host.

### Fixed
- A low-privilege user's own object read no longer creates a second verified BOLA finding. Object
  ownership must be established; a peer-owned object read remains the verified horizontal BOLA proof.
- Agent finding replay now rejects non-origin-relative paths and malformed indicators, caps response
  size, disables redirects and only verifies successful command executions. Ledger write failures are
  surfaced instead of silently discarded.
- Agent-proposed findings and zero-token retests now require a supported category-specific proof rule
  and a matching claim title. A model-supplied expected string alone remains UNCONFIRMED; 5xx retests
  are also inconclusive rather than being called fixed.
- AWS security-group rules without TCP/UDP ports (such as ICMP) are no longer classified as exposing
  all ports; all-protocol and administrative-port rules retain their higher severity.

## [0.4.6-beta] — 2026-11-11

### Fixed
- **Horizontal (cross-user) BOLA on parameterised object routes was silently
  missed.** The grey-box OpenAPI probe filled every path parameter with the
  literal `1`, so a route like `/users/v1/{username}` became `/users/v1/1` — a
  non-existent object that returns 404 — and the cross-user check (which needs a
  real object) never ran. The probe now resolves a real identifier for a
  parameterised object route by mining its sibling collection endpoint
  (`/users/v1`), per identity, and falls back to the old placeholder only when
  nothing can be mined. For the horizontal cross-user check it selects an object
  the peer identity can see but the low-privilege identity does not own, then has
  the low-privilege identity request it; a 200 with the peer's object content is
  reported VERIFIED/HIGH, the replay stored as that identity (credential masked
  on display). When ownership cannot be established — for example an API that
  returns the full collection to every caller — the result is reported
  UNCONFIRMED for manual review rather than as a false positive. The zero-token
  retest treats such a finding as FIXED only when the peer-owned object is now
  denied (HTTP 403 or 404).

## [0.4.5-beta] — 2026-11-11

### Security
- **Forgeable signatures removed.** Earlier releases fell back to a built-in
  constant key (`oniops-default-manifest-key` / `oniops-webhook-key`) when no signing
  key was set, so anyone with the source could forge an assessment manifest or
  webhook signature. There is no fallback key any more. With no operator key
  configured, a manifest still carries its SHA-256 integrity hash but is marked
  `signed: false` with an `unsigned_reason`, and webhook alerts are sent with no
  signature header rather than a worthless one. `verify_assessment_manifest`
  now returns false for unsigned manifests, empty keys and the old constants;
  `manifest_verification_status` reports the reason. The web UI also no longer
  signs with Flask's per-process session key, which could never be verified
  after a restart. Set `ONIOPS_SECRET_KEY` (or `auth.secret_key`) to sign; `oniops
  doctor` now warns when no persistent key is set.
- **Retest could report a still-exploitable finding as FIXED.** Access-control
  findings (BOLA/BFLA and cross-user horizontal BOLA) are proven with a
  low-privilege or peer identity, but the zero-token retest replayed the stored
  request anonymously, got a 401, and wrongly concluded the issue was fixed. The
  retest now replays as the identity that proved the finding, and reports FIXED
  only on positive evidence that access is now denied (HTTP 403) or that the
  proof signature is gone. A credential that is simply rejected (401) yields
  UNCONFIRMED, never FIXED. Findings stored by 0.4.1–0.4.2 without their
  credential are not replayed at all; they ask for a fresh assessment. Replayed
  credentials are stored raw (a retest needs them) but masked in every display,
  export and webhook payload. SQLi/XSS/LFI/SSRF/RCE/GraphQL retests now re-run
  the proof check instead of trusting a clean exit code, and `cve`/`exploitdb`
  retests report UNCONFIRMED rather than VERIFIED on any output.
- **Scan rate limit is now enforced.** `scope.rate_limit_per_min` was shown in
  the settings screen but never applied. It now paces every command or request
  sent to a target, per target, at both the attack-host runner and the AI-probe
  HTTP path. The limit bounds launched commands/requests, not packets: one
  `nmap` or `nikto` run still sends many. On an HTTP 429 or 503 the AI-probe
  path backs off using `Retry-After` (capped at 60 seconds) or jittered
  exponential backoff, then records the probe as throttled — never as a pass —
  and the attack-host path puts a throttling target on a short cool-down.

### Added
- **`oniops demo` — a zero-setup first run.** `oniops demo` needs no config, no attack
  host, no SSH keys and no LLM. It starts a small, deliberately flawed practice
  target bound to loopback inside the process, runs the real probes and
  validators against it through a loopback-only local runner, and prints what it
  found with proof snippets, the fix-first score and a zero-token retest, then
  stops the target and deletes its temporary ledger. Everything is labelled
  DEMO and nothing is written to a real ledger or recorded as terms acceptance.
  Inspired by how projects like OWASP Juice Shop lower the barrier to a first
  run.
- **GraphQL introspection check in Web App PT.** The existing GraphQL
  introspection probe is now part of a `web_app_pt` assessment, and its finding
  can be retested.

### Fixed
- The AI security posture score no longer counts errored or throttled probes as
  passes; a run with no real answers is rated Inconclusive instead of Strong.

### Changed
- **Project renamed to OniOps.** The product and its documentation, web UI,
  generated reports and CLI help now use the name *OniOps*. The Python package,
  the `oniops` command, install paths and the systemd unit are unchanged, so
  existing deployments keep working. The repository moved to
  `github.com/ares-369/oni-ops` (the old URL redirects).

## [0.4.4-beta] — 2026-11-10

### Security
- **Reverse-proxy login could be forged.** With `auth.mode: proxy` and an empty
  `proxy_trusted_ips` (the example config's default), any client could send the
  identity header and log in as any user. Proxy mode now fails closed: OniOps
  refuses to start without a trusted-proxy list, and the request handler also
  rejects the header when no list is set.
- **Secure defaults.** The web UI now listens on `127.0.0.1` by default, and OniOps
  **refuses to start** when exposed on a network address without a login,
  unless you explicitly set `oniops.allow_unauthenticated_network: true` (or
  `ONIOPS_ALLOW_UNAUTHENTICATED_NETWORK=1`). Docker Compose now publishes the port
  on `127.0.0.1` only. New `ONIOPS_BIND_HOST` environment override.
- **Prompt-injection filter strengthened.** Tool output is now Unicode-normalised
  and stripped of invisible characters before scanning, base64-encoded
  instructions are decoded and checked, and many more phrasings and fake role
  tags are caught (17 of 17 adversarial cases, up from 6). A new test suite also
  verifies that a model which fully obeys an injection still cannot scan out of
  scope or run arbitrary or destructive commands.

### Upgrade notes
- If you reach OniOps from other machines, make sure `oniops.bind_host` is set
  (e.g. `"0.0.0.0"`) **and** a login is enabled (`auth.mode`), or OniOps will not
  start. If you use `auth.mode: proxy`, set `auth.proxy_trusted_ips` to your
  reverse proxy's IP.

## [0.4.3-beta] — 2026-11-10

### Fixed
- **Retest could mark a still-present vulnerability as FIXED.** Since
  0.4.1-beta, credentials in replay commands were masked *in the database*, so
  a retest of an authenticated finding sent `[REDACTED-TOKEN]`, got a 401, and
  reported the issue as fixed. Replay commands are stored intact again and
  secrets are masked wherever a finding leaves the server (UI, API, CLI, retest
  responses). Findings saved by 0.4.1-0.4.2 with a masked credential now refuse
  to retest, with a clear message, instead of guessing.
- A 401 on an *authenticated* retest now reports UNCONFIRMED ("credential
  rejected, it may have expired") instead of FIXED. Unauthenticated findings
  that start returning 401/403/404 are still reported as FIXED.
- If a retest cannot run at all (attack host unreachable, timeout, scope
  refusal), the finding's status is left unchanged instead of becoming FIXED.
- **Access control:** the full database backup (`/api/backup/download`) and the
  attack-host SSH check (`/api/doctor?runner=1`) are now admin-only. Previously
  the read-only `viewer` role could download the whole database.

### Changed
- The "benchmark" from 0.4.1-beta is renamed to **validator self-test**
  (`oniops selftest`, `GET /api/selftest`; the old names still work). It checks
  OniOps's own validators against built-in example inputs and reports pass/fail
  per check. It no longer reports precision / recall / F1, because those
  numbers described the examples, not detection accuracy on real targets.

## [0.4.2-beta] — 2026-11-09

### Fixed
- Workbench Recent Jobs bar was always empty (read `params` instead of job `meta`); it now also refreshes when the Workbench opens.
- Replay commands could expose bearer tokens/cookies in the Finding Detail Drawer; repro commands are now secret-redacted on storage and on display. *(Correction: masking in storage broke authenticated retests; fixed in 0.4.3-beta.)*
- Zero-token retest now treats 401/403/404 as FIXED for BOLA/BFLA findings. *(Correction: for authenticated findings a 401 now reports UNCONFIRMED; see 0.4.3-beta.)*
- Clicking a findings row now opens the Finding Detail Drawer reliably; long SHA-256 hashes wrap on mobile.

## [0.4.1-beta] — 2026-11-09

### Added
- **Finding Detail Drawer & Fix-First Priority Score**: Clicking any finding in
  the ledger opens a slide-over drawer showing the full captured evidence,
  SHA-256 provenance hash, deterministic replay command (with one-click copy and
  zero-token retest), CWE / OWASP / ATT&CK tags, step-by-step engineering
  remediation guidance (`get_remediation_guide`), and a `0-100` Fix-First
  Priority Score (`compute_priority_score`). Added `GET /api/findings/<id>`.
- **Validator self-test (`oniops benchmark`)**: 17 built-in checks
  (`oniops/benchmark.py`, `python -m oniops benchmark`, `GET /api/benchmark`) for the
  Web/API proof validators, BOLA/BOPLA analyzers, SAST sink detection, and
  prompt-injection quarantine. *(Correction: this was originally described as
  measuring recall, false-positive rate, precision and F1. It only checks OniOps's
  validators against built-in examples and does not measure detection accuracy
  on real targets. Renamed to `oniops selftest` in 0.4.3-beta.)*
- **Authenticated Assessment Enhancements**: `whatweb` and PoC service
  validation now honor the grey-box `auth_header` when testing behind login
  gates, and agent-reported findings persist secret-redacted `-H` replay
  commands and vulnerability categories.
- **Full Backend-to-Frontend Parity**: Wired Assessment Baseline Drift Diff
  (`/api/assessments/<id>/diff`), AI YAML Probe Packs & Crescendo toggles
  (`/api/aisec/probes`), White-Box SARIF v2.1.0 download & Semgrep/Gitleaks
  toggle (`/api/whitebox/scan`), Settings Self-Diagnostics (`GET /api/doctor`),
  in-browser Verification Benchmark runner, online SQLite `.sqlite` backup
  download (`GET /api/backup/download`), Horizontal BOLA Peer Header
  (`peer_auth_header`), and Background Job History / Re-attach (`/api/jobs`)
  directly into the web UI.

## [0.4.0-beta] — 2026-11-09

### Added
- **Confidence column** on findings (Certain / Firm / Tentative, inspired by
  Burp Suite), with filter chips and sorting by severity then confidence.
- **Step-by-step job timeline** in the Workbench (inspired by GitHub Actions):
  one row per stage with live status, duration and an expandable log.
  Progress events are now tagged with the job that produced them.
- **"Get OniOps ready" setup checklist** on the dashboard for new installs
  (inspired by Grafana and Tailscale onboarding): terms, attack host, AI model,
  scope, discovery, first assessment. Hides itself when complete.
- **Helpful empty states** (inspired by Stripe and Notion) for assessments,
  reports, findings, targets, the attack graph and CVE intel, each with a
  next-step button.

### Changed
- Progress messages say "attack host" instead of "Kali".

## [0.3.3-beta] — 2026-11-09

### Added
- `DISCLAIMER.md` responsible-use statement, also summarised in `NOTICE` and the
  README: OniOps is for authorized testing, is provided as-is, and the author is
  not responsible for misuse or for modified versions made by others.
- First-run "Authorized use only" dialog in the web UI. Each user must confirm
  authorized use and accept the terms before any scan, agent, AI test or
  retest can start; the server enforces this and records who accepted which
  version and when (shown in Settings -> About).

### Changed
- CONTRIBUTING and README rewritten to be friendlier for new contributors; the
  README now credits the tools and projects OniOps builds on.

### Fixed
- Page load no longer waits ~6s on SSH when the attack host is down: host and
  LLM health are checked in the background and shown as Checking / Online /
  Offline (load time 7.2s -> 1.1s).
- The sidebar card and AI operator greeting show the real host state instead
  of always saying "connected".
- Failed, stopped or timed-out Workbench runs no longer leave "Running..." on
  screen; an empty target is caught before anything is sent.
- Target pickers have a "Select a target" option and an empty state, and keep
  the user's choice across refreshes.
- An unknown `scope.mode` falls back to `active` with a warning, so Settings
  always shows the mode actually in effect.
- Phone: host/LLM status dots in the header and 44px touch targets.
- Accessibility labels for icon buttons and form fields; generic "attack host"
  wording instead of lab-specific names.
- The CLI version test now follows the package version, so release bumps no
  longer break CI.

## [0.3.2-beta] — 2026-11-09

### Fixed
- Finding validation no longer marks a finding VERIFIED just because a target
  returned output or a bare HTTP 2xx; a real indicator or a vulnerability-class
  proof pattern is now required (service exposure excepted).
- BOLA checks: an empty 200 response is only treated as confirmable when the
  server declares an API content type; a 401/403 -> 200 privilege difference
  is reported as a probable (unconfirmed) finding instead of being dropped.
- The agent's `report_finding` tool now captures the response body, so
  body-based indicators can match.

### Added
- Gitleaks allowlist for the fake credentials used as test fixtures.

## [0.3.1-beta] — 2026-11-09

### Added
- `oniops doctor` self-diagnostics, online SQLite backup/restore, CLI `assess` and
  `retest`, per-category confidence calibration, threat-model docs.
- Vulnerability-specific proof validators, horizontal BOLA / BOPLA / GraphQL
  checks, identity-aware attack graph, OWASP / ATT&CK coverage mapping, a
  verified-only CI gate and job de-duplication.

### Security
- Stronger DNS and command scope guards, login rate limiting, CSRF origin
  checks, PBKDF2 (600k iterations), 3-tier RBAC, SQLite WAL, signed execution
  manifests, and adversarial regression tests.

## [0.3.0-beta] — 2026-11-09

### Added
- CLI and CI/CD security gate with SARIF output, EPSS exploit-probability
  intel, SHA-256 evidence provenance, and a Semgrep / Gitleaks SAST adapter.

## [0.2.0-beta] — 2026-11-09

### Added
- Evidence ledger with zero-token retest, grey-box and white-box analysis,
  agent output quarantine and graph memory, AI red-team converters and
  multi-turn probes, YAML playbooks.
- Independent finding validator, BOLA / BFLA and JS route discovery,
  attack-path blast radius, drift diff and batch retest, YAML AI probe packs.
- Real browser screenshots in the README and end-to-end route tests.

## [0.1.0] — 2026-11-09

### Added
- Config-driven core, multi-provider LLM layer (Ollama, Anthropic, Gemini,
  OpenAI, OpenAI-compatible) and cross-platform packaging.
- Background job engine, web-app pentest track, attack-surface graph and
  autonomous tool-calling agent.
- Pluggable authentication (none / basic / local / OIDC / proxy), multi
  attack-host support and an editable Settings page.
- AI / LLM red-team and GRC module, PoC service validation, report export,
  offline CVE intelligence, PDF export, tests and CI.

[Unreleased]: https://github.com/ares-369/oniops/compare/v0.4.9-beta...HEAD
[0.4.9-beta]: https://github.com/ares-369/oniops/releases/tag/v0.4.9-beta
[0.4.8-beta]: https://github.com/ares-369/oniops/releases/tag/v0.4.8-beta
[0.4.7-beta]: https://github.com/ares-369/oniops/releases/tag/v0.4.7-beta
[0.4.6-beta]: https://github.com/ares-369/oniops/releases/tag/v0.4.6-beta
[0.4.4-beta]: https://github.com/ares-369/oniops/releases/tag/v0.4.4-beta
[0.4.3-beta]: https://github.com/ares-369/oniops/releases/tag/v0.4.3-beta
[0.4.2-beta]: https://github.com/ares-369/oniops/releases/tag/v0.4.2-beta
[0.4.1-beta]: https://github.com/ares-369/oniops/releases/tag/v0.4.1-beta
[0.4.0-beta]: https://github.com/ares-369/oniops/releases/tag/v0.4.0-beta
[0.3.3-beta]: https://github.com/ares-369/oniops/releases/tag/v0.3.3-beta
[0.3.2-beta]: https://github.com/ares-369/oniops/releases/tag/v0.3.2-beta
