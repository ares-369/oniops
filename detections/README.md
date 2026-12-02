# OniOps detection pack

Defensive artifacts for **detecting an OniOps assessment** on a network you
defend. Everything here is blue-team material — Sigma, Suricata, an ATT&CK
Navigator layer and an indicator list. There is no offensive content.

OniOps runs real tools (nmap, httpx, nuclei, ffuf, nikto, enum4linux-ng,
searchsploit, sslscan-via-nmap) under an LLM planner. So on a *monitored
target* you mostly see those tools' own fingerprints plus a tell-tale rapid,
breadth-first chaining pattern — strongly OniOps-flavoured, but not unique to
it. The genuinely OniOps-specific indicators are the HTTP headers and the
outbound alert-webhook User-Agent its own service emits; those identify an
OniOps **deployment** (useful for shadow-tooling / asset inventory), not an
attack in progress.

## Two detection goals

| Goal | Confidence | Artifacts |
|------|-----------|-----------|
| Spot an OniOps-style assessment hitting a target | Heuristic / behavioural | `sigma/oniops_scanner_toolchain.yml`, `suricata/oniops.rules` (tool sigs) |
| Discover an OniOps deployment on your estate | High (product-specific) | `sigma/oniops_http_headers.yml`, `sigma/oniops_webhook_callback.yml`, `suricata/oniops.rules` (header/UA sigs) |

## Layout
- `iocs/oniops-indicators.csv` — headers, User-Agents, behavioural flag combos.
- `sigma/` — Sigma rules (convert with `sigma convert` / pySigma to your SIEM).
- `suricata/oniops.rules` — Suricata/Snort HTTP rules.
- `attack/oniops-navigator.json` — MITRE ATT&CK Navigator layer of the
  techniques OniOps exercises.

## Honesty note
The tool-fingerprint rules (nmap/nuclei/ffuf/nikto flag combos) will also fire
on a human running the same tools with the same flags. Treat them as
*medium* confidence and rely on the chaining/volume and the OniOps-specific
header/UA rules for attribution. Tune thresholds to your environment before
enabling.
