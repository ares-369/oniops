"""SIEM connectors for purple-team checks.

A connector pulls the alerts a SIEM raised in a time window and turns each one
into the same small dictionary, so ``purple_team.evaluate_purple_coverage`` can
match them against the tests OniOps ran. Supported:

- ``wazuh``       Wazuh indexer (OpenSearch API, ``wazuh-alerts-*``)
- ``opensearch``  any OpenSearch index (ECS field names by default)
- ``elastic``     Elasticsearch / Elastic Security (ECS + ``kibana.alert.*``)
- ``splunk``      Splunk REST export API (Splunk ES notables by default)
- ``sentinel``    Microsoft Sentinel via the Log Analytics query API
- ``file``        a JSON, NDJSON or CSV export from any other SIEM

Field names can be overridden per key with ``field_map`` in config, so a SIEM
with its own schema still works. Connectors only read; they never write to the
SIEM. Credentials are read from environment variables named in config and are
never returned or logged.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import os
import re
import warnings
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import requests

_TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)

# Candidate fields per normalised key, tried in order (dotted paths).
_FIELDS: dict[str, dict[str, list[str]]] = {
    "wazuh": {
        "time": ["timestamp", "@timestamp"],
        "techniques": ["rule.mitre.id"],
        "tactics": ["rule.mitre.tactic"],
        "rule_id": ["rule.id"],
        "rule_name": ["rule.description"],
        "level": ["rule.level"],
        "host": ["agent.name"],
        "host_ip": ["agent.ip"],
        "src_ip": ["data.srcip", "data.src_ip"],
        "dst_ip": ["data.dstip", "data.dest_ip"],
        "id": ["id", "_id"],
    },
    "ecs": {
        "time": ["@timestamp", "timestamp"],
        "techniques": ["kibana.alert.rule.threat.technique.subtechnique.id",
                       "kibana.alert.rule.threat.technique.id",
                       "threat.technique.subtechnique.id", "threat.technique.id"],
        "tactics": ["kibana.alert.rule.threat.tactic.name", "threat.tactic.name"],
        "rule_id": ["kibana.alert.rule.rule_id", "kibana.alert.rule.uuid", "rule.id"],
        "rule_name": ["kibana.alert.rule.name", "rule.name", "message"],
        "level": ["kibana.alert.severity", "event.severity", "log.level"],
        "host": ["host.name", "host.hostname"],
        "host_ip": ["host.ip"],
        "src_ip": ["source.ip"],
        "dst_ip": ["destination.ip"],
        "id": ["_id", "event.id"],
    },
    "splunk": {
        "time": ["_time"],
        "techniques": ["annotations.mitre_attack", "annotations.mitre_attack.mitre_technique_id",
                       "mitre_technique_id", "technique_id"],
        "tactics": ["annotations.mitre_attack.mitre_tactic", "mitre_tactic"],
        "rule_id": ["search_name", "source", "rule_id"],
        "rule_name": ["rule_name", "search_name", "rule_title"],
        "level": ["urgency", "severity"],
        "host": ["dest", "host"],
        "host_ip": ["dest_ip"],
        "src_ip": ["src", "src_ip"],
        "dst_ip": ["dest_ip", "dest"],
        "id": ["event_id", "_cd"],
    },
    "sentinel": {
        "time": ["TimeGenerated"],
        "techniques": ["Techniques"],
        "tactics": ["Tactics"],
        "rule_id": ["AlertType", "SystemAlertId"],
        "rule_name": ["AlertName", "DisplayName"],
        "level": ["AlertSeverity"],
        "host": ["CompromisedEntity"],
        "host_ip": ["HostIp"],
        "src_ip": ["SourceIp"],
        "dst_ip": ["DestinationIp"],
        "id": ["SystemAlertId"],
    },
}
_FIELDS["file"] = {k: list(dict.fromkeys(_FIELDS["wazuh"][k] + _FIELDS["ecs"][k] + [k]))
                   for k in _FIELDS["wazuh"]}
_FIELDS["file"]["techniques"] += ["technique", "mitre_id", "mitre"]
_FIELDS["file"]["rule_id"] += ["rule"]
_FIELDS["file"]["host"] += ["agent", "hostname"]

# How each SIEM expects an API key / token (header, prefix). Wazuh's indexer is
# OpenSearch 2.x, which has no API keys: use a client certificate or a read-only user.
_API_KEY_STYLE = {
    "elastic": ("Authorization", "ApiKey "),      # Elastic API key (base64 "id:api_key")
    "opensearch": ("Authorization", "ApiKey "),   # OpenSearch 3.x API tokens
    "splunk": ("Authorization", "Bearer "),       # Splunk authentication token
    "sentinel": ("Authorization", "Bearer "),     # Azure access token (prefer app registration)
    "actaeon": ("Authorization", "Bearer "),      # token from Actaeon's Settings > Connect a tool
}
AUTH_METHODS = ("api_key", "oauth_client", "cert", "basic", "none")

_TYPE_SCHEMA = {"wazuh": "wazuh", "opensearch": "ecs", "elastic": "ecs", "splunk": "splunk",
                "sentinel": "sentinel", "file": "file", "actaeon": "file"}
_DEFAULT_INDEX = {"wazuh": "wazuh-alerts-*", "opensearch": "*", "elastic": ".alerts-security.alerts-*",
                  "splunk": "notable", "sentinel": "SecurityAlert"}
SIEM_TYPES = tuple(_TYPE_SCHEMA)


class SIEMError(Exception):
    """The SIEM could not be queried (config, network, auth or query error)."""


@dataclass
class SIEMSettings:
    type: str = ""
    url: str = ""
    index: str = ""
    auth: str = ""                       # api_key | oauth_client | cert | basic | none ("" = pick from what is set)
    api_key_env: str = "ONIOPS_SIEM_API_KEY"
    api_key_header: str = ""             # default per SIEM type (see _API_KEY_STYLE)
    api_key_prefix: str | None = None
    tenant_id: str = ""                  # sentinel app registration (OAuth client credentials)
    client_id: str = ""
    client_secret_env: str = "ONIOPS_SIEM_CLIENT_SECRET"
    cert_file: str = ""                  # client certificate (mutual TLS), e.g. a Wazuh indexer client cert
    key_file: str = ""
    username: str = ""
    password_env: str = "ONIOPS_SIEM_PASSWORD"
    token_env: str = "ONIOPS_SIEM_TOKEN"  # older name for the api_key secret; still read
    workspace_id: str = ""
    path: str = ""
    query: str = ""
    verify_tls: Any = True
    timeout: int = 30
    max_alerts: int = 2000
    field_map: dict[str, Any] = field(default_factory=dict)
    # Unsaved secrets for "test before save" (never written anywhere).
    overrides: dict[str, str] = field(default_factory=dict, repr=False)

    def env(self, name: str) -> str:
        return self.overrides.get(name) or os.getenv(name, "") or ""

    @classmethod
    def from_config(cls, cfg: Any) -> SIEMSettings:
        raw = ((getattr(cfg, "integrations", None) or {}).get("siem") or {}) if cfg is not None else {}
        return cls.from_dict(raw)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SIEMSettings:
        raw = dict(raw or {})
        s = cls(
            type=str(raw.get("type") or "").strip().lower(),
            url=str(raw.get("url") or "").strip().rstrip("/"),
            index=str(raw.get("index") or "").strip(),
            auth=str(raw.get("auth") or "").strip().lower(),
            api_key_env=str(raw.get("api_key_env") or "ONIOPS_SIEM_API_KEY"),
            api_key_header=str(raw.get("api_key_header") or "").strip(),
            api_key_prefix=(None if raw.get("api_key_prefix") is None else str(raw.get("api_key_prefix"))),
            tenant_id=str(raw.get("tenant_id") or "").strip(),
            client_id=str(raw.get("client_id") or "").strip(),
            client_secret_env=str(raw.get("client_secret_env") or "ONIOPS_SIEM_CLIENT_SECRET"),
            cert_file=str(raw.get("cert_file") or "").strip(),
            key_file=str(raw.get("key_file") or "").strip(),
            username=str(raw.get("username") or "").strip(),
            password_env=str(raw.get("password_env") or "ONIOPS_SIEM_PASSWORD"),
            token_env=str(raw.get("token_env") or "ONIOPS_SIEM_TOKEN"),
            workspace_id=str(raw.get("workspace_id") or "").strip(),
            path=str(raw.get("path") or "").strip(),
            query=str(raw.get("query") or "").strip(),
            verify_tls=raw.get("verify_tls", True),
            timeout=int(raw.get("timeout", 30)),
            max_alerts=max(1, min(int(raw.get("max_alerts", 2000)), 20000)),
            field_map=dict(raw.get("field_map") or {}),
        )
        if raw.get("enabled") is False:
            s.type = ""
        return s

    @property
    def configured(self) -> bool:
        return self.type in _TYPE_SCHEMA

    def api_key(self) -> str:
        return self.env(self.api_key_env) or self.env(self.token_env)

    def auth_method(self) -> str:
        """The auth method in use: the configured one, or the first one whose settings are present."""
        if self.auth:
            if self.auth not in AUTH_METHODS:
                raise SIEMError(f"integrations.siem.auth must be one of {', '.join(AUTH_METHODS)}")
            return self.auth
        if self.api_key():
            return "api_key"
        if self.tenant_id and self.client_id:
            return "oauth_client"
        if self.cert_file:
            return "cert"
        if self.username:
            return "basic"
        return "none"

    def describe(self) -> dict[str, Any]:
        """Settings safe to show in the UI (no secrets, no credential values)."""
        return {
            "configured": self.configured,
            "type": self.type,
            "url": self.url,
            "index": self.index or _DEFAULT_INDEX.get(self.type, ""),
            "path": self.path,
            "auth": self._safe_auth(),
            "credential_present": self._credential_present(),
            "verify_tls": bool(self.verify_tls),
        }


    def _safe_auth(self) -> str:
        try:
            return self.auth_method()
        except SIEMError:
            return f"invalid ({self.auth})"

    def _credential_present(self) -> bool:
        m = self._safe_auth()
        if m == "api_key":
            return bool(self.api_key())
        if m == "oauth_client":
            return bool(self.env(self.client_secret_env))
        if m == "cert":
            return bool(self.cert_file and Path(self.cert_file).expanduser().exists())
        if m == "basic":
            return bool(self.username and self.env(self.password_env))
        return m == "none"


# Which .env variable holds each kind of secret the UI can set (names are fixed:
# the UI cannot point a key at another environment variable).
SECRET_ENV = {"api_key": "ONIOPS_SIEM_API_KEY", "password": "ONIOPS_SIEM_PASSWORD",
              "client_secret": "ONIOPS_SIEM_CLIENT_SECRET"}
_UI_TEXT_FIELDS = ("url", "index", "username", "api_key_header", "tenant_id", "client_id", "workspace_id",
                   "cert_file", "key_file", "path", "query")


def clean_ui_settings(raw: dict[str, Any]) -> dict[str, Any]:
    """Validate SIEM settings sent from the web UI. Raises ValueError on bad input."""
    raw = raw or {}
    typ = str(raw.get("type") or "").strip().lower()
    if typ and typ not in _TYPE_SCHEMA:
        raise ValueError(f"siem type must be one of: {', '.join(SIEM_TYPES)}")
    auth = str(raw.get("auth") or "").strip().lower()
    if auth and auth not in AUTH_METHODS:
        raise ValueError(f"siem auth must be one of: {', '.join(AUTH_METHODS)}")
    out: dict[str, Any] = {"type": typ, "auth": auth}
    for k in _UI_TEXT_FIELDS:
        v = str(raw.get(k) or "").strip()
        if any(c in v for c in "\r\n\x00") or len(v) > 2000:
            raise ValueError(f"siem {k} is not a valid value")
        if v:
            out[k] = v
    if out.get("url"):
        if not re.match(r"^https?://[^\s/]+", out["url"]):
            raise ValueError("siem url must start with http:// or https://")
        out["url"] = out["url"].rstrip("/")
    if "api_key_prefix" in raw and raw.get("api_key_prefix") is not None:
        out["api_key_prefix"] = str(raw["api_key_prefix"])[:40]
    vt = raw.get("verify_tls", True)
    out["verify_tls"] = vt if isinstance(vt, bool) else (str(vt).strip() or True)
    try:
        out["max_alerts"] = max(1, min(int(raw.get("max_alerts") or 2000), 20000))
        out["timeout"] = max(5, min(int(raw.get("timeout") or 30), 300))
    except (TypeError, ValueError):
        raise ValueError("siem max_alerts and timeout must be numbers") from None
    fm = raw.get("field_map") or {}
    if not isinstance(fm, dict) or not all(isinstance(k, str) and isinstance(v, (str, list)) for k, v in fm.items()):
        raise ValueError("siem field_map must map names to field paths")
    if fm:
        out["field_map"] = fm
    return out


def ui_view(settings: SIEMSettings) -> dict[str, Any]:
    """Everything the Settings form needs, without secret values."""
    return {
        **settings.describe(),
        "auth_setting": settings.auth,
        **{k: getattr(settings, k) for k in _UI_TEXT_FIELDS},
        "api_key_prefix": settings.api_key_prefix,
        "verify_tls_value": settings.verify_tls,
        "max_alerts": settings.max_alerts,
        "timeout": settings.timeout,
        "secrets_set": {kind: bool(os.getenv(env)) for kind, env in SECRET_ENV.items()},
        "types": list(SIEM_TYPES),
        "auth_methods": list(AUTH_METHODS),
    }


# ── helpers ──────────────────────────────────────────────────────────────

def _dig(doc: Any, dotted: str) -> Any:
    """Follow a dotted path through nested dicts, lists and flattened dotted keys
    (Elastic alerts store e.g. ``"kibana.alert.rule.threat": [...]`` as one key)."""
    if not dotted:
        return doc
    if isinstance(doc, list):
        vals = [_dig(x, dotted) for x in doc]
        vals = [v for v in vals if v not in (None, "", [])]
        return vals or None
    if not isinstance(doc, dict):
        return None
    parts = dotted.split(".")
    for i in range(len(parts), 0, -1):
        key = ".".join(parts[:i])
        if key in doc:
            found = _dig(doc[key], ".".join(parts[i:]))
            if found not in (None, "", []):
                return found
    return None


def _flat(v: Any) -> list[str]:
    if v is None:
        return []
    if isinstance(v, (list, tuple, set)):
        out: list[str] = []
        for x in v:
            out.extend(_flat(x))
        return out
    if isinstance(v, str) and v.strip().startswith("["):
        try:
            return _flat(json.loads(v))
        except ValueError:
            pass
    return [str(v)]


def parse_time(v: Any) -> datetime | None:
    """Parse ISO-8601, epoch seconds/ms or Splunk-style times to aware UTC."""
    if v in (None, ""):
        return None
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    if isinstance(v, (int, float)) or (isinstance(v, str) and re.fullmatch(r"\d{9,13}(\.\d+)?", v.strip())):
        f = float(v)
        if f > 1e11:
            f /= 1000.0
        return datetime.fromtimestamp(f, tz=timezone.utc)
    s = str(v).strip().replace("Z", "+00:00")
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)        # +0530 -> +05:30
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)                   # nanoseconds
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def normalise_alert(doc: dict[str, Any], schema: str = "file",
                    field_map: dict[str, Any] | None = None, source: str = "") -> dict[str, Any]:
    """Turn one SIEM document into OniOps' alert shape."""
    fields = {k: list(v) for k, v in _FIELDS.get(schema, _FIELDS["file"]).items()}
    for k, v in (field_map or {}).items():
        fields[k] = [v] if isinstance(v, str) else list(v)

    def first(key: str) -> Any:
        for f in fields.get(key, []):
            v = _dig(doc, f)
            if v not in (None, "", []):
                return v
        return None

    techs: list[str] = []
    for f in fields.get("techniques", []):
        for item in _flat(_dig(doc, f)):
            techs.extend(m.upper() for m in _TECH_RE.findall(item))
    techs = list(dict.fromkeys(techs))
    ts = parse_time(first("time"))

    def one(key: str) -> str:
        vals = _flat(first(key))
        return vals[0] if vals else ""

    return {
        "id": one("id"),
        "timestamp": _iso(ts) if ts else "",
        "techniques": techs,
        "technique": techs[0] if techs else "",
        "tactics": list(dict.fromkeys(_flat(first("tactics")))),
        "rule_id": one("rule_id"),
        "rule_name": one("rule_name")[:300],
        "level": one("level"),
        "host": one("host"),
        "host_ip": one("host_ip"),
        "src_ip": one("src_ip"),
        "dst_ip": one("dst_ip"),
        "source": source or schema,
    }


# ── connectors ───────────────────────────────────────────────────────────

class SIEMConnector:
    def __init__(self, settings: SIEMSettings) -> None:
        self.s = settings
        self.schema = _TYPE_SCHEMA.get(settings.type, "file")

    _oauth_token: str = ""
    _oauth_expiry: float = 0.0

    def _auth(self) -> tuple[dict[str, str], tuple[str, str] | None, tuple[str, str] | str | None]:
        """(headers, basic-auth tuple, client cert) for the configured auth method."""
        m = self.s.auth_method()
        if m == "api_key":
            key = self.s.api_key()
            if not key:
                raise SIEMError(f"{self.s.type}: auth is api_key but {self.s.api_key_env} is empty in .env")
            if self.s.type == "wazuh" and not self.s.api_key_header:
                raise SIEMError("wazuh: the Wazuh indexer (OpenSearch 2.x) has no API keys. Use auth: cert "
                                "(a client certificate) or auth: basic with a read-only user.")
            header, prefix = _API_KEY_STYLE.get(self.s.type, ("Authorization", "ApiKey "))
            header = self.s.api_key_header or header
            prefix = prefix if self.s.api_key_prefix is None else self.s.api_key_prefix
            return {header: f"{prefix}{key}"}, None, None
        if m == "oauth_client":
            return {"Authorization": f"Bearer {self._client_credentials_token()}"}, None, None
        if m == "cert":
            if not self.s.cert_file:
                raise SIEMError(f"{self.s.type}: auth is cert but cert_file is not set")
            cert = (str(Path(self.s.cert_file).expanduser()), str(Path(self.s.key_file).expanduser())) \
                if self.s.key_file else str(Path(self.s.cert_file).expanduser())
            return {}, None, cert
        if m == "basic":
            if not self.s.username:
                raise SIEMError(f"{self.s.type}: auth is basic but username is not set")
            return {}, (self.s.username, self.s.env(self.s.password_env)), None
        return {}, None, None

    def _client_credentials_token(self) -> str:
        """OAuth 2.0 client-credentials token for an Azure app registration (Sentinel)."""
        import time
        if self._oauth_token and time.time() < self._oauth_expiry - 60:
            return self._oauth_token
        secret = self.s.env(self.s.client_secret_env)
        if not (self.s.tenant_id and self.s.client_id and secret):
            raise SIEMError(f"{self.s.type}: oauth_client needs tenant_id, client_id and {self.s.client_secret_env}")
        try:
            resp = requests.post(
                f"https://login.microsoftonline.com/{self.s.tenant_id}/oauth2/v2.0/token",
                data={"grant_type": "client_credentials", "client_id": self.s.client_id,
                      "client_secret": secret, "scope": "https://api.loganalytics.io/.default"},
                timeout=self.s.timeout)
        except requests.RequestException as exc:
            raise SIEMError(f"{self.s.type}: cannot reach the Microsoft identity platform: {type(exc).__name__}") from exc
        data = resp.json() if resp.headers.get("Content-Type", "").startswith("application/json") else {}
        if resp.status_code >= 400 or not data.get("access_token"):
            raise SIEMError(f"{self.s.type}: token request failed: HTTP {resp.status_code} "
                            f"{str(data.get('error_description') or data.get('error') or '')[:200]}")
        self._oauth_token = str(data["access_token"])
        self._oauth_expiry = time.time() + float(data.get("expires_in") or 3600)
        return self._oauth_token

    def _verify(self) -> Any:
        v = self.s.verify_tls
        if isinstance(v, str) and v.lower() in ("false", "0", "no"):
            return False
        return v

    def _http(self, method: str, url: str, **kw: Any) -> requests.Response:
        headers, auth, cert = self._auth()
        headers.update(kw.pop("headers", {}))
        try:
            with warnings.catch_warnings():
                # verify_tls: false is the operator's explicit choice (self-signed SIEM certs);
                # describe() reports it, so don't repeat a warning on every page.
                warnings.simplefilter("ignore")
                resp = requests.request(method, url, headers=headers, auth=auth, cert=cert,
                                        timeout=self.s.timeout, verify=self._verify(),
                                        allow_redirects=False, **kw)
        except requests.RequestException as exc:
            raise SIEMError(f"{self.s.type}: cannot reach {url.split('?')[0]}: {type(exc).__name__}") from exc
        if resp.status_code >= 400:
            reason = ""
            try:
                body = resp.json()
                err = body.get("error") if isinstance(body, dict) else None
                reason = (err.get("reason") or err.get("type") if isinstance(err, dict) else str(err or ""))
            except ValueError:
                reason = resp.text[:200]
            raise SIEMError(f"{self.s.type}: HTTP {resp.status_code} {str(reason)[:300]}".strip())
        return resp

    def fetch_alerts(self, start: datetime, end: datetime, *, techniques: list[str] | None = None,
                     hosts: list[str] | None = None) -> list[dict[str, Any]]:
        raise NotImplementedError

    @staticmethod
    def _keep(a: dict[str, Any], techniques: list[str] | None, hosts: list[str] | None) -> bool:
        if techniques:
            roots = {t.split(".")[0] for t in techniques}
            if not any(t.split(".")[0] in roots for t in a["techniques"]):
                return False
        if hosts:
            hs = {h.lower() for h in hosts}
            vals = {str(a.get(k) or "").lower() for k in ("host", "host_ip", "src_ip", "dst_ip")}
            if not (hs & vals):
                return False
        return True

    def test(self) -> dict[str, Any]:
        end = datetime.now(timezone.utc)
        try:
            alerts = self.fetch_alerts(end - timedelta(hours=24), end)
        except SIEMError:
            raise
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise SIEMError(f"{self.s.type}: unexpected response ({type(exc).__name__}); "
                            "check the URL points at the SIEM's API") from exc
        with_tech = sum(1 for a in alerts if a["techniques"])
        return {"ok": True, "type": self.s.type, "alerts_last_24h": len(alerts),
                "with_attack_technique": with_tech, "capped": len(alerts) >= self.s.max_alerts}


class SearchIndexConnector(SIEMConnector):
    """Elasticsearch / OpenSearch / Wazuh indexer ``_search`` with ``search_after`` paging.

    Only alerts that carry an ATT&CK technique are requested, and when the caller
    passes the tests' techniques and hosts those are filtered on the server too, so
    a busy SIEM does not fill ``max_alerts`` with unrelated alerts.
    """

    def _fields(self, key: str) -> list[str]:
        v = self.s.field_map.get(key)
        return [v] if isinstance(v, str) else list(v) if v else list(_FIELDS[self.schema][key])

    def _indices(self, start: datetime, end: datetime) -> str:
        idx = self.s.index or _DEFAULT_INDEX[self.s.type]
        # Wazuh writes one index per day; naming only the days in the window keeps
        # the query light on small single-node indexers.
        if self.s.type == "wazuh" and idx == "wazuh-alerts-*" and (end - start) <= timedelta(days=31):
            days, d = [], start.astimezone(timezone.utc).date()
            while d <= end.astimezone(timezone.utc).date():
                days.append(f"wazuh-alerts-4.x-{d.strftime('%Y.%m.%d')}")
                d += timedelta(days=1)
            idx = ",".join(days)
        return idx

    def fetch_alerts(self, start: datetime, end: datetime, *, techniques: list[str] | None = None,
                     hosts: list[str] | None = None) -> list[dict[str, Any]]:
        if not self.s.url:
            raise SIEMError(f"{self.s.type}: integrations.siem.url is not set")
        time_field = (self.s.field_map.get("time") if isinstance(self.s.field_map.get("time"), str)
                      else _FIELDS[self.schema]["time"][0])
        must: list[dict[str, Any]] = [{"range": {time_field: {"gte": _iso(start), "lte": _iso(end)}}}]
        if self.s.query:
            must.append({"query_string": {"query": self.s.query}})
        tech_fields = self._fields("techniques")
        if techniques:
            # prefix on the parent technique matches the parent and all its sub-techniques
            roots = sorted({t.split(".")[0].upper() for t in techniques})
            must.append({"bool": {"minimum_should_match": 1, "should": [
                {"prefix": {f: r}} for f in tech_fields for r in roots]}})
        else:
            must.append({"bool": {"minimum_should_match": 1, "should": [{"exists": {"field": f}} for f in tech_fields]}})
        if hosts:
            ips = [h for h in hosts if _is_ip(h)]
            names = [h for h in hosts if not _is_ip(h)]
            should: list[dict[str, Any]] = []
            for key in ("host_ip", "src_ip", "dst_ip"):
                if ips:
                    should += [{"terms": {f: ips}} for f in self._fields(key)]
            if names or ips:
                should += [{"terms": {f: names + ips}} for f in self._fields("host")]
            must.append({"bool": {"minimum_should_match": 1, "should": should}})
        body: dict[str, Any] = {"size": min(500, self.s.max_alerts), "query": {"bool": {"filter": must}},
                                "sort": [{time_field: "asc"}], "track_total_hits": False}
        url = f"{self.s.url}/{self._indices(start, end)}/_search?ignore_unavailable=true&allow_no_indices=true"
        out: list[dict[str, Any]] = []
        while len(out) < self.s.max_alerts:
            hits = (self._http("POST", url, json=body).json().get("hits") or {}).get("hits") or []
            for h in hits:
                doc = dict(h.get("_source") or {})
                doc.setdefault("_id", h.get("_id"))
                out.append(normalise_alert(doc, self.schema, self.s.field_map, self.s.type))
            if len(hits) < body["size"] or not hits[-1].get("sort"):
                break
            body["search_after"] = hits[-1]["sort"]
        return out[: self.s.max_alerts]


class SplunkConnector(SIEMConnector):
    def fetch_alerts(self, start: datetime, end: datetime, *, techniques: list[str] | None = None,
                     hosts: list[str] | None = None) -> list[dict[str, Any]]:
        if not self.s.url:
            raise SIEMError("splunk: integrations.siem.url is not set (management port, e.g. https://splunk:8089)")
        base = self.s.query or f"search index={self.s.index or _DEFAULT_INDEX['splunk']}"
        if not base.lstrip().startswith(("search ", "|")):
            base = "search " + base
        spl = f"{base} | head {self.s.max_alerts}"
        resp = self._http("POST", f"{self.s.url}/services/search/jobs/export",
                          data={"search": spl, "output_mode": "json",
                                "earliest_time": f"{start.timestamp():.0f}", "latest_time": f"{end.timestamp():.0f}"})
        out: list[dict[str, Any]] = []
        for line in resp.text.splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            res = row.get("result") if isinstance(row, dict) else None
            if isinstance(res, dict):
                out.append(normalise_alert(res, "splunk", self.s.field_map, "splunk"))
        return [a for a in out if self._keep(a, techniques, hosts)][: self.s.max_alerts]


class SentinelConnector(SIEMConnector):
    def fetch_alerts(self, start: datetime, end: datetime, *, techniques: list[str] | None = None,
                     hosts: list[str] | None = None) -> list[dict[str, Any]]:
        if not self.s.workspace_id:
            raise SIEMError("sentinel: integrations.siem.workspace_id is not set")
        if self.s.auth_method() not in ("oauth_client", "api_key"):
            raise SIEMError("sentinel: set tenant_id, client_id and ONIOPS_SIEM_CLIENT_SECRET (an app registration "
                            "with Log Analytics Reader), or put a bearer token in ONIOPS_SIEM_API_KEY")
        table = self.s.index or _DEFAULT_INDEX["sentinel"]
        kql = self.s.query or f"{table} | sort by TimeGenerated asc | take {self.s.max_alerts}"
        url = (self.s.url or "https://api.loganalytics.io") + f"/v1/workspaces/{self.s.workspace_id}/query"
        data = self._http("POST", url, json={"query": kql, "timespan": f"{_iso(start)}/{_iso(end)}"}).json()
        out: list[dict[str, Any]] = []
        for table_data in data.get("tables") or []:
            cols = [c.get("name") for c in table_data.get("columns") or []]
            for row in table_data.get("rows") or []:
                out.append(normalise_alert(dict(zip(cols, row, strict=False)), "sentinel",
                                           self.s.field_map, "sentinel"))
        return [a for a in out if self._keep(a, techniques, hosts)][: self.s.max_alerts]


class FileConnector(SIEMConnector):
    def fetch_alerts(self, start: datetime, end: datetime, *, techniques: list[str] | None = None,
                     hosts: list[str] | None = None) -> list[dict[str, Any]]:
        if not self.s.path:
            raise SIEMError("file: integrations.siem.path is not set")
        return [a for a in load_alert_file(self.s.path, self.s.field_map)
                if (not a["timestamp"] or start <= (parse_time(a["timestamp"]) or start) <= end)
                and self._keep(a, techniques, hosts)][: self.s.max_alerts]


def load_alert_file(path: str | Path, field_map: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Read alerts exported from any SIEM as JSON (list or {hits/results}), NDJSON or CSV."""
    p = Path(path).expanduser()
    text = p.read_text(encoding="utf-8")
    docs: list[dict[str, Any]] = []
    if p.suffix.lower() == ".csv":
        docs = [dict(r) for r in csv.DictReader(text.splitlines())]
    else:
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                if isinstance(data.get("hits"), dict):
                    data = data["hits"].get("hits") or []
                else:
                    data = next((data[k] for k in ("results", "alerts", "data")
                                 if isinstance(data.get(k), list)), [data])
            docs = [(d.get("_source") or d) if isinstance(d, dict) else {} for d in data or []]
        except ValueError:
            for line in text.splitlines():
                line = line.strip()
                if line:
                    try:
                        d = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(d, dict):
                        docs.append(d.get("result") or d.get("_source") or d)
    return [normalise_alert(d, "file", field_map, "file") for d in docs if isinstance(d, dict)]


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def fetch_for_tests(connector: SIEMConnector, tests: list[dict[str, Any]], start: datetime, end: datetime,
                    *, window_minutes: float = 15.0, skew_minutes: float = 2.0) -> list[dict[str, Any]]:
    """Fetch only the alerts that could match ``tests``: their techniques, their hosts, and the
    span from the first test start to the last test end plus the window (inside start..end)."""
    from .purple_team import _techs

    techs = sorted({t for x in tests for t in _techs(x.get("techniques") or x.get("technique"))})
    if not tests or not techs:
        return []
    hosts = sorted({str(h).strip() for x in tests for h in (x.get("target"), x.get("source")) if h})
    times = [parse_time(x.get(k)) for x in tests for k in ("start", "started", "end", "finished")]
    times = [t for t in times if t]
    if times and all(parse_time(x.get("start") or x.get("started")) for x in tests):
        start = max(start, min(times) - timedelta(minutes=skew_minutes))
        end = min(end, max(times) + timedelta(minutes=window_minutes))
    all_have_hosts = all(x.get("target") or x.get("source") for x in tests)
    return connector.fetch_alerts(start, end, techniques=techs, hosts=hosts if all_have_hosts else None)


class ActaeonConnector(SIEMConnector):
    """Actaeon scores tests itself (detection_check); it does not hand out raw alerts."""

    def fetch_alerts(self, start: datetime, end: datetime, *, techniques: list[str] | None = None,
                     hosts: list[str] | None = None) -> list[dict[str, Any]]:
        raise SIEMError("actaeon scores purple-team runs itself: use the Purple Team page or `oniops purple`")

    def test(self) -> dict[str, Any]:
        from .actaeon_link import ActaeonLink
        return ActaeonLink(self.s).test()


def get_connector(settings: SIEMSettings) -> SIEMConnector:
    if not settings.configured:
        raise SIEMError("No SIEM configured: set integrations.siem.type in config.yaml "
                        f"(one of: {', '.join(SIEM_TYPES)}).")
    if settings.type in ("wazuh", "opensearch", "elastic"):
        return SearchIndexConnector(settings)
    if settings.type == "splunk":
        return SplunkConnector(settings)
    if settings.type == "sentinel":
        return SentinelConnector(settings)
    if settings.type == "actaeon":
        return ActaeonConnector(settings)
    return FileConnector(settings)
