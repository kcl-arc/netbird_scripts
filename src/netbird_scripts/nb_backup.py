#!/usr/bin/env python3
"""netbird_sync.py - sync NetBird API resources into a local git repo.

Queries the NetBird management API (https://docs.netbird.io/api/guides/quickstart)
for every type of resource, writes each resource type as a JSON file into a local
git repository, and commits any changes on each run.

Authentication requires a NetBird personal access token (PAT), read from the
NETBIRD_TOKEN environment variable (or passed via --token). Requests use an
"Authorization: Token <PAT>" header; OAuth2/JWT access tokens are detected and
sent as "Bearer" instead (override with --auth-scheme).

Resource types fetched (one JSON file per type, see CORE_ENDPOINTS /
CLOUD_ENDPOINTS / SUB_RESOURCES below):
  - top-level collections: peers, groups, policies, networks, setup keys,
    DNS, services, identity providers, event streaming, audit events, ...
  - per-parent sub-resources aggregated into a single file keyed by parent id:
    network resources/routers, DNS zone records, peer jobs, user tokens
  - cloud-only integration collections (IDP, EDR, notifications, MSP, ...)

Behaviour notes:
  - Endpoints that fail (403/404 for features you don't have, self-hosted
    instances lacking cloud endpoints, etc.) are logged as warnings and the
    previous file for that resource is left untouched. The run exits non-zero
    when the token is missing or rejected (HTTP 401), every request fails,
    or a git/file operation fails.
  - Secret values (setup key values, passwords, pins, API keys, tokens, ...)
    are replaced with "[REDACTED]" by default; pass --no-redact to store raw
    values (not recommended for anything but a private repo/backup).
  - Lists are sorted recursively and keys alphabetically for stable diffs;
    expect frequent commits from volatile fields such as peer last_seen.
  - Use --exclude <name> to drop noisy resource types (e.g. --exclude peers
    --exclude audit_events).

Usage:
  NETBIRD_TOKEN=... ./netbird_sync.py [--repo ./netbird-state] [options]
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_API_URL = "https://api.netbird.io"
DEFAULT_REPO_DIR = "netbird-state"
DEFAULT_TIMEOUT = 30
MAX_RETRIES = 5

# Top-level resource collections: file name -> path relative to the /api base.
CORE_ENDPOINTS: dict[str, str] = {
    "accounts": "/accounts",
    "users": "/users",
    "peers": "/peers",
    "setup_keys": "/setup-keys",
    "groups": "/groups",
    "policies": "/policies",
    "posture_checks": "/posture-checks",
    "routes": "/routes",  # deprecated in favor of networks
    "networks": "/networks",
    "nameservers": "/dns/nameservers",
    "dns_settings": "/dns/settings",
    "dns_zones": "/dns/zones",
    "proxy_clusters": "/reverse-proxies/clusters",
    "proxy_domains": "/reverse-proxies/domains",
    "services": "/reverse-proxies/services",
    "geo_countries": "/locations/countries",
    "identity_providers": "/identity-providers",
    "event_streaming": "/event-streaming",
    "instance": "/instance",
    "audit_events": "/events/audit",
}

# Cloud-only / optional integration collections; failures are warnings only.
CLOUD_ENDPOINTS: dict[str, str] = {
    "notification_channels": "/integrations/notifications/channels",
    "google_idp_integrations": "/integrations/google-idp",
    "azure_idp_integrations": "/integrations/azure-idp",
    "okta_scim_idp_integrations": "/integrations/okta-scim-idp",
    "scim_idp_integrations": "/integrations/scim-idp",
    "edr_intune_integrations": "/integrations/edr/intune",
    "edr_sentinelone_integrations": "/integrations/edr/sentinelone",
    "edr_falcon_integrations": "/integrations/edr/falcon",
    "edr_fleetdm_integrations": "/integrations/edr/fleetdm",
    "edr_huntress_integrations": "/integrations/edr/huntress",
    "agent_network_settings": "/agent-network/settings",
    "agent_network_providers": "/agent-network/providers",
    "agent_network_policies": "/agent-network/policies",
    "agent_network_guardrails": "/agent-network/guardrails",
    "agent_network_budget_rules": "/agent-network/budget-rules",
    "msp_tenants": "/integrations/msp/tenants",
}

# Sub-resources: fetched once per item of the parent collection and aggregated
# into a single JSON file as {"<parent id>": [items, ...]}.
# (file name, path template relative to /api base, parent resource name)
SUB_RESOURCES: list[tuple[str, str, str]] = [
    ("network_resources", "/networks/{}/resources", "networks"),
    ("network_routers", "/networks/{}/routers", "networks"),
    ("dns_zone_records", "/dns/zones/{}/records", "dns_zones"),
    ("peer_jobs", "/peers/{}/jobs", "peers"),
    ("user_tokens", "/users/{}/tokens", "users"),
]

REDACTED = "[REDACTED]"
# Dict keys (case-insensitive, non-alphanumerics stripped) whose values are
# secrets. "value" is additionally redacted inside objects that also have a
# "header" key (reverse-proxy header authentication).
SENSITIVE_KEYS = {
    "key",
    "password",
    "pin",
    "secret",
    "clientsecret",
    "token",
    "accesstoken",
    "apikey",
    "apisecret",
    "privatekey",
    "sharedkey",
}
JWT_RE = re.compile(r"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$")


class SyncError(Exception):
    """Fatal error aborting the sync."""


class UnauthorizedError(SyncError):
    """HTTP 401: the API token is missing or invalid."""


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def now_utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_api_url(url: str) -> str:
    """Return the API base URL ending with /api and no trailing slash."""
    url = url.rstrip("/")
    if not urllib.parse.urlparse(url).scheme:
        url = "https://" + url
    if url.endswith("/api"):
        return url
    return url + "/api"


class NetBirdClient:
    def __init__(self, base: str, token: str, auth_scheme: str | None,
                 timeout: int, insecure: bool, verbose: bool):
        self.base = normalize_api_url(base)
        self.token = token
        self.timeout = timeout
        self.verbose = verbose
        # PATs use "Token", OAuth2/JWT access tokens use "Bearer".
        self.scheme = auth_scheme or ("Bearer" if JWT_RE.match(token) else "Token")
        self.opener = urllib.request.build_opener()
        if insecure:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self.opener.add_handler(urllib.request.HTTPSHandler(context=ctx))

    def get(self, path: str) -> object:
        """GET base + path with retries on 429/5xx, return parsed JSON."""
        url = f"{self.base}/{path.lstrip('/')}"
        headers = {
            "Accept": "application/json",
            "Authorization": f"{self.scheme} {self.token}",
        }
        for attempt in range(1, MAX_RETRIES + 2):
            req = urllib.request.Request(url, headers=headers, method="GET")
            try:
                with self.opener.open(req, timeout=self.timeout) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as e:
                detail = ""
                try:
                    detail = e.read(1024).decode("utf-8", "replace").strip()
                except Exception:
                    pass
                if e.code == 401:
                    raise UnauthorizedError(
                        f"HTTP 401 from GET {url}: token rejected; "
                        f"check NETBIRD_TOKEN") from e
                if e.code in (429, 500, 502, 503, 504) and attempt <= MAX_RETRIES:
                    retry_after = (e.headers or {}).get("Retry-After") or ""
                    wait = float(retry_after) if retry_after.isdigit() else min(2 ** attempt, 60)
                    log(f"warning: HTTP {e.code} from {url}, retrying in {wait:.0f}s "
                        f"(attempt {attempt}/{MAX_RETRIES})")
                    time.sleep(wait)
                    continue
                raise SyncError(f"HTTP {e.code} from GET {url}: {detail or e.reason}") from e
            except (urllib.error.URLError, TimeoutError,
                    json.JSONDecodeError, UnicodeDecodeError) as e:
                if attempt <= MAX_RETRIES:
                    wait = min(2 ** attempt, 60)
                    log(f"warning: {e} for {url}, retrying in {wait:.0f}s "
                        f"(attempt {attempt}/{MAX_RETRIES})")
                    time.sleep(wait)
                    continue
                raise SyncError(f"GET {url} failed after {MAX_RETRIES} retries: {e}") from e
        raise SyncError(f"GET {url}: exhausted retries")  # unreachable


def redact(obj: object) -> object:
    """Recursively replace secret values with a constant marker."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(v, (str, int, float)) and not isinstance(v, bool):
                norm = re.sub(r"[^a-z0-9]", "", str(k).lower())
                # "value" is only sensitive inside header-auth style objects.
                if norm in SENSITIVE_KEYS or (norm == "value" and "header" in obj):
                    out[k] = REDACTED
                    continue
            out[k] = redact(v)
        return out
    if isinstance(obj, list):
        return [redact(item) for item in obj]
    return obj


def sort_recursively(obj: object) -> object:
    """Sort lists for deterministic diffs; dict key order handled by dumps."""
    if isinstance(obj, dict):
        return {k: sort_recursively(v) for k, v in obj.items()}
    if isinstance(obj, list):
        items = [sort_recursively(i) for i in obj]

        def sort_key(item: object) -> str:
            if isinstance(item, dict):
                ident = str(item.get("id") or item.get("name") or "")
                return f"{ident}\x00{json.dumps(item, sort_keys=True, default=str)}"
            return f"\x00{json.dumps(item, sort_keys=True, default=str)}"

        try:
            return sorted(items, key=sort_key)
        except TypeError:
            return items
    return obj


def serialize(data: object) -> str:
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False,
                      default=str) + "\n"


def run_git(repo: str, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise SyncError(f"git {' '.join(args)} failed (exit {proc.returncode}): "
                        f"{proc.stderr.strip()}")
    return proc


def ensure_repo(repo_dir: str) -> None:
    os.makedirs(repo_dir, exist_ok=True)
    proc = run_git(repo_dir, "rev-parse", "--is-inside-work-tree", check=False)
    if proc.returncode != 0 or proc.stdout.strip() != "true":
        run_git(repo_dir, "init")
        log(f"initialized git repository at {repo_dir}")


def git_identity_args(repo_dir: str) -> list[str]:
    proc = run_git(repo_dir, "config", "user.email", check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        return ["-c", "user.name=netbird-sync", "-c", "user.email=netbird-sync@localhost"]
    return []


def fetch_all(client: NetBirdClient,
              exclusions: set[str], skip_cloud: bool, skip_sub_resources: bool) -> dict[str, object]:
    """Fetch every enabled resource; return {file name: data}."""
    results: dict[str, object] = {}
    succeeded = 0

    endpoints: list[tuple[str, str, str]] = [
        (name, path, "core") for name, path in CORE_ENDPOINTS.items()
    ] + [
        (name, path, "cloud") for name, path in CLOUD_ENDPOINTS.items() if not skip_cloud
    ]

    core_failures: list[str] = []
    for name, path, kind in endpoints:
        if name in exclusions:
            continue
        try:
            results[name] = client.get(path)
            succeeded += 1
            if client.verbose:
                log(f"fetched {name} ({kind}) ok")
        except UnauthorizedError:
            raise
        except SyncError as e:
            if kind == "core":
                core_failures.append(name)
                log(f"error: {name}: {e}")
            else:
                log(f"warning: skipping {name} (cloud-only or unavailable): {e}")

    for name, template, parent_name in SUB_RESOURCES:
        if name in exclusions or skip_sub_resources:
            continue
        parent = results.get(parent_name)
        if not isinstance(parent, list):
            if client.verbose:
                log(f"skipping {name}: parent {parent_name} not available")
            continue
        ids = [p.get("id") for p in parent if isinstance(p, dict) and p.get("id")]
        aggregate: dict[str, object] = {}
        for pid in ids:
            try:
                aggregate[pid] = client.get(template.format(pid))
                succeeded += 1
            except UnauthorizedError:
                raise
            except SyncError as e:
                log(f"warning: {name} for {parent_name} id {pid}: {e}")
        if aggregate:
            results[name] = aggregate
            if client.verbose:
                log(f"fetched {name} for {len(aggregate)} {parent_name}(s)")

    if not succeeded:
        raise SyncError("every API request failed; check NETBIRD_TOKEN, "
                        "--api-url and network connectivity")
    if core_failures:
        log(f"warning: {len(core_failures)} core endpoint(s) failed: "
            + ", ".join(sorted(core_failures)))
    return results


def write_files(results: dict[str, object], repo_dir: str,
                dry_run: bool) -> tuple[list[str], list[str]]:
    """Write resource JSON files; return (changed, unchanged) resource names."""
    changed, unchanged = [], []
    for name, data in results.items():
        content = serialize(sort_recursively(data))
        path = os.path.join(repo_dir, f"{name}.json")
        existing = None
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                existing = fh.read()
        if existing == content:
            unchanged.append(name)
            continue
        if dry_run:
            log(f"dry run: {'would add' if existing is None else 'would update'} {name}.json")
        else:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(content)
            log(f"{'wrote' if existing is None else 'updated'} {name}.json")
        changed.append(name)
    return changed, unchanged


def commit(repo_dir: str) -> str | None:
    """Stage and commit everything; return short commit hash or None."""
    run_git(repo_dir, "add", "-A")
    status = run_git(repo_dir, "status", "--porcelain")
    lines = [ln for ln in status.stdout.splitlines() if ln.strip()]
    if not lines:
        log("no changes to commit")
        return None
    summary = "\n".join(ln.replace('"', "'") for ln in lines)
    message = (f"netbird-sync: update {len(lines)} file(s) at {now_utc()}\n\n"
               f"{summary}\n")
    identity = git_identity_args(repo_dir)
    proc = run_git(repo_dir, *identity, "commit", "-m", message, check=False)
    if proc.returncode != 0:
        # GPG signing often fails in unattended contexts; retry unsigned.
        log("warning: git commit failed, retrying without GPG signing "
            f"({proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else 'unknown error'})")
        run_git(repo_dir, *identity, "commit", "--no-gpg-sign", "-m", message)
    head = run_git(repo_dir, "rev-parse", "--short", "HEAD").stdout.strip()
    log(f"committed {len(lines)} file(s) as {head}")
    return head


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Sync NetBird API resources into a local git repo, "
                    "one JSON file per resource type.")
    parser.add_argument("--token", help="NetBird PAT (else NETBIRD_TOKEN env var)")
    parser.add_argument("--api-url",
                        default=os.environ.get("NETBIRD_API_URL", DEFAULT_API_URL),
                        help="API host, e.g. https://api.netbird.io or "
                             "https://netbird.example.com (default: %(default)s; "
                             "env NETBIRD_API_URL)")
    parser.add_argument("--auth-scheme", choices=["Token", "Bearer"], default=None,
                        help="Authorization scheme; default: Token for PATs, "
                             "Bearer for JWTs")
    parser.add_argument("--repo",
                        default=os.environ.get("NETBIRD_REPO", DEFAULT_REPO_DIR),
                        help=f"git repo/working directory to sync into "
                             f"(default: {DEFAULT_REPO_DIR}; env NETBIRD_REPO)")
    parser.add_argument("--exclude", action="append", default=[], metavar="NAME",
                        help="resource name(s) to skip, repeatable "
                             "(e.g. --exclude peers)")
    parser.add_argument("--skip-cloud", action="store_true",
                        help="skip cloud-only integration endpoints")
    parser.add_argument("--skip-sub-resources", action="store_true",
                        help="skip per-parent sub-resources (network resources, "
                             "zone records, peer jobs, user tokens)")
    parser.add_argument("--no-redact", action="store_true",
                        help="store raw secret values instead of [REDACTED]")
    parser.add_argument("--insecure", action="store_true",
                        help="skip TLS certificate verification "
                             "(for self-signed certs on self-hosted instances)")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT,
                        help="per-request timeout in seconds (default: %(default)s)")
    parser.add_argument("--dry-run", action="store_true",
                        help="fetch and report changes without writing files "
                             "or committing")
    parser.add_argument("-v", "--verbose", action="store_true", help="chatty logging")
    opts = parser.parse_args()

    token = opts.token or os.environ.get("NETBIRD_TOKEN")
    if not token:
        log("error: no API token; set NETBIRD_TOKEN or pass --token")
        return 1

    try:
        client = NetBirdClient(opts.api_url, token, opts.auth_scheme,
                               opts.timeout, opts.insecure, opts.verbose)
        results = fetch_all(client, set(opts.exclude),
                            opts.skip_cloud, opts.skip_sub_resources)
        if not opts.no_redact:
            results = {name: redact(data) for name, data in results.items()}
            if "setup_keys" in results:
                log("note: setup key secret values are stored as [REDACTED]; "
                    "use --no-redact to store raw keys (not recommended)")

        if opts.dry_run:
            changed, _ = write_files(results, opts.repo, dry_run=True)
            log(f"dry run complete: {len(changed)} file(s) would change"
                + (f" ({', '.join(sorted(changed))})" if changed else ""))
            return 0

        ensure_repo(opts.repo)
        changed, unchanged = write_files(results, opts.repo, dry_run=False)
        if not changed:
            log("all fetched resources match committed state")
        commit(opts.repo)
    except SyncError as e:
        log(f"error: {e}")
        return 1
    except OSError as e:
        log(f"error: filesystem/IO failure: {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
