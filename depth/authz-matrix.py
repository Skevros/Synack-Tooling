#!/usr/bin/env python3
"""
authz-matrix.py — differential access-control / BOLA harness for authorized testing.

Given a list of endpoints and two or more authenticated identities, replays every
endpoint as every identity and compares each response to a chosen baseline
identity. The baseline is the identity the requests "belong to" (e.g. the account
whose objects/IDs appear in the URLs). For each other identity the verdict is:

  BYPASS    other identity got the same status AND ~same body as baseline
            -> access control likely broken (they saw the baseline's content)
  AMBIGUOUS other identity got 2xx but a DIFFERENT body
            -> probably per-user data; needs manual eyes (classic BOLA tell)
  ENFORCED  other identity was denied (401/403, or 3xx to a login/auth path,
            or a clearly different error body)
  ERROR     request failed (timeout / connection) — not a verdict

Design notes for Synack / scoped engagements:
  * Read-only by default. Only GET/HEAD/OPTIONS are sent unless --allow-unsafe.
  * Redirects are NOT followed — a 302 to /login is the signal that authz worked.
  * Rate limited and low-concurrency by default; tune to the program's RoE.
  * Works on a SHORTLIST of endpoints (depth), not a 10k-URL dump (breadth).
  * Secrets (cookies/tokens) live in an identities JSON you keep OUT of git.

This tool only sends requests to hosts you point it at. Only point it at targets
you are authorized to test.
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
MAX_BODY = 2 * 1024 * 1024  # cap body read at 2 MiB
LOGIN_HINTS = ("login", "signin", "sign-in", "auth", "sso", "logon", "session/new")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Capture 3xx instead of following it — a redirect to login means authz fired."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener(timeout, insecure):
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return urllib.request.build_opener(
        _NoRedirect(), urllib.request.HTTPSHandler(context=ctx)
    )


class RateLimiter:
    """Simple global min-interval limiter shared across worker threads."""

    def __init__(self, rate_per_sec):
        self.min_interval = 1.0 / rate_per_sec if rate_per_sec > 0 else 0.0
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self):
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            sleep_for = self._next - now
            if sleep_for > 0:
                time.sleep(sleep_for)
                now = time.monotonic()
            self._next = now + self.min_interval


@dataclass
class Identity:
    name: str
    headers: dict = field(default_factory=dict)
    baseline: bool = False


@dataclass
class Probe:
    status: int | None = None
    length: int = 0
    body_hash: str = ""
    ctype: str = ""
    location: str = ""
    error: str = ""


def load_identities(path):
    with open(path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    ids = []
    for item in raw:
        ids.append(
            Identity(
                name=item["name"],
                headers=item.get("headers", {}) or {},
                baseline=bool(item.get("baseline", False)),
            )
        )
    if not ids:
        sys.exit("[!] identities file has no entries")
    baselines = [i for i in ids if i.baseline]
    if len(baselines) != 1:
        sys.exit("[!] exactly one identity must have \"baseline\": true")
    return ids


def load_endpoints(path, base):
    """Each line: 'METHOD URL', 'METHOD /path', 'URL', or '/path'. '#' comments ok."""
    out = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if parts[0].isupper() and parts[0].isalpha() and len(parts) == 2:
                method, target = parts[0], parts[1].strip()
            else:
                method, target = "GET", line
            if target.startswith(("http://", "https://")):
                url = target
            else:
                if not base:
                    sys.exit(f"[!] relative endpoint '{target}' needs --base")
                url = urljoin(base.rstrip("/") + "/", target.lstrip("/"))
            out.append((method.upper(), url))
    # de-dup, keep order
    seen, uniq = set(), []
    for m, u in out:
        if (m, u) not in seen:
            seen.add((m, u))
            uniq.append((m, u))
    return uniq


def send(opener, method, url, headers, extra_headers, timeout):
    merged = dict(extra_headers)
    merged.update(headers)
    req = urllib.request.Request(url, method=method, headers=merged)
    p = Probe()
    try:
        resp = opener.open(req, timeout=timeout)
        body = resp.read(MAX_BODY)
        p.status = resp.status
        p.length = len(body)
        p.body_hash = hashlib.sha1(body).hexdigest()
        p.ctype = resp.headers.get("Content-Type", "").split(";")[0].strip()
        p.location = resp.headers.get("Location", "")
    except urllib.error.HTTPError as e:
        body = b""
        try:
            body = e.read(MAX_BODY)
        except Exception:
            pass
        p.status = e.code
        p.length = len(body)
        p.body_hash = hashlib.sha1(body).hexdigest()
        p.ctype = e.headers.get("Content-Type", "").split(";")[0].strip() if e.headers else ""
        p.location = e.headers.get("Location", "") if e.headers else ""
    except Exception as e:  # noqa: BLE001 - timeouts, conn resets, bad TLS, etc.
        p.error = type(e).__name__
    return p


def is_2xx(s):
    return s is not None and 200 <= s < 300


def redirects_to_login(p):
    if p.status is None or not (300 <= p.status < 400):
        return False
    loc = p.location.lower()
    return any(h in loc for h in LOGIN_HINTS)


def verdict(base: Probe, other: Probe, len_tol):
    if other.error:
        return "ERROR"
    # denial signals
    if other.status in (401, 403):
        return "ENFORCED"
    if redirects_to_login(other):
        return "ENFORCED"
    if is_2xx(base.status) and is_2xx(other.status):
        if other.body_hash == base.body_hash:
            return "BYPASS"
        denom = max(base.length, 1)
        if abs(other.length - base.length) / denom <= len_tol:
            return "BYPASS"
        return "AMBIGUOUS"
    # baseline itself wasn't 2xx -> nothing to compare meaningfully
    if is_2xx(other.status):
        return "AMBIGUOUS"
    return "ENFORCED"


def main():
    ap = argparse.ArgumentParser(
        description="Differential access-control / BOLA harness (authorized testing only).",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    ap.add_argument("-e", "--endpoints", required=True, help="endpoint list file")
    ap.add_argument("-i", "--identities", required=True, help="identities JSON file")
    ap.add_argument("-b", "--base", default="", help="base URL for relative endpoints")
    ap.add_argument("-o", "--outdir", default="authz_out", help="output directory")
    ap.add_argument("--rate", type=float, default=5.0, help="max requests/sec (global)")
    ap.add_argument("--concurrency", type=int, default=4, help="worker threads")
    ap.add_argument("--timeout", type=float, default=12.0, help="per-request timeout (s)")
    ap.add_argument("--len-tol", type=float, default=0.05,
                    help="body-length tolerance for BYPASS (fraction)")
    ap.add_argument("-H", "--header", action="append", default=[],
                    help="extra header applied to ALL identities, 'Name: value' (repeatable)")
    ap.add_argument("--allow-unsafe", action="store_true",
                    help="permit non-GET/HEAD/OPTIONS methods (state-changing!)")
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification")
    args = ap.parse_args()

    extra_headers = {}
    for h in args.header:
        if ":" not in h:
            sys.exit(f"[!] bad --header '{h}', expected 'Name: value'")
        k, v = h.split(":", 1)
        extra_headers[k.strip()] = v.strip()

    identities = load_identities(args.identities)
    endpoints = load_endpoints(args.endpoints, args.base)
    baseline = next(i for i in identities if i.baseline)
    others = [i for i in identities if not i.baseline]

    unsafe = [m for m, _ in endpoints if m not in SAFE_METHODS]
    if unsafe and not args.allow_unsafe:
        sys.exit(f"[!] {len(unsafe)} non-safe requests present (e.g. {unsafe[0]}). "
                 "Re-run with --allow-unsafe only if you intend to send them.")

    os.makedirs(args.outdir, exist_ok=True)
    limiter = RateLimiter(args.rate)
    opener = _opener(args.timeout, args.insecure)

    total = len(endpoints) * len(identities)
    print(f"[*] {len(endpoints)} endpoints x {len(identities)} identities "
          f"= {total} requests, baseline='{baseline.name}', "
          f"rate={args.rate}/s, conc={args.concurrency}")

    results = {}  # (method,url) -> {ident_name: Probe}
    rlock = threading.Lock()
    done = [0]

    def work(method, url, ident):
        limiter.wait()
        p = send(opener, method, url, ident.headers, extra_headers, args.timeout)
        with rlock:
            results.setdefault((method, url), {})[ident.name] = p
            done[0] += 1
            if done[0] % 20 == 0 or done[0] == total:
                print(f"\r[*] {done[0]}/{total}", end="", file=sys.stderr, flush=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        futs = []
        for method, url in endpoints:
            for ident in identities:
                futs.append(ex.submit(work, method, url, ident))
        concurrent.futures.wait(futs)
    print("", file=sys.stderr)

    # ---- analysis / outputs ----
    findings = []  # dict rows for other-identity verdicts
    rows_json = []
    for (method, url), probes in results.items():
        base_p = probes.get(baseline.name, Probe())
        entry = {
            "method": method,
            "url": url,
            "baseline": {
                "status": base_p.status, "len": base_p.length,
                "ctype": base_p.ctype, "error": base_p.error,
            },
            "others": {},
        }
        for ident in others:
            op = probes.get(ident.name, Probe())
            v = verdict(base_p, op, args.len_tol)
            entry["others"][ident.name] = {
                "status": op.status, "len": op.length, "ctype": op.ctype,
                "location": op.location, "error": op.error, "verdict": v,
            }
            if v in ("BYPASS", "AMBIGUOUS"):
                findings.append({
                    "verdict": v, "identity": ident.name, "method": method,
                    "url": url, "baseline_status": base_p.status,
                    "baseline_len": base_p.length, "other_status": op.status,
                    "other_len": op.length,
                })
        rows_json.append(entry)

    # results.json
    with open(os.path.join(args.outdir, "results.json"), "w", encoding="utf-8") as fh:
        json.dump(rows_json, fh, indent=2)

    # matrix.csv
    import csv
    csv_path = os.path.join(args.outdir, "matrix.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        header = ["method", "url", f"{baseline.name}_status", f"{baseline.name}_len"]
        for ident in others:
            header += [f"{ident.name}_status", f"{ident.name}_len", f"{ident.name}_verdict"]
        w.writerow(header)
        for (method, url), probes in results.items():
            bp = probes.get(baseline.name, Probe())
            row = [method, url, bp.status, bp.length]
            for ident in others:
                op = probes.get(ident.name, Probe())
                row += [op.status, op.length, verdict(bp, op, args.len_tol)]
            w.writerow(row)

    # findings.txt — BYPASS first, then AMBIGUOUS
    order = {"BYPASS": 0, "AMBIGUOUS": 1}
    findings.sort(key=lambda f: (order[f["verdict"]], f["url"]))
    fpath = os.path.join(args.outdir, "findings.txt")
    with open(fpath, "w", encoding="utf-8") as fh:
        for f in findings:
            fh.write(f"[{f['verdict']:9}] {f['identity']:10} {f['method']:6} {f['url']}  "
                     f"(base {f['baseline_status']}/{f['baseline_len']}  "
                     f"-> {f['other_status']}/{f['other_len']})\n")

    n_bypass = sum(1 for f in findings if f["verdict"] == "BYPASS")
    n_amb = sum(1 for f in findings if f["verdict"] == "AMBIGUOUS")
    print(f"[+] done. BYPASS={n_bypass}  AMBIGUOUS={n_amb}  "
          f"(total pairs analyzed={len(others) * len(endpoints)})")
    print(f"[+] outputs in {args.outdir}/ : results.json  matrix.csv  findings.txt")
    if n_bypass:
        print(f"[!] {n_bypass} likely access-control bypasses — verify by hand before reporting.")


if __name__ == "__main__":
    main()
