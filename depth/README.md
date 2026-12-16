# depth/ — access-control testing harness

Turns a recon endpoint map + two accounts into a prioritized access-control
report. This is the depth engine: run it on a **shortlist** of interesting
endpoints, not a 10k-URL dump. The canonical feed is
`exports/authz_endpoints.txt` from `severity_recon.sh` (object-bearing +
authenticated-crawl endpoints, pre-filtered); `interesting_api.txt` /
`burp_endpoints.txt` from `full.sh` also work.

Tip: run `severity_recon.sh` with `AUTH_HEADER="Cookie: ..."` set to the
baseline account, so `authz_endpoints.txt` includes the logged-in surface —
that's exactly what this harness needs to compare across identities.

Authorized testing only. Point it at scope you are permitted to test.

## Setup

```bash
cp identities.example.json identities.json   # gitignored
# paste real session cookies / bearer tokens for accountA + accountB
```

- Exactly one identity must have `"baseline": true` — that's the account whose
  objects/IDs appear in the endpoint URLs. Everyone else is compared to it.
- Add an `unauth` identity with empty headers to catch endpoints that should
  require auth but don't.

## Run

```bash
python3 authz-matrix.py \
  -e ../recon_TARGET_.../exports/authz_endpoints.txt \
  -i identities.json \
  -b https://api.target.com \
  --rate 5 --concurrency 4 \
  -H "X-Synack: lp" \
  -o authz_out
```

Endpoint file lines may be `GET /path`, `/path`, or a full URL. Relative paths
need `-b/--base`.

## Verdicts

Each non-baseline identity's response is compared to the baseline's:

| Verdict | Meaning | Action |
|---|---|---|
| **BYPASS** | same status + ~same body as baseline | likely broken authz — **verify by hand, then report** |
| **AMBIGUOUS** | 2xx but a *different* body | probably per-user data — classic BOLA tell, inspect manually |
| **ENFORCED** | denied (401/403, 302→login) | access control worked |
| **ERROR** | request failed | ignore / retry |

Outputs in `authz_out/`: `findings.txt` (BYPASS first), `matrix.csv`, `results.json`.

## Safety

- Read-only by default: only GET/HEAD/OPTIONS are sent. Non-safe methods need
  `--allow-unsafe` and are never sent otherwise.
- Redirects are **not** followed (a 302 to /login is the signal authz worked).
- Rate-limited and low-concurrency by default — tune to the program's rules.

## Where this fits vs Burp/Caido

This is for **triage at scale** and a clean report. For live object-level BOLA
(capturing account A's real traffic and replaying it as B request-by-request),
drive the app in Burp with **Autorize** or Caido's auth-diff workflow — those
sit in your proxy and swap sessions on every request automatically. Use this
harness to find *where* to point them.
