# Posture

A website security audit tool that only scans sites whose owner has proved they control them.

Enter a domain, prove ownership with a DNS TXT record or a verification file, and get a
severity-ranked report: security headers, TLS and certificate health, cookie flags, exposed
paths and files, version disclosure and mixed content. Every finding carries evidence, a plain
language explanation and a concrete fix. The report renders as a page, prints cleanly and
downloads as a PDF.

Built by [Mohamed Abd-Elghany](https://github.com/Abd-ElghanyMohammed).

---

## Why the verification gate

A scanner that will point at any address is an abuse tool: it lets one person use someone
else's server to probe a third party. Posture refuses to scan until the requester proves control
of the domain, and the proof is cached per domain for 90 days.

Two proofs are accepted.

**DNS TXT record** (preferred)

```
_posture-challenge.example.com.  TXT  "posture-verify=<token>"
```

The token is shown in the UI after you enter the domain. A TXT record on the bare domain also
works.

**Verification file**

```
https://example.com/.well-known/posture-verify.txt
```

containing the token.

Verification is re-checked before every scan, so removing the record revokes access at the next
attempt.

### The one exception, and how it is controlled

`POSTURE_DEMO_TARGETS` lets the operator assert ownership of their own domains, so the deployed
portfolio site can show a real report without a DNS round trip. It is an explicit list set in the
environment, it is empty by default, and every report records the proof used
(`owner_config`) in its facts section. Do not put a domain in it that you do not own.

## What it checks

| Area | Checks |
| --- | --- |
| Security headers | CSP (missing, report-only, `unsafe-inline`, `unsafe-eval`, wildcard sources, missing `frame-ancestors` / `object-src`), HSTS (missing, short `max-age`, no `includeSubDomains`), X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy |
| TLS and certificate | Chain validation, expiry runway, issuer and validity window, negotiated protocol and cipher, whether TLS 1.0/1.1 are still accepted |
| Transport | Whether plain HTTP redirects to HTTPS, or serves the page in the clear |
| Cookies | `Secure`, `HttpOnly`, `SameSite`, and the `SameSite=None` without `Secure` case browsers reject |
| Exposed paths | 24 probes: `.git/HEAD`, `.git/config`, `.env` and its backups, `config.php.bak`, `wp-config.php.bak`, SQL dumps, site archives, `.svn`, `server-status`, `phpinfo()`, `.DS_Store`, `crossdomain.xml`, `web.config`, `Dockerfile`, `docker-compose.yml`, Spring `actuator/env`, `swagger.json`, admin and WordPress login pages, directory listings |
| Information disclosure | Server banner versions, `X-Powered-By`, framework headers, generator meta tags |
| Content | Mixed content in `src`/`href`/CSS `url()` and forms posting to plain HTTP |
| Housekeeping | `robots.txt` listing sensitive paths, missing `security.txt` |

Probes are content-validated, not status-code-validated: `.git/HEAD` has to start with `ref:`,
an `.env` has to contain `KEY=value` lines, an archive has to start with a ZIP or gzip magic
number. A random path is fetched first, so a catch-all 200 page cannot produce false positives.

## How the scanner stays safe

* **No private address access.** Every host is resolved before the request and the scan is
  refused unless all of its addresses are public. Loopback, RFC1918, link-local (cloud metadata),
  CGNAT, multicast and reserved ranges are blocked. Redirects are followed by hand, at most
  three, and each hop passes the same check.
* **Read-only.** GET requests only, no credentials, no cookies, no form submissions, no fuzzing.
* **Bounded.** 8 second timeouts, response bodies capped (3 MB for the audited page, 64 KB for
  probes), 6 concurrent probes.
* **Rate limited.** One live scan per host every 5 minutes; reports are cached for 30 minutes and
  served from cache inside that window.
* **Identifiable.** A `PostureAudit/1.0` user agent, so a site owner can see who knocked.

## Architecture

```
app/
├── main.py                 app factory: settings -> services -> routes
├── config.py               all settings, read from the environment
├── core/
│   ├── dns.py              public-address validation, TXT lookups over DoH
│   ├── http.py             the fetcher: redirects, caps, SSRF guard
│   └── errors.py           expected failures mapped to HTTP status codes
├── models/
│   ├── finding.py          Finding, Severity (weight drives the score), Category
│   └── report.py           Target parsing, Report aggregate, scoring and grading
├── scanners/
│   ├── base.py             the Scanner protocol and ScanContext
│   ├── registry.py         the list of scanners, in report order
│   ├── headers.py  tls.py  transport.py  cookies.py
│   ├── paths.py            probe table and content validators
│   ├── mixed_content.py  disclosure.py
├── services/
│   ├── audit.py            orchestrator: gate, cache, run scanners, persist
│   └── verification.py     challenge lifecycle, DNS and file proofs
├── storage/
│   ├── db.py               sqlite connection and schema
│   └── repositories.py     the only module that writes SQL
├── export/pdf.py           reportlab PDF
└── web/
    ├── routes/pages.py     landing page, /demo, report page, PDF
    ├── routes/api.py       JSON API
    ├── templates/          Jinja2: base, index, report
    └── static/             one stylesheet, one script, no frameworks
tests/                      unit tests for parsing, scoring and scanners
```

Adding a check means adding a scanner that implements `run(context) -> list[Finding]` and
registering it in `app/scanners/registry.py`. Nothing else changes.

## Running locally

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export POSTURE_DEMO_TARGETS="your-own-site.example"
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000. The database is created at `data/posture.db` on first start.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `POSTURE_DB_PATH` | `data/posture.db` | SQLite file |
| `POSTURE_AUTHOR_NAME` | `Mohamed Abd-Elghany` | Shown on reports and in the PDF metadata |
| `POSTURE_AUTHOR_URL` | GitHub profile | Linked from the report |
| `POSTURE_BASE_URL` | `http://127.0.0.1:8000` | Public base URL |
| `POSTURE_REPORT_CACHE_MINUTES` | `30` | Serve a cached report instead of re-scanning |
| `POSTURE_SCAN_COOLDOWN_SECONDS` | `300` | Minimum gap between live scans of one host |
| `POSTURE_VERIFICATION_DAYS` | `90` | How long a verification stays valid |
| `POSTURE_REQUEST_TIMEOUT` | `8` | Per-request timeout in seconds |
| `POSTURE_MAX_PAGE_BYTES` | `3000000` | Body cap for the audited page |
| `POSTURE_MAX_PROBE_BYTES` | `65536` | Body cap for path probes |
| `POSTURE_PROBE_CONCURRENCY` | `6` | Parallel probes |
| `POSTURE_DEMO_TARGETS` | empty | Comma-separated domains the operator owns |

## API

```
POST /api/targets          {"url": "example.com"}        -> verification instructions + token
POST /api/targets/verify   {"url": "example.com"}        -> {verified, method, attempts[]}
POST /api/audits           {"url": "example.com"}        -> {report_id, score, grade, counts}
GET  /api/reports/{id}                                    -> the full report as JSON
GET  /api/domains                                         -> verified domains
GET  /report/{id}                                         -> HTML report
GET  /report/{id}.pdf                                     -> PDF report
GET  /demo                                                -> audit of the operator's own site
GET  /healthz
```

## Deploying

The app is a single Python service with no external dependencies beyond SQLite and outbound
HTTPS, so it runs on any free Python host that allows a long-lived process.

**Render (free tier, no card)**

`render.yaml` is included. Push the repository, then in Render choose *New → Blueprint* and
point it at the repo. Set `POSTURE_DEMO_TARGETS` to your own domain to enable `/demo`.
Free instances sleep after 15 minutes of inactivity, so the first request after a quiet period
takes a few seconds. The filesystem is ephemeral: verification records and cached reports
survive restarts but not redeploys.

**Docker**

```bash
docker build -t posture .
docker run -p 7860:7860 -e POSTURE_DEMO_TARGETS=your-domain.example posture
```

`app/storage/repositories.py` is the seam for a different database. To move off SQLite, add a
Postgres implementation of `DomainRepository` and `ReportRepository` and pass it in
`app/web/deps.py`; no scanner or route changes.

## Tests

```bash
pip install pytest
python -m pytest -q
```

The tests cover target parsing, the scoring model, header and cookie evaluation, the soft-404
filter, remediation formatting and PDF generation. They do not touch the network.

## Limits

This is a passive review of what a site serves publicly. Authentication, authorization,
injection, business logic and server internals are out of scope; a clean report is a baseline,
not a penetration test. Absence of a finding means the check did not trigger, nothing more.
