# Security review of Posture itself

A tool that scans other people's sites has to hold up to the same review it runs.
This file records what was checked, what was found, what is fixed, and what is
still open. Nothing here is marked fixed until a test proves it.

Last reviewed: 10 December 2026, against `d09f001`.

## What is already sound

| Area | State | Evidence |
| --- | --- | --- |
| Response headers | Strong | `app/web/errors.py:19` sets a CSP with `default-src 'none'`, `script-src 'self'`, `frame-ancestors 'none'`, `base-uri 'none'`, `form-action 'self'`, plus `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `COOP`. HSTS is added on https in `app/main.py:59`. |
| SSRF on the scanner's own fetches | Partly sound | `app/core/http.py` allows http/https only, refuses credentials in the URL, refuses hosts that resolve into private or link-local space, follows at most three redirects by hand and re-checks each hop, caps the body size, sends no cookies or auth. |
| Scan credentials | Sound by design | A credential for an internal scan is held in memory for one request, never written to the report, the database or the PDF; the report records only `credentials_used: true`. See `app/services/credentials.py`. |
| Secrets in the repo | Sound | No `.env`, no token, no key committed. Deployment secrets live in the host's environment. |
| Ownership proof | Sound | Enforced server-side in `app/services/audit.py` before any request is made, not by hiding a button. |

## Findings

### F1 - Report links were unsigned, unauthenticated and never expired (Fixed)

`app/models/report.py` used to build a report link by zlib-compressing the report
JSON and base64ing it: no signature, no expiry, no owner. Anyone could build a
token containing any report they liked - any company name, a grade A, invented
findings - and Posture would render it on its own domain as an official report.
The same function decompressed whatever it was given with no size cap, so a
small crafted link could expand into hundreds of megabytes.

Fixed in `app/core/tokens.py`:

- every link is HMAC-SHA256 signed over the exact compressed bytes
- the signature is checked **before** anything is decompressed
- decompression is capped at 2 MB of output; past that the link is refused
- every link carries an expiry (`POSTURE_REPORT_LINK_DAYS`, default 30)
- the unsigned path is gone: there is no compatibility shim that still reads a
  legacy token, so an old-style link is simply not a Posture link

Proven end to end against a running server: a signed link returns 200; the same
link with one byte changed returns 404; a hand-built unsigned report claiming
another company returns 404. Tests in `tests/test_report_token.py` cover the
round trip, forgery, tampering, a wrong key, expiry, a decompression bomb, and an
unset key.

Deployment note: `POSTURE_SECRET` must be set on the host. Without it each
instance signs with a throwaway key and links do not travel between instances.

### F2 - No per-caller rate limit (Medium)

The only limit is a per-host cooldown (`app/services/audit.py:82`). Nothing
limits how many different verified hosts one caller can scan, how often
`/api/targets` is called, or how many streamed scans run at once. One caller can
use the service as a free scanning engine and run up the host's bill.

Fix: a token bucket per IP and per account, a global cap on concurrent scans,
and a longer cooldown for anonymous callers than for signed-in ones.

**Status: open, to be built with the account work.**

### F3 - DNS rebinding between check and connect (Fixed)

`SafeFetcher` resolved a host and validated the address, then handed the
hostname to the HTTP client, which resolved it again for the real connection. A
DNS server that changed its answer between the two lookups (rebinding) got past
the check and reached private space or a cloud metadata endpoint. The TLS
scanner had the same shape: three `socket.create_connection((host, port))` calls
resolved the name again.

Fixed:

- `app/core/http.py` connects to the address it validated, sends the hostname in
  the `Host` header, and keeps verifying the certificate against the hostname
  through `sni_hostname`. Redirect hops are pinned the same way, each with its
  own check.
- `app/scanners/tls.py` opens every socket through `_connect`, which resolves
  once, refuses a host that is not public, and connects to that address with
  `server_hostname` set to the hostname.

Proven: a full scan of example.com after the change returns the same 10 findings
and the same score as before it (64, grade D, TLS findings intact), so real
certificate validation still works through the pinned address. Tests in
`tests/test_pinning.py` cover the URL rewrite, the port and IPv6 cases, that the
TLS scanner connects to the validated address, and that a host resolving into
private space is refused before a socket is opened.

### F4 - Accounts, sessions and isolation (partly fixed)

What is built and tested now (`app/services/passwords.py`, `app/services/accounts.py`,
`app/web/routes/auth.py`, `tests/test_accounts.py`):

- passwords stored only as scrypt hashes (N=2^15, r=8, p=1), unique salt per
  password, parameters carried in the stored string and rehashed on next sign-in
  when they change
- a session token is 32 random bytes, stored only as a SHA-256 hash, with an
  expiry; signing in always mints a new token, so a token planted before sign-in
  is never the authenticated one (session fixation)
- session cookie `HttpOnly; SameSite=Lax; Secure` on https; the CSRF half is a
  separate readable cookie, checked in constant time against the header
- a wrong password and an unknown email take the same path and return the same
  message, so the form cannot be used to discover who has an account
- failed sign-ins are limited per email and per client address
- reports carry an owner; `GET /api/reports` returns only the signed-in
  account's own reports, and `owned_by()` refuses another account's id
- 13 tests cover all of the above, including that one account cannot read
  another's report list or report id

Still open, and named rather than ticked green:

- the scan POST is not yet CSRF-checked for a signed-in caller (it is read-only
  against the target site, but it spends our outbound requests under their name)
- per-account scan quota: the only limit today is per host
- email verification and password reset: both need a mailer, neither exists
- no session list or "sign out everywhere" control in the UI yet
- the failure counters are per process, so a multi-instance deployment needs a
  shared store for them
- Google sign-in is designed for in the schema (`provider`) but not implemented

### F5 - Logging of scan targets and credentials (Low)

A scan target is a customer's domain. Credentials for an internal scan must
never reach a log line. There is no structured logging yet, so nothing leaks
today; the rule has to be written into the code before there is a logger.

**Status: rule recorded here; enforced when logging is added.**

## What this review does not cover

- Dependency vulnerabilities: no lockfile audit has been run yet (`npm audit`,
  `pip-audit`).
- The host's own configuration: Vercel's platform, TLS termination, and env var
  access are the host's responsibility, not ours.
- A third-party penetration test. This is a code review by the person who wrote
  the code, which is worth less than an outside review and is described as such.
