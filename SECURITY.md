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

### F1 - Report links are unsigned, unauthenticated and never expire (High)

`app/models/report.py:155` builds a report link by zlib-compressing the report
JSON and base64ing it. There is no signature, no expiry and no ownership.

Three consequences, in order of how much they matter:

1. **Forgery under our name.** Anyone can build a token containing any report
   they like - any company name, a grade A, invented findings - and Posture will
   render it on its own domain as an official Posture report. That is
   impersonation of the tool, and it is the worst of the three.
2. **Decompression bomb.** `from_token` calls `zlib.decompress` on whatever the
   visitor supplies, with no size cap. A small crafted token can expand into
   hundreds of megabytes and take an instance down.
3. **No expiry, no revocation.** A link lives as long as the bytes.

Fix: sign the payload with HMAC-SHA256 from a server secret, verify before
decompressing, cap the decompressed size, and add an expiry. For accounts,
reports get a server-side id owned by a user plus an explicit share flag, so a
link can be revoked and an unshared report cannot be read at all.

**Status: open. Needs one decision - the format change kills report links
already issued (the live site's sample links and the OLFA reports).** They can be
re-issued, but that is the user's call, not mine.

### F2 - No per-caller rate limit (Medium)

The only limit is a per-host cooldown (`app/services/audit.py:82`). Nothing
limits how many different verified hosts one caller can scan, how often
`/api/targets` is called, or how many streamed scans run at once. One caller can
use the service as a free scanning engine and run up the host's bill.

Fix: a token bucket per IP and per account, a global cap on concurrent scans,
and a longer cooldown for anonymous callers than for signed-in ones.

**Status: open, to be built with the account work.**

### F3 - DNS rebinding between check and connect (Medium)

`SafeFetcher` resolves a host and validates the address, then hands the hostname
to httpx, which resolves it again for the real connection. A DNS server that
changes its answer between the two lookups (rebinding) gets past the check and
reaches private space or a cloud metadata endpoint.

Fix: connect to the exact address that was validated, keeping the hostname for
the Host header and for TLS SNI, and re-check the peer address after connecting.

**Status: open. This is the fix I would do first after F1, because it is the one
an attacker can aim at the scanner itself.**

### F4 - Accounts do not exist yet, so isolation does not either (High, by design)

Today every report is a bearer link and there is no owner. Once accounts land,
these have to be true on day one, not later:

- passwords stored with scrypt (stdlib) or argon2, never SHA-256 alone, per-user salt
- session cookies `HttpOnly; Secure; SameSite=Lax`, `__Host-` prefix, rotated on login
- CSRF token on every state-changing request
- login and signup rate limited, with no user enumeration in the error text
- every report read checks ownership server-side (no IDOR), and a share link is a
  separate, revocable grant
- password reset tokens single use, short lived, hashed at rest

**Status: planned. The tests for these paths are part of the account work, not an
afterthought.**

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
