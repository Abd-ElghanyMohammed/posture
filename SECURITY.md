# Security model

Posture is a scanner, so its own behaviour is the thing worth reviewing.

## Who can scan what

A scan requires a completed ownership proof for the exact host, cached for 90 days:

1. **DNS TXT** at `_posture-challenge.<host>` or `<host>` containing `posture-verify=<token>`
2. **File** at `https://<host>/.well-known/posture-verify.txt` containing the token

The token is 24 random bytes, generated per host on first request. Verification is re-evaluated
before every scan, so removing the record revokes access at the next attempt.

`POSTURE_DEMO_TARGETS` is the only bypass. It is an operator-set list of domains the operator
owns, empty by default, and every report records which proof was used.

## What a scan does to the target

* GET requests only. No POST, no credentials, no cookies, no uploads, no fuzzing, no injection
  attempts.
* 1 page fetch, 1 plain-HTTP probe, 1 soft-404 baseline, 24 path probes, `robots.txt`,
  `security.txt`, and 3 TLS handshakes. About 30 requests per scan.
* One scan per host per 5 minutes, cached reports for 30 minutes. No crawl, no spidering.
* `PostureAudit/1.0` user agent with a contact route through the report page.

## SSRF containment

The fetcher resolves every hostname immediately before connecting and refuses the request unless
**all** returned addresses are public. Blocked ranges: `0.0.0.0/8`, `10/8`, `100.64/10`, `127/8`,
`169.254/16` (cloud metadata), `172.16/12`, `192.168/16`, `192.0.0/24`, `192.0.2/24`,
`198.18/15`, `198.51.100/24`, `203.0.113/24`, `224/4`, `240/4`, `::1`, `fc00::/7`, `fe80::/10`,
`ff00::/8`. IPv4-mapped IPv6 addresses are unwrapped before the check.

Redirects are not followed by the HTTP client. Each hop is re-resolved and re-checked, limited to
three hops, and same-host only for the audited page.

**Known limitation:** the check is time-of-check to time-of-use. A hostile DNS server that
changes its answer between the resolution and the connection could reach an address that was
not in the first answer. Pinning the resolved IP in the connection would close that gap; it is
not implemented here because the tool only scans owner-verified domains. If you deploy this for
a wider audience, add IP pinning first.

## Report integrity

Reports are stored in SQLite and served by id. Report ids are 12 random characters, so a report
is not enumerable. They are not access controlled: anyone with the link can read a report,
which is intentional (a client needs to receive it) but worth knowing before you scan a site
whose findings you consider private.

## The app itself

The service sends CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy,
Permissions-Policy and Cross-Origin-Opener-Policy on its own responses, and its CSP has no
`unsafe-inline`: no inline scripts, no inline styles, no third-party assets.

## Reporting a problem

Open an issue at https://github.com/Abd-ElghanyMohammed or contact the author directly.
