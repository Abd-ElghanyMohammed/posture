# Two scan modes

The tool answers two different questions, and they must never be blurred:

- **External test** - what a stranger sees. No credentials, no privileged access, nothing that only the owner could do. Every check we run today belongs here.
- **Internal test** - what an authenticated user sees. Runs with a session or credential the owner supplies for that scan, and finds what an outsider cannot: authenticated-only headers, session cookie flags, admin surfaces that only appear once signed in, missing authorization on owner-only pages.

## The ownership gate comes first, always

No scan of either mode runs until the target is verified. The gate is enforced in the service layer, not the UI:

- `AuditService.run()` raises `TargetNotVerified` before it makes any network request.
- `VerificationService.is_verified()` accepts a DNS TXT record, a `/.well-known/posture-verify.txt` file, or an operator-owned demo target.
- The UI cannot bypass this. A refused scan returns 403 with the instructions to prove ownership, and nothing is fetched.

The UI presents the proof step as step one, with the exact record to add and a "check now" button, and shows the proof method used on the report itself.

## Mode on the request

`POST /api/audits` gains a `mode` field:

```json
{ "url": "https://example.com", "mode": "external" }
{ "url": "https://example.com", "mode": "internal", "credentials": { "kind": "cookie", "value": "..." } }
```

- `mode` defaults to `external`.
- `internal` without credentials is refused with 400 before any request is made. A mode is not a label the caller can set to look thorough.
- Credentials are accepted in three shapes: a raw `Cookie` header, a bearer token, or a login form (username, password, login URL) that the scanner submits once, in memory.

## What belongs to which mode

| Check | External | Internal |
| --- | --- | --- |
| TLS and certificate | yes | - |
| HTTPS redirect, HSTS | yes | - |
| Security headers on the public page | yes | - |
| Cookie flags on public responses | yes | - |
| Exposed paths and files | yes | - |
| Mixed content | yes | - |
| Server/version disclosure | yes | - |
| Headers on authenticated responses | - | yes |
| Session cookie flags after login | - | yes |
| Owner-only surfaces reachable while signed in | - | yes |
| Logout actually invalidates the session | - | yes |
| CSRF protection on state-changing forms | - | yes |

Findings carry the mode that produced them, and the report groups and labels them, so a reader never has to guess whether a gap was visible from outside or only from inside.

## Credentials: what we do with them

This is the part that has to be honest, because an audit tool that holds a login is a serious thing to run:

- Credentials are held in process memory for the duration of one scan and never written to the database, the report, the logs or the PDF.
- Evidence quoted from an authenticated response is redacted: cookie values, tokens, and any header matching `authorization`, `set-cookie`, `x-api-key` are replaced with `[redacted]` before a finding is built.
- The report states which mode ran, that credentials were used, and that they were not stored.
- The UI says this in plain words next to the internal option, before the user types anything.
- A scan started in internal mode never falls back to external silently, and never retries with credentials against a different host.

## Order of work

1. `mode` on the request, on the report, and on every finding; external is the default and behaves exactly as today.
2. Server-side refusal for internal without credentials, covered by a test that asserts no network call is made.
3. Internal scanner: authenticated fetch, header and cookie checks on the authenticated response, logout invalidation check.
4. UI: proof first, then the mode choice with the credential notice, then the report labelled by mode.
5. The same shapes in the React front end.

## One input: paste and go

The product has one field, not a wizard:

1. He pastes a URL.
2. If that target is already verified, the **external** scan starts immediately and the report appears. No button, no confirmation.
3. If it is not verified, the proof step appears in the same flow, in place of the results: the exact TXT record or file to place, a "check now" that polls, and the moment proof passes the scan starts by itself.
4. His declared stack and tools sit in the same flow, so findings are read against what he actually runs: a finding that touches something in his stack is marked and ranked against it, and one that does not is not dressed up as urgent.

Automatic never means unverified. The client may ask for an immediate scan, but the server decides: `AuditService.run()` refuses with `TargetNotVerified` before it touches the network, and the UI shows that refusal as the proof step, not as an error. The scan-start trigger is a request, the gate is the service.
