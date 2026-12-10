# Build order

The order is set by one rule: nothing is worth more than the first live URL, and every feature after
that has to keep the deterministic report intact.

1. **Live deployment** - blocked on the Vercel phone verification step. The repo is ready: `api/index.py`
   exports the same FastAPI app, `vercel.json` sets 60s and bundles the templates and static files, and
   the two env vars are `POSTURE_DB_PATH=/tmp/posture.db` and
   `POSTURE_DEMO_TARGETS=abd-elghanyMohammed.github.io/agent-office/`.
2. **Branded report templates** - presets plus a custom template (logo, primary, accent, company line,
   footer line). A template is a property of the report and never touches findings or evidence.
   Presets must stay legible in black and white and safe for colour-blind readers, and the PDF must
   keep its page breaks: a template that breaks pagination is worse than no template.
3. **AI analysts** - see `docs/ai-analysts.md`. Off by default; the no-key scan stays complete.
4. **React front end** - Vite + React + Framer Motion + react-three-fiber over the same JSON API, with
   the report page left as a printable document.
5. **Ownership proof polish** - the inline proof step exists; next is a copy button that copies the
   whole TXT record in the form the popular DNS providers want.

## Rules that do not move

- No scan without proof of ownership, enforced in the service, not the UI.
- A scan with no AI keys is a complete scan, and it never looks degraded.
- Keys and internal-scan credentials live in memory for one scan and appear in no output.
- The report page is a document: printable, paginated, readable in black and white.
