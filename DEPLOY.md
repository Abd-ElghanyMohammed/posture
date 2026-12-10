# Deploy checklist

Two steps, both under the owner's own accounts. Nothing here costs money.

## 1. Repository

The project is a git repository with one branch and two commits.

```bash
# from the project directory, with a GitHub account that owns the repo
git remote add origin https://github.com/<owner>/posture.git
git push -u origin main
```

Name suggestion: `posture`. Public repository, so the code is visible from the portfolio.

## 2. Render (free web service, no card)

1. Sign in at https://dashboard.render.com (GitHub sign-in is enough).
2. **New → Blueprint**, pick the `posture` repository. Render reads `render.yaml`.
3. When it asks for `POSTURE_DEMO_TARGETS`, enter the domain the demo report should audit,
   for example `abd-elghanyMohammed.github.io/agent-office/`. Only put a domain you own here.
4. **Apply**. The first build takes about two minutes.
5. The service gets a URL like `https://posture-xxxx.onrender.com`. Open it, then open
   `/demo` to confirm the sample report renders and the PDF downloads.

### What the free tier means

* 512 MB RAM, 750 instance hours per month, $0.
* The instance sleeps after 15 minutes of idle time. The next request takes 30-60 seconds to
  wake. Do not use it as an uptime-sensitive service.
* The filesystem is ephemeral: `data/posture.db` survives restarts but is wiped on redeploy, so
  domain verifications and cached reports reset. `/demo` re-runs the scan on the first hit.
* Free instances are on `*.onrender.com`. A custom domain is optional and needs DNS control of
  that domain.

## 3. After it is live

* Put the service URL on the portfolio card.
* Put `<service-url>/demo` on the card as the sample report. That link always opens a fresh
  audit of the configured demo domain.
* If the demo domain is a GitHub Pages site, remember its DNS is controlled by GitHub, so the
  TXT verification route is not available for it; that is what `POSTURE_DEMO_TARGETS` is for.
  On a domain the owner controls, the normal verification flow works and no environment
  variable is needed.

## 4. Keeping it healthy

* Check `/healthz` returns `{"status":"ok"}`.
* Re-run `python -m pytest -q` after any change.
* If the instance is suspended for using up the monthly hours, it comes back the next month;
  upgrade or move hosts instead of paying for a bigger plan.
