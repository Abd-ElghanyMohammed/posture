import { lazy, Suspense, useEffect, useMemo, useState } from 'react'
import { AnimatePresence, motion, useReducedMotion } from 'framer-motion'
import AuthPanel, { type Account } from './AuthPanel'

const Scene = lazy(() => import('./Scene'))

type Phase = 'idle' | 'scanning' | 'done'
type Item = { id: string; title: string; severity: string; category: string }
type Audit = {
  report_url: string
  pdf_url: string
  score: number
  grade: string
  counts: Record<string, number>
  items?: Item[]
  findings: number
  mode: string
}
type Proof = { dns?: { name?: string; value?: string }; host?: string }

const CHECKS = ['Security headers', 'TLS and certificate', 'Cookie flags', 'Exposed paths', 'Version disclosure', 'Mixed content']

// Each row of "What it checks" is backed by the scanners that produce it, so the
// tick on the page is the scanner actually finishing, not a timer pretending to.
const CHECK_ROWS: { label: string; scanners: string[] }[] = [
  { label: 'TLS and certificate', scanners: ['tls', 'transport'] },
  { label: 'Security headers', scanners: ['headers'] },
  { label: 'Cookie flags', scanners: ['cookies'] },
  { label: 'Exposed paths', scanners: ['paths'] },
  { label: 'Mixed content', scanners: ['mixed_content'] },
  { label: 'Version disclosure', scanners: ['disclosure'] },
]
const ORDER = ['critical', 'high', 'medium', 'low', 'info']

function useCountUp(target: number, run: boolean) {
  const [value, setValue] = useState(0)
  useEffect(() => {
    if (!run) return
    let frame = 0
    const start = performance.now()
    const tick = (now: number) => {
      const progress = Math.min((now - start) / 900, 1)
      setValue(Math.round(target * (1 - Math.pow(1 - progress, 3))))
      if (progress < 1) frame = requestAnimationFrame(tick)
    }
    frame = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(frame)
  }, [target, run])
  return value
}

export default function App() {
  const reduce = useReducedMotion() ?? false
  // One easing for the whole page, so the entrance reads as one gesture.
  const ease = [0.16, 1, 0.3, 1] as const
  const container = { hidden: {}, show: { transition: { staggerChildren: reduce ? 0 : 0.085, delayChildren: reduce ? 0 : 0.06 } } }
  const item = reduce
    ? { hidden: { opacity: 1 }, show: { opacity: 1 } }
    : { hidden: { opacity: 0, y: 16 }, show: { opacity: 1, y: 0, transition: { duration: 0.62, ease } } }
  const [url, setUrl] = useState('')
  const [user, setUser] = useState<Account | null>(null)
  const [authOpen, setAuthOpen] = useState(false)
  const [pending, setPending] = useState('')
  const [phase, setPhase] = useState<Phase>('idle')
  const [done, setDone] = useState<string[]>([])
  const [audit, setAudit] = useState<Audit | null>(null)
  const [proof, setProof] = useState<Proof | null>(null)
  const [message, setMessage] = useState('')
  const [open, setOpen] = useState<string | null>(null)

  const score = useCountUp(audit?.score ?? 0, phase === 'done')

  useEffect(() => {
    let alive = true
    fetch('/api/auth/me')
      .then((response) => (response.ok ? response.json() : { user: null }))
      .then((data) => {
        if (alive) setUser((data?.user as Account) ?? null)
      })
      .catch(() => undefined)
    return () => {
      alive = false
    }
  }, [])

  const ranked = useMemo(() => {
    const items = audit?.items ?? []
    return [...items].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity))
  }, [audit])

  useEffect(() => {
    if (phase === 'done' && ranked.length) setOpen(ranked[0].id)
  }, [phase, ranked])

  async function post(path: string, body: unknown) {
    const response = await fetch(path, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    })
    const data = await response.json().catch(() => ({}))
    return { ok: response.ok, status: response.status, data }
  }

  async function stream(target: string): Promise<Audit | null> {
    // Server-sent events: one event per scanner as it finishes. Returns null
    // when streaming is not available (or the run failed), so the caller can
    // fall back to the plain request and its ordinary error handling.
    try {
      const response = await fetch(`/api/audits/stream?url=${encodeURIComponent(target)}`)
      if (!response.ok || !response.body) return null
      const reader = response.body.getReader()
      const decoder = new TextDecoder()
      let buffer = ''
      let result: Audit | null = null
      for (;;) {
        const { value, done: finished } = await reader.read()
        if (finished) break
        buffer += decoder.decode(value, { stream: true })
        let cut = buffer.indexOf('\n\n')
        while (cut >= 0) {
          const chunk = buffer.slice(0, cut)
          buffer = buffer.slice(cut + 2)
          cut = buffer.indexOf('\n\n')
          const event = /^event: (.+)$/m.exec(chunk)?.[1]
          const line = /^data: (.+)$/m.exec(chunk)?.[1]
          if (!event || !line) continue
          let payload: any
          try {
            payload = JSON.parse(line)
          } catch {
            continue
          }
          if (event === 'stage' && payload.status === 'done') {
            setDone((prev) => (prev.includes(payload.scanner) ? prev : [...prev, payload.scanner]))
          } else if (event === 'result') {
            result = payload as Audit
          } else if (event === 'error') {
            return null
          }
        }
      }
      return result
    } catch {
      return null
    }
  }

  async function scan(target: string, as: Account | null = user) {
    // `as` exists because the state update that follows sign-up has not landed
    // in this render yet; without it the door would reopen on the same click.
    if (!as) {
      setPending(target)
      setAuthOpen(true)
      return
    }
    setMessage('')
    setProof(null)
    setAudit(null)
    setDone([])
    setPhase('scanning')
    const streamed = await stream(target)
    if (streamed) {
      setAudit(streamed)
      setPhase('done')
      return
    }
    const { ok, status, data } = await post('/api/audits', { url: target, mode: 'external' })
    if (ok) {
      setAudit(data as Audit)
      setPhase('done')
      return
    }
    if (status === 403) {
      const instructions = await post('/api/targets', { url: target })
      setProof((instructions.data ?? {}) as Proof)
      setPhase('idle')
      setMessage('One step first: prove the site is yours, then the scan runs.')
      return
    }
    setPhase('idle')
    setMessage(data?.error ?? 'That did not work. Check the address and try again.')
  }

  function onSubmit(event: React.FormEvent) {
    event.preventDefault()
    const target = url.trim()
    if (target) void scan(target)
  }

  return (
    <div className={`page phase-${phase}`}>
      <header className="topbar">
        <a className="brand" href="/">
          <span className="mark" aria-hidden="true" />
          Posture
        </a>
        <nav>
          <a href="#checks">What it checks</a>
          <a href="/demo">Sample report</a>
        </nav>
      </header>

      <main>
        <section className="hero">
          <motion.div className="hero-copy" variants={container} initial="hidden" animate="show">
            <motion.p className="eyebrow" variants={item}>
              Passive security review
            </motion.p>
            <motion.h1 variants={item}>
              See your site the way an attacker does.
            </motion.h1>

            <motion.ul className="three" variants={item}>
              <li><b>We check</b> the things a stranger can see: headers, TLS, cookies, exposed paths, version leaks.</li>
              <li><b>You prove</b> the site is yours, with one DNS record or one small file. No proof, no scan.</li>
              <li><b>You get</b> a ranked report that says what each finding means and exactly how to fix it.</li>
            </motion.ul>

            <motion.form className="scan" onSubmit={onSubmit} variants={item}>
              <label className="sr-only" htmlFor="target">Your site</label>
              <input
                id="target"
                value={url}
                onChange={(event) => setUrl(event.target.value)}
                placeholder="https://your-domain.com"
                inputMode="url"
                autoComplete="url"
                spellCheck={false}
              />
              <button type="submit" disabled={phase === 'scanning'}>
                {phase === 'scanning' ? 'Scanning' : 'Scan my site'}
              </button>
            </motion.form>

            <motion.p className="hint" variants={item}>Read-only checks. Nothing is exploited, nothing is changed, nothing is stored about you.</motion.p>
            {message && <p className="notice">{message}</p>}

            <AnimatePresence>
              {proof && (
                <motion.div className="proof" initial={{ opacity: 0, height: 0 }} animate={{ opacity: 1, height: 'auto' }} exit={{ opacity: 0, height: 0 }}>
                  <p>Add this DNS record to {proof.host}:</p>
                  <dl>
                    <div><dt>Type</dt><dd>TXT</dd></div>
                    <div><dt>Name</dt><dd className="mono">{proof.dns?.name}</dd></div>
                    <div><dt>Value</dt><dd className="mono">{proof.dns?.value}</dd></div>
                  </dl>
                  <button type="button" onClick={() => void scan(url.trim())}>I added it, scan now</button>
                </motion.div>
              )}
            </AnimatePresence>
          </motion.div>

          <motion.div
            className="hero-visual"
            initial={reduce ? false : { opacity: 0, scale: 0.92 }}
            animate={{ opacity: 1, scale: 1 }}
            transition={{ duration: reduce ? 0 : 1.1, delay: reduce ? 0 : 0.12, ease }}
          >
            <Suspense fallback={<div className="scene-fallback" />}>
              <Scene phase={phase} findings={ranked} />
            </Suspense>
            {phase === 'scanning' && (
              <motion.div
                className="scan-status"
                initial={reduce ? false : { opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.35, ease }}
              >
                <p>Running the checks</p>
                <ul>
                  {CHECK_ROWS.map((row) => {
                    const finished = row.scanners.every((name) => done.includes(name))
                    return (
                      <motion.li
                        key={row.label}
                        className={finished ? 'is-done' : undefined}
                        animate={finished && !reduce ? { x: [0, 3, 0] } : {}}
                        transition={{ duration: 0.28 }}
                      >
                        <span className="tick" aria-hidden="true">{finished ? '\u2713' : ''}</span>
                        {row.label}
                      </motion.li>
                    )
                  })}
                </ul>
              </motion.div>
            )}
          </motion.div>
        </section>

        <AnimatePresence>
          {phase === 'done' && audit && (
            <motion.section
              className="results"
              initial={reduce ? false : { opacity: 0, y: 22 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.55, ease }}
            >
              <div className="scorecard">
                <div className={`grade grade-${audit.grade.toLowerCase()}`}>{audit.grade}</div>
                <div>
                  <p className="score">{score}<span>/100</span></p>
                  <p className="headline">{audit.findings} findings, worst first.</p>
                </div>
                <div className="counts">
                  {ORDER.map((severity) => (
                    <div key={severity} className={`count sev-${severity}`}>
                      <b>{audit.counts?.[severity] ?? 0}</b>
                      <span>{severity}</span>
                    </div>
                  ))}
                </div>
              </div>

              <ul className="findings">
                {ranked.map((item, index) => (
                  <motion.li
                    key={item.id}
                    layout
                    initial={reduce ? false : { opacity: 0, y: 14 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ delay: reduce ? 0 : 0.07 * index, duration: 0.42, ease }}
                    whileHover={reduce ? undefined : { y: -2 }}
                    whileTap={reduce ? undefined : { y: 0 }}
                    className={`finding sev-${item.severity} ${open === item.id ? 'is-open' : ''}`}
                  >
                    <button type="button" onClick={() => setOpen(open === item.id ? null : item.id)}>
                      <span className="tag">{item.severity}</span>
                      <span className="title">{item.title}</span>
                      <span className="code mono">{item.id}</span>
                    </button>
                    {open === item.id && (
                      <motion.div className="body" initial={{ opacity: 0, height: 0 }} animate={{ opacity: 1, height: 'auto' }}>
                        <p>This is the finding worth fixing first. The full meaning, the evidence and the exact fix are in the report.</p>
                        <a className="button" href={audit.report_url}>Open the full report</a>
                        <a className="button quiet" href={audit.pdf_url}>Download the PDF</a>
                      </motion.div>
                    )}
                  </motion.li>
                ))}
              </ul>
            </motion.section>
          )}
        </AnimatePresence>

        <section className="checks" id="checks">
          <h2>What it checks</h2>
          <ul>
            {CHECKS.map((check) => <li key={check}>{check}</li>)}
          </ul>
          <p className="scope">
            Passive review only: it reads what the site already sends. It does not attempt to break in, guess passwords or
            change anything, and it says so on every report.
          </p>
        </section>
      </main>

      <AuthPanel
        open={authOpen}
        target={pending}
        onClose={() => setAuthOpen(false)}
        onSignedIn={(account) => {
          setUser(account)
          setAuthOpen(false)
          if (pending) {
            setUrl(pending)
            void scan(pending, account)
          }
        }}
      />
    </div>
  )
}
