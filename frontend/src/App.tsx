import { lazy, Suspense, useEffect, useMemo, useState } from 'react'
import { AnimatePresence, motion } from 'framer-motion'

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
  const [url, setUrl] = useState('')
  const [phase, setPhase] = useState<Phase>('idle')
  const [audit, setAudit] = useState<Audit | null>(null)
  const [proof, setProof] = useState<Proof | null>(null)
  const [message, setMessage] = useState('')
  const [open, setOpen] = useState<string | null>(null)

  const score = useCountUp(audit?.score ?? 0, phase === 'done')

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

  async function scan(target: string) {
    setMessage('')
    setProof(null)
    setAudit(null)
    setPhase('scanning')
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
          <div className="hero-copy">
            <motion.p className="eyebrow" initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }}>
              Passive security review
            </motion.p>
            <motion.h1 initial={{ opacity: 0, y: 14 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.05 }}>
              See your site the way an attacker does.
            </motion.h1>

            <motion.ul className="three" initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ delay: 0.15 }}>
              <li><b>We check</b> the things a stranger can see: headers, TLS, cookies, exposed paths, version leaks.</li>
              <li><b>You prove</b> the site is yours, with one DNS record or one small file. No proof, no scan.</li>
              <li><b>You get</b> a ranked report that says what each finding means and exactly how to fix it.</li>
            </motion.ul>

            <motion.form className="scan" onSubmit={onSubmit} initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.2 }}>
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

            <p className="hint">Read-only checks. Nothing is exploited, nothing is changed, nothing is stored about you.</p>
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
          </div>

          <div className="hero-visual">
            <Suspense fallback={<div className="scene-fallback" />}>
              <Scene phase={phase} findings={ranked} />
            </Suspense>
            {phase === 'scanning' && (
              <motion.div className="scan-status" initial={{ opacity: 0 }} animate={{ opacity: 1 }}>
                <p>Running the checks</p>
                <ul>
                  {CHECKS.map((check) => <li key={check}>{check}</li>)}
                </ul>
              </motion.div>
            )}
          </div>
        </section>

        <AnimatePresence>
          {phase === 'done' && audit && (
            <motion.section className="results" initial={{ opacity: 0, y: 18 }} animate={{ opacity: 1, y: 0 }}>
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
                    initial={{ opacity: 0, y: 12 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ delay: 0.06 * index }}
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
    </div>
  )
}
