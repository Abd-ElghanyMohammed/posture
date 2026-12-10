import { AnimatePresence, motion } from 'framer-motion'
import { useState } from 'react'

export type Account = { id: string; email: string; name: string; phone: string; provider: string }

type Mode = 'signup' | 'signin'

/**
 * The door, not a wall.
 *
 * It opens only when someone presses Scan without an account, it already knows
 * the site they wanted, and it says so at the top so nothing they typed is lost.
 * Two steps at most: who you are, then straight into the scan they asked for.
 */
export default function AuthPanel({
  open,
  target,
  onClose,
  onSignedIn,
}: {
  open: boolean
  target: string
  onClose: () => void
  onSignedIn: (user: Account) => void
}) {
  const [mode, setMode] = useState<Mode>('signup')
  const [email, setEmail] = useState('')
  const [name, setName] = useState('')
  const [phone, setPhone] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState('')

  async function submit(event: React.FormEvent) {
    event.preventDefault()
    if (busy) return
    setBusy(true)
    setProblem('')
    const path = mode === 'signup' ? '/api/auth/signup' : '/api/auth/signin'
    const body =
      mode === 'signup' ? { email, name, phone, password } : { email, password }
    try {
      const response = await fetch(path, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      })
      const data = await response.json().catch(() => ({}))
      if (!response.ok) {
        setProblem(data?.error ?? 'That did not work. Check the details and try again.')
        setBusy(false)
        return
      }
      setBusy(false)
      onSignedIn(data.user as Account)
    } catch {
      setProblem('The connection dropped. Try again.')
      setBusy(false)
    }
  }

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          className="auth-backdrop"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.22 }}
          onClick={(event) => {
            if (event.target === event.currentTarget) onClose()
          }}
        >
          <motion.div
            className="auth-panel"
            role="dialog"
            aria-modal="true"
            aria-labelledby="auth-title"
            initial={{ opacity: 0, y: 26, scale: 0.98 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 14, scale: 0.99 }}
            transition={{ duration: 0.34, ease: [0.16, 1, 0.3, 1] }}
          >
            <button type="button" className="auth-close" onClick={onClose} aria-label="Close">
              Close
            </button>

            <p className="auth-eyebrow">{mode === 'signup' ? 'One step before the scan' : 'Welcome back'}</p>
            <h2 id="auth-title">
              {mode === 'signup' ? 'Keep your scans yours' : 'Sign in to scan'}
            </h2>
            <p className="auth-lede">
              {mode === 'signup'
                ? 'An account keeps this report and every later one in one place, visible only to you.'
                : 'Your saved scans and reports are waiting.'}
            </p>

            {target && (
              <p className="auth-target">
                <span>Ready to scan</span>
                <b>{target}</b>
              </p>
            )}

            <form onSubmit={submit} className="auth-form">
              {mode === 'signup' && (
                <label>
                  <span>Your name</span>
                  <input id="auth-name" value={name} onChange={(e) => setName(e.target.value)} autoComplete="name" required />
                </label>
              )}
              <label>
                <span>Email</span>
                <input
                  id="auth-email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  autoComplete="email"
                  inputMode="email"
                  required
                />
              </label>
              {mode === 'signup' && (
                <label>
                  <span>Phone</span>
                  <input
                    id="auth-phone"
                    type="tel"
                    value={phone}
                    onChange={(e) => setPhone(e.target.value)}
                    autoComplete="tel"
                    inputMode="tel"
                    placeholder="+20 106 013 3529"
                    required
                  />
                </label>
              )}
              <label>
                <span>Password</span>
                <input
                  id="auth-password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete={mode === 'signup' ? 'new-password' : 'current-password'}
                  minLength={10}
                  required
                />
                {mode === 'signup' && <small>At least 10 characters.</small>}
              </label>

              {problem && <p className="auth-problem">{problem}</p>}

              <button type="submit" className="auth-submit" disabled={busy}>
                {busy ? 'One moment' : mode === 'signup' ? 'Create account and scan' : 'Sign in and scan'}
              </button>
            </form>

            <button
              type="button"
              className="auth-switch"
              onClick={() => {
                setMode(mode === 'signup' ? 'signin' : 'signup')
                setProblem('')
              }}
            >
              {mode === 'signup' ? 'I already have an account' : 'I need an account'}
            </button>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  )
}
