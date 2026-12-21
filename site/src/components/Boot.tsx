import { useEffect, useState } from 'react'
import { AnimatePresence, motion, useReducedMotion } from 'framer-motion'

/** Terminal boot sequence shown once per session; click, key or "skip" ends it. */
export function Boot({ lines, onDone }: { lines: string[]; onDone: () => void }) {
  const reduce = useReducedMotion()
  const [n, setN] = useState(0)
  const [open, setOpen] = useState(() => {
    if (reduce) return false
    try { return sessionStorage.getItem('cw-boot') !== '1' } catch { return true }
  })

  useEffect(() => { if (!open) onDone() }, [open, onDone])
  useEffect(() => {
    if (!open) return
    if (n >= lines.length) {
      const t = setTimeout(() => setOpen(false), 650)
      return () => clearTimeout(t)
    }
    const t = setTimeout(() => setN((x) => x + 1), n === 0 ? 350 : 330)
    return () => clearTimeout(t)
  }, [n, open, lines.length])
  useEffect(() => {
    if (!open) return
    document.body.style.overflow = 'hidden'
    const skip = () => setOpen(false)
    window.addEventListener('keydown', skip)
    return () => { document.body.style.overflow = ''; window.removeEventListener('keydown', skip) }
  }, [open])
  useEffect(() => { if (!open) { try { sessionStorage.setItem('cw-boot', '1') } catch { /* ignore */ } } }, [open])

  return (
    <AnimatePresence>
      {open && (
        <motion.div className="boot" role="status" aria-label="loading" exit={{ opacity: 0, scale: 1.04 }} transition={{ duration: 0.6 }} onClick={() => setOpen(false)}>
          <pre>
            {lines.slice(0, n).map((l, i) => (<div key={i} className={i === lines.length - 1 ? 'grant' : undefined}>{i === lines.length - 1 ? l : `> ${l}`}</div>))}
            {n < lines.length && <span className="cursor" />}
          </pre>
          <button className="skip" onClick={() => setOpen(false)}>skip ⏎</button>
        </motion.div>
      )}
    </AnimatePresence>
  )
}
