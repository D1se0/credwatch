import { motion, useReducedMotion } from 'framer-motion'
import type { ReactNode } from 'react'
import type { Dict } from '../content'

export type SectionKey = keyof Dict['section']

/** Dossier-style section shell: tab label, rule, CLASSIFIED stamp, title and lead, with a reveal animation. */
export function Section({ id, k, c, children, className = '' }: { id: string; k: SectionKey; c: Dict; children: ReactNode; className?: string }) {
  const reduce = useReducedMotion()
  const s = c.section[k]
  const words = s.title.split(' ')
  const last = words.pop() ?? ''
  return (
    <section id={id} className={className} aria-labelledby={`${id}-t`}>
      <div className="grid-bg" aria-hidden />
      <div className="wrap">
        <motion.div initial={reduce ? false : { opacity: 0, y: 28 }} whileInView={{ opacity: 1, y: 0 }} viewport={{ once: true, margin: '-80px' }} transition={{ duration: 0.7, ease: [0.2, 0.8, 0.2, 1] }}>
          <div className="dossier">
            <span className="tab">{s.file}</span>
            <span className="rule" />
            <span className="classified" aria-hidden>CLASSIFIED</span>
          </div>
          <h2 className="title" id={`${id}-t`}>{words.join(' ')} <span className="hl">{last}</span></h2>
          <p className="lead">{s.lead}</p>
        </motion.div>
        {children}
      </div>
    </section>
  )
}

export function Reveal({ children, delay = 0, className = '' }: { children: ReactNode; delay?: number; className?: string }) {
  const reduce = useReducedMotion()
  return (
    <motion.div className={className} initial={reduce ? false : { opacity: 0, y: 36 }} whileInView={{ opacity: 1, y: 0 }} viewport={{ once: true, margin: '-60px' }} transition={{ duration: 0.65, delay, ease: [0.2, 0.8, 0.2, 1] }}>
      {children}
    </motion.div>
  )
}

export function Logo({ size = 26 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" aria-hidden>
      <path d="M32 6 54 15v18c0 13-10 21-22 25C20 54 10 46 10 33V15z" fill="#2a1706" stroke="#ff7a1a" strokeWidth="4" strokeLinejoin="round" />
      <path d="M22 33l8 8 14-16" fill="none" stroke="#3ddc84" strokeWidth="4.5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}

