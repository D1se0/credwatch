import { useEffect, useRef, useState } from 'react'
import { animate, motion, useInView, useReducedMotion } from 'framer-motion'
import { useLang } from '../i18n'

function Count({ to, suffix }: { to: number; suffix: string }) {
  const ref = useRef<HTMLElement>(null)
  const inView = useInView(ref, { once: true, margin: '-40px' })
  const reduce = useReducedMotion()
  const [v, setV] = useState(reduce ? to : 0)
  useEffect(() => {
    if (!inView || reduce) { if (reduce) setV(to); return }
    const a = animate(0, to, { duration: 1.6, ease: [0.2, 0.8, 0.2, 1], onUpdate: (x) => setV(Math.round(x)) })
    return () => a.stop()
  }, [inView, to, reduce])
  return <b ref={ref}>{v}{suffix}</b>
}

export function Stats() {
  const { c } = useLang()
  const reduce = useReducedMotion()
  return (
    <section style={{ paddingTop: 60, paddingBottom: 80 }} aria-label="facts">
      <div className="wrap">
        <div className="stats">
          {c.stats.items.map((s, i) => (<div className="stat" key={i}><Count to={s.n} suffix={s.suffix} /><span>{s.label}</span></div>))}
        </div>
        <div className="stamps">
          {c.stats.stamps.map((s, i) => (
            <motion.div className="stamp" key={s} initial={reduce ? false : { scale: 3, opacity: 0, rotate: -24 }} whileInView={{ scale: 1, opacity: 1, rotate: undefined }} viewport={{ once: true, margin: '-40px' }}
              transition={{ type: 'spring', stiffness: 380, damping: 16, delay: 0.15 + i * 0.28 }}>{s}</motion.div>
          ))}
        </div>
      </div>
    </section>
  )
}
