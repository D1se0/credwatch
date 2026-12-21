import { useEffect, useState } from 'react'
import { motion, useReducedMotion } from 'framer-motion'
import { useLang } from '../i18n'
import { Section } from './Common'

export function Anatomy() {
  const { c } = useLang()
  const reduce = useReducedMotion()
  const L = c.anatomy.layers
  const [on, setOn] = useState(0)
  const [auto, setAuto] = useState(true)
  useEffect(() => {
    if (!auto || reduce) return
    const id = setInterval(() => setOn((x) => (x + 1) % L.length), 2300)
    return () => clearInterval(id)
  }, [auto, reduce, L.length])
  const pick = (i: number) => { setAuto(false); setOn(i) }
  return (
    <Section id="anatomy" k="anatomy" c={c}>
      <div className="anat">
        <div className="stack" role="list" aria-label="finding layers">
          {L.map((l, i) => {
            const d = i - on
            return (
              <motion.div role="listitem" key={l.k} className={`layer-card ${i === on ? 'on' : ''}`} style={{ top: i * 74, zIndex: L.length - Math.abs(d) }}
                animate={{ scale: i === on ? 1.04 : 1 - Math.min(Math.abs(d), 4) * 0.012, x: i === on ? 14 : 0, rotateX: i === on ? 0 : 6, opacity: i === on ? 1 : 0.72 }} transition={{ type: 'spring', stiffness: 220, damping: 22 }}
                onMouseEnter={() => pick(i)} onFocus={() => pick(i)} tabIndex={0}>
                <span className="k">{l.k}</span><span className="v">{l.v}</span>
              </motion.div>
            )
          })}
        </div>
        <div className="layer-notes">
          {L.map((l, i) => (<button key={l.k} className={`note ${i === on ? 'on' : ''}`} onClick={() => pick(i)}><b>{l.k}</b>{l.note}</button>))}
        </div>
      </div>
    </Section>
  )
}
