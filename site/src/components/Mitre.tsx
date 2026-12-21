import { useMemo, useState } from 'react'
import { motion } from 'framer-motion'
import { useLang } from '../i18n'
import { Section } from './Common'
import { mitre, techniquesByTactic, type Technique } from '../lib/catalog'

export function Mitre() {
  const { c } = useLang()
  const by = useMemo(techniquesByTactic, [])
  const tactics = mitre.order.filter((t) => by[t]?.length)
  const [sel, setSel] = useState<Technique | null>(null)
  return (
    <Section id="mitre" k="mitre" c={c}>
      <div className="heat" style={{ gridTemplateColumns: `repeat(${tactics.length}, minmax(150px, 1fr))` }}>
        {tactics.map((t, i) => (
          <motion.div className="tac" key={t} initial={{ opacity: 0, y: 30 }} whileInView={{ opacity: 1, y: 0 }} viewport={{ once: true }} transition={{ delay: i * 0.07 }}>
            <h4>{t}</h4>
            {by[t].map((x) => (
              <button key={x.id} className={`tech ${sel?.id === x.id ? 'on' : ''}`} onMouseEnter={() => setSel(x)} onFocus={() => setSel(x)} onClick={() => setSel(x)} title={x.name}>{x.id}</button>
            ))}
          </motion.div>
        ))}
      </div>
      <div className="card techinfo" aria-live="polite">
        {sel ? (
          <>
            <b>{sel.id}</b> — {sel.name} <span className="count">· {sel.tactic}</span>
            <div className="chips">{sel.checks.length ? sel.checks.map((k) => <span className="mini" key={k}>{k}</span>) : <span className="mini">{c.mitre.none}</span>}</div>
          </>
        ) : (<span className="count">{c.mitre.hover}</span>)}
      </div>
      <p className="count">{mitre.techniques.length} {c.mitre.stat} {tactics.length} · {c.mitre.legend}</p>
    </Section>
  )
}
