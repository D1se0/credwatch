import { useState } from 'react'
import { motion } from 'framer-motion'
import { useLang } from '../i18n'
import { Section } from './Common'
import { ModIcon } from './Icons'
import { catalog } from '../lib/catalog'

export function Modules() {
  const { c } = useLang()
  const [open, setOpen] = useState<string | null>(null)
  return (
    <Section id="modules" k="modules" c={c}>
      <div className="mods">
        {c.modules.items.map((m, i) => {
          const n = catalog.filter((x) => x.module === m.key).length
          return (
            <motion.button key={m.key} className="mcard" aria-pressed={open === m.key} aria-label={`${m.name} — ${c.modules.flip}`} onClick={() => setOpen(open === m.key ? null : m.key)}
              initial={{ opacity: 0, y: 50, rotateX: -18 }} whileInView={{ opacity: 1, y: 0, rotateX: 0 }} viewport={{ once: true, margin: '-40px' }} transition={{ delay: (i % 4) * 0.09, duration: 0.7, ease: [0.2, 0.8, 0.2, 1] }} whileHover={{ y: -6 }}>
              <div className={`mface ${i === 7 ? 'new' : ''}`}>
                <span className="mnum">{String(i + 1).padStart(2, '0')}</span>
                <ModIcon k={m.key} />
                <h3>{m.name}</h3>
                <span className="tag">{m.tag}</span>
                <p>{m.what.length > 150 ? m.what.slice(0, 147) + '…' : m.what}</p>
                <span className="flip">↻ {c.modules.flip} · {n} checks</span>
              </div>
              <div className="mface back">
                <p style={{ color: '#d8dbe1' }}>{m.what}</p>
                <h4>{c.modules.reads}</h4>
                <ul>{m.reads.map((r) => <li key={r}>{r}</li>)}</ul>
                <h4>{c.modules.finds}</h4>
                <ul>{m.finds.map((r) => <li key={r}>{r}</li>)}</ul>
              </div>
            </motion.button>
          )
        })}
      </div>
    </Section>
  )
}
