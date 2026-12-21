import { useMemo, useState } from 'react'
import { AnimatePresence, motion } from 'framer-motion'
import { useLang } from '../i18n'
import { Section } from './Common'
import { catalog, filterCatalog, MODULE_KEYS } from '../lib/catalog'
import { SEVERITIES, SEV_COLOR, type Sev } from '../lib/score'

export function Explorer() {
  const { c } = useLang()
  const [q, setQ] = useState('')
  const [sev, setSev] = useState<string | null>(null)
  const [mod, setMod] = useState<string | null>(null)
  const items = useMemo(() => filterCatalog(catalog, q, sev, mod), [q, sev, mod])
  return (
    <Section id="explorer" k="explorer" c={c}>
      <div className="search">
        <input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder={c.explorer.search} aria-label={c.explorer.search} />
      </div>
      <div className="filters" role="group" aria-label="severity">
        <button className="chipbtn" aria-pressed={sev === null} onClick={() => setSev(null)}>{c.explorer.all}</button>
        {SEVERITIES.filter((s) => s !== 'INFO').map((s) => (<button key={s} className="chipbtn" aria-pressed={sev === s} onClick={() => setSev(sev === s ? null : s)} style={sev === s ? { color: SEV_COLOR[s], borderColor: SEV_COLOR[s] } : undefined}>{s}</button>))}
      </div>
      <div className="filters" role="group" aria-label="module">
        <button className="chipbtn" aria-pressed={mod === null} onClick={() => setMod(null)}>{c.explorer.all}</button>
        {MODULE_KEYS.map((m) => (<button key={m} className="chipbtn" aria-pressed={mod === m} onClick={() => setMod(mod === m ? null : m)}>{m}</button>))}
      </div>
      <p className="count" aria-live="polite">{items.length} {c.explorer.results}</p>
      <div className="results">
        <AnimatePresence initial={false}>
          {items.map((i) => (
            <motion.div layout key={`${i.module}-${i.id}-${i.title}`} className="res" initial={{ opacity: 0, scale: 0.94 }} animate={{ opacity: 1, scale: 1 }} exit={{ opacity: 0, scale: 0.9 }} transition={{ duration: 0.22 }}>
              <div className="row"><span className="id">{i.id}</span>
                <span>{i.severity.split('/').map((s) => (<span key={s} className="sev" style={{ color: SEV_COLOR[(s in SEV_COLOR ? s : 'INFO') as Sev], marginLeft: 4 }}>{s}</span>))}</span></div>
              <span className="tt">{i.title}</span>
              <span className="rf">{i.module}{i.reference ? ` · ${i.reference}` : ''}</span>
            </motion.div>
          ))}
        </AnimatePresence>
      </div>
      {items.length === 0 && <p className="count">{c.explorer.none}</p>}
    </Section>
  )
}
