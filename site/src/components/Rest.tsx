import { useState } from 'react'
import { AnimatePresence, motion, useReducedMotion, useScroll, useSpring } from 'framer-motion'
import { useLang } from '../i18n'
import { Reveal, Section } from './Common'
import release from '../data/release.json'

export function Architecture() {
  const { c } = useLang()
  return (
    <Section id="arch" k="arch" c={c}>
      <div className="pipe">
        <span className="pulse" aria-hidden />
        {c.arch.steps.map((s, i) => (
          <motion.div className="pstep" key={s.t} initial={{ opacity: 0, y: 30 }} whileInView={{ opacity: 1, y: 0 }} viewport={{ once: true }} transition={{ delay: i * 0.1 }}>
            <span className="n">{i + 1}</span><h3>{s.t}</h3><p>{s.d}</p>
          </motion.div>
        ))}
      </div>
    </Section>
  )
}

export function Proof() {
  const { c } = useLang()
  const [open, setOpen] = useState<number | null>(0)
  return (
    <Section id="proof" k="proof" c={c}>
      <div className="proofs">
        {c.proof.items.map((p, i) => (
          <Reveal key={p.title} delay={(i % 3) * 0.08}>
            <div className="card pcard">
              <span className="pstamp">VERIFIED</span>
              <h3>{p.title}</h3><p>{p.claim}</p>
              <button className="linkbtn" aria-expanded={open === i} onClick={() => setOpen(open === i ? null : i)}>{open === i ? c.proof.hide : c.proof.show} {open === i ? '▴' : '▾'}</button>
              <AnimatePresence initial={false}>
                {open === i && (<motion.ul initial={{ height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }} exit={{ height: 0, opacity: 0 }} style={{ overflow: 'hidden' }}>{p.proof.map((x) => <li key={x}>{x}</li>)}</motion.ul>)}
              </AnimatePresence>
            </div>
          </Reveal>
        ))}
      </div>
    </Section>
  )
}

export function Roadmap() {
  const { c } = useLang()
  return (
    <Section id="roadmap" k="roadmap" c={c}>
      <div className="route" aria-hidden>
        <motion.i initial={{ width: 0 }} whileInView={{ width: '42%' }} viewport={{ once: true }} transition={{ duration: 1.6, ease: [0.2, 0.8, 0.2, 1] }} />
        <span className="flag" style={{ left: '8%' }}>v1.0</span><span className="flag" style={{ left: '40%' }}>v1.1 ●</span><span className="flag" style={{ left: '70%', opacity: 0.7 }}>v1.2</span><span className="flag" style={{ left: '95%', opacity: 0.5 }}>?</span>
      </div>
      <div className="road">
        {c.roadmap.cols.map((col, i) => (
          <Reveal key={col.title} delay={i * 0.12}>
            <div className={`card rcol ${i === 1 ? 'next' : i === 2 ? 'wish' : ''}`}>
              <h3>{col.title}<span>{col.tag}</span></h3>
              <ul>{col.items.map((x) => <li key={x}>{x}</li>)}</ul>
            </div>
          </Reveal>
        ))}
      </div>
    </Section>
  )
}

export function Download() {
  const { c } = useLang()
  const d = c.download
  const repo = `https://github.com/${release.repo}`
  const [copied, setCopied] = useState('')
  const files = release.files as { name: string; sha256: string; size: string }[]
  return (
    <Section id="download" k="download" c={c}>
      <div className="dl">
        <Reveal><div className="card">
          <span className="tape" aria-hidden />
          <h3 style={{ marginTop: 0, font: '800 26px var(--sans)' }}>{d.title} — v{release.version}</h3>
          <p>{d.note}</p>
          <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
            <a className="btn" href={`${repo}/releases/latest`} target="_blank" rel="noreferrer">⬇ {d.get}</a>
            <a className="btn ghost" href={repo} target="_blank" rel="noreferrer">{d.source}</a>
          </div>
          <p className="count" style={{ marginTop: 18 }}>{d.portable}</p>
          {files.length > 0 && (<div><h4 style={{ font: '700 11px var(--mono)', letterSpacing: '.2em', color: 'var(--orange)' }}>{d.hashes}</h4>
            {files.map((f) => (<div className="hash" key={f.name}><b>{f.name} · {f.size}</b>{f.sha256}<button className="copy" onClick={() => { try { void navigator.clipboard?.writeText(f.sha256); setCopied(f.name) } catch { /* ignore */ } }}>{copied === f.name ? c.usage.data.copied : c.usage.data.copy}</button></div>))}</div>)}
        </div></Reveal>
        <Reveal delay={0.1}><div className="card"><h3 style={{ marginTop: 0, font: '800 22px var(--sans)' }}>{d.verify}</h3>
          <ol className="steps" style={{ padding: 0, margin: 0 }}>{d.steps.map((s) => <li key={s}><span style={{ fontSize: 14.5 }}>{s}</span></li>)}</ol></div></Reveal>
      </div>
    </Section>
  )
}

export function Faq() {
  const { c } = useLang()
  const [open, setOpen] = useState<number | null>(0)
  return (
    <Section id="faq" k="faq" c={c}>
      <div className="faq">
        {c.faq.map((f, i) => (
          <div className="q" key={f.q} data-open={open === i}>
            <button aria-expanded={open === i} onClick={() => setOpen(open === i ? null : i)}>{f.q}<span className="pm">+</span></button>
            <AnimatePresence initial={false}>
              {open === i && (<motion.div className="a" initial={{ height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }} exit={{ height: 0, opacity: 0 }} style={{ overflow: 'hidden' }}>{f.a}</motion.div>)}
            </AnimatePresence>
          </div>
        ))}
      </div>
    </Section>
  )
}

export function Footer() {
  const { c } = useLang()
  return (
    <footer>
      <div className="big" aria-hidden>CREDWATCH</div>
      <p>{c.footer.legal}</p><p>{c.footer.made}</p>
      <p><a href="#top">↑ {c.footer.top}</a> · <a href={`https://github.com/${release.repo}`} target="_blank" rel="noreferrer">GitHub</a> · MIT · v{release.version}</p>
    </footer>
  )
}

export function ScanBar() {
  const reduce = useReducedMotion()
  const { scrollYProgress } = useScroll()
  const x = useSpring(scrollYProgress, { stiffness: 140, damping: 24, mass: 0.4 })
  const [pct, setPct] = useState(0)
  scrollYProgress.on('change', (v) => setPct(Math.round(v * 100)))
  if (reduce) return null
  return (<><motion.div className="scanbar" style={{ scaleX: x }} aria-hidden /><span className="scanlabel" aria-hidden>SCAN {String(pct).padStart(3, '0')}%</span></>)
}
