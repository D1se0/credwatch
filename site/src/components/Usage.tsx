import { useEffect, useRef, useState } from 'react'
import { AnimatePresence, motion } from 'framer-motion'
import { useLang } from '../i18n'
import { Section } from './Common'
import { MODULE_KEYS } from '../lib/catalog'

const base = import.meta.env.BASE_URL

function copy(text: string, done: () => void) {
  try { void navigator.clipboard?.writeText(text); done() } catch { /* clipboard unavailable */ }
}

function Gui() {
  const { c } = useLang()
  const [i, setI] = useState(0)
  const [zoom, setZoom] = useState(false)
  const s = c.usage.gui.screens[i]
  const src = `${base}screens/${s.img}.png`
  return (
    <div className="guisplit">
      <div className="guilist" role="list">
        {c.usage.gui.screens.map((x, k) => (<button key={x.img} className="guibtn" aria-pressed={k === i} onClick={() => setI(k)}>{String(k + 1).padStart(2, '0')} · {x.name}</button>))}
      </div>
      <div>
        <motion.div key={s.img} className="shot" initial={{ opacity: 0, scale: 0.97 }} animate={{ opacity: 1, scale: 1 }} transition={{ duration: 0.4 }} onClick={() => setZoom(true)} role="button" tabIndex={0} aria-label={`${s.name} — ${c.usage.gui.zoom}`} onKeyDown={(e) => { if (e.key === 'Enter') setZoom(true) }}>
          <div className="bar"><i /><i /><i /></div>
          <img src={src} alt={s.name} loading="lazy" />
        </motion.div>
        <p className="shotnote"><b>{s.name}.</b> {s.text} <span className="count">({c.usage.gui.zoom})</span></p>
      </div>
      <AnimatePresence>
        {zoom && (<motion.div className="lightbox" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} onClick={() => setZoom(false)}><img src={src} alt={s.name} /></motion.div>)}
      </AnimatePresence>
    </div>
  )
}

function Cli() {
  const { c } = useLang()
  const ex = c.usage.cli.examples
  const [i, setI] = useState(1)
  const [typed, setTyped] = useState('')
  const [out, setOut] = useState<string[]>([])
  const timers = useRef<number[]>([])
  const clear = () => { timers.current.forEach((t) => clearTimeout(t)); timers.current = [] }
  useEffect(() => {
    clear(); setTyped(''); setOut([])
    const cmd = ex[i].cmd
    let k = 0
    const type = () => {
      k++; setTyped(cmd.slice(0, k))
      if (k < cmd.length) timers.current.push(window.setTimeout(type, 16))
      else ex[i].out.forEach((_, n) => timers.current.push(window.setTimeout(() => setOut(ex[i].out.slice(0, n + 1)), 220 + n * 85)))
    }
    timers.current.push(window.setTimeout(type, 200))
    return clear
  }, [i, ex])
  const cls = (l: string) => (/^Score:/.test(l) ? 'hi' : /Resolved|resolved/.test(l) ? 'p' : /[1-9]\d* issues/.test(l) ? 'bad' : 'o')
  return (
    <div>
      <div className="cmdlist">
        {ex.map((e, k) => (<button key={e.cmd} className="chipbtn" aria-pressed={k === i} onClick={() => { if (k === i) { setI(-1); setTimeout(() => setI(k), 0) } else setI(k) }} title={e.cmd}>{e.note}</button>))}
      </div>
      <div className="term" role="region" aria-label="terminal">
        <div className="tb"><i style={{ background: '#ff5f56' }} /><i style={{ background: '#ffbd2e' }} /><i style={{ background: '#27c93f' }} /> <span style={{ marginLeft: 8 }}>PS C:\audit&gt;</span>
          <button className="copy" style={{ marginLeft: 'auto' }} onClick={() => copy(ex[i]?.cmd ?? '', () => undefined)}>{c.usage.data.copy}</button></div>
        <div className="body"><span className="p">PS C:\audit&gt; </span><span className="c">{typed}</span>{typed.length < (ex[i]?.cmd.length ?? 0) && <span className="cursor" />}
          {out.map((l, n) => (<div key={n} className={cls(l)}>{l}</div>))}</div>
      </div>
    </div>
  )
}

function Flags() {
  const { c } = useLang()
  const f = c.usage.flags
  const [done, setDone] = useState('')
  return (
    <div className="two">
      <div>
        <table className="t"><thead><tr><th>{f.head[0]}</th><th>{f.head[1]}</th></tr></thead>
          <tbody>{f.rows.map(([a, b]) => (<tr key={a}><td>{a}<button className="copy" onClick={() => copy(a.split(' ')[0], () => setDone(a))}>{done === a ? c.usage.data.copied : c.usage.data.copy}</button></td><td>{b}</td></tr>))}</tbody></table>
      </div>
      <div>
        <div className="card"><h3 style={{ marginTop: 0 }}>{f.exit}</h3>
          <table className="t"><tbody>{f.exitRows.map(([a, b]) => (<tr key={a}><td>{a}</td><td>{b}</td></tr>))}</tbody></table></div>
        <div className="card" style={{ marginTop: 18 }}><h3 style={{ marginTop: 0 }}>{f.modulesTitle}</h3>
          <div className="keys">{MODULE_KEYS.map((k) => (<code key={k}>{k}</code>))}</div></div>
      </div>
    </div>
  )
}

function Data() {
  const { c } = useLang()
  const d = c.usage.data
  return (
    <div className="two">
      <div className="card"><h3 style={{ marginTop: 0 }}>{d.title}</h3>
        <table className="t"><thead><tr>{d.head.map((h) => <th key={h}>{h}</th>)}</tr></thead><tbody>{d.rows.map((r) => (<tr key={r[0]}>{r.map((x, k) => <td key={k} style={k === 0 ? undefined : { font: '12.5px var(--mono)', whiteSpace: 'normal', wordBreak: 'break-all' }}>{x}</td>)}</tr>))}</tbody></table></div>
      <div className="card"><h3 style={{ marginTop: 0 }}>{d.settingsTitle}</h3>
        <table className="t"><tbody>{d.settings.map(([a, b]) => (<tr key={a}><td style={{ whiteSpace: 'normal' }}>{a}</td><td>{b}</td></tr>))}</tbody></table></div>
    </div>
  )
}

export function Usage() {
  const { c } = useLang()
  const [tab, setTab] = useState('quick')
  return (
    <Section id="usage" k="usage" c={c}>
      <div className="tabs" role="tablist">
        {c.usage.tabs.map((t) => (<button key={t.id} role="tab" aria-selected={tab === t.id} className="tabbtn" onClick={() => setTab(t.id)}>{t.label}</button>))}
      </div>
      <AnimatePresence mode="wait">
        <motion.div key={tab} initial={{ opacity: 0, y: 16 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -10 }} transition={{ duration: 0.25 }}>
          {tab === 'quick' && (<><h3 style={{ font: '700 22px var(--sans)', marginTop: 0 }}>{c.usage.quick.title}</h3><ol className="steps" style={{ padding: 0 }}>{c.usage.quick.steps.map((s) => <li key={s}><span>{s}</span></li>)}</ol></>)}
          {tab === 'gui' && <Gui />}
          {tab === 'cli' && <Cli />}
          {tab === 'flags' && <Flags />}
          {tab === 'data' && <Data />}
        </motion.div>
      </AnimatePresence>
    </Section>
  )
}
