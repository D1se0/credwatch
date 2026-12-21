import { useEffect, useMemo, useState } from 'react'
import { motion, useMotionValue, useSpring, useTransform } from 'framer-motion'
import { useLang } from '../i18n'
import { Section, Reveal } from './Common'
import { CAP, SEVERITIES, SEV_COLOR, computeScore, scoreColor, type Counts, type Sev } from '../lib/score'

const R = 92
const C = 2 * Math.PI * R
const ARC = C * 0.75

function Gauge({ score, grade }: { score: number; grade: string }) {
  const mv = useMotionValue(0)
  const spring = useSpring(mv, { stiffness: 90, damping: 18 })
  useEffect(() => { mv.set(score) }, [score, mv])
  const dash = useTransform(spring, (v) => `${(ARC * v) / 100} ${C}`)
  const label = useTransform(spring, (v) => Math.round(v).toString())
  const color = scoreColor(score)
  return (
    <svg className="gauge" viewBox="0 0 220 220" role="img" aria-label={`score ${score} of 100, ${grade}`}>
      <g transform="rotate(135 110 110)" fill="none" strokeWidth="16" strokeLinecap="round">
        <circle cx="110" cy="110" r={R} stroke="#1c1e25" strokeDasharray={`${ARC} ${C}`} />
        <motion.circle cx="110" cy="110" r={R} stroke={color} style={{ strokeDasharray: dash }} />
      </g>
      <motion.text x="110" y="124" textAnchor="middle" fontSize="62" fontWeight="800" fill="#ece8df">{label}</motion.text>
      <text x="110" y="152" textAnchor="middle" fontSize="12" letterSpacing="3" fill={color}>{grade.toUpperCase()}</text>
    </svg>
  )
}

export function ScoreLab() {
  const { c } = useLang()
  const t = c.score
  const [on, setOn] = useState<Set<string>>(() => new Set(['fw', 'rdp', 'llmnr', 'len', 'lock', 'cg', 'ntlm', 'sbl', 'cache']))
  const counts = useMemo<Counts>(() => {
    const out: Counts = {}
    for (const x of t.toggles) if (on.has(x.id)) out[x.sev as Sev] = (out[x.sev as Sev] ?? 0) + x.n
    return out
  }, [on, t.toggles])
  const res = computeScore(counts)
  const flip = (id: string) => setOn((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n })
  const all = () => new Set(t.toggles.map((x) => x.id))
  const presets: Set<string>[] = [new Set(), new Set(['fw', 'rdp', 'llmnr', 'len', 'lock', 'cg', 'ntlm', 'sbl', 'cache']), all()]
  const [preset, setPreset] = useState(1)
  const fixed = t.toggles.length - on.size
  return (
    <Section id="score" k="score" c={c}>
      <div className="lab">
        <Reveal className="card gauge-card">
          <span className="tape" aria-hidden />
          <Gauge score={res.score} grade={res.grade} />
          <div className="formula">{t.formula}</div>
          <div className="pen" aria-label={t.caps}>
            {SEVERITIES.filter((s) => s !== 'INFO').map((s: Sev) => (
              <div className="row" key={s}>
                <span style={{ color: SEV_COLOR[s] }}>{s}</span>
                <div className="bar"><i style={{ width: `${(res.penalties[s] / CAP[s]) * 100}%`, background: SEV_COLOR[s] }} /></div>
                <span className={res.penalties[s] === CAP[s] && CAP[s] > 0 ? 'hit' : undefined}>−{res.penalties[s]}{res.penalties[s] === CAP[s] ? ' ⛔' : ''}</span>
              </div>
            ))}
          </div>
          <div className="presets">
            {t.presets.map((p, i) => (<button key={p} className="chipbtn" aria-pressed={preset === i} onClick={() => { setPreset(i); setOn(new Set(presets[i])) }}>{p}</button>))}
          </div>
          <p className="count" style={{ textAlign: 'center' }}>{on.size} {t.open} · {fixed} {t.passed}</p>
        </Reveal>
        <div>
          <div className="lab-actions">
            <button className="btn small" onClick={() => { setOn(new Set()); setPreset(0) }}>✓ {t.fix}</button>
            <button className="btn small ghost" onClick={() => { setOn(all()); setPreset(2) }}>✕ {t.reset}</button>
          </div>
          <div className="toggles">
            {t.toggles.map((x, i) => (
              <motion.button key={x.id} className="toggle" aria-pressed={on.has(x.id)} onClick={() => flip(x.id)} initial={{ opacity: 0, x: 24 }} whileInView={{ opacity: 1, x: 0 }} viewport={{ once: true }} transition={{ delay: (i % 6) * 0.05 }}>
                <span className="sw" aria-hidden />
                <span className="lbl">{x.label}</span>
                <span className="meta"><span className="sev" style={{ color: SEV_COLOR[x.sev as Sev] }}>{x.sev}{x.n > 1 ? ` ×${x.n}` : ''}</span><span>{x.id2}</span></span>
              </motion.button>
            ))}
          </div>
        </div>
      </div>
    </Section>
  )
}
