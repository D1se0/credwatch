import { useState } from 'react'
import { motion } from 'framer-motion'
import { useLang } from '../i18n'
import { Section } from './Common'

interface N { id: string; x: number; y: number; w?: number }
export const NODES: N[] = [
  { id: 'atk', x: 40, y: 250, w: 220 }, { id: 'svc', x: 390, y: 70 }, { id: 'u', x: 390, y: 170 }, { id: 'sysvol', x: 390, y: 270 }, { id: 'app', x: 390, y: 375 }, { id: 'spool', x: 390, y: 480 },
  { id: 'krb', x: 640, y: 200 }, { id: 'da', x: 800, y: 70 }, { id: 'dc', x: 800, y: 300 },
]
export const EDGES: [string, string][] = [['atk', 'svc'], ['svc', 'da'], ['atk', 'u'], ['u', 'da'], ['atk', 'sysvol'], ['sysvol', 'dc'], ['atk', 'app'], ['spool', 'app'], ['app', 'dc'], ['da', 'krb'], ['krb', 'dc']]
export const PATH_EDGES: Record<string, string[]> = {
  kerb: ['atk>svc', 'svc>da'], asrep: ['atk>u', 'u>da'], gpp: ['atk>sysvol', 'sysvol>dc'], deleg: ['atk>app', 'spool>app', 'app>dc'], golden: ['da>krb', 'krb>dc'],
}
const W = 190, H = 60
const centre = (n: N) => ({ x: n.x + (n.w ?? W) / 2, y: n.y + H / 2 })
const byId = (id: string) => NODES.find((n) => n.id === id) as N

function edgePath(a: string, b: string): string {
  const p = centre(byId(a)), q = centre(byId(b)), dx = (q.x - p.x) / 2
  return `M${p.x} ${p.y} C${p.x + dx} ${p.y}, ${q.x - dx} ${q.y}, ${q.x} ${q.y}`
}

export function ADMap() {
  const { c } = useLang()
  const [sel, setSel] = useState('kerb')
  const path = c.ad.paths.find((p) => p.id === sel) ?? c.ad.paths[0]
  const lit = new Set(PATH_EDGES[sel] ?? [])
  const litNodes = new Set([...lit].flatMap((e) => e.split('>')))
  return (
    <Section id="ad" k="ad" c={c}>
      <div className="admap">
        <motion.svg viewBox="0 0 1000 560" role="img" aria-label="Active Directory attack map" initial={{ opacity: 0 }} whileInView={{ opacity: 1 }} viewport={{ once: true }}>
          {EDGES.map(([a, b]) => (<path key={`${a}>${b}`} d={edgePath(a, b)} className={`edge ${lit.has(`${a}>${b}`) ? 'flow' : ''}`} />))}
          {NODES.map((n) => (
            <g key={n.id} className={`node ${litNodes.has(n.id) ? 'lit' : ''} ${n.id === 'atk' ? 'atk' : ''}`} transform={`translate(${n.x} ${n.y})`}>
              <rect width={n.w ?? W} height={H} />
              <text x={(n.w ?? W) / 2} y={H / 2 + 6}>{c.ad.nodes[n.id]}</text>
              {n.id === 'atk' && <text className="sub" x={(n.w ?? W) / 2} y={-10}>{c.ad.attacker.toUpperCase()}</text>}
            </g>
          ))}
        </motion.svg>
        <div>
          <p className="count" style={{ marginTop: 0 }}>{c.ad.pick}</p>
          <div className="pathlist">
            {c.ad.paths.map((p) => (<button key={p.id} className="pathbtn" aria-pressed={sel === p.id} onClick={() => setSel(p.id)}>{p.name}</button>))}
          </div>
          <motion.div key={sel} className="card pathinfo" initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.35 }}>
            <p>{path.story}</p>
            <dl>
              <dt>{c.ad.detects}</dt><dd><code>{path.check}</code></dd>
              <dt>{c.ad.attack}</dt><dd><code>{path.attack}</code></dd>
              <dt>{c.ad.fix}</dt><dd>{path.fix}</dd>
            </dl>
          </motion.div>
        </div>
      </div>
    </Section>
  )
}
