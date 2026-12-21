import { useCallback, useEffect, useRef, useState } from 'react'
import { motion, useReducedMotion } from 'framer-motion'
import { useLang } from '../i18n'
import { makeLine, redactMarker, seeded, type ScanLine } from '../lib/scanner'
import release from '../data/release.json'

interface Row extends ScanLine { y: number; hit: number }   // hit = timestamp (ms) when the beam redacted it, 0 = untouched
interface Spark { x: number; y: number; vx: number; vy: number; life: number }

/** The signature visual: config lines scroll past a radar beam; every secret it touches is replaced by its redaction marker. */
function Radar({ onCount }: { onCount: (lines: number, secrets: number) => void }) {
  const ref = useRef<HTMLCanvasElement>(null)
  const reduce = useReducedMotion()
  useEffect(() => {
    const canvas = ref.current
    const ctx = canvas?.getContext('2d')
    if (!canvas || !ctx) return
    const rnd = reduce ? seeded(7) : Math.random
    let w = 0, h = 0, raf = 0, last = performance.now(), visible = true, lines = 0, secrets = 0, beam = 0
    const rows: Row[] = []
    const sparks: Spark[] = []
    const LH = 26, FONT = '13px ui-monospace, Consolas, monospace'
    const resize = () => {
      const r = canvas.getBoundingClientRect(); const dpr = Math.min(window.devicePixelRatio || 1, 2)
      w = r.width; h = r.height; canvas.width = w * dpr; canvas.height = h * dpr; ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
    }
    resize()
    const fill = () => { while (rows.length < h / LH + 3) rows.push({ ...makeLine(rnd), y: rows.length ? rows[rows.length - 1].y + LH : h * 0.1, hit: 0 }) }
    fill()
    const draw = (t: number) => {
      ctx.clearRect(0, 0, w, h)
      ctx.font = FONT; ctx.textBaseline = 'middle'
      for (const r of rows) {
        const x = (w > 900 ? w * 0.46 : 10) + ((r.y * 13) % 90), age = r.hit ? t - r.hit : 0
        const alpha = Math.max(0.1, Math.min(1, 1 - Math.abs(r.y - h * 0.5) / (h * 0.75)))
        if (r.secret && r.hit) {
          const eq = r.text.indexOf(r.secret.value)
          const head = r.text.slice(0, eq), marker = redactMarker(r.secret.bucket)
          ctx.fillStyle = `rgba(160,166,176,${alpha})`; ctx.fillText(head, x, r.y)
          const hw = ctx.measureText(head).width, mw = ctx.measureText(marker).width
          ctx.fillStyle = '#000'; ctx.fillRect(x + hw - 2, r.y - 10, mw + 6, 20)
          ctx.strokeStyle = `rgba(255,122,26,${Math.max(0.2, 1 - age / 900)})`; ctx.strokeRect(x + hw - 2, r.y - 10, mw + 6, 20)
          ctx.fillStyle = `rgba(61,220,132,${alpha})`; ctx.fillText(marker, x + hw + 1, r.y)
        } else {
          ctx.fillStyle = r.secret ? `rgba(255,120,120,${alpha * 0.85})` : `rgba(139,144,152,${alpha * 0.8})`
          ctx.fillText(r.text, x, r.y)
        }
      }
      const g = ctx.createLinearGradient(0, beam - 70, 0, beam + 2)
      g.addColorStop(0, 'rgba(255,122,26,0)'); g.addColorStop(1, 'rgba(255,122,26,.28)')
      ctx.fillStyle = g; ctx.fillRect(0, beam - 70, w, 72)
      ctx.fillStyle = '#ff7a1a'; ctx.shadowColor = '#ff7a1a'; ctx.shadowBlur = 16; ctx.fillRect(0, beam, w, 2); ctx.shadowBlur = 0
      for (const s of sparks) { ctx.fillStyle = `rgba(61,220,132,${Math.max(0, s.life)})`; ctx.fillRect(s.x, s.y, 2.5, 2.5) }
    }
    const step = (t: number) => {
      const dt = Math.min(0.05, (t - last) / 1000); last = t
      if (visible && !document.hidden) {
        for (const r of rows) r.y -= 26 * dt
        while (rows.length && rows[0].y < -LH) { rows.shift(); lines++ }
        fill()
        beam += 120 * dt; if (beam > h) beam = 0
        for (const r of rows) if (r.secret && !r.hit && Math.abs(r.y - beam) < 9) {
          r.hit = t; secrets++
          for (let i = 0; i < 9; i++) sparks.push({ x: 40 + Math.random() * 260, y: r.y, vx: (Math.random() - 0.5) * 90, vy: (Math.random() - 0.8) * 70, life: 1 })
        }
        for (const s of sparks) { s.x += s.vx * dt; s.y += s.vy * dt; s.life -= dt * 1.6 }
        while (sparks.length && sparks[0].life <= 0) sparks.shift()
      }
      draw(t); raf = requestAnimationFrame(step)
    }
    const tick = setInterval(() => onCount(lines + rows.length, secrets), 300)
    const io = new IntersectionObserver(([e]) => { visible = e.isIntersecting })
    io.observe(canvas)
    const ro = new ResizeObserver(resize); ro.observe(canvas)
    if (reduce) { // one static frame: pre-redact a few secrets, no animation loop
      beam = h * 0.6; let k = 0
      for (const r of rows) if (r.secret && k++ < 4) { r.hit = 1; secrets++ }
      draw(1000); onCount(rows.length, secrets)
    } else raf = requestAnimationFrame(step)
    return () => { cancelAnimationFrame(raf); clearInterval(tick); io.disconnect(); ro.disconnect() }
  }, [reduce, onCount])
  return <canvas ref={ref} aria-hidden />
}

export function Hero() {
  const { c } = useLang()
  const [n, setN] = useState({ lines: 0, secrets: 0 })
  const onCount = useCallback((lines: number, secrets: number) => setN((p) => (p.lines === lines && p.secrets === secrets ? p : { lines, secrets })), [])
  const track = [...c.hero.strip, ...c.hero.strip]
  return (
    <section className="hero" id="top" aria-label="CREDWATCH">
      <Radar onCount={onCount} />
      <div className="wrap">
        <motion.div className="eyebrow" initial={{ opacity: 0, x: -20 }} animate={{ opacity: 1, x: 0 }} transition={{ delay: 0.2 }}>{c.hero.eyebrow}</motion.div>
        <h1>
          {c.hero.title1.split(' ').map((w, i) => (<motion.span key={i} style={{ display: 'inline-block', marginRight: '.25em' }} initial={{ opacity: 0, y: 60, rotateX: -50 }} animate={{ opacity: 1, y: 0, rotateX: 0 }} transition={{ delay: 0.3 + i * 0.12, duration: 0.8, ease: [0.2, 0.8, 0.2, 1] }}><span className="glitch" data-t={w}>{w}</span></motion.span>))}
          <motion.span className="l2" initial={{ opacity: 0, y: 40 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.7, duration: 0.9 }}>{c.hero.title2}</motion.span>
        </h1>
        <motion.p className="sub" initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ delay: 1.1 }}>{c.hero.sub}</motion.p>
        <motion.div className="cta" initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 1.3 }}>
          <a className="btn" href="#download">{c.hero.cta1} →</a>
          <a className="btn ghost" href="#score">{c.hero.cta2}</a>
          <a className="btn ghost" href={`https://github.com/${release.repo}`} target="_blank" rel="noreferrer">★ GitHub</a>
        </motion.div>
      </div>
      <div className="counter" aria-live="off"><b>{n.secrets}</b>{c.hero.neutralized}<br />{n.lines.toLocaleString()} {c.hero.scanned}</div>
      <div className="marquee" aria-hidden><div className="track">{track.map((t, i) => (<span key={i}>{t}</span>))}</div></div>
    </section>
  )
}

