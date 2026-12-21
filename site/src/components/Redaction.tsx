import { useEffect, useRef, useState, type CSSProperties, type PointerEvent } from 'react'
import { useReducedMotion } from 'framer-motion'
import { useLang } from '../i18n'
import { Section, Reveal } from './Common'

/** Splits "text [[secret]] text" into plain and secret segments. */
export function segments(line: string): { t: string; s: boolean }[] {
  const out: { t: string; s: boolean }[] = []
  const re = /\[\[(.+?)\]\]/g
  let last = 0, m: RegExpExecArray | null
  while ((m = re.exec(line))) {
    if (m.index > last) out.push({ t: line.slice(last, m.index), s: false })
    out.push({ t: m[1], s: true })
    last = m.index + m[0].length
  }
  if (last < line.length) out.push({ t: line.slice(last), s: false })
  return out
}

export function Redaction() {
  const { c } = useLang()
  const reduce = useReducedMotion()
  const box = useRef<HTMLDivElement>(null)
  const [pos, setPos] = useState<{ x: number; y: number } | null>(null)
  const touched = useRef(false)

  // Until the visitor moves a pointer, a lamp sweeps the document by itself (always the case on touch devices).
  useEffect(() => {
    if (reduce) { setPos({ x: 380, y: 120 }); return }
    let t = 0
    const id = setInterval(() => {
      if (touched.current || !box.current) return
      const r = box.current.getBoundingClientRect(); t += 0.02
      setPos({ x: r.width * (0.5 + 0.42 * Math.sin(t)), y: r.height * (0.5 + 0.42 * Math.sin(t * 1.7 + 1)) })
    }, 33)
    return () => clearInterval(id)
  }, [reduce])

  const move = (e: PointerEvent<HTMLDivElement>) => {
    const r = e.currentTarget.getBoundingClientRect()
    touched.current = true
    setPos({ x: e.clientX - r.left, y: e.clientY - r.top })
  }
  const style = { '--rx': pos ? `${pos.x}px` : '-999px', '--ry': pos ? `${pos.y}px` : '-999px' } as CSSProperties
  const render = (revealed: boolean) => c.redaction.lines.map((ln, i) => (
    <div key={i}>{segments(ln).map((s, j) => (s.s ? (revealed ? <em key={j}>{s.t}</em> : <span key={j} className="bar">{s.t}</span>) : <span key={j}>{s.t}</span>))}</div>
  ))
  return (
    <Section id="redaction" k="redaction" c={c}>
      <Reveal>
        <div className="reader" ref={box} style={style} onPointerMove={move} onPointerDown={move} role="img" aria-label={c.redaction.lines.join(' ').replace(/\[\[|\]\]/g, '')}>
          <div className="layer masked" aria-hidden>{render(false)}</div>
          <div className="layer real" aria-hidden>{render(true)}</div>
          <div className="lamp" aria-hidden />
          <span className="hint">{c.redaction.hint}</span>
        </div>
        <div className="legend"><i /> {c.redaction.legend}</div>
      </Reveal>
    </Section>
  )
}
