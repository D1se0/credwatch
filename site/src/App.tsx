import { useCallback, useEffect, useRef, useState } from 'react'
import { useLang } from './i18n'
import { Boot } from './components/Boot'
import { Nav } from './components/Nav'
import { Hero } from './components/Hero'
import { Stats } from './components/Stats'
import { ScoreLab } from './components/ScoreLab'
import { Modules } from './components/Modules'
import { Redaction } from './components/Redaction'
import { Anatomy } from './components/Anatomy'
import { ADMap } from './components/ADMap'
import { Mitre } from './components/Mitre'
import { Usage } from './components/Usage'
import { Explorer } from './components/Explorer'
import { Architecture, Download, Faq, Footer, Proof, Roadmap, ScanBar } from './components/Rest'

/** Global UV lamp that follows the pointer (hidden on touch devices). */
function UVLamp() {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (window.matchMedia?.('(pointer: coarse)').matches) return
    let raf = 0, x = innerWidth / 2, y = innerHeight / 3
    const move = (e: PointerEvent) => { x = e.clientX; y = e.clientY; if (!raf) raf = requestAnimationFrame(() => { raf = 0; if (ref.current) ref.current.style.transform = `translate(${x}px, ${y}px)` }) }
    window.addEventListener('pointermove', move, { passive: true })
    return () => { window.removeEventListener('pointermove', move); cancelAnimationFrame(raf) }
  }, [])
  return <div className="uv" ref={ref} aria-hidden />
}

export default function App() {
  const { c } = useLang()
  const [ready, setReady] = useState(false)
  const done = useCallback(() => setReady(true), [])
  return (
    <>
      <Boot lines={c.boot} onDone={done} />
      <ScanBar />
      <UVLamp />
      <Nav />
      <main style={{ visibility: ready ? 'visible' : 'hidden' }}>
        <Hero />
        <Stats />
        <ScoreLab />
        <Modules />
        <Redaction />
        <Anatomy />
        <ADMap />
        <Mitre />
        <Usage />
        <Explorer />
        <Architecture />
        <Proof />
        <Roadmap />
        <Download />
        <Faq />
      </main>
      <Footer />
    </>
  )
}
