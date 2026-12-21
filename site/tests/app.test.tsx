import { describe, expect, it } from 'vitest'
import { fireEvent, render, screen, within } from '@testing-library/react'
import { LangProvider } from '../src/i18n'
import App from '../src/App'
import { ScoreLab } from '../src/components/ScoreLab'
import { Explorer } from '../src/components/Explorer'
import { ADMap } from '../src/components/ADMap'
import { Usage } from '../src/components/Usage'
import { Mitre } from '../src/components/Mitre'
import { Faq } from '../src/components/Rest'

const wrap = (ui: React.ReactElement) => render(<LangProvider>{ui}</LangProvider>)
const skipBoot = () => sessionStorage.setItem('cw-boot', '1')

describe('whole page', () => {
  it('renders every section with its heading and no runtime errors', () => {
    skipBoot()
    wrap(<App />)
    for (const id of ['top', 'score', 'modules', 'redaction', 'anatomy', 'ad', 'mitre', 'usage', 'explorer', 'arch', 'proof', 'roadmap', 'download', 'faq']) expect(document.getElementById(id), id).not.toBeNull()
    expect(screen.getAllByRole('heading', { level: 2 }).length).toBeGreaterThanOrEqual(12)
    expect(screen.getAllByText(/CREDWATCH/).length).toBeGreaterThan(0)
  })
  it('switches language and remembers it', () => {
    skipBoot()
    wrap(<App />)
    expect(document.documentElement.lang).toBe('en')
    fireEvent.click(screen.getByRole('button', { name: 'ES' }))
    expect(document.documentElement.lang).toBe('es')
    expect(localStorage.getItem('cw-lang')).toBe('es')
    expect(screen.getAllByText(/Descargar/).length).toBeGreaterThan(0)
  })
  it('shows the boot sequence on the first visit and can skip it', () => {
    wrap(<App />)
    expect(screen.getByRole('status')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /skip/ }))
  })
  it('links to the GitHub repository and the release page', () => {
    skipBoot()
    wrap(<App />)
    const hrefs = Array.from(document.querySelectorAll('a')).map((a) => a.getAttribute('href') ?? '')
    expect(hrefs.some((h) => /github\.com\/D1se0\/credwatch$/.test(h))).toBe(true)
    expect(hrefs.some((h) => /\/releases\/latest$/.test(h))).toBe(true)
  })
  it('every in-page anchor points at an existing section', () => {
    skipBoot()
    wrap(<App />)
    const targets = Array.from(document.querySelectorAll('a[href^="#"]')).map((a) => a.getAttribute('href')!.slice(1))
    for (const t of new Set(targets)) expect(document.getElementById(t), `#${t}`).not.toBeNull()
  })
})

describe('score lab', () => {
  it('recomputes the real formula when toggles change', () => {
    wrap(<ScoreLab />)
    const img = () => screen.getByRole('img', { name: /score \d+ of 100/ }).getAttribute('aria-label') as string
    const start = /score (\d+)/.exec(img())![1]
    fireEvent.click(screen.getByRole('button', { name: /Fix everything/ }))
    expect(/score (\d+)/.exec(img())![1]).toBe('100')
    expect(start).not.toBe('100')
    fireEvent.click(screen.getByRole('button', { name: /Break it again/ }))
    // every toggle on: 3 CRITICAL(60 cap) ... must be the floor-ish region and match the formula
    expect(Number(/score (\d+)/.exec(img())![1])).toBe(0)
    fireEvent.click(screen.getByRole('button', { name: 'Hardened host' }))
    expect(/score (\d+)/.exec(img())![1]).toBe('100')
  })
  it('flipping one HIGH toggle costs exactly 8 points from a clean state', () => {
    wrap(<ScoreLab />)
    fireEvent.click(screen.getByRole('button', { name: 'Hardened host' }))
    fireEvent.click(screen.getByRole('button', { name: /SMBv1 enabled/ }))
    expect(screen.getByRole('img', { name: /score 92 of 100/ })).toBeInTheDocument()
  })
})

describe('explorer', () => {
  it('filters the catalog live', () => {
    wrap(<Explorer />)
    const total = Number(/^(\d+)/.exec(screen.getByText(/checks$/).textContent ?? '')![1])
    expect(total).toBeGreaterThan(100)
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'kerberoast' } })
    const n = Number(/^(\d+)/.exec(screen.getByText(/checks$/).textContent ?? '')![1])
    expect(n).toBeGreaterThan(0)
    expect(n).toBeLessThan(total)
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'zzzzzz' } })
    expect(screen.getByText(/Nothing matches/)).toBeInTheDocument()
  })
  it('combines severity and module filters', () => {
    wrap(<Explorer />)
    fireEvent.click(within(screen.getByRole('group', { name: 'severity' })).getByRole('button', { name: 'CRITICAL' }))
    fireEvent.click(within(screen.getByRole('group', { name: 'module' })).getByRole('button', { name: 'active_directory' }))
    expect(screen.getAllByText(/CW-AD-/).length).toBeGreaterThan(0)
  })
})

describe('interactive pieces', () => {
  it('AD map changes the explained path', () => {
    wrap(<ADMap />)
    expect(screen.getAllByText(/T1558.003/).length).toBeGreaterThan(0)
    fireEvent.click(screen.getByRole('button', { name: 'GPP cpassword' }))
    expect(screen.getAllByText(/T1552.006/).length).toBeGreaterThan(0)
    expect(document.querySelectorAll('.edge.flow').length).toBe(2)
  })
  it('MITRE heatmap shows the checks behind a technique', () => {
    wrap(<Mitre />)
    fireEvent.mouseEnter(screen.getByRole('button', { name: 'T1558.003' }))
    expect(screen.getAllByText(/CW-AD-020/).length).toBeGreaterThan(0)
  })
  it('usage tabs switch and the flags table lists every flag', () => {
    wrap(<Usage />)
    fireEvent.click(screen.getByRole('tab', { name: 'Flags & options' }))
    return screen.findByText('Exit codes').then(() => { expect(screen.getAllByText(/--smoke-audit/).length).toBeGreaterThan(0); expect(screen.getAllByText(/--compare/).length).toBeGreaterThan(0) })
  })
  it('FAQ opens and closes answers', () => {
    wrap(<Faq />)
    const q = screen.getByRole('button', { name: /Does it phone home/ })
    expect(q).toHaveAttribute('aria-expanded', 'false')
    fireEvent.click(q)
    expect(q).toHaveAttribute('aria-expanded', 'true')
  })
})
