import { useState } from 'react'
import { useLang } from '../i18n'
import { Logo } from './Common'
import release from '../data/release.json'

export function Nav() {
  const { lang, setLang, c } = useLang()
  const [open, setOpen] = useState(false)
  const repo = `https://github.com/${release.repo}`
  return (
    <nav className="nav" aria-label="main">
      <a className="brand" href="#top" aria-label="CREDWATCH"><Logo /> CREDWATCH</a>
      <ul className={open ? 'open' : ''}>
        {c.nav.items.map((i) => (<li key={i.id}><a href={`#${i.id}`} onClick={() => setOpen(false)}>{i.label}</a></li>))}
      </ul>
      <div className="right">
        <div className="lang" role="group" aria-label="language">
          <button aria-pressed={lang === 'en'} onClick={() => setLang('en')}>EN</button>
          <button aria-pressed={lang === 'es'} onClick={() => setLang('es')}>ES</button>
        </div>
        <a className="btn small ghost" href={repo} target="_blank" rel="noreferrer">{c.nav.github}</a>
        <a className="btn small" href="#download">{c.nav.download}</a>
        <button className="menu" aria-label="menu" aria-expanded={open} onClick={() => setOpen((o) => !o)}>☰</button>
      </div>
    </nav>
  )
}
