import { describe, expect, it } from 'vitest'
import { CAP, WEIGHT, computeScore, gradeFor } from '../src/lib/score'
import { catalog, filterCatalog, mitre, techniquesByTactic, MODULE_KEYS } from '../src/lib/catalog'
import { bucket, makeLine, redactMarker, seeded } from '../src/lib/scanner'
import { segments } from '../src/components/Redaction'
import { EDGES, NODES, PATH_EDGES } from '../src/components/ADMap'
import { dict } from '../src/content'
import release from '../src/data/release.json'

describe('score formula (mirrors core/risk_analyzer.py)', () => {
  it('uses the documented weights and caps', () => {
    expect(WEIGHT).toEqual({ CRITICAL: 20, HIGH: 8, MEDIUM: 3, LOW: 1, INFO: 0 })
    expect(CAP).toEqual({ CRITICAL: 60, HIGH: 40, MEDIUM: 20, LOW: 8, INFO: 0 })
  })
  it.each([
    [{ HIGH: 6, MEDIUM: 7, LOW: 6 }, 34],                       // the real Windows 11 lab run
    [{ CRITICAL: 1, HIGH: 3, MEDIUM: 27, LOW: 10 }, 28],        // the fictitious demo dataset
    [{}, 100],
    [{ CRITICAL: 1 }, 80],
    [{ CRITICAL: 15, HIGH: 60, MEDIUM: 7, LOW: 5 }, 0],         // floor
    [{ LOW: 50 }, 92],                                          // LOW capped at 8
    [{ INFO: 99 }, 100],                                        // INFO never counts
  ])('score(%j) = %i', (counts, expected) => { expect(computeScore(counts).score).toBe(expected) })
  it('grades at the documented boundaries', () => {
    expect([gradeFor(90), gradeFor(89), gradeFor(75), gradeFor(74), gradeFor(50), gradeFor(49), gradeFor(25), gradeFor(24)]).toEqual(['Excellent', 'Good', 'Good', 'Fair', 'Fair', 'Poor', 'Poor', 'Critical'])
  })
  it('ignores negative counts', () => { expect(computeScore({ HIGH: -5 }).score).toBe(100) })
})

describe('catalog generated from the Python source', () => {
  it('has every module and no duplicates', () => {
    expect(catalog.length).toBeGreaterThan(100)
    for (const m of MODULE_KEYS) expect(catalog.some((c) => c.module === m), m).toBe(true)
    const keys = catalog.map((c) => `${c.module}|${c.id}|${c.title}`)
    expect(new Set(keys).size).toBe(keys.length)
  })
  it('contains the flagship Active Directory checks', () => {
    for (const id of ['CW-AD-020', 'CW-AD-021', 'CW-AD-040', 'CW-AD-052', 'CW-AD-054', 'CW-AD-060']) expect(catalog.some((c) => c.id === id), id).toBe(true)
  })
  it('filters by text, severity and module', () => {
    expect(filterCatalog(catalog, 'kerbero', null, null).length).toBeGreaterThan(0)
    expect(filterCatalog(catalog, '', 'CRITICAL', null).every((c) => c.severity.split('/').includes('CRITICAL'))).toBe(true)
    expect(filterCatalog(catalog, '', null, 'active_directory').every((c) => c.module === 'active_directory')).toBe(true)
    expect(filterCatalog(catalog, 'T1558', null, null).length).toBeGreaterThan(0)
    expect(filterCatalog(catalog, 'zzzz-no-match', null, null)).toEqual([])
  })
  it('maps every ATT&CK technique to at least one check', () => {
    expect(mitre.techniques.length).toBeGreaterThanOrEqual(35)
    for (const t of mitre.techniques) expect(t.checks.length, t.id).toBeGreaterThan(0)
    const by = techniquesByTactic()
    for (const tactic of Object.keys(by)) expect(mitre.order.includes(tactic) || tactic === 'Other', tactic).toBe(true)
  })
})

describe('hero scanner helpers', () => {
  it('buckets like core/redaction.py', () => {
    expect([bucket('1234567'), bucket('12345678'), bucket('1234567890123456789'), bucket('12345678901234567890'), bucket('   ')]).toEqual(['short', 'medium', 'medium', 'long', 'short'])
    expect(redactMarker('medium')).toBe('[REDACTED:medium]')
  })
  it('is deterministic with a seed and yields secrets and safe lines', () => {
    const a = Array.from({ length: 50 }, (_, i) => makeLine(seeded(i))), b = Array.from({ length: 50 }, (_, i) => makeLine(seeded(i)))
    expect(a).toEqual(b)
    const lines = Array.from({ length: 400 }, (_, i) => makeLine(seeded(i * 7 + 1)))
    expect(lines.some((l) => l.secret)).toBe(true)
    expect(lines.some((l) => !l.secret)).toBe(true)
    for (const l of lines) if (l.secret) expect(l.text).toContain(l.secret.value)
  })
})

describe('redaction reader text', () => {
  it('splits [[secret]] markers', () => {
    expect(segments('a [[b]] c [[d]]')).toEqual([{ t: 'a ', s: false }, { t: 'b', s: true }, { t: ' c ', s: false }, { t: 'd', s: true }])
    expect(segments('plain')).toEqual([{ t: 'plain', s: false }])
  })
})

describe('AD attack map data', () => {
  it('only references existing nodes and edges', () => {
    const ids = new Set(NODES.map((n) => n.id))
    for (const [a, b] of EDGES) { expect(ids.has(a), a).toBe(true); expect(ids.has(b), b).toBe(true) }
    const edges = new Set(EDGES.map(([a, b]) => `${a}>${b}`))
    for (const [path, list] of Object.entries(PATH_EDGES)) for (const e of list) expect(edges.has(e), `${path}:${e}`).toBe(true)
    for (const n of Object.keys(dict.en.ad.nodes)) expect(ids.has(n), n).toBe(true)
  })
  it('has a story for every path in both languages', () => {
    for (const lang of ['en', 'es'] as const) for (const p of dict[lang].ad.paths) { expect(PATH_EDGES[p.id], p.id).toBeDefined(); expect(p.story.length).toBeGreaterThan(40); expect(p.attack).toMatch(/T\d{4}/) }
  })
})

describe('content', () => {
  const shape = (v: unknown): unknown => Array.isArray(v) ? [v.length, v.length ? shape(v[0]) : null] : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).sort().map(([k, x]) => [k, shape(x)])) : typeof v
  it('English and Spanish expose exactly the same structure', () => { expect(shape(dict.es)).toEqual(shape(dict.en)) })
  it('has no empty strings', () => {
    const walk = (v: unknown, path: string): void => {
      if (typeof v === 'string') { if (!path.endsWith('.suffix')) expect(v.trim().length, path).toBeGreaterThan(0) }
      else if (Array.isArray(v)) v.forEach((x, i) => walk(x, `${path}[${i}]`))
      else if (v && typeof v === 'object') Object.entries(v).forEach(([k, x]) => walk(x, `${path}.${k}`))
    }
    walk(dict.en, 'en'); walk(dict.es, 'es')
  })
  it('lists the same 8 modules, the same 20 score toggles and the same CLI commands in both languages', () => {
    expect(dict.en.modules.items.map((m) => m.key)).toEqual([...MODULE_KEYS])
    expect(dict.es.modules.items.map((m) => m.key)).toEqual([...MODULE_KEYS])
    expect(dict.en.score.toggles.map((t) => t.id)).toEqual(dict.es.score.toggles.map((t) => t.id))
    expect(dict.en.score.toggles.length).toBe(20)
    expect(dict.en.usage.cli.examples.map((e) => e.cmd.split(' ')[0])).toEqual(dict.es.usage.cli.examples.map((e) => e.cmd.split(' ')[0]))
  })
  it('documents every real CLI flag', () => {
    const flags = dict.en.usage.flags.rows.map((r) => r[0].split(' ')[0])
    for (const f of ['--cli', '--modules', '--out', '--paths', '--hours', '--compare', '--demo', '--smoke', '--smoke-audit', '--version']) expect(flags, f).toContain(f)
  })
  it('only quotes real finding IDs in the score lab', () => {
    for (const t of dict.en.score.toggles) {
      const first = t.id2.split('..')[0]
      expect(catalog.some((c) => c.id.startsWith(first)) || /NNN$/.test(first), `${t.id}: ${first}`).toBe(true)
    }
  })
  it('release metadata is well formed', () => {
    expect(release.repo).toMatch(/^[\w.-]+\/[\w.-]+$/)
    for (const f of release.files as { name: string; sha256: string }[]) expect(f.sha256).toMatch(/^[0-9a-f]{64}$/)
  })
})
