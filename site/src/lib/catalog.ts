import raw from '../data/catalog.json'
import mitreRaw from '../data/mitre.json'

export interface CatalogItem { id: string; title: string; type: 'check' | 'Finding'; severity: string; module: string; reference: string }
export interface Technique { id: string; name: string; tactic: string; checks: string[] }

export const catalog = raw as CatalogItem[]
export const mitre = mitreRaw as { order: string[]; techniques: Technique[] }

export const MODULE_KEYS = ['system_info', 'credential_audit', 'windows_security', 'authentication_audit', 'password_policy', 'credential_exposure', 'security_config', 'active_directory'] as const
export type ModuleKey = (typeof MODULE_KEYS)[number]

export function filterCatalog(items: CatalogItem[], q: string, sev: string | null, module: string | null): CatalogItem[] {
  const needle = q.trim().toLowerCase()
  return items.filter((i) => {
    if (sev && !i.severity.split('/').includes(sev)) return false
    if (module && i.module !== module) return false
    if (!needle) return true
    return i.id.toLowerCase().includes(needle) || i.title.toLowerCase().includes(needle) || i.reference.toLowerCase().includes(needle)
  })
}

export function techniquesByTactic(): Record<string, Technique[]> {
  const out: Record<string, Technique[]> = {}
  for (const t of mitre.techniques) (out[t.tactic] ??= []).push(t)
  return out
}
