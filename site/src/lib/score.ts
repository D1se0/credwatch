// Mirrors core/risk_analyzer.py exactly: only FAIL findings count; penalty = min(cap, weight x failed) per severity.
export type Sev = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO'
export const SEVERITIES: Sev[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
export const WEIGHT: Record<Sev, number> = { CRITICAL: 20, HIGH: 8, MEDIUM: 3, LOW: 1, INFO: 0 }
export const CAP: Record<Sev, number> = { CRITICAL: 60, HIGH: 40, MEDIUM: 20, LOW: 8, INFO: 0 }
export const SEV_COLOR: Record<Sev, string> = { CRITICAL: '#ff3b4e', HIGH: '#ff7a1a', MEDIUM: '#f5c542', LOW: '#4da3ff', INFO: '#8d929b' }

export type Counts = Partial<Record<Sev, number>>
export interface ScoreResult { score: number; grade: Grade; penalties: Record<Sev, number>; counts: Record<Sev, number> }
export type Grade = 'Excellent' | 'Good' | 'Fair' | 'Poor' | 'Critical'

export function gradeFor(score: number): Grade {
  if (score >= 90) return 'Excellent'
  if (score >= 75) return 'Good'
  if (score >= 50) return 'Fair'
  if (score >= 25) return 'Poor'
  return 'Critical'
}

export function computeScore(counts: Counts): ScoreResult {
  const full = Object.fromEntries(SEVERITIES.map((s) => [s, Math.max(0, counts[s] ?? 0)])) as Record<Sev, number>
  const penalties = Object.fromEntries(SEVERITIES.map((s) => [s, Math.min(CAP[s], WEIGHT[s] * full[s])])) as Record<Sev, number>
  const score = Math.max(0, 100 - SEVERITIES.reduce((a, s) => a + penalties[s], 0))
  return { score, grade: gradeFor(score), penalties, counts: full }
}

export const scoreColor = (score: number): string => (score >= 75 ? '#3ddc84' : score >= 50 ? '#ff7a1a' : '#ff4d4f')
