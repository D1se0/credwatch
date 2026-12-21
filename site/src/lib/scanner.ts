// Pure helpers for the hero "radar": generates config-file lines, some containing (fake) secrets, and mirrors CREDWATCH's redact() buckets.
export type Bucket = 'short' | 'medium' | 'long'
export interface SecretInfo { key: string; value: string; bucket: Bucket }
export interface ScanLine { text: string; secret: SecretInfo | null }

/** Same length buckets as core/redaction.py: short < 8, medium < 20, long >= 20. */
export function bucket(value: string): Bucket {
  const n = value.trim().length
  return n < 8 ? 'short' : n < 20 ? 'medium' : 'long'
}
export const redactMarker = (b: Bucket): string => `[REDACTED:${b}]`

const SECRET_KEYS = ['db_password', 'password', 'api_key', 'client_secret', 'token', 'secret', 'passwd', 'access_key']
const SAFE_KEYS = ['host', 'port', 'timeout', 'debug', 'region', 'retries', 'path', 'mode', 'version', 'user', 'name', 'level', 'cache_ttl']
const SAFE_VALUES = ['localhost', '8443', '30', 'false', 'eu-west-1', '3', 'C:\\app\\data', 'strict', '1.4.2', 'svc-web', 'portal', 'info', '600']
const ALPHABET = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&'
const FORMS: ((k: string, v: string) => string)[] = [
  (k, v) => `${k}=${v}`, (k, v) => `${k.toUpperCase()}=${v}`, (k, v) => `"${k}": "${v}"`, (k, v) => `$${k} = "${v}"`, (k, v) => `<add key="${k}" value="${v}"/>`, (k, v) => `set ${k.toUpperCase()}=${v}`,
]

export function randomSecret(rnd: () => number): string {
  const len = 6 + Math.floor(rnd() * 22)
  let s = ''
  for (let i = 0; i < len; i++) s += ALPHABET[Math.floor(rnd() * ALPHABET.length)]
  return s
}

export function makeLine(rnd: () => number, secretRatio = 0.3): ScanLine {
  const form = FORMS[Math.floor(rnd() * FORMS.length)]
  if (rnd() < secretRatio) {
    const key = SECRET_KEYS[Math.floor(rnd() * SECRET_KEYS.length)]
    const value = randomSecret(rnd)
    return { text: form(key, value), secret: { key, value, bucket: bucket(value) } }
  }
  const i = Math.floor(rnd() * SAFE_KEYS.length)
  return { text: form(SAFE_KEYS[i], SAFE_VALUES[i % SAFE_VALUES.length]), secret: null }
}

/** Mulberry32 — deterministic RNG so tests and the reduced-motion frame are reproducible. */
export function seeded(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}
