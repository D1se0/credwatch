import '@testing-library/jest-dom/vitest'
import { afterEach, vi } from 'vitest'
import { cleanup } from '@testing-library/react'

class IO { observe() {} unobserve() {} disconnect() {} takeRecords() { return [] } }
class RO { observe() {} unobserve() {} disconnect() {} }
vi.stubGlobal('IntersectionObserver', IO)
vi.stubGlobal('ResizeObserver', RO)
window.matchMedia = window.matchMedia || ((q: string) => ({ matches: false, media: q, onchange: null, addListener() {}, removeListener() {}, addEventListener() {}, removeEventListener() {}, dispatchEvent: () => false }) as MediaQueryList)
HTMLCanvasElement.prototype.getContext = (() => null) as never
window.scrollTo = (() => {}) as never
afterEach(() => { cleanup(); sessionStorage.clear(); localStorage.clear() })
