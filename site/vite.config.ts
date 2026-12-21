import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'

// base is injected by the GitHub Pages workflow (VITE_BASE=/<repo>/); '/' for local dev and previews.
export default defineConfig({
  base: process.env.VITE_BASE ?? '/',
  plugins: [react()],
  build: { target: 'es2020', chunkSizeWarningLimit: 800 },
  test: { environment: 'jsdom', globals: true, setupFiles: ['./tests/setup.ts'], include: ['tests/**/*.test.{ts,tsx}'] },
})
