import { defineConfig } from 'vitest/config'
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide'
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit'

export default defineConfig({
  base: '/crypto-lab-beacon-lock/',
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'beacon-lock-python-kit.zip', prefix: 'beacon-lock-python-kit' }),
  ],
  test: {
    // Colocated unit tests only — keeps the Playwright a11y specs in e2e/ out
    // of the Vitest run.
    include: ['src/**/*.test.ts'],
  },
})
