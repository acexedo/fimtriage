import { readFileSync } from 'node:fs'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'
/* Two builds of one screen: the online demo, and the one `fimtriage ui` serves next to the real tool. */
const icon = { name: 'icon', generateBundle(this: { emitFile: (f: object) => void }, _: unknown, bundle: Record<string, unknown>) { for (const f in bundle) if (f.includes('worker')) delete bundle[f] // the real tool needs no Python in the page
  this.emitFile({ type: 'asset', fileName: 'favicon.svg', source: readFileSync('public/favicon.svg') }) } }
export default defineConfig(({ mode }) => mode === 'tool'
  ? { plugins: [react(), icon], publicDir: false, define: { DEMO: 'false' }, build: { outDir: '../fimtriage/web', emptyOutDir: true, rollupOptions: { output: { entryFileNames: 'app.js', chunkFileNames: '[name].js', assetFileNames: '[name][extname]' } } } }
  : { plugins: [react()], define: { DEMO: 'true' }, worker: { format: 'es' as const } })
