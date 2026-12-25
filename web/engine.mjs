/* Gets the Python engine ready for the browser: copies the Python runtime, bundles the project's own files, and lets the real
   engine work through the made-up night once, so the first screen can be shown before Python has loaded. */
import { copyFileSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { loadPyodide } from 'pyodide'
import YAML from 'yaml'
import { start } from './src/start.mjs'

const from = 'node_modules/pyodide/'
mkdirSync('public/py', { recursive: true })
for (const f of ['pyodide.mjs', 'pyodide.asm.mjs', 'pyodide.asm.wasm', 'python_stdlib.zip', 'pyodide-lock.json']) copyFileSync(from + f, `public/py/${f}`)
const files = {}
for (const d of ['fimtriage', 'demo']) for (const f of readdirSync(`../${d}`)) if (f.endsWith('.py')) files[`${d}/${f}`] = readFileSync(`../${d}/${f}`, 'utf8')
for (const f of ['fixtures.py', 'scenarios.py']) files[`experiments/${f}`] = readFileSync(`../experiments/${f}`, 'utf8')
files['rules.yaml'] = JSON.stringify(YAML.parse(readFileSync('../rules.yaml', 'utf8')), null, 1) // JSON is valid YAML, and needs no YAML reader
writeFileSync('public/py/engine.json', JSON.stringify(files))
const call = start(await loadPyodide(), files)
const state = call('state', {})
const details = Object.fromEntries(state.events.map((e) => [e.path, call('detail', { path: e.path })]))
writeFileSync('src/night.json', JSON.stringify({ state, details, lab: call('files', {}) }))
console.log(`engine ready: ${state.events.length} changes on the made-up night`)
