import type { Detail, Lab, State, Tried } from './types.ts'

/* One set of calls, answered either by the tool on this computer or, in the online demo, by the same engine in the page. */
type Night = { state: State; details: Record<string, Detail>; lab: Lab }
let worker: Worker | undefined
let night: Promise<Night> | undefined
const waiting = new Map<number, (v: { error?: string }) => void>()
let n = 0
export const first = () => (night ??= DEMO ? import('./night.json').then((m) => m.default as unknown as Night) : Promise.reject(new Error('')))
export function wake() {
  if (worker) return worker
  worker = new Worker(new URL('./worker.ts', import.meta.url), { type: 'module' })
  worker.onmessage = (e) => { waiting.get(e.data.n)?.(e.data.out); waiting.delete(e.data.n) }
  worker.onerror = () => { waiting.forEach((f) => f({ error: 'The engine could not be loaded. Check your connection and reload the page.' })); waiting.clear() }
  return worker
}
async function call<T>(name: string, args: object = {}): Promise<T> {
  let out: T & { error?: string }
  if (DEMO) out = await new Promise((ok) => { waiting.set(++n, ok as never); wake().postMessage({ n, name, args }) })
  else out = await fetch(`/api/${name}`, { method: 'POST', headers: { 'X-Token': location.hash.slice(1) || sessionStorage.getItem('t') || '' }, body: JSON.stringify(args) }).then((r) => r.json(), () => ({ error: 'The tool is not running any more. Start it again with: fimtriage ui' }))
  if (out?.error) throw new Error(out.error)
  return out
}
let live = !DEMO // the demo's first screen was worked out in advance, so nothing has to load until something is done
export const state = async () => (live ? call<State>('state') : (await first()).state)
export const detail = async (path: string) => (live ? call<Detail>('detail', { path }) : (await first()).details[path])
export const check = async () => { const s = await call<State>('check'); live = true; return s }
export async function decide(did: 'keep' | 'undo', path: string, seen: string) {
  if (!live) seen = (await call<Detail>('detail', { path })).seen
  const s = await call<State>(did, { path, seen })
  live = true
  return s
}
export const lab = async () => (await first()).lab
export const edit = (path: string, text: string) => call<Tried>('edit', { path, text })
export const trick = (id: string) => call<Tried>('trick', { id })
