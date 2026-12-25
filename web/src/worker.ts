import { start } from './start.mjs'
/* The real Python engine, running in the browser on a made-up computer. */
const ready = (async () => {
  const [{ loadPyodide }, files] = await Promise.all([import(/* @vite-ignore */ new URL('/py/pyodide.mjs', self.location.origin).href), fetch('/py/engine.json').then((r) => r.json())])
  return start(await loadPyodide({ indexURL: '/py/' }), files)
})()
self.onmessage = async (e: MessageEvent<{ n: number; name: string; args: object }>) => {
  const { n, name, args } = e.data
  try { self.postMessage({ n, out: (await ready)(name, args) }) } catch (x) { self.postMessage({ n, out: { error: `The engine could not start. ${(x as Error).message.split('\n').at(-2) ?? ''}` } }) }
}
