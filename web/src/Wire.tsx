import { useEffect, useMemo, useRef } from 'react'
import { level, type Tier } from './types.ts'

/*
  The tripwire. Every file has a place along it, in folder order. A change that matters snags the wire and pulls it up; a
  settled one lets go, and the wire swings back. The page below hangs from the wire, so its edge moves with it.
*/
export type Mark = { path: string; tier: Tier | null; off?: boolean }
const reach = [0.012, 0.13, 0.6, 1]
const tint = ['#0e1548', '#8b9bff', '#ffc531', '#ff5c2e']
type Spot = Mark & { x: number; h: number; v: number; goal: number; wait: number }

export default function Wire({ marks, picked, onPick, label }: { marks: Mark[]; picked?: string; onPick?: (path: string) => void; label: string }) {
  const box = useRef<HTMLDivElement>(null)
  const cv = useRef<HTMLCanvasElement>(null)
  const spots = useRef(new Map<string, Spot>())
  const list = useMemo(() => [...marks].sort((a, b) => (a.path < b.path ? -1 : 1)), [marks])
  /* Files that need someone get more room, so their names can be read. */
  const { at, folders } = useMemo(() => {
    const w = list.map((m) => [0.13, 1.6, 5, 5][m.tier ? level[m.tier] : 0])
    const total = w.reduce((a, b) => a + b, 0) + 3
    const at = new Map<string, number>()
    const folders: { name: string; x: number }[] = []
    let sum = 1.5
    list.forEach((m, i) => { const f = `/${m.path.split('/')[1]}`; if (folders.at(-1)?.name !== f) folders.push({ name: f, x: sum / total }); at.set(m.path, (sum + w[i] / 2) / total); sum += w[i] })
    return { at, folders }
  }, [list])
  const goal = (m: Mark) => (m.off || !m.tier ? 0 : reach[level[m.tier]])
  const born = spots.current.size === 0
  useEffect(() => {
    const old = spots.current
    const next = new Map<string, Spot>()
    list.forEach((m, i) => { const o = old.get(m.path); next.set(m.path, { ...m, x: o?.x ?? at.get(m.path)!, h: o?.h ?? 0, v: o?.v ?? 0, goal: goal(m), wait: o ? 0 : born ? 0.5 + (i / list.length) * 1.3 : 0 }) })
    spots.current = next
  }, [list, at])
  useEffect(() => {
    const el = box.current!, c = cv.current!, g = c.getContext('2d')!
    let W = 0, H = 0, raf = 0, last = performance.now(), D = 1
    const size = new ResizeObserver(() => { D = Math.min(2, devicePixelRatio); W = el.clientWidth; H = el.clientHeight; c.width = W * D; c.height = H * D })
    size.observe(el)
    const frame = (now: number) => {
      const dt = Math.min(0.032, (now - last) / 1000); last = now
      const t = now / 1000
      const all = [...spots.current.values()]
      for (const s of all) {
        s.x += ((at.get(s.path) ?? s.x) - s.x) * Math.min(1, dt * 7)
        if (s.wait > 0) { s.wait -= dt; continue }
        for (let k = 0; k < 4; k++) { s.v += ((s.goal - s.h) * 190 - s.v * 6.5) * (dt / 4); s.h += s.v * (dt / 4) }
      }
      const live = all.filter((s) => Math.abs(s.h) > 0.002)
      const k = Math.max(1, H / 260)
      const base = H - 3 * k
      const top = H - 34 * k
      const line = (sway: number) => {
        const p = new Path2D()
        const y = new Float32Array(Math.ceil(W / 2) + 1)
        const who = new Uint8Array(y.length)
        for (const s of live) {
          const h = s.h * top * (1 + sway * (s.goal > 0.3 ? Math.sin(t * 5 + s.x * 40) : 0.4 * Math.sin(t * 3 + s.x * 40)))
          const half = 12 * k + Math.min(Math.abs(h) * 0.72, W * 0.13)
          const mid = s.x * W
          for (let i = Math.max(0, Math.ceil((mid - half) / 2)); i <= Math.min(y.length - 1, (mid + half) / 2); i++) { const v = h * (1 - Math.abs(i * 2 - mid) / half) ** 1.75; if (Math.abs(v) > Math.abs(y[i])) { y[i] = v; who[i] = s.tier && Math.abs(v) > 0.8 * k && Math.abs(s.h) > 0.03 ? level[s.tier] : 0 } }
        }
        p.moveTo(-4, base)
        y.forEach((v, i) => p.lineTo(i * 2, base - v))
        p.lineTo(W + 4, base)
        return { p, y, who }
      }
      g.setTransform(D, 0, 0, D, 0, 0)
      g.clearRect(0, 0, W, H)
      const main = line(0.012)
      const under = new Path2D(main.p); under.lineTo(W + 4, H + 4); under.lineTo(-4, H + 4)
      g.fillStyle = '#eef1fb'; g.fill(under)
      /* The wire takes the colour of what is pulling on it. */
      const draw = ({ y, who }: typeof main) => {
        for (let i = 0; i < y.length - 1;) {
          let j = i + 1
          while (j < y.length - 1 && who[j] === who[i]) j++
          g.beginPath(); g.moveTo(i * 2, base - y[i])
          for (let n = i + 1; n <= j; n++) g.lineTo(n * 2, base - y[n])
          g.strokeStyle = tint[who[i]]; g.stroke()
          i = j
        }
      }
      g.lineJoin = g.lineCap = 'round'
      for (const [sway, a] of [[-0.05, 0.3], [0.06, 0.3], [0.1, 0.15]]) { g.globalAlpha = a; g.lineWidth = 1.5 * k; draw(line(sway)) }
      g.globalAlpha = 1; g.lineWidth = 3.5 * k; draw(main)
      raf = requestAnimationFrame(frame)
    }
    raf = requestAnimationFrame(frame)
    return () => { cancelAnimationFrame(raf); size.disconnect() }
  }, [at])
  const names = list.filter((m) => m.tier && !m.off && level[m.tier] >= 2)
  return (
    <div className="wire" ref={box} role="group" aria-label={label}>
      <canvas ref={cv} aria-hidden="true" onClick={(e) => { if (!onPick) return; const r = e.currentTarget.getBoundingClientRect(); const x = (e.clientX - r.left) / r.width; const near = list.filter((m) => m.tier).sort((a, b) => Math.abs(at.get(a.path)! - x) * (a.tier === 'suppress' ? 3 : 1) - Math.abs(at.get(b.path)! - x) * (b.tier === 'suppress' ? 3 : 1))[0]; if (near) onPick(near.path) }} />
      {names.map((m) => <button type="button" key={m.path} className={`snag ${m.tier} ${picked === m.path ? 'on' : ''} ${at.get(m.path)! > 0.8 ? 'west' : ''}`} style={{ left: `${at.get(m.path)! * 100}%`, '--h': goal(m) } as React.CSSProperties} onClick={() => onPick?.(m.path)}>{m.path.split('/').pop()}</button>)}
      <div className="posts" aria-hidden="true">{folders.map((f, i) => (((folders[i + 1]?.x ?? 1) - f.x) * innerWidth > 52 ? <span key={f.name + i} style={{ left: `${f.x * 100}%` }}>{f.name}</span> : null))}</div>
    </div>
  )
}
