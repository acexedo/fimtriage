/*
  The comparing engine. Everything here is plain functions on arrays of lines, so it can run in a worker and be tested.

  1. `matchLines` finds which lines of A are the same as which lines of B. Lines that appear once on each side are
     trusted first (they are landmarks), then the gaps between landmarks are filled in with the shortest edit script.
  2. `compare` turns that into rows. Inside a changed stretch, lines are paired by how alike they are, so one edited
     line is still shown beside its old self even when ten new lines were added above it.
  3. Stretches that were cut from one place and pasted in another are found and marked as moved.
*/

export type Options = { spacing?: boolean; comments?: boolean }
/** What a line counts as when comparing. The text shown is always the real line. */
export function keyOf(line: string, o: Options): string {
  let s = line
  if (o.comments) s = stripComment(s)
  if (o.spacing || o.comments) s = s.replace(/\s+/g, ' ').trim()
  return s
}
function stripComment(s: string) {
  let q = ''
  for (let i = 0; i < s.length; i++) {
    const c = s[i]
    if (q) { if (c === '\\') i++; else if (c === q) q = ''; continue }
    if (c === '"') q = c
    else if (c === '#' || (c === '/' && s[i + 1] === '/' && s[i - 1] !== ':')) return s.slice(0, i)
  }
  return s
}

/** For every line of A, the matching line of B, or -1. Matches never cross. */
export function matchLines(a: string[], b: string[]): Int32Array {
  const ids = new Map<string, number>()
  const id = (s: string) => { let n = ids.get(s); if (n === undefined) ids.set(s, (n = ids.size)); return n }
  const A = Int32Array.from(a, id)
  const B = Int32Array.from(b, id)
  const out = new Int32Array(A.length).fill(-1)
  const weak = new Uint8Array(ids.size) // blank lines and lone brackets are poor landmarks
  for (const [s, n] of ids) if (!/[\p{L}\p{N}]/u.test(s)) weak[n] = 1
  const work: [number, number, number, number][] = [[0, A.length, 0, B.length]]
  while (work.length) {
    let [a0, a1, b0, b1] = work.pop()!
    while (a0 < a1 && b0 < b1 && A[a0] === B[b0]) out[a0++] = b0++
    while (a0 < a1 && b0 < b1 && A[a1 - 1] === B[b1 - 1]) out[--a1] = --b1
    if (a0 >= a1 || b0 >= b1) continue
    const marks = landmarks(A, B, a0, a1, b0, b1, weak)
    if (marks.length) {
      let pa = a0
      let pb = b0
      for (const [i, j] of marks) { work.push([pa, i, pb, j]); out[i] = j; pa = i + 1; pb = j + 1 }
      work.push([pa, a1, pb, b1])
    } else shortest(A, B, a0, a1, b0, b1, out)
  }
  tidy(A, B, out, weak)
  slide(a, b, out)
  return out
}

/** Lines found exactly once on both sides, kept in the longest run that does not cross. */
function landmarks(A: Int32Array, B: Int32Array, a0: number, a1: number, b0: number, b1: number, weak: Uint8Array): [number, number][] {
  const seen = new Map<number, [number, number, number, number]>()
  for (let i = a0; i < a1; i++) { const e = seen.get(A[i]); if (e) e[0]++; else seen.set(A[i], [1, i, 0, 0]) }
  for (let j = b0; j < b1; j++) { const e = seen.get(B[j]); if (e) { e[2]++; e[3] = j } }
  const pairs: [number, number][] = []
  for (const [n, [ca, i, cb, j]] of seen) if (ca === 1 && cb === 1 && !weak[n]) pairs.push([i, j])
  if (!pairs.length) return []
  const tails: number[] = []
  const back = new Int32Array(pairs.length).fill(-1)
  pairs.forEach(([, j], k) => {
    let lo = 0
    let hi = tails.length
    while (lo < hi) { const m = (lo + hi) >> 1; if (pairs[tails[m]][1] < j) lo = m + 1; else hi = m }
    if (lo) back[k] = tails[lo - 1]
    tails[lo] = k
  })
  const run: [number, number][] = []
  for (let k = tails[tails.length - 1]; k !== undefined && k >= 0; k = back[k]) run.push(pairs[k])
  return run.reverse()
}

/** Myers' shortest edit script. If two stretches have almost nothing in common it stops early and leaves them unmatched. */
function shortest(A: Int32Array, B: Int32Array, a0: number, a1: number, b0: number, b1: number, out: Int32Array) {
  const n = a1 - a0
  const m = b1 - b0
  const max = Math.min(n + m, 2600)
  const v = new Int32Array(2 * max + 3)
  const trail: Int32Array[] = []
  const z = max + 1
  for (let d = 0; d <= max; d++) {
    trail.push(v.slice(z - d - 1, z + d + 2))
    for (let k = -d; k <= d; k += 2) {
      let x = k === -d || (k !== d && v[z + k - 1] < v[z + k + 1]) ? v[z + k + 1] : v[z + k - 1] + 1
      let y = x - k
      while (x < n && y < m && A[a0 + x] === B[b0 + y]) { x++; y++ }
      v[z + k] = x
      if (x < n || y < m) continue
      for (let e = d; e >= 0; e--) {
        const w = trail[e]
        const at = (q: number) => w[q + e + 1]
        const kk = x - y
        const pk = kk === -e || (kk !== e && at(kk - 1) < at(kk + 1)) ? kk + 1 : kk - 1
        const px = e ? at(pk) : 0
        const py = e ? px - pk : 0
        while (x > px && y > py && x > 0 && y > 0 && A[a0 + x - 1] === B[b0 + y - 1]) { x--; y--; out[a0 + x] = b0 + y }
        x = px; y = py
      }
      return
    }
  }
}

/**
 * When a new block starts and ends with the same lines as its neighbour (a closing bracket, a blank line), there are
 * several equally short answers. Pick the one a person would: start where a block starts, end where it ends.
 */
function slide(a: string[], b: string[], out: Int32Array) {
  const back = new Int32Array(b.length).fill(-1)
  out.forEach((j, i) => { if (j >= 0) back[j] = i })
  const run = (x: string[], y: string[], xy: Int32Array, yx: Int32Array) => {
    for (let s = 0; s < y.length;) {
      if (yx[s] >= 0) { s++; continue }
      let e = s
      while (e < y.length && yx[e] < 0) e++
      const next = e
      let best = 0
      let top = rate(y, s, e)
      const same = (p: number, q: number) => yx[q] >= 0 && y[p] === y[q] && x[yx[q]] === y[q]
      let down = 0
      while (e + down < y.length && same(s + down, e + down) && (down === 0 || yx[e + down] === yx[e + down - 1] + 1)) { down++; const n = rate(y, s + down, e + down); if (n > top) { top = n; best = down } }
      let up = 0
      while (s - 1 - up >= 0 && same(e - 1 - up, s - 1 - up) && (up === 0 || yx[s - 1 - up] === yx[s - up] - 1)) { up++; const n = rate(y, s - up, e - up); if (n > top) { top = n; best = -up } }
      const len = e - s
      for (let k = 0; k < best; k++) { const i = yx[e + k]; yx[e + k] = -1; yx[s + k] = i; xy[i] = s + k }
      for (let k = 0; k < -best; k++) { const i = yx[s - 1 - k]; yx[s - 1 - k] = -1; yx[e - 1 - k] = i; xy[i] = e - 1 - k }
      s = Math.max(next, s + best + len)
    }
  }
  run(a, b, out, back)
  run(b, a, back, out)
}
const depth = (l?: string) => (l === undefined || !l.trim() ? 0 : l.length - l.trimStart().length)
function rate(l: string[], s: number, e: number) {
  const first = l[s] ?? ''
  const closes = /^\s*[}\])]/.test(first) ? 6 : 0
  return (s === 0 || !l[s - 1].trim() ? 2 : 0) + (e === l.length || !(l[e - 1] ?? '').trim() || !(l[e] ?? '').trim() ? 1 : 0) + (first.trim() ? 2 : 0) - closes - depth(first) * 1.5 - depth(l[e]) * 0.5
}

/** Drop matches that are only a stray bracket or blank line stranded inside a large change. */
function tidy(A: Int32Array, _B: Int32Array, out: Int32Array, weak: Uint8Array) {
  let i = 0
  while (i < out.length) {
    if (out[i] < 0) { i++; continue }
    let j = i
    let strong = false
    while (j < out.length && out[j] >= 0 && (j === i || out[j] === out[j - 1] + 1)) { if (!weak[A[j]]) strong = true; j++ }
    if (!strong && j - i < 3) {
      const before = i > 0 && out[i - 1] < 0 ? gap(out, i, -1) : 0
      const after = j < out.length && out[j] < 0 ? gap(out, j - 1, 1) : 0
      if (before > 2 && after > 2) for (let k = i; k < j; k++) out[k] = -1
    }
    i = j
  }
}
const gap = (out: Int32Array, from: number, way: 1 | -1) => { let n = 0; for (let k = from + way; k >= 0 && k < out.length && out[k] < 0; k += way) n++; return n }

/* ---- inside one line ---- */
export type Bit = { text: string; hit: boolean }
const words = (s: string) => s.match(/[\p{L}\p{N}_]+|\s+|[^\p{L}\p{N}_\s]/gu) ?? []
export function matchWords(x: string[], y: string[]): Int32Array {
  const n = x.length
  const m = y.length
  const out = new Int32Array(n).fill(-1)
  if (n * m > 250000) return out
  const t = new Uint16Array((n + 1) * (m + 1))
  const w = m + 1
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) t[i * w + j] = x[i] === y[j] ? t[(i + 1) * w + j + 1] + (x[i].trim() ? 2 : 1) : Math.max(t[(i + 1) * w + j], t[i * w + j + 1])
  for (let i = 0, j = 0; i < n && j < m;) {
    if (x[i] === y[j] && t[i * w + j] === t[(i + 1) * w + j + 1] + (x[i].trim() ? 2 : 1)) out[i++] = j++
    else if (t[(i + 1) * w + j] >= t[i * w + j + 1]) i++
    else j++
  }
  return out
}
const glue = (list: [string, boolean][]): Bit[] => {
  const out: Bit[] = []
  list.forEach(([text, hit], i) => {
    const mid = !hit && !text.trim() && list[i - 1]?.[1] && list[i + 1]?.[1] // a space between two changed words
    const h = hit || !!mid
    const last = out[out.length - 1]
    if (last && last.hit === h) last.text += text
    else out.push({ text, hit: h })
  })
  return out
}
export function wordDiff(a: string, b: string): [Bit[], Bit[]] {
  const x = words(a)
  const y = words(b)
  const m = matchWords(x, y)
  const used = new Set(m)
  return [glue(x.map((s, i) => [s, m[i] < 0])), glue(y.map((s, j) => [s, !used.has(j)]))]
}
/** 0 to 1: how much of two lines is the same. */
export function likeness(a: string, b: string): number {
  const x = a.match(/[\p{L}\p{N}_.]+|[^\s\p{L}\p{N}_.]/gu) ?? []
  const y = b.match(/[\p{L}\p{N}_.]+|[^\s\p{L}\p{N}_.]/gu) ?? []
  if (!x.length || !y.length) return 0
  const heavy = (s: string) => (/[\p{L}\p{N}]/u.test(s) ? Math.min(6, 1 + s.length / 3) : 0.4)
  const bag = new Map<string, number>()
  let total = 0
  for (const s of y) { bag.set(s, (bag.get(s) ?? 0) + 1); total += heavy(s) }
  let same = 0
  for (const s of x) { total += heavy(s); const n = bag.get(s) ?? 0; if (n) { bag.set(s, n - 1); same += heavy(s) } }
  const first = x[0] === y[0] && /[\p{L}]/u.test(x[0]!) ? 0.12 : 0 // the same setting with a new value
  return Math.min(1, (2 * same) / total + first)
}

/* ---- rows ---- */
export type Kind = 'same' | 'edit' | 'add' | 'cut'
/** One row of the side-by-side view. `a` and `b` are line numbers from 0, or -1. `moved` points at the other end. */
export type Row = { kind: Kind; a: number; b: number; moved?: number }
export type Hunk = { from: number; to: number; add: number; cut: number; edit: number; scope: string }
export type Result = { rows: Row[]; hunks: Hunk[]; stats: { same: number; add: number; cut: number; edit: number; moved: number } }

function pair(a: string[], b: string[], a0: number, a1: number, b0: number, b1: number, rows: Row[]) {
  const n = a1 - a0
  const m = b1 - b0
  if (n * m > 90000 || !n || !m) {
    for (let i = a0; i < a1; i++) rows.push({ kind: 'cut', a: i, b: -1 })
    for (let j = b0; j < b1; j++) rows.push({ kind: 'add', a: -1, b: j })
    return
  }
  const w = m + 1
  const best = new Float32Array((n + 1) * w)
  const like = new Float32Array(n * m)
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) {
    const s = likeness(a[a0 + i], b[b0 + j])
    like[i * m + j] = s
    best[i * w + j] = Math.max(best[(i + 1) * w + j], best[i * w + j + 1], s > 0.5 ? best[(i + 1) * w + j + 1] + s : 0)
  }
  let i = 0
  let j = 0
  const cuts: Row[] = []
  const adds: Row[] = []
  const flush = () => { rows.push(...cuts, ...adds); cuts.length = adds.length = 0 }
  while (i < n || j < m) {
    if (i < n && j < m && like[i * m + j] > 0.5 && Math.abs(best[i * w + j] - (best[(i + 1) * w + j + 1] + like[i * m + j])) < 1e-4) { flush(); rows.push({ kind: 'edit', a: a0 + i++, b: b0 + j++ }) }
    else if (i < n && (j >= m || best[(i + 1) * w + j] >= best[i * w + j + 1])) cuts.push({ kind: 'cut', a: a0 + i++, b: -1 })
    else adds.push({ kind: 'add', a: -1, b: b0 + j++ })
  }
  flush()
}

export function compare(a: string[], b: string[], o: Options = {}): Result {
  const plain = !o.spacing && !o.comments
  const ka = plain ? a : a.map((s) => keyOf(s, o))
  const kb = plain ? b : b.map((s) => keyOf(s, o))
  const m = matchLines(ka, kb)
  const rows: Row[] = []
  let i = 0
  let j = 0
  const until = (ai: number, bj: number) => { pair(ka, kb, i, ai, j, bj, rows); i = ai; j = bj }
  for (let k = 0; k < a.length; k++) if (m[k] >= 0) { until(k, m[k]); rows.push({ kind: 'same', a: i++, b: j++ }) }
  until(a.length, b.length)
  /* With comments ignored, a line that is now empty is not a real difference. */
  if (!plain) for (const r of rows) if ((r.kind === 'cut' && !ka[r.a]) || (r.kind === 'add' && !kb[r.b])) r.kind = 'same'
  const moved = findMoves(rows, ka, kb)
  const stats = { same: 0, add: 0, cut: 0, edit: 0, moved }
  for (const r of rows) stats[r.kind]++
  const hunks: Hunk[] = []
  let h: Hunk | null = null
  const deep = scopes(b)
  const deepA = scopes(a)
  rows.forEach((r, n) => {
    if (r.kind === 'same') { h = null; return }
    if (!h) hunks.push((h = { from: n, to: n, add: 0, cut: 0, edit: 0, scope: '' }))
    h.to = n
    h[r.kind]++
    if (!h.scope) h.scope = (r.b >= 0 ? deep(r.b) : deepA(r.a)) || ""
  })
  return { rows, hunks, stats }
}

function findMoves(rows: Row[], a: string[], b: string[]): number {
  const where = new Map<string, number[]>()
  rows.forEach((r, n) => { if (r.kind === 'add' && b[r.b].trim().length > 3) { const k = b[r.b].trim(); const l = where.get(k); if (l) l.push(n); else where.set(k, [n]) } })
  let total = 0
  for (let n = 0; n < rows.length; n++) {
    const r = rows[n]
    if (r.kind !== 'cut' || r.moved !== undefined) continue
    let bestAt = -1
    let bestLen = 0
    for (const at of (where.get(a[r.a].trim()) ?? []).slice(0, 40)) {
      let len = 0
      let strong = 0
      while (rows[n + len]?.kind === 'cut' && rows[at + len]?.kind === 'add' && rows[at + len].moved === undefined && a[rows[n + len].a].trim() === b[rows[at + len].b].trim()) { if (/[\p{L}\p{N}]{2}/u.test(a[rows[n + len].a])) strong++; len++ }
      if (strong >= 2 && len > bestLen) { bestLen = len; bestAt = at }
    }
    for (let k = 0; k < bestLen; k++) { rows[n + k].moved = bestAt + k; rows[bestAt + k].moved = n + k }
    total += bestLen
    if (bestLen) n += bestLen - 1
  }
  return total
}

/** Names the block a line sits in, by following brackets, or indentation where there are none. */
export function scopes(lines: string[]): (n: number) => string {
  const braces = lines.some((l) => /\{\s*(#.*|\/\/.*)?$/.test(l))
  const at: string[] = new Array(lines.length)
  if (braces) {
    const open: string[] = []
    lines.forEach((raw, n) => {
      const l = stripComment(raw)
      at[n] = open.filter(Boolean).slice(-3).join(' › ')
      let from = 0
      for (let i = 0; i < l.length; i++) {
        if (l[i] === '"') { const e = l.indexOf('"', i + 1); if (e < 0) break; i = e }
        else if (l[i] === '{') { open.push(nameOf(l.slice(from, i))); from = i + 1 }
        else if (l[i] === '}') { open.pop(); from = i + 1 }
      }
      const own = l.match(/^\s*([^{]+)\{\s*$/)
      if (own && nameOf(own[1])) at[n] = open.filter(Boolean).slice(-3).join(' › ')
    })
  } else {
    const open: [number, string][] = []
    lines.forEach((l, n) => {
      if (l.trim()) {
        const d = l.search(/\S/)
        while (open.length && open[open.length - 1][0] >= d) open.pop()
        at[n] = open.map((o) => o[1]).slice(-3).join(' › ')
        if (/:\s*$/.test(l)) open.push([d, nameOf(l.trim().replace(/:\s*$/, ''))])
      } else at[n] = open.map((o) => o[1]).slice(-3).join(' › ')
    })
  }
  return (n) => at[Math.max(0, Math.min(lines.length - 1, n))] ?? ''
}
const nameOf = (s: string) => {
  const t = s.trim().replace(/\s*[?!<>=]*=\s*$/, '').replace(/\s*\([^)]*\)\s*(=>)?\s*$/, '').replace(/^(export|default|public|private|static|async|function|const|class|def|scripted_effect|scripted_trigger)\s+/g, '').trim()
  return t.length > 42 ? `${t.slice(0, 40)}…` : t
}

/* ---- files ---- */
export type Doc = { name: string; lines: string[]; bom: boolean; crlf: boolean; end: boolean }
/** Some programs care about line endings and the invisible mark at the start of a file, so how it was saved is put back. */
export function read(name: string, text: string): Doc {
  const bom = text.charCodeAt(0) === 0xfeff
  const t = bom ? text.slice(1) : text
  const crlf = /\r\n/.test(t)
  const lines = t.split(/\r\n|\n|\r/)
  const end = lines.length > 1 && lines[lines.length - 1] === ''
  if (end) lines.pop()
  if (lines.length === 1 && lines[0] === '') lines.pop()
  return { name, lines, bom, crlf, end }
}
export const write = (lines: string[], like: Doc) => (like.bom ? '\ufeff' : '') + lines.join(like.crlf ? '\r\n' : '\n') + (like.end && lines.length ? (like.crlf ? '\r\n' : '\n') : '')
