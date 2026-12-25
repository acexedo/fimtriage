import { useMemo, useState } from 'react'
import { compare, wordDiff, type Bit } from './compare.ts'

const odd = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]|[^\u0000-\u024f\u2010-\u2027\u2190-\u22ff]/u
const names: Record<string, string> = { '\u202e': 'reverses text', '\0': 'null', '\r': 'Windows line end', '\u200b': 'zero width' }
/** Text with every character that hides or pretends written out. */
export function Seen({ text }: { text: string }) {
  if (!odd.test(text)) return <>{text}</>
  return <>{[...text].map((c, i) => (odd.test(c) ? <mark key={i} title={`U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`}>{names[c] ?? (/\p{L}/u.test(c) ? `${c} is not a Latin letter` : `U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`)}</mark> : c))}</>
}
const Bits = ({ bits }: { bits: Bit[] }) => <>{bits.map((b, i) => (b.hit ? <b key={i}><Seen text={b.text} /></b> : <Seen key={i} text={b.text} />))}</>

export default function Diff({ old, now }: { old: string; now: string }) {
  const [all, setAll] = useState(false)
  const d = useMemo(() => {
    const cut = (t: string) => { const l = t.split('\n'); if (l.at(-1) === '') l.pop(); return l }
    const a = cut(old), b = cut(now)
    const { rows } = compare(a, b)
    const near = new Uint8Array(rows.length)
    rows.forEach((r, i) => { if (r.kind !== 'same') for (let k = Math.max(0, i - 2); k <= Math.min(rows.length - 1, i + 2); k++) near[k] = 1 })
    return { a, b, rows, near }
  }, [old, now])
  const out: React.ReactNode[] = []
  let gap = 0
  d.rows.forEach((r, i) => {
    if (!all && !d.near[i]) { gap++; return }
    if (gap) { out.push(<i key={`g${i}`} />); gap = 0 }
    if (r.kind === 'same') out.push(<p key={i}><s>{r.b + 1}</s><code><Seen text={d.b[r.b]} /></code></p>)
    else {
      const w = r.kind === 'edit' ? wordDiff(d.a[r.a], d.b[r.b]) : null
      if (r.a >= 0) out.push(<p key={`${i}a`} className="was"><s>{r.a + 1}</s><code>{w ? <Bits bits={w[0]} /> : <Seen text={d.a[r.a]} />}</code></p>)
      if (r.b >= 0) out.push(<p key={`${i}b`} className="now"><s>{r.b + 1}</s><code>{w ? <Bits bits={w[1]} /> : <Seen text={d.b[r.b]} />}</code></p>)
    }
  })
  return <div className="diff"><div className="lines" tabIndex={0} role="region" aria-label="What changed in the file">{out}</div>{d.near.includes(0) && <button type="button" className="text" onClick={() => setAll(!all)}>{all ? 'Show only the change' : 'Show the whole file'}</button>}</div>
}
