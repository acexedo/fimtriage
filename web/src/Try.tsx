import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { Seen } from './Diff'
import Wire from './Wire'
import { edit, lab, trick } from './api.ts'
import { compare } from './compare.ts'
import { say } from './say.ts'
import { level, type Event, type Lab, type Tier, type Trick } from './types.ts'

const tail = (p: string) => p.split('/').pop()!
const word = { suppress: 'Ignored', digest: 'Noted, no alarm', alert: 'Caught', critical: 'Caught' }

export default function Try({ nav }: { nav: React.ReactNode }) {
  const [all, setAll] = useState<Lab>()
  const [path, setPath] = useState('/etc/ssh/sshd_config')
  const [text, setText] = useState<string>()
  const [note, setNote] = useState('')
  const [steps, setSteps] = useState<Event[][]>()
  const [used, setUsed] = useState<Record<string, Tier>>({})
  const [last, setLast] = useState('')
  const [busy, setBusy] = useState(false)
  const [bad, setBad] = useState('')
  const turn = useRef(0)
  const wait = useRef(0)
  useEffect(() => { lab().then(setAll) }, [])
  const files = useMemo(() => (all ? [...new Set([...Object.keys(all.files), ...all.tricks.map((t) => t.path)])].sort() : []), [all])
  const found = steps?.at(-1)
  const top = found && [...found].sort((a, b) => level[b.tier] - level[a.tier])[0]
  const marks = useMemo(() => files.concat((found ?? []).map((e) => e.path).filter((p) => !files.includes(p))).map((p) => ({ path: p, tier: found?.find((e) => e.path === p)?.tier ?? null })), [files, found])
  const area = useRef<HTMLTextAreaElement>(null)
  const bands = useRef<HTMLDivElement>(null)
  /* The lines that differ from the approved file, marked behind the text. */
  const lines = useMemo(() => {
    const now = text?.split('\n') ?? []
    if (text === undefined || now.length > 3000) return []
    const { rows } = compare((all?.files[path] ?? '').split('\n'), now)
    return rows.flatMap((r, i) => (r.kind === 'edit' || r.kind === 'add' ? [r.b] : r.kind === 'cut' ? [(rows.slice(0, i).findLast((x) => x.b >= 0)?.b ?? -1) + 0.94] : []))
  }, [text, path, all])
  const jump = useRef(false)
  useLayoutEffect(() => {
    const a = area.current
    if (!jump.current || !a || !lines.length) return
    jump.current = false
    a.scrollTop = Math.max(0, Math.min(...lines) * parseFloat(getComputedStyle(a).lineHeight) - a.clientHeight * 0.4)
  }, [lines])
  if (!all) return <main className="try"><div className="sky">{nav}</div></main>
  const original = all.files[path]
  const shown = text ?? original ?? ''
  const run = async <T,>(f: () => Promise<T>, then: (x: T) => void) => {
    const me = ++turn.current
    setBusy(true); setBad('')
    try { const x = await f(); if (me === turn.current) then(x) } catch (e) { if (me === turn.current) setBad((e as Error).message) }
    if (me === turn.current) setBusy(false)
  }
  const go = (p: string) => { clearTimeout(wait.current); turn.current++; setBusy(false); setPath(p); setText(undefined); setSteps(undefined); setNote(''); setLast(''); setBad('') }
  const type = (t: string) => {
    setText(t); setLast(''); setNote(''); clearTimeout(wait.current)
    wait.current = window.setTimeout(() => run(() => edit(path, t), (x) => setSteps(x.steps)), 220)
  }
  const use = (t: Trick) => {
    clearTimeout(wait.current)
    setLast(t.id); setNote('')
    run(() => trick(t.id), (x) => {
      jump.current = true; setText(x.text ?? undefined); setSteps(x.steps)
      setNote(x.link ? `This is now a link to ${x.link}` : x.text === null || x.text === undefined ? 'The file is too big to show, or a program' : '')
      const e = [...(x.steps.at(-1) ?? [])].sort((a, b) => level[b.tier] - level[a.tier])[0]
      setUsed((u) => ({ ...u, [t.id]: e?.tier ?? 'suppress' }))
    })
  }
  const early = steps && steps.length > 1 ? steps.slice(0, -1).flat() : []
  const title = busy && !steps ? 'Starting the engine' : top ? word[top.tier] : steps ? 'Ignored' : 'Try to get past it'
  const line = bad || (top ? `${say(top)[0]}. ${say(top)[1]}` : steps ? 'Nothing on the computer is different.' : 'Edit any file on this made-up computer. The real engine judges every key you press.')
  const mine = all.tricks.filter((t) => t.path === path)
  const program = original === null && text === undefined
  const list = (bads: boolean) => { const l = mine.filter((t) => t.bad === bads); return l.length > 0 && <section><h2>{bads ? 'Ways to break in' : 'Honest changes'}</h2><ul>{l.map((t) => <li key={t.id}><button type="button" className={`trick ${used[t.id] ?? ''}`} aria-pressed={last === t.id} onClick={() => use(t)}>{t.say}{used[t.id] && <small>{word[used[t.id]]}</small>}</button></li>)}</ul></section> }
  return (
    <main className="try">
      <div className={`sky ${top?.tier ?? ''}`}>
        {nav}
        <div className="head" aria-live="polite"><h1>{title}</h1><p>{line}{early.length > 0 && !bad && ` It took ${steps!.length} edits. Before the last one: ${word[early.at(-1)!.tier].toLowerCase()}.`}</p></div>
        <Wire marks={marks} picked={path} onPick={go} label="The files on the made-up computer. A change that matters pulls the wire up" />
      </div>
      <div className="ground">
        <nav className="files" aria-label="Files"><label className="pick"><span>File</span><select value={path} onChange={(e) => go(e.target.value)}>{files.map((f) => <option key={f}>{f}</option>)}</select></label><ul>{files.map((f) => <li key={f}><button type="button" aria-current={f === path} onClick={() => go(f)}>{tail(f)} <small>{f.slice(0, f.lastIndexOf('/') + 1)}</small></button></li>)}</ul></nav>
        <div className="pad">
          <p className="path">{path}{shown !== (original ?? '') || steps ? <button type="button" className="text" onClick={() => go(path)}>Start over</button> : null}</p>
          {program || note ? <p className="none">{note || 'This is a program, so there is no text to edit. Try one of the changes beside it.'}</p> : <div className="sheet"><div className="bands" ref={bands} aria-hidden="true">{lines.map((l, i) => <i key={i} className={l % 1 ? 'cut' : ''} style={{ '--l': l } as React.CSSProperties} />)}</div><textarea ref={area} onScroll={(e) => bands.current!.style.setProperty('transform', `translateY(${-e.currentTarget.scrollTop}px)`)} spellCheck={false} autoCapitalize="off" autoCorrect="off" aria-label={`Contents of ${path}`} value={shown} placeholder={original === undefined ? 'This file does not exist yet. Type something to create it.' : ''} onChange={(e) => type(e.target.value)} /></div>}
          {odd(shown) && <p className="none">Hidden in it: <Seen text={odd(shown)!} /></p>}
        </div>
        <div className="tricks">{list(true)}{list(false)}</div>
      </div>
    </main>
  )
}
const odd = (s: string) => s.match(/[\u0000-\u0008\u200b-\u200f\u202a-\u202e]|[\u0400-\u04ff]/)?.[0]
