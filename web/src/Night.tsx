import { useEffect, useMemo, useState } from 'react'
import Diff, { Seen } from './Diff'
import Wire from './Wire'
import { check, decide, detail } from './api.ts'
import { attack, say } from './say.ts'
import { level, type Detail, type Event, type State } from './types.ts'

const cut = (p: string) => { const k = p.lastIndexOf('/') + 1; return [p.slice(0, k), p.slice(k)] }
const many = (n: number, one: string, more = `${one}s`) => `${n.toLocaleString('en-GB')} ${n === 1 ? one : more}`
const urgent = (e: Event) => level[e.tier] >= 2 && !e.done
const ago = (at: number) => { const m = Math.round((Date.now() / 1000 - at) / 60); return m < 1 ? 'just now' : m < 60 ? `${many(m, 'minute')} ago` : m < 2880 ? `${many(Math.round(m / 60), 'hour')} ago` : `${Math.round(m / 1440)} days ago` }

export default function Night({ state, setState, nav }: { state: State; setState: (s: State) => void; nav: React.ReactNode }) {
  const { events } = state
  const narrow = () => innerWidth < 900
  const next = (l: Event[]) => l.filter((e) => level[e.tier] > 0 && !e.done).sort((a, b) => level[b.tier] - level[a.tier])[0]?.path
  const [path, setPath] = useState<string | undefined>(() => (narrow() ? undefined : next(events)))
  const [busy, setBusy] = useState('')
  const [bad, setBad] = useState('')
  const [open, setOpen] = useState(false)
  const act = async (what: string, f: () => Promise<State>, then?: (s: State) => void) => {
    setBusy(what); setBad('')
    try { const s = await f(); setState(s); then?.(s) } catch (e) { setBad((e as Error).message) }
    setBusy('')
  }
  const pick = (p?: string) => { setBad(''); if (narrow() && !!p !== !!path) p ? history.pushState({ p }, '') : history.back(); setPath(p); if (narrow()) scrollTo(0, 0) }
  useEffect(() => { const f = () => { if (narrow()) setPath(undefined) }; addEventListener('popstate', f); return () => removeEventListener('popstate', f) }, [])
  const need = events.filter(urgent)
  const small = events.filter((e) => e.tier === 'digest' && !e.done)
  const quiet = events.filter((e) => e.tier === 'suppress')
  const done = events.filter((e) => e.done)
  const marks = useMemo(() => events.map((e) => ({ path: e.path, tier: e.tier, off: !!e.done })), [events])
  const groups = useMemo(() => { const m = new Map<string, Event[]>(); quiet.forEach((e) => { const t = say(e)[0]; m.set(t, [...(m.get(t) ?? []), e]) }); return [...m] }, [events])
  const ev = events.find((e) => e.path === path)
  const row = (e: Event) => { const [dir, f] = cut(e.path); return <li key={e.path}><button type="button" className={`row ${e.tier} ${e.done ? 'done' : ''}`} aria-current={e.path === path} onClick={() => pick(e.path)}><b>{f} <small>{dir}</small></b><span>{e.done ? (e.done === 'kept' ? 'Kept' : 'Put back') : say(e)[0]}</span></button></li> }
  const title = state.tamper ? 'Do not trust this computer yet' : !state.at ? 'Nothing has been checked yet' : need.length ? `${need.length} of ${many(events.length, 'changed file')} ${need.length === 1 ? 'needs' : 'need'} you` : small.length ? 'Nothing urgent' : 'All quiet'
  return (
    <main className={`night ${ev ? 'reading' : ''}`}>
      <div className="sky">
        {nav}
        <div className="head"><h1>{title}</h1><p>{state.tamper ? `The watcher itself was changed: ${state.tamper}.` : `${state.name || 'This computer'}, ${many(state.watched, 'file')} watched${state.at ? `, checked ${ago(state.at)}` : ''}`}<button type="button" className="text" disabled={!!busy} onClick={() => act('check', check, (s) => setPath(narrow() ? undefined : next(s.events)))}>{busy === 'check' ? 'Checking' : state.at ? 'Check again' : 'Check now'}</button></p></div>
        <Wire marks={marks} picked={path} onPick={pick} label="The files that changed, along the wire. The higher the wire is pulled, the more serious the change" />
      </div>
      <div className="ground">
        <div className="list">
          {need.length > 0 && <section><h2>Needs you</h2><ul>{[...need].sort((a, b) => level[b.tier] - level[a.tier]).map(row)}</ul></section>}
          {small.length > 0 && <section><h2>Small changes{small.length > 1 && <button type="button" className="text" disabled={!!busy} onClick={() => act('all', async () => { let s = state; for (const e of small) s = await decide('keep', e.path, e.seen); return s }, (s) => ev?.tier === 'digest' && setPath(narrow() ? undefined : next(s.events)))}>{busy === 'all' ? 'Keeping' : 'Keep all'}</button>}</h2><ul>{small.map(row)}</ul></section>}
          {done.length > 0 && <section><h2>Settled</h2><ul>{done.map(row)}</ul></section>}
          {quiet.length > 0 && <section><h2>Safe to ignore<button type="button" className="text" aria-expanded={open} onClick={() => setOpen(!open)}>{open ? 'Hide' : `Show ${quiet.length}`}</button></h2>{open ? <ul>{quiet.map(row)}</ul> : <p>{groups.map(([t, l]) => `${l.length} ${l.length === 1 ? 'file' : 'files'}: ${t.toLowerCase()}.`).join(' ')}</p>}</section>}
          {!events.length && <p className="none">{state.at ? 'No file has changed since the last approved version.' : 'Run a check to compare this computer with its approved version.'}</p>}
          {bad && !ev && <p className="bad" role="alert">{bad}</p>}
        </div>
        {ev ? <One key={ev.path + state.at} ev={ev} busy={busy} bad={bad} locked={!!state.tamper} back={() => pick(undefined)} decide={(did, seen) => act(did, () => decide(did, ev.path, seen), (s) => { const n = next(s.events); if (narrow()) { history.back() } else setPath(n) })} /> : <div className="one empty"><p>{events.length && !need.length && !small.length ? 'Everything is settled. The wire is still.' : ''}</p></div>}
      </div>
    </main>
  )
}

function One({ ev, busy, bad, locked, back, decide }: { ev: Event; busy: string; bad: string; locked: boolean; back: () => void; decide: (did: 'keep' | 'undo', seen: string) => void }) {
  const [d, setD] = useState<Detail>()
  const [err, setErr] = useState('')
  useEffect(() => { let on = true; detail(ev.path).then((x) => on && setD(x), (e) => on && setErr(e.message)); return () => { on = false } }, [ev.path])
  const [title, why] = say(ev)
  const added = ev.kind === 'added', gone = d?.type === 'gone'
  const known = [...new Set(ev.changes.flatMap((c) => c.attack))]
  return (
    <article className={`one ${ev.tier}`}>
      <button type="button" className="text back" onClick={back}>All files</button>
      <h2>{title}</h2>
      <p className="why">{why}{known.length > 0 && <> A known trick: {known.map((t, i) => <span key={t}>{i > 0 && ', '}<a href={`https://attack.mitre.org/techniques/${t.replace('.', '/')}/`} target="_blank" rel="noreferrer">{attack[t] ?? t}</a></span>)}.</>}</p>
      <p className="path">{ev.path}{d?.link && <> now leads to {d.link}</>}</p>
      {err && <p className="bad">{err}</p>}
      {d && !ev.done && (d.old !== null || d.new !== null) ? <Diff old={d.old ?? ''} now={d.new ?? ''} /> : d && !ev.done && d.type === 'file' ? <p className="none">This is a program, not text, so there are no lines to show.</p> : null}
      {ev.done ? <p className="none">{ev.done === 'kept' ? 'You kept this change. It is the approved version now.' : 'You put the approved version back. The changed file was set aside, not deleted.'}</p>
        : ev.tier !== 'suppress' && !locked && d && (
          <div className="act">
            {d.moved && <p className="bad">This file changed again after the check. Check again before you decide.</p>}
            {bad && <p className="bad" role="alert">{bad}</p>}
            <button type="button" className={`button ${level[ev.tier] > 1 ? 'hot' : ''}`} disabled={!!busy || d.moved || !d.undo} onClick={() => decide('undo', d.seen)}>{busy === 'undo' ? 'One moment' : added ? 'Remove this file' : gone ? 'Bring it back' : 'Put the old one back'}</button>
            <button type="button" className="button plain" disabled={!!busy || d.moved} onClick={() => decide('keep', d.seen)}>{busy === 'keep' ? 'One moment' : gone ? 'Accept that it is gone' : 'Keep this change'}</button>
            {!d.undo && <p className="none">No copy of the old one was kept. Reinstall its package to get it back.</p>}
          </div>)}
      <details><summary>What the engine wrote</summary>{ev.reasons.map((r) => <p key={r}><Seen text={r} /></p>)}</details>
    </article>
  )
}
