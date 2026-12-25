import '@fontsource-variable/familjen-grotesk'
import '@fontsource-variable/spline-sans-mono'
import { lazy, Suspense, useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import Night from './Night'
import { state as load, wake } from './api.ts'
import type { State } from './types.ts'
import './styles.css'

if (!DEMO && location.hash.length > 1) { try { sessionStorage.setItem('t', location.hash.slice(1)) } catch { /* the address still has it */ } }

const Try = DEMO ? lazy(() => import('./Try')) : () => null

function App() {
  const [state, setState] = useState<State>()
  const [bad, setBad] = useState('')
  const [view, setView] = useState(() => (DEMO && location.pathname === '/try' ? 'try' : 'night'))
  useEffect(() => { load().then((s) => setState(DEMO ? { ...s, at: s.at && Date.now() / 1000 - 5 * 3600 } : s), (e) => setBad(e.message)) }, [])
  useEffect(() => { const f = () => setView(DEMO && location.pathname === '/try' ? 'try' : 'night'); addEventListener('popstate', f); return () => removeEventListener('popstate', f) }, [])
  const go = (v: string) => (e: React.MouseEvent) => { e.preventDefault(); if (v !== view) { history.pushState({}, '', v === 'try' ? '/try' : '/'); setView(v); scrollTo(0, 0) } }
  const nav = <header><a className="logo" href="/" onClick={go('night')}>FIM Triage</a>{DEMO && <nav><a href="/" aria-current={view === 'night'} onClick={go('night')}>Last night</a><a href="/try" aria-current={view === 'try'} onPointerEnter={wake} onFocus={wake} onClick={go('try')}>Try to get past it</a></nav>}</header>
  if (bad) return <main className="night"><div className="sky">{nav}<div className="head"><h1>It cannot connect</h1><p>{bad}</p></div></div></main>
  if (view === 'try') return <Suspense fallback={<main className="try"><div className="sky">{nav}</div></main>}><Try nav={nav} /></Suspense>
  return state ? <Night state={state} setState={(s) => setState(DEMO ? { ...s, name: s.name } : s)} nav={nav} /> : <main className="night"><div className="sky">{nav}</div></main>
}
createRoot(document.getElementById('root')!).render(<App />)
