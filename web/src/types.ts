export type Tier = 'suppress' | 'digest' | 'alert' | 'critical'
export const level: Record<Tier, 0 | 1 | 2 | 3> = { suppress: 0, digest: 1, alert: 2, critical: 3 }
export type Change = { kind: string; key: string; old: string; new: string; detail: string; tier: Tier; rules: string[]; attack: string[] }
export type Event = { path: string; kind: string; tier: Tier; reasons: string[]; changes: Change[]; seen: string; done: '' | 'kept' | 'undone'; healed?: boolean }
export type State = { name: string; at: number; tamper: string; events: Event[]; watched: number }
export type Detail = { path: string; seen: string; moved: boolean; undo: boolean; old: string | null; new: string | null; type: string; link: string }
export type Trick = { id: string; path: string; say: string; bad: boolean }
export type Lab = { files: Record<string, string | null>; tricks: Trick[] }
export type Tried = { steps: Event[][]; path?: string; text?: string | null; link?: string }
declare global { const DEMO: boolean }
