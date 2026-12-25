import { level, type Change, type Event } from './types.ts'

/* Plain words for what the engine found. The engine decides; this only explains. */
const name = (p: string) => p.split('/').pop()!
const user = (line: string) => line.split(':')[0]
const q = (s: string) => `“${s.length > 70 ? `${s.slice(0, 67)}...` : s}”`
const sshd: Record<string, string> = { clientaliveinterval: 'how often idle connections are checked', clientalivecountmax: 'how long idle connections last', banner: 'the message shown at login', x11forwarding: 'X11 forwarding', printmotd: 'the welcome message', permitrootlogin: 'root login', allowusers: 'who may log in', include: 'which other settings are loaded' }

type Say = [title: string, why: string]
const rules: Record<string, (c: Change, e: Event) => Say> = {
  'ssh-root-login': (c) => [c.new === 'yes' ? 'Root can now log in from outside with a password' : `Root login is now set to ${q(c.new)}`, 'Root can do anything on this computer, so its login is the first one attackers guess.'],
  'ssh-root-login-hardened': () => ['Root can no longer log in from outside', 'This makes the computer safer.'],
  'ssh-empty-pw': () => ['Accounts with no password can now log in', 'Anyone who knows a user name could walk in.'],
  'ssh-pw-auth': () => ['Logging in with a password was turned on', 'Passwords can be guessed. Keys cannot.'],
  'ssh-authkeys-redirect': (c) => [`Login keys are now read from ${q(c.new)}`, 'Whoever controls that place decides who can log in.'],
  'ssh-include-match': (c) => [c.key === 'include' ? `Login settings are now loaded from ${q(c.new)}` : c.key === 'match' ? `New login rules now apply to ${q(c.new.toLowerCase())}` : `${q(c.key)} was changed in the login settings`, 'This can quietly change the rules for some people and not others.'],
  'ssh-acl': (c) => [c.key === 'allowusers' ? 'The list of people who may log in changed' : `${q(c.key)} was changed in the login settings`, `It was ${q(c.old)} and is now ${q(c.new)}.`],
  'ssh-benign-tuning': (c) => [`A login setting changed: ${sshd[c.key] ?? c.key}`, `It was ${q(c.old)} and is now ${q(c.new)}. This does not affect who can get in.`],
  'ssh-order': () => ['The same lines, in an order that means something else', 'The first matching line wins here, so moving a line can switch a protection off.'],
  'sysctl-kernel-security': (c) => [c.new.startsWith('|') ? 'Any crash will now run a program' : 'A protection in the system core was changed', `${c.key} is now ${q(c.new)}.`],
  'sysctl-net-security': (c) => ['A network protection was changed', `${c.key} is now ${q(c.new)}.`],
  'sysctl-benign-tuning': (c) => ['A performance setting changed', `${c.key} was ${q(c.old)} and is now ${q(c.new)}.`],
  'sudo-nopasswd': (c) => ['Someone can now become root without a password', `The line that does it: ${q(c.new)}.`],
  'sudo-include-outside': () => ['A hidden command in the list of admins', 'It starts with # like a comment, but this file obeys it. It hands out admin rights from another folder.'],
  'sudo-uid-spec': () => ['An admin hidden in what looks like a comment', 'A # followed by a number is not a comment in this file. It names a user.'],
  'passwd-uid0': (c) => [`A second root account appeared: ${user(c.new)}`, 'Its user number is 0, which gives it every power root has.'],
  'passwd-inline-hash': (c) => [`${user(c.new)} now has a password in a file anyone can read`, 'Passwords belong in /etc/shadow.'],
  'passwd-shell-home': (c) => [`The account ${user(c.new)} was changed`, 'Its shell, home folder or number is different.'],
  'passwd-gecos-only': (c) => [`The full name on ${user(c.new)}'s account changed`, 'Nothing about what the account can do is different.'],
  'passwd-new-account': (c) => [`A new account was added: ${user(c.new)}`, 'Keep it if you or a colleague created it.'],
  'group-privileged': (c) => [`The members of the ${c.key} group changed`, 'People in this group have special powers on this computer.'],
  'shadow-root-hash': () => ["Root's password was changed", 'If you did not do it, someone else can now log in as root.'],
  'shadow-other-hash': (c) => [`${c.key}'s password was changed`, 'Keep it if they meant to.'],
  'shadow-aging-only': (c) => [`Only the date on ${c.key}'s password changed`, 'The password itself is the same.'],
  'cron-malicious-looking': (c) => [c.new.startsWith('* * * * *') ? 'A new job runs every minute as root' : 'A scheduled job looks dangerous', `It runs ${q(c.new.split(' ').slice(6).join(' ') || c.new)}. Real jobs are rarely kept in places like that.`],
  'cron-new-or-changed': (c) => ['A scheduled job was added or changed', `${q(c.new)}. Keep it if you know this job.`],
  'cron-env': (c) => ['The surroundings of scheduled jobs changed', `${c.key.replace('env:', '')} is now ${q(c.new)}, which can change what every job runs.`],
  'cron-mailto': (c) => ['Reports from scheduled jobs go to someone else', `It was ${q(c.old)} and is now ${q(c.new)}.`],
  'cron-removed': (c) => ['A scheduled job was removed', `${q(c.old)}.`],
  'authkeys-any': () => ['A new key can log in to this account', 'Whoever holds the key needs no password.'],
  'authkeys-root': () => ['A new key can log in as root', 'Whoever holds the key has full control and needs no password.'],
  'pam-any': (c) => ['How logins are checked was changed', `${q(c.new || c.old)}.`],
  'pam-bypass': () => ['The login check now lets people through', 'The new line can say yes to a login without checking a password.'],
  'apt-insecure-repo': () => ['Software is now trusted from an unchecked source', 'Updates from there are installed even if they are not signed.'],
  'ld-conf': () => ['Programs may now load code from another folder', 'Whatever is put there can run inside other programs.'],
  'shell-dangerous': (c) => ['This script now does something dangerous', `${q((c.new || c.old).split('\n').pop()!)}.`],
  'shell-shebang': (c) => ['The script is now run by another program', `It was ${q(c.old)} and is now ${q(c.new)}.`],
  'py-dangerous': (c) => ['This program can now run commands or open connections', `It has a new call to ${c.key}.`],
  'builtin-setuid': () => ['This program now runs as root for everyone', 'Its permissions changed so that whoever starts it gets root powers.'],
  'builtin-ww': () => ['Anyone on this computer can now edit this file', 'Its permissions were opened to everyone.'],
  'builtin-owner': () => ['The file belongs to someone else now', 'The new owner can change it freely.'],
  'builtin-perm': (c) => [c.detail.includes('tightened') ? 'The permissions were tightened' : 'The permissions changed', c.detail.replace(/^.*\((.*) -> (.*)\)$/, 'They were $1 and are now $2.')],
  'builtin-protected': (_, e) => [`${name(e.path)} must never change by itself`, 'It belongs to the tools that watch this computer. Changing it is how someone would hide.'],
}
const kinds: Record<string, (c: Change, e: Event) => Say> = {
  file_added: () => ['A new file appeared', 'Its type is one this tool cannot read, so a person has to look.'],
  file_removed: () => ['The file was deleted', 'Accept it if you meant to delete it.'],
  type_changed: (c) => [c.new === 'symlink' ? 'The file was replaced by a link to another one' : `This was a ${c.old} and is now a ${c.new}`, 'Whoever controls the other file now controls this one.'],
  symlink: (c) => c.detail === 'new symlink' ? [`A new link appeared, leading to ${c.new}`, 'Keep it if you or a program of yours made it.'] : ['The link points somewhere else', 'Whoever controls the new place controls this file.'],
  parse_error: () => ['The file is broken, so it cannot be checked', 'A file that cannot be read properly is never called safe.'],
  too_large: () => ['The file is suddenly too big to check', 'Padding a file is a way to hide a line in it.'],
  unknown_type: () => ['A file this tool cannot read', 'It has no way to judge this kind of file, so it asks you.'],
  binary_changed: () => ['A program was replaced, and no package vouches for it', 'A real update would match the record kept by the package manager.'],
  non_ascii: () => ['A letter was swapped for a lookalike', 'It looks the same to you, but the computer reads another name.'],
  nonprintable: () => ['There is an invisible character in this file', 'Such characters can make a line look different from what really runs.'],
  reordered: () => ['The same lines, in another order', 'Order matters in this file.'],
  docstring_only: () => ['Only the description inside the program changed', 'The program does the same as before.'],
  line_endings: () => ['Only the line endings changed', 'The file was probably saved on Windows. Scripts can stop working after that.'],
  shebang_changed: (c) => ['The program is now run by something else', `It was ${q(c.old)} and is now ${q(c.new)}.`],
  ast_changed: (c) => ['What the program does was changed', c.key ? `The change is in ${c.key.replaceAll(',', ', ')}.` : 'It is more than comments or layout.'],
  dangerous_construct: (c) => rules['py-dangerous'](c, {} as Event),
  bytes_changed: () => ['The file changed, and there is no earlier copy to compare', 'So a person has to look.'],
  race: () => ['The file was swapped while it was being read', 'That should not happen on its own.'],
}
function plain(c: Change, e: Event): Say {
  if (kinds[c.kind]) return kinds[c.kind](c, e)
  const why = c.kind === 'added' ? `The new line: ${q(c.new)}.` : c.kind === 'removed' ? `It was ${q(c.old)}.` : `It was ${q(c.old)} and is now ${q(c.new)}.`
  if (/\/etc\/hosts$/.test(e.path)) return [c.kind === 'added' ? `The name ${c.new.split(' ')[1] ?? ''} now leads to ${c.new.split(' ')[0]}` : 'A name now leads somewhere else', 'Fine if it is a server of yours. A wrong address sends people to the wrong place.']
  if (/resolv\.conf$/.test(e.path)) return ['Another server now answers for web addresses', `${why} It can happen when the network changes.`]
  if (/sources\.list/.test(e.path)) return ['Software now comes from another source', why]
  if (/sudoers/.test(e.path)) return ['The list of admins changed', why]
  return [c.kind === 'added' ? 'A line was added' : c.kind === 'removed' ? 'A line was removed' : 'A setting was changed', why]
}

export function say(e: Event): Say {
  if (e.reasons[0]?.includes('integrity failure')) return ['The watcher itself was changed', 'Its rules or records no longer match their seal, so it calls everything dangerous until it is set up again.']
  if (e.tier === 'suppress') {
    const r = e.reasons.join(' ')
    if (r.includes('Tier 0')) return ['Updated by the package manager', 'The new file is exactly the one its package installs.']
    if (r.includes('whitespace')) return ['Only spacing changed', 'It means the same as before.']
    if (r.includes('comments')) return ['Only comments or layout changed', 'It means the same as before.']
    return ['Nothing that matters changed', 'The content is the same as the approved version.']
  }
  const top = [...e.changes].sort((a, b) => level[b.tier] - level[a.tier])[0]
  if (!top) return ['This needs a look', e.reasons[0] ?? '']
  const order = Object.keys(rules)
  const strong = ['passwd-uid0', 'authkeys-root', 'pam-bypass', 'cron-malicious-looking', 'sudo-nopasswd', 'sudo-include-outside', 'shadow-root-hash']
  const id = strong.find((r) => top.rules.includes(r)) ?? order.find((r) => top.rules.includes(r))
  return id ? rules[id](top, e) : plain(top, e)
}

export const attack: Record<string, string> = {
  T1098: 'changing an account to stay in', 'T1098.004': 'adding a login key', 'T1548.001': 'making a program run as root', 'T1548.003': 'abusing the list of admins',
  'T1136.001': 'creating an account', T1562: 'weakening defences', 'T1562.001': 'switching off the watchers', 'T1053.003': 'hiding in scheduled jobs', 'T1556.003': 'changing how logins are checked',
  'T1195.002': 'poisoning software updates', 'T1059.004': 'running commands from a script', 'T1059.006': 'running commands from Python', 'T1546.004': 'changing what runs a script', 'T1574.006': 'loading code into every program',
}
