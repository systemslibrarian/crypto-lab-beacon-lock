/**
 * Exhibit strip, in the shared Crypto Lab layout. The page is long on purpose —
 * each exhibit is the whole story for somebody — so this is the map: one
 * numbered cell per exhibit, one row on a desktop and a grid on a phone, never
 * a sideways scroller. Just below it sit the beacon status readout that every
 * panel depends on and the presenter controls.
 *
 * Every exhibit keeps its plain `#id` anchor, so any section can be linked
 * from a class, an article or a slide.
 */

import { add, button, clear, el } from './dom'
import { state } from './state'

export const SECTIONS: ReadonlyArray<{ id: string; label: string }> = [
  { id: 'intro', label: 'Idea' },
  { id: 'lock', label: 'Lock a secret' },
  { id: 'beacon', label: 'The beacon' },
  { id: 'mechanism', label: 'Mechanism' },
  { id: 'compare', label: 'Three models' },
  { id: 'outage', label: 'If the beacon dies' },
  { id: 'attack', label: 'Break it' },
  { id: 'scope', label: 'Scope' },
  { id: 'challenge', label: 'Challenge' },
]

export function mountNav(host: HTMLElement): void {
  const nav = el('nav', { class: 'exhibit-strip', 'aria-label': 'Exhibits' })
  const list = el('ol', { role: 'list' })
  const links = new Map<string, HTMLAnchorElement>()

  SECTIONS.forEach((section, i) => {
    // The number is aria-hidden, so each link is named by its title alone.
    const a = el(
      'a',
      { class: 'exhibit-strip-item labnav-link', href: `#${section.id}` },
      el('span', { class: 'exhibit-strip-num', 'aria-hidden': 'true', text: String(i + 1).padStart(2, '0') }),
      ` ${section.label}`,
    )
    links.set(section.id, a)
    list.appendChild(el('li', {}, a))
  })

  const resetBtn = button('Reset lab', () => state.reset(), 'btn-quiet btn-small')
  resetBtn.title = 'Restart the beacon at round 1 and discard every locked ciphertext'

  const status = el('p', {
    class: 'labnav-status',
    role: 'status',
    'aria-live': 'polite',
    'aria-label': 'Beacon status',
  })

  add(nav, list, el('div', { class: 'labnav-actions' }, status, resetBtn))
  host.appendChild(nav)

  function renderStatus(): void {
    clear(status)
    const locked = state.items.filter((i) => i.opened === null).length
    add(
      status,
      el('span', { class: 'labnav-round', text: `round ${state.round}` }),
      el('span', { class: 'labnav-sep', 'aria-hidden': 'true', text: '·' }),
      el('span', {
        text: state.beacon.isHalted ? 'beacon halted' : state.running ? 'ticking' : 'paused',
      }),
      el('span', { class: 'labnav-sep', 'aria-hidden': 'true', text: '·' }),
      el('span', { text: `${locked} still locked` }),
    )
  }
  state.subscribe(renderStatus)
  renderStatus()

  // Scroll spy. Purely an affordance — the anchors work without it.
  if ('IntersectionObserver' in window) {
    const visible = new Set<string>()
    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) visible.add(entry.target.id)
          else visible.delete(entry.target.id)
        }
        const current = SECTIONS.find((s) => visible.has(s.id))
        for (const [id, a] of links) {
          const isCurrent = current?.id === id
          a.classList.toggle('is-current', isCurrent)
          if (isCurrent) a.setAttribute('aria-current', 'true')
          else a.removeAttribute('aria-current')
        }
      },
      { rootMargin: '-120px 0px -55% 0px' },
    )
    for (const section of SECTIONS) {
      const node = document.getElementById(section.id)
      if (node) observer.observe(node)
    }
  }
}
