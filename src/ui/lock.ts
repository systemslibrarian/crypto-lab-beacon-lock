/**
 * The core interaction: lock a message to a round that has not happened yet,
 * then watch the beacon walk toward it.
 *
 * Two buttons per item, on purpose. "Open it" is the honest path and reports
 * that there is simply nothing to decrypt with yet. "Force it with the latest
 * signature" is the break-it-yourself path: it feeds a genuine, correctly
 * signed beacon round — just the wrong one — to the genuine decryptor, and the
 * Fujisaki–Okamoto check rejects it in front of you. A learner who has watched
 * a real signature bounce understands the lock better than one who read a
 * banner saying it would.
 */

import { toHex } from '../core/bytes'
import { ciphertextOverhead, serializeCiphertext } from '../core/tlock'
import { NONCE_BYTES, TAG_BYTES } from '../core/envelope'
import {
  add,
  button,
  clear,
  el,
  elide,
  expert,
  hexBlock,
  honesty,
  liveRegion,
  meter,
  panel,
  stat,
  statRow,
  verdict,
} from './dom'
import { state, type LockedItem, type OpenOutcome } from './state'

const PRESETS = [
  { label: 'Embargoed press release', text: 'Q3 results: revenue up 14%. Under embargo until the bell.' },
  { label: 'Sealed bid', text: 'Bid: 4,250,000 — sealed until the auction closes.' },
  { label: 'Scheduled letter', text: 'A note for the future library staff, to open on the anniversary.' },
]

export function mountLock(host: HTMLElement): void {
  const section = panel(
    'lock',
    'Lock a secret to a future round',
    'Write something, choose how far ahead to lock it, and try to open it early. An ordinary open waits for the target signature. You can also test what happens when the decryptor receives a valid signature for a different round.',
  )

  const message = el('textarea', {
    id: 'lock-message',
    rows: '3',
    class: 'textarea',
    spellcheck: 'false',
  })
  message.value = PRESETS[0]!.text

  const preset = el('select', { id: 'lock-preset' })
  for (const [i, p] of PRESETS.entries()) {
    preset.appendChild(el('option', { value: String(i), text: p.label }))
  }
  preset.addEventListener('change', () => {
    message.value = PRESETS[Number(preset.value)]!.text
  })

  const ahead = el('input', {
    type: 'range',
    id: 'lock-ahead',
    min: '1',
    max: '30',
    step: '1',
    value: '8',
  })
  const aheadOut = el('output', { class: 'ctl-readout', for: 'lock-ahead' })

  const lockBtn = button('Lock it', () => void doLock())
  const controls = el(
    'div',
    { class: 'controls' },
    el(
      'div',
      { class: 'ctl' },
      el('label', { class: 'ctl-label', for: 'lock-preset', text: 'Example' }),
      preset,
    ),
    el(
      'div',
      { class: 'ctl ctl-range' },
      el('label', { class: 'ctl-label', for: 'lock-ahead', text: 'Rounds from now' }),
      ahead,
      aheadOut,
    ),
    lockBtn,
  )

  const messageWrap = el(
    'div',
    { class: 'ctl ctl-wide' },
    el('label', { class: 'ctl-label', for: 'lock-message', text: 'Message to lock' }),
    message,
  )

  const status = liveRegion('Lock result')
  const vault = el('div', { class: 'vault', id: 'lock-vault' })
  const vaultEmpty = el('p', {
    class: 'note',
    text: 'Nothing locked yet.',
  })

  add(
    section,
    messageWrap,
    controls,
    status,
    el('h3', { text: 'Locked ciphertexts' }),
    vaultEmpty,
    vault,
    honesty(
      'Real: the BLS12-381 pairing arithmetic, the identity-based encryption, the AES-256-GCM envelope, and every accept/reject decision. ',
      'Simulated: the beacon itself, which is a ',
      el('code', { text: 'setInterval' }),
      ' in this tab holding one secret scalar, not twenty machines on three continents holding threshold shares. Nothing here reaches the network.',
    ),
    expert(
      'What is actually in a locked item',
      el('p', {
        text:
          'The same hybrid pattern as real tlock, with different parts: tlock timelocks a 16-byte age file key and age seals the document with ChaCha20-Poly1305, while this page timelocks a 32-byte key and seals the text with AES-256-GCM. Either way the timelock covers only the key, so the pairing work is a fixed cost no matter how long the message is. The target round is bound into the AEAD as associated data, so an attacker cannot relabel a ciphertext with a nearer unlock time — the tag stops verifying.',
      }),
      el('p', {
        text:
          'The timelock ciphertext is a triple (U, V, W): U is a 96-byte G2 point, V and W are each 32 bytes here. The round number travels in the clear beside it, because the point of the scheme is that everybody knows when it opens; what they cannot do is arrive early.',
      }),
    ),
  )
  host.appendChild(section)

  function renderAhead(): void {
    const n = Number(ahead.value)
    const seconds = ((n * state.speedMillis) / 1000).toFixed(1)
    aheadOut.textContent = `${n} → opens at round ${state.round + n} (≈ ${seconds} s from now)`
  }
  ahead.addEventListener('input', renderAhead)

  /**
   * The chain epoch the lock receipt above the vault was written under, or
   * null when nothing is shown. A scheme switch or a lab reset discards every
   * ciphertext, so a receipt reading "Locked to round 9" would otherwise sit
   * directly above a vault reading "Nothing locked yet" — two surfaces of one
   * panel disagreeing about whether anything is locked, and a round number
   * that no longer means anything on the restarted chain.
   */
  let statusEpoch: number | null = null

  function renderStatus(): void {
    if (statusEpoch === null || statusEpoch === state.chainEpoch) return
    statusEpoch = null
    clear(status)
  }

  async function doLock(): Promise<void> {
    const text = message.value
    const epoch = state.chainEpoch
    clear(status)
    statusEpoch = state.chainEpoch
    if (!text.trim()) {
      status.appendChild(verdict('warn', 'Nothing to lock', 'type a message first'))
      return
    }
    const target = state.round + Number(ahead.value)
    try {
      const template = PRESETS[Number(preset.value)]!
      const item = await state.lock(text === template.text ? template.label : 'Custom message', text, target)
      if (epoch !== state.chainEpoch) return
      clear(status)
      add(
        status,
        verdict(
          'locked',
          `Locked to round ${target}`,
          `${serializeCiphertext(item.keyCiphertext).length + item.payload.ciphertext.length + NONCE_BYTES} bytes on the wire`,
        ),
        el('p', {
          class: 'note',
          text: `The vault stores the sealed message and its wrapped AES key. The round-${target} signature opens the key. This simulated beacon runs in the same tab.`,
        }),
      )
    } catch (error) {
      if (epoch !== state.chainEpoch) return
      clear(status)
      status.appendChild(
        verdict('warn', 'Cannot lock', error instanceof Error ? error.message : String(error)),
      )
    }
  }

  const cards = new Map<string, ReturnType<typeof renderItem>>()

  function renderVault(): void {
    vaultEmpty.hidden = state.items.length > 0
    if (state.items.length === 0) {
      cards.clear()
      clear(vault)
      return
    }
    for (const item of state.items) {
      let view = cards.get(item.id)
      if (!view) {
        view = renderItem(item)
        cards.set(item.id, view)
        vault.prepend(view.card)
      }
      view.update()
    }
  }

  function renderItem(item: LockedItem) {
    const span = Math.max(1, item.targetRound - item.lockedAtRound)
    const card = el('article', { class: 'vault-item' })
    const result = liveRegion(`Result for ${item.label}`)
    const badge = el('span', { class: 'vault-badge' })
    const progress = meter(`Round ${item.lockedAtRound} → ${item.targetRound}`, span)

    const head = el(
      'header',
      { class: 'vault-head' },
      el('h4', { class: 'vault-title', text: item.label }),
      badge,
    )

    add(
      card,
      head,
      progress.root,
      statRow(
        stat('Target round', String(item.targetRound)),
        stat('Identity', `SHA-256(${item.targetRound})`),
        stat('Plaintext', `${item.plaintextBytes} B`),
        stat('Timelock overhead', `${ciphertextOverhead(32)} B`),
        stat('AEAD overhead', `${NONCE_BYTES + TAG_BYTES} B`),
      ),
      hexBlock(
        elide(toHex(serializeCiphertext(item.keyCiphertext)), 64, 24),
        `Timelock ciphertext for ${item.label}`,
      ),
    )

    const openBtn = button(
      `Open with round ${item.targetRound}`,
      () => void run(() => state.tryOpen(item)),
      'btn-small',
    )
    const forceBtn = button(
      'Force it with the latest signature',
      () => void forceLatest(),
      'btn-small btn-quiet',
    )
    forceBtn.title = 'Feed the latest genuine beacon signature to the decryptor'
    const actions = el('div', { class: 'vault-actions' }, openBtn, forceBtn)
    add(card, actions, result)

    function update(): void {
      const remaining = item.targetRound - state.round
      const reached = remaining <= 0
      const stranded = state.beacon.isHalted && !reached
      const opened = item.opened !== null
      card.className = `vault-item ${opened ? 'is-open' : stranded ? 'is-stranded' : reached ? 'is-ready' : 'is-locked'}`
      badge.textContent = opened ? 'open' : stranded ? 'stranded' : reached ? 'ready' : `${remaining} round${remaining === 1 ? '' : 's'} to go`
      progress.update(state.round - item.lockedAtRound, reached ? `reached at round ${item.targetRound}` : `now at round ${state.round}`)
      forceBtn.disabled = state.round < 1
      if (item.opened !== null && actions.isConnected) {
        const hadFocus = actions.contains(document.activeElement)
        actions.remove()
        const openedVerdict = verdict('ok', 'Opened', `with the beacon’s round-${item.targetRound} signature`)
        openedVerdict.tabIndex = -1
        clear(result)
        add(result, openedVerdict, el('blockquote', { class: 'plaintext', text: item.opened }))
        if (hadFocus) openedVerdict.focus({ preventScroll: true })
      }
    }

    async function run(fn: () => Promise<OpenOutcome>): Promise<void> {
      report(await fn())
    }

    async function forceLatest(): Promise<void> {
      const latest = state.beacon.at(state.round)
      if (!latest) {
        report({ status: 'stranded' })
        return
      }
      const outcome = await state.openWith(item, latest.signature)
      if (!result.isConnected || item.opened !== null || outcome.status === 'opened') return
      clear(result)
      if (outcome.status === 'rejected') {
        add(
          result,
          verdict(
            'ok',
            'Rejected — as it should be',
            `round ${latest.round}’s signature is real, and it is not round ${item.targetRound}’s`,
          ),
          el('p', {
            class: 'note',
            text: 'The decryptor recomputed r from what it recovered and rebuilt U = r·G₂. It did not match the U in the ciphertext, so it returned nothing rather than a plausible-looking 32 bytes.',
          }),
        )
      } else {
        report(outcome)
      }
    }

    function report(outcome: OpenOutcome): void {
      if (!result.isConnected || item.opened !== null || outcome.status === 'opened') return
      clear(result)
      switch (outcome.status) {
        case 'too-early':
          add(
            result,
            verdict(
              'locked',
              'Nothing to decrypt with',
              `at round ${item.targetRound - outcome.roundsRemaining}, round ${item.targetRound} was ${outcome.roundsRemaining} away`,
            ),
            el('p', {
              class: 'note',
              text: 'The simulated beacon had not published the target signature, so the ordinary open did not attempt decryption. Early signing by a threshold of operators would break the timing assumption on a real network.',
            }),
          )
          break
        case 'stranded':
          add(
            result,
            verdict(
              'alarm',
              'Stranded',
              'the beacon has halted before reaching this round — see the outage exhibit',
            ),
          )
          break
        case 'rejected':
          add(result, verdict('alarm', 'Rejected', outcome.reason))
          break
      }
    }

    return { card, update }
  }

  state.subscribe(() => {
    renderAhead()
    renderVault()
    renderStatus()
  })
  renderAhead()
  renderVault()
}
