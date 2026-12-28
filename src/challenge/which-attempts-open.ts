/**
 * Challenge game: which attempts open the message?
 *
 * Eight attempts, each on its own message that is locked to a round of one of two beacons. The
 * student predicts which attempts open their message. Then the lab makes two beacons, locks every
 * message with its own timelock encryption, and really tries to open them.
 */
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments'

import { SimulatedBeacon, roundMessage, signRound } from '../core/beacon'
import { G1, g2Base, randomScalar, type G1Point, type G2Point } from '../core/bls'
import { beU64 } from '../core/bytes'
import { open, randomKey, seal } from '../core/envelope'
import { decrypt, encrypt } from '../core/tlock'
import { flipBit } from '../ui/bits'
import { createScenarioGame, drawAnswers, pick, randomBelow, yesOrNo, type Outcome } from './scenario-game'

const NAMES = ['T1', 'T2', 'T3', 'T4', 'T5', 'T6', 'T7', 'T8'] as const
/** At least 3 and at most 4 attempts open their message. */
const LEAST = 3
const MOST = 4
const LAST_ROUND = 12
const BEACONS = ['north', 'south'] as const

export type BeaconName = (typeof BEACONS)[number]
type Source = 'beacon' | 'operator' | 'forged' | 'identity_point'
type Alteration = 'nothing' | 'U' | 'V' | 'W' | 'payload' | 'round_label'
export type Attempt = {
  attempt: string
  locked_to: { beacon: BeaconName; round: number }
  signature: { from: Source; beacon: BeaconName; round: number }
  altered: Alteration
}
export type LatestRounds = { north: number; south: number }
export interface Scenario {
  readonly latest: LatestRounds
  readonly attempts: readonly Attempt[]
}

export const rules = yesOrNo({
  exercise: 'which-attempts-open',
  noun: 'attempt',
  shape: 'True if the attempt opens the message, False if not.',
  yes: 'that it opens the message',
  no: 'that it does not open the message',
})

/* ---------- The answers on paper ---------- */

export interface Reading {
  readonly right: boolean
  readonly careless: Readonly<Record<string, boolean>>
}
export function readAttempt(latest: LatestRounds, { locked_to: lock, signature: source, altered }: Attempt): Reading {
  const signed = source.from === 'beacon' || source.from === 'operator'
  const exists = source.from === 'operator' || (source.from === 'beacon' && source.round <= latest[source.beacon])
  const sameBeacon = source.beacon === lock.beacon
  const sameRound = source.round === lock.round
  const intact = altered === 'nothing'
  const fits = sameBeacon && sameRound
  return {
    right: exists && fits && intact,
    careless: {
      aLaterSignatureAlsoOpens: exists && sameBeacon && source.round >= lock.round && intact,
      aChangeDoesNoHarm: exists && fits,
      nothingOpensBeforeItsTime: source.from === 'beacon' && exists && fits && intact,
      onlyTheOperatorCanOpen: source.from === 'operator' && fits && intact,
      doesNotLookAtTheClock: signed && fits && intact,
      looksOnlyAtTheRound: (exists || !signed) && sameRound && intact,
    },
  }
}

/* ---------- Drawing a scenario ---------- */

const KINDS = ['opens', 'operator', 'later', 'earlier', 'not yet', 'other beacon', 'forged', 'identity', 'altered', 'altered'] as const
/** A random whole number from `low` to `high`, both included. */
const between = (low: number, high: number): number => low + randomBelow(high - low + 1)

function randomAttempt(name: string, latest: LatestRounds): Attempt {
  const beacon = pick(BEACONS)
  const now = latest[beacon]
  const attempt = (from: Source, locked: number, round = locked, altered: Alteration = 'nothing', signer = beacon): Attempt => ({
    attempt: name,
    locked_to: { beacon, round: locked },
    signature: { from, beacon: signer, round },
    altered,
  })
  switch (pick(KINDS)) {
    case 'opens':
      return attempt('beacon', between(1, now))
    case 'operator':
      return attempt('operator', between(now + 1, LAST_ROUND))
    case 'later': {
      const round = between(2, now)
      return attempt('beacon', between(1, round - 1), round)
    }
    case 'earlier': {
      const round = between(1, now)
      return attempt('beacon', between(round + 1, LAST_ROUND), round)
    }
    case 'not yet':
      return attempt('beacon', between(now + 1, LAST_ROUND))
    case 'other beacon': {
      const other = beacon === 'north' ? 'south' : 'north'
      const round = between(1, latest[other])
      return attempt('beacon', round, round, 'nothing', other)
    }
    case 'forged':
      return attempt('forged', between(1, LAST_ROUND))
    case 'identity':
      return attempt('identity_point', between(1, LAST_ROUND))
    case 'altered': {
      const round = between(1, now)
      return attempt(pick(['beacon', 'operator'] as const), round, round, pick(['U', 'V', 'W', 'payload', 'round_label'] as const))
    }
  }
}

/** Draw the answers first, then attempts that have them and that catch every careless reader. */
export function drawScenario(): Scenario {
  let answers = drawAnswers(NAMES.length, LEAST)
  while (answers.filter(Boolean).length > MOST) answers = drawAnswers(NAMES.length, LEAST)
  for (;;) {
    const latest = { north: between(5, 9), south: between(5, 9) }
    const attempts = NAMES.map((name, place) => {
      let one = randomAttempt(name, latest)
      while (readAttempt(latest, one).right !== answers[place]) one = randomAttempt(name, latest)
      return one
    })
    const readings = attempts.map((one) => readAttempt(latest, one))
    if (Object.keys(readings[0]!.careless).every((reader) => readings.some((one) => one.careless[reader] !== one.right))) return { latest, attempts }
  }
}

/* ---------- Running one attempt ---------- */

const TEXT = 'The vote tally is sealed until the polls close.'
type Beacons = Readonly<Record<BeaconName, SimulatedBeacon>>

/** A fresh beacon that has published every round up to `latest`. It is not the beacon of the exhibits. */
function newBeacon(latest: number): SimulatedBeacon {
  const beacon = new SimulatedBeacon({ periodSeconds: 3, genesisTime: 0, scheme: 'unchained' })
  beacon.advanceTo(latest)
  return beacon
}

function signatureFor({ from, beacon, round }: Attempt['signature'], beacons: Beacons): G1Point | undefined {
  if (from === 'beacon') return beacons[beacon].at(round)?.signature
  if (from === 'identity_point') return G1.Point.ZERO as G1Point
  return signRound(from === 'operator' ? beacons[beacon].keys.secret : randomScalar(), roundMessage(round))
}

async function runAttempt(one: Attempt, beacons: Beacons): Promise<Outcome<boolean>> {
  const { beacon, round } = one.locked_to
  const source = one.signature
  const key = randomKey()
  let { ciphertext } = encrypt(beacons[beacon].keys.publicKey, roundMessage(round), key, round, beacon)
  let payload = await seal(key, TEXT, beU64(round))
  if (one.altered === 'U') ciphertext = { ...ciphertext, U: g2Base().multiply(randomScalar()) as G2Point }
  if (one.altered === 'V') ciphertext = { ...ciphertext, V: flipBit(ciphertext.V, 3, 1) }
  if (one.altered === 'W') ciphertext = { ...ciphertext, W: flipBit(ciphertext.W, 3, 1) }
  if (one.altered === 'round_label') ciphertext = { ...ciphertext, round: round > 1 ? round - 1 : 2 }
  if (one.altered === 'payload') payload = { ...payload, ciphertext: flipBit(payload.ciphertext, 5, 1) }

  const outcome = (why: string, signature_found: boolean, lock_opened: boolean, message_opened: boolean): Outcome<boolean> => ({
    answer: message_opened,
    why,
    evidence: { signature_found, lock_opened, message_opened },
  })
  const signature = signatureFor(source, beacons)
  if (!signature) return outcome(`The beacon ${source.beacon} has not published round ${source.round} yet, so there was no signature to try.`, false, false, false)
  const unlocked = decrypt(signature, ciphertext)
  if (!unlocked.ok) {
    const tried =
      source.from === 'forged' ? 'The forged signature' : source.from === 'identity_point' ? 'The identity element' : `The signature of ${source.beacon} on round ${source.round}`
    const changed = ['U', 'V', 'W'].includes(one.altered) ? `, and ${one.altered} was changed.` : '.'
    return outcome(`${tried} did not open the lock. The message was locked to round ${round} of ${beacon}${changed}`, true, false, false)
  }
  // The reader takes the round from the header, and the header is the associated data of the payload.
  if ((await open(unlocked.message, payload, beU64(ciphertext.round))) !== TEXT) {
    const what = one.altered === 'round_label' ? 'the round label' : 'the sealed message'
    return outcome(`The lock opened, but ${what} was changed, so AES-GCM refused the message.`, true, true, false)
  }
  const early = beacons[source.beacon].at(source.round) ? '' : ` The operator of ${source.beacon} signed it before its time.`
  return outcome(`It opened with the signature of ${source.beacon} on round ${source.round}, which is exactly the round of the lock.${early}`, true, true, true)
}

/** Run all attempts, with a short pause after each one so that the page stays alive. */
export async function runAttempts({ latest, attempts }: Scenario): Promise<Outcome<boolean>[]> {
  const beacons: Beacons = { north: newBeacon(latest.north), south: newBeacon(latest.south) }
  const outcomes: Outcome<boolean>[] = []
  for (const one of attempts) {
    outcomes.push(await runAttempt(one, beacons))
    await new Promise((resume) => setTimeout(resume, 0))
  }
  return outcomes
}

/** One fresh game for the browser Challenge. */
export function createBeaconGame(scenario: Scenario = drawScenario()): StudentGame<boolean[]> {
  return createScenarioGame(rules, {
    info: { latest_round: { ...scenario.latest }, attempts: structuredClone(scenario.attempts) as Attempt[] },
    names: scenario.attempts.map((one) => `attempt ${one.attempt}`),
    run: () => runAttempts(scenario),
  })
}
