import { describe, expect, it } from 'vitest'

import fixture from '../../python/fixtures/attempts.json'
import { createBeaconGame, drawScenario, readAttempt, runAttempts, type Attempt, type Scenario } from './which-attempts-open'

/** Attempts with answers worked out by hand. The Python kit reproduces the same file. */
const byHand = fixture.scenarios.map((one) => ({
  why: one.why,
  scenario: { latest: one.latest_round, attempts: one.attempts as Attempt[] } satisfies Scenario,
  opens: one.opens,
}))

/** A student's program, written again here from the rules of the game. */
const judge = ({ latest, attempts }: Scenario, wantsTheExactRound = true): boolean[] =>
  attempts.map(({ locked_to, signature, altered }) => {
    if (altered !== 'nothing' || signature.beacon !== locked_to.beacon) return false
    if (signature.from === 'beacon' ? signature.round > latest[signature.beacon] : signature.from !== 'operator') return false
    return wantsTheExactRound ? signature.round === locked_to.round : signature.round >= locked_to.round
  })

describe('Which attempts open Challenge', () => {
  it('reproduces every attempt that was worked out by hand, on the real curve', async () => {
    expect(byHand).toHaveLength(3)
    for (const { why, scenario, opens } of byHand) {
      expect(opens, why).toHaveLength(8)
      expect((await runAttempts(scenario)).map((one) => one.answer), why).toEqual(opens)
      expect(judge(scenario), why).toEqual(opens)
      expect(scenario.attempts.map((one) => readAttempt(scenario.latest, one).right), why).toEqual(opens)
    }
  }, 60_000)

  it('gives the program the latest rounds and the attempts, and nothing about the outcome', async () => {
    const { scenario } = byHand[1]!
    expect(await createBeaconGame(scenario).oracles.info!(null)).toEqual({ latest_round: scenario.latest, attempts: scenario.attempts })
  })

  it('is won in fresh games by asking for the exact round, and never by accepting a later one', async () => {
    for (let trial = 0; trial < 3; trial += 1) {
      const scenario = drawScenario()
      const game = createBeaconGame(scenario)
      expect(await game.finish(game.parseResult(judge(scenario)))).toMatchObject({ won: true, title: 'All 8 predictions are right' })
      const careless = createBeaconGame(scenario)
      const lost = await careless.finish(careless.parseResult(judge(scenario, false)))
      expect(lost.won).toBe(false)
      expect(lost.detail).toMatch(
        /^Your program predicted that it opens the message\. The signature of (north|south) on round \d+ did not open the lock\. The message was locked to round \d+ of \1\./,
      )
    }
  }, 60_000)

  it('draws all 126 lists of answers, and all six careless rules fail every time', () => {
    const lists = new Set<string>()
    for (let draw = 0; draw < 3000; draw += 1) {
      const scenario = drawScenario()
      const readings = scenario.attempts.map((one) => readAttempt(scenario.latest, one))
      const right = readings.map((one) => one.right)
      expect(judge(scenario)).toEqual(right)
      expect([3, 4]).toContain(right.filter(Boolean).length)
      expect(Object.keys(readings[0]!.careless)).toHaveLength(6)
      for (const reader of Object.keys(readings[0]!.careless)) expect(readings.map((one) => one.careless[reader]), reader).not.toEqual(right)
      lists.add(right.join())
    }
    // Some list is missing after 3,000 draws with a chance of about 1 in 180 million.
    expect(lists.size).toBe(126)
  }, 30_000)

  it('says what opened the message, or what stopped the attempt', async () => {
    const attempt = (from: Attempt['signature']['from'], round: number, altered: Attempt['altered'] = 'nothing', signer: 'north' | 'south' = 'north'): Attempt => ({
      attempt: 'T1', locked_to: { beacon: 'north', round: 5 }, signature: { from, beacon: signer, round }, altered,
    })
    const attempts = [attempt('operator', 5), attempt('beacon', 5), attempt('beacon', 4), attempt('forged', 5), attempt('identity_point', 5), attempt('operator', 5, 'V'), attempt('operator', 5, 'round_label'), attempt('beacon', 3, 'nothing', 'south')]
    const whys = (await runAttempts({ latest: { north: 4, south: 4 }, attempts })).map((one) => one.why)
    expect(whys).toEqual([
      'It opened with the signature of north on round 5, which is exactly the round of the lock. The operator of north signed it before its time.',
      'The beacon north has not published round 5 yet, so there was no signature to try.',
      'The signature of north on round 4 did not open the lock. The message was locked to round 5 of north.',
      'The forged signature did not open the lock. The message was locked to round 5 of north.',
      'The identity element did not open the lock. The message was locked to round 5 of north.',
      'The signature of north on round 5 did not open the lock. The message was locked to round 5 of north, and V was changed.',
      'The lock opened, but the round label was changed, so AES-GCM refused the message.',
      'The signature of south on round 3 did not open the lock. The message was locked to round 5 of north.',
    ])
  }, 60_000)
})
