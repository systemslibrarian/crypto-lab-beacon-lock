/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/which-attempts-open.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = "reproduces every attempt that was worked out by hand, on the real curve";

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: "is won only when every prediction is right", file: frame,
    before: "prediction === answer,",
    after: "prediction !== answer," },
  // The lab's own outcome.
  { name: "every round is published", owner: byHand,
    before: "beacon.advanceTo(latest)",
    after: "beacon.advanceTo(latest * 0 + LAST_ROUND)" },
  { name: "a forged signature is made with the right key", owner: byHand,
    before: "from === 'operator' ? beacons[beacon].keys.secret",
    after: "from === 'operator' || from === 'forged' ? beacons[beacon].keys.secret" },
  { name: "the round label is never changed", owner: byHand,
    before: "if (one.altered === 'round_label') ciphertext",
    after: "if (one.altered === 'round_label' && round > 12) ciphertext" },
];
