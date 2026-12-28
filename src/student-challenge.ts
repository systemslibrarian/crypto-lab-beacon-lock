import starter from '../python/starters/which_attempts_open.py?raw';
import solution from '../python/solutions/which_attempts_open.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { createBeaconGame } from './challenge/which-attempts-open';

export function mountBeaconLockChallenge(panel: HTMLElement): void {
  mountScenarioPanel(panel, {
    lab: 'beacon-lock',
    level: 'Advanced',
    goal: 'Predict which attempts open a message that is locked to a round of a beacon.',
    intro:
      'In Break it you ran nine attempts against one locked message. Now there are two beacons, eight messages and eight attempts, and sometimes the right round has already come. You write the rule that says which attempts open their message. Then the lab locks every message, runs every attempt against its real decryptor, and compares.',
    rules:
      'Every game has 8 new attempts. Three or four of them open their message. There are 126 possible lists of answers and all are equally likely, so guessing wins about 1 game in 126. You win a game when all 8 predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'which-attempts-open',
      label: 'Find the attempts that open',
      description:
        'Each message is locked to one round of one beacon. An attempt uses one signature: a published one, one that the operator makes, a forged one or the identity element. In some attempts, a part of the locked message was changed on the way. Your program must decide for each attempt whether the original message comes out.',
      inputHint:
        'Return a list of 8 answers, in the order of the attempts: True if the attempt opens the message, False if not.',
      apiHint:
        'def predict(scenario) -> list[bool]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "latest_round" and "attempts". "latest_round" gives the latest published round of "north" and of "south". Each attempt has "attempt", its name, "locked_to" with "beacon" and "round", "signature" with "from", "beacon" and "round", and "altered". "from" is "beacon", "operator", "forged" or "identity_point". "altered" is "nothing", "U", "V", "W", "payload" or "round_label".',
      explanation:
        'The success rate is the percentage of fresh scenarios for which all your predictions were right. The result is about these attempts and this decryptor. It does not show that nobody can break the pairing or forge a signature in another way. In the real drand network, no single operator holds the secret key, so signing early needs a large group of operators.',
      card: {
        construction:
          'The two beacons have different secret keys. Each one has published all rounds up to its latest round. A message is locked as in the exhibits above: a fresh key is locked to the round with the public key of the beacon, and the message is sealed under this key with AES-256-GCM. U, V and W are the three parts of the locked key. The payload is the sealed message, and the round label is the round that stands in the header.',
        game: '"beacon" means that the attempt asks the beacon for its published signature on that round. "operator" means that the operator of that beacon signs the round now, even if its time has not come. "forged" means that somebody signs with a secret number of their own. The attempt succeeds only when the original message comes out.',
        budget: 'Reading the scenario is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'Suppose that a message is locked to round 5 and the beacon has already reached round 8. Before you run anything, decide which of the published signatures open it.',
        notes: [
          'The message is always locked with the public key of the beacon in "locked_to".',
          'Both beacons sign the same round numbers, but with different keys.',
          'A beacon never signs a round before its time. Only its operator can do that.',
          'A forged signature and the identity element carry the name of a beacon and a round, because that is what they claim to be.',
        ],
        links: [
          { href: 'https://doi.org/10.1007/3-540-44647-8_13', label: 'Boneh and Franklin: Identity-Based Encryption from the Weil Pairing' },
          { href: 'https://doi.org/10.1007/s00145-011-9114-1', label: 'Fujisaki and Okamoto: Secure Integration of Asymmetric and Symmetric Encryption Schemes' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'The exact signature, and nothing changed.',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'The program asks three questions. Is there a real signature? A beacon gives only what it has published, but its operator can sign every round at every time. Does it fit the lock? It has to come from the same beacon and be on exactly the same round. A signature on a later round is a different key, not a stronger one. Was nothing changed? The decryptor checks U against the opened key, and AES-GCM checks the payload and the round label, so every change is noticed. The attempt opens the message only when all three answers are yes. This shows what the lock depends on: not on the clock itself, but on nobody signing the round too early.',
      createGame: () => createBeaconGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 8 answers, for example <code>return [True, False, False, True, False, False, True, False]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. Take one game and mark for each attempt whether the signature exists at all.',
        'Mark for each remaining attempt whether the signature fits the lock, and write down your eight answers.',
        'Finish the program and compare your measured success with your prediction.',
        'Change "==" to ">=" in the comparison of the rounds. Find an attempt that it gets wrong, and explain why a newer signature does not help.',
        'Suppose that a sender locks a message to round 1000 and the operator is dishonest. Say who can read the message early, and how a group of operators changes this.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to the last two steps.',
    },
  });
}
