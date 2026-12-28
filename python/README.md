# Beacon Lock Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-beacon-lock/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/which_attempts_open.py` and read it. It prints the latest rounds and the eight attempts.
2. Run it. It says that no attempt opens its message, so it wins no games yet.

   ```sh
   python3 run_game.py starters/which_attempts_open.py
   ```

3. Finish the program, so that it names exactly the attempts that open their message.

On Windows, type `py` instead of `python3`.

## The exercise

There are two beacons, `north` and `south`. Each one publishes round 1, round 2 and so on, and signs every
round with its own secret key. Eight messages are locked, each to one round of one beacon. Somebody tries
to open each of them with some signature, and in some attempts a part of the locked message was changed.
Which attempts open their message?

`scenario.info()` returns a dictionary:

| Name | Value |
| --- | --- |
| `latest_round` | for each beacon, the latest round that it has published. All earlier rounds are published too |
| `attempts` | a list of eight attempts, each a dictionary with `attempt`, `locked_to`, `signature` and `altered` |

`locked_to` has `beacon` and `round`. `signature` has `from`, `beacon` and `round`, and says which
signature the attempt uses:

| `from` | The signature |
| --- | --- |
| `beacon` | the one that `beacon` published for `round`. If the beacon has not reached this round, there is none |
| `operator` | the operator of `beacon` signs `round` with the secret key, at any time |
| `forged` | somebody signs `round` with a secret number of their own and says that it comes from `beacon` |
| `identity_point` | the identity element, a special point that is not a signature. `beacon` and `round` say what it is claimed to be |

`altered` says what was changed after the message was locked: `nothing`, `U`, `V` or `W` (the three parts of
the timelock ciphertext), `payload` (the sealed message) or `round_label` (the round in the header).

`predict(scenario)` must return a list of eight answers, in the same order as `attempts`: `True` if the
attempt opens the original message, `False` if not.

You win a game when all eight answers are right. Three or four attempts open their message. Guessing
wins about 1 game in 126. You may call `scenario.info()` up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario.
The keys stay in the other process, and the attempts run only after your answer is in. Your program may
use 4 seconds for each game. An error, a broken rule or more time than that ends the whole run, and the
stopped game is not a win and not a loss.

## Two differences from the page

The page uses the pairing-friendly curve BLS12-381. That is too much code for this kit, so a toy pairing
takes its place. Points are plain numbers, and the pairing of a and b is G to the power a times b. The
steps of the beacon and of the timelock scheme are the same, and every equation holds. The toy has no
security at all, because everybody can find the secret key with one division. The attempts in the game do
not do that.

The page seals the message with AES-256-GCM. Python has no AES of its own, so this kit seals it with
HMAC-SHA-256. It still opens only with the right key, the unchanged payload and the unchanged round label.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the beacons, the timelock scheme and the attempts.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need
  to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to protect real messages. Real
systems should use a maintained and reviewed library.
