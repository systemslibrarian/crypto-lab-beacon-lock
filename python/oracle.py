"""The Beacon Lock game: eight attempts to open messages that are locked to a round of a beacon.

Your job is to predict which attempts open their message.

This file is a separate Python version of the game on the page. The page uses the pairing-friendly
curve BLS12-381, which is too much code for this kit. Here a toy pairing takes its place: points are
plain numbers, and the pairing of a and b is G to the power a * b. Every equation of the timelock scheme
holds, so an attempt opens a message here exactly when it does on the page. The toy has no security at
all, because everybody can divide. The attacks in this game do not use that.
"""

import hashlib
import hmac
import secrets

from labkit.scenario import Game, Outcome, Round, draw_answers, shuffled, yes_or_no

EXERCISES = ("which-attempts-open",)
ATTEMPTS = ["T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8"]
LEAST, MOST = 3, 4  # at least 3 and at most 4 attempts open their message
BEACONS = ("north", "south")
LAST_ROUND = 12

RULES = yes_or_no("attempt", "True if the attempt opens the message, False if not.", "that it opens the message", "that it does not open the message")


# ---------- A toy pairing: additive numbers modulo R, and powers of G modulo P ----------

R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001  # the group order of BLS12-381
P = (2**257 + 484) * R + 1  # a prime, so numbers modulo P have a subgroup of order R
G = pow(2, (P - 1) // R, P)
BASE = 1  # the public base point


def pairing(a, b):
    if a % R == 0 or b % R == 0:
        raise ValueError("the pairing refuses the point at infinity")
    return pow(G, a * b % R, P)


def hash_to_point(data):
    return int.from_bytes(hashlib.sha512(b"point" + data).digest(), "big") % R


def random_scalar():
    return 1 + secrets.randbelow(R - 1)


# ---------- The beacon: it signs the round number, once for each round ----------

def round_message(number):
    return hashlib.sha256(number.to_bytes(8, "big")).digest()


def sign_round(secret, number):
    return secret * hash_to_point(round_message(number)) % R


class Beacon:
    """A public clock that signs each round when its time comes."""

    def __init__(self, latest_round):
        self.secret = random_scalar()
        self.public = self.secret * BASE % R
        self.published = {number: sign_round(self.secret, number) for number in range(1, latest_round + 1)}


# ---------- Timelock encryption: Boneh and Franklin's scheme with a round as the identity ----------

def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _h2(value):
    return hashlib.sha256(b"IBE-H2" + value.to_bytes(80, "big")).digest()


def _h3(sigma, key):
    return 1 + int.from_bytes(hashlib.sha512(b"IBE-H3" + sigma + key).digest(), "big") % (R - 1)


def _h4(sigma):
    return hashlib.sha256(b"IBE-H4" + sigma).digest()


def encrypt(public, number, key):
    """Lock a 32-byte key to a round. Nobody has signed this round yet, and nobody has to."""
    sigma = secrets.token_bytes(32)
    r = _h3(sigma, key)
    mask = pow(pairing(hash_to_point(round_message(number)), public), r, P)
    return {"U": r * BASE % R, "V": _xor(sigma, _h2(mask)), "W": _xor(key, _h4(sigma))}


def decrypt(signature, locked):
    """Return the 32-byte key, or None when the ciphertext does not check out."""
    try:
        mask = pairing(signature, locked["U"])
    except ValueError:
        return None
    sigma = _xor(locked["V"], _h2(mask))
    key = _xor(locked["W"], _h4(sigma))
    return key if _h3(sigma, key) * BASE % R == locked["U"] else None


# ---------- The payload: sealed under the locked key, with the round as a label ----------

def _stream(key, nonce, text):
    pad = b"".join(hmac.digest(key, b"stream" + nonce + bytes([block]), "sha256") for block in range(len(text) // 32 + 1))
    return _xor(text, pad)


def seal(key, text, label):
    nonce = secrets.token_bytes(12)
    body = _stream(key, nonce, text)
    return nonce, body, hmac.digest(key, b"tag" + nonce + label.to_bytes(8, "big") + body, "sha256")


def unseal(key, payload, label):
    """Return the text, or None when the key, the payload or the label is not the original one."""
    nonce, body, tag = payload
    if not hmac.compare_digest(tag, hmac.digest(key, b"tag" + nonce + label.to_bytes(8, "big") + body, "sha256")):
        return None
    return _stream(key, nonce, body)


def _flip(data, place):
    return data[:place] + bytes([data[place] ^ 1]) + data[place + 1:]


# ---------- Running one attempt ----------

TEXT = b"The vote tally is sealed until the polls close."


def run_attempt(beacons, one):
    """Lock a fresh message, build the signature and the altered ciphertext, and really try to open it."""
    lock, source = one["locked_to"], one["signature"]
    key = secrets.token_bytes(32)
    locked = encrypt(beacons[lock["beacon"]].public, lock["round"], key)
    payload, label = seal(key, TEXT, lock["round"]), lock["round"]

    if one["altered"] == "U":
        locked["U"] = random_scalar()
    elif one["altered"] in ("V", "W"):
        locked[one["altered"]] = _flip(locked[one["altered"]], 3)
    elif one["altered"] == "payload":
        payload = payload[0], _flip(payload[1], 5), payload[2]
    elif one["altered"] == "round_label":
        label = lock["round"] - 1 if lock["round"] > 1 else 2

    beacon, number = beacons[source["beacon"]], source["round"]
    name = f"the signature of {source['beacon']} on round {number}"
    signature = {"beacon": lambda: beacon.published.get(number),
                 "operator": lambda: sign_round(beacon.secret, number),
                 "forged": lambda: sign_round(random_scalar(), number),
                 "identity_point": lambda: 0}[source["from"]]()
    if signature is None:
        return Outcome(False, f"The beacon {source['beacon']} has not published round {number} yet, so there was no signature to try.")
    opened = decrypt(signature, locked)
    if opened is None:
        reason = {"forged": "The forged signature", "identity_point": "The identity element"}.get(source["from"], name[0].upper() + name[1:])
        return Outcome(False, f"{reason} did not open the lock. The message was locked to round {lock['round']} of {lock['beacon']}"
                       + (f", and {one['altered']} was changed." if one["altered"] in ("U", "V", "W") else "."))
    if unseal(opened, payload, label) != TEXT:
        what = "the round label" if one["altered"] == "round_label" else "the sealed message"
        return Outcome(False, f"The lock opened, but {what} was changed, so AES-GCM refused the message.")
    early = f" The operator of {lock['beacon']} signed it before its time." if number not in beacon.published else ""
    return Outcome(True, f"It opened with {name}, which is exactly the round of the lock.{early}")


# ---------- Working it out on paper, and drawing a game ----------

def read_attempt(latest, one):
    """The right answer, and what six careless rules say. `latest` maps each beacon to its latest round."""
    lock, source = one["locked_to"], one["signature"]
    exists = source["from"] == "operator" or source["from"] == "beacon" and source["round"] <= latest[source["beacon"]]
    same_beacon, intact = source["beacon"] == lock["beacon"], one["altered"] == "nothing"
    fits = same_beacon and source["round"] == lock["round"]
    return (exists and fits and intact,
            exists and same_beacon and source["round"] >= lock["round"] and intact,    # a later signature also opens
            exists and fits,                                                           # changes do no harm
            source["from"] == "beacon" and exists and fits and intact,                 # nothing opens before its time
            source["from"] == "operator" and fits and intact,                          # only the operator can open anything
            (exists or source["from"] == "beacon") and fits and intact,                # does not look at the clock
            (exists or source["from"] != "beacon") and source["round"] == lock["round"] and intact)  # looks only at the round


def _random_attempt(latest):
    beacon = secrets.choice(BEACONS)
    now, locked = latest[beacon], 1 + secrets.randbelow(LAST_ROUND)
    source, altered = {"from": "beacon", "beacon": beacon, "round": locked}, "nothing"
    kind = secrets.choice(("opens", "operator", "later", "earlier", "not yet", "other beacon", "forged", "identity", "altered", "altered"))
    if kind == "opens":
        locked = source["round"] = 1 + secrets.randbelow(now)
    elif kind == "operator":
        source["from"] = "operator"
        locked = source["round"] = now + 1 + secrets.randbelow(LAST_ROUND - now)
    elif kind == "later":
        source["round"] = 2 + secrets.randbelow(now - 1)
        locked = 1 + secrets.randbelow(source["round"] - 1)
    elif kind == "earlier":
        source["round"] = 1 + secrets.randbelow(now)
        locked = source["round"] + 1 + secrets.randbelow(LAST_ROUND - source["round"])
    elif kind == "not yet":
        locked = source["round"] = now + 1 + secrets.randbelow(LAST_ROUND - now)
    elif kind == "other beacon":
        source["beacon"] = BEACONS[1 - BEACONS.index(beacon)]
        locked = source["round"] = 1 + secrets.randbelow(latest[source["beacon"]])
    elif kind == "forged":
        source["from"] = "forged"
    elif kind == "identity":
        source["from"] = "identity_point"
    else:
        altered = secrets.choice(("U", "V", "W", "payload", "round_label"))
        source["from"] = secrets.choice(("beacon", "operator"))
        locked = source["round"] = 1 + secrets.randbelow(now)
    return {"locked_to": {"beacon": beacon, "round": locked}, "signature": source, "altered": altered}


def draw_scenario():
    """Draw the answers first, then attempts that have them and that catch every careless rule."""
    answers = draw_answers(len(ATTEMPTS), LEAST)
    while sum(answers) > MOST:
        answers = draw_answers(len(ATTEMPTS), LEAST)
    while True:
        latest = {beacon: 5 + secrets.randbelow(5) for beacon in BEACONS}
        attempts = []
        for name, answer in zip(ATTEMPTS, answers):
            one = _random_attempt(latest)
            while read_attempt(latest, one)[0] != answer:
                one = _random_attempt(latest)
            attempts.append({"attempt": name, **one})
        columns = list(zip(*(read_attempt(latest, one) for one in attempts)))
        if columns[0] not in columns[1:]:
            return latest, attempts


def create_game(exercise, scenario=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    latest, attempts = scenario or draw_scenario()

    def run():
        beacons = {beacon: Beacon(number) for beacon, number in latest.items()}
        return [run_attempt(beacons, one) for one in attempts]

    info = {"latest_round": latest, "attempts": attempts}
    return Game(RULES, Round(info, [f"attempt {one['attempt']}" for one in attempts], run))
