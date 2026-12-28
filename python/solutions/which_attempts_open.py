def predict(scenario) -> list[bool]:
    info = scenario.info()
    answers = []
    for one in info["attempts"]:
        lock, signature = one["locked_to"], one["signature"]

        # Is this a real signature of the beacon? A beacon gives only what it has published.
        # The operator holds the secret key and can sign any round at any time.
        if signature["from"] == "beacon":
            real = signature["round"] <= info["latest_round"][signature["beacon"]]
        else:
            real = signature["from"] == "operator"

        # The lock needs the signature on exactly its own round, by its own beacon.
        fits = signature["beacon"] == lock["beacon"] and signature["round"] == lock["round"]

        # Any change to the ciphertext, the payload or the round label is noticed.
        intact = one["altered"] == "nothing"

        answers.append(real and fits and intact)
    return answers
