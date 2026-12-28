def predict(scenario) -> list[bool]:
    info = scenario.info()

    print("Latest published rounds:", info["latest_round"])

    for one in info["attempts"]:
        print(one["attempt"], "locked to", one["locked_to"], " signature", one["signature"], " altered:", one["altered"])
        # TODO: does the attacker really get this signature?
        # TODO: is it the one that this lock needs?
        # TODO: what does a change to the ciphertext do?

    # One answer for each attempt, in this order: True if the attempt opens the message.
    # For now this says that no attempt opens its message.
    return [False for one in info["attempts"]]
