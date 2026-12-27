"""Divides the inventory between finders, before the workflow starts.

The number of finders follows from the number of items alone, so the user can approve it
beforehand. What the limits cut is not hidden: `assessment.py finish` compares the shares
with the inventory and lists the rest as unchecked.
"""

# How many independent finders look at everything from each perspective.
PASSES = {
    "authorization": 2,
    "injection": 1,
    "resource-exhaustion": 2,
    "secrets": 1,
    "ai": 2,
    "supply-chain": 1,
    "business-logic": 1,
}
SHARE = 150        # items that one finder can open and trace with care
MAX_FINDERS = 20
MAX_REFUTERS = 8
REFUTATION_BATCH = 8  # places per refuter, until MAX_REFUTERS makes the batches larger
# Afterwards, what nobody checked is searched again. These limits are for each round.
GAP_ROUNDS = 2
MAX_GAP_FINDERS = 3
MAX_GAP_REFUTERS = 2


def divide(items):
    """Returns the finders as { id, perspective, pass, items }.

    Leads of scanners and test and sample code never add a finder. They fill the room that
    application code leaves, leads first, at the end of each share.
    """
    work = {}
    for perspective in PASSES:
        own = [item for item in items if perspective in item["perspectives"]]
        work[perspective] = ([i for i in own if not i["test_code"] and "lead" not in i],
                             [i for i in own if not i["test_code"] and "lead" in i], [i for i in own if i["test_code"]])

    # Without any AI item there is nothing for two finders to look at. One confirms that none was missed.
    uses_ai = any("ai" in item["perspectives"] for item in items if "lead" not in item)
    parts = {(number, perspective): 1
             for number in (1, 2) for perspective, passes in PASSES.items() if number <= passes and (number == 1 or perspective != "ai" or uses_ai)}

    def left(slot):
        return len(work[slot[1]][0]) - parts[slot] * SHARE

    # Every item once comes before any item twice, and the largest remainder goes first.
    while sum(parts.values()) < MAX_FINDERS:
        waiting = [slot for slot in parts if left(slot) > 0]
        if not waiting:
            break
        parts[min(waiting, key=lambda slot: (slot[0], -left(slot)))] += 1

    finders = []
    for (number, perspective), count in parts.items():
        application, leads, tests = work[perspective]
        if number == 2:
            # The other way round: another order, and another part when the limit cuts.
            application, leads, tests = application[::-1], leads[::-1], tests[::-1]
        others = leads + tests
        application = application[:count * SHARE]
        start = 0
        for part in range(count):
            share = application[part * len(application) // count:(part + 1) * len(application) // count]
            room = SHARE - len(share)
            share = share + others[start:start + room]
            start += room
            finders.append({
                "id": f"{perspective}-{number}" + (chr(ord("a") + part) if count > 1 else ""),
                "perspective": perspective,
                "pass": number,
                "items": share,
            })
    return finders


def rest(items, finders):
    """Returns shares of the items that no finder got, as { id, perspective, items }, for the gap search.

    Application code comes first. There are no more shares than all gap rounds together can search.
    """
    given = {(finder["perspective"], item["id"]) for finder in finders for item in finder["items"]}
    parts = []
    for perspective in PASSES:
        left = sorted((item for item in items if perspective in item["perspectives"]
                       and (perspective, item["id"]) not in given), key=lambda item: item["test_code"])
        parts += [{"perspective": perspective, "items": left[start:start + SHARE]} for start in range(0, len(left), SHARE)]
    parts.sort(key=lambda part: (part["items"][0]["test_code"], -len(part["items"])))
    return [{"id": f"{part['perspective']}-rest-{number}", **part}
            for number, part in enumerate(parts[:GAP_ROUNDS * MAX_GAP_FINDERS], 1)]
