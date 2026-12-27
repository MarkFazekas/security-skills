# Severity rules

Severity answers one question: how bad is this weakness if it is real? Doubt about whether it is real belongs in the status and the confidence, and leaves the level alone.

Answer three questions, then read the level from the table.

## 1. Who can reach it?

Take the least trusted person or system that can trigger it in the deployment the code shows.

- **Anyone**: no account, or an account that anyone can create. Also anyone whose text or file the application reads by itself: a web page, e-mail, document or package.
- **User**: an ordinary account that someone has to grant, another tenant, or a contributor without merge rights.
- **Insider**: an administrator, a maintainer, an operator, or someone who already has access to the host or the internal network.

When the code does not show how it is exposed, assume the wider group and say so in the reason.

## 2. What do they need?

- **Nothing special**: it works whenever they try, with what they can know or look up.
- **A condition**: a victim has to act, a race has to be won, a value has to be guessed or leaked first, or a setting that is off by default has to be on.

A model that has to follow injected text is not a condition: an attacker can try as often as needed.

## 3. What is the damage?

Take the worst effect that the code supports, not the worst that can be imagined.

- **Severe**: running code or commands; control over other accounts or the administration; reading or changing data of many users; secrets that give such access; changing what is released.
- **Serious**: data or actions of individual other users; the service unavailable for everyone, or cost without a limit; bypass of a rule that protects money or legal duties.
- **Limited**: a single part slow or unavailable; internal details that help another attack; an effect only on the attacker's own data; a missing second line of defence.

## The level

| Damage | Reach | Nothing special | A condition |
|---|---|---|---|
| Severe | Anyone | critical | high |
| Severe | User | high | high |
| Severe | Insider | medium | medium |
| Serious | Anyone | high | medium |
| Serious | User | medium | medium |
| Serious | Insider | low | low |
| Limited | Anyone | low | low |
| Limited | User | low | low |
| Limited | Insider | info | info |

- **info** also fits an observation without a way to abuse it, such as a practice that would help.
- A missing document, policy, alert or restore test is **low** at most by itself. When it hides or prolongs the harm of another finding, that finding carries the level.
- A finding that depends on a setting outside the repo, such as rules for a branch, gets the level that fits when the setting is missing. That nobody has looked yet belongs in its status.
- A weakness that needs another finding of this list to be reached gets the level of its own reach and conditions. Name the other finding in the reason, and what the two allow together.
- Test and sample code: rate the damage it can do where it runs, such as in CI. If it runs nowhere, the level is info.
- Data about health, biometrics, children, payment or location, credentials, and the types your task lists as sensitive, count one step higher in damage.

## The reason

One or two sentences with the three answers, such as: "Anyone can post a comment without an account; one request blocks a worker, and a few block the whole service."
