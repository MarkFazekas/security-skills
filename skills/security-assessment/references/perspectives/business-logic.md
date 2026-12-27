# Perspective: business logic and operations

Every single check works, and the outcome is still wrong. Or something goes wrong and nobody notices or can recover.

## Business logic

First write down for yourself the rules the application is meant to keep: who pays what, which step comes first, what happens only once, what must add up. Take them from the code, names, tests and documents. Then try to break each rule with requests that are valid one by one.

- **Order**: a step skipped, repeated or done after the state has changed, such as changing an order after payment
- **Values**: negative, zero, very large, fractional or rounded amounts; another currency or unit; a price or total that the client sends
- **Once only**: coupons, refunds, votes, invitations and webhooks used twice, one after the other or at the same time
- **Races**: read, decide, write without a lock, transaction, unique constraint or condition in the update
- **Limits**: a limit per account when accounts are free, a limit counted after the work is done
- **Failure**: an error, timeout or missing answer that leads to "allowed", or leaves two systems with different states
- **Automation**: sign-up, booking or messaging that a script can use to harm others

An endpoint in this share is a starting point: name the rule it has to keep, then the line that keeps it.

## Operations

Read [operations.md](../delivery/operations.md): events that nobody records or notices, backups and restoring, review, release and the way back.

A `background-job` in this share is work that nobody watches. Ask: what happens when it runs twice, at the same time as another, halfway, or not at all? Who notices? Whose rights does it have, and who can put something into its queue?

## CWE

CWE-840 business logic errors, CWE-841 workflow not enforced, CWE-837 single use not enforced, CWE-362 race condition, CWE-367 check and use at different times, CWE-20 improper input validation, CWE-636 failing open, CWE-755 exceptional conditions, CWE-778 insufficient logging, CWE-489 active debug code.

Sources: OWASP ASVS 5.0, OWASP API Security Top 10 2023, CWE. The file above names its own.
