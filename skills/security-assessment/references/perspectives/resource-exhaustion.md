# Perspective: resource exhaustion

An attacker sends little and makes the application spend much: time, memory, storage, connections or money.

## Regexes

Decide for each regex from its structure, then from the input that reaches it.

- **Exponential**: a repeated group whose content can match the same text in more than one way, such as `(a+)+`, `(a|a)*`, `(\w+\s?)*`, followed by something that can fail.
- **Polynomial**: neighbouring repeats that can match the same characters, such as `\d+\d+x` or `.*,.*,.*;`.
- **Quadratic by start position**: a search tries every start position. An unanchored repeat followed by something that can fail, such as `\s+$` or `a*b`, is quadratic on a long run without a match. An anchor at the end does not prevent this; `match`, `fullmatch` or a leading `\A` does.

Python's `re` backtracks and has no timeout. Possessive quantifiers and atomic groups (Python 3.11 and later) prevent it for the part they cover. Linear engines, such as RE2, do not backtrack.

A quadratic regex matters when the input can be long: look for the length limit that applies before the regex runs, including limits of the framework. State the length at which it hurts as an estimate.

## Beyond the inventory

- Request bodies, uploads, archives and images read or unpacked without a size limit
- Loops, recursion, allocation, page size or range set by input
- Queries without a limit, and one request that causes many queries or calls
- Outbound calls without a timeout; locks or connections held while waiting
- Costly work (password hashing, rendering, model calls) open to anonymous callers without a rate limit
- Caches, queues and tables that grow with input and are never trimmed

## CWE

CWE-1333 inefficient regex, CWE-400 uncontrolled consumption, CWE-770 no limit or throttling, CWE-409 decompression bomb, CWE-674 uncontrolled recursion, CWE-834 excessive iteration.
