# Perspective: secrets, cryptography and personal data

Something that has to stay private can be read, guessed or forged, or is kept without need.

Nothing in the inventory points here, so search for it: names such as `secret`, `token`, `password`, `key`; imports of cryptography and JWT libraries; random number functions; logging calls; models with personal fields; configuration, environment and seed files.

## Secrets

- A real value in code, configuration, tests, notebooks, container files, or in what is sent to the browser (`NEXT_PUBLIC_`, bundles, source maps)
- A fallback: `getenv("SECRET", "dev")` gives a known secret whenever the variable is missing. Starting without the secret has to fail
- Secrets in logs, error pages, URLs, command lines or build arguments
- One key for several purposes or environments, and no way to replace it

Give file, line and type of a secret, never the value or a part of it. Decide by context whether it is real: a placeholder is not a finding.

## Cryptography

- Passwords: a slow hash with a salt (argon2id, scrypt, bcrypt, PBKDF2 with a high count), not a fast hash
- Tokens, codes and IDs that must not be guessed: from `secrets` or `crypto.randomBytes`, not `random`, `Math.random` or a timestamp
- Encryption: an authenticated mode, a new nonce for each message, no fixed IV, no ECB, no home-made scheme
- Comparison of secrets and signatures in constant time; webhooks verified on the raw body with a time limit
- TLS verification that is switched off, also "only for now" or for internal hosts

MD5 or SHA-1 for a cache key or checksum without an attacker is not a weakness.

## Personal data

For each kind of personal data: why is it collected, where does it go, who can read it, when is it deleted?

- More fields in an answer, export, event or log than the receiver needs
- Data that leaves for analytics, error tracking, e-mail or a model provider without need or notice
- No way to delete or export; deletion that leaves copies in caches, search indexes, logs or backups
- Separate data sets that can be linked to one person, and identifiers that reveal who someone is
- Sensitive data stored in the browser or cached by a shared cache

## CWE

CWE-798 hard-coded credentials, CWE-321 hard-coded key, CWE-522 weakly protected credentials, CWE-532 secrets in logs, CWE-916 weak password hash, CWE-338 weak random numbers, CWE-327 broken algorithm, CWE-329 predictable IV, CWE-347 signature not verified, CWE-295 certificate validation, CWE-319 cleartext transmission, CWE-312 cleartext storage, CWE-200 exposure of sensitive data, CWE-359 exposure of personal data.

Sources: OWASP ASVS 5.0, LINDDUN, CWE.
