# Perspective: secrets, cryptography and personal data

Something that has to stay private can be read, guessed or forged, or is kept without need.

The inventory lists some places by name: calls that log a sensitive value (`sensitive-log`), services that receive data about users (`analytics`), and functions that delete, hide or export people's data (`data-job`). A value under another name is not in it.

Nothing in the inventory points to secrets and cryptography, so search for them: names such as `secret`, `token`, `password`, `key`; imports of cryptography and JWT libraries; random number functions; models with personal fields; configuration, environment and seed files.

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

Read [privacy.md](../privacy.md) when the application holds data about people: users, customers, employees, or people in texts and files.

## CWE

CWE-798 hard-coded credentials, CWE-321 hard-coded key, CWE-522 weakly protected credentials, CWE-532 secrets in logs, CWE-916 weak password hash, CWE-338 weak random numbers, CWE-327 broken algorithm, CWE-329 predictable IV, CWE-347 signature not verified, CWE-295 certificate validation, CWE-319 cleartext transmission, CWE-312 cleartext storage, CWE-200 exposure of sensitive data.

Sources: OWASP ASVS 5.0, CWE. The file above names its own.
