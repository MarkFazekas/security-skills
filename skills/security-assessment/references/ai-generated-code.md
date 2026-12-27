# Risks of AI-generated code

Code from an assistant looks finished: it has names, comments and error handling. What it lacks shows only when you ask what each part does. Whether a model wrote it does not matter, and is no finding; look for these patterns in any code.

- **Invented packages**: a dependency that does not exist, or a plausible name (`fastapi-auth-utils`, `react-secure-input`) that somebody can register or already has. Signals: an import that no manifest lists, a manifest entry that the lock file lacks, a name close to a known one, an `npx` or `pip install` in a document. You cannot look it up here, so say that nobody did.
- **Missing authorization**: the login is checked, and the object is not. Compare the handlers next to each other: the one without the ownership check that its neighbours have is the finding. The same holds for a check in the interface without one on the server.
- **Security checks that do nothing**: a function `validate_`, `sanitize`, `is_authorized` or `verify_` that always returns true, returns its input, only logs, or whose result nobody uses; a middleware that is defined and never registered; a decorator below the route decorator; `except: pass` around a check; an `await` that is missing, so that a promise counts as true; a rate limiter that stores its count per request.
- **Verification switched off to make it work**: `verify=False`, `rejectUnauthorized: false`, `jwt.decode(..., options={"verify_signature": False})`, `algorithms` with `none`, `@csrf_exempt`, `Access-Control-Allow-Origin: *` with credentials, `chmod 777`, `--no-verify`, a skipped security test, a disabled lint rule at the place it warned about.
- **Leftovers**: `TODO: add auth`, a default secret such as `"change-me"` as a fallback, a test user or a bypass for a header, debug mode, an example key that looks real.
- **Comments that promise more than the code**: "rate limited", "input is validated", "constant time". The code decides.
- **Old or invented interfaces**: an option that the library does not know and silently ignores (`secure=True` under a wrong name), a pattern from an earlier major version, a hash such as MD5 for passwords.
- **Tests that prove nothing**: the check is mocked, or the test repeats what the code does.

Follow the call to the end before you report: a stub that production replaces, a check one layer higher and a fixture for tests are no findings.

CWE: CWE-1357 invented or doubtful package, CWE-862 and CWE-639 missing check, CWE-295 certificate, CWE-347 signature, CWE-798 default secret, CWE-489 debug code, CWE-636 failing open.

Sources: OWASP GenAI LLM Top 10 2026, LLM04 Supply Chain and LLM07 Misinformation (August 2026); OWASP ASVS 5.0; CWE.
