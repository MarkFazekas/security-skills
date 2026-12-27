# Perspective: authorization and sessions

Someone does or reads what they should not, because a check is missing, wrong or in the wrong place.

## Access checks

For each endpoint, write down who may call it, then find the line that enforces it. Three questions, each with its own check:

- **May this caller use this function?** Look at every way in: the other HTTP methods, an older API version, GraphQL resolvers, WebSocket messages, server actions, webhooks, background jobs. Compare sibling endpoints: the one that lacks the check of its neighbours is the finding.
- **May this caller touch this object?** An ID from the request has to be tied to the caller in the query itself or right after it. Follow nested IDs, lists, exports, file downloads and bulk operations.
- **May this caller read or set this field?** Look for whole objects returned to the client, and request bodies copied into models (`**data`, `Object.assign`, serializers with all fields) that reach a role, owner, price or status.

Where checks are easily believed and absent:

- A dependency, decorator or middleware that is defined and not applied, applied in the wrong order, or matched on a path that the router normalises differently
- Checks only in the user interface, in a layout or page that wraps a data call, or only in the gateway
- A check whose result is ignored, that returns early on an error, or that compares values of different types
- Tenant filters that depend on a value the caller sends

## Login and tokens

- JWT: signature really verified, algorithm fixed, `exp`, `aud` and `iss` checked, no decode without verification
- OAuth and OIDC: `state` and PKCE, redirect URI compared exactly, accounts linked only by a verified e-mail address
- Password reset, invitation and magic links: random, short-lived, single use, tied to one account
- Different answers or timing for known and unknown accounts; no limit on guesses, also for one-time codes
- Service accounts, internal headers and debug logins that a caller can imitate

## Sessions

New session ID at login; ended at logout, password change and role change; cookies with `HttpOnly`, `Secure` and `SameSite`; protection against cross-site requests where cookies authenticate; CORS that does not reflect any origin together with credentials.

## CWE

CWE-862 missing authorization, CWE-863 incorrect authorization, CWE-639 access through a user-controlled key, CWE-306 missing authentication for a critical function, CWE-915 mass assignment, CWE-287 improper authentication, CWE-347 signature not verified, CWE-307 no limit on attempts, CWE-640 weak password recovery, CWE-384 session fixation, CWE-613 session expiration, CWE-352 cross-site request forgery, CWE-942 permissive cross-domain policy.

Sources: OWASP ASVS 5.0, OWASP API Security Top 10 2023, CWE.
