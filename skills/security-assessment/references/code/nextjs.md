# Next.js

Find out first which router (`app/` or `pages/`) and which version the repo uses.

## Every entry needs its own check

- **Server Actions** (`'use server'`) are public `POST` endpoints, whatever page shows them. The check of the page does not cover them. Each one checks who is calling **and** whether the object belongs to them. A file with `'use server'` on top makes every exported function reachable, helpers included.
- **Route handlers** (`route.ts`) and `pages/api` are endpoints like any other.
- **Layouts** are not checked again when the user moves between pages, and they do not stop the page below from rendering. A login check only in `layout.tsx` is a finding.
- **`proxy.ts`** (called `middleware.ts` before 16) is a first filter. Its `matcher` can miss a path, and a Server Action follows the path of the page that uses it. Data without a check of its own behind it is a finding.
- `params`, `searchParams`, `cookies()` and `headers()` are input: `searchParams.isAdmin`, or an ID in the address without a check of the owner.
- Sound: a data access layer, marked with `import 'server-only'`, that checks the session and returns only the needed fields.

## What reaches the browser

- Props of a Client Component are in the page, also those that it does not show. `<Profile user={row} />` sends the whole row. The same holds for the return value of a Server Action, and for `getServerSideProps`.
- `NEXT_PUBLIC_*` is built into the bundle. So is every value under `env` in `next.config`.
- Values that a Server Action takes from the component around it are encrypted, and arguments given with `.bind` are not.
- `experimental_taint...` is a second line of defence: a copy or a derived value is not tainted.

## Caches

Data of one user in a shared cache reaches others: `unstable_cache` or `'use cache'` whose arguments lack the user, `fetch(..., { cache: 'force-cache' })` with a token of the user, `Cache-Control: public` or `s-maxage` on a personal answer.

## Requests to other systems

- `images.remotePatterns` with `hostname: '**'`, and any own route that fetches a given address, make the server load what the caller names. Redirects are not checked against the patterns.
- `dangerouslyAllowLocalIP: true` opens internal addresses. `dangerouslyAllowSVG` without `contentDispositionType: 'attachment'` allows scripts.
- `redirect(searchParams.next)` goes anywhere; allow only paths that start with a single `/`.

## Requests from other sites

Server Actions compare `Origin` with the host, and requests without `Origin` pass. `serverActions.allowedOrigins` with a wide pattern weakens that. Route handlers have no such check: with cookies they need `SameSite` or a check of `Origin`.

## Depends on the version

- **16.0**: `middleware` became `proxy`; the image optimizer refuses local addresses and limits redirects.
- **15.0**: `GET` route handlers are no longer cached by default. Before, an answer without dynamic functions was the same for everybody.
- **Checks only in the middleware** could be skipped with a request header before 15.2.3, 14.2.25, 13.5.9 and 12.3.5, on servers that people host themselves (CVE-2025-29927). Name it as looked up only when a scanner reported it.
- **React Server Components** had a hole that ran code without a login, and later ones for denial of service, until December 2025 and January 2026. A Next.js version with `app/` from before that is a lead for a dependency scanner; the numbers are in the React blog.
- Body limits: 1 MB for a Server Action and for `pages/api`. A route handler has none of its own when people host it themselves.

## Typical false alarms

- "Secret in a Server Component", when the value is used there and is no prop
- A missing check in a page whose data function checks
- A `NEXT_PUBLIC_` key that is meant to be public, such as a publishable key or an analytics ID

Sources: Next.js 16 documentation (data security, authentication, proxy, image, serverActions, use cache, route), GitHub advisory GHSA-f82v-jwr5-mffw, React blog of 3 and 11 December 2025 with updates (all read December 2026).
