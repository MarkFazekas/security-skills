# TypeScript and JavaScript

Types are gone when the program runs. `req.body as Order`, `JSON.parse(x) as User`, a generic such as `get<User>()` and `any` check nothing; data from outside is what the sender made it.

| Weak pattern | Sound control | No control |
|---|---|---|
| `as`, `!`, an interface for a request body | A schema that runs (`zod`, `valibot`, `ajv`), and only its result is used afterwards | The type; a check of `req.body` while the code goes on with `req.body` |
| `if (isAllowed(user))` with an `async` function | `await`; without it a promise is always true | A linter rule that is switched off there |
| `user?.id === order?.ownerId` | Refuse when either is missing: `undefined === undefined` is true | |
| `url.startsWith("https://good.example")`, `includes`, a regex without anchors | `new URL(x)`, then compare `protocol` and `host` | `good.example.evil.example` passes the first ones |
| `Object.assign(user, body)`, `{ ...user, ...body }`, `update({ data: body })` | Copy the allowed fields by name | Removing `isAdmin` alone |
| A deep merge or `obj[a][b] = c` with keys from input | `Object.create(null)`, `Map`, or refuse `__proto__`, `constructor`, `prototype` | `JSON.parse` keeps a key `__proto__` |
| `Math.random()` for tokens | `crypto.randomUUID()`, `crypto.getRandomValues()` | |
| `token === expected` | `crypto.timingSafeEqual` on buffers of equal length, such as hashes | |
| `eval`, `new Function`, `vm` | No interpreter. The documentation of Node.js says that `vm` is no security boundary | |

## Queries

- **Prisma**: `` $queryRaw`...${x}` `` binds values. `$queryRawUnsafe(text)`, `$executeRawUnsafe` and `Prisma.raw(x)` do not. `where: req.body` lets the caller send operators such as `{ "contains": "" }`.
- **Drizzle and others**: `` sql`...${x}` `` binds, `sql.raw(x)` does not. `` db.query(`...${x}`) `` is a plain template text and no tagged one: the missing parentheses decide.
- **MongoDB**: `find({ token: req.body.token })` accepts `{ "$ne": null }`. Force a string.

## Tokens

`jsonwebtoken`: `decode` checks no signature, `verify` does. In version 9 and later, `verify` without `algorithms` accepts only algorithms that fit the type of the key, so its absence is hardening advice there. `jose`: `decodeJwt` checks nothing, `jwtVerify` does; `audience` and `issuer` count when they are passed.

## Limits

- Regexes backtrack and have no timeout, and one slow regex stops every request of the process.
- `fetch` has no time limit for the whole request unless it gets a `signal` (`AbortSignal.timeout`), and it follows redirects: a check of the first address says nothing about the next.
- `Promise.all(input.map(...))` starts as many calls as the caller lists.

## Depends on the version

- **zod**: `z.object` removes unknown keys; `z.looseObject`, `passthrough` and `catchall` keep them. In all versions the result of `parse` counts, not the input.
- **strict** in `tsconfig.json`: without it, `null` is missing from the types, and forgotten cases do not show.

## Typical false alarms

- Interpolation in a tagged template of a query library
- A regex that runs only over constants or over text with a short limit
- `any` or `as` on data that the same code made
- A missing check in the client when the server has it

Sources: Node.js 26 documentation (child_process, vm, permissions), zod 4 documentation, jsonwebtoken 9 source and README, Prisma documentation on raw queries (all read December 2026).
