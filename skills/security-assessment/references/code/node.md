# Node.js servers: Express and others

## Who may call it

- Express runs middleware and routes in the order of registration. A route above `app.use('/admin', requireAdmin)` has no check. The same holds for `express.static` before the login.
- `app.use('/admin', check)` covers that prefix only. Look for the same handler under another path, such as an older version of the API.
- Middleware that compares `req.path` as text differs from the router, which ignores upper and lower case and a trailing `/`. Attach checks to routes or routers.
- A check has to end: `if (!ok) res.sendStatus(403)` without `return` goes on to the handler or to `next()`.
- NestJS: `@UseGuards` at a controller or method, or a global `APP_GUARD`; `@Public()` or similar marks exceptions. `ValidationPipe` removes unknown fields only with `whitelist: true`.
- Fastify: hooks belong to the plugin in which they are registered, and to its children. A route outside of it has none.
- Hono, Koa: the order counts as in Express.

## What goes in and out

- Values of a request can be strings, arrays or objects: `?q=a&q=b` gives an array. A JSON body can hold any type, so `if (!req.body.id)` lets `{ "$ne": null }` pass.
- `res.send(text)` answers as HTML when no type is set: `` res.send(`User ${req.params.id} not found`) `` is cross-site scripting. `res.json` is not.
- Templates: `<%-` in EJS, `{{{ }}}` in Handlebars and `!{ }` or `!=` in Pug write raw HTML. `res.render(view, req.query)` lets the caller set options of the template engine; `res.render(req.query.view)` chooses any template.
- `res.redirect(req.query.next)` goes anywhere.
- `res.sendFile(name, { root })` stays in the folder, apart from symbolic links. Without `root`, or with `path.join(dir, name)`, `..` leaves it. Whose file it is stays a question of its own.
- `exec` and `spawn(..., { shell: true })` start a shell. `execFile` and `spawn` with a list do not; look for values that start with `-`. On Windows, `.bat` and `.cmd` files are a shell again.

## Browsers

- `cors()` allows every origin without cookies. `cors({ origin: true, credentials: true })` lets every site read answers with cookies.
- Express protects nothing against cross-site requests. With a session cookie, look for `SameSite`, a token, or a check of `Origin`.
- Sessions: a secret in the code, the `MemoryStore` in production, no `req.session.regenerate` at login. `cookie-session` can be read by the user.

## Limits

- `express.json()` and its siblings stop at 100 kB after unpacking. `{ limit: '50mb' }` for the whole application is a finding when it takes little to send much; for a single route it can be right. `multer` has no limit unless `limits` is set.
- There is no limit on the number of requests. Login and costly routes need one. `express-rate-limit` counts in the memory of each process, by `req.ip`.
- `trust proxy: true` takes the leftmost address of `X-Forwarded-For`, which the caller writes. Sound: the addresses or the number of the real proxies.
- Synchronous work (`readFileSync`, `pbkdf2Sync`, large `JSON.parse`, regexes) in a handler stops all requests.

## Depends on the version

| | Express 4 | Express 5 |
|---|---|---|
| `?id[$ne]=x` | an object | stays a flat key |
| `express.urlencoded()` | nested objects | flat, unless `extended: true` |
| `express.static`, folders such as `.git/` | served, unless `dotfiles: 'ignore'` | not served |
| A rejected promise in a handler | not caught: the request hangs or the process ends | goes to the error handler |
| Route patterns | may hold parts of a regex | names and `*name` only; a `RegExp` object is still possible |

The permission model of Node.js (`--permission`) limits trusted code. Its documentation says that hostile code gets past it.

## Typical false alarms

- A missing `helmet` alone: hardening advice
- `path.join` with a value that a router pattern or schema limits to a fixed set
- `X-Powered-By`
- An API that only takes an `Authorization` header and has no CSRF token

Sources: Express 5 security guide, proxy guide and migration guide, Node.js 26 documentation, README of `cors` (all read December 2026).
